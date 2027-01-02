//! Client-side connection demultiplexer.
//!
//! A bare [`Connection`] is a single ordered byte pipe: `send` and `recv`. That
//! is fine for *one* consumer **or** *one* producer, but two readers on the same
//! connection race — whoever calls [`Connection::recv`] first gets the next
//! packet, regardless of whether it was meant for them. That breaks any endpoint
//! that must serve and fetch at once: a node running a producer (e.g. a
//! RemoteSigner responder) while it also fetches, or — the motivating case —
//! reflexive forwarding, where the advertiser sends a forward Interest *and*
//! serves the producer's reverse pulls on the same face.
//!
//! [`DemuxConnection`] wraps an inner [`Connection`] and owns the single
//! `recv` loop, routing each inbound packet:
//!
//! - an **Interest** (bare, or LP-framed with its answer token kept for the
//!   [`Responder`]) whose name falls under a registered serve prefix
//!   (longest match wins) → that prefix's serve channel;
//! - a **Data or Nack answering a pending Interest** → every [`Replies`]
//!   stream that registered that Interest ([`Replies::expect`]);
//! - **everything else** (unmatched Data/Nacks, unmatched Interests) → a
//!   fallback queue that [`DemuxConnection`]'s own [`Connection::recv`] drains.
//!
//! So `DemuxConnection` *is* a [`Connection`]: every
//! [`Consumer`](crate::Consumer) fetch over it registers its Interest on its
//! own [`Replies`] stream ([`Connection::replies`]) and receives exactly the
//! reply that answers it, however many fetches share the connection, while
//! serves are peeled off to their handlers
//! ([`DemuxConnection::serve`] / [`DemuxConnection::serve_scoped`]).
//!
//! Replies are matched the way `ndn-cxx`'s `Face` matches its pending
//! Interest table:
//!
//! - **Data** satisfies every pending Interest it matches (exact name,
//!   `CanBePrefix` descendant, implicit digest, parameters digest — the
//!   Content-Store rules), so one Data answers all overlapping fetches. The
//!   forwarder sends it to the face once for all of them.
//! - **A Nack** answers every pending Interest with the name and selectors
//!   (`CanBePrefix`, `MustBeFresh`) of the Interest it carries. The nonce is
//!   not part of the match: the forwarder keeps one PIT entry per name for all
//!   of a face's Interests and, when it gives up upstream, Nacks the face once
//!   with the *upstream* Interest, whose nonce may be another fetch's.
//!
//! A reply to an Interest whose fetch already gave up is discarded rather than
//! queued: the abandoned Interest stays registered until its lifetime ends,
//! when no forwarder can answer it any more.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_packet::{Data, Interest, NackReason, Name};
use ndn_transport::{FaceId, SideClass, SideRefused};
use parking_lot::Mutex as SyncMutex;

use crate::connection::{Connection, LpInfo};
use crate::consumer::{DEFAULT_INTEREST_LIFETIME, data_matches};
use crate::error::AppError;
use crate::responder::Responder;
use crate::rt::Instant;

/// What a serve receives: the Interest, its bare wire, and what the connection said of it
/// ([`Connection::recv_with_meta`]: the face it arrived over, its answer token).
type Served = (Interest, Bytes, LpInfo);
/// Each served prefix with its number, which no other has.
type Serves = Arc<SyncMutex<Vec<(Name, u64, mpsc::UnboundedSender<Served>)>>>;
type Pending = Arc<SyncMutex<PendingTable>>;

/// The reply that answers an Interest registered on a [`Replies`] stream.
#[derive(Debug)]
// Nearly every reply is Data; boxing it would add an allocation per reply to
// shrink only the rare Nack.
#[allow(clippy::large_enum_variant)]
pub enum Reply {
    /// Data satisfying the Interest, with the NDNLPv2 local fields it arrived
    /// with (e.g. a CongestionMark).
    Data(Data, LpInfo),
    /// A Nack of the Interest, with the forwarder's reason if it gave one.
    Nack(Option<NackReason>),
}

/// One expressed Interest awaiting its reply: the identity a reply is matched
/// against, and the stream it is delivered to.
struct Waiter {
    stream: u64,
    name: Name,
    can_be_prefix: bool,
    must_be_fresh: bool,
    lifetime: Duration,
}

impl Waiter {
    fn answered_by(&self, reply: &Inbound) -> bool {
        match reply {
            Inbound::Data(data, _) => data_matches(&self.name, self.can_be_prefix, data),
            Inbound::Nack(interest, _) => {
                let sel = interest.selectors();
                *interest.name == self.name
                    && sel.can_be_prefix == self.can_be_prefix
                    && sel.must_be_fresh == self.must_be_fresh
            }
        }
    }
}

/// The Interests pending on one connection, by the stream awaiting each.
#[derive(Default)]
struct PendingTable {
    next_stream: u64,
    /// Live [`Replies`] streams.
    streams: HashMap<u64, mpsc::UnboundedSender<Reply>>,
    /// Interests of live streams.
    waiters: Vec<Waiter>,
    /// Interests whose stream was dropped before a reply came, kept until the
    /// instant their lifetime ends so a late reply is discarded, not queued.
    abandoned: Vec<(Instant, Waiter)>,
    /// The connection closed: no reply will arrive.
    closed: bool,
}

/// A Data or Nack off the wire, decoded once for matching.
enum Inbound {
    Data(Data, LpInfo),
    Nack(Interest, Option<NackReason>),
}

/// Decode `pkt` as a Data (bare or in an NDNLP frame) or an NDNLP Nack; `None`
/// for anything else (Interests, idle LP frames).
fn decode_inbound(pkt: &Bytes) -> Option<Inbound> {
    if !is_lp_packet(pkt) {
        let data = Data::decode(pkt.clone()).ok()?;
        return Some(Inbound::Data(data, LpInfo::default()));
    }
    let lp = LpPacket::decode(pkt.clone()).ok()?;
    let info = LpInfo::from_lp(&lp);
    let fragment = lp.fragment?;
    match lp.nack {
        Some(nack) => Some(Inbound::Nack(Interest::decode(fragment).ok()?, nack.reason)),
        None => Some(Inbound::Data(Data::decode(fragment).ok()?, info)),
    }
}

/// Deliver `pkt` to every live stream with a pending Interest it answers,
/// once per stream, and retire those Interests. Returns `pkt` back when it
/// answers no pending Interest, live or abandoned, so it falls back.
fn route_reply(pending: &Pending, pkt: Bytes) -> Option<Bytes> {
    let mut table = pending.lock();
    if table.waiters.is_empty() && table.abandoned.is_empty() {
        return Some(pkt);
    }
    let Some(reply) = decode_inbound(&pkt) else {
        return Some(pkt);
    };
    let table = &mut *table;
    if !table.abandoned.is_empty() {
        let now = Instant::now();
        table.abandoned.retain(|(expires, _)| now < *expires);
    }
    let before = table.abandoned.len();
    table.abandoned.retain(|(_, w)| !w.answered_by(&reply));
    let answered_abandoned = table.abandoned.len() != before;

    let mut targets: Vec<u64> = Vec::new();
    table.waiters.retain(|w| {
        if !w.answered_by(&reply) {
            return true;
        }
        if !targets.contains(&w.stream) {
            targets.push(w.stream);
        }
        false
    });
    if targets.is_empty() {
        return (!answered_abandoned).then_some(pkt);
    }
    match reply {
        Inbound::Data(data, lp) => {
            // `Data` is not `Clone`: each extra stream gets its own decode of
            // the same wire (rare — only overlapping fetches share a reply).
            let (last, rest) = targets.split_last().expect("targets is non-empty");
            for id in rest {
                if let (Some(tx), Ok(copy)) =
                    (table.streams.get(id), Data::decode(data.raw().clone()))
                {
                    let _ = tx.send(Reply::Data(copy, lp.clone()));
                }
            }
            if let Some(tx) = table.streams.get(last) {
                let _ = tx.send(Reply::Data(data, lp));
            }
        }
        Inbound::Nack(_, reason) => {
            for id in &targets {
                if let Some(tx) = table.streams.get(id) {
                    let _ = tx.send(Reply::Nack(reason));
                }
            }
        }
    }
    None
}

/// Receives the replies to the Interests registered on it, matched by NDN
/// rules (see the [module docs](self)), from a [`DemuxConnection`] shared with
/// any number of other fetches and serves. Obtained from
/// [`Connection::replies`]. Register each Interest with [`expect`](Self::expect)
/// **before** sending it. Dropping the stream abandons its unanswered
/// Interests: their late replies are discarded.
pub struct Replies {
    id: u64,
    rx: mpsc::UnboundedReceiver<Reply>,
    pending: Pending,
}

impl Replies {
    /// Await the reply to `interest` on this stream. Register before sending,
    /// so a fast reply cannot arrive first.
    pub fn expect(&self, interest: &Interest) {
        let sel = interest.selectors();
        self.expect_name(
            (*interest.name).clone(),
            sel.can_be_prefix,
            sel.must_be_fresh,
            interest.lifetime().unwrap_or(DEFAULT_INTEREST_LIFETIME),
        );
    }

    /// [`expect`](Self::expect) from the Interest's identity, for a caller
    /// that built the Interest itself and need not decode it again.
    pub(crate) fn expect_name(
        &self,
        name: Name,
        can_be_prefix: bool,
        must_be_fresh: bool,
        lifetime: Duration,
    ) {
        let mut table = self.pending.lock();
        if table.closed {
            return;
        }
        table.waiters.push(Waiter {
            stream: self.id,
            name,
            can_be_prefix,
            must_be_fresh,
            lifetime,
        });
    }

    /// The next reply; `None` once the connection has closed.
    pub async fn recv(&mut self) -> Option<Reply> {
        self.rx.recv().await
    }
}

impl Drop for Replies {
    fn drop(&mut self) {
        let mut table = self.pending.lock();
        let table = &mut *table;
        table.streams.remove(&self.id);
        // The stream's unanswered Interests may still be answered until their
        // lifetime ends (measured from now: an upper bound, since each was
        // sent earlier); keep them so those replies are discarded, not queued
        // on the fallback, which nothing may ever read. Entries whose lifetime
        // ended go now, so a connection that sees only timeouts keeps no more
        // than one lifetime's worth.
        let now = Instant::now();
        table.abandoned.retain(|(expires, _)| now < *expires);
        let mut i = 0;
        while i < table.waiters.len() {
            if table.waiters[i].stream == self.id {
                let w = table.waiters.swap_remove(i);
                table.abandoned.push((now + w.lifetime, w));
            } else {
                i += 1;
            }
        }
    }
}

/// A [`Connection`] that demultiplexes its inbound stream so a node can serve
/// producers and run consumers over one underlying connection concurrently.
pub struct DemuxConnection {
    inner: Arc<dyn Connection>,
    serves: Serves,
    /// The number of the next prefix served.
    next: AtomicU64,
    /// Held while the forwarder is told that a prefix is served, or isn't any more.
    names: Arc<Mutex<()>>,
    /// Interests awaiting replies, by [`Replies`] stream.
    pending: Pending,
    /// Packets matching no serve and no pending Interest, for [`Self::recv`].
    fallback: Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

/// The Interest `pkt` carries, with its bare wire: `pkt` itself, or the
/// fragment of an NDNLPv2 frame that is no Nack (a stream face with
/// `ANSWER_TOKENS` frames every Interest to carry its `PitToken`, which the
/// caller reads into [`LpInfo::answer_token`]). `None` for anything else.
pub(crate) fn inbound_interest(pkt: &Bytes) -> Option<(Interest, Bytes)> {
    let wire = if is_lp_packet(pkt) {
        let lp = LpPacket::decode(pkt.clone()).ok()?;
        if lp.nack.is_some() {
            return None;
        }
        lp.fragment?
    } else {
        pkt.clone()
    };
    Some((Interest::decode(wire.clone()).ok()?, wire))
}

/// Pick the longest registered serve prefix that is a prefix of `name`, dropping
/// closed channels lazily. Returns a cloned sender to use outside the lock.
fn route(serves: &Serves, name: &Name) -> Option<mpsc::UnboundedSender<Served>> {
    let guard = serves.lock();
    guard
        .iter()
        .filter(|(p, _, tx)| !tx.is_closed() && name.has_prefix(p))
        .max_by_key(|(p, _, _)| p.len())
        .map(|(_, _, tx)| tx.clone())
}

impl DemuxConnection {
    /// Wrap `inner` and start the demux loop. The loop runs until `inner`'s
    /// `recv` returns `None` (the connection closed).
    pub fn new(inner: Arc<dyn Connection>) -> Arc<Self> {
        let (fb_tx, fb_rx) = mpsc::unbounded_channel();
        let serves: Serves = Arc::new(SyncMutex::new(Vec::new()));
        let pending: Pending = Arc::new(SyncMutex::new(PendingTable::default()));
        {
            let inner = Arc::clone(&inner);
            let serves = Arc::clone(&serves);
            let pending = Arc::clone(&pending);
            crate::rt::spawn(async move {
                loop {
                    let got = {
                        let mut packet = std::pin::pin!(inner.recv_with_meta());
                        let mut unused = std::pin::pin!(fb_tx.closed());
                        std::future::poll_fn(|cx| match unused.as_mut().poll(cx) {
                            // No `DemuxConnection` is left. This task's share of the connection
                            // goes too, so that it closes and the forwarder sends nothing more
                            // to it.
                            Poll::Ready(()) => Poll::Ready(None),
                            Poll::Pending => packet.as_mut().poll(cx),
                        })
                        .await
                    };
                    let Some((pkt, lp)) = got else { break };
                    // Serve Interest → its handler; else the streams awaiting
                    // the Interest it answers; else the fallback recv queue.
                    if let Some((interest, wire)) = inbound_interest(&pkt)
                        && let Some(tx) = route(&serves, &interest.name)
                    {
                        let _ = tx.send((interest, wire, lp));
                    } else if let Some(pkt) = route_reply(&pending, pkt)
                        && fb_tx.send(pkt).is_err()
                    {
                        break; // no DemuxConnection left to drain
                    }
                }
                // Ends every stream's `recv` with `None`.
                let mut table = pending.lock();
                table.closed = true;
                table.streams.clear();
                table.waiters.clear();
                table.abandoned.clear();
            });
        }
        Arc::new(Self {
            inner,
            serves,
            next: AtomicU64::new(0),
            names: Arc::default(),
            pending,
            fallback: Mutex::new(fb_rx),
        })
    }

    fn register(&self, prefix: Name) -> (u64, mpsc::UnboundedReceiver<Served>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.serves.lock().push((prefix, id, tx));
        (id, rx)
    }

    /// Register `prefix` with the forwarder and serve it as [`serve_scoped`](Self::serve_scoped)
    /// does, until the guard is dropped: the forwarder is told that too.
    pub async fn serve_registered<F, Fut>(
        self: &Arc<Self>,
        prefix: Name,
        handler: F,
    ) -> Result<ServeGuard, AppError>
    where
        F: Fn(Interest, Responder) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let _one = self.names.lock().await;
        self.inner.register_prefix(&prefix).await?;
        let mut guard = self.serve_scoped(prefix, handler);
        guard.registered = Some((Arc::clone(&self.inner), Arc::clone(&self.names)));
        Ok(guard)
    }

    /// Serve `prefix` until the connection closes (the long-lived producer
    /// pattern, e.g. a RemoteSigner responder). Registers the prefix with the
    /// forwarder so matching Interests route here, then dispatches each to
    /// `handler`. Mirrors [`Producer::serve`](crate::Producer::serve) but reads
    /// from this prefix's demux channel instead of the shared `recv`.
    pub async fn serve<F, Fut>(self: &Arc<Self>, prefix: Name, handler: F) -> Result<(), AppError>
    where
        F: Fn(Interest, Responder) -> Fut + Send + Sync,
        Fut: Future<Output = ()> + Send,
    {
        let (_, mut rx) = self.register(prefix.clone());
        {
            // After a withdrawal of the same prefix under way, which would undo it.
            let _one = self.names.lock().await;
            self.inner.register_prefix(&prefix).await?;
        }
        while let Some((interest, wire, lp)) = rx.recv().await {
            let responder =
                Responder::new(self.clone() as Arc<dyn Connection>, wire, None).arriving(lp);
            handler(interest, responder).await;
        }
        Ok(())
    }

    /// Serve `prefix` for the lifetime of the returned [`ServeGuard`], then stop.
    /// Does NOT register the prefix with the forwarder — for a reflexive name,
    /// whose reverse pulls arrive via the reflexive reverse route, not the FIB.
    /// Spawns the serve loop so the caller can concurrently fetch on the same
    /// connection (the reflexive advertiser pattern).
    pub fn serve_scoped<F, Fut>(self: &Arc<Self>, prefix: Name, handler: F) -> ServeGuard
    where
        F: Fn(Interest, Responder) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (id, mut rx) = self.register(prefix.clone());
        let me = Arc::clone(self);
        crate::rt::spawn(async move {
            while let Some((interest, wire, lp)) = rx.recv().await {
                let responder =
                    Responder::new(me.clone() as Arc<dyn Connection>, wire, None).arriving(lp);
                // Spawn each handler instead of awaiting it: serving a segmented
                // object signs + responds to one Interest per call, and a serial
                // loop caps producer throughput at one (sign + send) at a time —
                // the bottleneck that starved the tail of a big file under the
                // consumer's in-flight burst. Concurrent handlers parallelize the
                // per-segment signing across cores and keep retransmits prompt.
                // The consumer's window bounds how many run at once.
                crate::rt::spawn(handler(interest, responder));
            }
        });
        ServeGuard {
            prefix,
            id,
            serves: Arc::clone(&self.serves),
            registered: None,
        }
    }
}

#[async_trait]
impl Connection for DemuxConnection {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        self.inner.send(wire).await
    }

    async fn recv(&self) -> Option<Bytes> {
        self.fallback.lock().await.recv().await
    }

    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.inner.register_prefix(prefix).await
    }

    async fn register_fanout_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.inner.register_fanout_prefix(prefix).await
    }

    async fn explain(&self, target: &Name) -> Result<Option<String>, AppError> {
        self.inner.explain(target).await
    }

    async fn unregister_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.inner.unregister_prefix(prefix).await
    }

    fn routes(&self) -> Option<crate::RouteEvents> {
        self.inner.routes()
    }

    fn side_frame_max(&self) -> usize {
        self.inner.side_frame_max()
    }

    fn may_pin(&self) {
        self.inner.may_pin();
    }

    fn open_side(&self) {
        self.inner.open_side();
    }

    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), AppError> {
        self.inner.send_side(frame, class).await
    }

    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.inner.try_send_side(frame, class)
    }

    async fn side_ready(&self) {
        self.inner.side_ready().await;
    }

    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        self.inner.recv_side().await
    }

    fn side_carries(&self, face: FaceId, class: SideClass) -> bool {
        self.inner.side_carries(face, class)
    }

    fn side_carries_here(&self, class: SideClass) -> bool {
        self.inner.side_carries_here(class)
    }

    fn side_sink_limit(&self, channel: u64) -> Option<usize> {
        self.inner.side_sink_limit(channel)
    }

    async fn side_quarantine(&self, face: FaceId) -> Result<std::time::Duration, AppError> {
        self.inner.side_quarantine(face).await
    }

    fn replies(&self) -> Option<Replies> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut table = self.pending.lock();
        let id = table.next_stream;
        table.next_stream += 1;
        // After close the sender is dropped here, so `recv` yields `None`.
        if !table.closed {
            table.streams.insert(id, tx);
        }
        Some(Replies {
            id,
            rx,
            pending: Arc::clone(&self.pending),
        })
    }
}

/// Ends the serving of a prefix on drop: it closes the serve channel, which ends
/// its loop, and has the forwarder told, if the prefix was registered there
/// ([`DemuxConnection::serve_registered`]).
#[must_use = "the scoped serve stops when the guard is dropped"]
pub struct ServeGuard {
    prefix: Name,
    id: u64,
    serves: Serves,
    registered: Option<Registered>,
}

/// The connection a prefix is registered over, and [`DemuxConnection::names`].
type Registered = (Arc<dyn Connection>, Arc<Mutex<()>>);

impl Drop for ServeGuard {
    fn drop(&mut self) {
        self.serves.lock().retain(|(_, id, _)| *id != self.id);
        let Some((inner, names)) = self.registered.take() else {
            return;
        };
        // Without an executor the program is ending, and its connection with it.
        if !crate::rt::can_spawn() {
            return;
        }
        let (serves, prefix) = (Arc::clone(&self.serves), self.prefix.clone());
        crate::rt::spawn(async move {
            let _one = names.lock().await;
            // Served by somebody else over this connection, perhaps since.
            let serves_it = |(p, _, tx): &(Name, u64, mpsc::UnboundedSender<Served>)| {
                *p == prefix && !tx.is_closed()
            };
            if serves.lock().iter().any(serves_it) {
                return;
            }
            if let Err(e) = inner.unregister_prefix(&prefix).await {
                tracing::debug!(%prefix, error = %e, "the forwarder isn't told that this is served no more");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection over which nothing comes, and the prefixes registered over it.
    #[derive(Default)]
    struct Silent(SyncMutex<Vec<Name>>);

    #[async_trait]
    impl Connection for Silent {
        async fn send(&self, _: Bytes) -> Result<(), AppError> {
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            std::future::pending().await
        }
        async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
            self.0.lock().push(prefix.clone());
            Ok(())
        }
        /// It takes the forwarder a moment.
        async fn unregister_prefix(&self, prefix: &Name) -> Result<(), AppError> {
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            self.0.lock().retain(|p| p != prefix);
            Ok(())
        }
    }

    /// A withdrawal is under way when the prefix is served anew, until the connection closes: the
    /// forwarder hears of the two in that order. A serving that ended keeps no prefix registered.
    #[tokio::test]
    async fn serving_waits_for_a_withdrawal_under_way() {
        let silent = Arc::new(Silent::default());
        let demux = DemuxConnection::new(silent.clone());
        let name: Name = "/a".parse().unwrap();
        let known = || silent.0.lock().contains(&name);
        let guard = demux.serve_registered(name.clone(), |_, _| async {});
        drop(guard.await.unwrap());
        tokio::task::yield_now().await;
        let settled = async || {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        };
        let serving = {
            let (demux, name) = (Arc::clone(&demux), name.clone());
            tokio::spawn(async move { demux.serve(name, |_, _| async {}).await })
        };
        settled().await;
        assert!(known(), "served, and not registered");

        serving.abort();
        let _ = serving.await;
        let guard = demux.serve_registered(name.clone(), |_, _| async {});
        drop(guard.await.unwrap());
        settled().await;
        assert!(!known(), "nobody serves it any more");
    }

    /// The forwarder is told that a prefix is served no more, but not while another serves it.
    #[tokio::test]
    async fn a_dropped_guard_withdraws_its_prefix() {
        let silent = Arc::new(Silent::default());
        let demux = DemuxConnection::new(silent.clone());
        let name: Name = "/a".parse().unwrap();
        let serve = async || {
            let guard = demux.serve_registered(name.clone(), |_, _| async {});
            guard.await.unwrap()
        };
        let known = || silent.0.lock().contains(&name);
        let settled = async || {
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
        };
        let first = serve().await;
        let second = serve().await;
        drop(first);
        settled().await;
        assert!(known());
        drop(second);
        settled().await;
        assert!(!known());
        // Served again at once: what was dropped before takes nothing back.
        drop(serve().await);
        let _again = serve().await;
        settled().await;
        assert!(known());
    }

    /// Once nobody uses it the connection is let go, though nothing ever came over it.
    #[tokio::test]
    async fn the_connection_closes_with_its_last_user() {
        let silent = Arc::new(Silent::default());
        let kept = Arc::downgrade(&silent);
        let demux = DemuxConnection::new(silent);
        let replies = demux.replies();
        tokio::task::yield_now().await;
        assert!(kept.upgrade().is_some());
        drop((demux, replies));
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(kept.upgrade().is_none());
    }

    /// A connection whose fetches only time out keeps no more abandoned
    /// Interests than one lifetime's worth: expired ones go when the next
    /// stream is dropped, without waiting for a reply.
    #[test]
    fn abandoned_interests_do_not_accumulate_without_replies() {
        let pending: Pending = Arc::new(SyncMutex::new(PendingTable::default()));
        let lifetime = Duration::from_millis(20);
        for i in 0..3 {
            let (_tx, rx) = mpsc::unbounded_channel();
            let replies = Replies {
                id: i,
                rx,
                pending: Arc::clone(&pending),
            };
            replies.expect_name("/unanswered".parse().unwrap(), false, false, lifetime);
            drop(replies);
            std::thread::sleep(lifetime * 2);
        }
        assert_eq!(pending.lock().abandoned.len(), 1);
    }
}
