//! A [`CarrierHost`] for tests: rings held in memory with the contract of the real ones
//! (SHAPES-RING §3, §4), used **only** by the heap's tests (`ndn-heap` depends on no face; the
//! real ring is `ndn-face-shm`'s, and its cases are `ndn-ring-host`'s).
//!
//! A ring is a pair of lanes under one name and one secret:
//!
//! * the **datagram lane** is lossy: each reader holds the last 256 frames it was not yet given,
//!   a reader that falls further behind loses the oldest and is told a gap (`RingItem::Gap`) before
//!   its next frame; a frame published inside a pass ([`Carrier::batch_begin`] to
//!   [`Carrier::batch_done`]) is not announced to the readers until the pass is done, and one
//!   published outside a pass is announced at once (counted as a wake);
//! * the **stream lane** is reliable: each reader holds up to 32 frames, the writer's
//!   `send_stream` waits until every live reader has room (the back pressure), a demoted reader
//!   is no longer waited for and is told a gap on its next read;
//! * a reader starts at its registration point: the frames published before it attached are not
//!   its;
//! * the writer's `receiver_added` gate holds the stream frames until an audience reader attached
//!   or the relay's `keeps` word moved ([`Routes::kept`]), for `ROUTE_WAIT` at most.
//!
//! A host may also act as the forwarder that reads the ring and carries its frames onward
//! ([`Host::relay_to`]): every frame of every ring is then handed to another carrier as well (the
//! node's link carrier), which is how a receiver on no ring still gets the channel.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::carrier::{
    Carrier, CarrierFuture, CarrierHost, CarrierRefused, DelegatedOffered, RelayBound,
    RelayRingOffered, RingAttached, RingItem, RingOffered, RingReader, RingRefused,
};
use super::route::{ROUTE_WAIT, Routes};
use crate::rt;

/// Frames a reader holds of the datagram lane before it loses the oldest.
pub(crate) const DATAGRAM_SLOTS: usize = 256;
/// Frames a reader holds of the stream lane before the writer waits for it.
pub(crate) const STREAM_SLOTS: usize = 32;
/// The largest stream frame.
pub(crate) const STREAM_FRAME: usize = 131_072;

/// One reader's cursor in both lanes.
#[derive(Default)]
struct Cursor {
    datagrams: VecDeque<Bytes>,
    datagram_missed: u64,
    stream: VecDeque<Bytes>,
    stream_missed: u64,
    /// The writer does not wait for it; its next stream read is a gap.
    demoted: Option<&'static str>,
    /// How many more stream frames the reader may be given (`None`: no limit).
    allowance: Option<u64>,
    live: bool,
}

#[derive(Default)]
struct Lanes {
    readers: Vec<Cursor>,
    /// The datagrams published since the readers were last told.
    unannounced: bool,
    /// Frames each lane was given.
    published_datagrams: u64,
    published_stream: u64,
}

/// What the writer's gate waits for after `receiver_added`.
struct Owed {
    /// The channel the welcome is for: the route the relay's `keeps` word is read at (a ring an
    /// app made knows its channel only from here).
    route: u64,
    attaches: u64,
    keeps: u64,
}

#[derive(Default)]
struct Gate {
    owed: Option<Owed>,
    /// A frame waited `ROUTE_WAIT` in vain: none is sent until a reader or a keep moves.
    dropped: bool,
}

/// One ring.
pub(crate) struct Ring {
    /// The channel id the ring is for.
    pub(crate) route: u64,
    pub(crate) secret: [u8; 32],
    pub(crate) frame_max: usize,
    ingress: u64,
    lanes: Mutex<Lanes>,
    /// What the readers wait on: a wake of the datagram lane, a stream frame, the end.
    wake: Notify,
    /// What the writer waits on: room in the stream lane.
    room: Notify,
    /// What the gate waits on: a reader attached.
    attached: Notify,
    gate: Mutex<Gate>,
    audience: AtomicU64,
    /// Wakes the writer made (the eventfd writes of the real ring).
    wakes: AtomicU64,
    passes: AtomicU64,
    begins: AtomicU64,
    added: AtomicU64,
    outside: AtomicU64,
    in_pass: AtomicBool,
    slots: AtomicUsize,
    log: Mutex<Vec<(bool, Bytes)>>,
    ended: Mutex<Option<bool>>,
    /// Stream frames the gate dropped for want of a reader or a keep.
    pub(crate) unrouted: AtomicU64,
    /// The secret of the relay slot: what an attached app's ring is bound with.
    pub(crate) relay_secret: [u8; 32],
    /// The route the ring is bound at the host's forwarder for, while it is.
    pub(crate) relay_bound: Mutex<Option<u64>>,
}

impl Ring {
    /// How many audience readers attached so far.
    pub(crate) fn attaches(&self) -> u64 {
        self.audience.load(Ordering::SeqCst)
    }

    /// How many times the writer woke the readers.
    pub(crate) fn wakes(&self) -> u64 {
        self.wakes.load(Ordering::SeqCst)
    }

    /// How many passes ended (`batch_done` calls).
    pub(crate) fn batch_dones(&self) -> u64 {
        self.passes.load(Ordering::SeqCst)
    }

    /// Frames given to the datagram lane and to the stream lane.
    pub(crate) fn published(&self) -> (u64, u64) {
        let lanes = self.lanes.lock();
        (lanes.published_datagrams, lanes.published_stream)
    }

    /// The writer left: every lane ends (`clean`: with its end of stream) once a reader has what
    /// it was given, and no further frame is written to it.
    pub(crate) fn end(&self, clean: bool) {
        *self.ended.lock() = Some(clean);
        self.wake.notify_waiters();
        self.room.notify_waiters();
    }

    /// Hold a reader's stream lane: it is given `frames` more frames, then waits (`None`: no
    /// limit). The writer waits for it as for any slow reader.
    pub(crate) fn allow_stream(&self, index: usize, frames: Option<u64>) {
        self.lanes.lock().readers[index].allowance = frames;
        self.wake.notify_waiters();
    }

    /// The stream frames each reader may hold before the writer waits.
    pub(crate) fn set_slots(&self, slots: usize) {
        self.slots.store(slots, Ordering::SeqCst);
    }

    /// Every frame given to the ring, in order: `(stream, frame)`.
    pub(crate) fn log(&self) -> Vec<(bool, Bytes)> {
        self.log.lock().clone()
    }

    /// Datagrams the writer published outside a `batch_begin`/`batch_done` pass.
    pub(crate) fn outside_pass(&self) -> u64 {
        self.outside.load(Ordering::SeqCst)
    }

    /// How many times the heap called `receiver_added`: once for each welcome it queued.
    pub(crate) fn receivers_added(&self) -> u64 {
        self.added.load(Ordering::SeqCst)
    }

    /// Passes begun.
    pub(crate) fn batch_begins(&self) -> u64 {
        self.begins.load(Ordering::SeqCst)
    }

    /// Demote reader `index`: the stream frames it holds are lost, the writer no longer waits for
    /// it, and its next stream read is a gap.
    pub(crate) fn demote(&self, index: usize) {
        let mut lanes = self.lanes.lock();
        let cursor = &mut lanes.readers[index];
        cursor.stream_missed += cursor.stream.len() as u64;
        cursor.stream.clear();
        cursor.demoted = Some("demoted: it did not read for 10 s");
        drop(lanes);
        self.wake.notify_waiters();
        self.room.notify_waiters();
    }

    fn announce(&self) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        self.lanes.lock().unannounced = false;
        self.wake.notify_waiters();
    }

    fn publish_datagram(&self, frame: &Bytes) {
        if !self.in_pass.load(Ordering::SeqCst) {
            self.outside.fetch_add(1, Ordering::SeqCst);
        }
        if self.ended.lock().is_some() {
            return;
        }
        self.log.lock().push((false, frame.clone()));
        let mut lanes = self.lanes.lock();
        lanes.published_datagrams += 1;
        for cursor in lanes.readers.iter_mut().filter(|c| c.live) {
            if cursor.datagrams.len() >= DATAGRAM_SLOTS {
                cursor.datagrams.pop_front();
                cursor.datagram_missed += 1;
            }
            cursor.datagrams.push_back(frame.clone());
        }
        lanes.unannounced = true;
        drop(lanes);
        if !self.in_pass.load(Ordering::SeqCst) {
            self.announce();
        }
    }

    /// Whether every reader the writer waits for has room for one more stream frame.
    fn room_now(lanes: &Lanes, slots: usize) -> bool {
        lanes
            .readers
            .iter()
            .filter(|c| c.live && c.demoted.is_none())
            .all(|c| c.stream.len() < slots)
    }

    async fn publish_stream(&self, frame: Bytes) -> Result<(), CarrierRefused> {
        loop {
            let notified = self.room.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut lanes = self.lanes.lock();
                // A ring whose writer ended has no reader left: what is written goes to the
                // relay alone.
                if self.ended.lock().is_some() {
                    return Ok(());
                }
                if Ring::room_now(&lanes, self.slots.load(Ordering::SeqCst)) {
                    lanes.published_stream += 1;
                    self.log.lock().push((true, frame.clone()));
                    for cursor in lanes
                        .readers
                        .iter_mut()
                        .filter(|c| c.live && c.demoted.is_none())
                    {
                        cursor.stream.push_back(frame.clone());
                    }
                    drop(lanes);
                    self.wake.notify_waiters();
                    return Ok(());
                }
            }
            notified.await;
        }
    }

    /// Whether the gate is open: nothing is owed, or a reader attached or a keep came since.
    fn gate_open(&self, routes: Option<&Routes>) -> bool {
        let gate = self.gate.lock();
        match &gate.owed {
            None => true,
            Some(owed) => {
                self.attaches() >= owed.attaches
                    || routes.is_some_and(|r| r.kept(owed.route) >= owed.keeps)
            }
        }
    }
}

/// The carrier of a ring: the writer's end.
pub(crate) struct RingCarrier {
    ring: Arc<Ring>,
    host: Arc<Host>,
}

impl Carrier for RingCarrier {
    fn datagram_max(&self) -> usize {
        self.ring.frame_max
    }

    fn has_stream(&self) -> bool {
        true
    }

    fn stream_frame_max(&self) -> usize {
        STREAM_FRAME
    }

    fn try_send_datagram(&self, frame: Bytes) -> Result<(), CarrierRefused> {
        if frame.len() > self.ring.frame_max {
            return Err(CarrierRefused::TooLarge {
                max: self.ring.frame_max,
            });
        }
        self.ring.publish_datagram(&frame);
        if let Some(relay) = self.host.relay() {
            let _ = relay.try_send_datagram(frame);
        }
        Ok(())
    }

    fn send_stream(&self, frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>> {
        Box::pin(async move {
            let routes = self.host.routes();
            // The gate: a welcome waits for a reader to attach or a keep to come.
            if !self.ring.gate_open(routes.as_deref()) {
                let dropped = self.ring.gate.lock().dropped;
                if dropped {
                    self.ring.unrouted.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
                let wait = async {
                    loop {
                        let notified = self.ring.attached.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if self.ring.gate_open(routes.as_deref()) {
                            return;
                        }
                        // A keep arrives with no wake of ours: look again soon.
                        let _ = rt::timeout(Duration::from_millis(10), notified).await;
                    }
                };
                if rt::timeout(ROUTE_WAIT, wait).await.is_err() {
                    self.ring.gate.lock().dropped = true;
                    self.ring.unrouted.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
            }
            {
                let mut gate = self.ring.gate.lock();
                gate.owed = None;
                gate.dropped = false;
            }
            if let Some(onward) = self.host.relay_stream.lock().as_ref() {
                let _ = onward.send(frame.clone());
            }
            self.ring.publish_stream(frame).await
        })
    }

    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>) {
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            drain();
        });
    }

    fn receiver_added(&self, channel: u64) {
        self.ring.added.fetch_add(1, Ordering::SeqCst);
        let routes = self.host.routes();
        let mut gate = self.ring.gate.lock();
        gate.owed = Some(Owed {
            route: channel,
            // A state, as the real host's gate is (SHAPES-RING §9: the frame goes if an audience
            // reader is attached): a reader that attached before the author queued the welcome
            // (the holder tells the two over two links) is the one the welcome is for.
            attaches: 1,
            keeps: routes.as_deref().map_or(0, |r| r.kept(channel)) + 1,
        });
        drop(gate);
        if let Some(relay) = self.host.relay() {
            relay.receiver_added(channel);
        }
    }

    fn batch_begin(&self) {
        self.ring.begins.fetch_add(1, Ordering::SeqCst);
        self.ring.in_pass.store(true, Ordering::SeqCst);
    }

    fn batch_done(&self) {
        self.ring.passes.fetch_add(1, Ordering::SeqCst);
        self.ring.in_pass.store(false, Ordering::SeqCst);
        if self.ring.lanes.lock().unannounced {
            self.ring.announce();
        }
    }
}

/// A reader of a ring.
struct Reader {
    ring: Arc<Ring>,
    index: usize,
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.ring.lanes.lock().readers[self.index].live = false;
        self.ring.room.notify_waiters();
    }
}

impl Reader {
    fn take(&self, stream: bool) -> Option<RingItem> {
        let mut lanes = self.ring.lanes.lock();
        let cursor = &mut lanes.readers[self.index];
        let (missed, queue) = if stream {
            (&mut cursor.stream_missed, &mut cursor.stream)
        } else {
            (&mut cursor.datagram_missed, &mut cursor.datagrams)
        };
        if *missed > 0 {
            let missed = std::mem::take(missed);
            let why = if stream {
                cursor.demoted.take().unwrap_or("lapped").to_string()
            } else {
                "lapped: the reader fell more than 256 frames behind".to_string()
            };
            return Some(RingItem::Gap { missed, why });
        }
        if stream && cursor.allowance == Some(0) {
            return None;
        }
        if let Some(frame) = queue.pop_front() {
            if stream && let Some(left) = &mut cursor.allowance {
                *left -= 1;
            }
            drop(lanes);
            if stream {
                self.ring.room.notify_waiters();
            }
            return Some(RingItem::Frame(frame));
        }
        // A demoted reader that caught up is a reader again.
        if stream {
            cursor.demoted = None;
        }
        let ended = *self.ring.ended.lock();
        ended.map(|clean| RingItem::End { clean })
    }

    async fn next(&self, stream: bool) -> RingItem {
        loop {
            let notified = self.ring.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            // The datagram lane is only seen after a wake: a frame published inside a pass is
            // not announced until the pass is done.
            let seen = stream || !self.ring.lanes.lock().unannounced;
            if seen && let Some(item) = self.take(stream) {
                return item;
            }
            notified.await;
        }
    }
}

impl RingReader for Reader {
    fn recv_datagram(&self) -> CarrierFuture<'_, RingItem> {
        Box::pin(self.next(false))
    }

    fn recv_stream(&self) -> CarrierFuture<'_, RingItem> {
        Box::pin(self.next(true))
    }
}

/// A host of rings in memory.
pub(crate) struct Host {
    rings: Mutex<HashMap<Name, Arc<Ring>>>,
    next_ingress: AtomicU64,
    /// How many times `offer_ring` and `attach_ring` were called.
    pub(crate) offers: AtomicU64,
    pub(crate) attach_calls: AtomicU64,
    /// What `offer_ring` answers instead of a ring.
    pub(crate) refuse_offer: Mutex<Option<RingRefused>>,
    /// What `attach_ring` answers instead of attaching.
    pub(crate) refuse_attach: Mutex<Option<RingRefused>>,
    /// How long `attach_ring` takes before it answers.
    pub(crate) attach_delay: Mutex<Duration>,
    /// How many times `attach_relay` was called, how many bound a ring, and how many bindings
    /// were dropped.
    pub(crate) relay_calls: AtomicU64,
    pub(crate) relay_binds: AtomicU64,
    pub(crate) relay_unbinds: AtomicU64,
    /// What `attach_relay` answers instead of binding.
    pub(crate) refuse_relay: Mutex<Option<RingRefused>>,
    /// How many times `offer_relay_ring` was called, and how many relay rings were closed (the
    /// guard dropped).
    pub(crate) relay_ring_calls: AtomicU64,
    pub(crate) relay_rings_closed: AtomicU64,
    /// What `offer_relay_ring` answers instead of a ring.
    pub(crate) refuse_relay_ring: Mutex<Option<RingRefused>>,
    /// How many times `offer_delegated` was called, and how many delegated rings were closed (the
    /// last handle on the carrier dropped).
    pub(crate) delegated_calls: AtomicU64,
    pub(crate) delegated_closed: AtomicU64,
    /// How many times `attach_witness` was called (each is also an `attach_ring`).
    pub(crate) witness_calls: AtomicU64,
    /// What `offer_delegated` answers instead of a ring.
    pub(crate) refuse_delegated: Mutex<Option<RingRefused>>,
    /// The routes `bar_route` was asked to bar, in order.
    pub(crate) barred: Mutex<Vec<u64>>,
    /// The carrier that stands for the forwarder reading every ring and carrying it onward.
    relay: Mutex<Option<Arc<dyn Carrier>>>,
    relay_stream: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Bytes>>>,
    /// Where the relay's `keeps` word is read.
    routes: Mutex<Option<Arc<Routes>>>,
}

impl Host {
    pub(crate) fn new() -> Arc<Host> {
        Arc::new(Host {
            rings: Mutex::new(HashMap::new()),
            next_ingress: AtomicU64::new(9_000),
            offers: AtomicU64::new(0),
            attach_calls: AtomicU64::new(0),
            refuse_offer: Mutex::new(None),
            refuse_attach: Mutex::new(None),
            attach_delay: Mutex::new(Duration::ZERO),
            relay_calls: AtomicU64::new(0),
            relay_binds: AtomicU64::new(0),
            relay_unbinds: AtomicU64::new(0),
            witness_calls: AtomicU64::new(0),
            refuse_relay: Mutex::new(None),
            relay_ring_calls: AtomicU64::new(0),
            relay_rings_closed: AtomicU64::new(0),
            refuse_relay_ring: Mutex::new(None),
            delegated_calls: AtomicU64::new(0),
            delegated_closed: AtomicU64::new(0),
            refuse_delegated: Mutex::new(None),
            barred: Mutex::new(Vec::new()),
            relay: Mutex::new(None),
            relay_stream: Mutex::new(None),
            routes: Mutex::new(None),
        })
    }

    /// Act as the forwarder that reads every ring and hands its frames on: `relay` is the node's
    /// link carrier and `routes` its route table, whose `Keep`s are the relay's `keeps` word.
    /// The stream frames are handed on in order by a task of their own, as a forwarder's reader
    /// would: waiting for a route there never holds the ring's writer.
    pub(crate) fn relay_to(&self, relay: Arc<dyn Carrier>, routes: Arc<Routes>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let onward = Arc::clone(&relay);
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                let _ = onward.send_stream(frame).await;
            }
        });
        *self.relay_stream.lock() = Some(tx);
        *self.relay.lock() = Some(relay);
        *self.routes.lock() = Some(routes);
    }

    fn relay(&self) -> Option<Arc<dyn Carrier>> {
        self.relay.lock().clone()
    }

    fn routes(&self) -> Option<Arc<Routes>> {
        self.routes.lock().clone()
    }

    /// The ring named `name`, if this host serves it.
    pub(crate) fn ring(&self, name: &Name) -> Option<Arc<Ring>> {
        self.rings.lock().get(name).cloned()
    }

    /// Every ring served here.
    pub(crate) fn all(&self) -> Vec<Arc<Ring>> {
        self.rings.lock().values().cloned().collect()
    }

    /// The writer's end of `ring`: a relay ring made by [`CarrierHost::offer_relay_ring`] has no
    /// carrier (its writer is the host's forwarder, which carries a remote sender's frames into
    /// it: datagram frames into the datagram lane, stream frames into the stream lane), and a
    /// test stands for the forwarder with this.
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    pub(crate) fn ring_writer(self: &Arc<Self>, ring: &Arc<Ring>) -> Arc<dyn Carrier> {
        Arc::new(RingCarrier {
            ring: Arc::clone(ring),
            host: Arc::clone(self),
        })
    }
}

impl Host {
    /// A ring of this host for `route`: lanes empty, nobody attached.
    fn make_ring(
        &self,
        route: u64,
        secret: [u8; 32],
        relay_secret: [u8; 32],
        frame_max: usize,
    ) -> Arc<Ring> {
        Arc::new(Ring {
            route,
            secret,
            frame_max: frame_max.min(9_000),
            ingress: self.next_ingress.fetch_add(1, Ordering::SeqCst),
            lanes: Mutex::new(Lanes::default()),
            wake: Notify::new(),
            room: Notify::new(),
            attached: Notify::new(),
            gate: Mutex::new(Gate::default()),
            audience: AtomicU64::new(0),
            wakes: AtomicU64::new(0),
            passes: AtomicU64::new(0),
            begins: AtomicU64::new(0),
            added: AtomicU64::new(0),
            outside: AtomicU64::new(0),
            in_pass: AtomicBool::new(false),
            slots: AtomicUsize::new(STREAM_SLOTS),
            log: Mutex::new(Vec::new()),
            ended: Mutex::new(None),
            unrouted: AtomicU64::new(0),
            relay_secret,
            relay_bound: Mutex::new(None),
        })
    }
}

/// A ring bound at the host's forwarder as a relay reader: dropped, it is unbound.
struct Unbind {
    ring: Arc<Ring>,
    host: Arc<Host>,
}

impl Drop for Unbind {
    fn drop(&mut self) {
        *self.ring.relay_bound.lock() = None;
        self.host.relay_unbinds.fetch_add(1, Ordering::SeqCst);
    }
}

/// A relay ring the host made for the holder's local readers: dropped, the ring ends (its readers
/// see the end of both lanes) and is forgotten, which is what removing the pinned route does.
struct CloseRelayRing {
    ring: Arc<Ring>,
    name: Name,
    host: Arc<Host>,
}

impl Drop for CloseRelayRing {
    fn drop(&mut self) {
        self.ring.end(true);
        self.host.rings.lock().remove(&self.name);
        self.host.relay_rings_closed.fetch_add(1, Ordering::SeqCst);
    }
}

/// The carrier of a ring an attached app made ([`CarrierHost::offer_delegated`]): the writer's
/// end, which ends both lanes and forgets the ring when the last handle is dropped.
struct DelegatedCarrier {
    inner: RingCarrier,
    name: Name,
}

impl Drop for DelegatedCarrier {
    fn drop(&mut self) {
        self.inner.ring.end(true);
        self.inner.host.rings.lock().remove(&self.name);
        self.inner
            .host
            .delegated_closed
            .fetch_add(1, Ordering::SeqCst);
    }
}

impl Carrier for DelegatedCarrier {
    fn datagram_max(&self) -> usize {
        self.inner.datagram_max()
    }

    fn has_stream(&self) -> bool {
        self.inner.has_stream()
    }

    fn stream_frame_max(&self) -> usize {
        self.inner.stream_frame_max()
    }

    fn try_send_datagram(&self, frame: Bytes) -> Result<(), CarrierRefused> {
        self.inner.try_send_datagram(frame)
    }

    fn send_stream(&self, frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>> {
        self.inner.send_stream(frame)
    }

    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>) {
        self.inner.on_ready(drain);
    }

    fn receiver_added(&self, channel: u64) {
        self.inner.receiver_added(channel);
    }

    fn batch_begin(&self) {
        self.inner.batch_begin();
    }

    fn batch_done(&self) {
        self.inner.batch_done();
    }
}
impl CarrierHost for Arc<Host> {
    fn offer_ring(
        &self,
        ring: &Name,
        route: u64,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<RingOffered, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move {
            self.offers.fetch_add(1, Ordering::SeqCst);
            if let Some(refused) = self.refuse_offer.lock().clone() {
                return Err(refused);
            }
            let mut secret = [0u8; 32];
            getrandom::getrandom(&mut secret).expect("randomness");
            let state = self.make_ring(route, secret, [7; 32], frame_max);
            let replaced = self.rings.lock().insert(ring.clone(), Arc::clone(&state));
            assert!(replaced.is_none(), "a ring is offered once: {ring}");
            Ok(RingOffered {
                secret,
                relay_secret: [7; 32],
                carrier: Arc::new(RingCarrier {
                    ring: state,
                    host: Arc::clone(self),
                }),
            })
        })
    }

    fn offer_delegated(
        &self,
        ring: &Name,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<DelegatedOffered, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move {
            self.delegated_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(refused) = self.refuse_delegated.lock().clone() {
                return Err(refused);
            }
            let (mut secret, mut relay_secret) = ([0u8; 32], [0u8; 32]);
            getrandom::getrandom(&mut secret).expect("randomness");
            getrandom::getrandom(&mut relay_secret).expect("randomness");
            // No route: the app has no channel id yet, and binds no engine.
            let state = self.make_ring(0, secret, relay_secret, frame_max);
            let replaced = self.rings.lock().insert(ring.clone(), Arc::clone(&state));
            assert!(replaced.is_none(), "a ring is offered once: {ring}");
            Ok(DelegatedOffered {
                secret,
                relay_secret,
                carrier: Arc::new(DelegatedCarrier {
                    inner: RingCarrier {
                        ring: state,
                        host: Arc::clone(self),
                    },
                    name: ring,
                }),
            })
        })
    }

    fn attach_witness(
        &self,
        ring: &Name,
        secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>> {
        self.witness_calls.fetch_add(1, Ordering::SeqCst);
        CarrierHost::attach_ring(self, ring, secret)
    }

    fn attach_ring(
        &self,
        ring: &Name,
        secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move {
            self.attach_calls.fetch_add(1, Ordering::SeqCst);
            let delay = *self.attach_delay.lock();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if let Some(refused) = self.refuse_attach.lock().clone() {
                return Err(refused);
            }
            let Some(state) = self.ring(&ring).filter(|r| r.ended.lock().is_none()) else {
                return Err(RingRefused::NotHere);
            };
            if state.secret != secret {
                return Err(RingRefused::Refused);
            }
            let index = {
                let mut lanes = state.lanes.lock();
                lanes.readers.push(Cursor {
                    live: true,
                    ..Cursor::default()
                });
                lanes.readers.len() - 1
            };
            state.audience.fetch_add(1, Ordering::SeqCst);
            state.attached.notify_waiters();
            let ingress = state.ingress;
            Ok(RingAttached {
                reader: Box::new(Reader { ring: state, index }),
                ingress,
            })
        })
    }

    fn attach_relay(
        &self,
        ring: &Name,
        secret: [u8; 32],
        relay_secret: [u8; 32],
        route: u64,
    ) -> CarrierFuture<'_, Result<RelayBound, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move {
            self.relay_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(refused) = self.refuse_relay.lock().clone() {
                return Err(refused);
            }
            let Some(state) = self.ring(&ring).filter(|r| r.ended.lock().is_none()) else {
                return Err(RingRefused::NotHere);
            };
            if state.secret != secret || state.relay_secret != relay_secret {
                return Err(RingRefused::Refused);
            }
            {
                let mut bound = state.relay_bound.lock();
                if bound.is_some() {
                    return Err(RingRefused::Declined(
                        "the relay slot is taken: the ring is bound already".into(),
                    ));
                }
                *bound = Some(route);
            }
            self.relay_binds.fetch_add(1, Ordering::SeqCst);
            Ok(RelayBound::new(Unbind {
                ring: state,
                host: Arc::clone(self),
            }))
        })
    }

    fn offer_relay_ring(
        &self,
        ring: &Name,
        route: u64,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<RelayRingOffered, RingRefused>> {
        let ring = ring.clone();
        Box::pin(async move {
            self.relay_ring_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(refused) = self.refuse_relay_ring.lock().clone() {
                return Err(refused);
            }
            let mut secret = [0u8; 32];
            getrandom::getrandom(&mut secret).expect("randomness");
            let state = self.make_ring(route, secret, [7; 32], frame_max);
            let replaced = self.rings.lock().insert(ring.clone(), Arc::clone(&state));
            assert!(replaced.is_none(), "a relay ring is made once: {ring}");
            Ok(RelayRingOffered::new(
                secret,
                CloseRelayRing {
                    ring: state,
                    name: ring,
                    host: Arc::clone(self),
                },
            ))
        })
    }

    fn bar_route(&self, route: u64) -> CarrierFuture<'_, Result<(), RingRefused>> {
        Box::pin(async move {
            self.barred.lock().push(route);
            Ok(())
        })
    }
}
