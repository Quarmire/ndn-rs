//! A process on a forwarder: its frames leave through the forwarder's side table and
//! the ones routed to it come back over the same connection (docs/specs/channel.md, The
//! forwarder's side table).
//!
//! * **The sender.** The session Data carries the channel id as its route label, so each forwarder
//!   on its reverse path installs a route. Frames leave through a [`ConnectionCarrier`]: a datagram
//!   is `Connection::try_send_side`, a stream frame `Connection::send_side`, so the sender pays a
//!   queue push and the forwarder one lookup per hop. A stream frame (`HELLO`, a reliable
//!   channel's data) waits, at most [`ROUTE_WAIT`] and only for the channel's first one, until
//!   a receiver's first `UP Keep` came back through the forwarder: a marked frame is peeled in
//!   the face reader and can overtake the Data that is still in the pipeline installing the
//!   route, and a `Keep` that reached the sender proves that every hop holds the route. A channel
//!   that got none in that time sends no stream frame until one comes (**no route, no send**).
//! * **The receiver.** One task reads `Connection::recv_side` and hands each frame to
//!   [`Hub::deliver`], with the forwarder's face id as the ingress:
//!   the engine's face reader never calls it, so the wait of a full `Reliable` queue stalls
//!   this task, not the forwarder. The inbox is bounded and counts what it dropped.
//! * **Keep and Unsub.** Every [`KEEP_EVERY`] (10 s) an `UP Keep` goes out for each session
//!   held, the first at once; the forwarder keeps the route's end here 30 s after
//!   the last one. When the session ends, is replaced or is removed, and when the last `Items`
//!   that takes it is dropped (which ends the session), an `UP Unsub` goes and no
//!   `Keep` follows.
//! * **No path.** A session that got no frame of the sender's stream, its `HELLO` or another,
//!   [`NO_PATH_AFTER`] (2 s) after it was installed ends, and its readers are told why: a
//!   forwarder between the two does not carry channel frames, or the first `Keep` or the session
//!   was lost or held up and the sender, which then said nothing more, dropped its `HELLO`.
//! * **The bar.** [`ConnectionBar`] asks the forwarder to bar a face
//!   (`Connection::side_quarantine`) when a frame that came over it was shown to be forged.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{AppError, Connection};
use ndn_transport::side_header::{SideHeader, SideKind, UpOp, UpRecord};
use ndn_transport::{FaceId, SideClass, SideRefused};
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::bar::IngressBar;
use super::carrier::{Carrier, CarrierFuture, CarrierRefused};
use super::items::Sink;
use super::refusal;
use super::sessions::{EndReason, RecvSession};
use super::task::{Counter, Hub};
use crate::rt::{self, Instant};

/// How often a receiver sends an `UP Keep` for a session it holds: a third of what a forwarder
/// keeps the route for, so that two lost ones still leave it alive.
pub(crate) const KEEP_EVERY: Duration = Duration::from_secs(10);

/// How long a `Keep` or `Unsub` the connection had no room for waits before it is tried again.
const UP_RETRY: Duration = Duration::from_secs(1);

/// How long after a session was installed the first frame of its stream may take before the path is
/// declared missing.
pub(crate) const NO_PATH_AFTER: Duration = Duration::from_secs(2);

/// How long the stream frames of a channel wait for the `Keep` of a receiver just judged in
/// (below [`NO_PATH_AFTER`], so a receiver that waited is not yet told it has no path).
pub(crate) const ROUTE_WAIT: Duration = Duration::from_secs(1);

/// What a `ConnectionCarrier` sends as a datagram frame where it cannot know what the sinks of
/// a route take: the connection does not see its forwarder's faces (a socket to a daemon), or
/// the route has no sink yet: 1,200 octets, about what one QUIC datagram carries at the
/// smallest path MTU, because the sinks of a route may be links. Where the forwarder can say, the
/// frame is sized to the live limit of the sinks instead.
/// A frame over what a sink takes is refused there and counted, never cut.
pub(crate) const DATAGRAM_FRAME_MAX: usize = 1_200;

/// The least a sink's datagram limit counts for in the limit of a route: 1,150 octets, what one
/// QUIC datagram carries at the smallest path (1,200 octets, less a header with the longest
/// connection id, the AEAD tag and the datagram frame's own header: 1,156). A sink is a peer, and a
/// QUIC peer chooses the datagram size it declares: a sink below the floor refuses its own copy
/// of a larger frame, counted at the forwarder's side table, while the frames of every other sink
/// of the route stay as large as theirs allow.
pub(crate) const SINK_LIMIT_FLOOR: usize = 1_150;

/// How many `Keep`s came back for a channel, and how many a receiver judged in is owed.
#[derive(Clone, Copy, Default)]
struct KeepCount {
    seen: u64,
    owed: u64,
}

/// What the sender side knows of the routes of its channels, while they last.
#[derive(Default)]
struct Upstream {
    chans: HashMap<u64, KeepCount>,
    /// Channels whose first stream frame waited [`ROUTE_WAIT`] in vain: none is sent until a
    /// `Keep` comes.
    waited_out: HashSet<u64>,
}

/// One held session's keeping.
#[derive(Default)]
struct Keeping {
    /// When the last `Keep` was sent; `None`: none yet.
    last: Option<Instant>,
    /// A frame of the stream came: the path works.
    path_settled: bool,
    /// When the wait for it began, on the clock that stands still while no frame is read.
    since: Option<Instant>,
}

/// What a process keeps of its forwarder routes.
#[derive(Default)]
pub(crate) struct Routes {
    up: Mutex<Upstream>,
    keeping: Mutex<HashMap<u64, Keeping>>,
    /// A `Keep` came back for some channel.
    kept: Notify,
    /// Stream frames a carrier let go without a route.
    pub(crate) unrouted: Counter,
    /// Keeps sent / Unsubs sent.
    pub(crate) keeps: Counter,
    pub(crate) unsubs: Counter,
}

impl Routes {
    /// This process has the channel `id`.
    pub(crate) fn opened(&self, id: u64) {
        self.up.lock().chans.entry(id).or_default();
    }

    /// The channel `id` ended, and nothing of it is sent any more.
    pub(crate) fn forget(&self, id: u64) {
        let mut up = self.up.lock();
        up.chans.remove(&id);
        up.waited_out.remove(&id);
    }

    /// How many channels are known (a test asks).
    #[cfg(test)]
    pub(crate) fn known(&self) -> usize {
        self.up.lock().chans.len()
    }

    /// A receiver's `Keep` for channel `id` reached this process: every hop holds its route. One of
    /// a channel this process does not have is nobody's.
    pub(crate) fn note_keep(&self, id: u64) {
        {
            let mut up = self.up.lock();
            let Some(count) = up.chans.get_mut(&id) else {
                return;
            };
            count.seen += 1;
            up.waited_out.remove(&id);
        }
        self.kept.notify_waiters();
    }

    /// How many `Keep`s came back for channel `id` (a test asks).
    #[cfg(test)]
    pub(crate) fn kept(&self, id: u64) -> u64 {
        self.up.lock().chans.get(&id).map_or(0, |count| count.seen)
    }

    /// A receiver of channel `id` was judged in and is being answered: the stream frames that
    /// follow its session wait for the next `Keep` (its own, which the forwarders pass on at
    /// once), for [`ROUTE_WAIT`] at most.
    pub(crate) fn receiver_added(&self, id: u64) {
        if let Some(count) = self.up.lock().chans.get_mut(&id) {
            // One more than those already waited for: two may be judged in before either's comes.
            count.owed = count.owed.max(count.seen) + 1;
        }
    }

    /// Whether a stream frame of channel `id` may go now: a `Keep` came back for every receiver
    /// judged in, or it is waited for (at most [`ROUTE_WAIT`]). The wait that runs out for a
    /// channel that never got a `Keep` drops the frame, and every later one until a `Keep`
    /// comes (no route, no send); for a channel that had some it only stops waiting for that
    /// receiver, and the frame goes: the receivers that are routed need it.
    pub(crate) async fn gate(&self, id: u64) -> bool {
        let state = |up: &Upstream| {
            let count = up.chans.get(&id).copied().unwrap_or_default();
            if count.seen >= count.owed.max(1) {
                Some(true)
            } else if count.seen == 0 && up.waited_out.contains(&id) {
                Some(false)
            } else {
                None
            }
        };
        let wait = async {
            loop {
                let mut notified = std::pin::pin!(self.kept.notified());
                notified.as_mut().enable();
                if let Some(open) = state(&self.up.lock()) {
                    return open;
                }
                notified.await;
            }
        };
        match rt::timeout(ROUTE_WAIT, wait).await {
            Ok(open) => open,
            Err(_) => {
                let mut up = self.up.lock();
                let Some(count) = up.chans.get_mut(&id) else {
                    return false;
                };
                if count.seen > 0 {
                    count.owed = count.seen;
                    return true;
                }
                up.waited_out.insert(id);
                false
            }
        }
    }
}

/// The id a channel frame names, if it has a header.
fn frame_id(frame: &Bytes) -> Option<u64> {
    SideHeader::parse(frame).ok().map(|h| h.id())
}

/// The way to send channel frames over a connection to a forwarder.
///
/// Its datagram limit for a channel is what the forwarder says the sinks of that channel's route
/// take **now** ([`Connection::side_sink_limit`]: the smallest live limit of the faces the
/// forwarder fans the channel out to, none counted below [`SINK_LIMIT_FLOOR`]), read for every
/// frame, never over the connection's own face's limit. Where the
/// forwarder cannot say (a connection to a daemon, or a route with no sink yet) it is
/// [`DATAGRAM_FRAME_MAX`].
pub(crate) struct ConnectionCarrier {
    conn: Arc<dyn Connection>,
    routes: Arc<Routes>,
    ready: Arc<Mutex<Ready>>,
}

/// The closures waiting for room, and whether the task that calls them runs.
#[derive(Default)]
struct Ready {
    waiting: Vec<Box<dyn FnOnce() + Send>>,
    running: bool,
}

impl ConnectionCarrier {
    pub(crate) fn new(conn: Arc<dyn Connection>, routes: Arc<Routes>) -> ConnectionCarrier {
        ConnectionCarrier {
            conn,
            routes,
            ready: Arc::new(Mutex::new(Ready::default())),
        }
    }
}

fn refused(e: SideRefused, max: usize) -> CarrierRefused {
    match e {
        SideRefused::Full => CarrierRefused::Full,
        SideRefused::TooLarge { max, .. } => CarrierRefused::TooLarge { max },
        SideRefused::Closed | SideRefused::NotCarried | SideRefused::Unsupported => {
            CarrierRefused::Closed
        }
        SideRefused::Malformed | SideRefused::PeerLacksChannels | SideRefused::Io(_) => {
            CarrierRefused::TooLarge { max }
        }
    }
}

impl Carrier for ConnectionCarrier {
    /// The limit when no channel is named: the connection's own face, and
    /// [`DATAGRAM_FRAME_MAX`].
    fn datagram_max(&self) -> usize {
        self.conn.side_frame_max().min(DATAGRAM_FRAME_MAX)
    }

    fn datagram_max_for(&self, channel: u64) -> usize {
        // A sink is the peer's, and what it says takes the others' frames down with it: below
        // the floor it refuses its own copy (counted at the forwarder) and no more.
        let sinks = self
            .conn
            .side_sink_limit(channel)
            .map_or(DATAGRAM_FRAME_MAX, |limit| limit.max(SINK_LIMIT_FLOOR));
        self.conn.side_frame_max().min(sinks)
    }

    fn stream_frame_max(&self) -> usize {
        self.conn.side_frame_max()
    }

    fn try_send_datagram(&self, frame: Bytes) -> Result<(), CarrierRefused> {
        self.conn
            .try_send_side(frame, SideClass::Datagram)
            .map_err(|e| refused(e, self.conn.side_frame_max()))
    }

    fn send_stream(&self, frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>> {
        Box::pin(async move {
            if let Some(id) = frame_id(&frame)
                && !self.routes.gate(id).await
            {
                // No receiver's `Keep` came: nothing is sent, and the sender is told nothing
                // went wrong, as a datagram a link dropped is no error.
                self.routes.unrouted.bump();
                return Ok(());
            }
            self.conn
                .send_side(frame, SideClass::Stream)
                .await
                .map_err(|e| match e {
                    AppError::Closed => CarrierRefused::Closed,
                    _ => CarrierRefused::TooLarge {
                        max: self.conn.side_frame_max(),
                    },
                })
        })
    }

    fn receiver_added(&self, channel: u64) {
        self.routes.receiver_added(channel);
    }

    fn forget(&self, channel: u64) {
        self.routes.forget(channel);
    }

    /// One task per carrier serves every channel that waits for room: it waits for the
    /// connection ([`Connection::side_ready`]: room for any route the connection was refused
    /// for, or the bound of that wait) and then calls **every** waiting drain, whichever route
    /// woke it. A drain sends what its channel holds, and a channel whose route has no room
    /// is refused again and asks again, so a route whose sink never drains holds back none of
    /// the others (the waiter has no route of its own). A drain that panics costs that one
    /// drain, not the lane: [`DrainTask`] puts the drains not yet called back and starts the
    /// task again.
    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>) {
        let mut ready = self.ready.lock();
        ready.waiting.push(drain);
        if ready.running {
            return;
        }
        ready.running = true;
        drop(ready);
        DrainTask::spawn(Arc::clone(&self.conn), Arc::clone(&self.ready));
    }
}

/// The task of a [`ConnectionCarrier`] that calls the drains waiting for room, and the guard that
/// keeps `running` true only while a task runs: dropped before its task finished (a drain
/// panicked, or the runtime ended it), it clears the flag and puts the drains it had not called
/// back, so the next `on_ready` starts a task and none waits on one that is gone. After a panic
/// it starts the task again itself: the channels whose drains wait ask no more (their emitters
/// only queue while a drain is asked for), so nothing else would.
struct DrainTask {
    conn: Arc<dyn Connection>,
    state: Arc<Mutex<Ready>>,
    /// The drains taken from `waiting` that were not called yet.
    batch: VecDeque<Box<dyn FnOnce() + Send>>,
    finished: bool,
}

impl DrainTask {
    fn spawn(conn: Arc<dyn Connection>, state: Arc<Mutex<Ready>>) {
        rt::spawn(async move {
            let mut task = DrainTask {
                conn,
                state,
                batch: VecDeque::new(),
                finished: false,
            };
            loop {
                task.conn.side_ready().await;
                task.batch = std::mem::take(&mut task.state.lock().waiting).into();
                while let Some(drain) = task.batch.pop_front() {
                    drain();
                }
                let mut ready = task.state.lock();
                if ready.waiting.is_empty() {
                    ready.running = false;
                    drop(ready);
                    task.finished = true;
                    return;
                }
            }
        });
    }
}

impl Drop for DrainTask {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut ready = self.state.lock();
        let unrun: Vec<_> = self.batch.drain(..).collect();
        ready.waiting.splice(0..0, unrun);
        if ready.waiting.is_empty() || !std::thread::panicking() {
            ready.running = false;
            return;
        }
        drop(ready);
        DrainTask::spawn(Arc::clone(&self.conn), Arc::clone(&self.state));
    }
}

/// [`IngressBar`] over a connection: the bar is the forwarder's quarantine of the face
/// ([`Connection::side_quarantine`]), asked in a task of its own because a bar never blocks. A face
/// that could not be barred (the connection's own face; a face the forwarder does
/// not hold; a connection that cannot ask its forwarder) is told in the log, with why.
pub(crate) struct ConnectionBar {
    pub(crate) conn: Arc<dyn Connection>,
}

impl IngressBar for ConnectionBar {
    fn bar(&self, ingress: u64) {
        let face = ingress;
        let conn = Arc::clone(&self.conn);
        rt::spawn(async move {
            if let Err(e) = conn.side_quarantine(FaceId(face)).await {
                tracing::warn!(
                    face,
                    "a link delivered a forged channel frame and could NOT be barred, so channel \
                     frames still come over it: {e}; bar that link at the forwarder \
                     (`side/quarantine`) if it should be"
                );
            }
        });
    }
}

/// The `Keep` or `Unsub` record of channel `id`.
fn up_frame(id: u64, op: UpOp) -> Bytes {
    Bytes::copy_from_slice(&UpRecord { id, op }.encode())
}

impl Hub {
    /// One frame the forwarder routed to this process.
    pub(crate) async fn side_frame(&self, frame: Bytes, ingress: FaceId) {
        // The forwarder's own maintenance record is no sealed channel frame.
        if let Ok(header) = SideHeader::parse(&frame)
            && header.kind() == SideKind::Up
        {
            if let Ok(UpRecord { id, op: UpOp::Keep }) = UpRecord::parse(&frame) {
                self.route.note_keep(id);
            }
            return;
        }
        let octets = frame.len();
        // Frames that waited for a key are taken in by another task: while one of them waits for
        // room, none is read here either.
        self.rx.clock.runs().await;
        self.deliver(frame, ingress.0, Instant::now()).await;
        if self.rx.cooperate(octets) {
            rt::yield_now().await;
        }
    }

    fn send_up(&self, id: u64, op: UpOp) -> Result<(), SideRefused> {
        self.conn
            .try_send_side(up_frame(id, op), SideClass::Datagram)
    }

    /// The first `Keep` of a session just installed, at once (the sender holds its stream frames
    /// until it arrives); the task sends the rest. `new`: the ask this answer
    /// belongs to was made as a new one. The sender welcomed it (a fresh device or a claim) and
    /// its stream's gate waits for one `Keep` more, so one goes out at once even when another
    /// ask's answer installed the session first and its `Keep` entry stands: without it the
    /// sender's stream frames wait the whole [`ROUTE_WAIT`] for the task's next `Keep`.
    pub(crate) fn route_installed(&self, session: &RecvSession, new: bool, now: Instant) {
        {
            let mut keeping = self.route.keeping.lock();
            let entry = keeping.entry(session.id()).or_default();
            entry.since.get_or_insert(self.rx.clock.at(now));
            if (entry.last.is_none() || new) && self.send_up(session.id(), UpOp::Keep).is_ok() {
                entry.last = Some(now);
                self.route.keeps.bump();
            }
        }
        // The task looks for its `HELLO`, and keeps the route.
        self.wake.notify_one();
    }

    /// `sink`, an `Items`, was dropped: each session it took that no other `Items` takes is
    /// ended and dropped, its `Unsub` goes upstream at once, and no
    /// `Keep` follows. A later `get` over
    /// the same sender needs a new ask, which brings a new route. Nobody is told it ended.
    pub(crate) fn let_go(&self, sink: &Arc<Sink>) {
        self.rx.remove_sink(sink);
        if self.rx.wanted(&sink.policy) {
            return;
        }
        let node = self.rx_node();
        for session in self.sessions.all() {
            if session.policy() == &sink.policy {
                node.end_session(&session, &EndReason::Left);
            }
        }
        self.route_tick(Instant::now());
    }

    /// The route maintenance of one pass of the task at `now`: `Keep`s due, the `Unsub`
    /// of every session that is gone, the sessions without a path. Returns when the next is due.
    pub(crate) fn route_tick(&self, now: Instant) -> Option<Instant> {
        let routes = &self.route;
        let sessions = self.sessions.all();
        let mut next: Option<Instant> = None;
        let mut due = |at: Instant| next = Some(next.map_or(at, |n| n.min(at)));
        let mut lost = Vec::new();
        let mut keeping = routes.keeping.lock();
        for session in &sessions {
            let id = session.id();
            let entry = keeping.entry(id).or_default();
            if entry.last.is_none_or(|at| now >= at + KEEP_EVERY)
                && self.send_up(id, UpOp::Keep).is_ok()
            {
                routes.keeps.bump();
                entry.last = Some(now);
            }
            due(match entry.last {
                Some(at) if at + KEEP_EVERY > now => at + KEEP_EVERY,
                _ => now + UP_RETRY,
            });
            if entry.path_settled {
                continue;
            }
            let clock = &self.rx.clock;
            let until = *entry.since.get_or_insert(clock.at(now)) + NO_PATH_AFTER;
            if self.rx.path_seen(id) {
                entry.path_settled = true;
            } else if clock.at(now) >= until {
                lost.push(Arc::clone(session));
            } else if let Some(until) = clock.shows(until) {
                due(until);
            }
        }
        // Every session that is gone: one `Unsub`, retried while the connection has no room.
        let held: HashSet<u64> = sessions.iter().map(|s| s.id()).collect();
        keeping.retain(|id, _| {
            if held.contains(id) {
                return true;
            }
            match self.send_up(*id, UpOp::Unsub) {
                Err(SideRefused::Full) => {
                    due(now + UP_RETRY);
                    true
                }
                Ok(()) => {
                    routes.unsubs.bump();
                    false
                }
                Err(_) => false,
            }
        });
        drop(keeping);
        for session in &lost {
            let why = refusal::no_path(&session.signer().device, NO_PATH_AFTER);
            self.rx_node().end_session(session, &EndReason::Told(why));
        }
        if !lost.is_empty() {
            // Their routes are given up at once.
            return Some(now);
        }
        next
    }
}
