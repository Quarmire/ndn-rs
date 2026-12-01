//! The attached app's reading half (`SHAPES-ATTACH.md` §4.4.1, `SHAPES-RING.md` §6.6, §8): what an
//! attached `get` with live emissions reads besides the app's own emissions, and the receive
//! pipeline that reads it.
//!
//! ```text
//! get ─ Emission ─ Listener ──READ_OPEN {space, modes}──► holder          one per (space, modes)
//!                                                          │               for every `get` of the app
//!  holder ──READ_OPENED {ring, K, sender key, ...}─────────┘
//!        └─READ_REKEY / READ_END {id, slot, reason} / READ_END {whole read} / REFUSED
//!
//!  READ_OPENED ─ RecvSession (K, the holder's verdict) ─ attach_ring ─ lane D ─┐
//!                                                                    lane S ─┴─ deliver_known
//!                  ─ replay window ─ AEAD ─ slots ─ silence rule ─ checkpoint under H_SENDER_KEY ─
//!                    Sink of each `Items` (`Latest` coalescing, `Reliable`/`Window` in order)
//!  forged frame / bad checkpoint ─ EVIDENCE {id, evidence} ─► holder (alert, bar)
//! ```
//!
//! **The pipeline is the held node's.** [`crate::chan::rx::ChannelRx`] runs here as it does in a
//! node that asked a sender for a session: the replay window, the AEAD open under `K`, the author
//! slots, `Latest` coalescing, the silence rule, checkpoints, `Trust::Prompt` and `Trust::Verified`,
//! back pressure. The two things that differ are where a session comes from and what the node
//! does when a frame is not the sender's, both behind [`RxHost`]:
//!
//! * a session is **installed from `READ_OPENED`** ([`RecvSession::read`]): the holder judged the
//!   sender and holds its standing (it says `READ_END` when it ends), so no certificate chain is
//!   walked here and no judge is asked; checkpoints are verified under the sender's key the
//!   holder names (`H_SENDER_KEY`);
//! * a frame that proves a key holder forged something does **not bar a face** here (the app has
//!   none): the app sends `EVIDENCE { id, evidence }`, and the holder raises the alert and bars
//!   the face of the channel's frames if they came over a link ([`ReadHost`]).
//!
//! **Two lanes from a ring.** A session names a ring ([`RingAddress`]); the app attaches to it
//! through its [`CarrierHost`] (the origin ring of a sibling's slot, the relay ring of a remote
//! sender) and reads the datagram lane `D` and the stream lane `S` in two tasks. A frame is
//! handed to the receiver and the next one is taken only once it was accepted: taking the next
//! stream frame is the back pressure, and a gap the ring tells ([`RingItem::Gap`]) is told to the
//! `Items` in its place. No connection to a forwarder is made.
//!
//! **One listener per (space, modes) per app**, shared by every `get` over them and closed with the
//! last (`READ_CLOSE`). A session told by two listeners is one session with one ring. A session
//! is installed once per link: after a rebind the listener asks the new holder again (as an
//! `Items` is next polled), the new holder's `READ_OPENED` of a session the app holds from the old
//! one replaces it, and a session the new holder does not give within [`RESYNC`] ends
//! ([`EndReason::Lapsed`]). A slot the new holder gives with a **new channel id** replaces the old
//! slot's session and tells nothing (channel.md §3.4, per slot: the sender began a new channel for
//! that author).
//!
//! **What a refusal or an end says.** `READ_END { id, slot, reason }` ends that session:
//! `SenderGone` is [`EndReason::Closed`], `Closing` is [`EndReason::Left`], every loss of standing
//! is [`EndReason::NotMember`] with the holder's words; the `Items` are told
//! [`GetNotice::AuthorEnded`](crate::GetNotice::AuthorEnded) or
//! [`GetNotice::LiveEnded`](crate::GetNotice::LiveEnded) as for any session. `READ_END` of the
//! whole read (grant withdrawn, holder leaving) and a `REFUSED` of the `READ_OPEN` end the live
//! part that came from the holder with [`LiveEnd::NoPath`] carrying the reason's words and what to
//! do; the app's own emissions go on (they never left the process).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use futures::future::{Either, select};
use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::error_map::{EndReason as HolderEnd, Failure};
use super::limits::{Bucket, DelegateLimits};
use super::node::{Pending, Phase, Shared};
use super::wire::{
    Evidence, ReadClose, ReadEnd, ReadOpen, ReadOpened, ReadRekey, Record, RingAddress,
};
use crate::chan::carrier::{RingItem, RingReader, RingRefused};
use crate::chan::evidence::ChannelEvidence;
use crate::chan::key::ChannelKey;
use crate::chan::rx::{AskAgain, AskSince, Delivery, Dropped, RxHost};
use crate::chan::sessions::{EndReason, RecvSession, Terms};
use crate::chan::verbs::{LiveEnd, Modes, Trust};
use crate::error::NextStep;
use crate::log::Alert;
use crate::rt::{self, Instant};

/// The most rings an app reads at once: one for each session the holder names. The holder bounds
/// an app's reads (64 `READ_OPEN`s), which each name any number of sessions; this bounds what the
/// app's host is asked to attach, whatever the holder says.
pub(crate) const SESSIONS_MAX: usize = 64;

/// How often the receiver's maintenance pass runs (the held node's `TICK`): the silence rule, the
/// hold of frames for names not yet bound, the end of a session whose frames were never covered.
const TICK: Duration = Duration::from_millis(250);

/// The longest a lane waits for the `READ_REKEY` of a key epoch it holds no key of. The author
/// seals under the new key as soon as it has it and the holder's notice to the reader may cross
/// it; the lane waits once for it (the next frame of an unknown epoch is dropped at once, until a
/// key comes), so a frame sealed under the new key is not lost to a race. Liveness only: the
/// frame is read or dropped, never trusted without the key.
const REKEY_WAIT: Duration = Duration::from_secs(1);

/// How long after a listener asked a new holder again the sessions of the old one are waited for
/// before they are ended: the new holder pushes what it has (sessions of its siblings at once, a
/// remote sender's as it asks it).
pub(crate) const RESYNC: Duration = Duration::from_secs(3);

/// The longest the app's host may take to attach a ring: its own handshake is a second.
const ATTACH_WAIT: Duration = Duration::from_secs(5);

/// How long the second lane of a ring is read after the first one ended, before the ring is given
/// up without it (the held node's [`LANE_END_WAIT`](crate::chan::rings::LANE_END_WAIT)).
const LANE_END_WAIT: Duration = Duration::from_secs(3);

/// What the reading half counted: the proof of what each guard did.
#[derive(Default)]
pub(crate) struct ReadStats {
    /// `READ_OPEN`s sent.
    pub(crate) opens: AtomicU64,
    /// Sessions installed from a `READ_OPENED`.
    pub(crate) opened: AtomicU64,
    /// A session told again by another listener over the same link: no second ring.
    pub(crate) shared: AtomicU64,
    /// A session that replaced another of its slot, or of its id from an older holder.
    pub(crate) replaced: AtomicU64,
    /// Rings attached.
    pub(crate) attached: AtomicU64,
    /// Rings the host refused (or that the app has no host for): the session ended with the
    /// host's words.
    pub(crate) attach_failed: AtomicU64,
    /// Sessions refused for the bound on rings.
    pub(crate) over_cap: AtomicU64,
    /// A `READ_OPENED` or `READ_END` for a read this node does not hold.
    pub(crate) unknown_read: AtomicU64,
    /// A `READ_END` or `READ_REKEY` for a session this node does not hold.
    pub(crate) unknown_session: AtomicU64,
    /// A `READ_OPENED` that named a channel id another channel holds.
    pub(crate) id_held: AtomicU64,
    /// Sessions ended by `READ_END`.
    pub(crate) ended: AtomicU64,
    /// Sessions of an old holder ended because the new one did not give them again.
    pub(crate) stale_ended: AtomicU64,
    /// Whole reads the holder ended.
    pub(crate) reads_ended: AtomicU64,
    /// Reads the holder refused.
    pub(crate) reads_refused: AtomicU64,
    /// `READ_REKEY`s that moved a key.
    pub(crate) rekeyed: AtomicU64,
    /// Times a lane waited for a `READ_REKEY`.
    pub(crate) rekey_waits: AtomicU64,
    /// Gaps a ring told.
    pub(crate) gaps: AtomicU64,
    /// Rings that ended under their reader.
    pub(crate) rings_ended: AtomicU64,
    /// `EVIDENCE` records sent.
    pub(crate) evidence_sent: AtomicU64,
    /// Evidence for a channel this app does not read: dropped.
    pub(crate) evidence_dropped: AtomicU64,
    /// Evidence over the rate of the holder's bucket: dropped.
    pub(crate) evidence_limited: AtomicU64,
    /// Asks of a sender that the receiver would make and an app cannot (the holder renews and
    /// re-keys): counted, the frame is dropped.
    pub(crate) asks_unmade: AtomicU64,
    /// Alerts the receiver would raise: the holder raises them from the evidence.
    pub(crate) alerts_unraised: AtomicU64,
}

impl ReadStats {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::AcqRel);
    }
}

/// What the app keeps of its reading half.
pub(crate) struct Reader {
    state: Mutex<State>,
    pub(crate) stats: ReadStats,
    /// The holder's bucket of `EVIDENCE` that may raise an alert, kept here too: an app that
    /// sends more is only counted.
    evidence: Mutex<Bucket>,
}

#[derive(Default)]
struct State {
    listeners: HashMap<(Name, u8), Weak<Listener>>,
    sessions: HashMap<u64, Arc<Session>>,
    /// The person the holder named for each sender device it told a session of.
    persons: HashMap<Name, Name>,
    ticking: bool,
}

/// One session the holder named, as this app reads it.
pub(crate) struct Session {
    id: u64,
    recv: Arc<RecvSession>,
    /// The `READ_OPEN`s that told it: it ends when the last of them says so.
    told_by: Mutex<Vec<u64>>,
    /// The link it was told over.
    epoch: u64,
    /// Ends the lanes.
    stop: CancellationToken,
    /// Woken by a `READ_REKEY`.
    rekeyed: Notify,
    /// A lane waited for a key and none came: frames of an unknown epoch are dropped at once
    /// until one does.
    waited: AtomicBool,
}

impl Session {
    /// Stop reading its ring.
    fn retire(&self) {
        self.stop.cancel();
    }
}

/// The receiver's host here (see [`RxHost`]): what an attached app does where a node that holds
/// a space asks a sender again, bars a face or raises an alert.
pub(crate) struct ReadHost<'a>(pub(crate) &'a Shared);

impl RxHost for ReadHost<'_> {
    fn author_person(&self, device: &Name) -> Name {
        self.0
            .reader
            .state
            .lock()
            .persons
            .get(device)
            .cloned()
            .unwrap_or_else(|| device.clone())
    }

    fn clock_ms(&self) -> u64 {
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    /// The holder's verdict is the app's: it says `READ_END` when the sender no longer stands.
    fn recheck(&self, _session: &RecvSession) -> Result<(), EndReason> {
        Ok(())
    }

    fn bar_said(&self, face: u64) -> String {
        format!(
            "this app sent the holder the evidence (EVIDENCE): the holder raises the alert and, \
             when the frames came over a link, has its forwarder bar the face they came over \
             (this app holds no face: ring {face})"
        )
    }

    fn bar(&self, _ingress: u64) {}

    fn evidence(&self, evidence: ChannelEvidence) {
        self.0.reader.send_evidence(self.0, evidence);
    }

    fn alert(&self, space: &Name, alert: Alert) {
        ReadStats::bump(&self.0.reader.stats.alerts_unraised);
        tracing::debug!(%space, ?alert, "a frame is not the sender's: the holder raises the alert");
    }

    fn ask_again(&self, ask: AskAgain) {
        ReadStats::bump(&self.0.reader.stats.asks_unmade);
        tracing::debug!(
            space = %ask.space, sender = %ask.sender, slot = ask.slot, why = ask.why,
            "an attached reader does not ask a sender again: the holder renews its sessions \
             and tells a new key (READ_REKEY)"
        );
    }

    fn ask_since(&self, ask: AskSince, done: Arc<AtomicBool>) {
        ReadStats::bump(&self.0.reader.stats.asks_unmade);
        tracing::debug!(
            space = %ask.space, sender = %ask.sender, slot = ask.slot, since = ask.since,
            "an attached `Window` reader cannot ask for a gap again: the gap is told"
        );
        done.store(false, Ordering::Release);
    }
}

/// The modes of a listener as a key.
fn mode_bits(modes: Modes) -> u8 {
    u8::from(modes.latest) | u8::from(modes.reliable) << 1 | u8::from(modes.window) << 2
}

/// `text` and what to do about it.
fn words(text: &str, next: NextStep) -> String {
    let step = match next {
        NextStep::None => return text.to_owned(),
        NextStep::RetryLater => "retry later",
        NextStep::AskOwner => "ask the person who owns the space",
        NextStep::UseOwnerDevice => "use a device that holds the owner's key",
        NextStep::FixLocal => "fix this device",
        NextStep::FixName => "fix the name",
        NextStep::FixRequest => "fix the request",
    };
    format!("{text} (next: {step})")
}

/// What the holder said when it ended a read or a session, with a default for what it left out.
fn end_text(reason: HolderEnd, text: Option<&str>) -> String {
    match text {
        Some(text) if !text.is_empty() => text.to_owned(),
        _ => match reason {
            HolderEnd::Closing => "the holder is closing: reattach and read again",
            HolderEnd::GrantWithdrawn => "the person withdrew this app's right to read the space",
            HolderEnd::TrustMoved => "the device's key no longer stands",
            HolderEnd::WriterDropped => "the writer's app was dropped",
            HolderEnd::SenderGone => "the sender is gone",
            HolderEnd::StandingLost => "the sender no longer stands",
            HolderEnd::KeyRotationEnded => "the key moved on and this reader was not given it",
            HolderEnd::WitnessLied => "the holder ended the channel: its app wrote a frame inside a range the holder had signed",
        }
        .to_owned(),
    }
}

/// How a session the holder ended is told to the `Items`.
fn session_reason(reason: HolderEnd, text: Option<&str>) -> EndReason {
    match reason {
        HolderEnd::SenderGone => EndReason::Closed,
        HolderEnd::Closing => EndReason::Left,
        _ => EndReason::NotMember {
            why: words(&end_text(reason, text), reason.next()),
        },
    }
}

/// What a failed attach says: the host's words, and what to do.
fn attach_failed_text(sender: &Name, id: u64, why: &RingRefused) -> String {
    let step = match why.next() {
        NextStep::AskOwner => "ask the owner of the ring to let this app read it",
        NextStep::FixLocal => "fix this host's ring support, then read again",
        NextStep::FixRequest => "the sender is on another host: the holder carries its frames",
        _ => "read again",
    };
    format!(
        "no frame of {sender}'s channel {id:016x} can reach this app over its ring: the holder \
         named the ring and the attach failed ({why}): {step}"
    )
}

/// The words of an app that has no host to attach a ring with.
const NO_HOST: &str = "this app has no ring host, so it cannot read the rings the holder names \
    for the frames of a sibling app or a remote sender: give the node a host that implements \
    CarrierHost::attach_ring (AttachedNode::attach_ring_host)";

impl Reader {
    pub(crate) fn new() -> Reader {
        Reader {
            state: Mutex::new(State::default()),
            stats: ReadStats::default(),
            evidence: Mutex::new(Bucket::new(
                DelegateLimits::default().evidence,
                tokio::time::Instant::now(),
            )),
        }
    }

    /// How many sessions this app reads now (a test asks).
    #[cfg(test)]
    pub(crate) fn sessions(&self) -> usize {
        self.state.lock().sessions.len()
    }

    /// How many reads tell session `id` (a test asks).
    #[cfg(test)]
    pub(crate) fn told_by(&self, id: u64) -> usize {
        self.state
            .lock()
            .sessions
            .get(&id)
            .map_or(0, |s| s.told_by.lock().len())
    }

    /// The listener of `space` and `modes`: the one the app holds, or a new one opened now (at
    /// the first `get`, before it returns). `None` for no mode.
    pub(crate) fn listen(
        &self,
        shared: &Arc<Shared>,
        space: &Name,
        modes: Modes,
    ) -> Option<Arc<Listener>> {
        let bits = mode_bits(modes);
        if bits == 0 {
            return None;
        }
        let mut state = self.state.lock();
        let key = (space.clone(), bits);
        if let Some(listener) = state.listeners.get(&key).and_then(Weak::upgrade)
            && !listener.is_over()
        {
            return Some(listener);
        }
        let listener = Arc::new_cyclic(|me| Listener {
            me: me.clone(),
            shared: Arc::downgrade(shared),
            space: space.clone(),
            modes,
            req: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            over: AtomicBool::new(false),
        });
        state.listeners.insert(key, Arc::downgrade(&listener));
        state.listeners.retain(|_, l| l.strong_count() > 0);
        drop(state);
        listener.open(shared);
        Some(listener)
    }

    // -- What the holder says --------------------------------------------------------------------

    /// `READ_OPENED`: install the session and attach its ring.
    pub(crate) fn opened(&self, shared: &Arc<Shared>, r: ReadOpened) {
        let Some(listener) = shared.read_listener(r.req) else {
            ReadStats::bump(&self.stats.unknown_read);
            return;
        };
        if listener.is_over() {
            ReadStats::bump(&self.stats.unknown_read);
            return;
        }
        let epoch = shared.conn.load().epoch;
        let ReadOpened {
            req,
            id,
            slot,
            slots,
            sender,
            person,
            mode,
            key,
            key_epoch,
            aead,
            ckpt_ms,
            sender_key,
            ring,
            seq,
            table,
            window,
            frame_max,
            ..
        } = r;
        let terms = Terms {
            aead,
            frame_max: u64::from(frame_max),
            carriers: Vec::new(),
            table,
            ckpt_ms,
            window,
            seq,
            audience: None,
            slots,
            author: None,
        };
        let recv = Arc::new(RecvSession::read(
            id,
            sender.clone(),
            listener.space.clone(),
            mode,
            slot,
            ChannelKey::from_bytes(key.0),
            key_epoch,
            terms,
            sender_key,
            Instant::now(),
        ));
        let session = Arc::new(Session {
            id,
            recv: Arc::clone(&recv),
            told_by: Mutex::new(vec![req]),
            epoch,
            stop: CancellationToken::new(),
            rekeyed: Notify::new(),
            waited: AtomicBool::new(false),
        });
        let mut retired = Vec::new();
        {
            let mut state = self.state.lock();
            match state.sessions.get(&id) {
                // Told again over the same link (another listener's `READ_OPEN`): one session, one
                // ring, told by one more read.
                Some(held) if held.epoch == epoch && held.recv.ended().is_none() => {
                    let mut told = held.told_by.lock();
                    if !told.contains(&req) {
                        told.push(req);
                    }
                    ReadStats::bump(&self.stats.shared);
                    return;
                }
                Some(_) => {}
                None if state.sessions.len() >= SESSIONS_MAX => {
                    drop(state);
                    ReadStats::bump(&self.stats.over_cap);
                    let why = format!(
                        "this app already reads {SESSIONS_MAX} rings, the most it attaches: the \
                         channel {id:016x} of {sender} is not read (drop a `get` that is no \
                         longer needed, or read fewer senders)"
                    );
                    shared
                        .chan
                        .rx()
                        .tell_no_path(&listener.space, mode, id, why);
                    return;
                }
                None => {}
            }
            if shared.chan.sessions().insert(Arc::clone(&recv)).is_err() {
                // The id of another channel: no channel is taken over by a holder's say-so.
                ReadStats::bump(&self.stats.id_held);
                tracing::warn!(
                    channel = format_args!("{id:016x}"),
                    "the holder named a session under the id another channel of this app holds: \
                     refused"
                );
                return;
            }
            state.persons.insert(sender.clone(), person);
            // What the new session replaces: the same id from an older holder, or the same
            // slot's channel the sender began anew.
            state.sessions.retain(|other, held| {
                let same_slot = held.recv.space() == recv.space()
                    && held.recv.sender() == recv.sender()
                    && held.recv.mode() == recv.mode()
                    && held.recv.slot() == recv.slot();
                let gone = *other == id || same_slot;
                if gone {
                    retired.push(Arc::clone(held));
                }
                !gone
            });
            state.sessions.insert(id, Arc::clone(&session));
        }
        for old in &retired {
            old.retire();
            ReadStats::bump(&self.stats.replaced);
        }
        ReadStats::bump(&self.stats.opened);
        // The channel exists before its first frame, so an end of the session is told to the
        // `Items` that read it.
        let host = ReadHost(shared);
        let node = shared.chan.rx_node(&host);
        shared.chan.rx().channel_for(&recv, &node);
        self.ensure_ticking(shared);
        let (weak, shared) = (Arc::downgrade(shared), Arc::clone(shared));
        shared
            .chan
            .tasks()
            .spawn(attach(weak, session, ring, sender));
    }

    /// `READ_REKEY`: the holder gave a session a new key.
    pub(crate) fn rekeyed(&self, r: ReadRekey) {
        let session = self.state.lock().sessions.get(&r.id).cloned();
        let Some(session) = session else {
            ReadStats::bump(&self.stats.unknown_session);
            return;
        };
        if session
            .recv
            .rekey_read(ChannelKey::from_bytes(r.key.0), r.key_epoch, Instant::now())
        {
            ReadStats::bump(&self.stats.rekeyed);
            session.waited.store(false, Ordering::Release);
            session.rekeyed.notify_one();
        }
    }

    /// `READ_END`: a session, or the whole read.
    pub(crate) fn ended(&self, shared: &Shared, e: ReadEnd) {
        match e.id {
            Some(id) => self.session_ended(shared, e.req, id, e.reason, e.text.as_deref()),
            None => {
                let Some(listener) = shared.read_listener(e.req) else {
                    ReadStats::bump(&self.stats.unknown_read);
                    return;
                };
                ReadStats::bump(&self.stats.reads_ended);
                let why = words(&end_text(e.reason, e.text.as_deref()), e.reason.next());
                self.read_over(shared, &listener, e.req, why);
            }
        }
    }

    /// The holder refused a `READ_OPEN`: the read is over, with the refusal's words.
    pub(crate) fn refused(&self, shared: &Shared, listener: &Listener, req: u64, why: &Failure) {
        ReadStats::bump(&self.stats.reads_refused);
        let why = words(&why.text(), why.next());
        self.read_over(shared, listener, req, why);
    }

    /// Session `id` of read `req` ended; it ends here when no other read tells it.
    fn session_ended(
        &self,
        shared: &Shared,
        req: u64,
        id: u64,
        reason: HolderEnd,
        text: Option<&str>,
    ) {
        let session = self.state.lock().sessions.get(&id).cloned();
        let Some(session) = session else {
            ReadStats::bump(&self.stats.unknown_session);
            return;
        };
        {
            let mut told = session.told_by.lock();
            told.retain(|r| *r != req);
            if !told.is_empty() {
                return;
            }
        }
        ReadStats::bump(&self.stats.ended);
        self.end_session(shared, &session, session_reason(reason, text));
    }

    /// End `session` for `why`: told to the `Items` that read it (an author slot that ends while
    /// the sender's others go on is told so), and forgotten.
    fn end_session(&self, shared: &Shared, session: &Arc<Session>, why: EndReason) {
        session.recv.end(why.clone());
        self.forget(shared, session);
        shared
            .chan
            .rx()
            .end_channel(shared.chan.sessions(), session.id, &why);
    }

    /// Stop reading `session`, and forget it where it is still the one held for its id.
    fn forget(&self, shared: &Shared, session: &Arc<Session>) {
        session.retire();
        let mut state = self.state.lock();
        if state
            .sessions
            .get(&session.id)
            .is_some_and(|held| Arc::ptr_eq(held, session))
        {
            state.sessions.remove(&session.id);
            shared.chan.sessions().remove(session.id);
        }
    }

    /// Stop reading `session` and say nothing of it: its reader is gone, or its holder.
    fn drop_session(&self, shared: &Shared, session: &Arc<Session>) {
        self.forget(shared, session);
        shared.chan.rx().release_channel(session.id);
    }

    /// The read `req` of `listener` is over (the holder ended it whole, or refused it): its live
    /// part ends with `why`, and the sessions only it told go silently.
    fn read_over(&self, shared: &Shared, listener: &Listener, req: u64, why: String) {
        listener.finish(shared, req);
        self.released(shared, req);
        shared
            .chan
            .rx()
            .tell_ended(&listener.space, listener.modes, &LiveEnd::NoPath { why });
    }

    /// The read `req` is gone: each session it alone told is dropped, silently.
    fn released(&self, shared: &Shared, req: u64) {
        let gone: Vec<Arc<Session>> = {
            let state = self.state.lock();
            state
                .sessions
                .values()
                .filter(|s| {
                    let mut told = s.told_by.lock();
                    told.retain(|r| *r != req);
                    told.is_empty()
                })
                .cloned()
                .collect()
        };
        for session in gone {
            self.drop_session(shared, &session);
        }
    }

    /// The holder is gone for good (this process holds the node now): every session is dropped
    /// silently and no listener asks again. The `Items` go on from the node's own receiver.
    pub(crate) fn clear(&self, shared: &Shared) {
        let (sessions, listeners): (Vec<Arc<Session>>, Vec<Arc<Listener>>) = {
            let state = self.state.lock();
            (
                state.sessions.values().cloned().collect(),
                state.listeners.values().filter_map(Weak::upgrade).collect(),
            )
        };
        for listener in &listeners {
            listener.over.store(true, Ordering::Release);
        }
        for session in sessions {
            self.drop_session(shared, &session);
        }
    }

    /// The sessions of a holder the listener asked again at link `epoch` are ended unless the new
    /// holder gave them again, after [`RESYNC`].
    fn resync(&self, shared: &Arc<Shared>, epoch: u64) {
        let weak = Arc::downgrade(shared);
        shared.chan.tasks().spawn(async move {
            rt::sleep(RESYNC).await;
            let Some(shared) = weak.upgrade() else {
                return;
            };
            let stale: Vec<Arc<Session>> = shared
                .reader
                .state
                .lock()
                .sessions
                .values()
                .filter(|s| s.epoch < epoch && s.recv.ended().is_none())
                .cloned()
                .collect();
            for session in stale {
                ReadStats::bump(&shared.reader.stats.stale_ended);
                shared
                    .reader
                    .end_session(&shared, &session, EndReason::Lapsed);
            }
        });
    }

    // -- Evidence --------------------------------------------------------------------------------

    /// A frame of a session this app reads is not the sender's: the holder is told (`EVIDENCE`),
    /// which raises the alert and bars the face. Evidence of a channel the app does not read, and
    /// evidence over the holder's rate, is counted and dropped.
    fn send_evidence(&self, shared: &Shared, evidence: ChannelEvidence) {
        let id = evidence.channel;
        if !self.state.lock().sessions.contains_key(&id) {
            ReadStats::bump(&self.stats.evidence_dropped);
            return;
        }
        if self
            .evidence
            .lock()
            .take(tokio::time::Instant::now())
            .is_err()
        {
            ReadStats::bump(&self.stats.evidence_limited);
            return;
        }
        ReadStats::bump(&self.stats.evidence_sent);
        shared.send_control(Record::Evidence(Evidence { id, evidence }));
    }

    // -- The receiver's maintenance --------------------------------------------------------------

    /// Run the receiver's maintenance pass while any session is read.
    fn ensure_ticking(&self, shared: &Arc<Shared>) {
        {
            let mut state = self.state.lock();
            if state.ticking {
                return;
            }
            state.ticking = true;
        }
        let weak = Arc::downgrade(shared);
        shared.chan.tasks().spawn(async move {
            loop {
                rt::sleep(TICK).await;
                let Some(shared) = weak.upgrade() else {
                    return;
                };
                if !shared.reader.tick(&shared) {
                    return;
                }
            }
        });
    }

    /// One pass: held names past 50 ms are dropped, a session whose frames no checkpoint covered
    /// for 3 s ends, a session that ended is forgotten. `false` when no session is left.
    fn tick(&self, shared: &Shared) -> bool {
        let host = ReadHost(shared);
        let node = shared.chan.rx_node(&host);
        shared.chan.rx().sweep(&node, Instant::now());
        let mut state = self.state.lock();
        let ended: Vec<Arc<Session>> = state
            .sessions
            .values()
            .filter(|s| s.recv.ended().is_some())
            .cloned()
            .collect();
        for session in &ended {
            session.retire();
            state.sessions.remove(&session.id);
            shared.chan.sessions().remove(session.id);
        }
        if state.sessions.is_empty() {
            state.ticking = false;
            return false;
        }
        true
    }
}

// -- The listener ------------------------------------------------------------------------------

/// The app's `READ_OPEN` of a space and modes with no sender: the holder pushes a `READ_OPENED`
/// for every session of those modes it holds or learns of. Held by every `Items` that reads them;
/// the last drop sends `READ_CLOSE`.
pub(crate) struct Listener {
    me: Weak<Listener>,
    shared: Weak<Shared>,
    space: Name,
    modes: Modes,
    /// The request id of the `READ_OPEN` now (0: none sent).
    req: AtomicU64,
    /// The link it was sent on (0: none).
    epoch: AtomicU64,
    /// The holder ended or refused it: it is not opened again.
    over: AtomicBool,
}

impl Listener {
    fn is_over(&self) -> bool {
        self.over.load(Ordering::Acquire)
    }

    /// Open the listener on the link the node has now, if it is live and the listener is not open
    /// on it yet. On a link after the first the sinks are fenced first: what they were given came
    /// from the holder before ([`crate::chan::items::Sink::holder_changed`]).
    fn open(&self, shared: &Arc<Shared>) {
        if self.is_over() {
            return;
        }
        let mut table = shared.table.lock();
        if !matches!(table.phase, Phase::Live) || self.epoch.load(Ordering::Acquire) == table.epoch
        {
            return;
        }
        let was = self.req.load(Ordering::Acquire);
        if was != 0 {
            table.map.remove(&was);
        }
        let req = shared.alloc_req();
        table.map.insert(
            req,
            Pending::Read(ReadRoute {
                listener: self.me.clone(),
            }),
        );
        if was != 0 {
            shared
                .chan
                .rx()
                .fence_holder_changed(&self.space, self.modes);
        }
        self.req.store(req, Ordering::Release);
        self.epoch.store(table.epoch, Ordering::Release);
        let epoch = table.epoch;
        ReadStats::bump(&shared.reader.stats.opens);
        shared.send_control(Record::ReadOpen(ReadOpen {
            req,
            space: self.space.clone(),
            sender: None,
            modes: self.modes,
            // The app filters by path and verifies by checkpoint itself: the holder is asked for
            // every session of the modes.
            prefix: Name::root(),
            trust: Trust::Prompt,
            slot: None,
        }));
        drop(table);
        if was != 0 {
            shared.reader.resync(shared, epoch);
        }
    }

    /// The link may have changed since the listener was opened: ask the holder it has now again.
    /// One atomic load while the link stands.
    #[inline(always)]
    pub(crate) fn keep_open(&self, shared: &Arc<Shared>) {
        if self.is_over() || self.epoch.load(Ordering::Acquire) == shared.conn.load().epoch {
            return;
        }
        self.open(shared);
    }

    /// The holder ended or refused the read `req`: it is not asked again.
    fn finish(&self, shared: &Shared, req: u64) {
        self.over.store(true, Ordering::Release);
        shared.unregister(req);
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let req = *self.req.get_mut();
        let epoch = *self.epoch.get_mut();
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        if req != 0 {
            shared.unregister(req);
            // Told to the holder this read was opened at, not to the one that came after.
            if !*self.over.get_mut() && epoch == shared.conn.load().epoch {
                shared.send_control(Record::ReadClose(ReadClose { req }));
            }
            shared.reader.released(&shared, req);
        }
    }
}

/// Where a `REFUSED` of a `READ_OPEN` goes: the listener it was sent for.
pub(crate) struct ReadRoute {
    listener: Weak<Listener>,
}

impl ReadRoute {
    /// The holder refused the `READ_OPEN` under `req`.
    pub(crate) fn refused(&self, shared: &Shared, req: u64, failure: &Failure) {
        if let Some(listener) = self.listener.upgrade() {
            shared.reader.refused(shared, &listener, req, failure);
        }
    }

    /// The listener the route is for.
    pub(crate) fn listener(&self) -> Option<Arc<Listener>> {
        self.listener.upgrade()
    }
}

// -- The ring ----------------------------------------------------------------------------------

/// Attach the ring `ring` names, for `session`, and read it. A host that refuses (or an app that
/// has none) ends the session with its words.
async fn attach(shared: Weak<Shared>, session: Arc<Session>, ring: RingAddress, sender: Name) {
    let Some(strong) = shared.upgrade() else {
        return;
    };
    let id = session.id;
    let attached = match strong.chan.host() {
        None => Err(NO_HOST.to_owned()),
        Some(host) => {
            match rt::timeout(ATTACH_WAIT, host.attach_ring(&ring.name, ring.secret.0)).await {
                Ok(Ok(attached)) => Ok(attached),
                Ok(Err(why)) => Err(attach_failed_text(&sender, id, &why)),
                Err(_elapsed) => Err(attach_failed_text(
                    &sender,
                    id,
                    &RingRefused::Unavailable(format!(
                        "the ring host did not answer within {} s",
                        ATTACH_WAIT.as_secs()
                    )),
                )),
            }
        }
    };
    if session.stop.is_cancelled() {
        // The read ended while the host attached: the reader is dropped, and leaves the ring.
        return;
    }
    match attached {
        Ok(attached) => {
            ReadStats::bump(&strong.reader.stats.attached);
            let reader: Arc<dyn RingReader> = Arc::from(attached.reader);
            let ends = Arc::new(AtomicU8::new(0));
            for stream in [false, true] {
                strong.chan.tasks().spawn(lane(
                    shared.clone(),
                    Arc::clone(&reader),
                    stream,
                    Arc::clone(&session),
                    attached.ingress,
                    Arc::clone(&ends),
                ));
            }
        }
        Err(text) => {
            ReadStats::bump(&strong.reader.stats.attach_failed);
            tracing::warn!(channel = format_args!("{id:016x}"), "{text}");
            let (space, mode) = (session.recv.space().clone(), session.recv.mode());
            strong.reader.drop_session(&strong, &session);
            strong.chan.rx().tell_no_path(&space, mode, id, text);
        }
    }
}

/// One lane of an attached ring, read until the ring ends, the session is gone or it is retired.
/// A frame is handed to the receiver and the next one is taken only once the receiver accepted
/// it: that is the back pressure.
async fn lane(
    shared: Weak<Shared>,
    reader: Arc<dyn RingReader>,
    stream: bool,
    session: Arc<Session>,
    ingress: u64,
    ends: Arc<AtomicU8>,
) {
    loop {
        let item = {
            let read = async {
                if stream {
                    reader.recv_stream().await
                } else {
                    reader.recv_datagram().await
                }
            };
            futures::pin_mut!(read);
            let stopped = session.stop.cancelled();
            futures::pin_mut!(stopped);
            match select(stopped, read).await {
                Either::Left(_) => return,
                Either::Right((item, _)) => item,
            }
        };
        let Some(shared) = shared.upgrade() else {
            return;
        };
        match item {
            RingItem::Frame(frame) => {
                if matches!(
                    deliver(&shared, &session, frame, ingress).await,
                    Delivery::Ended(_)
                ) {
                    return;
                }
            }
            RingItem::Gap { missed, why } => {
                ReadStats::bump(&shared.reader.stats.gaps);
                tracing::debug!(
                    channel = format_args!("{:016x}", session.id),
                    missed,
                    "a ring lane lost frames to this reader: {why}"
                );
                let host = ReadHost(&shared);
                let node = shared.chan.rx_node(&host);
                shared.chan.rx().ring_gap(&node, session.id, stream, missed);
            }
            RingItem::End { clean } => {
                // The lanes end together, but one may be behind the other: frames the other still
                // holds (the tail of a `Reliable` run, the `END`, the checkpoint that lists it)
                // are read to its own end first. The session stays (the holder says `READ_END`
                // when the sender is gone, or gives the session again at a new holder); only the
                // ring is over.
                if ends.fetch_add(1, Ordering::AcqRel) >= 1 {
                    ring_ended(&shared, &session, clean);
                } else {
                    let weak = Arc::downgrade(&shared);
                    let session = Arc::clone(&session);
                    shared.chan.tasks().spawn(async move {
                        rt::sleep(LANE_END_WAIT).await;
                        if let Some(shared) = weak.upgrade() {
                            ring_ended(&shared, &session, clean);
                        }
                    });
                }
                return;
            }
        }
    }
}

/// The ring of `session` ended under its reader.
fn ring_ended(shared: &Shared, session: &Session, clean: bool) {
    ReadStats::bump(&shared.reader.stats.rings_ended);
    tracing::debug!(
        channel = format_args!("{:016x}", session.id),
        clean,
        "a ring ended under its reader"
    );
    session.retire();
}

/// One frame to the receiver. A frame under a key epoch the session does not hold is waited for
/// once ([`REKEY_WAIT`]): the holder's `READ_REKEY` may be on its way.
async fn deliver(
    shared: &Arc<Shared>,
    session: &Arc<Session>,
    frame: Bytes,
    ingress: u64,
) -> Delivery {
    let host = ReadHost(shared);
    let node = shared.chan.rx_node(&host);
    let again = frame.clone();
    let delivery = shared
        .chan
        .rx()
        .deliver_known(&node, &session.recv, frame, ingress)
        .await;
    if delivery != Delivery::Dropped(Dropped::UnknownEpoch) {
        return delivery;
    }
    if session.waited.swap(true, Ordering::AcqRel) {
        return delivery;
    }
    ReadStats::bump(&shared.reader.stats.rekey_waits);
    let _ = rt::timeout(REKEY_WAIT, session.rekeyed.notified()).await;
    shared
        .chan
        .rx()
        .deliver_known(&node, &session.recv, again, ingress)
        .await
}
