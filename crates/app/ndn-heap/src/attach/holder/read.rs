//! R9's reading half at the holder: the sessions an attached app reads (`SHAPES-RING.md` §6.6, §8,
//! `SHAPES-ATTACH.md` §4.4.1, §5.4, §5.5).
//!
//! ```text
//! READ_OPEN ─ judge (grant covers reading, the one function the kept verbs use) ─ member ─ 64 ─
//!             listener or one named sender ─ [hold the space for readers, take the listen]
//!   ├─ a sender on this device (an app's slot, the holder's own slot 0): from the holder's table,
//!   │    no Interest, no signature, no ask rate ─ the author's state (CHAN_STATE, 250 ms) ─ the
//!   │    origin ring ─ READ_OPENED; a new slot is pushed by the channel table's event
//!   └─ a remote sender: the node asks it (the code every receiver runs), judges the answer and
//!        the generation, holds and renews the session; the frames are not the node's (a session-
//!        only receiver, `chan::readers`) ─ a RELAY ring made once for the channel and shared by
//!        its readers ─ READ_OPENED; READ_REKEY on a new key; READ_END when it ends
//! READ_CLOSE ─ the read, its listener, its sessions and its relay-ring references go
//! EVIDENCE   ─ the Alert, the evidence kept, the nearest face barred, for a session this
//!              connection reads; any other is counted and ignored
//! ```
//!
//! **Which queue.** `READ_OPENED`, `READ_REKEY` and `READ_END` go on the **urgent** queue: each is
//! small (a table is at most 4 KiB), a new slot must be told at once, and they are the R9 control
//! records of SHAPES-ATTACH §3.3 (the bulk queue is for items and large replies). A reader that
//! does not read them fills the urgent bound and its link is closed, as for any request it leaves
//! unanswered.
//!
//! **A READ_OPEN that succeeds is not answered**: what answers it is a `READ_OPENED` for each
//! session (none, when the listener has no sender yet). A refusal is a `REFUSED` with the
//! request's id, also after some `READ_OPENED` of a named read were sent: the read is then over.
//!
//! **Fail closed.** A session whose sender key the holder does not know, a slot whose author does
//! not answer its state in time, a relay ring the host cannot make: not told, counted
//! (`reads_unserved`) and logged with the cause; a named read is refused with it.
//!
//! **Lock order** (a failing wedge of `Conn::st` against a read's `told` was the defect; the
//! cases of `lock_tests` hold it). `told` is a leaf for everything but the read's own outbox:
//! under it a path decides what a read is told (the key, the table, the entry) and *posts* the
//! record to the read's outbox, in that order; the guard is dropped, and only then is the record
//! sent (`deliver`: one thread at a time takes the outbox in order and queues each record on the
//! connection, which takes `Conn::st`). So `told` is never held while `st` (or any lock outside
//! this module) is taken, and `st` is never held while `told` is taken (`EVIDENCE` copies the
//! reads out of `st` first). What the node tells this half under its own locks (a re-key under
//! the channel table, an end under the sessions' store) is only queued (`Event`) and told by
//! `pump`, a task of the half, with none of the node's locks held. Order among the rest:
//! `reads` -> `told` -> `outbox`; `touched` -> `told`; `st`, `turn` and the host's locks are
//! never held across a wait for `told`. The channel table's lock may be held while `Conn::st` is
//! taken (its callbacks `Issued::rekeyed` and `receiver_added` queue a notice, which looks at
//! `st.closing`), so **`st` is never held across a call into the node's tables** (the `open`
//! below takes only the leaf locks of the readers' holds under it).

#[cfg(test)]
mod lock_tests;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ndn_foundation_types::Name;
use parking_lot::Mutex;
use zeroize::Zeroizing;

use super::Shared;
use super::conn::{Conn, Flow, InFlight};
use super::delegate::{ChannelEnd, ChannelEvents, ChannelFacts, Issued, Local};
use super::judge::Pass;
use super::stats::Counters;
use crate::EmitError;
use crate::attach::auth::{AppGrant, Right};
use crate::attach::error_map::{AttachReason, EndReason};
use crate::attach::limits::{Bucket, retry_ms};
use crate::attach::wire::{
    Evidence, ReadEnd, ReadOpen, ReadOpened, ReadRekey, Record, Refused, RingAddress, Secret,
};
use crate::chan::aead::Aead;
use crate::chan::carrier::{RelayRingOffered, RingRefused};
use crate::chan::channels::{LIFETIME_DEFAULT, OwnEvents};
use crate::chan::delegate::{Remote, StateFailed, Welcome};
use crate::chan::error::ChanError;
use crate::chan::evidence::EvidenceKind;
use crate::chan::key::ChannelKey;
use crate::chan::readers::{ReadHold, SessionEvents};
use crate::chan::sessions::{EndReason as NodeEnd, RecvSession, SessionWatch};
use crate::chan::verbs::Modes;
use crate::chan::wire::{ChannelMode, RingOwner};
use crate::error::{HeapError, NextStep};
use crate::log::{Alert, Change};
use crate::node::NodeInner;
use crate::wire::ring_name;

/// What the holder keeps of one session a read was told.
enum Told {
    /// Being made: the read is told nothing of it until it is whole, and one that ends meanwhile
    /// removes this and is never told.
    Pending,
    /// A slot of this device (an app's, or the holder's own): the origin ring.
    Local { slot: u16 },
    /// A remote sender's session, held by the node, and the relay ring that carries its frames.
    Remote {
        slot: u16,
        session: Arc<RecvSession>,
        _ring: Arc<RelayRing>,
    },
}

/// A relay ring the host made for a remote channel: shared by every local reader of it, closed
/// when the last lets go.
struct RelayRing {
    name: Name,
    tag: [u8; 8],
    secret: Zeroizing<[u8; 32]>,
    _ring: RelayRingOffered,
    counters: Arc<Counters>,
}

impl Drop for RelayRing {
    fn drop(&mut self) {
        self.counters.sub(&self.counters.relay_rings, 1);
    }
}

/// One `READ_OPEN` of a connection, live until `READ_CLOSE`, a withdrawn grant, the holder's
/// leaving or the loss of the connection.
pub(super) struct Read {
    conn: Weak<Conn>,
    /// The connection's serial: a slot issued to it is never told to this read.
    serial: u64,
    req: u64,
    space: Name,
    modes: Modes,
    /// One sender (a device name), or `None`: every sender of the space.
    sender: Option<Name>,
    slot: Option<u16>,
    /// A named remote read is being opened: its own task serves the sessions it asks for, so an
    /// install event leaves it alone until it is done.
    opening: AtomicBool,
    /// What holds the space for readers (and the interest of announces, for a listener).
    hold: Mutex<Option<ReadHold>>,
    /// What the read was told, by session or slot id. A leaf: nothing else is locked while it is
    /// held but `outbox`, and nothing is sent (see the module docs).
    told: Mutex<HashMap<u64, Told>>,
    /// The records decided under `told`, in the order they were decided, until they are queued
    /// on the connection (`Reading::deliver`).
    outbox: Mutex<VecDeque<Record>>,
    /// Taken, never waited for, by whoever drains `outbox`.
    turn: Mutex<()>,
}

impl Read {
    fn wants(&self, space: &Name, mode: ChannelMode, sender: &Name, slot: u16) -> bool {
        *space == self.space
            && self.modes.contains(mode)
            && self.sender.as_ref().is_none_or(|s| s == sender)
            && self.slot.is_none_or(|k| k == slot)
    }

    fn matches(&self, s: &RecvSession) -> bool {
        self.wants(s.space(), s.mode(), s.sender(), s.slot())
    }

    /// Decide to tell `record`: call with `told` held, so that the order the records are decided
    /// in is the order they are sent in, then drop the guard and `Reading::deliver`.
    fn post(&self, record: Record) {
        self.outbox.lock().push_back(record);
    }

    /// Start telling session `id`: `false` when it is told or being told already.
    fn begin(&self, id: u64) -> bool {
        let mut told = self.told.lock();
        if told.contains_key(&id) {
            return false;
        }
        told.insert(id, Told::Pending);
        true
    }

    /// Give up telling `id` after a failure.
    fn forget(&self, id: u64) {
        let mut told = self.told.lock();
        if matches!(told.get(&id), Some(Told::Pending)) {
            told.remove(&id);
        }
    }
}

/// Why a session or a slot could not be given to a read.
#[derive(Debug)]
enum Unserved {
    /// The host made no relay ring.
    Ring(RingRefused),
    /// The holder has no ring host.
    NoHost,
    /// No Ed25519 key is known for the sender: its checkpoints could not be verified.
    NoKey,
    /// The node's own channel could not be given (no ring from the host, welcome refused).
    Own(String),
    /// The author of the slot did not give its state.
    State(StateFailed),
    /// The read or the connection is over.
    Gone,
}

impl Unserved {
    fn words(&self) -> String {
        match self {
            Unserved::Ring(why) => format!(
                "the holder could not make the ring that carries this channel's frames to its \
                 readers: {why}"
            ),
            Unserved::NoHost => "the holder has no ring host, so it cannot carry a remote \
                sender's frames to an attached app: start the holder with a ring host \
                (NodeHandle::attach_ring_host over a host that implements offer_relay_ring)"
                .into(),
            Unserved::NoKey => "the holder holds no Ed25519 certificate for the sender's device \
                key, so the checkpoints of this channel could not be verified by its readers: \
                ask the sender to enrol its key, then read again"
                .into(),
            Unserved::Own(why) => why.clone(),
            Unserved::State(StateFailed::Silent) => "the app that writes this slot did not give \
                its state within the holder's bound: read again in a moment"
                .into(),
            Unserved::State(StateFailed::Gone) => {
                "the app that writes this slot is gone: there is nothing to read".into()
            }
            Unserved::Gone => "the read is over".into(),
        }
    }

    /// The refusal of a named read this cause ended.
    fn refusal(&self, req: u64, space: &Name) -> Refused {
        let words = self.words();
        match self {
            Unserved::Ring(why) => match why.next() {
                NextStep::RetryLater => Refused::attach(
                    req,
                    AttachReason::Busy,
                    NextStep::RetryLater,
                    words,
                    Some(retry_ms(Duration::from_millis(500))),
                ),
                NextStep::AskOwner => Refused::from_heap(
                    req,
                    &HeapError::NotAllowed {
                        space: space.clone(),
                        why: words,
                    },
                ),
                _ => Refused::from_emit(req, &EmitError::Local { reason: words }),
            },
            Unserved::NoHost => Refused::from_emit(req, &EmitError::Local { reason: words }),
            Unserved::NoKey | Unserved::Own(_) => {
                Refused::from_emit(req, &EmitError::Local { reason: words })
            }
            Unserved::State(StateFailed::Silent) => Refused::attach(
                req,
                AttachReason::Busy,
                NextStep::RetryLater,
                words,
                Some(retry_ms(Duration::from_millis(250))),
            ),
            Unserved::State(StateFailed::Gone) | Unserved::Gone => Refused::attach(
                req,
                AttachReason::Closing,
                NextStep::RetryLater,
                words,
                None,
            ),
        }
    }
}

/// A node's refusal of an ask, as the refusal of a `READ_OPEN` of `space`.
fn chan_refusal(req: u64, space: &Name, e: &ChanError) -> Refused {
    let heap = match e.next() {
        NextStep::AskOwner => HeapError::NotAllowed {
            space: space.clone(),
            why: e.to_string(),
        },
        NextStep::RetryLater => HeapError::NotReady {
            name: space.clone(),
            why: e.to_string(),
        },
        NextStep::FixLocal => HeapError::Local {
            reason: e.to_string(),
        },
        _ => HeapError::BadRequest { why: e.to_string() },
    };
    Refused::from_heap(req, &heap)
}

fn modes_of(modes: &Modes) -> Vec<ChannelMode> {
    [
        ChannelMode::Latest,
        ChannelMode::Reliable,
        ChannelMode::Window,
    ]
    .into_iter()
    .filter(|m| modes.contains(*m))
    .collect()
}

/// `slots` as the record holds them: the live slots of the space and mode, the session's own
/// among them (the wire leaves `[slot]` alone out).
fn listed(slots: &[u16], slot: u16) -> Vec<u16> {
    let mut slots: Vec<u16> = slots.to_vec();
    if !slots.contains(&slot) {
        slots.push(slot);
    }
    slots.sort_unstable();
    slots.dedup();
    slots.truncate(crate::chan::wire::SLOTS_MAX);
    if !slots.contains(&slot) {
        slots[0] = slot;
    }
    slots
}

/// The reading half of a dispatcher: its reads, the relay rings, the sessions it holds for them.
pub(crate) struct Reading {
    me: Weak<Reading>,
    shared: Weak<Shared>,
    /// Every live read of every connection, by (connection serial, request id).
    reads: Mutex<HashMap<(u64, u64), Arc<Read>>>,
    /// The relay ring of each remote channel while a read holds it.
    relays: tokio::sync::Mutex<HashMap<u64, Weak<RelayRing>>>,
    /// The sessions some read was told: the ones this half lets go when nobody reads them.
    touched: Mutex<HashSet<u64>>,
    /// The node's install events are taken (once), and `pump` runs.
    watching: AtomicBool,
    /// What the node tells under its own locks, for `pump` to tell the readers.
    events: tokio::sync::mpsc::UnboundedSender<Event>,
    /// The receiving end, until `pump` takes it.
    pump: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<Event>>>,
}

/// What the node tells this half with its own lock held: queued, and told by [`pump`].
enum Event {
    /// Session or slot `id` was re-keyed.
    Rekey {
        id: u64,
        key: Secret,
        key_epoch: u32,
    },
    /// Session or slot `id` is over.
    End {
        id: u64,
        reason: EndReason,
        text: String,
    },
}

/// Tell the readers what the node queued, in the order it queued it, until the half is gone.
async fn pump(reading: Weak<Reading>, mut events: tokio::sync::mpsc::UnboundedReceiver<Event>) {
    while let Some(event) = events.recv().await {
        let Some(reading) = reading.upgrade() else {
            return;
        };
        match event {
            Event::Rekey { id, key, key_epoch } => reading.rekey_readers(id, &key.0, key_epoch),
            Event::End { id, reason, text } => reading.end_channel(id, reason, &text),
        }
    }
}

/// The watcher this half puts on a session it holds for readers.
struct SessionTell {
    reading: Weak<Reading>,
    id: u64,
}

impl SessionWatch for SessionTell {
    fn rekeyed(&self, key: &ChannelKey, key_epoch: u32) {
        if let Some(reading) = self.reading.upgrade() {
            reading.remote_rekeyed(self.id, key, key_epoch);
        }
    }

    fn ended(&self, why: &NodeEnd) {
        if let Some(reading) = self.reading.upgrade() {
            reading.remote_ended(self.id, why);
        }
    }
}

impl Reading {
    pub(super) fn new(shared: Weak<Shared>) -> Arc<Reading> {
        let (events, pump) = tokio::sync::mpsc::unbounded_channel();
        Arc::new_cyclic(|me| Reading {
            me: me.clone(),
            shared,
            reads: Mutex::new(HashMap::new()),
            relays: tokio::sync::Mutex::new(HashMap::new()),
            touched: Mutex::new(HashSet::new()),
            watching: AtomicBool::new(false),
            events,
            pump: Mutex::new(Some(pump)),
        })
    }

    /// Queue what the node tells under its own lock. Nothing is queued before the first read:
    /// no read has been told anything, so there is no one to tell.
    fn queue(&self, event: Event) {
        if self.watching.load(Ordering::Acquire) {
            let _ = self.events.send(event);
        }
    }

    /// Whether `evidence` a reader sent for session or slot `id` proves itself from the keys the
    /// holder holds: a remote session's key and sender key are the session's; a slot of this
    /// device is the app's (or the node's own) `K` and the device key that signs its
    /// checkpoints. The keys of the epoch in force are all the holder has of a slot (a remote
    /// session also keeps the epoch before for a moment): older evidence proves nothing here.
    fn proves(
        &self,
        node: &NodeInner,
        read: &Read,
        id: u64,
        session: Option<&Arc<RecvSession>>,
        evidence: &crate::chan::evidence::ChannelEvidence,
    ) -> bool {
        if let Some(session) = session {
            let now = crate::rt::Instant::now();
            let signer = session.signer_key();
            return evidence.proven(
                session.terms().aead,
                |low| session.frame_key_epoch(low, now),
                signer.as_ref().and_then(|s| s.key()),
            );
        }
        let from_app = self
            .shared()
            .and_then(|s| s.delegate.as_ref().and_then(|d| d.issued(id)))
            .and_then(|issued| issued.key_now())
            .map(|(key, epoch)| (ChannelKey::from_bytes(*key), epoch));
        let own = || {
            modes_of(&read.modes).into_iter().find_map(|mode| {
                node.chan
                    .channels
                    .own_view(&read.space, mode)
                    .filter(|v| v.id == id)
                    .map(|v| (v.key, v.key_epoch))
            })
        };
        let Some((key, epoch)) = from_app.or_else(own) else {
            return false;
        };
        let frame_key = key.frame_key(id, epoch);
        let signer = node
            .chan_sender_key()
            .and_then(|octets| ndn_security::Ed25519PublicKey::from_bytes(&octets));
        evidence.proven(
            Aead::preferred(),
            |low| (epoch as u8 == low).then(|| (frame_key.clone(), epoch)),
            signer.as_ref(),
        )
    }

    /// Whether `id` is the id of a channel of this device: an app's live one or the node's own.
    fn is_local_id(&self, id: u64) -> bool {
        let app = self
            .shared()
            .and_then(|s| s.delegate.as_ref().and_then(|d| d.issued(id)));
        app.is_some()
            || self
                .node()
                .is_some_and(|node| node.chan.channels.holds_id(id))
    }

    fn me(&self) -> Arc<Reading> {
        self.me
            .upgrade()
            .expect("the reading half lives as long as its dispatcher")
    }

    fn shared(&self) -> Option<Arc<Shared>> {
        self.shared.upgrade()
    }

    fn counters(&self) -> Option<Arc<Counters>> {
        self.shared().map(|s| Arc::clone(&s.counters))
    }

    fn node(&self) -> Option<Arc<NodeInner>> {
        Some(Arc::clone(&self.shared()?.spaces.node().inner))
    }

    /// The reads that want a slot or a session, all connections.
    fn reads_where(&self, wants: impl Fn(&Read) -> bool) -> Vec<Arc<Read>> {
        self.reads
            .lock()
            .values()
            .filter(|r| wants(r))
            .cloned()
            .collect()
    }

    // -- READ_OPEN -------------------------------------------------------------------------------

    /// Take a judged `READ_OPEN`: the member and limit checks and the registration happen here, in
    /// record order, and what needs the network runs on a task of the connection.
    fn open(self: &Arc<Self>, conn: &Arc<Conn>, r: ReadOpen, pass: &Pass, flight: InFlight) {
        let req = r.req;
        let Some(shared) = self.shared() else {
            return;
        };
        let node = Arc::clone(&shared.spaces.node().inner);
        // A follower takes no part in channels: refused as `get` refuses it.
        if node.space_of(&r.space).is_some_and(|s| s.follower) {
            conn.refuse(Refused::from_heap(
                req,
                &crate::chan::items::follower_refusal(&r.space),
            ));
            return;
        }
        if let Err(e) = conn.reach(pass) {
            conn.refuse_heap(req, &e);
            return;
        }
        let limit = shared
            .delegate
            .as_ref()
            .map_or(64, |d| d.limits.reads_per_connection);
        let listener = r.sender.is_none();
        let named_here = r.sender.as_ref().is_some_and(|s| *s == node.device);
        let read = {
            let mut st = conn.st.lock();
            if st.closing {
                return;
            }
            if st.reads.len() >= limit {
                let held = st.reads.len();
                drop(st);
                let c = conn.counters();
                c.add(&c.refused_too_many);
                conn.refuse(Refused::attach(
                    req,
                    AttachReason::TooMany,
                    NextStep::FixRequest,
                    format!(
                        "this connection holds {held} live reads, the most the holder allows \
                         ({limit}, READ_OPENs): READ_CLOSE one, then open this one"
                    ),
                    None,
                ));
                return;
            }
            if listener
                && st
                    .reads
                    .values()
                    .any(|o| o.sender.is_none() && o.space == r.space && o.modes == r.modes)
            {
                drop(st);
                conn.refuse(Refused::from_heap(
                    req,
                    &HeapError::BadRequest {
                        why: format!(
                            "this connection already listens to {} in these modes: one listener \
                             serves every `get` of the app (READ_CLOSE it to listen again)",
                            r.space
                        ),
                    },
                ));
                return;
            }
            let modes = modes_of(&r.modes);
            // A read of this device's own slots needs no session: nothing is held for it.
            let hold = (!named_here).then(|| node.chan_read_hold(&r.space, &modes, listener));
            let read = Arc::new(Read {
                conn: Arc::downgrade(conn),
                serial: conn.serial,
                req,
                space: r.space.clone(),
                modes: r.modes,
                sender: r.sender.clone(),
                slot: r.slot,
                opening: AtomicBool::new(!listener && !named_here),
                hold: Mutex::new(hold),
                told: Mutex::new(HashMap::new()),
                outbox: Mutex::new(VecDeque::new()),
                turn: Mutex::new(()),
            });
            st.reads.insert(req, Arc::clone(&read));
            read
        };
        self.reads
            .lock()
            .insert((conn.serial, req), Arc::clone(&read));
        let c = conn.counters();
        c.add(&c.reads);
        c.add(&c.reads_opened);
        // The node tells the install of every session from now on.
        if !self.watching.swap(true, Ordering::AcqRel) {
            node.chan_watch_sessions(self.me() as Arc<dyn SessionEvents>);
            node.chan
                .channels
                .watch_own(self.me() as Arc<dyn OwnEvents>);
            if let Some(events) = self.pump.lock().take() {
                tokio::spawn(pump(self.me.clone(), events));
            }
        }
        let me = self.me();
        conn.tasks.spawn(async move {
            let _flight = flight;
            me.populate(read).await;
        });
    }

    /// What a new read is given at once: the slots of this device, the sessions the node holds,
    /// and, for a named remote sender, the sessions asked of it.
    async fn populate(self: Arc<Self>, read: Arc<Read>) {
        let Some(node) = self.node() else {
            return;
        };
        let local = read.sender.is_none() || read.sender.as_ref() == Some(&node.device);
        if local {
            for issued in self.local_slots(&read) {
                if let Err(why) = self.serve_local(&read, &issued).await {
                    self.unserved(&read, issued.local().map(|l| l.id), &why);
                }
            }
            for mode in modes_of(&read.modes) {
                if node.chan.channels.own_view(&read.space, mode).is_some()
                    && let Err(why) = self.serve_own(&read, mode).await
                {
                    self.unserved(&read, None, &why);
                }
            }
        }
        if read.sender.as_ref() != Some(&node.device) {
            // The sessions the node holds already: told as they are.
            for session in node.chan.sessions.all() {
                if read.matches(&session) {
                    let id = session.id();
                    if let Err(why) = self.serve_remote(&read, &session).await {
                        if read.sender.is_some() {
                            return self.fail(&read, why);
                        }
                        self.unserved(&read, Some(id), &why);
                    }
                }
            }
            if let Some(sender) = read.sender.clone() {
                if let Err(refused) = self.ask_named(&read, &node, &sender).await {
                    return self.refuse_read(&read, refused);
                }
                read.opening.store(false, Ordering::Release);
                // What installed while the read was opening, and the install events skipped.
                for session in node.chan.sessions.all() {
                    if read.matches(&session)
                        && let Err(why) = self.serve_remote(&read, &session).await
                    {
                        self.unserved(&read, Some(session.id()), &why);
                    }
                }
            }
        }
    }

    /// Ask the named sender for the channel of each mode (the code `ask_channel` runs: the node
    /// judges the answer, the keys and the generation), then for each slot its answer lists, and
    /// tell each session. A mode whose session the node holds already is not asked again.
    async fn ask_named(
        self: &Arc<Self>,
        read: &Arc<Read>,
        node: &Arc<NodeInner>,
        sender: &Name,
    ) -> Result<(), Refused> {
        for mode in modes_of(&read.modes) {
            if self.is_over(read) {
                return Ok(());
            }
            let wanted = |slot: Option<u16>| match slot {
                Some(k) => node.chan.sessions.find_slot(&read.space, sender, mode, k),
                None => node.chan.sessions.find(&read.space, sender, mode),
            };
            let first = match wanted(read.slot).filter(|s| s.ended().is_none()) {
                Some(held) => held,
                None => node
                    .chan_ask_slot(&read.space, sender, mode, read.slot)
                    .await
                    .map_err(|e| chan_refusal(read.req, &read.space, &e))?,
            };
            self.serve_remote(read, &first)
                .await
                .map_err(|why| why.refusal(read.req, &read.space))?;
            if read.slot.is_some() {
                continue;
            }
            // The sender's other slots, one ask each.
            for slot in first.terms().slots {
                if self.is_over(read) {
                    return Ok(());
                }
                let session = match wanted(Some(slot)).filter(|s| s.ended().is_none()) {
                    Some(held) => held,
                    None => match node
                        .chan_ask_slot(&read.space, sender, mode, Some(slot))
                        .await
                    {
                        Ok(session) => session,
                        Err(why) => {
                            tracing::debug!(
                                space = %read.space, %sender, ?mode, slot,
                                "asking a sibling slot for a read failed: {why}"
                            );
                            continue;
                        }
                    },
                };
                self.serve_remote(read, &session)
                    .await
                    .map_err(|why| why.refusal(read.req, &read.space))?;
            }
        }
        Ok(())
    }

    fn is_over(&self, read: &Read) -> bool {
        !self.reads.lock().contains_key(&(read.serial, read.req))
    }

    /// A named read could not be opened: it ends and is refused with the cause.
    fn fail(self: &Arc<Self>, read: &Arc<Read>, why: Unserved) {
        self.refuse_read(read, why.refusal(read.req, &read.space));
    }

    fn refuse_read(self: &Arc<Self>, read: &Arc<Read>, refused: Refused) {
        let live = !self.is_over(read);
        self.finish(read);
        if live && let Some(conn) = read.conn.upgrade() {
            conn.refuse(refused);
        }
    }

    /// A session or slot a read is not given, and why: counted and logged, never silent.
    fn unserved(&self, read: &Read, id: Option<u64>, why: &Unserved) {
        // Counted first.
        if let Some(c) = self.counters() {
            c.add(&c.reads_unserved);
        }
        tracing::warn!(
            space = %read.space, req = read.req, channel = id.map(|id| format!("{id:016x}")),
            "a read was not given a session: {}",
            why.words()
        );
    }

    // -- A remote sender's session -----------------------------------------------------------------

    /// The relay ring of the channel `session` is, made once for all its readers.
    async fn relay_for(
        &self,
        node: &NodeInner,
        session: &RecvSession,
    ) -> Result<Arc<RelayRing>, Unserved> {
        let id = session.id();
        let mut relays = self.relays.lock().await;
        if let Some(ring) = relays.get(&id).and_then(Weak::upgrade) {
            return Ok(ring);
        }
        let host = node.chan_ring_host().ok_or(Unserved::NoHost)?;
        let counters = self.counters().ok_or(Unserved::Gone)?;
        let mut tag = [0u8; 8];
        getrandom::getrandom(&mut tag).expect("the operating system's randomness");
        let name = ring_name(session.sender(), id, &tag);
        let frame_max = usize::try_from(session.terms().frame_max).unwrap_or(usize::MAX);
        let wait = self
            .shared()
            .and_then(|s| s.delegate.as_ref().map(|d| d.limits.ring_wait))
            .unwrap_or(Duration::from_secs(2));
        let offered =
            match tokio::time::timeout(wait, host.offer_relay_ring(&name, id, frame_max)).await {
                Ok(answer) => answer.map_err(Unserved::Ring)?,
                Err(_elapsed) => {
                    return Err(Unserved::Ring(RingRefused::Unavailable(format!(
                        "the ring host did not answer within {} ms: the holder's host is stuck; \
                     restart it",
                        wait.as_millis()
                    ))));
                }
            };
        counters.add(&counters.relay_rings);
        let ring = Arc::new(RelayRing {
            name,
            tag,
            secret: Zeroizing::new(offered.secret),
            _ring: offered,
            counters,
        });
        relays.retain(|_, w| w.strong_count() > 0);
        relays.insert(id, Arc::downgrade(&ring));
        Ok(ring)
    }

    /// Tell `read` of `session`, once: the relay ring, the watch on the session, then one
    /// `READ_OPENED`.
    async fn serve_remote(
        self: &Arc<Self>,
        read: &Arc<Read>,
        session: &Arc<RecvSession>,
    ) -> Result<(), Unserved> {
        if session.ended().is_some() || !read.matches(session) || self.is_over(read) {
            return Ok(());
        }
        let id = session.id();
        // A remote sender chooses its channel id: one that is the id of a channel of this device
        // would make `told` and `touched` (keyed by id) say one session of two. It is not told.
        if self.is_local_id(id) {
            tracing::warn!(
                channel = format_args!("{id:016x}"),
                "a remote sender's session has the id of a channel of this device: not told"
            );
            return Err(Unserved::Own(
                "a remote sender's session has the id of a channel of this device, which a read \
                 cannot tell apart: the sender chose it (2^-64 by chance): ask it to open a new \
                 channel"
                    .into(),
            ));
        }
        if !read.begin(id) {
            return Ok(());
        }
        let told = self.remote_told(read, session).await;
        if told.is_err() {
            read.forget(id);
        }
        told
    }

    async fn remote_told(
        self: &Arc<Self>,
        read: &Arc<Read>,
        session: &Arc<RecvSession>,
    ) -> Result<(), Unserved> {
        let id = session.id();
        let node = self.node().ok_or(Unserved::Gone)?;
        // The node holds the session for this read from here, so a read that fails below lets
        // it go (`release_unread`).
        self.touched.lock().insert(id);
        let ring = self.relay_for(&node, session).await?;
        // Before the key is read: a re-key from here on is told. A session that has ended says so
        // now, and the read is never told of it.
        session.watch(Arc::new(SessionTell {
            reading: self.me.clone(),
            id,
        }));
        if read.conn.upgrade().is_none() {
            return Err(Unserved::Gone);
        }
        let person = node.person_of(session.sender());
        // The key, the decision to tell and the record's place in the read's outbox are one step
        // under the read's lock: a re-key told by the pump waits for it and follows the
        // `READ_OPENED` it changes. The record is sent after the guard is dropped.
        let mut told = read.told.lock();
        if !matches!(told.get(&id), Some(Told::Pending)) {
            return Ok(());
        }
        let Some((key, key_epoch)) = session.current_key() else {
            told.remove(&id);
            return Ok(());
        };
        let sender_key = session.signer_public().ok_or(Unserved::NoKey)?;
        let terms = session.terms();
        let opened = ReadOpened {
            req: read.req,
            id,
            slot: session.slot(),
            slots: listed(&terms.slots, session.slot()),
            sender: session.sender().clone(),
            person,
            mode: session.mode(),
            key: Secret(*key.expose()),
            key_epoch,
            aead: terms.aead,
            ckpt_ms: terms.ckpt_ms,
            sender_key,
            ring: RingAddress {
                name: ring.name.clone(),
                secret: Secret(*ring.secret),
                owner: RingOwner::Relay,
                tag: ring.tag,
            },
            seq: terms.seq,
            table: terms.table,
            window: terms.window,
            frame_max: u32::try_from(terms.frame_max).unwrap_or(u32::MAX),
            lifetime: session.info().lifetime.as_secs().clamp(60, 86_400),
        };
        told.insert(
            id,
            Told::Remote {
                slot: session.slot(),
                session: Arc::clone(session),
                _ring: ring,
            },
        );
        read.post(Record::ReadOpened(opened));
        drop(told);
        self.deliver(read);
        Ok(())
    }

    /// A session a read holds ended: the readers of it are told, once, and let go of it.
    fn remote_ended(&self, id: u64, why: &NodeEnd) {
        let (reason, text) = match why {
            NodeEnd::NotMember { why } => (EndReason::StandingLost, why.clone()),
            NodeEnd::BadCheckpoint { why } | NodeEnd::Unverifiable { why } => {
                (EndReason::StandingLost, why.clone())
            }
            NodeEnd::Replaced => (
                EndReason::SenderGone,
                "the sender began a new channel for this slot: a new session follows".into(),
            ),
            NodeEnd::Lapsed => (
                EndReason::SenderGone,
                "the sender did not answer the renewal of this session: it is gone or \
                 unreachable; read again when it is back"
                    .into(),
            ),
            NodeEnd::Closed => (
                EndReason::SenderGone,
                "the sender ended this channel".into(),
            ),
            NodeEnd::Left => (
                EndReason::Closing,
                "the holder left the space, or is stopping".into(),
            ),
        };
        self.queue(Event::End { id, reason, text });
    }

    /// Called by the session under its own lock: queued.
    fn remote_rekeyed(&self, id: u64, key: &ChannelKey, key_epoch: u32) {
        self.queue(Event::Rekey {
            id,
            key: Secret(*key.expose()),
            key_epoch,
        });
    }

    // -- A slot of this device -------------------------------------------------------------------

    /// The live slots of apps that `read` is to be told: the ones issued to another connection.
    fn local_slots(&self, read: &Read) -> Vec<Arc<Issued>> {
        let Some(shared) = self.shared() else {
            return Vec::new();
        };
        let Some(delegate) = shared.delegate.as_ref() else {
            return Vec::new();
        };
        let device = shared.spaces.node().inner.device.clone();
        delegate
            .all()
            .into_iter()
            .filter(|i| {
                i.local().is_some_and(|l| {
                    l.serial != read.serial && read.wants(&l.space, l.mode, &device, l.slot)
                })
            })
            .collect()
    }

    /// Tell `read` of an app's slot, once: the author's state (within its bound), the author told
    /// to welcome a reader, then one `READ_OPENED` with the origin ring.
    async fn serve_local(
        self: &Arc<Self>,
        read: &Arc<Read>,
        issued: &Arc<Issued>,
    ) -> Result<(), Unserved> {
        let Some(local) = issued.local() else {
            return Ok(());
        };
        let node = self.node().ok_or(Unserved::Gone)?;
        if local.serial == read.serial
            || !read.wants(&local.space, local.mode, &node.device, local.slot)
            || self.is_over(read)
        {
            return Ok(());
        }
        if !read.begin(local.id) {
            return Ok(());
        }
        let told = self.local_told(read, issued, &local, &node).await;
        if told.is_err() {
            read.forget(local.id);
        }
        told
    }

    async fn local_told(
        self: &Arc<Self>,
        read: &Arc<Read>,
        issued: &Arc<Issued>,
        local: &Local,
        node: &Arc<NodeInner>,
    ) -> Result<(), Unserved> {
        // The author is asked for its state (the holder's `CHAN_STATE_ASK`, 250 ms).
        let state = issued.state().await.map_err(Unserved::State)?;
        // The state is the author's: its sequence, names and window.
        let sender_key = node.chan_sender_key().ok_or(Unserved::NoKey)?;
        if read.conn.upgrade().is_none() {
            return Err(Unserved::Gone);
        }
        let person = node.person_of(&node.device);
        // The author queues the welcome the reader's attach will bring (HELLO, binds, standing
        // values, a window's replay), as it does for a receiver the holder admitted.
        issued.receiver_added(Welcome::Fresh);
        let slots: Vec<u16> = node
            .chan
            .channels
            .modes(&local.space)
            .into_iter()
            .find(|(mode, _)| *mode == local.mode)
            .map(|(_, slots)| slots)
            .unwrap_or_default();
        // The key, the decision to tell and the record's place in the outbox: one step.
        let mut told = read.told.lock();
        if !matches!(told.get(&local.id), Some(Told::Pending)) {
            return Ok(());
        }
        let Some((key, key_epoch)) = issued.key_now() else {
            told.remove(&local.id);
            return Ok(());
        };
        let opened = ReadOpened {
            req: read.req,
            id: local.id,
            slot: local.slot,
            slots: listed(&slots, local.slot),
            sender: node.device.clone(),
            person,
            mode: local.mode,
            key: Secret(*key),
            key_epoch,
            aead: Aead::preferred(),
            ckpt_ms: local.ckpt_ms,
            sender_key,
            ring: RingAddress {
                name: local.ring.clone(),
                secret: Secret(*local.ring_secret),
                owner: RingOwner::Origin,
                tag: [0; 8],
            },
            seq: state.seq,
            table: state.table,
            window: state.window.filter(|_| local.mode == ChannelMode::Window),
            frame_max: u32::try_from(local.frame_max).unwrap_or(u32::MAX),
            lifetime: LIFETIME_DEFAULT.clamp(60, 86_400),
        };
        // The record is whole before the read is told it.
        told.insert(local.id, Told::Local { slot: local.slot });
        read.post(Record::ReadOpened(opened));
        drop(told);
        self.deliver(read);
        Ok(())
    }

    /// A slot's key moved: the readers of it are told `READ_REKEY`. Called under the channel
    /// table's lock: queued, and told by the pump.
    pub(super) fn local_rekeyed(&self, id: u64, key: &ChannelKey, key_epoch: u32) {
        self.queue(Event::Rekey {
            id,
            key: Secret(*key.expose()),
            key_epoch,
        });
    }

    /// Tell every read that was told `id` its new key. Called with no lock of the node held.
    fn rekey_readers(&self, id: u64, key: &[u8; 32], key_epoch: u32) {
        for read in self.reads_where(|_| true) {
            {
                let told = read.told.lock();
                if !matches!(
                    told.get(&id),
                    Some(Told::Local { .. } | Told::Remote { .. })
                ) {
                    continue;
                }
                read.post(Record::ReadRekey(ReadRekey {
                    id,
                    key: Secret(*key),
                    key_epoch,
                }));
            }
            self.deliver(&read);
        }
    }

    // -- The node's own channel (author slot 0) --------------------------------------------------

    /// Tell `read` of the node's own channel of `mode`, once: from the channel table, with the
    /// origin ring and what a session would say (`chan_own_slot`).
    async fn serve_own(
        self: &Arc<Self>,
        read: &Arc<Read>,
        mode: ChannelMode,
    ) -> Result<(), Unserved> {
        let node = self.node().ok_or(Unserved::Gone)?;
        if !read.wants(&read.space, mode, &node.device, 0) || self.is_over(read) {
            return Ok(());
        }
        let Some(view) = node.chan.channels.own_view(&read.space, mode) else {
            return Ok(());
        };
        let id = view.id;
        if !read.begin(id) {
            return Ok(());
        }
        let told = self.own_told(read, &node, mode).await;
        if told.is_err() {
            read.forget(id);
        }
        told
    }

    async fn own_told(
        self: &Arc<Self>,
        read: &Arc<Read>,
        node: &Arc<NodeInner>,
        mode: ChannelMode,
    ) -> Result<(), Unserved> {
        let space = &read.space;
        let Some(own) = node
            .chan_own_slot(space, mode)
            .await
            .map_err(Unserved::Own)?
        else {
            return Ok(());
        };
        let sender_key = node.chan_sender_key().ok_or(Unserved::NoKey)?;
        if read.conn.upgrade().is_none() {
            return Err(Unserved::Gone);
        }
        // The key as it is now; a re-key after this is told below.
        let Some(view) = node
            .chan
            .channels
            .own_view(space, mode)
            .filter(|v| v.id == own.id)
        else {
            read.forget(own.id);
            return Ok(());
        };
        let terms = own.terms;
        let opened = ReadOpened {
            req: read.req,
            id: own.id,
            slot: 0,
            slots: listed(&own.slots, 0),
            sender: node.device.clone(),
            person: node.person_of(&node.device),
            mode,
            key: Secret(*view.key.expose()),
            key_epoch: view.key_epoch,
            aead: Aead::preferred(),
            ckpt_ms: terms.ckpt_ms,
            sender_key,
            ring: RingAddress {
                name: own.ring.clone(),
                secret: Secret(*own.ring_secret),
                owner: RingOwner::Origin,
                tag: [0; 8],
            },
            seq: terms.seq,
            table: terms.table,
            window: terms.window.filter(|_| mode == ChannelMode::Window),
            frame_max: u32::try_from(terms.frame_max).unwrap_or(u32::MAX),
            lifetime: LIFETIME_DEFAULT.clamp(60, 86_400),
        };
        {
            let mut told = read.told.lock();
            if !matches!(told.get(&own.id), Some(Told::Pending)) {
                return Ok(());
            }
            told.insert(own.id, Told::Local { slot: 0 });
            read.post(Record::ReadOpened(opened));
        }
        self.deliver(read);
        // A re-key between the key read above and the entry (the table's event found no entry).
        if let Some(now) = node.chan.channels.own_view(space, mode)
            && now.id == own.id
            && now.key_epoch != view.key_epoch
        {
            self.rekey_readers(own.id, now.key.expose(), now.key_epoch);
        }
        Ok(())
    }

    // -- Ends ------------------------------------------------------------------------------------

    /// Session or slot `id` is over: every read that was told it is told `READ_END`, once. A read
    /// that was still being told it is never told.
    fn end_channel(&self, id: u64, reason: EndReason, text: &str) {
        for read in self.reads_where(|_| true) {
            let removed;
            {
                let mut told = read.told.lock();
                removed = told.remove(&id);
                let slot = match &removed {
                    Some(Told::Local { slot }) | Some(Told::Remote { slot, .. }) => *slot,
                    Some(Told::Pending) | None => continue,
                };
                read.post(Record::ReadEnd(ReadEnd {
                    req: read.req,
                    id: Some(id),
                    slot: Some(slot),
                    reason,
                    text: Some(text.to_owned()),
                }));
            }
            // (the session and the ring it held are let go with no lock held)
            drop(removed);
            self.deliver(&read);
        }
    }

    /// Queue what `read`'s outbox holds on its connection, in the order it was posted, with no
    /// lock of the read held. One thread drains at a time; a thread that finds another draining
    /// leaves its record to it (the drainer looks again after it lets go of its turn), so no one
    /// waits for a turn, and a record is queued once, in order.
    fn deliver(&self, read: &Read) {
        loop {
            let Some(turn) = read.turn.try_lock() else {
                return;
            };
            loop {
                let next = read.outbox.lock().pop_front();
                let Some(mut record) = next else {
                    break;
                };
                // A session the codec refuses to tell (a field out of its bounds) would be
                // marked told and never sent: the reader is told `READ_END` for it instead.
                if let Record::ReadOpened(opened) = &record
                    && let Err(why) = record.encode()
                {
                    let (id, slot) = (opened.id, opened.slot);
                    let gone = read.told.lock().remove(&id);
                    drop(gone);
                    if let Some(c) = self.counters() {
                        c.add(&c.reads_unserved);
                    }
                    tracing::warn!(
                        space = %read.space, channel = format_args!("{id:016x}"),
                        "a session cannot be told to a reader: {why}"
                    );
                    record = Record::ReadEnd(ReadEnd {
                        req: read.req,
                        id: Some(id),
                        slot: Some(slot),
                        reason: EndReason::SenderGone,
                        text: Some(format!(
                            "the session of this sender cannot be told to an app ({why}): the \
                             sender's terms are out of the attach protocol's bounds"
                        )),
                    });
                }
                if let Some(conn) = read.conn.upgrade() {
                    self.sent(&conn, record);
                }
            }
            drop(turn);
            if read.outbox.lock().is_empty() {
                return;
            }
        }
    }

    /// Queue `record` for the app (urgent: see the module docs) and count it.
    fn sent(&self, conn: &Conn, record: Record) {
        if let Some(c) = self.counters() {
            match &record {
                Record::ReadOpened(_) => c.add(&c.read_opened_sent),
                Record::ReadEnd(_) => c.add(&c.read_end_sent),
                Record::ReadRekey(_) => c.add(&c.read_rekeys_sent),
                _ => {}
            }
        }
        conn.notify(record);
    }

    /// The whole read ends and the app is told (`READ_END` with no channel), then it is released.
    /// What the read holds is emptied in the step that posts the end, so a record being made for
    /// it is not told after.
    fn end_read(&self, read: &Arc<Read>, reason: EndReason, text: String) {
        if self.is_over(read) {
            return;
        }
        let held;
        {
            let mut told = read.told.lock();
            held = std::mem::take(&mut *told);
            read.post(Record::ReadEnd(ReadEnd {
                req: read.req,
                id: None,
                slot: None,
                reason,
                text: Some(text),
            }));
        }
        drop(held);
        self.deliver(read);
        self.me().finish(read);
    }

    /// The read is released: out of the tables, its hold and its sessions' references gone, the
    /// relay rings it alone held closed, and the sessions nobody reads any more let go.
    fn finish(self: &Arc<Self>, read: &Arc<Read>) {
        let was = self.reads.lock().remove(&(read.serial, read.req)).is_some();
        if let Some(conn) = read.conn.upgrade() {
            conn.st.lock().reads.remove(&read.req);
        }
        if !was {
            return;
        }
        if let Some(c) = self.counters() {
            c.sub(&c.reads, 1);
        }
        let told = std::mem::take(&mut *read.told.lock());
        drop(told);
        drop(read.hold.lock().take());
        self.release_unread();
    }

    /// Let go the sessions this half took that no read tells now and nothing else wants kept
    /// (an `Items` of the node, or the hold of another read).
    fn release_unread(&self) {
        let Some(node) = self.node() else {
            return;
        };
        let told_now: HashSet<u64> = self
            .reads_where(|_| true)
            .iter()
            .flat_map(|r| r.told.lock().keys().copied().collect::<Vec<_>>())
            .collect();
        let mut touched = self.touched.lock();
        touched.retain(|id| {
            if told_now.contains(id) {
                return true;
            }
            if let Some(session) = node.chan.sessions.get(*id) {
                node.chan_release_read(&session);
            }
            false
        });
    }

    /// The connection is over: its reads are released with nothing told.
    pub(super) fn teardown(self: &Arc<Self>, conn: &Conn) {
        let reads: Vec<Arc<Read>> = conn.st.lock().reads.drain().map(|(_, r)| r).collect();
        for read in reads {
            self.finish(&read);
        }
    }

    /// The holder is leaving: every read ends with `Closing`.
    pub(super) fn leaving(self: &Arc<Self>) {
        for read in self.reads_where(|_| true) {
            self.end_read(
                &read,
                EndReason::Closing,
                "the holder is leaving: its reads end; reattach and read again at the holder that \
                 takes over"
                    .into(),
            );
        }
    }
}

// -- What the holder's other halves tell this one ----------------------------------------------------

/// The node's own channels (slot 0) open, re-key and end: the readers of them are told. Called
/// under the channel table's lock, so each only queues.
impl OwnEvents for Reading {
    fn opened(&self, space: &Name, mode: ChannelMode) {
        let Some(node) = self.node() else {
            return;
        };
        for read in self.reads_where(|r| r.wants(space, mode, &node.device, 0)) {
            let me = self.me();
            let Some(conn) = read.conn.upgrade() else {
                continue;
            };
            conn.tasks.spawn(async move {
                if let Err(why) = me.serve_own(&read, mode).await {
                    me.unserved(&read, None, &why);
                }
            });
        }
    }

    fn rekeyed(&self, id: u64, key: &ChannelKey, key_epoch: u32) {
        self.queue(Event::Rekey {
            id,
            key: Secret(*key.expose()),
            key_epoch,
        });
    }

    fn closed(&self, id: u64) {
        self.queue(Event::End {
            id,
            reason: EndReason::SenderGone,
            text: "the holder's own channel ended (it was closed, it lapsed idle, or the holder \
                   stopped writing the space)"
                .into(),
        });
    }
}

impl ChannelEvents for Reading {
    /// An app's slot opened: every read that wants it, but its author's own, is told at once.
    fn opened(&self, facts: &ChannelFacts) {
        // (the app's own slot is filtered by serial in `serve_local`)
        let Some(node) = self.node() else {
            return;
        };
        let reads =
            self.reads_where(|r| r.wants(&facts.space, facts.mode, &node.device, facts.slot));
        for read in reads {
            let (me, id) = (self.me(), facts.id);
            let Some(conn) = read.conn.upgrade() else {
                continue;
            };
            // spawned on the reader's connection, so its loss cancels it
            conn.tasks.spawn(async move {
                let Some(issued) = me
                    .shared()
                    .and_then(|s| s.delegate.as_ref().and_then(|d| d.issued(id)))
                else {
                    return;
                };
                if let Err(why) = me.serve_local(&read, &issued).await {
                    me.unserved(&read, Some(id), &why);
                }
            });
        }
    }

    fn ended(&self, facts: &ChannelFacts, how: ChannelEnd) {
        let (reason, text) = match how {
            ChannelEnd::Closed => (
                EndReason::SenderGone,
                "the app that wrote this slot closed its channel".to_owned(),
            ),
            ChannelEnd::LinkLost => (
                EndReason::SenderGone,
                "the app that wrote this slot is gone (its connection to the holder was lost)"
                    .to_owned(),
            ),
            ChannelEnd::Holder(EndReason::Closing) => (
                EndReason::Closing,
                "the holder is leaving: its channels end".to_owned(),
            ),
            ChannelEnd::Holder(EndReason::TrustMoved) => (
                EndReason::TrustMoved,
                "this device's key no longer stands (revoked or suspected): ask the owner of the \
                 person's trust"
                    .to_owned(),
            ),
            ChannelEnd::Holder(EndReason::WitnessLied) => (
                EndReason::StandingLost,
                "the holder ended the channel of the app that wrote this slot: the app wrote a \
                 frame inside a range the holder had signed, so what it sent after is not \
                 vouched for"
                    .to_owned(),
            ),
            ChannelEnd::Holder(_) => (
                EndReason::StandingLost,
                "the sender no longer stands: the person withdrew the app that wrote this slot, \
                 or the space no longer lists this device as a writer"
                    .to_owned(),
            ),
        };
        self.end_channel(facts.id, reason, &text);
    }
}

impl SessionEvents for Reading {
    /// The node installed a session: every read that wants it is told, on a task of its own.
    fn installed(&self, session: &Arc<RecvSession>) {
        let reads = self.reads_where(|r| {
            !r.opening.load(Ordering::Acquire)
                && r.wants(
                    session.space(),
                    session.mode(),
                    session.sender(),
                    session.slot(),
                )
        });
        for read in reads {
            let (me, session) = (self.me(), Arc::clone(session));
            let Some(conn) = read.conn.upgrade() else {
                continue;
            };
            conn.tasks.spawn(async move {
                if let Err(why) = me.serve_remote(&read, &session).await {
                    me.unserved(&read, Some(session.id()), &why);
                }
            });
        }
    }
}

// -- The connection's side -------------------------------------------------------------------------

impl Conn {
    fn reading(&self) -> Option<&Arc<Reading>> {
        self.shared.reading.as_ref()
    }

    /// A judged `READ_OPEN` of a dispatcher that serves reads.
    pub(super) fn read_open(self: &Arc<Conn>, r: ReadOpen, pass: &Pass) -> Flow {
        let Some(reading) = self.reading() else {
            return Flow::Go;
        };
        let flight = match self.admit(r.req) {
            Ok(flight) => flight,
            Err(flow) => return flow,
        };
        reading.open(self, r, pass, flight);
        Flow::Go
    }

    /// `READ_CLOSE`: the read ends; nothing is told (a close of a read this connection does not
    /// hold may cross the end the holder made, and is ignored).
    pub(super) fn read_close(&self, req: u64) {
        let Some(reading) = self.reading() else {
            return;
        };
        let read = self.st.lock().reads.get(&req).cloned();
        if let Some(read) = read {
            reading.finish(&read);
        }
    }

    /// `EVIDENCE`: a reader says a frame it read was not the sender's. Taken only for a session
    /// this connection reads, and only when it names that session and its sender; the holder then
    /// raises the alert (with the slot), keeps the evidence and, for a remote sender, has the host
    /// bar the face the channel's frames come over. Anything else is counted and ignored.
    pub(super) fn evidence(self: &Arc<Conn>, e: Evidence) {
        let Some(reading) = self.reading() else {
            return;
        };
        let c = self.counters();
        let node = Arc::clone(&self.shared.spaces.node().inner);
        // The session this connection reads for `id`, whichever of its reads told it.
        // The reads are copied out of `st` first: `told` is never waited for with `st` held.
        let reads: Vec<Arc<Read>> = self.st.lock().reads.values().cloned().collect();
        let known = reads.iter().find_map(|r| match r.told.lock().get(&e.id) {
            Some(Told::Local { slot }) => Some((Arc::clone(r), *slot, None)),
            Some(Told::Remote { slot, session, .. }) => {
                Some((Arc::clone(r), *slot, Some(Arc::clone(session))))
            }
            _ => None,
        });
        let agrees = known.as_ref().is_some_and(|(_, _, session)| {
            e.evidence.channel == e.id
                && match session {
                    Some(session) => e.evidence.sender == *session.sender(),
                    None => e.evidence.sender == node.device,
                }
        });
        let Some((read, slot, remote)) = known.filter(|_| agrees) else {
            c.add(&c.evidence_ignored);
            return;
        };
        let spent = self.st.lock().evidence.take(tokio::time::Instant::now());
        if spent.is_err() {
            c.add(&c.evidence_ignored);
            return;
        }
        let ev = e.evidence;
        // Believed only when it proves itself from the keys the holder holds (a reader holds
        // the channel key and says what it likes): else dropped and counted, no alert, no bar.
        if !reading.proves(&node, &read, e.id, remote.as_ref(), &ev) {
            c.add(&c.evidence_unproven);
            tracing::debug!(
                channel = format_args!("{:016x}", e.id),
                "evidence a reader sent proves nothing from the keys the holder holds: dropped"
            );
            return;
        }
        let alert = match ev.kind {
            EvidenceKind::BadCheckpoint => Alert::ChannelCheckpoint {
                writer: ev.sender.clone(),
                channel: e.id,
                slot,
                key_epoch: ev.key_epoch,
                via: ev.ingress,
            },
            EvidenceKind::Mismatch => Alert::ChannelForgery {
                writer: ev.sender.clone(),
                channel: e.id,
                slot,
                key_epoch: ev.key_epoch,
                seq: ev.seq0,
                via: ev.ingress,
            },
            // Two authentic frames at one sequence: kept, and no face is named or barred until
            // a checkpoint says which frame is the sender's (as the node's own receivers).
            EvidenceKind::Conflict => {
                node.chan.evidence.push(ev);
                c.add(&c.evidence_kept);
                return;
            }
        };
        node.chan.evidence.push(ev);
        if let Some(space) = node.space_of(&read.space) {
            space.tell(Change::Alert(alert));
        }
        c.add(&c.evidence_raised);
        // A frame of a remote sender came over a link: that face is barred, by the host. A frame
        // read from an origin ring is the ring owner's (an app of this device): the alert and the
        // evidence are the answer, and no face is barred.
        if remote.is_some() {
            let id = e.id;
            self.tasks.spawn(async move {
                let Some(host) = node.chan_ring_host() else {
                    return;
                };
                if let Err(why) = host.bar_route(id).await {
                    tracing::warn!(
                        channel = format_args!("{id:016x}"),
                        "a reader showed that a frame of this channel was forged, and its face \
                         could NOT be barred: {why}"
                    );
                }
            });
        }
    }

    /// A changed grant (SHAPES-ATTACH §5.5): the reads of a space the grant no longer lets the
    /// app read end whole with `READ_END { GrantWithdrawn }`, in the step that ends the streams,
    /// before `GRANT_CHANGED`. A widened grant sends nothing.
    pub(super) fn reading_grant_moved(&self, new: &AppGrant) {
        let Some(reading) = self.reading() else {
            return;
        };
        let reads: Vec<Arc<Read>> = self.st.lock().reads.values().cloned().collect();
        for read in reads {
            if new
                .right(&read.space)
                .is_some_and(|right| right.allows(Right::Read))
            {
                continue;
            }
            reading.end_read(
                &read,
                EndReason::GrantWithdrawn,
                format!(
                    "the person withdrew {}'s right to read {}, so this read ended: ask the \
                     person to allow it again in the panel",
                    new.app, read.space
                ),
            );
        }
    }

    /// The connection is lost or abandoned: its reads, listeners and relay-ring references are
    /// released (SHAPES-ATTACH §5.4 step 4). The local readers of the apps' channels that died
    /// with it are told by the channel events.
    pub(super) fn reading_teardown(&self) {
        if let Some(reading) = self.reading() {
            reading.teardown(self);
        }
    }

    /// A dispatcher's own bucket of `EVIDENCE` that may raise an alert.
    pub(super) fn evidence_bucket(shared: &Shared, now: tokio::time::Instant) -> Bucket {
        let rate = shared.delegate.as_ref().map_or(
            crate::attach::limits::DelegateLimits::default().evidence,
            |d| d.limits.evidence,
        );
        Bucket::new(rate, now)
    }
}
