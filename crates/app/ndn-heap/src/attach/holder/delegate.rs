//! R9 at the holder: the channels an attached app writes itself (`SHAPES-RING.md` §6,
//! `SHAPES-ATTACH.md` §3.4, §5).
//!
//! One [`Delegate`] belongs to the dispatcher and is shared by its connections: the issuance log,
//! the live channels by id, the apps' counts and signing ceilings. What belongs to one connection
//! is in its [`State`](super::conn::State) (`channels`, `state_asks`) and in the handlers below,
//! which are methods of [`Conn`]. A channel is an [`Issued`]: it is the **capability** the
//! holder gave one connection (the pair of the connection and the channel id), and it is also
//! the channel's sealer in the node's table (`chan::delegate::Remote`), so the node's ask code
//! reaches the app through it.
//!
//! ```text
//! CHAN_OPEN ─ judge (grant, same as PUT) ─ writer gate ─ mode ─ slots ─ per-app cap ─ bind the
//!             app's ring at the host (relay reader) ─ [witness reader] ─ Channels::open_remote
//!             ─ issuance record ─ CHAN_OPENED
//! asks      ─ node.chan_answer ─ Issued::state ─ CHAN_STATE_ASK / CHAN_STATE (250 ms) ─ session
//! CKPT_SIGN ─ 1 owner ─ 2 message and epoch ─ 3 range ─ 4 witness list ─ 5 rate ─ 6 sign, log
//! REKEY, CHAN_END, RECEIVER_ADDED ─ pushed (urgent queue) by the node through `Remote`
//! CHAN_CLOSE, link lost, grant withdrawn, holder leaving ─ Delegate::finish (relay unbound,
//!             slot freed, `K` zeroed)
//! ```
//!
//! **Fail closed.** Every refusal says why and what to do; the holder signs only the 92-octet
//! message of a channel it issued to the asking connection, and nothing else (`heap.md` §10.2).
//! Secrets (`K`, the ring and relay secrets) are never logged: every type that holds one prints
//! `[redacted]`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures::future::BoxFuture;
use hmac::{Hmac, Mac};
use ndn_foundation_types::Name;
use parking_lot::Mutex;
use sha2::Sha256;
use sha2::digest::KeyInit;
use tokio::sync::oneshot;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::conn::{Conn, InFlight};
use super::judge::Pass;
use super::sign::{Ceiling, Claim, Refusal, Signing};
use super::witness::{Shared as Reader, Witness};
use crate::EmitError;
use crate::attach::auth::{AppGrant, KnownBy, Right};
use crate::attach::error_map::{AttachReason, CkptReason, EndReason};
use crate::attach::limits::{Bucket, DelegateLimits, retry_ms};
use crate::attach::wire::{
    ChanEnd, ChanLimits, ChanOpen, ChanOpened, ChanState, ChanStateAsk, CkptRefused, CkptSign,
    CkptSigned, ReceiverAdded, ReceiverWelcome, Record, Refused, Rekey, Secret,
};
use crate::chan::aead::Aead;
use crate::chan::carrier::{CarrierFuture, RelayBound, RingRefused};
use crate::chan::channels::{Cap, random_id};
use crate::chan::checkpoint::{self, Message};
use crate::chan::delegate::{
    EndWhy, OpenFailed, Remote, RemoteState, Sealer, StateFailed, Welcome,
};
use crate::chan::key::ChannelKey;
use crate::chan::ring::HASH_LEN;
use crate::chan::tx::FRAME_CAP;
use crate::chan::wire::ChannelMode;
use crate::error::NextStep;
use crate::host::NodeHandle;

#[cfg(test)]
mod tests;

/// The octets of one item of a witnessed checkpoint's list: the frame's `seq0` and its hash.
const ITEM_LEN: usize = 8 + HASH_LEN;

/// The domain label of the commitment `S_AUTHOR` carries.
const AUTHOR_LABEL: &[u8] = b"ndn-channel/author/1";

type HmacSha256 = Hmac<Sha256>;

// -- What the holder keeps ------------------------------------------------------------------------

/// How an app is known to the holder: the key its grant and its counts are under.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct AppKey(KnownBy, String);

impl AppKey {
    fn of(grant: &AppGrant) -> AppKey {
        AppKey(grant.known_by, grant.app.clone())
    }

    /// The octets the commitment and the log name an app by: how it is known, then its name.
    fn grant_key_id(&self) -> Vec<u8> {
        let mut id = vec![self.0.number()];
        id.extend_from_slice(self.1.as_bytes());
        id
    }
}

/// One entry of the issuance log (SHAPES-RING §6.2): which app a channel was issued to. The log
/// is in memory, kept [`DelegateLimits::issuance_age`] and [`DelegateLimits::issuance_records`]:
/// it answers `S_AUTHOR` ("which of my apps held this channel") and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Issuance {
    /// The channel id.
    pub(crate) id: u64,
    /// The author slot the holder gave it.
    pub(crate) slot: u16,
    /// The app's grant key id: how it is known, then its name.
    pub(crate) app: Vec<u8>,
    /// The space.
    pub(crate) space: Name,
    /// The mode.
    pub(crate) mode: ChannelMode,
    /// The id of the channel key `K`.
    pub(crate) key_id: [u8; 8],
    /// When, in milliseconds of the node's clock.
    pub(crate) at_ms: u64,
}

/// What an app has at the holder over all its connections.
struct AppState {
    channels: AtomicUsize,
    /// The ceiling on its signatures a second.
    ceiling: Mutex<Ceiling>,
    /// What it may still open: each `CHAN_OPEN` takes a token (`DelegateLimits::chan_opens`).
    opens: Mutex<Bucket>,
}

/// A place of an app's, taken at `CHAN_OPEN` and given back when the channel is gone.
struct AppChannel(Arc<AppState>);

impl Drop for AppChannel {
    fn drop(&mut self) {
        self.0.channels.fetch_sub(1, Ordering::AcqRel);
    }
}

/// What a watcher is told of a delegated channel: no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChannelFacts {
    /// The channel id.
    pub(crate) id: u64,
    /// The author slot.
    pub(crate) slot: u16,
    /// The space.
    pub(crate) space: Name,
    /// The mode.
    pub(crate) mode: ChannelMode,
    /// The name of the app's ring.
    pub(crate) ring: Name,
}

/// What the holder gives a local reader of an app's slot out of its own table (no Interest, no
/// signature): the slot's identity and the origin ring's address. The ring secret is the one
/// `CHAN_OPEN` named; it zeroes with this value.
pub(super) struct Local {
    pub(super) id: u64,
    pub(super) slot: u16,
    pub(super) space: Name,
    pub(super) mode: ChannelMode,
    /// The connection the channel was issued to: its own reads are never told it.
    pub(super) serial: u64,
    pub(super) ring: Name,
    pub(super) ring_secret: Zeroizing<[u8; 32]>,
    pub(super) frame_max: u64,
    pub(super) ckpt_ms: u64,
}

/// How a delegated channel ended, as a watcher is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelEnd {
    /// The app closed it (`CHAN_CLOSE`).
    Closed,
    /// The app's connection was lost: no `END` was sealed, and the ring's readers see its end
    /// (`READ_END { SenderGone }` is told by the reading half).
    LinkLost,
    /// The holder ended it, and told the app with this reason.
    Holder(EndReason),
}

/// The seam of the reading half (the local readers of an app's channel, SHAPES-RING §6.6): told
/// when a delegated channel opens, so that a sibling learns a new slot at once, and when one
/// ends, so that its readers are told `READ_END`. Called without a lock of the holder held; it
/// must not wait.
pub(crate) trait ChannelEvents: Send + Sync {
    /// A channel was opened and its `CHAN_OPENED` queued.
    fn opened(&self, channel: &ChannelFacts);
    /// A channel is gone: its key is zeroed and its slot free.
    fn ended(&self, channel: &ChannelFacts, how: ChannelEnd);
}

/// The watchers of a dispatcher, told one after the other.
struct Events(Vec<Arc<dyn ChannelEvents>>);

impl Events {
    fn opened(&self, channel: &ChannelFacts) {
        for watcher in &self.0 {
            watcher.opened(channel);
        }
    }

    fn ended(&self, channel: &ChannelFacts, how: ChannelEnd) {
        for watcher in &self.0 {
            watcher.ended(channel, how);
        }
    }
}

/// Everything the dispatcher keeps for R9, shared by its connections.
pub(crate) struct Delegate {
    pub(super) limits: DelegateLimits,
    issuance: Mutex<VecDeque<(Instant, Issuance)>>,
    apps: Mutex<HashMap<AppKey, Arc<AppState>>>,
    live: Mutex<HashMap<u64, Arc<Issued>>>,
    events: Mutex<Vec<Arc<dyn ChannelEvents>>>,
    /// The key of the author commitments: 32 random octets made with the holder, kept nowhere
    /// else and zeroed when it goes. A receiver holds a commitment and the channel id, and
    /// the app's name is a word of a short list: only a key the receiver lacks keeps it from
    /// hashing the list to find which app wrote the channel (`SHAPES-RING.md` §4.2).
    author_key: Zeroizing<[u8; 32]>,
    /// A test's pause between the node making a channel and the open recording it.
    #[cfg(test)]
    pub(super) recording_gate: Mutex<Option<Arc<RecordingGate>>>,
}

/// The two ends of a pause the open takes before it records a channel it made: it says
/// `reached`, then waits for `go`.
#[cfg(test)]
pub(super) struct RecordingGate {
    pub(super) reached: tokio::sync::Notify,
    pub(super) go: tokio::sync::Notify,
}

impl Delegate {
    pub(super) fn new(limits: DelegateLimits) -> Delegate {
        let mut author_key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *author_key).expect("the operating system's randomness");
        Delegate {
            limits,
            issuance: Mutex::new(VecDeque::new()),
            apps: Mutex::new(HashMap::new()),
            live: Mutex::new(HashMap::new()),
            events: Mutex::new(Vec::new()),
            author_key,
            #[cfg(test)]
            recording_gate: Mutex::new(None),
        }
    }

    /// `S_AUTHOR`: the first 16 octets of `HMAC-SHA256(key, "ndn-channel/author/1" || channel id
    /// || the app's grant key id)`, the key this holder's alone. One app's channels share no
    /// value, another holder gives another value for the same channel id and app, and the
    /// holder recomputes it from an issuance record ([`Self::commitment_of`]).
    pub(super) fn commit(&self, id: u64, app: &[u8]) -> [u8; 16] {
        let mut mac = HmacSha256::new_from_slice(&*self.author_key)
            .expect("HMAC accepts a key of any length");
        mac.update(AUTHOR_LABEL);
        mac.update(&id.to_be_bytes());
        mac.update(app);
        let mut out = [0u8; 16];
        out.copy_from_slice(&mac.finalize().into_bytes()[..16]);
        out
    }

    /// The commitment of the channel an issuance record is of: how the holder answers "which of
    /// my apps held the channel this `S_AUTHOR` is of".
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn commitment_of(&self, record: &Issuance) -> [u8; 16] {
        self.commit(record.id, &record.app)
    }

    /// Be told when channels open and end. Every watcher is told, in the order they were added:
    /// the dispatcher's reading half is the first, then whatever a host adds.
    pub(crate) fn watch(&self, events: Arc<dyn ChannelEvents>) {
        self.events.lock().push(events);
    }

    fn events(&self) -> Option<Events> {
        let watchers = self.events.lock().clone();
        (!watchers.is_empty()).then_some(Events(watchers))
    }

    fn app(&self, key: &AppKey) -> Arc<AppState> {
        let limit = self.limits.sign_ceiling_app;
        let opens = self.limits.chan_opens;
        Arc::clone(self.apps.lock().entry(key.clone()).or_insert_with(|| {
            Arc::new(AppState {
                channels: AtomicUsize::new(0),
                ceiling: Mutex::new(Ceiling::new(limit)),
                opens: Mutex::new(Bucket::slow(opens, Instant::now())),
            })
        }))
    }

    /// Take one of `key`'s opens; `Err` is how long until it has one.
    fn open_allowed(&self, key: &AppKey) -> Result<(), Duration> {
        self.app(key).opens.lock().take(Instant::now())
    }

    /// Take a place of `key`'s; `Err` is how many it holds already.
    fn reserve(&self, key: &AppKey) -> Result<AppChannel, usize> {
        let app = self.app(key);
        let max = self.limits.channels_per_app;
        let taken = app
            .channels
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < max).then_some(held + 1)
            });
        match taken {
            Ok(_) => Ok(AppChannel(app)),
            Err(held) => Err(held),
        }
    }

    /// The channel `id`, if it is live.
    pub(crate) fn issued(&self, id: u64) -> Option<Arc<Issued>> {
        self.live.lock().get(&id).cloned()
    }

    /// Write an issuance record, forgetting what is older than the age or over the count.
    fn record(&self, now: Instant, issuance: Issuance) {
        let mut log = self.issuance.lock();
        while log
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > self.limits.issuance_age)
        {
            log.pop_front();
        }
        while log.len() >= self.limits.issuance_records.max(1) {
            log.pop_front();
        }
        log.push_back((now, issuance));
    }

    /// The issuance record of channel `id`, if it is still kept: which app held it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn who_held(&self, id: u64) -> Option<Issuance> {
        self.issuance
            .lock()
            .iter()
            .rev()
            .find(|(_, record)| record.id == id)
            .map(|(_, record)| record.clone())
    }

    /// The issuance records kept, oldest first.
    #[cfg(test)]
    pub(crate) fn issuance_log(&self) -> Vec<Issuance> {
        self.issuance
            .lock()
            .iter()
            .map(|(_, i)| i.clone())
            .collect()
    }

    /// The channels live now, all connections.
    #[cfg(test)]
    pub(crate) fn live_count(&self) -> usize {
        self.live.lock().len()
    }

    /// Every live channel, whichever connection holds it.
    pub(super) fn all(&self) -> Vec<Arc<Issued>> {
        self.live.lock().values().cloned().collect()
    }
}

/// A delegated channel: what the holder issued one connection, and its sealer for the node.
pub(crate) struct Issued {
    id: u64,
    slot: AtomicU16,
    space: Name,
    mode: ChannelMode,
    /// The connection it was issued to (a serial of the dispatcher), and that connection.
    serial: u64,
    conn: Weak<Conn>,
    app: Arc<AppState>,
    grant_key_id: Vec<u8>,
    ring: Name,
    ring_secret: Zeroizing<[u8; 32]>,
    author: [u8; 16],
    frame_max: u64,
    ckpt_ms: u64,
    /// `K` and its key epoch as the node made them: what a local reader of the slot is given
    /// (`READ_OPENED`), moved at every re-key and dropped when the channel retires.
    key: Mutex<Option<(Zeroizing<[u8; 32]>, u32)>>,
    /// The ring bound at the host's forwarder: dropped, it is unbound.
    relay: Mutex<Option<RelayBound>>,
    /// The holder's reader of the ring, for a witnessed channel.
    witness: Mutex<Option<Witness>>,
    retired: AtomicBool,
    /// Why the node ended the channel itself, with the words told to the app: set before the
    /// channel retires, so that an open that has made the channel and not yet recorded it finds
    /// it over (the end then found no live entry to finish).
    node_ended: Mutex<Option<(EndReason, &'static str)>>,
    /// Requests to sign are served one at a time, in the order they came.
    order: tokio::sync::Mutex<()>,
    outstanding: AtomicUsize,
    signing: Mutex<Signing>,
    state_deadline: Duration,
    _place: AppChannel,
}

impl std::fmt::Debug for Issued {
    /// Never a secret: the ring's is `[redacted]`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("id", &self.id)
            .field("slot", &self.slot())
            .field("space", &self.space)
            .field("mode", &self.mode)
            .field("ring_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl Issued {
    /// The author slot.
    pub(crate) fn slot(&self) -> u16 {
        self.slot.load(Ordering::Acquire)
    }

    fn facts(&self) -> ChannelFacts {
        ChannelFacts {
            id: self.id,
            slot: self.slot(),
            space: self.space.clone(),
            mode: self.mode,
            ring: self.ring.clone(),
        }
    }

    fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// The channel is over: the relay is unbound, the witness reader leaves the ring, `K` is
    /// forgotten, and what still asks it gets `Gone`. Idempotent.
    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        drop(self.relay.lock().take());
        drop(self.witness.lock().take());
        drop(self.key.lock().take());
    }

    /// How the node ended the channel itself, if it did.
    fn node_ended(&self) -> Option<(EndReason, &'static str)> {
        *self.node_ended.lock()
    }

    /// What a local reader of this slot is told, from the holder's own table: `None` for a
    /// channel that is over.
    pub(super) fn local(&self) -> Option<Local> {
        if self.is_retired() {
            return None;
        }
        Some(Local {
            id: self.id,
            slot: self.slot(),
            space: self.space.clone(),
            mode: self.mode,
            serial: self.serial,
            ring: self.ring.clone(),
            ring_secret: Zeroizing::new(*self.ring_secret),
            frame_max: self.frame_max,
            ckpt_ms: self.ckpt_ms,
        })
    }

    /// `K` and the key epoch in force now.
    pub(super) fn key_now(&self) -> Option<(Zeroizing<[u8; 32]>, u32)> {
        self.key.lock().clone()
    }

    fn reader(&self) -> Option<Arc<Reader>> {
        self.witness.lock().as_ref().map(Witness::shared)
    }
}

impl Remote for Issued {
    fn author(&self) -> [u8; 16] {
        self.author
    }

    fn state(&self) -> CarrierFuture<'_, Result<RemoteState, StateFailed>> {
        Box::pin(async move {
            let Some(conn) = self.conn.upgrade() else {
                return Err(StateFailed::Gone);
            };
            if self.is_retired() {
                return Err(StateFailed::Gone);
            }
            let state = conn.ask_state(self.id, self.state_deadline).await?;
            Ok(RemoteState {
                seq: state.seq,
                table: state.table,
                window: state.window,
                frame_max: self.frame_max,
                ckpt_ms: self.ckpt_ms,
            })
        })
    }

    fn receiver_added(&self, welcome: Welcome) {
        let Some(conn) = self.conn.upgrade() else {
            return;
        };
        conn.notify(Record::ReceiverAdded(ReceiverAdded {
            id: self.id,
            welcome: match welcome {
                Welcome::Fresh => ReceiverWelcome::Fresh,
                Welcome::Claim => ReceiverWelcome::Claim,
                Welcome::Since(seq) => ReceiverWelcome::Since(seq),
            },
        }));
    }

    fn rekeyed(&self, key: &ChannelKey, key_epoch: u32) {
        // The cache first: a reader opened from now on is given this key; one opened before is
        // told below (the table calls this under its lock, so the two never interleave).
        if !self.is_retired() {
            *self.key.lock() = Some((Zeroizing::new(*key.expose()), key_epoch));
        }
        let Some(conn) = self.conn.upgrade() else {
            return;
        };
        conn.notify(Record::Rekey(Rekey {
            id: self.id,
            key: Secret(*key.expose()),
            key_epoch,
        }));
        if let Some(reading) = &conn.shared.reading {
            reading.local_rekeyed(self.id, key, key_epoch);
        }
    }

    fn ended(&self, why: EndWhy) {
        let (reason, text) = match why {
            EndWhy::Closing => (
                EndReason::Closing,
                "the holder is closing: its channels end; reattach and open the channel again",
            ),
            EndWhy::TrustMoved => (
                EndReason::TrustMoved,
                "this device's key no longer stands (revoked or suspected), so its channels \
                 ended: ask the owner of the person's trust",
            ),
            EndWhy::WriterDropped => (
                EndReason::WriterDropped,
                "the space's record no longer lists this device as a writer, so the channel \
                 ended: ask the space's owner to add this device's person as a writer",
            ),
        };
        // First, whatever the connection does: an open that made the channel and has not
        // recorded it yet finds it over (`open_delegated`), where `finish_ended` finds nothing.
        *self.node_ended.lock() = Some((reason, text));
        self.retire();
        let Some(conn) = self.conn.upgrade() else {
            return;
        };
        conn.finish_ended(self, reason, text);
    }
}

// -- What a connection waits for ------------------------------------------------------------------

/// A `CHAN_STATE_ASK` the holder made and awaits the answer of.
pub(super) struct StateAsk {
    id: u64,
    tx: oneshot::Sender<ChanState>,
}

/// Refusals, in the words of SHAPES-RING §9 and the next step each says.
fn emit_refusal(req: u64, e: &EmitError) -> Refused {
    if let EmitError::Local { reason } = e {
        tracing::warn!(
            req,
            "a local failure answered to an attached app's CHAN_OPEN: {reason}"
        );
        return Refused::from_emit(
            req,
            &EmitError::Local {
                reason: "the holder failed locally (see the holder's log)".into(),
            },
        );
    }
    Refused::from_emit(req, e)
}

fn ring_refusal(req: u64, space: &Name, why: &RingRefused, doing: &str) -> Refused {
    let words = match why {
        RingRefused::NotHere => format!(
            "the holder's ring host serves no ring of that name, so it could not {doing} it: \
             CHAN_OPEN names the ring the app made on this host, with the secrets it made it \
             with"
        ),
        RingRefused::Refused => format!(
            "the ring's owner does not share the secret CHAN_OPEN named, so the holder could not \
             {doing} it: name the secrets the app made the ring with"
        ),
        other => format!("the holder could not {doing} the app's ring: {other}"),
    };
    match why.next() {
        NextStep::FixRequest => Refused::from_emit(req, &EmitError::FixRequest { why: words }),
        NextStep::AskOwner => Refused::from_emit(
            req,
            &EmitError::NotWriter {
                space: space.clone(),
                why: words,
            },
        ),
        NextStep::RetryLater => Refused::attach(
            req,
            AttachReason::Busy,
            NextStep::RetryLater,
            words,
            Some(retry_ms(Duration::from_millis(500))),
        ),
        _ => Refused::from_emit(req, &EmitError::Local { reason: words }),
    }
}

// -- The handlers ---------------------------------------------------------------------------------

impl Conn {
    /// The dispatcher's R9 state: only called where it is enabled.
    fn delegate(&self) -> &Delegate {
        self.shared
            .delegate
            .as_ref()
            .expect("an R9 record is handled only where R9 is enabled")
    }

    fn node(&self) -> NodeHandle {
        let node = self.shared.spaces.node();
        self.note_node(&node);
        node
    }

    /// A notice for the app (`RECEIVER_ADDED`, `REKEY`, `CHAN_END`): the urgent queue, dropped
    /// when the connection is ending.
    pub(super) fn notify(&self, record: Record) {
        if self.st.lock().closing {
            return;
        }
        self.push_urgent(record, false);
    }

    /// Ask the app for the state of channel `id` and wait for it at most `deadline`: the holder's
    /// `CHAN_STATE_ASK` draws its id from the holder's side of the connection's one namespace of
    /// request ids (the one the `QUESTION`'s tickets draw from).
    pub(super) async fn ask_state(
        &self,
        id: u64,
        deadline: Duration,
    ) -> Result<ChanState, StateFailed> {
        let (tx, rx) = oneshot::channel();
        let req = {
            let mut st = self.st.lock();
            if st.closing {
                return Err(StateFailed::Gone);
            }
            let req = st.next_ticket;
            st.next_ticket += 1;
            st.state_asks.insert(req, StateAsk { id, tx });
            req
        };
        self.push_urgent(Record::ChanStateAsk(ChanStateAsk { req, id }), false);
        match tokio::time::timeout(deadline, rx).await {
            Ok(Ok(state)) => Ok(state),
            // The connection ended and dropped what it awaited.
            Ok(Err(_)) => Err(StateFailed::Gone),
            Err(_elapsed) => {
                // A late answer finds nothing: it is dropped and counted.
                self.st.lock().state_asks.remove(&req);
                Err(StateFailed::Silent)
            }
        }
    }

    /// A `CHAN_STATE`: the answer to a `CHAN_STATE_ASK` of this connection, once. One for a
    /// request the holder never made counts toward the 64 in 10 s that close the link; a late,
    /// repeated or foreign one is dropped and counted and closes nothing (a slow app's answer
    /// after the deadline is legitimate).
    pub(super) fn chan_state(
        self: &Arc<Conn>,
        r: ChanState,
        unknown: &mut VecDeque<Instant>,
    ) -> super::conn::Flow {
        enum Taken {
            Answer(StateAsk),
            Dropped,
            Unknown,
        }
        let taken = {
            let mut st = self.st.lock();
            if r.req == 0 || r.req >= st.next_ticket {
                Taken::Unknown
            } else if st.state_asks.get(&r.req).is_some_and(|ask| ask.id == r.id) {
                Taken::Answer(st.state_asks.remove(&r.req).expect("the ask was just read"))
            } else {
                Taken::Dropped
            }
        };
        match taken {
            Taken::Unknown => self.unknown_reply(unknown),
            Taken::Dropped => {
                self.counters().add(&self.counters().reply_dropped);
                super::conn::Flow::Go
            }
            Taken::Answer(ask) => {
                // The asker may have gone: its future dropped the receiver.
                let _ = ask.tx.send(r);
                super::conn::Flow::Go
            }
        }
    }

    /// `CHAN_OPEN`, judged (the grant covers writing the space, by the one decision `PUT` is
    /// judged by) and handled: see the module docs for the order.
    pub(super) fn chan_open(
        self: Arc<Conn>,
        r: ChanOpen,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let _flight = flight;
            let req = r.req;
            match self.open_delegated(r, &pass).await {
                Ok((opened, facts)) => {
                    self.reply(Record::ChanOpened(opened));
                    // The watchers hear of the channel after its app does: a sibling's first
                    // question to the author (its state) must find a channel the author knows.
                    if let Some(events) = self.delegate().events() {
                        events.opened(&facts);
                    }
                }
                Err(refused) => {
                    tracing::debug!(req, "a CHAN_OPEN refused: {:?}", refused.text);
                    self.refuse(refused);
                }
            }
        })
    }

    #[allow(clippy::result_large_err)]
    async fn open_delegated(
        self: &Arc<Conn>,
        r: ChanOpen,
        pass: &Pass,
    ) -> Result<(ChanOpened, ChannelFacts), Refused> {
        let delegate = self.delegate();
        let limits = &delegate.limits;
        let req = r.req;
        let grant = self.st.lock().grant.clone();
        let heap = self.reach(pass).map_err(|e| self.heap_refusal(req, &e))?;
        // This device is a writer of the space now, and the space is ready (as `emit`).
        heap.remote_gate().map_err(|e| emit_refusal(req, &e))?;
        // The mode.
        if r.mode == ChannelMode::Ask {
            return Err(Refused::attach(
                req,
                AttachReason::OpenRefused,
                NextStep::FixRequest,
                "mode Ask is not a mode of emit: a channel is opened in Latest, Reliable or Window",
                None,
            ));
        }
        // Eight authors a (space, mode), the holder's own counted.
        if heap.authors_full(r.mode) {
            return Err(Refused::attach(
                req,
                AttachReason::AuthorsFull,
                NextStep::FixRequest,
                format!(
                    "eight apps of this device already write {} in mode {:?}, the holder's own \
                     place counted: close one or write another mode",
                    r.space, r.mode
                ),
                None,
            ));
        }
        // Sixteen channels an app.
        let key = AppKey::of(&grant);
        let place = delegate.reserve(&key).map_err(|held| {
            let c = self.counters();
            c.add(&c.refused_too_many);
            Refused::attach(
                req,
                AttachReason::TooMany,
                NextStep::FixRequest,
                format!(
                    "this app holds {held} delegated channels, the most the holder allows an app \
                     ({}, channels per app): close one, then open this one",
                    limits.channels_per_app
                ),
                None,
            )
        })?;
        // The opens of an app are a token bucket: a loop of `CHAN_OPEN` and `CHAN_CLOSE` would
        // otherwise burn the (space, mode)'s slot numbers, which are never reused, for every
        // app. Asked after the place, so a full app is told `TooMany` first; before anything the
        // host is asked.
        delegate.open_allowed(&key).map_err(|wait| {
            let c = self.counters();
            c.add(&c.refused_busy);
            Refused::attach(
                req,
                AttachReason::Busy,
                NextStep::RetryLater,
                format!(
                    "this app opened channels faster than the holder allows (a burst of {}, then \
                     one every {} ms): open this channel again after the wait",
                    limits.chan_opens.burst,
                    limits.chan_opens.refill.as_millis()
                ),
                Some(retry_ms(wait)),
            )
        })?;
        // The node: a key that signs checkpoints, and a host that binds an app's ring.
        let node = Arc::clone(&heap.node);
        let Some(period) = node.chan_checkpoint_period() else {
            return Err(Refused::from_emit(
                req,
                &EmitError::Local {
                    reason: "this device's key does not sign Ed25519 checkpoints, which a \
                             delegated channel needs: the holder's device key must be Ed25519 (fix \
                             the holder's key), or the app writes with put"
                        .into(),
                },
            ));
        };
        let Some(host) = node.chan_ring_host() else {
            return Err(Refused::from_emit(
                req,
                &EmitError::Local {
                    reason: "the holder has no ring host, so it cannot carry the frames of an \
                             app's ring: start the holder with a ring host (NodeHandle::\
                             attach_ring_host over a host that binds rings made by apps), or have \
                             the app write with put"
                        .into(),
                },
            ));
        };
        let id = random_id();
        // The app's ring is bound at the host's forwarder first, for the route the channel id
        // names: a bind that fails burns no author slot.
        let relay = bounded(
            host.attach_relay(&r.ring_name, r.ring_secret.0, r.relay_secret.0, id),
            limits.ring_wait,
        )
        .await
        .map_err(|why| ring_refusal(req, &r.space, &why, "bind"))?;
        let witness = if grant.witness {
            let attached = bounded(
                host.attach_witness(&r.ring_name, r.ring_secret.0),
                limits.ring_wait,
            )
            .await
            .map_err(|why| ring_refusal(req, &r.space, &why, "witness"))?;
            let weak = Arc::downgrade(self);
            Some(Witness::start(
                attached.reader,
                id,
                limits.witness_frames,
                Box::new(move |words| {
                    if let Some(conn) = weak.upgrade() {
                        conn.witness_lied(id, words);
                    }
                }),
            ))
        } else {
            None
        };
        let grant_key_id = key.grant_key_id();
        let frame_max = u64::from(r.frame_max)
            .clamp(crate::chan::limits::MIN_FRAME_LEN as u64, FRAME_CAP as u64);
        let ckpt_ms = u64::try_from(period.as_millis()).unwrap_or(u64::MAX);
        let issued = Arc::new(Issued {
            id,
            slot: AtomicU16::new(0),
            space: r.space.clone(),
            mode: r.mode,
            serial: self.serial,
            conn: Arc::downgrade(self),
            app: Arc::clone(&place.0),
            grant_key_id: grant_key_id.clone(),
            ring: r.ring_name.clone(),
            ring_secret: Zeroizing::new(r.ring_secret.0),
            author: delegate.commit(id, &grant_key_id),
            frame_max,
            ckpt_ms,
            key: Mutex::new(None),
            relay: Mutex::new(Some(relay)),
            witness: Mutex::new(witness),
            retired: AtomicBool::new(false),
            node_ended: Mutex::new(None),
            order: tokio::sync::Mutex::new(()),
            outstanding: AtomicUsize::new(0),
            signing: Mutex::new(Signing::new(period, limits)),
            state_deadline: limits.state_deadline,
            _place: place,
        });
        let opened = heap
            .open_remote(
                r.mode,
                Sealer {
                    id,
                    remote: Arc::clone(&issued) as Arc<dyn Remote>,
                },
            )
            .map_err(|failed| match failed {
                OpenFailed::Gate(e) => emit_refusal(req, &e),
                OpenFailed::Cap(Cap::Slots) => Refused::attach(
                    req,
                    AttachReason::AuthorsFull,
                    NextStep::FixRequest,
                    format!(
                        "eight apps of this device already write {} in mode {:?}: close one or \
                         write another mode",
                        r.space, r.mode
                    ),
                    None,
                ),
                OpenFailed::Cap(Cap::Delegated) => Refused::attach(
                    req,
                    AttachReason::TooMany,
                    NextStep::RetryLater,
                    "this device holds as many delegated channels as it may (128, over all its \
                     apps): close a channel, then open this one",
                    None,
                ),
                OpenFailed::Cap(Cap::Closed) => Refused::attach(
                    req,
                    AttachReason::Closing,
                    NextStep::RetryLater,
                    "this holder is closing, so it opens no channel: reattach, then open it again",
                    None,
                ),
                OpenFailed::Cap(_) => {
                    // Reusing a number was weighed and refused (heap.md §16.5.4): the holder says so
                    // in its log, where its owner reads it, as well as to the app.
                    tracing::error!(
                        space = %r.space, mode = ?r.mode,
                        "this space and mode gave all 65,535 author slot numbers in this holder's \
                         life (the opens of an app are rate-limited, but apps are many): no \
                         channel can be opened in it until the holder restarts"
                    );
                    Refused::attach(
                        req,
                        AttachReason::TooMany,
                        NextStep::FixLocal,
                        "this space and mode gave all 65,535 author slot numbers in this \
                         holder's life: restart the holder",
                        None,
                    )
                }
            })?;
        issued.slot.store(opened.slot, Ordering::Release);
        *issued.key.lock() = Some((Zeroizing::new(*opened.key.expose()), opened.key_epoch));
        // The connection may have ended while the ring was bound: then the channel goes with it.
        // The connection's record and the live table are made in one step under `st` (the live
        // table is a leaf), so that a teardown, which takes the ids from `st` and sweeps the live
        // table, never finds a channel in one and not the other.
        #[cfg(test)]
        {
            let gate = delegate.recording_gate.lock().clone();
            if let Some(gate) = gate {
                gate.reached.notify_one();
                gate.go.notified().await;
            }
        }
        {
            let mut st = self.st.lock();
            if st.closing {
                drop(st);
                node.chan_remote_close(&issued.space, issued.mode, opened.slot);
                issued.retire();
                return Err(Refused::attach(
                    req,
                    AttachReason::Closing,
                    NextStep::RetryLater,
                    "the connection is ending, so the channel was not kept: reattach and open it \
                     again",
                    None,
                ));
            }
            // The node ended the channel after it made it and before it was recorded: it is out
            // of the node's table and retired already, nothing is kept (the place and the relay
            // go with `issued`), and the app is told the node's reason.
            if let Some((reason, text)) = issued.node_ended() {
                drop(st);
                let (attach, next) = match reason {
                    EndReason::Closing => (AttachReason::Closing, NextStep::RetryLater),
                    _ => (AttachReason::OpenRefused, NextStep::AskOwner),
                };
                return Err(Refused::attach(req, attach, next, text, None));
            }
            st.channels.insert(id);
            delegate.live.lock().insert(id, Arc::clone(&issued));
        }
        delegate.record(
            Instant::now(),
            Issuance {
                id,
                slot: opened.slot,
                app: issued.grant_key_id.clone(),
                space: r.space.clone(),
                mode: r.mode,
                key_id: opened.key.id(),
                at_ms: node.now(),
            },
        );
        let c = self.counters();
        c.add(&c.channels);
        c.add(&c.channels_opened);
        Ok((
            ChanOpened {
                req,
                id,
                slot: opened.slot,
                key: Secret(*opened.key.expose()),
                key_epoch: opened.key_epoch,
                aead: Aead::preferred(),
                ckpt_ms,
                limits: ChanLimits {
                    frame_max: frame_max as u32,
                    outstanding: limits.sign_outstanding as u32,
                    sign_ms: ms32(limits.sign_deadline),
                    list_max: limits.list_max,
                    span_max: limits.span_max,
                    silent_ms: ms32(limits.silent),
                },
                witness: grant.witness,
            },
            issued.facts(),
        ))
    }

    /// `CHAN_CLOSE`: the app closed its channel (after the `END` and the checkpoint that lists it,
    /// which it asked to have signed like any other). The channel is forgotten, its slot free, `K`
    /// zeroed and the ring unbound. A close of a channel this connection does not hold is
    /// ignored: it may cross the end the holder made.
    pub(super) fn chan_close(&self, id: u64) {
        let held = self.st.lock().channels.remove(&id);
        if !held {
            return;
        }
        let Some(issued) = self.delegate().issued(id) else {
            return;
        };
        self.forget_channel(&issued, ChannelEnd::Closed);
    }

    /// The channel is over at the node's table too: forget it and tell the watcher.
    fn forget_channel(&self, issued: &Arc<Issued>, how: ChannelEnd) {
        self.st.lock().channels.remove(&issued.id);
        let delegate = self.delegate();
        if delegate.live.lock().remove(&issued.id).is_none() {
            return;
        }
        self.node()
            .inner
            .chan_remote_close(&issued.space, issued.mode, issued.slot());
        issued.retire();
        let c = self.counters();
        c.sub(&c.channels, 1);
        if let Some(events) = delegate.events() {
            events.ended(&issued.facts(), how);
        }
    }

    /// The node ended the channel (it is out of the table already): tell the app and forget it.
    fn finish_ended(&self, issued: &Issued, reason: EndReason, text: &str) {
        self.st.lock().channels.remove(&issued.id);
        let delegate = self.delegate();
        let Some(live) = delegate.live.lock().remove(&issued.id) else {
            return;
        };
        live.retire();
        self.notify(Record::ChanEnd(ChanEnd {
            id: issued.id,
            reason,
            text: Some(text.to_owned()),
        }));
        let c = self.counters();
        c.sub(&c.channels, 1);
        if let Some(events) = delegate.events() {
            events.ended(&live.facts(), ChannelEnd::Holder(reason));
        }
    }

    /// The holder's witness read a frame from the app's ring inside a range it had signed: the
    /// app lied (SHAPES-RING §6.5). The channel ends with `CHAN_END { WitnessLied }`, its relay
    /// is unbound (the forwarder carries no more of it), it is counted and logged, and nothing
    /// more is signed for it (the channel is gone). The frame itself was forwarded before the
    /// holder read it: it reached the links once.
    fn witness_lied(&self, id: u64, words: String) {
        let Some(issued) = self.delegate().issued(id) else {
            return;
        };
        let c = self.counters();
        c.add(&c.witness_lies);
        tracing::warn!(
            channel = format_args!("{id:016x}"),
            "a witnessed app wrote inside a range the holder had signed: {words}"
        );
        self.end_issued(&issued, EndReason::WitnessLied, words);
    }

    /// End a channel the holder ends (a grant withdrawn, the holder leaving): the node's table
    /// forgets it, the app is told `CHAN_END`.
    fn end_issued(&self, issued: &Arc<Issued>, reason: EndReason, text: String) {
        self.st.lock().channels.remove(&issued.id);
        let delegate = self.delegate();
        if delegate.live.lock().remove(&issued.id).is_none() {
            return;
        }
        self.node()
            .inner
            .chan_remote_close(&issued.space, issued.mode, issued.slot());
        issued.retire();
        self.notify(Record::ChanEnd(ChanEnd {
            id: issued.id,
            reason,
            text: Some(text),
        }));
        let c = self.counters();
        c.sub(&c.channels, 1);
        if let Some(events) = delegate.events() {
            events.ended(&issued.facts(), ChannelEnd::Holder(reason));
        }
    }

    /// A changed grant (SHAPES-ATTACH §5.5): the channels whose space the grant no longer lets the
    /// app write end with `CHAN_END { GrantWithdrawn }`, in the step that ends the streams, before
    /// `GRANT_CHANGED`.
    pub(super) fn delegate_grant_moved(&self, new: &AppGrant) {
        if self.shared.delegate.is_none() {
            return;
        }
        let ids: Vec<u64> = self.st.lock().channels.iter().copied().collect();
        for id in ids {
            let Some(issued) = self.delegate().issued(id) else {
                continue;
            };
            if new
                .right(&issued.space)
                .is_some_and(|right| right.allows(Right::Write))
            {
                continue;
            }
            let text = format!(
                "the person withdrew {}'s right to write {}, so this channel ended: ask the \
                 person to allow this app in the space again",
                new.app, issued.space
            );
            self.end_issued(&issued, EndReason::GrantWithdrawn, text);
        }
    }

    /// The connection is lost or abandoned: its channels end **with no `END`** (SHAPES-RING §6.8):
    /// asks find no channel, `K` is zeroed, the slots are free, the relay bindings are gone, and
    /// what awaited the app is released.
    pub(super) fn delegate_teardown(&self) {
        let Some(delegate) = self.shared.delegate.as_ref() else {
            return;
        };
        let (ids, asks) = {
            let mut st = self.st.lock();
            (
                std::mem::take(&mut st.channels),
                std::mem::take(&mut st.state_asks),
            )
        };
        // Whoever awaits the app's state gets `Gone`: the senders drop here.
        drop(asks);
        for id in ids {
            let Some(issued) = delegate.live.lock().remove(&id) else {
                continue;
            };
            self.node()
                .inner
                .chan_remote_close(&issued.space, issued.mode, issued.slot());
            issued.retire();
            let c = self.counters();
            c.sub(&c.channels, 1);
            if let Some(events) = delegate.events() {
                events.ended(&issued.facts(), ChannelEnd::LinkLost);
            }
        }
    }

    /// `CKPT_SIGN`, judged by the issue of the channel (SHAPES-RING §6.3) and answered with the
    /// signature or the refusal that says why.
    pub(super) fn ckpt_sign(
        self: Arc<Conn>,
        r: CkptSign,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let _flight = flight;
            let (req, id) = (r.req, r.id);
            let c = self.counters();
            let record = match self.sign_checkpoint(&r).await {
                Ok(signature) => {
                    c.add(&c.ckpt_signed);
                    Record::CkptSigned(CkptSigned { req, id, signature })
                }
                Err(refusal) => {
                    c.add(&c.ckpt_refused);
                    Record::CkptRefused(CkptRefused {
                        req,
                        id,
                        reason: refusal.reason,
                        text: Some(refusal.text),
                        retry_ms: refusal.retry.map(retry_ms),
                    })
                }
            };
            self.reply(record);
        })
    }

    /// The six steps of §6.3's table, in order; the first that refuses ends the request and
    /// nothing is signed.
    async fn sign_checkpoint(self: &Arc<Conn>, r: &CkptSign) -> Result<[u8; 64], Refusal> {
        let delegate = self.delegate();
        let limits = &delegate.limits;
        // 1. The channel was issued to this connection, which is still attached, and the app may
        //    still write its space. Unknown, ended and another connection's are one answer.
        let not_yours = || {
            Refusal::new(
                CkptReason::NotYours,
                format!(
                    "this connection holds no channel {:016x}: a checkpoint is signed only for a \
                     channel the holder issued to the asking connection and has not ended (it \
                     was closed, ended by the holder, or is another connection's); open a \
                     channel with CHAN_OPEN",
                    r.id
                ),
            )
        };
        let issued = delegate
            .issued(r.id)
            .filter(|i| i.serial == self.serial && !i.is_retired())
            .filter(|i| {
                self.st
                    .lock()
                    .grant
                    .right(&i.space)
                    .is_some_and(|right| right.allows(Right::Write))
            })
            .ok_or_else(not_yours)?;
        // At most four outstanding, answered in order.
        let _outstanding = Outstanding::take(&issued, limits.sign_outstanding)?;
        let _turn = issued.order.lock().await;
        if issued.is_retired() {
            return Err(not_yours());
        }
        // 2. The message is a checkpoint's, for this channel, under the key epoch in force.
        let message = Message::parse(&r.message)
            .map_err(|e| Refusal::new(CkptReason::Malformed, e.to_string()))?;
        if message.channel != r.id {
            return Err(Refusal::new(
                CkptReason::Malformed,
                format!(
                    "the message names channel {:016x} and the request channel {:016x}: build \
                     the message for the channel it is sent for",
                    message.channel, r.id
                ),
            ));
        }
        if message.epoch != r.key_epoch {
            return Err(Refusal::new(
                CkptReason::Malformed,
                format!(
                    "the message is under key epoch {} and the request says {}: they are one \
                     number, the epoch the checkpoint's frames were sealed under",
                    message.epoch, r.key_epoch
                ),
            ));
        }
        let node = self.node().inner;
        // The channel's key epoch as the node has it now (the channel is gone: not this
        // connection's). Asked again at the signature, after the witness wait.
        let in_force = || -> Result<(), Refusal> {
            // A node whose demotion has begun signs for no channel: they are ended with it.
            if node.is_demoting() {
                return Err(Refusal::new(
                    CkptReason::NotYours,
                    "this holder is handing the node over to another holder: its channels end, \
                     and it signs no checkpoint; reattach to the holder that takes over and \
                     open the channel again",
                ));
            }
            let Some(current) = node.chan_epoch_of(&issued.space, issued.mode, issued.slot())
            else {
                return Err(not_yours());
            };
            if r.key_epoch != current {
                return Err(Refusal::new(
                    CkptReason::EpochStale,
                    format!(
                        "the message is under key epoch {} and the channel's is {current}: take \
                         the REKEY the holder sent, seal under the new key, and build the \
                         checkpoint under {current}",
                        r.key_epoch
                    ),
                ));
            }
            Ok(())
        };
        in_force()?;
        // 3. The range.
        issued.signing.lock().range(&message)?;
        // 4. The witness: the list is required and is what the holder read.
        let reader = issued.reader();
        if let Some(reader) = &reader {
            let Some(list) = &r.list else {
                return Err(Refusal::new(
                    CkptReason::ListRequired,
                    "this channel is witnessed (the person's grant for this app says so): the \
                     request carries the list of the checkpoint's frames, one item each (seq0, \
                     then the 16-octet hash), which the holder compares with the frames it read \
                     from the ring",
                ));
            };
            let items = list_items(list, &message)?;
            reader
                .compare(message.lo, message.hi, &items, limits.witness_wait)
                .await
                .map_err(|differs| Refusal::new(CkptReason::ListDiffers, differs.0))?;
        }
        // 5. The rate. 6. The signature (the one path the node's own checkpoints take), then the
        //    range is spent and logged. The witness wait above lets a close, an end or a re-key
        //    land: the channel and its epoch are looked at again, in the step that signs.
        let signature = {
            let mut signing = issued.signing.lock();
            if issued.is_retired() {
                return Err(not_yours());
            }
            in_force()?;
            signing.rate(
                Claim {
                    octets: r.octets,
                    frames: message.n,
                },
                &issued.app.ceiling,
                Instant::now(),
            )?;
            let Some(signature) = node.chan_sign_message(&r.message) else {
                tracing::error!(
                    channel = r.id,
                    "the device key did not sign a checkpoint it signed before: see the key's log"
                );
                return Err(Refusal::new(
                    CkptReason::Malformed,
                    "the holder's key did not sign (see the holder's log): nothing was signed; \
                     ask again, or report it to the holder's owner",
                ));
            };
            signing.signed(&message, node.now());
            signature
        };
        if let Some(reader) = reader {
            reader.settled(message.lo, message.hi);
        }
        Ok(signature)
    }
}

/// A request outstanding on a channel: counted until it is answered.
struct Outstanding(Arc<Issued>);

impl Outstanding {
    fn take(issued: &Arc<Issued>, max: usize) -> Result<Outstanding, Refusal> {
        let held = issued.outstanding.fetch_add(1, Ordering::AcqRel);
        let guard = Outstanding(Arc::clone(issued));
        if held >= max {
            return Err(Refusal {
                reason: CkptReason::Rate,
                text: format!(
                    "this channel has {held} checkpoint requests awaiting a signature, the most \
                     the holder allows ({max}, answered in order): wait for an answer, then ask \
                     again"
                ),
                retry: Some(Duration::from_millis(10)),
            });
        }
        Ok(guard)
    }
}

impl Drop for Outstanding {
    fn drop(&mut self) {
        self.0.outstanding.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The list of a witnessed request as `(seq0, hash)` pairs, which must rise within the range and
/// be the list the message signs (its count and its digest).
fn list_items(list: &[u8], m: &Message) -> Result<Vec<(u64, [u8; HASH_LEN])>, Refusal> {
    let differs = |text: String| Refusal::new(CkptReason::ListDiffers, text);
    let items: Vec<(u64, [u8; HASH_LEN])> = list
        .chunks_exact(ITEM_LEN)
        .map(|item| {
            let seq0 = u64::from_be_bytes(item[..8].try_into().expect("8 octets"));
            let hash: [u8; HASH_LEN] = item[8..].try_into().expect("16 octets");
            (seq0, hash)
        })
        .collect();
    if items.len() as u64 != m.n {
        return Err(differs(format!(
            "the message says the checkpoint lists {} frames and the list holds {}: the message \
             is built from the list",
            m.n,
            items.len()
        )));
    }
    if items.iter().any(|(seq0, _)| *seq0 < m.lo || *seq0 >= m.hi)
        || items.windows(2).any(|w| w[0].0 > w[1].0)
    {
        return Err(differs(format!(
            "the list does not rise within the range [{}, {}): it holds the frames with \
             lo <= seq0 < hi, in the order of seq0",
            m.lo, m.hi
        )));
    }
    match checkpoint::list_digest(m.lo, &items) {
        Ok(digest) if digest == m.digest => Ok(items),
        _ => Err(differs(
            "the digest in the message is not the digest of the list: build the message from \
             the list, with the checkpoint code"
                .to_owned(),
        )),
    }
}

fn ms32(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX).max(1)
}

/// A host's answer, within `wait`: the host promises 1 s; the connection does not rely on it.
async fn bounded<T>(
    fut: CarrierFuture<'_, Result<T, RingRefused>>,
    wait: Duration,
) -> Result<T, RingRefused> {
    match tokio::time::timeout(wait, fut).await {
        Ok(answer) => answer,
        Err(_elapsed) => Err(RingRefused::Unavailable(format!(
            "the ring host did not answer within {} ms: the holder's host is stuck; restart it",
            wait.as_millis()
        ))),
    }
}

impl super::Dispatcher {
    /// The holder says it is leaving (the program sends `HOLDER_LEAVING` on each link, SHAPES-
    /// ATTACH §6): every delegated channel ends with `CHAN_END { Closing }`, so that an app
    /// opens it again at the holder that takes over, and every read ends with `READ_END
    /// { Closing }`. Returns how many channels ended.
    pub fn holder_leaving(&self) -> usize {
        let Some(delegate) = self.shared.delegate.as_ref() else {
            return 0;
        };
        let mut ended = 0;
        for issued in delegate.all() {
            let Some(conn) = issued.conn.upgrade() else {
                continue;
            };
            conn.end_issued(
                &issued,
                EndReason::Closing,
                "the holder is leaving: its channels end; reattach and open the channel again at \
                 the holder that takes over"
                    .into(),
            );
            ended += 1;
        }
        if let Some(reading) = self.shared.reading.as_ref() {
            reading.leaving();
        }
        ended
    }

    /// Be told when delegated channels open and end (the seam of the reading half). `false`
    /// when this dispatcher does not enable R9.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn watch_channels(&self, events: Arc<dyn ChannelEvents>) -> bool {
        match self.shared.delegate.as_ref() {
            Some(delegate) => {
                delegate.watch(events);
                true
            }
            None => false,
        }
    }

    /// The R9 state of this dispatcher: its issuance log, live channels and counts.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn delegate(&self) -> Option<&Delegate> {
        self.shared.delegate.as_ref()
    }
}
