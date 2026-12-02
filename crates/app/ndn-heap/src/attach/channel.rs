//! The attached app's delegated channels, and its channel-only node (`SHAPES-ATTACH.md` §4.4.1,
//! §4.6; `SHAPES-RING.md` §6).
//!
//! `Heap::emit` over an attached space runs **in the app**. The first `emit` of (space, mode)
//! makes the ring pair through the app's [`CarrierHost`] (`offer_delegated`), asks the holder for
//! a channel (`CHAN_OPEN` / `CHAN_OPENED`: the id, the author slot, `K`, the key epoch) and then
//! runs the **existing** `TxChannel` with the holder's id, slot and `K`: it sequences at
//! emission, combines, seals under the frame key of `K` and writes datagram frames to the ring's
//! lane `D` and stream frames (checkpoints, fragments, the welcome) to `S`, through the app's own
//! carrier. **No frame crosses the holder.** What the holder is asked for is the signature of each
//! checkpoint's 92-octet message (`CKPT_SIGN`), through [`Client`], the
//! [`HolderSigner`](crate::chan::tx::HolderSigner) the channel's `TxChannel` awaits where it used
//! to sign by itself.
//!
//! ```text
//! emit ─ Emitters::channel ─ (first: ChanNode::open: offer_delegated, CHAN_OPEN, CHAN_OPENED)
//!      └ TxChannel::emit_taking ─ local feed (the app's own get, verified) ─ seal ─ ring D / S
//! holder ─ CHAN_STATE_ASK    ─ ChanState from TxChannel::session_state (within 250 ms)
//!        ─ RECEIVER_ADDED    ─ TxChannel::welcome (the one welcome code, shared with held nodes)
//!        ─ REKEY             ─ the next frame sealed uses K'
//!        ─ CHAN_END          ─ END if it still can, then stop and drop the ring
//! link lost, promotion     ─ stop sealing (no END), drop the ring: ChanNode::end_all(Lost)
//! ```
//!
//! **The chan-only node** is [`ChanNode`]: the app's channel table, the local feed's `SinkSet`
//! (the sinks of the app's own `get`), the frame layer's pool, tasks and counters. It holds no
//! store, no sync and **no connection to a forwarder**. The reading half (`READ_OPEN`, the ring
//! readers of siblings and remote senders) adds its receiver next to the `SinkSet`
//! ([`ChanNode::add_sink`] is where a reader's sink is registered).
//!
//! **Loss.** A holder that is lost, hung (a request unanswered for 1 s: the node's one-second
//! rule) or gone ends the app's channels without an `END` (a frame no holder can cover is
//! worthless to a verified receiver and readable by a removed member): they stop sealing, count
//! what was accepted and not sealed as lost (and say so), and drop the rings (the host writes the
//! ring's end of stream). The next `emit` opens a **new** channel; nothing is replayed.
//!
//! **A refusal of a checkpoint** is typed by [`CkptReason`]: `EpochStale` and `Rate` are waited
//! out or retried, a `Rewind` and a `ListDiffers` give the range up (see [`Client::refused`]), and
//! the rest are bugs or attacks: counted, logged as errors, and the channel is closed at the
//! holder and ended (no silent retry loop).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use bytes::{Bytes, BytesMut};
use ndn_foundation_types::Name;
use ndn_transport::FramePool;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Semaphore, oneshot};
use zeroize::Zeroize;

use super::error_map::{CkptReason, EndReason, Failure};
use super::node::{Answer, Bound, Expect, Failed, Lane, Shared};
use super::wire::{
    ChanClose, ChanEnd, ChanLimits, ChanOpen, ChanOpened, ChanState, ChanStateAsk, CkptSign,
    ReceiverAdded, ReceiverWelcome, Record, Rekey, Secret,
};
use crate::chan::carrier::{Carrier, CarrierFuture, CarrierHost, CarrierSlot, RingRefused};
use crate::chan::channels::{Live, SendKey, random_id};
use crate::chan::frag::LargeBudget;
use crate::chan::items::Sink;
use crate::chan::key::ChannelKey;
use crate::chan::limits::{FRAME_POOL_BYTES, MIN_FRAME_LEN};
use crate::chan::local::Local;
use crate::chan::rx::{Receivers, RxHost, RxNode, RxStats};
use crate::chan::sessions::RecvSessions;
use crate::chan::tx::{
    CheckpointSigner, Checkpointing, FRAME_CAP, HolderSigner, KeySource, Refused, SignOutcome,
    SignRequest, TxChannel, TxStats,
};
use crate::chan::verbs::{Author, EmitError, EmitOptions};
use crate::chan::wire::ChannelMode;
use crate::error::NextStep;
use crate::rt::{self, Instant, Tasks};
use crate::wire::ring_name;

/// The tag in the name of a ring an app made: its name has no derivation from the session, since
/// the app names the ring before the holder makes the channel's id (see `chan_answer_remote`:
/// a delegated session offers no kind 5).
const RING_TAG: [u8; 8] = *b"delegate";

/// How often a channel is asked whether it is idle (its keep-alive checkpoint, which the held
/// node's maintenance pass asks for).
const IDLE_TICK: Duration = Duration::from_secs(1);

/// How long the app waits for an `END` and the checkpoint that lists it to be written before it
/// tells the holder the channel is closed.
const CLOSE_WAIT: Duration = Duration::from_millis(1_000);

/// How long an `END` the holder asked for is given to be written before the ring is dropped.
const END_WAIT: Duration = Duration::from_millis(500);

/// The most records about a channel the app does not know yet that are kept for it (the holder's
/// first questions can cross its own `CHAN_OPENED`), and for how long.
const EARLY_MAX: usize = 32;
const EARLY_FOR: Duration = Duration::from_secs(2);

/// What `emit` says when this node has no ring host.
const NO_HOST: &str = "an attached app writes a channel through a ring its host makes, and this \
    node has no ring host: give it one that implements CarrierHost::offer_delegated \
    (AttachedNode::attach_ring_host), or put the value instead";

/// What `emit` says when the node does not know the holder's device.
const NO_IDENTITY: &str = "this attached node was made without the holder's person and device, \
    which an emission names as its author and a ring is named under: make the node's \
    AttachedConfig from the holder's WELCOME (AttachedConfig::welcomed)";

/// How a delegated channel ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The app closed it (`CHAN_CLOSE`).
    Closed,
    /// The holder ended it (`CHAN_END`).
    Holder(EndReason),
    /// The holder was lost, hung or replaced (a rebind, a promotion).
    Lost,
    /// The holder refused to sign for it in a way no retry mends.
    Broken,
}

/// What the app's channels counted: the proof of what each guard did.
#[derive(Default)]
pub(crate) struct ChanStats {
    pub(crate) opened: AtomicU64,
    pub(crate) closed: AtomicU64,
    pub(crate) ended_by_holder: AtomicU64,
    pub(crate) lost: AtomicU64,
    pub(crate) broken: AtomicU64,
    /// Messages accepted and not yet sealed when a channel was lost.
    pub(crate) lost_unsealed: AtomicU64,
    pub(crate) ckpt_signed: AtomicU64,
    pub(crate) ckpt_deadline: AtomicU64,
    pub(crate) ckpt_stale: AtomicU64,
    pub(crate) ckpt_rate_waits: AtomicU64,
    pub(crate) ckpt_rewound: AtomicU64,
    pub(crate) ckpt_list_differs: AtomicU64,
    pub(crate) states_answered: AtomicU64,
    pub(crate) receivers_added: AtomicU64,
    pub(crate) claims_refused: AtomicU64,
    pub(crate) unknown_records: AtomicU64,
}

impl ChanStats {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::AcqRel);
    }
}

/// A record about a channel that the app may not hold yet.
enum Early {
    State(ChanStateAsk),
    Added(ReceiverAdded),
    Rekey(Rekey),
    End(ChanEnd),
}

/// The app's channel-only node (`SHAPES-ATTACH.md` §4.4.1): no store, no sync, no forwarder.
pub(crate) struct ChanNode {
    /// The receiver of the app's reading half: the sinks of the app's own `get`s (which the local
    /// feed of each channel the app writes delivers into, and which the rings the holder names
    /// are delivered into), the channels read and their budgets.
    rx: Receivers,
    /// The sessions the holder named for the app (`READ_OPENED`), as a held node holds the ones
    /// it asked for.
    sessions: RecvSessions,
    /// What the receiver counted.
    rx_stats: RxStats,
    tasks: Arc<Tasks>,
    pool: FramePool,
    tx_stats: Arc<TxStats>,
    big: Arc<LargeBudget>,
    fold: Arc<AtomicU64>,
    host: RwLock<Option<Arc<dyn CarrierHost>>>,
    /// The channels open now, by id.
    live: Mutex<HashMap<u64, Arc<Delegated>>>,
    early: Mutex<Vec<(Instant, u64, Early)>>,
    pub(crate) stats: Arc<ChanStats>,
}

impl Drop for ChanNode {
    fn drop(&mut self) {
        self.tasks.stop();
    }
}

impl ChanNode {
    pub(crate) fn new() -> Arc<ChanNode> {
        Arc::new(ChanNode {
            rx: Receivers::default(),
            sessions: RecvSessions::default(),
            rx_stats: RxStats::default(),
            tasks: Tasks::new(),
            pool: FramePool::new(FRAME_POOL_BYTES),
            tx_stats: Arc::new(TxStats::default()),
            big: Arc::new(LargeBudget::default()),
            fold: Arc::new(AtomicU64::new(0)),
            host: RwLock::new(None),
            live: Mutex::new(HashMap::new()),
            early: Mutex::new(Vec::new()),
            stats: Arc::new(ChanStats::default()),
        })
    }

    pub(crate) fn attach_host(&self, host: Arc<dyn CarrierHost>) {
        *self.host.write() = Some(host);
    }

    /// Register the sink of an `Items` of this node: the local feed delivers the app's own
    /// emissions into it, and the reading half delivers what the holder reads for it.
    pub(crate) fn add_sink(&self, sink: Arc<Sink>) {
        self.rx.add_sink(sink);
    }

    pub(crate) fn remove_sink(&self, sink: &Arc<Sink>) {
        self.rx.remove_sink(sink);
    }

    /// The receiver's side of this node, with `host` for what only the app can do.
    pub(crate) fn rx_node<'a>(&'a self, host: &'a dyn RxHost) -> RxNode<'a> {
        RxNode {
            rx: &self.rx,
            stats: &self.rx_stats,
            sessions: &self.sessions,
            pool: &self.pool,
            host,
        }
    }

    /// The receiver.
    pub(crate) fn rx(&self) -> &Receivers {
        &self.rx
    }

    /// The sessions the holder named.
    pub(crate) fn sessions(&self) -> &RecvSessions {
        &self.sessions
    }

    /// The node's own tasks.
    pub(crate) fn tasks(&self) -> &Arc<Tasks> {
        &self.tasks
    }

    /// The ring host, if the app gave one.
    pub(crate) fn host(&self) -> Option<Arc<dyn CarrierHost>> {
        self.host.read().clone()
    }

    /// An `Items` poll gives its sink what the receiver held back for a clock that moved: one
    /// test of one flag when nothing is held.
    #[inline(always)]
    pub(crate) fn sweep_held(&self) {
        self.rx.sweep_held_if_any(&self.rx_stats);
    }

    /// The counters of the frame layer (what the channels wrote).
    #[cfg(test)]
    pub(crate) fn tx_stats(&self) -> &Arc<TxStats> {
        &self.tx_stats
    }

    /// How many channels are open now.
    pub(crate) fn open_count(&self) -> usize {
        self.live.lock().len()
    }

    /// The channel `id`, if it is open.
    #[cfg(test)]
    pub(crate) fn channel_of(&self, id: u64) -> Option<Arc<Delegated>> {
        self.live.lock().get(&id).cloned()
    }

    // -- Opening -------------------------------------------------------------------------------

    /// Open a channel of `mode` in `space`: the ring through the host, then the holder's answer.
    pub(crate) async fn open(
        self: &Arc<Self>,
        node: &Arc<Shared>,
        space: &Name,
        mode: ChannelMode,
    ) -> Result<Arc<Delegated>, EmitError> {
        let host = self.host.read().clone().ok_or_else(|| EmitError::Local {
            reason: NO_HOST.into(),
        })?;
        let (Some(person), Some(device)) = (node.config.person.clone(), node.config.device.clone())
        else {
            return Err(EmitError::Local {
                reason: NO_IDENTITY.into(),
            });
        };
        let ring = ring_name(&device, random_id(), &RING_TAG);
        let mut offered = host
            .offer_delegated(&ring, FRAME_CAP)
            .await
            .map_err(|why| ring_failure(space, &why))?;
        let frame_max = offered
            .carrier
            .datagram_max()
            .clamp(MIN_FRAME_LEN, FRAME_CAP) as u32;
        let answer = node
            .call(
                |req| {
                    Record::ChanOpen(ChanOpen {
                        req,
                        space: space.clone(),
                        mode,
                        ring_name: ring.clone(),
                        ring_secret: Secret(offered.secret),
                        relay_secret: Secret(offered.relay_secret),
                        frame_max,
                    })
                },
                None,
                Expect::Opened,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await;
        // The secrets were the host's to make and the holder's to be told: not kept here.
        offered.secret.zeroize();
        offered.relay_secret.zeroize();
        let answer = answer.map_err(|f| emit_failure(f, space, mode, self.open_count()))?;
        let Answer::Opened(opened) = answer else {
            node.fault(
                "the holder answered CHAN_OPEN with a record that does not answer it".into(),
            );
            return Err(EmitError::Local {
                reason: "the holder answered CHAN_OPEN with a record that does not answer it, \
                         and the link was closed: report it"
                    .into(),
            });
        };
        self.install(node, space, mode, person, device, offered.carrier, *opened)
    }

    #[allow(clippy::too_many_arguments)]
    fn install(
        self: &Arc<Self>,
        node: &Arc<Shared>,
        space: &Name,
        mode: ChannelMode,
        person: Name,
        device: Name,
        carrier: Arc<dyn Carrier>,
        opened: ChanOpened,
    ) -> Result<Arc<Delegated>, EmitError> {
        if opened.id == 0 || opened.slot == 0 {
            node.fault(format!(
                "the holder opened channel {:016x} in slot {}: a delegated channel has an id and \
                 a slot of 1 or more",
                opened.id, opened.slot
            ));
            return Err(EmitError::Local {
                reason: "the holder opened a channel with no id or slot, and the link was closed: \
                         report it"
                    .into(),
            });
        }
        let id = opened.id;
        let live = Arc::new(Live::default());
        live.key_epoch.store(opened.key_epoch, Ordering::Release);
        let client = Arc::new(Client::new(
            node,
            &self.stats,
            id,
            &opened.limits,
            opened.witness,
        ));
        let keys = Arc::new(Keys {
            id,
            key: Mutex::new(Some((
                ChannelKey::from_bytes(opened.key.0),
                opened.key_epoch,
            ))),
            live: Arc::clone(&live),
            local: Local::new(
                self.rx.sink_set(),
                space.clone(),
                mode,
                Author::shared(person, device),
                opened.slot,
            ),
            client: Arc::clone(&client),
            period: Duration::from_millis(opened.ckpt_ms.max(1)),
        });
        let send = keys.current().expect("the key was just made");
        let tx = TxChannel::with_aead(
            opened.aead,
            mode,
            &send,
            Arc::clone(&keys) as Arc<dyn KeySource>,
            Arc::clone(&self.tasks),
            Arc::new(CarrierSlot::default()),
            Arc::clone(&self.tx_stats),
            self.pool.clone(),
            Arc::clone(&self.fold),
            Arc::clone(&self.big),
        );
        tx.use_ring(Arc::clone(&carrier));
        let channel = Arc::new(Delegated {
            id,
            slot: opened.slot,
            space: space.clone(),
            mode,
            tx,
            keys,
            node: Arc::downgrade(node),
            chan: Arc::downgrade(self),
            carrier: Mutex::new(Some(carrier)),
            ended: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });
        let _ = client.channel.set(Arc::downgrade(&channel));
        self.live.lock().insert(id, Arc::clone(&channel));
        ChanStats::bump(&self.stats.opened);
        // What the holder said of this channel before the app had it.
        let parked: Vec<Early> = {
            let mut early = self.early.lock();
            let mut mine = Vec::new();
            let mut rest = Vec::new();
            for (at, of, record) in early.drain(..) {
                if of == id {
                    mine.push(record);
                } else {
                    rest.push((at, of, record));
                }
            }
            *early = rest;
            mine
        };
        for record in parked {
            self.apply(&channel, node, record);
        }
        // The held node's maintenance pass asks an idle channel for its keep-alive checkpoint;
        // this node has no such pass, so each channel is asked once a tick.
        let weak = Arc::downgrade(&channel);
        self.tasks.spawn(async move {
            loop {
                rt::sleep(IDLE_TICK).await;
                let Some(channel) = weak.upgrade() else {
                    return;
                };
                if channel.is_ended() {
                    return;
                }
                channel.tx.idle_checkpoint(Instant::now());
            }
        });
        Ok(channel)
    }

    // -- What the holder says of a channel -----------------------------------------------------

    fn apply(&self, channel: &Arc<Delegated>, node: &Arc<Shared>, record: Early) {
        match record {
            Early::State(ask) => {
                let state = channel.tx.session_state();
                node.send_control(Record::ChanState(ChanState {
                    req: ask.req,
                    id: ask.id,
                    seq: state.seq,
                    table: state.table,
                    window: state.window,
                }));
                ChanStats::bump(&self.stats.states_answered);
            }
            Early::Added(added) => channel.receiver_added(added.welcome),
            Early::Rekey(r) => channel.rekey(r.key.0, r.key_epoch),
            Early::End(end) => channel.end_by_holder(end.reason, end.text.as_deref()),
        }
    }

    fn route(&self, node: &Arc<Shared>, id: u64, record: Early) {
        let found = self.live.lock().get(&id).cloned();
        match found {
            Some(channel) => self.apply(&channel, node, record),
            None => {
                let mut early = self.early.lock();
                let now = Instant::now();
                early.retain(|(at, ..)| now.saturating_duration_since(*at) < EARLY_FOR);
                if early.len() >= EARLY_MAX {
                    ChanStats::bump(&self.stats.unknown_records);
                    return;
                }
                early.push((now, id, record));
            }
        }
    }

    /// `CHAN_STATE_ASK`: the next sequence, the first binds and the window, for a session.
    pub(crate) fn state_ask(&self, node: &Arc<Shared>, ask: ChanStateAsk) {
        self.route(node, ask.id, Early::State(ask));
    }

    /// `RECEIVER_ADDED`: queue the welcome.
    pub(crate) fn receiver_added(&self, node: &Arc<Shared>, added: ReceiverAdded) {
        self.route(node, added.id, Early::Added(added));
    }

    /// `REKEY`: the next frame sealed uses the new key.
    pub(crate) fn rekey(&self, node: &Arc<Shared>, r: Rekey) {
        self.route(node, r.id, Early::Rekey(r));
    }

    /// `CHAN_END`: the holder ended the channel.
    pub(crate) fn ended_by_holder(&self, node: &Arc<Shared>, end: ChanEnd) {
        self.route(node, end.id, Early::End(end));
    }

    /// Every channel is over (the holder was lost, or replaced): none writes an `END`.
    pub(crate) fn end_all(&self, why: Ended) {
        let all: Vec<Arc<Delegated>> = self.live.lock().values().cloned().collect();
        for channel in all {
            channel.ended.store(true, Ordering::Release);
            channel.stop(why);
        }
        self.early.lock().clear();
    }
}

/// The key of a delegated channel: what the holder issued and re-keyed, behind the one
/// `KeySource` the frame layer reads.
struct Keys {
    id: u64,
    /// `K` and its key epoch; `None` once the channel is over (zeroed with the key).
    key: Mutex<Option<(ChannelKey, u32)>>,
    live: Arc<Live>,
    local: Local,
    client: Arc<Client>,
    period: Duration,
}

impl Keys {
    /// The channel is over: no frame is sealed again.
    fn retire(&self) {
        self.live.closed.store(true, Ordering::Release);
        *self.key.lock() = None;
        self.local.release();
    }
}

impl KeySource for Keys {
    fn current(&self) -> Option<SendKey> {
        let key = self.key.lock();
        let (key, epoch) = key.as_ref()?;
        Some(SendKey {
            id: self.id,
            key_epoch: *epoch,
            frame_key: key.frame_key(self.id, *epoch),
            live: Arc::clone(&self.live),
        })
    }

    fn exhausted(&self) {
        // The channel used its last sequence: it ends, and the next emission opens another.
        if let Some(channel) = self.client.channel.get().and_then(Weak::upgrade) {
            channel.ended.store(true, Ordering::Release);
            channel.close_at_holder();
        }
    }

    fn checkpointing(&self) -> Option<Checkpointing> {
        Some(Checkpointing {
            signer: CheckpointSigner::Holder(Arc::clone(&self.client) as Arc<dyn HolderSigner>),
            period: self.period,
        })
    }

    fn local(&self) -> Option<&Local> {
        Some(&self.local)
    }
}

/// One delegated channel: this app's slot of one channel, sealed here.
pub(crate) struct Delegated {
    pub(crate) id: u64,
    pub(crate) slot: u16,
    space: Name,
    mode: ChannelMode,
    pub(crate) tx: Arc<TxChannel>,
    keys: Arc<Keys>,
    node: Weak<Shared>,
    chan: Weak<ChanNode>,
    /// The ring's carrier: the frame layer holds it too; the ring closes when the last is gone.
    carrier: Mutex<Option<Arc<dyn Carrier>>>,
    /// No emission is taken any more (it is closing, or over).
    ended: AtomicBool,
    /// `close` has begun.
    closing: AtomicBool,
    stopped: AtomicBool,
}

impl Delegated {
    /// Whether the channel takes no more emissions.
    pub(crate) fn is_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    pub(crate) async fn emit(
        &self,
        path: &Name,
        bytes: &mut Bytes,
        opts: &EmitOptions,
    ) -> Result<(), Refused> {
        self.tx.emit_taking(path, bytes, opts, Instant::now()).await
    }

    /// The channel is over at this end: the key is zeroed, the local feed let go, the ring is
    /// dropped with the channel, and what was accepted and not sealed is counted and told.
    /// Idempotent; `true` for the call that stopped it.
    pub(crate) fn stop(&self, why: Ended) -> bool {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.ended.store(true, Ordering::Release);
        let lost = match why {
            Ended::Lost | Ended::Broken => self.tx.pending() as u64,
            Ended::Closed | Ended::Holder(_) => 0,
        };
        if let Some(chan) = self.chan.upgrade() {
            chan.live.lock().remove(&self.id);
            let stats = &chan.stats;
            match why {
                Ended::Closed => ChanStats::bump(&stats.closed),
                Ended::Holder(_) => ChanStats::bump(&stats.ended_by_holder),
                Ended::Lost => ChanStats::bump(&stats.lost),
                Ended::Broken => ChanStats::bump(&stats.broken),
            }
            stats.lost_unsealed.fetch_add(lost, Ordering::AcqRel);
        }
        if lost > 0 {
            tracing::warn!(
                channel = format!("{:016x}", self.id),
                "{lost} emissions of {} (slot {}) were accepted and not yet sealed when the \
                 channel ended ({why:?}): they are lost, and are not sent again; emit again to \
                 open a new channel",
                self.space,
                self.slot
            );
        }
        self.keys.retire();
        // The ring closes with the last handle on its carrier: the frame layer's, and this one.
        self.tx.release_ring();
        self.carrier.lock().take();
        true
    }

    /// `RECEIVER_ADDED`: a receiver was judged in at the holder; its welcome is queued (the one
    /// welcome of the frame layer, the held node's own) and written when the ring's gate opens.
    fn receiver_added(&self, welcome: ReceiverWelcome) {
        // The holder does not say when a receiver goes: from the first one on, frames are sent.
        self.keys.live.receivers.fetch_max(1, Ordering::AcqRel);
        let (fresh, claim, since) = match welcome {
            ReceiverWelcome::Fresh => (true, false, None),
            ReceiverWelcome::Claim => (false, true, None),
            ReceiverWelcome::Since(seq) => (false, false, Some(seq)),
        };
        if let Some(chan) = self.chan.upgrade() {
            ChanStats::bump(&chan.stats.receivers_added);
        }
        if let Err(refused) = self.tx.welcome(fresh, claim, since, true, Instant::now()) {
            // The session already left the holder: the claim cannot be answered `Busy` now.
            if let Some(chan) = self.chan.upgrade() {
                ChanStats::bump(&chan.stats.claims_refused);
            }
            tracing::warn!(
                channel = format!("{:016x}", self.id),
                "a receiver that asks to be started again was not welcomed (the channel replayed \
                 within the last second): its session has no HELLO and ends; it asks again after \
                 {} ms",
                refused.retry_ms
            );
        }
    }

    /// `REKEY`: seal under `key` from the next frame.
    fn rekey(&self, key: [u8; 32], key_epoch: u32) {
        let mut held = self.keys.key.lock();
        if held.is_none() {
            return;
        }
        *held = Some((ChannelKey::from_bytes(key), key_epoch));
        drop(held);
        // After the key: a frame that sees the epoch moved finds the key it names.
        self.keys.live.key_epoch.store(key_epoch, Ordering::Release);
    }

    /// `CHAN_END`: the holder ended the channel (its trust moved, the grant was withdrawn, the
    /// holder is closing). No emission is taken from now; the `END` is written if it still can
    /// be, and the ring is dropped once it is out.
    fn end_by_holder(self: &Arc<Self>, reason: EndReason, text: Option<&str>) {
        if self.ended.swap(true, Ordering::AcqRel) {
            return;
        }
        tracing::info!(
            channel = format!("{:016x}", self.id),
            "the holder ended the channel of {} ({reason:?}): {}",
            self.space,
            text.unwrap_or("no words")
        );
        if let Some(key) = self.keys.current() {
            self.tx.end(&key);
        }
        let me = Arc::clone(self);
        let Some(chan) = self.chan.upgrade() else {
            me.stop(Ended::Holder(reason));
            return;
        };
        chan.tasks.spawn(async move {
            let _ = rt::timeout(END_WAIT, me.tx.flushed()).await;
            me.stop(Ended::Holder(reason));
        });
    }

    /// The app closes the channel: its `END`, and the checkpoint that lists it (signed like any
    /// other) are written, then the holder is told and frees the slot.
    pub(crate) async fn close(self: Arc<Self>) {
        if self.stopped.load(Ordering::Acquire) || self.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        self.ended.store(true, Ordering::Release);
        if let Some(key) = self.keys.current() {
            self.tx.end(&key);
        }
        let _ = rt::timeout(CLOSE_WAIT, self.tx.flushed()).await;
        // This end is stopped before the holder hears, so that what it counts is final then.
        self.stop(Ended::Closed);
        if let Some(node) = self.node.upgrade() {
            node.send_control(Record::ChanClose(ChanClose { id: self.id }));
        }
    }

    /// Close without waiting for anything the caller can await (a drop, a sequence limit): in the
    /// background if there is a runtime, else the channel is only stopped.
    pub(crate) fn close_at_holder(self: &Arc<Self>) {
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(Arc::clone(self).close());
            }
            Err(_) => {
                self.stop(Ended::Lost);
            }
        }
    }

    /// The holder will sign nothing more for this channel and no retry mends it: the holder is
    /// told the channel is closed (it frees the slot), and the app stops sealing.
    fn break_channel(self: &Arc<Self>) {
        if self.ended.swap(true, Ordering::AcqRel) {
            return;
        }
        self.stop(Ended::Broken);
        if let Some(node) = self.node.upgrade() {
            node.send_control(Record::ChanClose(ChanClose { id: self.id }));
        }
    }
}

// -- The holder as the checkpoints' signer ---------------------------------------------------------

/// The holder, asked for the signature of each checkpoint's message.
///
/// At most `outstanding` (4) requests are on the wire for a channel: a permit is held until the
/// request is **answered**, also when the writer gave up on it at the deadline, so the holder's
/// count and this one agree. The writer waits at most the holder's `sign_ms` (250 ms) for an
/// answer; a request the holder leaves unanswered for 1 s is the node's one-second rule (the
/// link is closed as silent and every channel is lost).
pub(crate) struct Client {
    node: Weak<Shared>,
    stats: Arc<ChanStats>,
    id: u64,
    witness: bool,
    deadline: Duration,
    permits: Arc<Semaphore>,
    channel: OnceLock<Weak<Delegated>>,
}

enum Verdict {
    /// Ask again after this long.
    Wait(Duration),
    Done(SignOutcome),
}

impl Client {
    pub(crate) fn new(
        node: &Arc<Shared>,
        stats: &Arc<ChanStats>,
        id: u64,
        limits: &ChanLimits,
        witness: bool,
    ) -> Client {
        Client {
            node: Arc::downgrade(node),
            stats: Arc::clone(stats),
            id,
            witness,
            deadline: Duration::from_millis(u64::from(limits.sign_ms).max(1)),
            permits: Arc::new(Semaphore::new((limits.outstanding as usize).max(1))),
            channel: OnceLock::new(),
        }
    }

    /// What a `CKPT_REFUSED` comes to.
    ///
    /// * `Rate`: wait what the holder says, when the deadline allows; else this checkpoint fails.
    /// * `EpochStale`: the holder re-keyed (its `REKEY` is applied as it arrives, in order);
    ///   this checkpoint fails and the next is built under the new key.
    /// * `Rewind`, `ListDiffers`: the holder will not sign this range, and for `Rewind` it has
    ///   signed a range that reaches `hi` already (a signature that came after the deadline: the
    ///   holder's `last_hi` moved). The range is **given up**: the next begins at its end, so the
    ///   holder is never asked for a range twice, and no frame is covered by a checkpoint that
    ///   does not list it (the signature that came late was never sent to a receiver, and the
    ///   frames of the range are never listed). Counted and logged.
    /// * the rest are bugs or attacks: counted, logged as errors, and the channel is closed.
    fn refused(&self, refused: &super::wire::CkptRefused, waited: Duration) -> Verdict {
        let words = refused.text.as_deref().unwrap_or("no words");
        match refused.reason {
            CkptReason::Rate => {
                let wait = Duration::from_millis(refused.retry_ms.unwrap_or(10).max(1));
                if waited + wait >= self.deadline {
                    ChanStats::bump(&self.stats.ckpt_deadline);
                    return Verdict::Done(SignOutcome::Retry);
                }
                ChanStats::bump(&self.stats.ckpt_rate_waits);
                Verdict::Wait(wait)
            }
            CkptReason::EpochStale => {
                ChanStats::bump(&self.stats.ckpt_stale);
                tracing::debug!(
                    channel = format!("{:016x}", self.id),
                    "a checkpoint was refused for a stale key epoch: the next is built under the \
                     holder's REKEY: {words}"
                );
                Verdict::Done(SignOutcome::Retry)
            }
            CkptReason::Rewind => {
                ChanStats::bump(&self.stats.ckpt_rewound);
                tracing::warn!(
                    channel = format!("{:016x}", self.id),
                    "the holder refused a checkpoint range as below one it signed (a signature \
                     that came after the deadline, or a holder that lost count): the range is \
                     given up and its frames are unchecked: {words}"
                );
                Verdict::Done(SignOutcome::Skip)
            }
            CkptReason::ListDiffers => {
                ChanStats::bump(&self.stats.ckpt_list_differs);
                tracing::warn!(
                    channel = format!("{:016x}", self.id),
                    "the holder's reader of the ring does not agree with the checkpoint's list \
                     (it was lapped): the range is given up and its frames are unchecked: {words}"
                );
                Verdict::Done(SignOutcome::Skip)
            }
            other => {
                tracing::error!(
                    channel = format!("{:016x}", self.id),
                    "the holder refused a checkpoint as {other:?}, which no retry mends (a bug of \
                     this app, or an attack): the channel is closed; the next emit opens another: \
                     {words}"
                );
                if let Some(channel) = self.channel.get().and_then(Weak::upgrade) {
                    channel.break_channel();
                }
                Verdict::Done(SignOutcome::Retry)
            }
        }
    }

    async fn sign_one(&self, request: &SignRequest<'_>) -> SignOutcome {
        let Some(node) = self.node.upgrade() else {
            return SignOutcome::Retry;
        };
        let started = Instant::now();
        let list = self.witness.then(|| list_octets(request.entries));
        loop {
            let left = self.deadline.saturating_sub(started.elapsed());
            let permit = match rt::timeout(left, Arc::clone(&self.permits).acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                _ => {
                    ChanStats::bump(&self.stats.ckpt_deadline);
                    return SignOutcome::Retry;
                }
            };
            let (id, key_epoch, message, octets) = (
                request.channel,
                request.key_epoch,
                request.message,
                request.octets,
            );
            let list = list.clone();
            let (tx, rx) = oneshot::channel();
            let asking = Arc::clone(&node);
            // The request is its own task: past the writer's deadline it stays counted until the
            // holder answers, and the one-second rule is the call's own.
            rt::spawn(async move {
                let answer = asking
                    .call(
                        |req| {
                            Record::CkptSign(CkptSign {
                                req,
                                id,
                                key_epoch,
                                message,
                                octets,
                                list,
                            })
                        },
                        None,
                        Expect::Signed,
                        Lane::Urgent,
                        Bound::Ordinary,
                    )
                    .await;
                drop(permit);
                let _ = tx.send(answer);
            });
            let left = self.deadline.saturating_sub(started.elapsed());
            match rt::timeout(left, rx).await {
                Err(_) | Ok(Err(_)) => {
                    ChanStats::bump(&self.stats.ckpt_deadline);
                    return SignOutcome::Retry;
                }
                Ok(Ok(Err(_lost))) => return SignOutcome::Retry,
                Ok(Ok(Ok(Answer::Signed(signature)))) => {
                    ChanStats::bump(&self.stats.ckpt_signed);
                    return SignOutcome::Signed(signature);
                }
                Ok(Ok(Ok(Answer::CkptRefused(refused)))) => {
                    match self.refused(&refused, started.elapsed()) {
                        Verdict::Wait(wait) => rt::sleep(wait).await,
                        Verdict::Done(outcome) => return outcome,
                    }
                }
                Ok(Ok(Ok(_))) => return SignOutcome::Retry,
            }
        }
    }
}

impl HolderSigner for Client {
    fn sign<'a>(&'a self, request: &'a SignRequest<'a>) -> CarrierFuture<'a, SignOutcome> {
        Box::pin(self.sign_one(request))
    }
}

/// The witnessed list of a checkpoint's frames: `seq0` (8 octets, big-endian) and the 16-octet
/// hash of each.
fn list_octets(entries: &[(u64, [u8; 16])]) -> Bytes {
    let mut out = BytesMut::with_capacity(entries.len() * 24);
    for (seq0, hash) in entries {
        out.extend_from_slice(&seq0.to_be_bytes());
        out.extend_from_slice(hash);
    }
    out.freeze()
}

// -- Many channels of one space ---------------------------------------------------------------------

/// The channels one attached space has open, one for each mode: `emit` finds its channel here, and
/// the first `emit` of a mode opens it (one open at a time for each mode, so concurrent first
/// emissions share it).
#[derive(Default)]
pub(crate) struct Emitters {
    slots: [ArcSwapOption<Delegated>; 3],
    opening: [tokio::sync::Mutex<()>; 3],
}

fn index(mode: ChannelMode) -> Option<usize> {
    match mode {
        ChannelMode::Latest => Some(0),
        ChannelMode::Reliable => Some(1),
        ChannelMode::Window => Some(2),
        ChannelMode::Ask => None,
    }
}

impl Emitters {
    /// The open channel of `mode`, opened if there is none.
    pub(crate) async fn channel(
        &self,
        node: &Arc<Shared>,
        space: &Name,
        mode: ChannelMode,
    ) -> Result<Arc<Delegated>, EmitError> {
        let Some(i) = index(mode) else {
            return Err(EmitError::FixRequest {
                why: "mode Ask is not a mode of emit: use Latest, Reliable or Window".into(),
            });
        };
        let live = |slot: &ArcSwapOption<Delegated>| slot.load_full().filter(|c| !c.is_ended());
        if let Some(channel) = live(&self.slots[i]) {
            return Ok(channel);
        }
        let _opening = self.opening[i].lock().await;
        if let Some(channel) = live(&self.slots[i]) {
            return Ok(channel);
        }
        let channel = node.chan.open(node, space, mode).await?;
        self.slots[i].store(Some(Arc::clone(&channel)));
        Ok(channel)
    }

    /// `channel` ended: the next emission opens another.
    pub(crate) fn forget(&self, channel: &Arc<Delegated>) {
        if let Some(i) = index(channel.mode) {
            let current = self.slots[i].load();
            if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, channel)) {
                self.slots[i].store(None);
            }
        }
    }

    /// The last handle on the space is gone: its channels are closed at the holder.
    pub(crate) fn close_all(&self) {
        for slot in &self.slots {
            if let Some(channel) = slot.swap(None) {
                channel.close_at_holder();
            }
        }
    }
}

// -- What the holder refuses with ----------------------------------------------------------------------

/// A host that made no ring, as an `EmitError`: by what the refusal says to do.
fn ring_failure(space: &Name, why: &RingRefused) -> EmitError {
    let text = why.to_string();
    match why.next() {
        NextStep::FixRequest | NextStep::FixName => EmitError::FixRequest { why: text },
        NextStep::AskOwner | NextStep::UseOwnerDevice => EmitError::NotWriter {
            space: space.clone(),
            why: text,
        },
        NextStep::RetryLater => EmitError::NotReady {
            space: space.clone(),
            why: text,
        },
        NextStep::FixLocal | NextStep::None => EmitError::Local { reason: text },
    }
}

/// A `CHAN_OPEN` that did not open, as the `EmitError` of SHAPES-ATTACH §4.6's table. `open` is how
/// many channels this app holds (what a `TooMany` was counted at).
pub(crate) fn emit_failure(
    failed: Failed,
    space: &Name,
    mode: ChannelMode,
    open: usize,
) -> EmitError {
    use super::error_map::AttachReason;
    let by_next = |next: NextStep, text: String| match next {
        NextStep::RetryLater => EmitError::NotReady {
            space: space.clone(),
            why: text,
        },
        NextStep::AskOwner | NextStep::UseOwnerDevice => EmitError::NotWriter {
            space: space.clone(),
            why: text,
        },
        NextStep::FixName | NextStep::FixRequest => EmitError::FixRequest { why: text },
        NextStep::FixLocal | NextStep::None => EmitError::Local { reason: text },
    };
    match failed {
        // 16 `NotWriter`, 17 `NotReady`, 23 `Local`, and the rest of the class: as held.
        Failed::Refused(Failure::Emit(e)) => e,
        Failed::Refused(Failure::Attach(a)) => match a.reason {
            AttachReason::NotGranted => EmitError::NotWriter {
                space: space.clone(),
                why: a.text,
            },
            AttachReason::AuthorsFull => EmitError::FixRequest {
                why: format!(
                    "seven apps already write {space} in mode {mode:?}: close one or use another \
                     mode"
                ),
            },
            AttachReason::OpenRefused => EmitError::FixRequest { why: a.text },
            AttachReason::TooMany => EmitError::TooLarge {
                what: "channels of one app",
                size: open + 1,
                max: open,
            },
            // `NotAttached`, `Busy`: retry; a holder that says to fix something else is believed.
            AttachReason::NotAttached | AttachReason::Busy => by_next(a.next, a.text),
            _ => by_next(a.next, a.text),
        },
        Failed::Refused(Failure::Unknown(u)) => by_next(u.next, u.text),
        Failed::Refused(other) => EmitError::Local {
            reason: format!(
                "the holder refused CHAN_OPEN with an error of another kind than emit's ({}): \
                 report it",
                other.text()
            ),
        },
        Failed::Lost => EmitError::NotReady {
            space: space.clone(),
            why: "the holder went away before it answered CHAN_OPEN: emit again once the holder \
                  is reached (retry)"
                .into(),
        },
        // The words name the holder and say what to do (R10, part B).
        Failed::Hung(text) => EmitError::Local { reason: text },
        Failed::Down(why) => EmitError::NotReady {
            space: space.clone(),
            why: why.into(),
        },
        Failed::Encode(e) => EmitError::FixRequest { why: e.to_string() },
    }
}
