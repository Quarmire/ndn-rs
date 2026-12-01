//! `Heap::emit`, and what the setup asks of the sender's frame layer (docs/specs/channel.md, The
//! verbs).
//!
//! `emit` passes the writer gate (this device's key stands as a **writer** of the space by the
//! entries held now), makes sure the channel of the emission's mode exists so asks can be answered,
//! and hands the message to that channel's [`TxChannel`]. The gate is passed again only when the
//! trust generation or the space's fold version moved, so the steady state of `emit` reads two
//! atomics and takes no log lock.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::answer::FRAME_MAX;
use super::carrier::CarrierSlot;
use super::channels::{Admitted, Cap, SendKey};
use super::delegate::EndWhy;
use super::local::Local;
use super::rings::Offered;
use super::standing::{Who, gate};
use super::tx::{
    Attempt, CheckpointSigner, Checkpointing, ClaimRefused, KeySource, Refused, Terms, TxChannel,
};
use super::verbs::{Author, EmitError, EmitOptions};
use super::wire::{ChanAsk, ChannelMode, SLOTS_MAX, carrier};
use crate::error::HeapError;
use crate::node::NodeInner;
use crate::rt::{self, Instant};
use crate::space::HeldHeap;

/// How long the close of a node waits for its channels' `END` frames to be written.
const END_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// What a call that would make a channel is told when the node ended its channels as it closes.
fn closed_error() -> EmitError {
    EmitError::Local {
        reason:
            "this node is closing: it has ended its channels and makes no other (it was closed, \
                 or handed to another process): emit through the holder that has the node now"
                .into(),
    }
}

/// Where a channel's key comes from: the node's table.
struct NodeKeys {
    node: Weak<NodeInner>,
    space: Name,
    mode: ChannelMode,
    /// The author slot of the channel (0: the node's own).
    slot: u16,
    /// This channel's message to the node's own readers ([`super::local`]).
    local: Local,
}

impl KeySource for NodeKeys {
    fn current(&self) -> Option<SendKey> {
        self.node
            .upgrade()?
            .chan
            .channels
            .current(&self.space, self.mode, self.slot)
    }

    fn exhausted(&self) {
        if let Some(node) = self.node.upgrade() {
            node.chan.channels.close(&self.space, self.mode, self.slot);
        }
    }

    fn checkpointing(&self) -> Option<Checkpointing> {
        let node = self.node.upgrade()?;
        #[cfg(test)]
        if node
            .chan
            .checkpoints_off
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        // A checkpoint is an Ed25519 signature by the device key the session Data is signed with:
        // a key of another algorithm sends none, and its sessions say so (`S_CKPT_MS` 0).
        (node.signer.sig_type() == ndn_packet::SignatureType::SignatureEd25519).then(|| {
            Checkpointing {
                signer: CheckpointSigner::Local(Arc::clone(&node.signer)),
                period: node.config.channel.period(),
            }
        })
    }

    fn local(&self) -> Option<&Local> {
        Some(&self.local)
    }
}

impl NodeInner {
    /// The sender of the channel `key` names (the channel of `(space, mode)` in author slot
    /// `slot`), made if there is none yet.
    pub(crate) fn chan_tx_for(
        &self,
        space: &Name,
        mode: ChannelMode,
        slot: u16,
        key: &SendKey,
        fold_version: Arc<std::sync::atomic::AtomicU64>,
    ) -> Arc<TxChannel> {
        let tx = &self.chan.tx;
        tx.get_or_make(space, mode, slot, key.id, || {
            TxChannel::new(
                mode,
                key,
                Arc::new(NodeKeys {
                    node: Arc::downgrade(&self.arc()),
                    space: space.clone(),
                    mode,
                    slot,
                    // This device's own item: its device and its person, in the channel's slot.
                    local: Local::new(
                        self.chan.rx.sink_set(),
                        space.clone(),
                        mode,
                        Author::shared(self.person_of(&self.device), self.device.clone()),
                        slot,
                    ),
                }),
                Arc::clone(&self.tasks),
                Arc::new(CarrierSlot::child_of(&tx.carrier)),
                Arc::clone(&tx.stats),
                self.chan.pool.clone(),
                fold_version,
                Arc::clone(&tx.big),
            )
        })
    }

    /// A receiver was judged in (`ChanAsk` `ask`, admitted as `admitted`): what the session says of
    /// this sender, and the frames that follow the session on the stream are queued (the channel's
    /// `welcome`). `Err`: the ask is an `ASK_NEW` claim the channel's replay limiter did not
    /// admit, and nothing was queued.
    pub(crate) fn chan_tx_welcome(
        &self,
        ask: &ChanAsk,
        admitted: &Admitted,
        ring: Option<&Arc<Offered>>,
    ) -> Result<Terms, ClaimRefused> {
        let fallback = || Terms {
            table: Vec::new(),
            window: (ask.mode == ChannelMode::Window).then_some(super::answer::WINDOW),
            frame_max: FRAME_MAX,
            seq: admitted.seq,
            ckpt_ms: 0,
        };
        let Some(key) = self
            .chan
            .channels
            .current(&ask.space, ask.mode, admitted.slot)
        else {
            return Ok(fallback());
        };
        let Some(held) = self.space_of(&ask.space) else {
            return Ok(fallback());
        };
        let version = held.log.lock().fold.version();
        let tx = self.chan_tx_for(&ask.space, ask.mode, admitted.slot, &key, version);
        // The channel's ring, offered before its first welcome frame: its carrier is the
        // channel's from here on, in place of the node's fixed route.
        if let Some(ring) = ring {
            tx.use_ring(Arc::clone(&ring.carrier));
        }
        let stream_path = ask.carriers.contains(&carrier::STREAM);
        let terms = tx.welcome(
            admitted.fresh,
            admitted.claim,
            ask.since,
            stream_path,
            Instant::now(),
        )?;
        // The table's own copy of the next sequence is what a re-key at the limit is decided on.
        self.chan
            .channels
            .note_seq(&ask.space, ask.mode, admitted.slot, terms.seq);
        Ok(terms)
    }

    /// End the channel of `(space, mode)` in author slot `slot`: its receivers are sent an `END` on
    /// the stream, sealed under the key in force (best effort; it never waits), and it answers no
    /// ask again; the other slots of the sender go on. Returns whether there was a channel. The
    /// node ends channels by [`Self::chan_close_space`] (its device is no writer of the space) and
    /// [`Self::chan_end_all`]; a channel ends by itself at its sequence limit.
    pub(crate) fn chan_close(&self, space: &Name, mode: ChannelMode, slot: u16) -> bool {
        let Some(ended) = self.chan.channels.close(space, mode, slot) else {
            return false;
        };
        if let Some(tx) = self.chan.tx.get(space, mode, slot) {
            tx.end(&ended.key());
        }
        true
    }

    /// End every channel of `space`, in every slot, as [`Self::chan_close`] ends one; returns the
    /// senders that were told to. A channel whose frames an attached app seals has no sender here:
    /// its [`Remote`](super::delegate::Remote) is told `why` instead (and ends it at the app).
    pub(crate) fn chan_close_space(&self, space: &Name, why: EndWhy) -> Vec<Arc<TxChannel>> {
        // The pairs of its `Ask` channels go with it: no query of the space opens again.
        self.chan.pairs.drop_space(space);
        let mut told = Vec::new();
        for (mode, slot, ended) in self.chan.channels.close_space(space) {
            if let Some(remote) = ended.remote() {
                remote.ended(why);
            }
            if let Some(tx) = self.chan.tx.get(space, mode, slot) {
                tx.end(&ended.key());
                told.push(tx);
            }
        }
        told
    }

    /// This device's channels end with the node: each sends its `END` (what waits on a stream is
    /// written first), and the table makes no channel after this (an ask that comes while the
    /// `END`s are written, from a receiver that was just told one, is refused). Returns when the
    /// frames are written, or after [`END_WAIT`]: a stream that takes none does not hold the
    /// node's close.
    pub(crate) async fn chan_end_all(&self) {
        let mut told = Vec::new();
        let mut spaces = std::collections::BTreeSet::new();
        for (space, mode, slot, ended) in self.chan.channels.close_all() {
            if let Some(remote) = ended.remote() {
                remote.ended(EndWhy::Closing);
            }
            if let Some(tx) = self.chan.tx.get(&space, mode, slot) {
                tx.end(&ended.key());
                told.push(tx);
            }
            spaces.insert(space);
        }
        // The pairs of the `Ask` channels go with them: no query of the space opens again.
        for space in &spaces {
            self.chan.pairs.drop_space(space);
        }
        let _ = rt::timeout(
            END_WAIT,
            futures::future::join_all(told.iter().map(|tx| tx.flushed())),
        )
        .await;
    }
}

impl HeldHeap {
    /// Send `bytes` to the receivers of this space's live channel of `opts.mode`, as the emission
    /// of `path` (relative to the space): ephemeral, never an entry (docs/specs/channel.md).
    ///
    /// `Latest` (the default) keeps the newest message per path: a newer emission replaces an
    /// older one that was not sent yet, and the call never waits. `Reliable` sends every message in
    /// order on the carrier's stream and waits for queue room when the queue is full
    /// ([`Congestion::Block`](crate::Congestion::Block)) or drops the oldest queued message
    /// ([`Congestion::Drop`](crate::Congestion::Drop)); a drop is a gap the receivers see.
    /// `Window` is `Reliable` plus a window the sender keeps for receivers that join later. With
    /// `opts.stand` the last emission of the path also stands for a receiver that joins within
    /// that lifetime. **A sender with no receiver sends nothing and returns at once** (a standing
    /// value and a window are still kept).
    ///
    /// **Your own readers are given the message too** (channel.md §17.11), and a `Reliable` or
    /// `Window` emission waits for every [`Congestion::Block`](crate::Congestion::Block) reader of
    /// this node (the default of [`HeldHeap::get`]) that has no room for it. A task that holds such an
    /// [`Items`](super::items::Items) and awaits `emit` waits for itself: read the `Items` in
    /// another task or in the same `select!`, or open the `get` with `Congestion::Drop`.
    ///
    /// # Errors
    ///
    /// Each [`EmitError`] says why and, by [`EmitError::next`], what to do: `NotWriter` (ask the
    /// owner), `NotReady` (retry), `TooLarge` (send less), `Congested` (retry), `NoStream`
    /// (`Latest`, or put), `FixRequest` (`Latest` with `Block`), `SequenceExhausted` (emit again),
    /// `Local` (fix this device).
    pub async fn emit(
        &self,
        path: &Name,
        mut bytes: Bytes,
        opts: EmitOptions,
    ) -> Result<(), EmitError> {
        if let Some(done) = self.emit_now(path, &mut bytes, &opts) {
            return done;
        }
        self.emit_waiting(path, bytes, opts).await
    }

    /// The part of [`Self::emit`] that awaits nothing: the options judged, then the emission on
    /// the sender this handle keeps ([`Self::emit_kept`]). `None`: the general path
    /// ([`Self::emit_waiting`]) decides. [`Heap::emit`](crate::Heap::emit) calls it on one
    /// snapshot of the space's cell, before it takes a reference on the cell.
    pub(crate) fn emit_now(
        &self,
        path: &Name,
        bytes: &mut Bytes,
        opts: &EmitOptions,
    ) -> Option<Result<(), EmitError>> {
        if let Err(e) = TxChannel::validate(opts) {
            return Some(Err(e));
        }
        self.emit_kept(opts.mode.channel(), path, bytes, opts)
    }

    /// [`Self::emit`] for an emission whose options [`Self::emit_now`] judged and which it did not
    /// take: the sender is looked up (or made), and a full queue is waited for.
    pub(crate) async fn emit_waiting(
        &self,
        path: &Name,
        mut bytes: Bytes,
        opts: EmitOptions,
    ) -> Result<(), EmitError> {
        let mode = opts.mode.channel();
        let now = Instant::now();
        for _ in 0..2 {
            let channel = self.sender(mode, 0, now)?;
            match channel.emit_taking(path, &mut bytes, &opts, now).await {
                Ok(()) => return Ok(()),
                Err(Refused::Error(e)) => return Err(e),
                // The channel ended (a re-judging, its sequence): the next one is made.
                Err(Refused::Gone) => {}
            }
        }
        Err(EmitError::NotReady {
            space: self.inner.name.clone(),
            why: "the channel ended while this emission was made".into(),
        })
    }

    /// The emission on the sender this handle keeps, if it is still the node's and passes the
    /// writer gate, with no reference counted on it and nothing awaited. `None`: there is no such
    /// sender, the message must wait for room, or the channel ended; the general path decides.
    fn emit_kept(
        &self,
        mode: ChannelMode,
        path: &Name,
        bytes: &mut Bytes,
        opts: &EmitOptions,
    ) -> Option<Result<(), EmitError>> {
        let node = &self.node;
        let generation = node.judge.generation();
        let tried = self.inner.senders.with(&node.chan.tx, mode, |held| {
            let live = held.gate_valid(generation)
                && !held
                    .live()
                    .closed
                    .load(std::sync::atomic::Ordering::Acquire);
            if !live {
                return None;
            }
            // The stamp of the emission (`TxChannel::stamp`): the coarse clock where every use of
            // it is liveness or cost, the precise one for the rest.
            let stamp = held.stamp(opts, bytes.len());
            match held.attempt(path, bytes, opts, stamp) {
                Ok(Attempt::Done { kick, carrier }) => {
                    // The writer runs after the cache is released: it calls the carrier.
                    let runner = kick.any().then(|| Arc::clone(held));
                    Some(Ok((runner, kick, carrier, stamp.now)))
                }
                Ok(Attempt::Wait(_) | Attempt::WaitLocal(_)) | Err(Refused::Gone) => None,
                Err(Refused::Error(e)) => Some(Err(e)),
            }
        })??;
        let (runner, kick, carrier, now) = match tried {
            Ok(done) => done,
            Err(e) => return Some(Err(e)),
        };
        if let Some(runner) = runner {
            runner.run(kick, carrier.as_ref(), now);
        }
        Some(Ok(()))
    }

    /// The sender of the channel of `mode` in author slot `slot`, after the writer gate. The node's
    /// own channel (slot 0) is made by the first emission; a slot of an app is made by
    /// [`Self::open_slot`] and is never made here: a slot that is not open is `NotReady`.
    fn sender(
        &self,
        mode: ChannelMode,
        slot: u16,
        now: Instant,
    ) -> Result<Arc<TxChannel>, EmitError> {
        let space = &self.inner.name;
        let node = &self.node;
        let generation = node.judge.generation();
        // Read before the sender is looked up: a replacement that races leaves the entry stale.
        let senders_at = node.chan.tx.epoch();
        if let Some(held) = node.chan.tx.get(space, mode, slot)
            && held.gate_valid(generation)
            && !held
                .live()
                .closed
                .load(std::sync::atomic::Ordering::Acquire)
        {
            if slot == 0 {
                self.inner.senders.keep(senders_at, mode, &held);
            }
            return Ok(held);
        }
        let (judged_at, audience, version) = self.writer_gate(generation)?;
        let key = if slot == 0 {
            node.chan
                .channels
                .open(space, mode, audience, judged_at, now)
                .map_err(|cap: Cap| match cap {
                    Cap::Closed => closed_error(),
                    Cap::Slots => EmitError::TooLarge {
                        what: "live author slots of this space and mode (AuthorsFull: close one, or write another mode)",
                        size: SLOTS_MAX + 1,
                        max: SLOTS_MAX,
                    },
                    _ => EmitError::TooLarge {
                        what: "channels of this device",
                        size: super::channels::CHANNELS_PER_SENDER + 1,
                        max: super::channels::CHANNELS_PER_SENDER,
                    },
                })?
        } else {
            node.chan
                .channels
                .current(space, mode, slot)
                .ok_or_else(|| EmitError::NotReady {
                    space: space.clone(),
                    why: format!(
                        "author slot {slot} of this space's {mode:?} channel is not open: it was \
                         closed, or this device never opened it"
                    ),
                })?
        };
        let channel = node.chan_tx_for(space, mode, slot, &key, version);
        channel.set_gate(judged_at.0, judged_at.1);
        if slot == 0 {
            self.inner.senders.keep(senders_at, mode, &channel);
        }
        Ok(channel)
    }

    /// The writer gate of `emit` and of opening a slot, and what a channel made now is judged under:
    /// `(trust generation, fold version)` as read, the audience epoch in force in a sealed space,
    /// and the fold version to watch.
    #[allow(clippy::type_complexity)]
    pub(super) fn writer_gate(
        &self,
        generation: u64,
    ) -> Result<
        (
            (u64, u64),
            Option<crate::wire::EpochId>,
            Arc<std::sync::atomic::AtomicU64>,
        ),
        EmitError,
    > {
        let space = &self.inner.name;
        let log = self.inner.log.lock();
        let version = log.fold.version();
        let judged_at = (
            generation,
            version.load(std::sync::atomic::Ordering::SeqCst),
        );
        gate(&log, &self.node.judge, Who::Writer, "live data").map_err(|e| match e {
            HeapError::NotReady { why, .. } => EmitError::NotReady {
                space: space.clone(),
                why,
            },
            HeapError::NotAllowed { why, .. } => EmitError::NotWriter {
                space: space.clone(),
                why,
            },
            other => EmitError::Local {
                reason: other.to_string(),
            },
        })?;
        let audience = if log.sealed() {
            match log.fold.in_force() {
                Some(epoch) => Some(epoch),
                None => {
                    return Err(EmitError::NotReady {
                        space: space.clone(),
                        why: "this sealed space holds no epoch in force yet".into(),
                    });
                }
            }
        } else {
            None
        };
        Ok((judged_at, audience, version))
    }

    /// Open a channel of `mode` in a new author slot of this space (SHAPES-RING §4.4): the number is
    /// the holder's next, from 1, and is never given again. The slot has its own channel id, key,
    /// sequence, name table and checkpoint stream; receivers learn it from the announce and from
    /// the answers' `S_SLOTS`. The node's own channel is slot 0 and is made by `emit`. This is
    /// the holder's call for an attached app (stage 7); the writer gate is `emit`'s.
    ///
    /// # Errors
    ///
    /// `NotWriter` and `NotReady` as `emit`; `TooLarge` when the space and mode have 8 live slots
    /// already, **slot 0 counted whether it is live or not** (the node's own channel keeps its
    /// place: at most seven slots of apps; `AuthorsFull`: close one or write another mode) or the
    /// device keeps 128 channels in slots of apps; `Local` after 65,535 slot numbers (`TooMany`:
    /// restart the holder);
    /// `FixRequest` for `Ask`, which is no mode of `emit`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn open_slot(&self, mode: ChannelMode) -> Result<u16, EmitError> {
        if mode == ChannelMode::Ask {
            return Err(EmitError::FixRequest {
                why: "an author slot is for the modes `emit` sends in (Latest, Reliable, Window), \
                      not Ask"
                    .into(),
            });
        }
        let generation = self.node.judge.generation();
        let (judged_at, audience, _) = self.writer_gate(generation)?;
        self.node
            .chan
            .channels
            .open_slot(&self.inner.name, mode, audience, judged_at, Instant::now())
            .map(|(slot, _)| slot)
            .map_err(|cap| match cap {
                Cap::Closed => closed_error(),
                Cap::Slots => EmitError::TooLarge {
                    what: "live author slots of this space and mode (AuthorsFull: close one, or write another mode)",
                    size: SLOTS_MAX + 1,
                    max: SLOTS_MAX,
                },
                Cap::Delegated => EmitError::TooLarge {
                    what: "channels of the apps of this device",
                    size: super::channels::DELEGATED_PER_SENDER + 1,
                    max: super::channels::DELEGATED_PER_SENDER,
                },
                _ => EmitError::Local {
                    reason: "this space and mode gave all 65,535 author slot numbers in this \
                             holder's life (TooMany)"
                        .into(),
                },
            })
    }

    /// `emit` on the channel of author slot `slot` (0 is the node's own, which `emit` is). The same
    /// gate, modes and refusals; a slot that is not open is `NotReady`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn emit_slot(
        &self,
        slot: u16,
        path: &Name,
        mut bytes: Bytes,
        opts: EmitOptions,
    ) -> Result<(), EmitError> {
        if slot == 0 {
            return self.emit(path, bytes, opts).await;
        }
        TxChannel::validate(&opts)?;
        let mode = opts.mode.channel();
        let now = Instant::now();
        for _ in 0..2 {
            let channel = self.sender(mode, slot, now)?;
            match channel.emit_taking(path, &mut bytes, &opts, now).await {
                Ok(()) => return Ok(()),
                Err(Refused::Error(e)) => return Err(e),
                Err(Refused::Gone) => {}
            }
        }
        Err(EmitError::NotReady {
            space: self.inner.name.clone(),
            why: "the channel ended while this emission was made".into(),
        })
    }

    /// End the channel of `mode` in author slot `slot`: its receivers are sent an `END`, and the
    /// sender's other slots go on. Returns whether there was one. The number is not given again.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn close_slot(&self, mode: ChannelMode, slot: u16) -> bool {
        self.node.chan_close(&self.inner.name, mode, slot)
    }
}
