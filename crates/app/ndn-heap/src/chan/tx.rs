//! The sender's frame layer: one [`TxChannel`] per channel, and the combining writer that turns
//! emissions into frames (docs/specs/channel.md, Batching).
//!
//! **No timer decides when a frame leaves.** A channel has two lanes, the datagram lane and the
//! stream lane, each with a pending set and a `writing` flag.
//!
//! 1. An emission takes the next sequence **under the channel's lock** (so the order of a queue is
//!    the order of the sequences, and a message that is dropped leaves a gap a receiver sees) and
//!    joins the pending set. `Latest`: one slot per name id; a newer message replaces an unsent older
//!    one, whose sequence is simply never sent. `Reliable`, `Window`: a FIFO bounded by
//!    [`QUEUE_BYTES`].
//! 2. If the datagram lane's `writing` flag is clear the caller sets it and **is the writer**: it
//!    packs messages of consecutive sequences into a frame up to the carrier's room or 255
//!    messages, seals it **once**, hands it to the carrier, and goes on for up to [`COMBINE_MAX`]
//!    frames; it then re-checks the pending set under the lock that clears the flag. What is left
//!    is given to the carrier's writer task ([`Carrier::on_ready`]), which drains with no bound.
//!    A message that arrives while the flag is set waits for the writer, which looks again before it
//!    clears the flag. So an idle link sees one message leave at once, inline, as a one-message
//!    frame, and a batch forms only while the writer is busy or the carrier refused with `Full`.
//! 3. The stream lane is drained by a task of the node (a `Reliable` frame may wait on flow
//!    control, which an emitter that must not be cancelled cannot do): `emit` with
//!    [`Congestion::Block`] waits for **queue room**, with [`Congestion::Drop`] it drops the oldest
//!    queued message at [`QUEUE_BYTES`] and counts it.
//!
//! A message stays in its queue until the frame that carries it was handed to the carrier: a frame
//! the carrier refused loses nothing, and a message replaced while its frame was sealed is not
//! sent twice. Every frame sent is recorded in the ring of sent-frame hashes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_security::Signer;
use ndn_transport::{FramePool, SideClass, SideKind};
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::aead::{Aead, FrameCipher};
use super::carrier::{Carrier, CarrierFuture, CarrierRefused, CarrierSlot};
use super::channels::{Live, SendKey};
use super::checkpoint;
use super::control::Control;
use super::frag::{
    self, FRAGMENT_CHECKPOINT_OCTETS, LargeBudget, VALUE_MAX, checkpoints_between, fragment_size,
    fragments_of,
};
use super::frame::{self, Header};
use super::history::{Held, History, StandFull, Standing};
use super::hub::Counter;
use super::items::Sink;
use super::limits::{self, FRAME_OVERHEAD, MESSAGE_DEFAULT, MIN_FRAME_LEN, NAME_MAX};
use super::local::Local;
use super::message::{MessageWriter, Origin, OutMessage, WriteError};
use super::queues::{Fifo, FragPart, Item, LatestSet, Pending, weight};
use super::ring::{SentFrames, frame_hash};
use super::table::{self, Full, NameTooLong, Table, Use};
use super::varint;
use super::verbs::{Congestion, EmitError, EmitOptions, Mode, STAND_MAX, Window};
use super::verify::{CHANNEL_BYTES, HOLD_BYTES, UNCOVERED_FRAMES, UNCOVERED_OCTETS};
use super::wire::{self, ChannelMode};
use crate::rt::{Instant, Tasks, sleep};

/// Frames one emitter writes before it hands what is left to the carrier's writer task.
pub(crate) const COMBINE_MAX: usize = 4;

/// A message that follows another one the emitter wrote inline within this long is a loop of
/// emissions: it asks the carrier for a call back, so that the ones after it queue and leave
/// together. A message after a longer pause is isolated and asks for none (a call back is a wake of
/// the carrier's writer task). Not a timer: no frame waits for it; it only decides whether a
/// message that finds the writer idle is the first of a burst. A round trip over a link is longer.
pub(crate) const BURST_GAP: Duration = Duration::from_micros(50);

/// Payload octets a queue holds: 1 MiB.
pub(crate) const QUEUE_BYTES: usize = 1 << 20;

/// Frame octets a sender writes after the last checkpoint before it queues the next behind what
/// waits, whatever the clock says: an eighth of what a receiver accepts unverified
/// ([`UNCOVERED_OCTETS`], 4 MiB), 512 KiB. A receiver holds, and at twice that ends the session,
/// for the frames and octets accepted since its last verified checkpoint, not for time
/// (channel.md §15.7), so an honest sender cuts its stream by what it wrote. What a receiver finds
/// uncovered when a checkpoint arrives is what was written since the previous one was taken: the
/// trigger, the frame that crossed it (at most [`limits::STREAM_FRAME_DEFAULT`]) and what the FIFO
/// held ahead of the checkpoint (at most [`FIFO_CUT_MAX`]: the FIFO itself queues a checkpoint
/// once [`CHECKPOINT_OCTETS`] of frame octets are queued since the last, [`State::cut_if_due`]),
/// under the bound of the reader's slots and of its hold ([`CHANNEL_BYTES`], [`HOLD_BYTES`]) by
/// construction: 0.5 + 1 + 1.5 = 3 MiB of 4 MiB. It was a quarter (1 MiB) while the reader's
/// bound was 2 MiB for the sealed copy and the opened frame together, which an honest burst
/// crossed (channel.md §13.12 item 82, closed). One signature for each 512 KiB written at most:
/// about 2,000 a second at 1 GB/s.
pub(crate) const CHECKPOINT_OCTETS: usize = UNCOVERED_OCTETS / 8;

/// Frames written after the last checkpoint before the next is queued: a quarter of what a
/// receiver accepts unverified ([`UNCOVERED_FRAMES`]), 1,024. A frame holds up to 255 messages;
/// the FIFO ahead of a checkpoint holds at most 1 MiB of payload, so a message under two octets
/// on average is the only way past the frame bound.
pub(crate) const CHECKPOINT_FRAMES: usize = UNCOVERED_FRAMES / 4;

/// Octets written with no checkpoint taken after which the datagram lane waits for one: half of
/// what a receiver accepts unverified, four times the trigger ([`CHECKPOINT_OCTETS`]). The frames
/// the lane writes before it waits, the one in flight (at most [`FRAME_CAP`]) and what the stream's
/// FIFO holds ahead of the checkpoint ([`FIFO_CUT_MAX`]) stay under the bound (asserted below).
pub(crate) const GATE_OCTETS: usize = UNCOVERED_OCTETS / 2;

/// Frames written with no checkpoint taken after which the datagram lane waits for one.
pub(crate) const GATE_FRAMES: usize = UNCOVERED_FRAMES / 2;

/// Where a checkpoint goes in a `Window` replay: after every [`CHECKPOINT_OCTETS`] of replayed
/// messages (their header and name counted, [`REPLAY_HEADER_MAX`], as the FIFO counts what it
/// queues) or [`CHECKPOINT_FRAMES`] replayed messages (a message may be a frame of its own), none
/// after the last, and none counted across a message that is fragmented (its fragments carry
/// their own, §19.4 item 3).
#[derive(Default)]
struct ReplayCuts {
    octets: usize,
    messages: usize,
}

impl ReplayCuts {
    /// Whether a checkpoint goes after a replayed message of `len` octets.
    fn after(&mut self, len: usize, fragmented: bool, last: bool) -> bool {
        if fragmented {
            *self = Self::default();
            return false;
        }
        self.octets += len;
        self.messages += 1;
        if last || (self.octets < CHECKPOINT_OCTETS && self.messages < CHECKPOINT_FRAMES) {
            return false;
        }
        *self = Self::default();
        true
    }
}

/// What a replayed message takes inside a frame beside its payload and its name: the flags, the
/// id, the original sequence, the name's header and the payload's length, at their longest.
pub(crate) const REPLAY_HEADER_MAX: usize = 17;

/// The most frame octets the FIFO holds ahead of a checkpoint it queued: it queues one once
/// [`CHECKPOINT_OCTETS`] of frame octets are queued since the last
/// ([`Fifo::octets_since_checkpoint`](super::queues::Fifo::octets_since_checkpoint): messages with
/// their inline names, frame headers and tags, control frames), and the push that crossed the
/// line is at most one frame. The weight of the FIFO's payload ([`QUEUE_BYTES`]) says nothing of
/// this: a message of 8 octets under a 255-octet name is 267 octets of frame (channel.md §15.3).
pub(crate) const FIFO_CUT_MAX: usize = CHECKPOINT_OCTETS + limits::STREAM_FRAME_DEFAULT;

const _: () = assert!(
    CHECKPOINT_OCTETS + limits::STREAM_FRAME_DEFAULT + FIFO_CUT_MAX <= CHANNEL_BYTES
        && CHECKPOINT_OCTETS + limits::STREAM_FRAME_DEFAULT + FIFO_CUT_MAX <= HOLD_BYTES
        && CHECKPOINT_OCTETS + limits::STREAM_FRAME_DEFAULT + FIFO_CUT_MAX <= UNCOVERED_OCTETS,
    "a checkpoint queued at the trigger, behind the FIFO's cut and a frame, is under the \
     receiver's bound: its slots, its hold and what it accepts unverified"
);

const _: () = assert!(
    GATE_OCTETS + FRAME_CAP + FIFO_CUT_MAX <= CHANNEL_BYTES
        && GATE_OCTETS + FRAME_CAP + FIFO_CUT_MAX <= HOLD_BYTES
        && GATE_OCTETS + FRAME_CAP + FIFO_CUT_MAX <= UNCOVERED_OCTETS,
    "what the datagram lane writes before it waits for a checkpoint, a frame in flight and the \
     FIFO ahead of that checkpoint are under the receiver's bound"
);

/// The largest datagram frame a session names (`S_FRAME_MAX`): what the default `path_mtu_max` of
/// the link (9,000) carries.
pub(crate) const FRAME_CAP: usize = 9_000;

/// When a `Drop` emission that found the queue full of what cannot be dropped may try again.
pub(crate) const CONGESTED_RETRY: Duration = Duration::from_millis(100);

/// The shortest time between two replays to receivers that are not new, per channel: the window
/// replay of an ask with `ASK_SINCE`, and the welcome (`HELLO`, binds, standing values, replay)
/// of an ask whose `ASK_NEW` the sender cannot check (a [claim](super::channels::Admitted::claim)).
pub(crate) const SINCE_REPLAY_EVERY: Duration = Duration::from_secs(1);

/// Sequences are below this: 2^62 − 1, the largest value of the varint in which `HELLO` and a
/// replayed message carry a sequence (and so below the frame's own limit of 2^63).
pub(crate) const SEQ_END: u64 = varint::MAX;

/// The room a channel's bookkeeping needs in the sequences before it refuses, after the check
/// that found room has been passed: a new name frees up to `NAMES_PER_CHANNEL` idle ids (an
/// `UNBIND` each) and binds one (a `BIND`), the checkpoints [`State::cut_if_due`] queues among
/// those frames (one for each [`CHECKPOINT_FRAMES`]), the message itself, and the `END` the last
/// sequences are kept for. The `END`'s own checkpoint is **not** kept for: `push_checkpoint`
/// refuses `Why::End` under the same test as every other, so an `END` sent at the limit has no
/// checkpoint after it and a receiver ends `Unverifiable` and not `Closed` (unreachable: `SEQ_END`
/// is 2^62, a channel gets there after 4.6e18 sequences, and a sequence past it is not a varint).
/// The checks run before a bind, not after it, so this is what a bind may take beyond them.
pub(crate) const SEQ_HEADROOM: u64 =
    limits::NAMES_PER_CHANNEL + limits::NAMES_PER_CHANNEL / CHECKPOINT_FRAMES as u64 + 8;

/// Who makes the signature of a checkpoint: the key of this node, or the holder for a channel an
/// attached app seals (SHAPES-RING §6.3, "The seam").
#[derive(Clone)]
pub(crate) enum CheckpointSigner {
    /// The device key the session Data is signed with, here and now. It signs Ed25519
    /// synchronously.
    Local(Arc<dyn Signer>),
    /// The holder signs the 92-octet message on request; the writer waits for the answer.
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    Holder(Arc<dyn HolderSigner>),
}

/// What a checkpoint asks of the holder that signs for an attached app's channel.
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
pub(crate) struct SignRequest<'a> {
    /// The channel.
    pub(crate) channel: u64,
    /// The key epoch the checkpoint's frame is sealed under (the message names it too).
    pub(crate) key_epoch: u32,
    /// The 92 octets the signature covers ([`checkpoint::signed_message`]).
    pub(crate) message: [u8; checkpoint::MESSAGE_LEN],
    /// The octets of the frames the checkpoint lists: what the holder's rate counts.
    pub(crate) octets: u64,
    /// The frames listed, `(seq0, hash)`: the list a witnessed channel sends along.
    pub(crate) entries: &'a [(u64, [u8; 16])],
}

/// What a holder's answer came to.
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignOutcome {
    /// The signature.
    Signed([u8; checkpoint::SIG_LEN]),
    /// None now (no answer in time, a stale key, a rate to wait out): the frames stay in the ring
    /// for the next checkpoint.
    Retry,
    /// None, ever, for this range (the holder will not sign it again, or lost the frames it
    /// read): the range is given up, the next begins past it, and what it would have listed is
    /// unchecked.
    Skip,
}

/// The holder, as a checkpoint's signer: the attach layer's implementation over the app's link.
/// It never blocks the writer's thread; the writer awaits it where the synchronous call was.
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
pub(crate) trait HolderSigner: Send + Sync {
    /// Ask for the signature `request` names.
    fn sign<'a>(&'a self, request: &'a SignRequest<'a>) -> CarrierFuture<'a, SignOutcome>;
}

/// What a sender signs its checkpoints with, and how often (docs/specs/channel.md, Checkpoints).
#[derive(Clone)]
pub(crate) struct Checkpointing {
    /// Who signs.
    pub(crate) signer: CheckpointSigner,
    /// The checkpoint period (1 ms to 2 s).
    pub(crate) period: Duration,
}

/// Where a channel's key comes from, and whom to tell when the sequence ran out.
pub(crate) trait KeySource: Send + Sync {
    /// The channel's id, key epoch and frame key now; `None` when the channel is gone.
    fn current(&self) -> Option<SendKey>;
    /// The channel used its last sequence: end it (a new one begins with the next emission).
    fn exhausted(&self);
    /// How this sender signs checkpoints; `None`: it sends none (a signer that is not Ed25519, or a
    /// sender with no key store). Read once, when the channel is made.
    fn checkpointing(&self) -> Option<Checkpointing> {
        None
    }
    /// The node's own readers of this channel's messages (the local feed, [`super::local`]); `None`
    /// for a channel whose sender has no node to read it.
    fn local(&self) -> Option<&Local> {
        None
    }
}

/// What the frame layer counted.
#[derive(Default)]
pub(crate) struct TxStats {
    /// Emissions accepted for sending.
    pub(crate) emitted: Counter,
    /// Frames handed to the carrier as datagrams.
    pub(crate) datagram_frames: Counter,
    /// Frames handed to the carrier on the stream.
    pub(crate) stream_frames: Counter,
    /// Messages in the frames handed over (control frames not counted).
    pub(crate) messages: Counter,
    /// Messages a newer one of the same name replaced before they were sent (`Latest`).
    pub(crate) replaced: Counter,
    /// Messages dropped because the queue was at [`QUEUE_BYTES`].
    pub(crate) dropped: Counter,
    /// Times the carrier refused a datagram with `Full`.
    pub(crate) full: Counter,
    /// Messages re-packed or moved to the stream because the path's size fell.
    pub(crate) resized: Counter,
    /// Messages dropped because the carrier or the channel was gone.
    pub(crate) lost_closed: Counter,
    /// Emissions that had no receiver or no carrier to go to (nothing was sent).
    pub(crate) unrouted: Counter,
    /// Binds sent.
    pub(crate) binds: Counter,
    /// Unbinds sent.
    pub(crate) unbinds: Counter,
    /// Frames the sender could not seal (never expected).
    pub(crate) seal_failed: Counter,
    /// Replayed messages (standing and window) queued for a new session.
    pub(crate) replayed: Counter,
    /// Window replays asked for with `ASK_SINCE` and not queued: within a second of the last, or
    /// more than the queue holds.
    pub(crate) replay_refused: Counter,
    /// Frames by the messages they carry: 1, 2, 3-4, 5-8, 9-16, 17-32, 33-64, 65-128, 129-255.
    pub(crate) by_count: [Counter; 9],
    /// Checkpoints signed and sent (each is one Ed25519 signature).
    pub(crate) checkpoints: Counter,
    /// Of those, ones that listed no frame (the 5 s keep-alive, or one that followed a frame an
    /// earlier checkpoint already covered).
    pub(crate) empty_checkpoints: Counter,
    /// Checkpoints that could not be signed or sealed (never expected: the frames they would have
    /// covered stay in the ring for the next).
    pub(crate) checkpoint_failed: Counter,
    /// Frames no checkpoint can cover: the ring forgot them (4,096 frames or 4 MiB between two
    /// checkpoints) or they lie below the range the checkpoint could vouch for.
    pub(crate) unchecked: Counter,
    /// Messages sent as a run of fragments (channel.md §19).
    pub(crate) fragmented: Counter,
    /// Fragments queued (a frame each, a sequence each).
    pub(crate) fragments: Counter,
    /// Messages the `Window` could not keep because they are over its octet limit.
    pub(crate) window_oversize: Counter,
}

impl TxStats {
    fn note_frame(&self, class: SideClass, count: usize) {
        match class {
            SideClass::Datagram => self.datagram_frames.bump(),
            SideClass::Stream => self.stream_frames.bump(),
        }
        self.messages.add(count as u64);
        let bucket = match count {
            0 | 1 => 0,
            2 => 1,
            3..=4 => 2,
            5..=8 => 3,
            9..=16 => 4,
            17..=32 => 5,
            33..=64 => 6,
            65..=128 => 7,
            _ => 8,
        };
        if count > 0 {
            self.by_count[bucket].bump();
        }
    }
}

/// Why a [`TxChannel`] did not take an emission.
#[derive(Debug)]
pub(crate) enum Refused {
    /// The channel ended (closed, expired or re-judged away): the caller finds or makes another.
    Gone,
    /// The emission itself is refused.
    Error(EmitError),
}

impl From<EmitError> for Refused {
    fn from(e: EmitError) -> Self {
        Refused::Error(e)
    }
}

/// What a new receiver's session is given by the sender.
#[derive(Clone, Debug)]
pub(crate) struct Terms {
    /// The name table bound so far: at most 64 binds and 4 KiB; the rest follow as `BIND` frames.
    pub(crate) table: Vec<wire::Bind>,
    /// `Window` mode: what is replayed.
    pub(crate) window: Option<wire::Window>,
    /// The largest datagram frame the sender sends.
    pub(crate) frame_max: u64,
    /// The next sequence the sender will use.
    pub(crate) seq: u64,
    /// The checkpoint period in milliseconds, or 0 when this sender sends no checkpoints (its
    /// carrier has no stream to carry them, or its key does not sign Ed25519): the session says
    /// so, and a receiver does not wait for one.
    pub(crate) ckpt_ms: u64,
}

/// What a welcome queues on the stream (decided before anything is queued).
#[derive(Default)]
struct Plan {
    /// `HELLO`, the binds the session's table did not take and the standing values.
    hello: bool,
    /// The replay of the window.
    replay: bool,
    /// Something is queued: the stream's frames wait for this receiver's route.
    arm: bool,
}

/// An `ASK_NEW` claim the channel's replay limiter did not admit ([`TxChannel::welcome`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClaimRefused {
    /// How long to wait before asking again, in milliseconds.
    pub(crate) retry_ms: u64,
    /// The channel replayed to a receiver within [`SINCE_REPLAY_EVERY`] (otherwise its stream's
    /// queue had no room for the welcome).
    pub(crate) soon: bool,
}

/// What the checkpoint writer keeps between checkpoints.
#[derive(Default)]
struct Ckpt {
    /// One past the last sequence the last checkpoint covered: the next begins here.
    hi: u64,
    /// Checkpoint items queued on the stream and not yet written. A new one is not queued while
    /// one waits: it lists everything sent by the time it is written.
    queued: u32,
    /// The period timer is running: it was armed by the first frame sent since the last
    /// checkpoint and fires one period after it.
    armed: bool,
    /// When a checkpoint was last queued or written (the later), or the channel was made: the
    /// next is not queued within half a period of it ([`TxChannel::push_checkpoint`]).
    last: Option<Instant>,
    /// Octets and frames recorded in the ring since the last checkpoint was written (what no
    /// checkpoint has covered: [`CHECKPOINT_OCTETS`], [`CHECKPOINT_FRAMES`]).
    octets: usize,
    frames: usize,
    /// The datagram lane stopped for a checkpoint ([`TxChannel::datagram_gated`]): the writer of
    /// the checkpoint starts it again.
    gated: bool,
}

/// What asks for a checkpoint ([`TxChannel::push_checkpoint`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
    /// The period's timer.
    Period,
    /// Frames or octets written since the last checkpoint reached [`CHECKPOINT_OCTETS`] or
    /// [`CHECKPOINT_FRAMES`] (or, for the datagram lane, the gate).
    Octets,
    /// An idle channel's liveness checkpoint.
    Idle,
    /// The channel ended: its `END` needs a checkpoint after it.
    End,
    /// A fragmented message's checkpoint between two of its fragments: queued with the message
    /// whatever the period and the half-period rule say (channel.md §19.4).
    Fragment,
}

/// Why a checkpoint was not queued.
enum NotQueued {
    /// This channel sends none (no signer), or its sequences are nearly out.
    Never,
    /// One waits in the FIFO already.
    Waiting,
    /// The last was queued or written less than half a period ago: this much is left of it.
    Soon(Duration),
}

/// What an emission asks the caller to do once the lock is released.
#[derive(Default)]
pub(crate) struct Kick {
    /// The caller is the datagram lane's writer.
    datagram: bool,
    /// The stream lane's `writing` flag was set for a task the caller must spawn.
    stream: bool,
}

/// The instant an emission is stamped with ([`TxChannel::stamp`]), and whether it was read from
/// the coarse clock.
#[derive(Clone, Copy)]
pub(crate) struct Stamp {
    pub(crate) now: Instant,
    coarse: bool,
}

impl Stamp {
    /// A stamp that is as exact as `now` is.
    pub(crate) fn precise(now: Instant) -> Stamp {
        Stamp { now, coarse: false }
    }

    /// A stamp read from the coarse clock.
    pub(crate) fn coarse(now: Instant) -> Stamp {
        Stamp { now, coarse: true }
    }

    /// The instant a bind made by this emission is stamped with: the precise clock when the stamp
    /// is coarse (a bind is rare, and the table measures `BIND_WINDOW` from it), else `now`.
    fn bound_at(self) -> Instant {
        if self.coarse {
            Instant::now()
        } else {
            self.now
        }
    }
}

/// The carrier an emission reads from the channel's state, and the two answers it asks of it for
/// every message: [`Carrier::has_stream`] and [`Carrier::stream_frame_max`], read once when the
/// carrier is read at its [`CarrierSlot::generation`] and held for as long as that generation is
/// the slot's. **The contract this keeps** (the carriers of this tree each answer one value for
/// the life of an attachment: a link's configuration, the face's medium and its grant): a carrier
/// whose answers change is set again in its slot (a new generation). What a frame is built to
/// (`pack_stream`, `pack_datagram`) still reads the carrier each time, so a carrier that broke
/// the contract is refused its oversize frame as before.
pub(crate) struct Attached {
    generation: u64,
    pub(crate) carrier: Arc<dyn Carrier>,
    has_stream: bool,
    stream_frame_max: usize,
}

impl Attached {
    fn new(generation: u64, carrier: Arc<dyn Carrier>) -> Attached {
        Attached {
            generation,
            has_stream: carrier.has_stream(),
            stream_frame_max: carrier.stream_frame_max(),
            carrier,
        }
    }

    /// [`Carrier::has_stream`] as read with the carrier.
    pub(crate) fn has_stream(&self) -> bool {
        self.has_stream
    }

    /// [`Carrier::stream_frame_max`] as read with the carrier.
    pub(crate) fn stream_frame_max(&self) -> usize {
        self.stream_frame_max
    }
}

impl std::ops::Deref for Attached {
    type Target = Arc<dyn Carrier>;

    fn deref(&self) -> &Arc<dyn Carrier> {
        &self.carrier
    }
}

/// What one try of an emission came to ([`TxChannel::attempt`]).
pub(crate) enum Attempt<'a> {
    /// The message is queued: what the caller does now. `carrier` is set when the caller is the
    /// datagram lane's writer.
    Done {
        kick: Kick,
        carrier: Option<Arc<dyn Carrier>>,
    },
    /// The queue has no room: wait for it, then try again.
    Wait(tokio::sync::futures::Notified<'a>),
    /// A reader of this node's own `get` has no room for the message (the local feed): wait for it
    /// ([`Sink::wait_room`]), then try again.
    WaitLocal(Arc<Sink>),
}

impl Kick {
    /// Whether the caller has anything to do.
    pub(crate) fn any(&self) -> bool {
        self.datagram || self.stream
    }
}

struct State {
    cipher: Arc<FrameCipher>,
    key_epoch: u32,
    next_seq: u64,
    table: Table,
    latest: LatestSet,
    /// `Latest` messages that fit no datagram: they go on the stream.
    big: LatestSet,
    fifo: Fifo,
    datagram_writing: bool,
    /// The first sequence of the frame the datagram lane has handed to the carrier and has not
    /// yet recorded in the ring (set when it is packed, under the lock; cleared where it is
    /// recorded or found not sent). The frame may already be on its way to a receiver while it is
    /// in none of the ring, the queues or the FIFO: a newer message of a name replaces the
    /// message a frame in flight carries, and the queue then holds nothing at its sequence. A
    /// checkpoint must not vouch for a range that covers it ([`TxChannel::watermark`]).
    datagram_in_flight: Option<u64>,
    /// When an emitter last wrote a frame inline and found nothing else waiting (what
    /// [`BURST_GAP`] is measured from).
    last_inline: Option<Instant>,
    stream_writing: bool,
    history: History,
    window: Window,
    standing: Standing,
    sent: SentFrames,
    scratch: Vec<(u64, u64)>,
    /// The attached carrier, as it was read at [`CarrierSlot::generation`]: an emission reads it
    /// here (under the lock it takes anyway) instead of the slot's lock and a reference count.
    carrier: Option<Attached>,
    ended: bool,
    /// The channel's `END` is queued on the stream: the lane sends what waits, then it, under the
    /// key in force when the channel ended, and goes idle. (`ended` alone means nothing more is
    /// sent.)
    ending: bool,
    /// `ending` was set where the stream's writer could not be spawned (the state's lock is held
    /// by the emission): the emission spawns it once the lock is released.
    end_kick: bool,
    /// When a replay was last queued for a receiver that is not new: the window for an
    /// `ASK_SINCE`, the welcome for an `ASK_NEW` claim. One limiter for both.
    since_replayed: Option<Instant>,
    ckpt: Ckpt,
    /// This channel signs checkpoints ([`Self::cut_if_due`]).
    cut_enabled: bool,
}

impl State {
    fn take_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    /// A control frame takes the next sequence and joins the stream's FIFO. A record that cannot
    /// be written (never: its fields are checked) takes none.
    fn control(&mut self, control: &Control) {
        if let Ok(body) = control.encode() {
            let seq = self.take_seq();
            self.fifo.push(Item::Control { seq, body });
            self.cut_if_due();
        }
    }

    /// Queue a checkpoint into the FIFO once [`CHECKPOINT_FRAMES`] frames or [`CHECKPOINT_OCTETS`]
    /// of frame octets were queued since the last one, as the fragments of a message and a replay
    /// have theirs (channel.md §15.3): what is queued is cut by what is queued, the frames a
    /// control record takes included (a `BIND` and an `UNBIND` each, up to 4,096 of the latter for
    /// one new name, weigh nothing in the FIFO's bytes) and the octets of the frames, which the
    /// FIFO's weight does not say (a message weighs its payload, or 8, and its name travels inline
    /// beside it: 131,072 messages of 8 octets under a 255-octet name queued behind a slow stream
    /// were 34 MiB of frames ahead of the checkpoint the written-octets trigger queues at the
    /// tail, past what a receiver accepts unverified, and ended an honest sender's session). The
    /// written-frames trigger queues its checkpoint behind all of that, and a receiver counts what
    /// it accepts with no checkpoint.
    fn cut_if_due(&mut self) {
        if self.cut_enabled
            && (self.fifo.frames_since_checkpoint() >= CHECKPOINT_FRAMES
                || self.fifo.octets_since_checkpoint() >= CHECKPOINT_OCTETS)
            && self.next_seq + SEQ_HEADROOM < SEQ_END
        {
            let seq = self.take_seq();
            self.fifo.push(Item::Checkpoint { seq });
            self.ckpt.queued += 1;
            self.ckpt.last = Some(Instant::now());
        }
    }

    /// Bind a new name: free the idle ids if the table is nearly full, take an id, say it on the
    /// stream (when the carrier has one: without a stream every message names itself).
    fn bind(
        &mut self,
        stats: &TxStats,
        path: &Name,
        octets: Bytes,
        now: Instant,
        stream: bool,
    ) -> Result<Use, EmitError> {
        for id in self.table.sweep(now) {
            stats.unbinds.bump();
            if stream {
                self.control(&Control::Unbind { id });
            }
        }
        match self.table.bind(path, octets, now) {
            Err(NameTooLong { len }) => Err(EmitError::TooLarge {
                what: "name",
                size: len,
                max: NAME_MAX,
            }),
            Ok(Err(Full { would_be })) => Err(EmitError::TooLarge {
                what: "names in one channel",
                size: would_be,
                max: limits::NAMES_PER_CHANNEL as usize,
            }),
            Ok(Ok(used)) => {
                stats.binds.bump();
                if stream {
                    self.control(&Control::Bind {
                        id: used.id,
                        name: used.octets.clone(),
                    });
                }
                Ok(used)
            }
        }
    }

    /// The datagram lane's waiting messages are lost, counted: the channel ended and sends no
    /// more of them. The stream's `END` still goes.
    fn lose_latest(&mut self, stats: &TxStats) {
        for _ in self.latest.drain_all() {
            stats.lost_closed.bump();
        }
    }

    /// The stream lane's `big` messages are lost, counted, as [`Self::lose_latest`].
    fn lose_big(&mut self, stats: &TxStats) {
        for _ in self.big.drain_all() {
            stats.lost_closed.bump();
        }
    }

    /// Drop everything waiting, counted: the carrier or the channel is gone.
    fn lose_pending(&mut self, stats: &TxStats) {
        let lost = self.latest.drain_all().len()
            + self.big.drain_all().len()
            + self
                .fifo
                .drain_all()
                .iter()
                .filter(|i| matches!(i, Item::Data(p) if p.begins_message()))
                .count();
        for _ in 0..lost {
            stats.lost_closed.bump();
        }
        self.ckpt.queued = 0;
    }
}

/// One channel's sender.
pub(crate) struct TxChannel {
    id: u64,
    mode: ChannelMode,
    keys: Arc<dyn KeySource>,
    live: Arc<Live>,
    tasks: Arc<Tasks>,
    slot: Arc<CarrierSlot>,
    stats: Arc<TxStats>,
    /// The node's pool of large buffers: a stream frame is built in one taken from it, and the
    /// buffer returns to it when the last handle of the frame (the ring, the carrier, the
    /// checkpoint that listed it) is gone.
    pool: FramePool,
    aead: Aead,
    state: Mutex<State>,
    /// Woken when the stream's queue made room.
    room: Notify,
    /// A callback is registered with the carrier ([`Carrier::on_ready`]).
    drain_requested: AtomicU64,
    /// The datagram room the carrier last gave, with the carrier it was given by (the low 32 bits
    /// of [`CarrierSlot::generation`] over the room): what an emission checks a message against
    /// instead of asking the carrier, which for a link takes the connection's lock. Every frame
    /// written reads the carrier again and keeps what it says, and so does a message that does
    /// not fit what is kept, so a kept room that is too large costs one frame a repack (a path
    /// that shrank, which the writer handles) and one that is too small costs one read.
    datagram_room: AtomicU64,
    queue_bytes: usize,
    message_limit: usize,
    /// The node's bound on the large messages it has queued to send ([`frag::SEND_NODE_MAX`]).
    big: Arc<LargeBudget>,
    /// The space's fold version, to tell when the writer gate must be passed again.
    fold_version: Arc<AtomicU64>,
    gated_generation: AtomicU64,
    gated_version: AtomicU64,
    gate_set: AtomicBool,
    /// How checkpoints are signed and how often, read once when the channel was made; `None`:
    /// this channel sends none.
    checkpointing: Option<Checkpointing>,
}

/// What `pack_datagram` found.
enum Pack {
    Frame(Packed),
    Idle,
    Gone,
}

struct Packed {
    writer: MessageWriter,
    cipher: Arc<FrameCipher>,
    seq0: u64,
    scratch: Vec<(u64, u64)>,
}

/// The frame the datagram writer has packed and not yet seen the carrier answer for.
struct Flight {
    seq0: u64,
    /// The sealed frame, once it is: from then on the carrier may have sent it.
    frame: Option<Bytes>,
}

/// Holds the datagram lane while a writer runs. A writer that **unwinds** between the pack and
/// the carrier's answer (a panic in the seal or in the carrier) would otherwise leave
/// `datagram_writing` set (the lane wedged for good) and `datagram_in_flight` set (a checkpoint's
/// watermark held under the frame for good). The drop clears both. A frame that was sealed may
/// have gone out before the panic, and a sequence is never sealed twice under a key, so it is
/// treated as handed over: recorded in the ring (a checkpoint lists it, and a receiver that never
/// got it counts a loss, never a forgery) and its messages leave the queue. A panic before the
/// seal sent nothing: the messages wait again.
struct LaneGuard<'a> {
    tx: &'a Arc<TxChannel>,
    flight: Option<Flight>,
}

impl Drop for LaneGuard<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let mut st = self.tx.state.lock();
        st.datagram_in_flight = None;
        st.datagram_writing = false;
        match self.flight.take() {
            Some(Flight {
                seq0,
                frame: Some(frame),
            }) => {
                st.latest.drop_inflight();
                st.sent.record(seq0, &frame);
                self.tx.arm_checkpoint(&mut st);
            }
            _ => st.latest.unmark_all_inflight(),
        }
    }
}

/// A pass of the datagram writer on a carrier (SHAPES-RING §3.2): up to [`COMBINE_MAX`] frames of an
/// emission, or the whole drain of the carrier's writer task. [`Carrier::batch_begin`] is called
/// before the first datagram of the pass is handed over and [`Carrier::batch_done`] when the pass
/// ends, however it ends, so a ring carrier wakes its readers once for the frames of a pass.
struct Pass<'a> {
    carrier: &'a Arc<dyn Carrier>,
    open: bool,
}

impl Pass<'_> {
    fn begin(&mut self) {
        if !self.open {
            self.carrier.batch_begin();
            self.open = true;
        }
    }
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        if self.open {
            self.carrier.batch_done();
        }
    }
}

/// What a frame of the stream lane took out of the queues.
enum Done {
    /// The control frame at the head of the FIFO.
    Control,
    /// The checkpoint at the head of the FIFO, covering the sequences below `hi`; `empty`: it
    /// lists no frame.
    Checkpoint { hi: u64, empty: bool },
    /// The checkpoint at the head of the FIFO, covering the sequences below `hi`, which its
    /// signer gave up: it is not written and its frames are not listed.
    Skipped { hi: u64 },
    /// The first items of the FIFO.
    Fifo,
    /// Messages of `big`, as `(id, sequence)`.
    Big(Vec<(u64, u64)>),
}

/// What `pack_stream` found.
enum StreamPack {
    Control {
        seq: u64,
        body: Bytes,
        cipher: Arc<FrameCipher>,
        epoch: u8,
    },
    /// A checkpoint over `[lo, hi)`: the frames it lists were taken out of the ring and are
    /// hashed and signed by the writer, with no lock held.
    Checkpoint {
        seq: u64,
        cipher: Arc<FrameCipher>,
        epoch: u8,
        key_epoch: u32,
        lo: u64,
        hi: u64,
        frames: Vec<(u64, Bytes)>,
        signer: CheckpointSigner,
    },
    Data {
        packed: Packed,
        /// `true`: the frame is the first items of the FIFO; `false`: messages of `big`.
        from_fifo: bool,
    },
    Idle,
    Gone,
}

impl TxChannel {
    /// The sender of the channel `key` names, sealing under this machine's preferred AEAD.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        mode: ChannelMode,
        key: &SendKey,
        keys: Arc<dyn KeySource>,
        tasks: Arc<Tasks>,
        slot: Arc<CarrierSlot>,
        stats: Arc<TxStats>,
        pool: FramePool,
        fold_version: Arc<AtomicU64>,
        big: Arc<LargeBudget>,
    ) -> Arc<TxChannel> {
        Self::with_aead(
            Aead::preferred(),
            mode,
            key,
            keys,
            tasks,
            slot,
            stats,
            pool,
            fold_version,
            big,
        )
    }

    /// The sender of the channel `key` names, sealing under `aead`: the one its sessions say. An
    /// attached app seals the frames of a channel whose sessions the holder makes, so it seals
    /// under the AEAD the holder named in `CHAN_OPENED` and not the one it would have chosen.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_aead(
        aead: Aead,
        mode: ChannelMode,
        key: &SendKey,
        keys: Arc<dyn KeySource>,
        tasks: Arc<Tasks>,
        slot: Arc<CarrierSlot>,
        stats: Arc<TxStats>,
        pool: FramePool,
        fold_version: Arc<AtomicU64>,
        big: Arc<LargeBudget>,
    ) -> Arc<TxChannel> {
        let checkpointing = keys.checkpointing();
        Arc::new(TxChannel {
            id: key.id,
            mode,
            keys,
            live: Arc::clone(&key.live),
            tasks,
            slot,
            stats,
            pool,
            aead,
            state: Mutex::new(State {
                cipher: Arc::new(FrameCipher::new(&key.frame_key, aead)),
                key_epoch: key.key_epoch,
                next_seq: 1,
                table: Table::default(),
                latest: LatestSet::default(),
                big: LatestSet::default(),
                fifo: Fifo::default(),
                datagram_writing: false,
                datagram_in_flight: None,
                last_inline: None,
                stream_writing: false,
                history: History::default(),
                window: Window::DEFAULT,
                standing: Standing::default(),
                sent: SentFrames::new(),
                scratch: Vec::new(),
                carrier: None,
                ended: false,
                ending: false,
                end_kick: false,
                since_replayed: None,
                ckpt: Ckpt {
                    last: Some(Instant::now()),
                    ..Ckpt::default()
                },
                cut_enabled: checkpointing.is_some(),
            }),
            room: Notify::new(),
            drain_requested: AtomicU64::new(0),
            datagram_room: AtomicU64::new(0),
            queue_bytes: QUEUE_BYTES,
            message_limit: MESSAGE_DEFAULT,
            big,
            fold_version,
            gated_generation: AtomicU64::new(0),
            gated_version: AtomicU64::new(0),
            gate_set: AtomicBool::new(false),
            checkpointing,
        })
    }

    /// The channel's frames go through the ring `carrier` from now, in place of the node's fixed
    /// route: set once, before the channel's first welcome frame (a channel that has one keeps it).
    pub(crate) fn use_ring(&self, carrier: Arc<dyn Carrier>) {
        self.slot.set_if_empty(carrier);
    }

    /// The channel is over and its ring is to close: let go of the carrier, which the slot and the
    /// state's cache hold (a writer in flight holds its own handle until it is done).
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    pub(crate) fn release_ring(&self) {
        self.slot.clear();
        self.state.lock().carrier = None;
    }

    /// Whether the writer gate was passed under the judges' state as it is now: the trust
    /// generation `generation` and the space's fold version, read without a lock.
    pub(crate) fn gate_valid(&self, generation: u64) -> bool {
        self.gate_set.load(Ordering::Acquire)
            && self.gated_generation.load(Ordering::Relaxed) == generation
            && self.gated_version.load(Ordering::Relaxed)
                == self.fold_version.load(Ordering::SeqCst)
    }

    /// The writer gate was passed under `(generation, version)`.
    pub(crate) fn set_gate(&self, generation: u64, version: u64) {
        self.gated_generation.store(generation, Ordering::Relaxed);
        self.gated_version.store(version, Ordering::Relaxed);
        self.gate_set.store(true, Ordering::Release);
    }

    /// What the channel reads without a lock.
    pub(crate) fn live(&self) -> &Arc<Live> {
        &self.live
    }

    /// The next sequence the channel will use.
    #[cfg(test)]
    pub(crate) fn next_seq(&self) -> u64 {
        self.state.lock().next_seq
    }

    /// The channel's id (a test plays a remote session that claims it).
    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Start the sequence at `seq` (a test seeds a channel near its limit).
    #[cfg(test)]
    pub(crate) fn set_next_seq(&self, seq: u64) {
        self.state.lock().next_seq = seq;
    }

    /// Refuse what no mode accepts. `Latest` never blocks.
    pub(crate) fn validate(opts: &EmitOptions) -> Result<(), EmitError> {
        if opts.mode == Mode::Latest && opts.congestion == Congestion::Block {
            return Err(EmitError::latest_blocks());
        }
        if let Some(stand) = opts.stand
            && stand > STAND_MAX
        {
            return Err(EmitError::TooLarge {
                what: "stand lifetime in seconds",
                size: stand.as_secs() as usize,
                max: STAND_MAX.as_secs() as usize,
            });
        }
        Ok(())
    }

    /// Mark the channel ended, and let go of the readers its local feed names: a reader that is
    /// gone is not kept alive (with what it queued) by a channel that will never emit again.
    fn finish(&self, st: &mut State) {
        st.ended = true;
        if let Some(feed) = self.keys.local() {
            feed.release();
        }
    }

    fn refresh_key(&self, st: &mut State) {
        if st.ended {
            return;
        }
        if self.live.closed.load(Ordering::Acquire) {
            self.finish(st);
            return;
        }
        let epoch = self.live.key_epoch.load(Ordering::Acquire);
        if epoch != st.key_epoch {
            match self.keys.current() {
                Some(key) if key.id == self.id => {
                    st.cipher = Arc::new(FrameCipher::new(&key.frame_key, self.aead));
                    st.key_epoch = key.key_epoch;
                }
                _ => self.finish(st),
            }
        }
    }

    /// The channel ended with `key` in force (a close, its space's end, its sequence limit):
    /// what waits on the stream is written, then one `CONTROL END` frame sealed under `key`, and
    /// the channel sends nothing more. Best effort, and it never waits: the frame goes out from
    /// the stream's writer task, and is not sent when the carrier has no stream, when no receiver
    /// holds the channel, or when `key` is not this channel's.
    pub(crate) fn end(self: &Arc<Self>, key: &SendKey) {
        // What waits for the carrier's call back goes now: a close is told after the messages
        // that were emitted before it.
        if let Some(carrier) = self.slot.get() {
            self.drain_from_carrier(&carrier);
        }
        let stream = self.slot.get().is_some_and(|c| c.has_stream());
        let spawn = {
            let mut st = self.state.lock();
            self.queue_end(&mut st, key, stream);
            std::mem::take(&mut st.end_kick)
        };
        if spawn {
            self.spawn_stream();
        }
    }

    /// Wait until the stream lane's writer has nothing left to write (after an [`Self::end`],
    /// the `END` is out or could not be): the caller bounds the wait.
    pub(crate) async fn flushed(&self) {
        loop {
            let notified = {
                let st = self.state.lock();
                if !st.stream_writing {
                    return;
                }
                self.room.notified()
            };
            notified.await;
        }
    }

    /// Mark the channel ended and queue its `END` (see [`Self::end`]), under the lock. When the
    /// stream's writer must be spawned, `end_kick` says so: the caller spawns it once the lock
    /// is released.
    fn queue_end(&self, st: &mut State, key: &SendKey, stream: bool) {
        if st.ending {
            return;
        }
        self.finish(st);
        let heard = self.live.receivers.load(Ordering::Acquire) > 0;
        if !stream || !heard || key.id != self.id || st.next_seq >= SEQ_END {
            return;
        }
        // The key in force when the channel ended, not the one this sender last refreshed to.
        st.cipher = Arc::new(FrameCipher::new(&key.frame_key, self.aead));
        st.key_epoch = key.key_epoch;
        st.ending = true;
        // What waits for the datagram lane was emitted before the close, below the `END`'s
        // sequence, and would hold the watermark under the `END` (the checkpoint after it could
        // not list the `END`, and a receiver would end the session `Unverifiable` instead of
        // `Closed`): it goes on the stream, in the order of the sequences, ahead of the `END`. A
        // frame the datagram lane has in flight is written as it is.
        let waiting: Vec<u64> = st
            .latest
            .iter()
            .filter(|p| !p.inflight)
            .map(|p| p.id)
            .collect();
        for id in waiting {
            if let Some(message) = st.latest.take(id) {
                let _ = st.big.put(message);
            }
        }
        st.control(&Control::End);
        // A checkpoint after the `END`: it lists the frames before it and the `END` itself, so a
        // receiver that holds the `END` until a checkpoint lists it can end the session.
        let _ = self.push_checkpoint(st, Instant::now(), Why::End);
        if !st.stream_writing {
            st.stream_writing = true;
            st.end_kick = true;
        }
    }

    // ---- checkpoints ------------------------------------------------------------------------

    /// The period this channel checkpoints at, or `None` when it sends none.
    #[cfg(test)]
    pub(crate) fn checkpoint_period(&self) -> Option<Duration> {
        self.checkpointing.as_ref().map(|c| c.period)
    }

    /// How many checkpoints wait in the stream's FIFO.
    #[cfg(test)]
    pub(crate) fn checkpoints_queued(&self) -> u32 {
        self.state.lock().ckpt.queued
    }

    /// Reserve a sequence for a checkpoint and queue it on the stream's FIFO, in the order of the
    /// sequences. What it lists is decided when it is written, not now. **Every checkpoint goes
    /// through here.** Outside an `END` and a fragmented message's own (queued with the message),
    /// none is queued while one waits (it lists everything sent by the time it is written). A
    /// checkpoint asked for by the **period's timer or an idle channel** is also not queued within
    /// half a period of the last queued or written, so those are never closer than half a period
    /// (the receiver's bucket verifies two a period: [`Bucket::for_period`](super::verify::Bucket::for_period));
    /// one asked for by the **octets or frames written** ([`Why::Octets`]) has no such spacing:
    /// it is due by what was sent, not by the clock, and there is one for each
    /// [`CHECKPOINT_OCTETS`] or [`CHECKPOINT_FRAMES`] written, so the signatures are bounded by
    /// the traffic that was actually sent. An `END` always gets its own, after it (a checkpoint
    /// that waits before the `END` does not list it), once.
    fn push_checkpoint(&self, st: &mut State, now: Instant, why: Why) -> Result<(), NotQueued> {
        let Some(cp) = &self.checkpointing else {
            return Err(NotQueued::Never);
        };
        if st.next_seq + SEQ_HEADROOM >= SEQ_END {
            return Err(NotQueued::Never);
        }
        if why != Why::End && why != Why::Fragment {
            if st.ckpt.queued > 0 {
                return Err(NotQueued::Waiting);
            }
            if why != Why::Octets {
                let gap = cp.period / 2;
                if let Some(at) = st.ckpt.last {
                    let since = now.saturating_duration_since(at);
                    if since < gap {
                        return Err(NotQueued::Soon(gap - since));
                    }
                }
            }
        }
        let seq = st.take_seq();
        st.fifo.push(Item::Checkpoint { seq });
        st.ckpt.queued += 1;
        st.ckpt.last = Some(now);
        Ok(())
    }

    /// A frame of `octets` was written (to the stream or as a datagram) and recorded in the ring:
    /// once [`CHECKPOINT_OCTETS`] octets or [`CHECKPOINT_FRAMES`] frames have been written since
    /// the last checkpoint was taken for writing, queue the next behind what waits, whatever the
    /// clock says. A receiver counts what it accepted since its last verified checkpoint and
    /// holds, and then ends the session, past a bound that does not depend on time
    /// ([`UNCOVERED_OCTETS`], [`UNCOVERED_FRAMES`], channel.md §15.7): a sender that is cut only by
    /// time, or whose octet checkpoints wait for a spacing, goes past it at a rate the link takes.
    /// Nothing is queued while a checkpoint waits (the counters are reset when one is taken to be
    /// written, so the next frame asks again), and only where a stream can carry it.
    fn note_written(self: &Arc<Self>, st: &mut State, octets: usize) {
        if self.checkpointing.is_none() {
            return;
        }
        st.ckpt.octets = st.ckpt.octets.saturating_add(octets);
        st.ckpt.frames = st.ckpt.frames.saturating_add(1);
        if st.ckpt.octets < CHECKPOINT_OCTETS && st.ckpt.frames < CHECKPOINT_FRAMES {
            return;
        }
        if st.ended
            || st.ckpt.queued > 0
            || Self::watermark(st) <= st.ckpt.hi
            || !self.slot.get().is_some_and(|c| c.has_stream())
        {
            return;
        }
        if let Ok(true) = self.queue_checkpoint(st, Instant::now(), Why::Octets) {
            self.spawn_stream();
        }
    }

    /// Whether the datagram lane must wait for a checkpoint: this much has been written since the
    /// last one was taken ([`GATE_OCTETS`], [`GATE_FRAMES`]) and it has not been written. The
    /// stream's checkpoint is queued behind what the FIFO holds, and the datagram lane does not
    /// go through the FIFO, so it is the lane that could run on past the receiver's bound while the
    /// stream is slow. Back pressure, never loss: the messages wait in the `Latest` queue (a newer
    /// message of a name replaces the older one, as it does for any wait) and the lane resumes
    /// when the checkpoint is written ([`Self::finish_stream`]). The stream lane needs no gate: a
    /// checkpoint queued is written before the frames queued after it. Nothing is gated when no
    /// checkpoint can be queued (the sequences are spent: the channel is ending).
    fn datagram_gated(self: &Arc<Self>, st: &mut State) -> bool {
        if self.checkpointing.is_none()
            || (st.ckpt.octets < GATE_OCTETS && st.ckpt.frames < GATE_FRAMES)
            || Self::watermark(st) <= st.ckpt.hi
        {
            return false;
        }
        match self.queue_checkpoint(st, Instant::now(), Why::Octets) {
            Ok(true) => self.spawn_stream(),
            Ok(false) | Err(NotQueued::Waiting | NotQueued::Soon(_)) => {}
            Err(NotQueued::Never) => return false,
        }
        st.ckpt.gated = true;
        true
    }

    /// One past the highest sequence a checkpoint written now may vouch for: below the first
    /// sequence still waiting in a queue (a message that waits, or is in a frame being written, may
    /// still be sent as a frame whose `seq0` is that low, and that frame has to be judged by a
    /// later checkpoint, not this one), below the first sequence of the frame the datagram lane
    /// has handed to the carrier and not recorded (a newer message of a name replaces the message
    /// that frame carries, so the queue no longer shows its sequence while the frame is already
    /// on its way to a receiver, which would then take it for unlisted), and below the next
    /// sequence to be taken. Everything under it is either in the ring of sent frames or was never
    /// going to be sent (replaced, dropped).
    fn watermark(st: &State) -> u64 {
        let mut hi = st.next_seq;
        for first in [
            st.latest.iter().next().map(|p| p.seq),
            st.big.iter().next().map(|p| p.seq),
            st.fifo.iter().next().map(Item::seq),
            st.datagram_in_flight,
        ]
        .into_iter()
        .flatten()
        {
            hi = hi.min(first);
        }
        hi
    }

    /// The first frame sent since the last checkpoint armed the period timer: one period later a
    /// checkpoint is queued. Called under the lock after a frame was recorded in the ring.
    fn arm_checkpoint(self: &Arc<Self>, st: &mut State) {
        let Some(cp) = &self.checkpointing else {
            return;
        };
        if st.ckpt.armed || st.ckpt.queued > 0 || st.ended {
            return;
        }
        self.arm_timer(st, cp.period);
    }

    /// Run the period timer once `after` has passed (under the lock).
    fn arm_timer(self: &Arc<Self>, st: &mut State, after: Duration) {
        st.ckpt.armed = true;
        let me = Arc::clone(self);
        self.tasks.spawn(async move {
            sleep(after).await;
            me.checkpoint_due(Instant::now());
        });
    }

    /// The period of a checkpoint is over: queue it if frames were sent. [`Self::push_checkpoint`]
    /// decides whether it may be queued now: none waits (one that waits lists everything sent by
    /// the time it is written), and half a period has passed since the last was queued or written
    /// (an octet checkpoint may have gone just before the timer fired); when only the time is
    /// short the timer runs again for what is left of it, so the frames sent are not left
    /// unchecked.
    pub(crate) fn checkpoint_due(self: &Arc<Self>, now: Instant) {
        let spawn = {
            let mut st = self.state.lock();
            st.ckpt.armed = false;
            if st.ended || !st.sent.has_frames() {
                false
            } else {
                match self.queue_checkpoint(&mut st, now, Why::Period) {
                    Ok(spawn) => spawn,
                    Err(NotQueued::Soon(wait)) => {
                        self.arm_timer(&mut st, wait);
                        false
                    }
                    Err(NotQueued::Waiting | NotQueued::Never) => false,
                }
            }
        };
        if spawn {
            self.spawn_stream();
        }
    }

    /// How long an idle channel (nothing sent) goes without a checkpoint: the sender is alive
    /// and a receiver that has nothing unchecked has nothing to wait for either (liveness).
    pub(crate) const IDLE_CHECKPOINT: Duration = Duration::from_secs(5);

    /// The maintenance pass: a channel that has a receiver and a stream, sent nothing for
    /// [`Self::IDLE_CHECKPOINT`] and has no checkpoint waiting or timing sends an **empty**
    /// checkpoint. Nothing else is sent when idle.
    pub(crate) fn idle_checkpoint(self: &Arc<Self>, now: Instant) {
        if self.checkpointing.is_none() || self.live.receivers.load(Ordering::Acquire) == 0 {
            return;
        }
        if !self.slot.get().is_some_and(|c| c.has_stream()) {
            return;
        }
        let spawn = {
            let mut st = self.state.lock();
            let idle = st
                .ckpt
                .last
                .is_none_or(|at| now.saturating_duration_since(at) >= Self::IDLE_CHECKPOINT);
            if st.ended || st.ckpt.armed || !idle {
                false
            } else {
                self.queue_checkpoint(&mut st, now, Why::Idle)
                    .unwrap_or(false)
            }
        };
        if spawn {
            self.spawn_stream();
        }
    }

    /// Queue a checkpoint at `now` for `why`; true when the stream's writer must be spawned.
    fn queue_checkpoint(&self, st: &mut State, now: Instant, why: Why) -> Result<bool, NotQueued> {
        self.push_checkpoint(st, now, why)?;
        Ok(if st.stream_writing {
            false
        } else {
            st.stream_writing = true;
            true
        })
    }

    /// The checkpoint at the head of the FIFO is written now: the range it covers and the frames
    /// it lists, taken out of the ring under the lock. A frame sent after this point has
    /// `seq0 >= hi` or stays in the ring for the next checkpoint.
    fn take_checkpoint(&self, st: &mut State) -> (u64, u64, Vec<(u64, Bytes)>) {
        let hi = Self::watermark(st).max(st.ckpt.hi);
        // Begins where the last ended, and past what the ring forgot: a frame the ring no longer
        // holds is never a mismatch.
        let lo = st.ckpt.hi.max(st.sent.forgot_end()).min(hi);
        let mut frames = st.sent.take_below(hi);
        let before = frames.len();
        frames.retain(|(seq0, _)| *seq0 >= lo);
        let skipped = (before - frames.len()) as u64 + st.sent.take_forgotten();
        self.stats.unchecked.add(skipped);
        (lo, hi, frames)
    }

    /// Emit `payload` at `path` (relative to the space).
    ///
    /// Returns when the message is queued: at once for `Latest` and for `Drop`; for `Block`, when
    /// the queue has room. A channel with no receiver, or no carrier attached, sends nothing and
    /// returns at once; its standing values and, in `Window` mode, its window are still kept for
    /// a receiver that joins later. `payload` is taken (left empty) when the message is queued; a
    /// refusal leaves it.
    pub(crate) async fn emit_taking(
        self: &Arc<Self>,
        path: &Name,
        payload: &mut Bytes,
        opts: &EmitOptions,
        now: Instant,
    ) -> Result<(), Refused> {
        Self::validate(opts)?;
        loop {
            match self.attempt(path, payload, opts, Stamp::precise(now))? {
                Attempt::Done { kick, carrier } => {
                    self.run(kick, carrier.as_ref(), now);
                    return Ok(());
                }
                Attempt::Wait(notified) => notified.await,
                Attempt::WaitLocal(sink) => sink.wait_room_for(payload.len()).await,
            }
        }
    }

    /// The stamp an emission of `len` octets with `opts` is given on [`Self::attempt`]: the
    /// coarse clock ([`crate::rt::coarse_now`], never ahead of the precise clock and at most
    /// [`crate::rt::COARSE_LAG`] behind) where every use of the reading is liveness or cost
    /// ([`Self::stamps_coarsely`] says which and why), the precise clock for any other.
    pub(crate) fn stamp(&self, opts: &EmitOptions, len: usize) -> Stamp {
        if self.stamps_coarsely(opts, len) {
            Stamp::coarse(crate::rt::coarse_now())
        } else {
            Stamp::precise(Instant::now())
        }
    }

    /// Whether every use of the instant an emission is stamped with can read a clock that is a
    /// little behind. It is a **whole `Reliable` message with no `stand`**: there the reading goes
    /// only to the name table (`peek` and `touch_id`: whether the message is within `BIND_WINDOW`
    /// of its bind, which a reading behind only extends, and the id's `last_used`, which the
    /// sweep reads with the lag added) and to `Pending::at`, which only a `Window` message's
    /// history reads. Everything else keeps the precise clock: a `stand` (the standing value's
    /// lifetime), `Window` (the history's age), `Latest` (the datagram lane's `BURST_GAP` of 50 us
    /// is finer than the coarse tick; the inline writer's burst test reads it), a message over one
    /// frame (its fragments' checkpoint spacing, `ckpt.last`).
    pub(crate) fn stamps_coarsely(&self, opts: &EmitOptions, len: usize) -> bool {
        self.mode == ChannelMode::Reliable && opts.stand.is_none() && len <= self.message_limit
    }

    /// One try of an emission: the queue step under the lock. Nothing changes when it is refused
    /// or must wait. The carrier is read from the state (kept by generation), and handed back
    /// only when the caller is to write datagrams.
    pub(crate) fn attempt<'a>(
        self: &'a Arc<Self>,
        path: &Name,
        payload: &mut Bytes,
        opts: &EmitOptions,
        stamp: Stamp,
    ) -> Result<Attempt<'a>, Refused> {
        let mut st = self.state.lock();
        let generation = self.slot.generation();
        if st
            .carrier
            .as_ref()
            .is_none_or(|c| c.generation != generation)
        {
            st.carrier = self
                .slot
                .get()
                .map(|carrier| Attached::new(generation, carrier));
        }
        let carrier = st.carrier.take();
        let step = self.enqueue(&mut st, path, payload, opts, stamp, carrier.as_ref());
        let end = std::mem::take(&mut st.end_kick);
        // Created under the lock: a wake-up between the lock and the wait is not lost.
        let waiting = matches!(step, Ok(Step::Wait)).then(|| self.room.notified());
        let writer = match &step {
            Ok(Step::Done(kick)) if kick.datagram => {
                carrier.as_ref().map(|c| Arc::clone(&c.carrier))
            }
            _ => None,
        };
        st.carrier = carrier;
        drop(st);
        if end {
            self.spawn_stream();
        }
        Ok(match step? {
            Step::Done(kick) => Attempt::Done {
                kick,
                carrier: writer,
            },
            Step::Wait => Attempt::Wait(waiting.unwrap_or_else(|| self.room.notified())),
            Step::WaitLocal(sink) => Attempt::WaitLocal(sink),
        })
    }

    /// `emit_taking` for a payload the caller keeps (the tests').
    #[cfg(test)]
    pub(crate) async fn emit(
        self: &Arc<Self>,
        path: &Name,
        payload: &Bytes,
        opts: &EmitOptions,
        now: Instant,
    ) -> Result<(), Refused> {
        self.emit_taking(path, &mut payload.clone(), opts, now)
            .await
    }

    /// Do what the kick says: spawn the stream's writer, or be the datagram lane's.
    pub(crate) fn run(
        self: &Arc<Self>,
        kick: Kick,
        carrier: Option<&Arc<dyn Carrier>>,
        now: Instant,
    ) {
        if kick.stream {
            self.spawn_stream();
        }
        if kick.datagram
            && let Some(carrier) = carrier
        {
            self.write_datagrams(carrier, true, now);
        }
    }

    /// The room a datagram frame has, for a message that needs `need`. With `trust_kept` the
    /// room the carrier said last is used if it is the attached carrier's and holds `need`; else
    /// (and always without it) the carrier is asked and what it says is kept (see
    /// [`Self::datagram_room`]). A message that fits no datagram has the stream to go on, which
    /// is where a kept room that is too large costs one frame's repack; where there is no stream
    /// it would be queued and lost, so the caller does not trust a kept room there.
    fn fitting_room(&self, carrier: &Arc<dyn Carrier>, need: usize, trust_kept: bool) -> usize {
        let kept = self.datagram_room.load(Ordering::Relaxed);
        let room = (kept & u64::from(u32::MAX)) as usize;
        if trust_kept && kept >> 32 == self.slot.generation() & u64::from(u32::MAX) && room >= need
        {
            return room;
        }
        let room = limits::datagram_limit(carrier.datagram_max_for(self.id), FRAME_CAP);
        self.remember_room(room);
        room
    }

    /// Keep the room the carrier gave.
    fn remember_room(&self, room: usize) {
        let generation = self.slot.generation() & u64::from(u32::MAX);
        let room = (room as u64).min(u64::from(u32::MAX));
        self.datagram_room
            .store(generation << 32 | room, Ordering::Relaxed);
    }

    fn kicks(&self, st: &mut State) -> Kick {
        let mut kick = Kick::default();
        let blocked = self.drain_requested.load(Ordering::Acquire) == self.slot.generation();
        if !st.latest.is_empty() && !st.datagram_writing && !blocked {
            st.datagram_writing = true;
            kick.datagram = true;
        }
        kick.stream = self.stream_kick(st);
        kick
    }

    /// Whether the caller must spawn the stream's writer: something waits for it and none runs
    /// (the flag is set here, under the lock the caller holds).
    fn stream_kick(&self, st: &mut State) -> bool {
        let start = (!st.fifo.is_empty() || !st.big.is_empty()) && !st.stream_writing;
        if start {
            st.stream_writing = true;
        }
        start
    }

    /// Put the emission in its queue, under the lock. Nothing changes when it is refused or must
    /// wait.
    fn enqueue(
        &self,
        st: &mut State,
        path: &Name,
        payload: &mut Bytes,
        opts: &EmitOptions,
        stamp: Stamp,
        carrier: Option<&Attached>,
    ) -> Result<Step, Refused> {
        let now = stamp.now;
        self.refresh_key(st);
        if st.ended {
            return Err(Refused::Gone);
        }
        if let Mode::Window(window) = opts.mode {
            st.window = window.clamped();
        }
        let routed = carrier.filter(|_| self.live.receivers.load(Ordering::Acquire) > 0);
        let stand_secs = opts.stand.map(|d| d.as_secs().max(1));
        if st.next_seq + SEQ_HEADROOM >= SEQ_END {
            return Err(self.exhausted(st, carrier.is_some_and(|c| c.has_stream())));
        }
        if let Some(c) = carrier {
            if self.mode != ChannelMode::Latest && !c.has_stream() {
                return Err(EmitError::NoStream {
                    what: if self.mode == ChannelMode::Reliable {
                        "Reliable"
                    } else {
                        "Window"
                    },
                }
                .into());
            }
            if opts.stand.is_some()
                && (!c.has_stream() || self.live.datagram_only.load(Ordering::Acquire) > 0)
            {
                return Err(EmitError::NoStream {
                    what: "a standing value",
                }
                .into());
            }
        }
        if payload.len() > VALUE_MAX {
            return Err(EmitError::TooLarge {
                what: "message",
                size: payload.len(),
                max: VALUE_MAX,
            }
            .into());
        }
        // The bound on a name is the emission's, whoever it reaches: it is asked before the local
        // feed (which keeps a name for each path it is given) and before the quiet path, so an
        // emission nobody receives is refused as one somebody does.
        let name_len = table::name_octets_len(path);
        if name_len > NAME_MAX {
            return Err(EmitError::TooLarge {
                what: "name",
                size: name_len,
                max: NAME_MAX,
            }
            .into());
        }
        // The node's own readers (the local feed): a message that goes to them waits for their
        // room before anything changes, as it waits for the queue's. A `Drop` emitter does not
        // wait for a reader that never loses: the emission is refused and reaches nobody.
        let local = self
            .keys
            .local()
            .map(|feed| (feed, feed.sinks()))
            .filter(|(_, sinks)| !sinks.is_empty());
        if self.mode != ChannelMode::Latest
            && let Some((_, sinks)) = &local
            && let Some(sink) = Local::blocked_by(sinks, path, payload.len())
        {
            return match opts.congestion {
                Congestion::Block => Ok(Step::WaitLocal(sink)),
                Congestion::Drop => Err(EmitError::Congested {
                    retry_after: CONGESTED_RETRY,
                }
                .into()),
            };
        }
        // A message over one frame is sent as a run of fragments on the stream (channel.md §19).
        let whole = payload.len() <= self.message_limit;
        let Some(carrier) = routed else {
            return self.quiet(
                st,
                path,
                payload,
                opts,
                now,
                local.as_ref().map(|(feed, sinks)| (*feed, &sinks[..])),
            );
        };
        let stream = carrier.has_stream();
        // A receiver behind a hop with no stream is given no `BIND`, so no message of the
        // channel may rely on one; and nothing that needs the stream can reach it.
        let degraded = self.live.datagram_only.load(Ordering::Acquire) > 0;

        // What the message would be, without changing anything.
        let peeked = st.table.peek(path, now);
        let fresh_octets = match peeked {
            Some(_) => None,
            None => Some(table::name_octets(path)),
        };
        let named_wanted = match (&peeked, &fresh_octets) {
            (Some((_, named, _)), _) => *named,
            _ => true,
        };
        let named = named_wanted || !stream || degraded;
        let zeros = [0u8; NAME_MAX];
        let probe = OutMessage {
            name_id: peeked.map_or(limits::NAMES_PER_CHANNEL, |(id, _, _)| id),
            name: named.then_some(&zeros[..name_len]),
            stand_secs,
            origin: None,
            frag: None,
            payload,
        };
        // A message over one frame has no size of one frame: it is fragmented or refused below.
        let need = if whole {
            FRAME_OVERHEAD
                + probe
                    .encoded_len(self.message_limit)
                    .map_err(|e| EmitError::TooLarge {
                        what: "message",
                        size: payload.len(),
                        max: match e {
                            super::message::MessageError::TooLarge { max, .. } => max,
                            _ => self.message_limit,
                        },
                    })?
        } else {
            usize::MAX
        };
        let datagram_room = if self.mode == ChannelMode::Latest {
            self.fitting_room(carrier, need, stream && !degraded)
        } else {
            usize::MAX
        };
        // A message that would take the datagram lane goes on the stream, behind what waits there,
        // while a run of fragments or a `big` message waits on the stream and there is one to go
        // on: it took its sequence after them, a checkpoint covers only what is below the lowest
        // sequence still waiting, so a datagram written ahead of the run stays uncovered for the
        // run's length (and a receiver holds, then ends the session at 3 s). On the stream the
        // writer follows the sequences, and the next checkpoint covers it.
        let behind = self.mode == ChannelMode::Latest
            && stream
            && !degraded
            && (st.fifo.has_fragments() || !st.big.is_empty());
        let big = self.mode == ChannelMode::Latest && (need > datagram_room || behind);
        if big && (!stream || degraded) {
            return Err(EmitError::TooLarge {
                what: "message that fits no datagram on a path with no stream",
                size: need,
                max: datagram_room,
            }
            .into());
        }
        // A message for the stream goes in one frame the carrier's stream takes or, when it fits
        // none, as a run of fragments (channel.md §19).
        let stream_max = limits::STREAM_FRAME_DEFAULT.min(carrier.stream_frame_max());
        let fragmenting = stream && (big || self.mode != ChannelMode::Latest) && need > stream_max;
        let frag_size = if fragmenting {
            fragment_size(stream_max, self.message_limit)
        } else {
            0
        };
        if fragmenting && frag_size == 0 {
            return Err(EmitError::TooLarge {
                what: "message that fits no frame of the stream",
                size: payload.len(),
                max: stream_max,
            }
            .into());
        }
        if fragmenting {
            let count = fragments_of(payload.len(), frag_size);
            let between = if self.checkpointing.is_some() {
                checkpoints_between(count, frag_size)
            } else {
                0
            };
            if st.next_seq + SEQ_HEADROOM + (count + between) as u64 >= SEQ_END {
                return Err(self.exhausted(st, true));
            }
        }
        let name_for_standing = fresh_octets.clone();
        if opts.stand.is_some() {
            let octets = match &name_for_standing {
                Some(o) => o.clone(),
                None => table::name_octets(path),
            };
            if let Err(full) = st.standing.check(&octets, payload.len(), now) {
                return Err(stand_refused(full).into());
            }
        }
        // The node's bound on large messages queued: a refusal changes nothing, so it is asked
        // before the queue is touched.
        let charge = if fragmenting {
            match self.big.try_charge(payload.len()) {
                Ok(charge) => Some(Arc::new(charge)),
                Err(used) => {
                    tracing::debug!(
                        channel = self.id,
                        used,
                        size = payload.len(),
                        "a large message was refused: this node holds as many as it may"
                    );
                    return Err(EmitError::Congested {
                        retry_after: CONGESTED_RETRY,
                    }
                    .into());
                }
            }
        } else {
            None
        };
        // Room, for the FIFO modes. A message over one frame is admitted when nothing else waits.
        if self.mode != ChannelMode::Latest {
            let allowed = if fragmenting {
                0
            } else {
                self.queue_bytes.saturating_sub(weight(payload.len()))
            };
            if st.fifo.data_bytes() > allowed {
                match opts.congestion {
                    Congestion::Block => return Ok(Step::Wait),
                    Congestion::Drop => {
                        if st.fifo.data_bytes() > allowed + st.fifo.evictable_bytes() {
                            return Err(EmitError::Congested {
                                retry_after: CONGESTED_RETRY,
                            }
                            .into());
                        }
                        while st.fifo.data_bytes() > allowed {
                            if st.fifo.evict_oldest_data().is_none() {
                                break;
                            }
                            self.stats.dropped.bump();
                        }
                    }
                }
            }
        }

        // Nothing can refuse the emission now.
        // The id `peek` read under this same lock: the path is not hashed again.
        // Only a message that carries its name, a fragmented one (each fragment names itself,
        // §19.2), a window's record, and a standing value read the name's octets after this:
        // another one does not take a reference to them.
        let keep_name = named
            || charge.is_some()
            || self.mode == ChannelMode::Window
            || opts.stand.is_some()
            || !st.standing.is_empty();
        let used = match peeked.and_then(|(id, _, _)| st.table.touch_id(id, now, keep_name)) {
            Some(used) => used,
            None => {
                let octets = fresh_octets.unwrap_or_else(|| table::name_octets(path));
                // A bind is stamped with the precise clock when the stamp is coarse: the table's
                // window (`BIND_WINDOW`) is measured from it (chan/table.rs, Which clock).
                st.bind(&self.stats, path, octets, stamp.bound_at(), stream)
                    .map_err(Refused::Error)?
            }
        };
        if let Some(charge) = charge {
            st.standing.clear(&used.octets);
            if self.mode == ChannelMode::Latest {
                // A newer message replaces the older ones of its name that were not begun; a
                // run that has begun is written to its end. Older runs make room, the newest
                // is kept alone however large.
                let replaced = st.fifo.remove_unstarted_runs(used.id);
                let (a, b) = (st.big.take(used.id), st.latest.take(used.id));
                let lost = |old: Option<Pending>| old.is_some_and(|o| !o.inflight);
                self.stats
                    .replaced
                    .add((replaced + usize::from(lost(a) | lost(b))) as u64);
                while st.fifo.data_bytes() > 0
                    && st.fifo.data_bytes() + weight(payload.len()) > self.queue_bytes
                {
                    if st.fifo.evict_oldest_data().is_none() {
                        break;
                    }
                    self.stats.dropped.bump();
                }
            }
            let whole = std::mem::take(payload);
            let for_local = local.as_ref().map(|_| whole.clone());
            self.stats.emitted.bump();
            self.push_fragments(
                st,
                used.id,
                used.octets,
                None,
                whole,
                frag_size,
                charge,
                now,
            );
            // The message's sequence is its last fragment's, the last one taken.
            if let Some((feed, sinks)) = &local
                && let Some(whole) = for_local
            {
                feed.deliver(sinks, self.id, path, &whole, st.next_seq - 1);
            }
            return Ok(Step::Done(self.kicks(st)));
        }
        let seq = st.take_seq();
        if let Some((feed, sinks)) = &local {
            feed.deliver(sinks, self.id, path, payload, seq);
        }
        if let Some(stand) = opts.stand {
            let _ = st
                .standing
                .set(used.octets.clone(), seq, payload.clone(), stand, now);
        } else {
            st.standing.clear(&used.octets);
        }
        let message = Pending {
            seq,
            id: used.id,
            name: used.octets,
            named: used.named || !stream || degraded,
            stand: stand_secs,
            origin: None,
            payload: std::mem::take(payload),
            repacked: false,
            at: now,
            inflight: false,
            frag: None,
        };
        self.stats.emitted.bump();
        if self.mode == ChannelMode::Latest {
            // A message that is in a frame being written is sent whatever replaces it: only one
            // that was never going to be sent counts as replaced.
            let id = message.id;
            if st.fifo.has_fragments() {
                let removed = st.fifo.remove_unstarted_runs(id);
                self.stats.replaced.add(removed as u64);
            }
            let (older, other) = if big {
                (st.big.put(message), st.latest.take(id))
            } else {
                (st.latest.put(message), st.big.take(id))
            };
            let lost = |old: Option<Pending>| old.is_some_and(|o| !o.inflight);
            if lost(older) | lost(other) {
                self.stats.replaced.bump();
            }
            while st.latest.bytes() + st.big.bytes() > self.queue_bytes {
                let dropped = st.latest.pop_oldest().or_else(|| st.big.pop_oldest());
                if dropped.is_none() {
                    break;
                }
                self.stats.dropped.bump();
            }
        } else {
            st.fifo.push(Item::Data(message));
            st.cut_if_due();
        }
        Ok(Step::Done(self.kicks(st)))
    }

    /// The channel ran out of sequences: it ends, and says so on the stream. The refusal the
    /// emission gets.
    fn exhausted(&self, st: &mut State, stream: bool) -> Refused {
        // The last sequences are kept for this: the channel ends, and says so on the stream.
        if let Some(key) = self.keys.current() {
            self.queue_end(st, &key, stream);
        }
        self.finish(st);
        self.keys.exhausted();
        EmitError::SequenceExhausted.into()
    }

    /// Queue a message that fits no frame as its run of fragments (channel.md §19.4): one
    /// sequence and one FIFO item for each, in order, as slices of `payload`; a checkpoint
    /// between every [`FRAGMENT_CHECKPOINT_OCTETS`] of them. The last fragment carries the whole
    /// payload (what a `Window` keeps) and its sequence is the message's. Every fragment holds
    /// `charge`, so the node's bound is given back when the last is written, dropped or lost.
    #[allow(clippy::too_many_arguments)]
    fn push_fragments(
        &self,
        st: &mut State,
        id: u64,
        name: Bytes,
        origin: Option<Origin>,
        payload: Bytes,
        size: usize,
        charge: Arc<frag::Charge>,
        now: Instant,
    ) {
        let total = payload.len();
        let count = fragments_of(total, size);
        let per = (FRAGMENT_CHECKPOINT_OCTETS / size.max(1)).max(1);
        let first_seq = st.next_seq;
        let mut offset = 0usize;
        for i in 0..count {
            let len = size.min(total - offset);
            let last = i + 1 == count;
            let seq = st.take_seq();
            st.fifo.push(Item::Data(Pending {
                seq,
                id,
                name: name.clone(),
                named: true,
                stand: None,
                origin,
                payload: payload.slice(offset..offset + len),
                repacked: false,
                at: now,
                inflight: false,
                frag: Some(Box::new(FragPart {
                    offset: offset as u64,
                    total: total as u64,
                    first_seq,
                    whole: last.then(|| payload.clone()),
                    _charge: Some(Arc::clone(&charge)),
                })),
            }));
            offset += len;
            if !last && (i + 1) % per == 0 {
                let _ = self.push_checkpoint(st, now, Why::Fragment);
            }
        }
        self.stats.fragmented.bump();
        self.stats.fragments.add(count as u64);
    }

    /// The sequences a message of `len` octets takes: one, or, over one frame, a fragment each
    /// and the checkpoints between (`frag_size` is [`fragment_size`] for the carrier; 0: the
    /// message could not be fragmented, and takes none).
    fn sequences_of(&self, len: usize, frag_size: usize) -> usize {
        if len <= self.message_limit {
            return 1;
        }
        if frag_size == 0 {
            return 0;
        }
        let count = fragments_of(len, frag_size);
        count
            + if self.checkpointing.is_some() {
                checkpoints_between(count, frag_size)
            } else {
                0
            }
    }

    /// An emission nobody receives: nothing is sent. A standing value is still held, and a
    /// `Window` message goes into the window, for a receiver that joins later. The node's own
    /// readers (`local`) are given it all the same, with a sequence of the channel's.
    fn quiet(
        &self,
        st: &mut State,
        path: &Name,
        payload: &Bytes,
        opts: &EmitOptions,
        now: Instant,
        local: Option<(&Local, &[Arc<Sink>])>,
    ) -> Result<Step, Refused> {
        self.stats.unrouted.bump();
        let window = matches!(opts.mode, Mode::Window(_));
        if !window && opts.stand.is_none() {
            if let Some((feed, sinks)) = local {
                let seq = st.take_seq();
                feed.deliver(sinks, self.id, path, payload, seq);
            }
            return Ok(Step::Done(Kick::default()));
        }
        let octets = table::name_octets(path);
        if opts.stand.is_some()
            && let Err(full) = st.standing.check(&octets, payload.len(), now)
        {
            return Err(stand_refused(full).into());
        }
        let seq = st.take_seq();
        match opts.stand {
            Some(stand) => {
                let _ = st
                    .standing
                    .set(octets.clone(), seq, payload.clone(), stand, now);
            }
            None => st.standing.clear(&octets),
        }
        if window {
            let held = Held {
                seq,
                name: octets,
                payload: payload.clone(),
                at: now,
            };
            let w = st.window;
            if held.payload.len() > w.bytes {
                self.stats.window_oversize.bump();
            }
            st.history.record(held, &w, now);
        }
        if let Some((feed, sinks)) = local {
            feed.deliver(sinks, self.id, path, payload, seq);
        }
        Ok(Step::Done(Kick::default()))
    }

    // ---- the datagram lane ----------------------------------------------------------------

    /// Write what waits on the datagram lane. The caller set `datagram_writing`.
    ///
    /// `inline`: the writer is an emitter, which stops after [`COMBINE_MAX`] frames and gives the
    /// rest to the carrier's writer task; the carrier's own task (`inline` false) writes until
    /// nothing waits or the carrier refuses.
    fn write_datagrams(self: &Arc<Self>, carrier: &Arc<dyn Carrier>, inline: bool, now: Instant) {
        let mut lane = LaneGuard {
            tx: self,
            flight: None,
        };
        // Opened before the first datagram of the pass and closed when the pass ends, however it
        // ends: it is dropped first (declared after the lane's guard).
        let mut pass = Pass {
            carrier,
            open: false,
        };
        let mut frames = 0usize;
        let mut shrunk: Option<usize> = None;
        loop {
            if inline && frames >= COMBINE_MAX {
                let more = {
                    let mut st = self.state.lock();
                    st.latest.prune_front();
                    st.datagram_writing = false;
                    !st.latest.is_empty()
                };
                if more {
                    self.request_drain(carrier);
                }
                return;
            }
            let mut packed = match self.pack_datagram(carrier, shrunk) {
                Pack::Frame(p) => p,
                Pack::Gone => return,
                Pack::Idle => {
                    // An emitter wrote and nothing else waits. An isolated message is done: it
                    // asks for nothing (no wake of the carrier's writer task). One that follows
                    // another inline one within `BURST_GAP` is a loop of emissions, which must
                    // not each be a frame of one: it asks for a call back the carrier makes from
                    // its own writer task, the emissions after it queue behind it and leave
                    // together. The first of a burst keeps the idle link's latency.
                    if inline && frames > 0 {
                        let burst = {
                            let mut st = self.state.lock();
                            let burst = st
                                .last_inline
                                .is_some_and(|at| now.saturating_duration_since(at) < BURST_GAP);
                            st.last_inline = Some(now);
                            burst
                        };
                        if burst {
                            self.request_drain(carrier);
                        }
                    }
                    return;
                }
            };
            let count = packed.writer.len();
            let seq0 = packed.seq0;
            lane.flight = Some(Flight { seq0, frame: None });
            let cipher = Arc::clone(&packed.cipher);
            let scratch = std::mem::take(&mut packed.scratch);
            let frame = match packed.writer.seal(&cipher) {
                Ok(frame) => frame,
                Err(_) => {
                    self.stats.seal_failed.bump();
                    self.finish_datagram(scratch, seq0, None, 0, None);
                    lane.flight = None;
                    continue;
                }
            };
            lane.flight = Some(Flight {
                seq0,
                frame: Some(frame.clone()),
            });
            pass.begin();
            let sent = carrier.try_send_datagram(frame.clone());
            // The carrier answered: the arms below say what became of the frame.
            lane.flight = None;
            match sent {
                Ok(()) => {
                    shrunk = None;
                    frames += 1;
                    let idle = self.finish_datagram(
                        scratch,
                        seq0,
                        Some(&frame),
                        count,
                        inline.then_some(now),
                    );
                    if let Some(burst) = idle {
                        // The lane is empty and the writer's flag is clear, decided under the same
                        // lock that took the frame out of the queue (as `Pack::Idle` does, with
                        // two more lock rounds): a loop of emissions asks for a call back.
                        if burst {
                            self.request_drain(carrier);
                        }
                        return;
                    }
                }
                Err(CarrierRefused::Full) => {
                    self.stats.full.bump();
                    {
                        let mut st = self.state.lock();
                        st.datagram_in_flight = None;
                        for _ in 0..st.latest.unmark_inflight(&scratch) {
                            self.stats.replaced.bump();
                        }
                        st.scratch = scratch;
                        st.datagram_writing = false;
                    }
                    self.request_drain(carrier);
                    return;
                }
                Err(CarrierRefused::TooLarge { max }) => {
                    let repacked_before = shrunk.is_some();
                    shrunk = Some(max);
                    self.remember_room(limits::datagram_limit(max, FRAME_CAP));
                    self.resize(scratch, repacked_before);
                }
                Err(CarrierRefused::Closed) => {
                    let mut st = self.state.lock();
                    st.datagram_in_flight = None;
                    st.scratch = scratch;
                    st.lose_pending(&self.stats);
                    st.datagram_writing = false;
                    drop(st);
                    self.room.notify_waiters();
                    return;
                }
            }
        }
    }

    /// The frame was handed over (`frame` is `Some`) or could not be sealed: the messages in it
    /// leave the queue.
    ///
    /// An inline writer passes the emission's clock reading as `idle_at`: if nothing else waits
    /// and the channel stands, the lane is released here, under the same lock, and the result
    /// says whether this write followed another within [`BURST_GAP`] (`Some(burst)`), which is
    /// what the next `pack_datagram` would have found and set with two more lock rounds. `None`:
    /// the writer looks again.
    fn finish_datagram(
        self: &Arc<Self>,
        scratch: Vec<(u64, u64)>,
        seq0: u64,
        frame: Option<&Bytes>,
        count: usize,
        idle_at: Option<Instant>,
    ) -> Option<bool> {
        let mut st = self.state.lock();
        st.datagram_in_flight = None;
        for &(id, seq) in &scratch {
            st.latest.commit(id, seq);
        }
        if let Some(frame) = frame {
            st.sent.record(seq0, frame);
            self.note_written(&mut st, frame.len());
            self.arm_checkpoint(&mut st);
            self.stats.note_frame(SideClass::Datagram, count);
        }
        st.scratch = scratch;
        let now = idle_at?;
        if st.ended || self.live.closed.load(Ordering::Acquire) {
            return None;
        }
        st.latest.prune_front();
        if !st.latest.is_empty() {
            return None;
        }
        st.datagram_writing = false;
        let burst = st
            .last_inline
            .is_some_and(|at| now.saturating_duration_since(at) < BURST_GAP);
        st.last_inline = Some(now);
        Some(burst)
    }

    /// The path's size fell under a frame: its messages take **new** sequences and are packed
    /// once more at the new size; messages of a frame that fell a second time go to the stream.
    fn resize(self: &Arc<Self>, scratch: Vec<(u64, u64)>, second: bool) {
        let mut st = self.state.lock();
        st.datagram_in_flight = None;
        let stream = self.slot.get().is_some_and(|c| c.has_stream());
        for &(id, seq) in &scratch {
            self.stats.resized.bump();
            if second {
                match st.latest.take_if(id, seq) {
                    Some(p) if stream => {
                        let _ = st.big.put(p);
                    }
                    Some(_) => self.stats.lost_closed.bump(),
                    None => self.stats.replaced.bump(),
                }
            } else {
                let new = st.next_seq;
                if st.latest.resequence(id, seq, new) {
                    st.next_seq += 1;
                } else {
                    // A newer message replaced it while the frame was written: it is not sent.
                    self.stats.replaced.bump();
                }
            }
        }
        st.scratch = scratch;
        if second && !st.big.is_empty() && !st.stream_writing {
            st.stream_writing = true;
            drop(st);
            self.spawn_stream();
        }
    }

    /// Pack the oldest run of consecutive sequences of the datagram lane into one frame, under
    /// the lock; nothing leaves the queue yet.
    fn pack_datagram(self: &Arc<Self>, carrier: &Arc<dyn Carrier>, cap: Option<usize>) -> Pack {
        let mut st = self.state.lock();
        self.refresh_key(&mut st);
        if st.ended {
            if st.ending {
                st.lose_latest(&self.stats);
            } else {
                st.lose_pending(&self.stats);
            }
            st.datagram_writing = false;
            drop(st);
            self.room.notify_waiters();
            return Pack::Gone;
        }
        let stream = carrier.has_stream();
        if stream && self.datagram_gated(&mut st) {
            st.datagram_writing = false;
            return Pack::Idle;
        }
        loop {
            st.latest.prune_front();
            let Some(head) = st.latest.iter().next().map(|p| p.seq) else {
                st.datagram_writing = false;
                return Pack::Idle;
            };
            let mut room = limits::datagram_limit(carrier.datagram_max_for(self.id), FRAME_CAP);
            self.remember_room(room);
            if let Some(cap) = cap {
                room = room.min(cap.max(MIN_FRAME_LEN));
            }
            let capacity = room.min(FRAME_OVERHEAD + st.latest.bytes() + 16 * st.latest.len());
            let mut writer = match MessageWriter::new(
                SideClass::Datagram,
                self.id,
                st.key_epoch as u8,
                head,
                room,
                capacity,
                self.message_limit,
            ) {
                Ok(w) => w,
                Err(_) => {
                    // The room is no frame's: nothing fits. Drop the head message.
                    if let Some(p) = st.latest.pop_oldest() {
                        let _ = p;
                        self.stats.dropped.bump();
                    }
                    continue;
                }
            };
            let mut scratch = std::mem::take(&mut st.scratch);
            scratch.clear();
            let mut expect = head;
            let mut unfit: Option<(u64, bool)> = None;
            for p in st.latest.iter() {
                if p.seq != expect {
                    break;
                }
                match writer.push(&p.out()) {
                    Ok(()) => {
                        scratch.push((p.id, p.seq));
                        expect += 1;
                    }
                    Err(WriteError::Full { .. }) if writer.is_empty() => {
                        unfit = Some((p.id, true));
                        break;
                    }
                    Err(WriteError::Full { .. } | WriteError::CountFull) => break,
                    Err(WriteError::Invalid(_)) => {
                        unfit = Some((p.id, false));
                        break;
                    }
                }
            }
            if let Some((id, to_stream)) = unfit {
                // The message fits no datagram now (the path's size fell, or it never did).
                if let Some(p) = st.latest.take(id) {
                    if to_stream && stream {
                        self.stats.resized.bump();
                        let _ = st.big.put(p);
                    } else if to_stream {
                        self.stats.lost_closed.bump();
                    } else {
                        self.stats.dropped.bump();
                    }
                }
                st.scratch = scratch;
                if !st.big.is_empty() && !st.stream_writing {
                    st.stream_writing = true;
                    self.spawn_stream();
                }
                continue;
            }
            if writer.is_empty() {
                st.scratch = scratch;
                continue;
            }
            st.latest.mark_inflight(&scratch);
            st.datagram_in_flight = Some(head);
            return Pack::Frame(Packed {
                writer,
                cipher: Arc::clone(&st.cipher),
                seq0: head,
                scratch,
            });
        }
    }

    /// Ask the carrier to call the datagram drain once it takes datagrams again.
    fn request_drain(self: &Arc<Self>, carrier: &Arc<dyn Carrier>) {
        let generation = self.slot.generation();
        if self.drain_requested.swap(generation, Ordering::AcqRel) == generation {
            return;
        }
        let (me, c) = (Arc::clone(self), Arc::clone(carrier));
        carrier.on_ready(Box::new(move || {
            let _ = me.drain_requested.compare_exchange(
                generation,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            me.drain_from_carrier(&c);
        }));
    }

    fn drain_from_carrier(self: &Arc<Self>, carrier: &Arc<dyn Carrier>) {
        {
            let mut st = self.state.lock();
            st.latest.prune_front();
            if st.datagram_writing || st.latest.is_empty() {
                return;
            }
            st.datagram_writing = true;
        }
        self.write_datagrams(carrier, false, Instant::now());
    }

    // ---- the stream lane ------------------------------------------------------------------

    fn spawn_stream(self: &Arc<Self>) {
        let me = Arc::clone(self);
        self.tasks.spawn(async move { me.write_stream().await });
    }

    /// The stream lane's writer: one frame at a time, in the order of the sequences, until
    /// nothing waits. The caller set `stream_writing`.
    async fn write_stream(self: Arc<Self>) {
        let Some(carrier) = self.slot.get() else {
            let mut st = self.state.lock();
            st.lose_pending(&self.stats);
            st.stream_writing = false;
            drop(st);
            self.room.notify_waiters();
            return;
        };
        loop {
            let (frame, done, seq0, count) = match self.pack_stream(&carrier) {
                StreamPack::Idle | StreamPack::Gone => return,
                StreamPack::Control {
                    seq,
                    body,
                    cipher,
                    epoch,
                } => {
                    let sealed =
                        Header::new(SideClass::Stream, SideKind::Control, self.id, epoch, seq, 0)
                            .and_then(|h| frame::seal(&cipher, &h, &body));
                    match sealed {
                        Ok(frame) => (frame, Done::Control, seq, 0),
                        Err(_) => {
                            self.stats.seal_failed.bump();
                            self.finish_stream(Done::Control, None);
                            continue;
                        }
                    }
                }
                StreamPack::Checkpoint {
                    seq,
                    cipher,
                    epoch,
                    key_epoch,
                    lo,
                    hi,
                    frames,
                    signer,
                } => {
                    let entries: Vec<(u64, [u8; 16])> = frames
                        .iter()
                        .map(|(seq0, frame)| (*seq0, frame_hash(frame)))
                        .collect();
                    // The local key signs here and now; a holder is asked, and the lane waits
                    // for the answer (one checkpoint at a time: what follows it in the sequences
                    // is written after it).
                    let mut skip = false;
                    let signed = match &signer {
                        CheckpointSigner::Local(signer) => {
                            checkpoint::sign(&**signer, self.id, key_epoch, lo, hi, &entries)
                        }
                        CheckpointSigner::Holder(holder) => {
                            let octets: u64 = frames.iter().map(|(_, f)| f.len() as u64).sum();
                            let (id, list, skipped) = (self.id, &entries[..], &mut skip);
                            checkpoint::sign_with_async(
                                move |message| async move {
                                    let request = SignRequest {
                                        channel: id,
                                        key_epoch,
                                        message,
                                        octets,
                                        entries: list,
                                    };
                                    match holder.sign(&request).await {
                                        SignOutcome::Signed(signature) => Some(signature),
                                        SignOutcome::Retry => None,
                                        SignOutcome::Skip => {
                                            *skipped = true;
                                            None
                                        }
                                    }
                                },
                                self.id,
                                key_epoch,
                                lo,
                                hi,
                                &entries,
                            )
                            .await
                        }
                    };
                    let sealed = signed.ok().and_then(|record| {
                        Header::new(
                            SideClass::Stream,
                            SideKind::Checkpoint,
                            self.id,
                            epoch,
                            seq,
                            0,
                        )
                        .and_then(|h| frame::seal(&cipher, &h, &record))
                        .ok()
                    });
                    match sealed {
                        Some(frame) => (
                            frame,
                            Done::Checkpoint {
                                hi,
                                empty: entries.is_empty(),
                            },
                            seq,
                            0,
                        ),
                        None if skip => {
                            // The signer gave the range up: it is never listed, and the frames
                            // it would have listed are unchecked from now on.
                            self.stats.checkpoint_failed.bump();
                            self.stats.unchecked.add(frames.len() as u64);
                            self.finish_stream(Done::Skipped { hi }, None);
                            continue;
                        }
                        None => {
                            // What it would have listed is listed by the next one.
                            self.stats.checkpoint_failed.bump();
                            self.state.lock().sent.restore(frames);
                            self.finish_stream(Done::Checkpoint { hi, empty: true }, None);
                            continue;
                        }
                    }
                }
                StreamPack::Data {
                    mut packed,
                    from_fifo,
                } => {
                    let (count, seq0) = (packed.writer.len(), packed.seq0);
                    let scratch = std::mem::take(&mut packed.scratch);
                    let done = if from_fifo {
                        Done::Fifo
                    } else {
                        Done::Big(scratch)
                    };
                    match packed.writer.seal(&packed.cipher) {
                        Ok(frame) => (frame, done, seq0, count),
                        Err(_) => {
                            self.stats.seal_failed.bump();
                            self.finish_stream(done, None);
                            continue;
                        }
                    }
                }
            };
            match carrier.send_stream(frame.clone()).await {
                Ok(()) => self.finish_stream(done, Some((seq0, &frame, count))),
                Err(_) => {
                    let mut st = self.state.lock();
                    st.fifo.unmark();
                    st.lose_pending(&self.stats);
                    st.stream_writing = false;
                    drop(st);
                    self.room.notify_waiters();
                    return;
                }
            }
        }
    }

    /// A frame left (`sent` says which, and how many messages it carried) or could not be sealed
    /// (`sent` is `None`): take its items out of the queues, record the frame, hold its messages
    /// in the window, and wake the emitters that wait for room.
    fn finish_stream(self: &Arc<Self>, done: Done, sent: Option<(u64, &Bytes, usize)>) {
        let mut st = self.state.lock();
        let mut resume = false;
        let window_mode = self.mode == ChannelMode::Window && sent.is_some();
        // A checkpoint frame is not recorded: it needs no hash (a forged one fails its signature
        // the moment a receiver reads it).
        let record = !matches!(done, Done::Checkpoint { .. } | Done::Skipped { .. });
        match done {
            Done::Control => st.fifo.finish(|_| {}),
            Done::Checkpoint { hi, empty } => {
                st.fifo.finish(|_| {});
                st.ckpt.queued = st.ckpt.queued.saturating_sub(1);
                let rose = sent.is_some() && hi > st.ckpt.hi;
                if sent.is_some() {
                    st.ckpt.hi = st.ckpt.hi.max(hi);
                    // The datagram lane that waits for this checkpoint goes on once it advanced
                    // what the receiver counts as covered, or when none can (everything a
                    // checkpoint could cover is covered: what holds the lane is its own). One
                    // that did not, with more to cover, is followed by another.
                    if st.ckpt.gated {
                        if rose || Self::watermark(&st) <= st.ckpt.hi {
                            st.ckpt.gated = false;
                            resume = true;
                        } else {
                            let _ = self.queue_checkpoint(&mut st, Instant::now(), Why::Octets);
                        }
                    }
                    // What the ring holds now was sent after the watermark this checkpoint was
                    // taken at: that is what no checkpoint has covered. Counted from here, not
                    // from when it was packed: until the carrier takes it (a stream that is slow)
                    // it has not reached the receiver, and what is written meanwhile counts.
                    st.ckpt.octets = st.sent.bytes();
                    st.ckpt.frames = st.sent.len();
                    // The receiver sees it now, which is later than it was queued when the
                    // stream was busy: the half period is counted from the later.
                    let written = Instant::now();
                    st.ckpt.last = Some(st.ckpt.last.map_or(written, |at| at.max(written)));
                    self.stats.checkpoints.bump();
                    if empty {
                        self.stats.empty_checkpoints.bump();
                    }
                    // A frame sent while this checkpoint waited for its signature is above its
                    // range, and no timer was armed for it (a checkpoint was queued): arm the
                    // period for what the ring holds now, or it waits for the idle checkpoint,
                    // longer than the 3 s a receiver gives a frame.
                    if st.sent.has_frames() {
                        self.arm_checkpoint(&mut st);
                    }
                } else {
                    // The checkpoint could not be sealed or signed (a holder that did not answer
                    // in time, an app's channel; the local key does not fail). The counters
                    // restart from nothing, so the next checkpoint is asked for by new traffic:
                    // with them standing, the lane that resumes would gate again at once, queue
                    // another checkpoint and fail the same way in a loop with no await in it. A
                    // lane that waited for this one goes on. What it would have listed stays in
                    // the ring, and the period's timer asks again if no traffic does.
                    st.ckpt.octets = 0;
                    st.ckpt.frames = 0;
                    resume |= std::mem::take(&mut st.ckpt.gated);
                    self.arm_checkpoint(&mut st);
                }
            }
            Done::Skipped { hi } => {
                // The signer gave the range up and will not sign it again: the next checkpoint
                // begins at its end, and what the ring holds now was sent after it.
                st.fifo.finish(|_| {});
                st.ckpt.queued = st.ckpt.queued.saturating_sub(1);
                st.ckpt.hi = st.ckpt.hi.max(hi);
                st.ckpt.octets = st.sent.bytes();
                st.ckpt.frames = st.sent.len();
                resume |= std::mem::take(&mut st.ckpt.gated);
                if st.sent.has_frames() {
                    self.arm_checkpoint(&mut st);
                }
            }
            Done::Fifo => {
                let window = st.window;
                let mut held = Vec::new();
                st.fifo.finish(|item| {
                    if let Item::Data(p) = item
                        && window_mode
                        && p.origin.is_none()
                    {
                        match p.frag {
                            None => held.push(Held {
                                seq: p.seq,
                                name: p.name,
                                payload: p.payload,
                                at: p.at,
                            }),
                            // The last fragment: the whole message, under its sequence.
                            Some(frag) => {
                                let FragPart { whole, .. } = *frag;
                                if let Some(whole) = whole {
                                    held.push(Held {
                                        seq: p.seq,
                                        name: p.name,
                                        payload: whole,
                                        at: p.at,
                                    });
                                }
                            }
                        }
                    }
                });
                for h in held {
                    let at = h.at;
                    if h.payload.len() > window.bytes {
                        self.stats.window_oversize.bump();
                    }
                    st.history.record(h, &window, at);
                }
            }
            Done::Big(scratch) => {
                for &(id, seq) in &scratch {
                    st.big.commit(id, seq);
                }
                st.scratch = scratch;
            }
        }
        if let Some((seq0, frame, count)) = sent {
            if record {
                st.sent.record(seq0, frame);
                self.note_written(&mut st, frame.len());
                self.arm_checkpoint(&mut st);
            }
            self.stats.note_frame(SideClass::Stream, count);
        }
        drop(st);
        self.room.notify_waiters();
        if resume && let Some(carrier) = self.slot.get() {
            self.drain_from_carrier(&carrier);
        }
    }

    /// The octets the frame packed from the head of `fifo` will have, header and tag included,
    /// for the buffer it is built in: what the packing loop of [`Self::pack_stream`] puts in
    /// (data items of consecutive sequences, at most 255, until the next would pass `limit`). A
    /// buffer sized for everything waiting would be most of a megabyte for a frame that a
    /// checkpoint, the count of 255 or the limit ends at a fraction of it: a frame that
    /// then moves to a buffer of its own size, which the allocator takes back when it is freed.
    fn frame_octets(fifo: &Fifo, seq0: u64, limit: usize, message_limit: usize) -> usize {
        let (mut total, mut expect) = (FRAME_OVERHEAD, seq0);
        for (at, item) in fifo.iter().enumerate() {
            let Item::Data(p) = item else { break };
            if at == limits::MESSAGES_PER_FRAME || p.seq != expect || p.frag.is_some() {
                break;
            }
            let Ok(need) = p.out().encoded_len(message_limit) else {
                break;
            };
            if total + need > limit {
                break;
            }
            total += need;
            expect += 1;
        }
        total
    }

    /// Pack the next frame of the stream lane, under the lock.
    fn pack_stream(self: &Arc<Self>, carrier: &Arc<dyn Carrier>) -> StreamPack {
        let limit = limits::STREAM_FRAME_DEFAULT.min(carrier.stream_frame_max());
        let mut st = self.state.lock();
        self.refresh_key(&mut st);
        if st.ended && !st.ending {
            st.lose_pending(&self.stats);
            st.stream_writing = false;
            drop(st);
            self.room.notify_waiters();
            return StreamPack::Gone;
        }
        let epoch = st.key_epoch as u8;
        enum Head {
            Control(u64, Bytes),
            Checkpoint(u64),
            Data(u64),
            Nothing,
        }
        // Frames go out in the order of their sequences across the FIFO and `big` (a `Latest`
        // message that fits no datagram but one frame): a checkpoint only covers what is below
        // the lowest sequence still waiting, so a `big` message that waited behind a long run of
        // the FIFO's fragments would hold every checkpoint of the run at its own sequence and
        // none would list a frame of the run. Also while the channel ends: what `big` holds was
        // emitted before the close and is below the `END`'s sequence, and is written before it
        // (the checkpoint after the `END` could not list the `END` otherwise).
        st.big.prune_front();
        let big_first = st.big.iter().next().is_some_and(|b| {
            st.fifo
                .iter()
                .next()
                .is_some_and(|first| b.seq < first.seq())
        });
        let head = if big_first {
            Head::Nothing
        } else {
            match st.fifo.iter().next() {
                Some(Item::Control { seq, body }) => Head::Control(*seq, body.clone()),
                Some(Item::Checkpoint { seq }) => Head::Checkpoint(*seq),
                Some(Item::Data(p)) => Head::Data(p.seq),
                None => Head::Nothing,
            }
        };
        match head {
            Head::Control(seq, body) => {
                st.fifo.mark_inflight(1);
                StreamPack::Control {
                    seq,
                    body,
                    cipher: Arc::clone(&st.cipher),
                    epoch,
                }
            }
            Head::Checkpoint(seq) => {
                st.fifo.mark_inflight(1);
                let Some(signer) = self.checkpointing.as_ref().map(|c| c.signer.clone()) else {
                    // Queued only by a channel that signs: nothing to write.
                    st.fifo.finish(|_| {});
                    st.ckpt.queued = st.ckpt.queued.saturating_sub(1);
                    drop(st);
                    return self.pack_stream(carrier);
                };
                let (lo, hi, frames) = self.take_checkpoint(&mut st);
                StreamPack::Checkpoint {
                    seq,
                    cipher: Arc::clone(&st.cipher),
                    epoch,
                    key_epoch: st.key_epoch,
                    lo,
                    hi,
                    frames,
                    signer,
                }
            }
            Head::Data(seq0) => {
                // A fragment is a frame of its own, sized to it; a message is never batched with
                // one (channel.md §19.2).
                let alone = match st.fifo.iter().next() {
                    Some(Item::Data(p)) if p.frag.is_some() => p
                        .out()
                        .encoded_len(self.message_limit)
                        .ok()
                        .map(|n| limit.min(FRAME_OVERHEAD + n)),
                    _ => None,
                };
                let capacity = alone.unwrap_or_else(|| {
                    Self::frame_octets(&st.fifo, seq0, limit, self.message_limit)
                });
                let Ok(mut writer) = MessageWriter::new_in(
                    &self.pool,
                    SideClass::Stream,
                    self.id,
                    epoch,
                    seq0,
                    limit,
                    capacity,
                    self.message_limit,
                ) else {
                    st.stream_writing = false;
                    return StreamPack::Gone;
                };
                let (mut items, mut expect) = (0usize, seq0);
                let mut bad = false;
                for item in st.fifo.iter() {
                    let Item::Data(p) = item else { break };
                    if p.seq != expect || (p.frag.is_some() && items > 0) {
                        break;
                    }
                    match writer.push(&p.out()) {
                        Ok(()) => {
                            items += 1;
                            expect += 1;
                            if p.frag.is_some() {
                                break;
                            }
                        }
                        Err(WriteError::Invalid(_)) => {
                            bad = items == 0;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if bad || items == 0 {
                    // A message no frame can carry (never expected: the limits are checked at
                    // emit): drop it so the lane goes on.
                    st.fifo.mark_inflight(1);
                    st.fifo.finish(|_| {});
                    self.stats.dropped.bump();
                    drop(st);
                    return self.pack_stream(carrier);
                }
                st.fifo.mark_inflight(items);
                StreamPack::Data {
                    packed: Packed {
                        writer,
                        cipher: Arc::clone(&st.cipher),
                        seq0,
                        scratch: Vec::new(),
                    },
                    from_fifo: true,
                }
            }
            Head::Nothing => {
                if st.ending && !big_first {
                    // The FIFO and the `END` after it are written, and what `big` held below
                    // them before them: nothing of `big` is left but what has no place (lost,
                    // counted).
                    st.lose_big(&self.stats);
                    st.stream_writing = false;
                    drop(st);
                    self.room.notify_waiters();
                    return StreamPack::Idle;
                }
                st.big.prune_front();
                let Some(head) = st.big.iter().next().map(|p| p.seq) else {
                    st.stream_writing = false;
                    return StreamPack::Idle;
                };
                let capacity = limit.min(FRAME_OVERHEAD + st.big.bytes() + 32 * st.big.len());
                let Ok(mut writer) = MessageWriter::new_in(
                    &self.pool,
                    SideClass::Stream,
                    self.id,
                    epoch,
                    head,
                    limit,
                    capacity,
                    self.message_limit,
                ) else {
                    st.stream_writing = false;
                    return StreamPack::Gone;
                };
                let mut scratch = std::mem::take(&mut st.scratch);
                scratch.clear();
                for (expect, p) in (head..).zip(st.big.iter()) {
                    if p.seq != expect || writer.push(&p.out()).is_err() {
                        break;
                    }
                    scratch.push((p.id, p.seq));
                }
                if scratch.is_empty() {
                    // Nothing in the head fits (never expected): drop it.
                    st.scratch = scratch;
                    if let Some(p) = st.big.pop_oldest() {
                        let _ = p;
                        self.stats.dropped.bump();
                    }
                    drop(st);
                    return self.pack_stream(carrier);
                }
                st.big.mark_inflight(&scratch);
                StreamPack::Data {
                    packed: Packed {
                        writer,
                        cipher: Arc::clone(&st.cipher),
                        seq0: head,
                        scratch,
                    },
                    from_fifo: false,
                }
            }
        }
    }

    // ---- a new receiver ---------------------------------------------------------------------

    /// What a session says of this sender under the lock: the table's first binds (`inside`),
    /// the window, the next sequence and the checkpoint period (0 when `stream` is false or the
    /// channel sends none).
    fn terms_in(&self, st: &State, inside: Vec<table::Bound>, stream: bool) -> Terms {
        Terms {
            table: inside
                .into_iter()
                .map(|b| wire::Bind {
                    id: b.id,
                    name: b.name,
                })
                .collect(),
            window: (self.mode == ChannelMode::Window).then_some(wire::Window {
                messages: st.window.messages as u64,
                bytes: st.window.bytes as u64,
                ms: st.window.age.as_millis() as u64,
            }),
            frame_max: FRAME_CAP as u64,
            seq: st.next_seq,
            ckpt_ms: match (&self.checkpointing, stream) {
                (Some(cp), true) => cp.period.as_millis() as u64,
                _ => 0,
            },
        }
    }

    /// The three inputs of a session that a delegated channel's holder fetches from the app
    /// (`CHAN_STATE`): the next sequence, the first binds and the window, as a welcome would
    /// say them, with nothing queued.
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    pub(crate) fn session_state(&self) -> Terms {
        let mut st = self.state.lock();
        self.refresh_key(&mut st);
        let (inside, _) = st.table.split_for_session();
        self.terms_in(&st, inside, true)
    }

    /// A receiver was judged in: what its session says of this sender, and, when the stream
    /// exists, the frames that follow the session on it, in this order: `HELLO` (the sequence the
    /// next message takes), the binds the session's table did not take, the standing values
    /// between `STANDING_BEGIN` and `STANDING_END`, and, in `Window` mode, the replay of the
    /// window from `since` (all of it when the receiver names none).
    ///
    /// `fresh`: the device was not a receiver before; others (a renewal, a re-ask) are given
    /// nothing but the replay of a window they name a start for.
    ///
    /// `claim`: the device is listed and its ask says `ASK_NEW` ("I let the channel go, start me
    /// again"). The sender cannot check it, and what it asks for goes to every receiver on the
    /// route, so it is given the welcome like a fresh device only when the channel's replay
    /// limiter admits it (at most once per [`SINCE_REPLAY_EVERY`], and only while the FIFO has
    /// room: the one limiter an `ASK_SINCE` is judged by). Otherwise `Err(ClaimRefused)`: nothing
    /// is queued and the stream's gate is not armed, and the caller refuses the ask `Busy` with
    /// the time to wait, since a session with no `HELLO` would end `NoPath` two seconds on.
    ///
    /// `stream_path`: the path to this receiver carries the stream class (the first hop toward
    /// it was judged when it asked). A receiver behind a hop that does not is given the table
    /// the session holds and no frame of the stream (`HELLO`, binds, standing values, a replay),
    /// and a session that announces no checkpoints: those frames would be dropped at the hop.
    /// Such a claim is no claim on the stream and is never refused.
    pub(crate) fn welcome(
        self: &Arc<Self>,
        fresh: bool,
        claim: bool,
        since: Option<u64>,
        stream_path: bool,
        now: Instant,
    ) -> Result<Terms, ClaimRefused> {
        let carrier = self.slot.get();
        let stream = stream_path && carrier.as_ref().is_some_and(|c| c.has_stream());
        let plan = if stream {
            self.plan_welcome(fresh, claim, since, now)?
        } else {
            Plan::default()
        };
        // What follows the session on the stream waits, on a carrier that routes by a table the
        // answer fills, until this receiver's route is up: only what is queued below does.
        if plan.arm
            && let Some(carrier) = &carrier
        {
            carrier.receiver_added(self.id);
        }
        let mut st = self.state.lock();
        self.refresh_key(&mut st);
        let (inside, rest) = st.table.split_for_session();
        let terms = self.terms_in(&st, inside, stream);
        let (hello, replay_window) = (plan.hello, plan.replay);
        if !stream || st.ended || !(hello || replay_window) {
            return Ok(terms);
        }
        let room = |st: &State, n: u64| st.next_seq + n + SEQ_HEADROOM < SEQ_END;
        if hello && room(&st, 1) {
            let next = st.next_seq + 1;
            st.control(&Control::Hello { seq: next });
            for bound in rest {
                if room(&st, 2) {
                    // A bind is a frame of its own: `State::control` cuts them every
                    // `CHECKPOINT_FRAMES` with the rest of the queue (up to 4,096 binds follow a
                    // full name table).
                    st.control(&Control::Bind {
                        id: bound.id,
                        name: bound.octets,
                    });
                }
            }
        }
        // What is replayed names itself, but its names are bound first, so the brackets of the
        // standing values hold messages and nothing else.
        let mut standing = Vec::new();
        if hello {
            for (stood, left) in st.standing.replay(now) {
                if let Some(used) = self.replay_binding(&mut st, &stood.name, now) {
                    standing.push((stood, left, used));
                }
            }
        }
        let mut replay = Vec::new();
        if replay_window {
            let window = st.window;
            for held in st.history.since(since, &window, now) {
                if let Some(used) = self.replay_binding(&mut st, &held.name, now) {
                    replay.push((held, used));
                }
            }
        }
        if !standing.is_empty() && room(&st, 2 + standing.len() as u64) {
            st.control(&Control::StandingBegin);
            for (stood, left, used) in standing {
                let seq = st.take_seq();
                self.stats.replayed.bump();
                st.fifo.push(Item::Data(Pending {
                    seq,
                    id: used.id,
                    name: used.octets,
                    named: true,
                    stand: Some(left),
                    origin: Some(Origin::Standing(stood.seq)),
                    payload: stood.payload,
                    repacked: false,
                    at: now,
                    inflight: false,
                    frag: None,
                }));
            }
            st.control(&Control::StandingEnd);
        }
        // A window message over one frame is replayed as a run of fragments, as it was sent.
        let frag_size = carrier.as_ref().map_or(0, |c| {
            fragment_size(
                limits::STREAM_FRAME_DEFAULT.min(c.stream_frame_max()),
                self.message_limit,
            )
        });
        // A checkpoint goes into the replay every `CHECKPOINT_OCTETS` of payload or
        // `CHECKPOINT_FRAMES` messages (a message is at least a frame of its own at worst), as one
        // goes between a message's fragments: a receiver that joined holds, and then ends the
        // session, for what it accepted with no checkpoint, and the whole window of up to 16 MiB
        // queued ahead of the first one would be 4 times what it accepts. They take sequences, so
        // they are counted in the room the replay needs.
        let cuts = if self.checkpointing.is_some() {
            let mut cut = ReplayCuts::default();
            let total = replay.len();
            replay
                .iter()
                .enumerate()
                .filter(|(i, (held, used))| {
                    cut.after(
                        held.payload.len() + used.octets.len() + REPLAY_HEADER_MAX,
                        held.payload.len() > self.message_limit,
                        i + 1 == total,
                    )
                })
                .count()
        } else {
            0
        };
        let needed: usize = replay
            .iter()
            .map(|(held, _)| self.sequences_of(held.payload.len(), frag_size))
            .sum::<usize>()
            + cuts;
        if room(&st, needed as u64 + 1) {
            let (mut cut, total) = (ReplayCuts::default(), replay.len());
            for (i, (held, used)) in replay.into_iter().enumerate() {
                if held.payload.len() > self.message_limit {
                    let charge = (frag_size > 0)
                        .then(|| self.big.try_charge(held.payload.len()).ok())
                        .flatten();
                    let Some(charge) = charge else {
                        self.stats.replay_refused.bump();
                        continue;
                    };
                    self.stats.replayed.bump();
                    self.push_fragments(
                        &mut st,
                        used.id,
                        used.octets,
                        Some(Origin::Replayed(held.seq)),
                        held.payload,
                        frag_size,
                        Arc::new(charge),
                        now,
                    );
                    cut.after(0, true, false);
                    continue;
                }
                let seq = st.take_seq();
                self.stats.replayed.bump();
                let len = held.payload.len() + used.octets.len() + REPLAY_HEADER_MAX;
                st.fifo.push(Item::Data(Pending {
                    seq,
                    id: used.id,
                    name: used.octets,
                    named: true,
                    stand: None,
                    origin: Some(Origin::Replayed(held.seq)),
                    payload: held.payload,
                    repacked: false,
                    at: now,
                    inflight: false,
                    frag: None,
                }));
                if cut.after(len, false, i + 1 == total) {
                    let _ = self.push_checkpoint(&mut st, now, Why::Fragment);
                }
            }
        }
        // Only the stream's writer is started here: this is not an emitter, so a datagram lane
        // flag set now would have no writer behind it (the messages waiting there leave when an
        // emitter or the carrier's call back takes the lane).
        let spawn = self.stream_kick(&mut st);
        drop(st);
        if spawn {
            self.spawn_stream();
        }
        Ok(terms)
    }

    /// What a welcome queues, decided under one lock before anything is queued or the gate is
    /// armed: `hello` (the `HELLO`, the binds and the standing values: a fresh device, or a claim
    /// the limiter admitted), `replay` (the window from `since`) and `arm` (something is queued,
    /// so the stream's frames wait for the receiver's route). A claim the limiter refuses is
    /// `Err`: it changes nothing, so it cannot stall the stream.
    fn plan_welcome(
        &self,
        fresh: bool,
        claim: bool,
        since: Option<u64>,
        now: Instant,
    ) -> Result<Plan, ClaimRefused> {
        let mut st = self.state.lock();
        self.refresh_key(&mut st);
        if st.ended {
            return Ok(Plan::default());
        }
        let hello = fresh || claim;
        let replay_wanted = self.mode == ChannelMode::Window && (hello || since.is_some());
        let held = if replay_wanted {
            let window = st.window;
            st.history.since(since, &window, now)
        } else {
            Vec::new()
        };
        if fresh {
            return Ok(Plan {
                hello,
                replay: replay_wanted,
                arm: true,
            });
        }
        if claim {
            let standing: usize = st
                .standing
                .replay(now)
                .iter()
                .map(|(stood, _)| stood.payload.len())
                .sum();
            let wanted = held
                .iter()
                .map(|h| h.payload.len())
                .sum::<usize>()
                .saturating_add(standing);
            self.replay_allowed(&mut st, wanted, held.len() <= 1, now, "ASK_NEW")?;
            return Ok(Plan {
                hello,
                replay: replay_wanted,
                arm: true,
            });
        }
        let replay = replay_wanted && self.since_replay_allowed(&mut st, &held, now);
        Ok(Plan {
            hello: false,
            replay,
            arm: replay && !held.is_empty(),
        })
    }

    /// Whether a receiver that is not new may be replayed `held` (what its `ASK_SINCE` asked
    /// for): see [`Self::replay_allowed`]. A replay of nothing is no replay.
    fn since_replay_allowed(&self, st: &mut State, held: &[Held], now: Instant) -> bool {
        if held.is_empty() {
            return true;
        }
        // The payload: what already waits is weighed in `queued`, and a window that exactly fills
        // the default (256 messages of 4,096 octets, 1 MiB) must fit an empty queue.
        let wanted: usize = held.iter().map(|h| h.payload.len()).sum();
        self.replay_allowed(st, wanted, held.len() == 1, now, "ASK_SINCE")
            .is_ok()
    }

    /// Whether `wanted` octets of replay may be queued for a receiver the sender was not asked
    /// to welcome as a new one: at most once per [`SINCE_REPLAY_EVERY`] per channel, and only
    /// while the stream's FIFO has room for it under `queue_bytes` (what already waits and the
    /// replay fit it), or, when nothing waits, the replay is one message (`single`: the queue's
    /// own rule, one message over it when no other data waits). A receiver asks as often as
    /// its signature allows, and each replay goes to every receiver on the route and waits in
    /// the FIFO behind a stream that may be stalled; what is refused is counted
    /// (`replay_refused`). An `ASK_SINCE` is then answered without the replay (the session's
    /// `S_SEQ` tells it the window was not replayed and its gap stands as `Lagged` until its next
    /// ask); an `ASK_NEW` claim is refused `Busy` (the caller turns `ClaimRefused` into that).
    /// `what` names the ask for the log.
    fn replay_allowed(
        &self,
        st: &mut State,
        wanted: usize,
        single: bool,
        now: Instant,
        what: &'static str,
    ) -> Result<(), ClaimRefused> {
        let since = st
            .since_replayed
            .map(|at| now.saturating_duration_since(at))
            .filter(|elapsed| *elapsed < SINCE_REPLAY_EVERY);
        // The queue's rule (§19.4 item 4): what waits plus the replay fits `queue_bytes`, or
        // nothing waits and the replay is one message (a window of one large message must be
        // replayable). An empty FIFO alone admits nothing: a window of up to 16 MiB of small
        // messages is not queued whole for one `ASK_SINCE`.
        let queued = st.fifo.data_bytes();
        let fits = queued.saturating_add(wanted) <= self.queue_bytes || (queued == 0 && single);
        if since.is_some() || !fits {
            self.stats.replay_refused.bump();
            tracing::debug!(
                channel = self.id,
                soon = since.is_some(),
                fits,
                wanted,
                "a replay asked for with {what} was not queued"
            );
            // The wait the limiter names: what is left of its second, or a second for a FIFO to
            // drain.
            let wait = since.map_or(SINCE_REPLAY_EVERY, |elapsed| SINCE_REPLAY_EVERY - elapsed);
            return Err(ClaimRefused {
                retry_ms: u64::try_from(wait.as_millis().max(1)).unwrap_or(u64::MAX),
                soon: since.is_some(),
            });
        }
        st.since_replayed = Some(now);
        Ok(())
    }

    /// The id a replayed message of the name with these octets carries (it names itself, so the
    /// id only has to be unique): the bound one, or a new bind.
    fn replay_binding(&self, st: &mut State, octets: &Bytes, now: Instant) -> Option<Use> {
        let name = Name::decode(octets.clone()).ok()?;
        if let Some(used) = st.table.touch(&name, now) {
            return Some(used);
        }
        st.bind(&self.stats, &name, octets.clone(), now, true).ok()
    }

    /// Everything that waits is on its way or counted: no frame is pending and no writer is
    /// active (a test asks).
    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        let st = self.state.lock();
        st.latest.is_empty()
            && st.big.is_empty()
            && st.fifo.is_empty()
            && !st.datagram_writing
            && !st.stream_writing
    }

    /// Whether the datagram lane's writer flag is set and the first sequence of the frame it has
    /// handed over and not recorded (a test asks).
    #[cfg(test)]
    pub(crate) fn datagram_lane(&self) -> (bool, Option<u64>) {
        let st = self.state.lock();
        (st.datagram_writing, st.datagram_in_flight)
    }

    /// What the writers and the queues hold, in words (a test that waited in vain says it).
    #[cfg(test)]
    pub(crate) fn lane_report(&self) -> String {
        let st = self.state.lock();
        format!(
            "datagram_writing {}, stream_writing {}, in flight {:?}, latest {}, big {}, fifo {}, \
             drain requested {} (generation {})",
            st.datagram_writing,
            st.stream_writing,
            st.datagram_in_flight,
            st.latest.len(),
            st.big.len(),
            st.fifo.len(),
            self.drain_requested.load(Ordering::Acquire),
            self.slot.generation()
        )
    }

    /// The carrier calls back, as its writer task does (a test stands in for that task).
    #[cfg(test)]
    pub(crate) fn call_back(self: &Arc<Self>) {
        if let Some(carrier) = self.slot.get() {
            let generation = self.slot.generation();
            let _ = self.drain_requested.compare_exchange(
                generation,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            self.drain_from_carrier(&carrier);
        }
    }

    /// The carrier's call back has cleared the request for it and has not yet taken the lane:
    /// the window a test cannot otherwise hold open.
    #[cfg(test)]
    pub(crate) fn clear_drain_request(&self) {
        self.drain_requested.store(0, Ordering::Release);
    }

    /// Messages waiting in the queues (a test asks; an attached app counts what a lost holder
    /// takes from it).
    #[cfg_attr(not(any(test, feature = "attach")), allow(dead_code))]
    pub(crate) fn pending(&self) -> usize {
        let st = self.state.lock();
        st.latest.len() + st.big.len() + st.fifo.len()
    }

    /// Payload octets waiting in the stream's FIFO (a test asks).
    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.state.lock().fifo.data_bytes()
    }

    /// Hashes in the ring of sent frames (a test asks).
    #[cfg(test)]
    pub(crate) fn sent_frames(&self) -> usize {
        self.state.lock().sent.len()
    }

    /// Names bound (a test asks).
    #[cfg(test)]
    pub(crate) fn names(&self) -> usize {
        self.state.lock().table.len()
    }

    /// How many times the name table hashed a name (a test asks).
    #[cfg(test)]
    pub(crate) fn table_lookups(&self) -> u64 {
        self.state.lock().table.lookups()
    }

    /// The channel's next sequence moves `n` ahead, as if that many messages had been sent (a test
    /// stands in for a sender that has been busy while a receiver was away).
    #[cfg(test)]
    pub(crate) fn skip_sequences(&self, n: u64) {
        self.state.lock().next_seq += n;
    }
}

/// What `enqueue` decided.
enum Step {
    Done(Kick),
    Wait,
    /// A reader of the node's own `get` has no room (the local feed).
    WaitLocal(Arc<Sink>),
}

fn stand_refused(full: StandFull) -> EmitError {
    match full {
        StandFull::Names { would_be } => EmitError::TooLarge {
            what: "standing names in one channel",
            size: would_be,
            max: super::verbs::STANDING_NAMES_MAX,
        },
        StandFull::Bytes { would_be } => EmitError::TooLarge {
            what: "standing octets in one channel",
            size: would_be,
            max: super::verbs::STANDING_BYTES_MAX,
        },
    }
}

/// One space's senders by author slot, each slot's by mode (`index`).
type SpaceSenders = std::collections::BTreeMap<u16, [Option<Arc<TxChannel>>; 3]>;

/// The channels a node sends on and what they share: the fixed route, the counters.
#[derive(Default)]
pub(crate) struct Tx {
    /// The carrier every frame goes to (the node's fixed route, stage 3).
    pub(crate) carrier: Arc<CarrierSlot>,
    /// What the frame layer counted.
    pub(crate) stats: Arc<TxStats>,
    /// The octets of large messages (channel.md §19) queued to send, across the node's channels:
    /// [`frag::SEND_NODE_MAX`].
    pub(crate) big: Arc<LargeBudget>,
    /// The senders by space, then author slot, then mode.
    channels: parking_lot::RwLock<super::FastMap<Name, SpaceSenders>>,
    /// Counts every time a slot of `channels` was given another sender: what [`SenderCache`]
    /// checks to know its sender is still the one held here.
    epoch: AtomicU64,
}

/// The senders one space handle emits on in author slot 0, the node's own, by mode, so that an
/// emission does not look the sender up by hashing the space's name: valid while [`Tx::epoch`] is
/// what it was when it was kept. The channels of other slots are looked up. Read by one snapshot
/// (arc-swap: no lock, no reference counted, and an emitter never waits for another's), replaced
/// by [`Self::keep`].
#[derive(Default)]
pub(crate) struct SenderCache([arc_swap::ArcSwapOption<Kept>; 3]);

/// A sender and the [`Tx::epoch`] it was kept at.
type Kept = (u64, Arc<TxChannel>);

impl SenderCache {
    /// Run `f` on the sender kept for `mode`, if `tx` has not replaced any sender since it was
    /// kept; `None` when there is none to run it on. `f` runs on a snapshot: a sender kept
    /// meanwhile does not stop it.
    pub(crate) fn with<R>(
        &self,
        tx: &Tx,
        mode: ChannelMode,
        f: impl FnOnce(&Arc<TxChannel>) -> R,
    ) -> Option<R> {
        let epoch = tx.epoch();
        match &*self.0[index(mode)].load() {
            Some(kept) if kept.0 == epoch => Some(f(&kept.1)),
            _ => None,
        }
    }

    /// Keep `sender` for `mode`; `epoch` is [`Tx::epoch`] as read **before** the sender was
    /// looked up, so a replacement that raced the lookup leaves the entry stale, never wrong.
    pub(crate) fn keep(&self, epoch: u64, mode: ChannelMode, sender: &Arc<TxChannel>) {
        self.0[index(mode)].store(Some(Arc::new((epoch, Arc::clone(sender)))));
    }
}

fn index(mode: ChannelMode) -> usize {
    match mode {
        ChannelMode::Latest => 0,
        ChannelMode::Reliable => 1,
        ChannelMode::Window => 2,
        // `emit` names a `Mode`, which has no `Ask`: an `Ask` channel has no sender.
        ChannelMode::Ask => unreachable!("no emission is made in the Ask mode"),
    }
}

impl Tx {
    /// How many times a slot was given another sender (see [`SenderCache`]).
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// The sender of `(space, mode)` in author slot `slot`, if there is one.
    pub(crate) fn get(&self, space: &Name, mode: ChannelMode, slot: u16) -> Option<Arc<TxChannel>> {
        self.channels.read().get(space)?.get(&slot)?[index(mode)].clone()
    }

    /// Every sender this node has: what the maintenance pass visits.
    pub(crate) fn all(&self) -> Vec<Arc<TxChannel>> {
        self.channels
            .read()
            .values()
            .flat_map(|slots| slots.values())
            .flat_map(|modes| modes.iter().flatten().cloned())
            .collect()
    }

    /// Drop the sender of every channel that ended (closed by its holder, expired, at its
    /// sequence limit, or the space's): a closed channel's sender answers nothing and sends
    /// nothing, so what is left is memory and a visit of every maintenance pass, and a holder
    /// that opens and closes author slots (65,535 numbers a space and mode) would grow both. The
    /// `END` of a channel is queued before its sender is dropped here: the sender's own tasks and
    /// the callers that flush it hold it until it has been written. Returns how many were
    /// dropped.
    pub(crate) fn sweep_closed(&self) -> usize {
        let mut channels = self.channels.write();
        let mut dropped = 0;
        for slots in channels.values_mut() {
            for modes in slots.values_mut() {
                for held in modes.iter_mut() {
                    if held
                        .as_ref()
                        .is_some_and(|tx| tx.live.closed.load(Ordering::Acquire))
                    {
                        *held = None;
                        dropped += 1;
                    }
                }
            }
            slots.retain(|_, modes| modes.iter().any(Option::is_some));
        }
        channels.retain(|_, slots| !slots.is_empty());
        if dropped > 0 {
            // A sender kept by a space handle (slot 0's) is no longer the one held here.
            self.epoch.fetch_add(1, Ordering::Release);
        }
        dropped
    }

    /// The sender of `(space, mode)` in author slot `slot` for the channel `id`: the one held if
    /// it is of that channel and the channel did not end, else the one `make` builds (under the
    /// lock, so two callers never make two senders of one channel: they would share a sequence
    /// counter's nonces).
    pub(crate) fn get_or_make(
        &self,
        space: &Name,
        mode: ChannelMode,
        slot: u16,
        id: u64,
        make: impl FnOnce() -> Arc<TxChannel>,
    ) -> Arc<TxChannel> {
        let mut channels = self.channels.write();
        let held = &mut channels
            .entry(space.clone())
            .or_default()
            .entry(slot)
            .or_default()[index(mode)];
        if let Some(held) = held
            && held.id == id
            && !held.live.closed.load(Ordering::Acquire)
        {
            return Arc::clone(held);
        }
        let made = make();
        *held = Some(Arc::clone(&made));
        self.epoch.fetch_add(1, Ordering::Release);
        made
    }
}
