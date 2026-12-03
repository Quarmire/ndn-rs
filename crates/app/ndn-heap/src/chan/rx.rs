//! The receiver (docs/specs/channel.md, The receiver): what a node does with a channel frame the
//! host hands it ([`NodeHandle::deliver_frame`]), in the order the spec gives.
//!
//! **Before any cryptography**, each costs at most a length test, a header parse or one lookup:
//! a frame under 46 octets or over the largest any session may grant; a marker, version, kind or
//! class that is not assigned; a count or sequence the kind does not allow; a channel id this
//! device holds no session of (a **stream** frame is **held**, copied, and taken in when a session
//! of that id is installed: [`rx_hold`](super::rx_hold); a datagram is lost); a frame over the
//! limit that session grants for its class; a
//! `Reliable` or `Window` frame on a datagram; a session whose sender no longer stands (the
//! generation check: **the first frame after the node holds the removing record is refused**, the
//! session ends and the `Items` are told); a key epoch the session does not hold (no AEAD attempt:
//! the sender is asked again, at most once a second); a `seq0` the replay window has seen or
//! passed. Only then one AEAD attempt, and a sequence is marked seen **after** the tag verified:
//! a forged copy of a genuine `seq0` is an attempt and a refusal and burns nothing.
//!
//! **After** the tag: the messages parse (the whole frame or none of it), a `CONTROL` frame is read
//! (`BIND`, `UNBIND`, `HELLO`, `END`, the standing bracket), a gap in `Reliable` and `Window` is
//! told and, in `Window`, asked for again, a message with a name id the table does not know is held
//! 50 ms, and what is left is pushed to each [`Sink`] of the space whose path filter keeps it.
//!
//! Frames of one channel are processed one at a time, under one lock, in the order they were
//! handed in. No timer task runs: the hold is swept by frames, by `Items` polls and by the node's
//! maintenance pass.

use super::FastMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_transport::side_header::HeaderError;
use ndn_transport::{FaceId, FramePool, POOLED_MIN, SideClass, SideKind};
use parking_lot::{Mutex, RwLock};

use super::aead::{Aead, FrameCipher};
use super::checkpoint::Record;
use super::control::Control;
use super::evidence::{ChannelEvidence, EvidenceKind};
use super::frag::{Fragment, LargeBudget, Run};
use super::frame::{FrameError, Header, Opened, open_in};
use super::hub::Counter;
use super::items::{Out, Sink};
use super::key::FrameKey;
use super::latest::Pair;
use super::limits::{
    FRAME_OVERHEAD, MIN_FRAME_LEN, STREAM_FRAME_DEFAULT, STREAM_FRAME_MAX, message_limit_for,
};
use super::local::SinkSet;
use super::message::{Message, Origin};
use super::replay::{Replay, ReplayWindow};
use super::rx_hold::Hold;
use super::rx_names::{Held, Names, Seen};
use super::sessions::{EndReason, RecvSession, RecvSessions, Unknown};
#[cfg(feature = "attach")]
use super::verbs::Modes;
use super::verbs::{Author, Emitted, Got, Kind, LiveEnd, Trust};
use super::verify::{
    Accepted, Bucket, Budget, Ceiling, Charge, Dup, Judged, Mismatch, NotKept, Share, Silence,
    UNCOVERED_FRAMES, UNCOVERED_OCTETS, Verify,
};
use super::wire::{Bind, ChannelMode};
use crate::error::Timestamp;
use crate::host::NodeHandle;
use crate::log::{Alert, Change};
use crate::node::NodeInner;
use crate::rt::Instant;

/// The shortest time between two re-asks of a `Window` sender made because of a gap.
pub(crate) const REASK_EVERY: Duration = Duration::from_secs(1);

/// How often budget starvation is told as a warning: every 30 s at most.
const STARVED_NOTICE: Duration = Duration::from_secs(30);

/// How long a channel without checkpoints does not ask the sender where it stands again after an
/// answer showed its replay window is not ahead of it (the frames it refused as too old were
/// old): 30 s.
const PROBE_QUIET: Duration = Duration::from_secs(30);

/// What a node says of the bar of the face a forged frame came over, from what it knows when it
/// raises the alert: the bar is asked of the node's [`IngressBar`](super::bar::IngressBar), and
/// whether the forwarder applied it is told by the bar when its answer comes (the face is this
/// node's own, which is never barred; the forwarder holds no such face). Without a bar attached
/// nothing is barred, and the text says so and what to do.
pub(crate) fn bar_said(attached: bool, face: u64) -> String {
    if attached {
        format!(
            "this node asked its forwarder to bar face {face} from channel frames (the bar's own \
             log line says whether the forwarder did, and why not if it could not: the face is \
             this node's own, or the forwarder holds no such face)"
        )
    } else {
        format!(
            "no IngressBar is attached to this node, so face {face} is NOT barred: attach one \
             (`attach_forwarder` or `attach_bar`), or bar that link at the forwarder (the \
             `side/quarantine` management verb)"
        )
    }
}

/// The parts of a node the receiver works with, borrowed for the length of one frame. The receiver
/// is one piece of code in two places: the node that holds a space (its sessions come from signed
/// answers) and an attached app's channel-only node (its sessions come from the holder's
/// `READ_OPENED`, and it has no forwarder, no judge and no record of the space). What differs is
/// behind [`RxHost`]; the tables are the same types.
#[derive(Clone, Copy)]
pub(crate) struct RxNode<'a> {
    pub(crate) rx: &'a Receivers,
    pub(crate) stats: &'a RxStats,
    pub(crate) sessions: &'a RecvSessions,
    pub(crate) pool: &'a FramePool,
    pub(crate) host: &'a dyn RxHost,
}

/// A receiver asks the sender of a channel for its session again (a frame came under a key epoch
/// not held, far ahead of the sequences held, or at sequences refused as too old, or a key holder
/// wrote the names it reads by).
pub(crate) struct AskAgain {
    pub(crate) space: Name,
    pub(crate) sender: Name,
    pub(crate) mode: ChannelMode,
    pub(crate) slot: u16,
    pub(crate) channel: u64,
    pub(crate) why: &'static str,
    /// The replay window's highest when frames were refused as too old: what the sender's
    /// answer is checked against ([`ChannelRx::window_checked`]).
    pub(crate) probed: Option<u64>,
}

/// A `Window` receiver asks its sender again for the sequences from `since`.
pub(crate) struct AskSince {
    pub(crate) space: Name,
    pub(crate) sender: Name,
    pub(crate) mode: ChannelMode,
    pub(crate) slot: u16,
    pub(crate) since: u64,
}

/// What the receiver needs of the node it runs in, beyond its tables (see [`RxNode`]). Every
/// method is for an event that costs more than a frame (an ask, an alert, an end): none is called
/// per frame in the steady state.
pub(crate) trait RxHost: Send + Sync {
    /// The person of the device `device` as this node judges it: `Author::by` of its items.
    fn author_person(&self, device: &Name) -> Name;
    /// The clock, in milliseconds, evidence is stamped with.
    fn clock_ms(&self) -> u64;
    /// Judge the sender of `session` again after the trust generation or the record moved. An
    /// attached app's sessions are the holder's verdict: it is never asked.
    fn recheck(&self, session: &RecvSession) -> Result<(), EndReason>;
    /// What is said of the bar of the face a forged frame came over ([`bar_said`]).
    fn bar_said(&self, face: u64) -> String;
    /// Bar the face `ingress` from channel frames, if this node can.
    fn bar(&self, ingress: u64);
    /// Keep evidence that a frame is not the sender's (and, for an attached app, send it to the
    /// holder: `EVIDENCE`).
    fn evidence(&self, evidence: ChannelEvidence);
    /// Raise `alert` for `space`.
    fn alert(&self, space: &Name, alert: Alert);
    /// Ask the sender again (see [`AskAgain`]); returns at once.
    fn ask_again(&self, ask: AskAgain);
    /// Ask a `Window` sender again for a gap; `done` is cleared when the ask is over.
    fn ask_since(&self, ask: AskSince, done: Arc<AtomicBool>);
}

/// What the receiver counted: the proof of what a frame cost and why it was not delivered.
#[derive(Default)]
pub(crate) struct RxStats {
    /// Frames handed to the receiver.
    pub(crate) frames: Counter,
    /// Frames under 46 octets: dropped before anything else.
    pub(crate) short: Counter,
    /// Frames whose first octet is not the side marker.
    pub(crate) marker: Counter,
    /// Frames of a version other than 1.
    pub(crate) version: Counter,
    /// Frames of a kind not assigned, on a class it never uses, or not sealed (an `UP`).
    pub(crate) kind: Counter,
    /// Frames shorter than their header.
    pub(crate) truncated: Counter,
    /// Frames whose message count the kind does not allow.
    pub(crate) count: Counter,
    /// Frames whose sequence reaches 2^63.
    pub(crate) sequence: Counter,
    /// Frames over the limit of their class.
    pub(crate) oversize: Counter,
    /// Frames of a channel id this device holds no session of.
    pub(crate) unknown_channel: Counter,
    /// `Reliable` or `Window` frames that came as datagrams.
    pub(crate) wrong_class: Counter,
    /// Frames of a session whose sender no longer stands (the session ended).
    pub(crate) not_member: Counter,
    /// Frames under a key epoch the session does not hold: dropped without an AEAD attempt.
    pub(crate) unknown_epoch: Counter,
    /// Of those, the ones that did not ask the sender again (one ask a second).
    pub(crate) epoch_limited: Counter,
    /// Asks made because of a frame under an unknown key epoch.
    pub(crate) epoch_asks: Counter,
    /// Frames whose `seq0` the replay window had seen: dropped before the AEAD.
    pub(crate) replayed: Counter,
    /// Frames whose `seq0` is below the replay window: dropped before the AEAD.
    pub(crate) too_old: Counter,
    /// Frames that authenticated and whose `seq0` is more than 2^24 above what the window has
    /// seen and the sender's last answer said: refused, and the sender is asked again (a
    /// genuine frame can only be that far after the receiver was cut off).
    pub(crate) too_far: Counter,
    /// Times the replay window of a channel without checkpoints was put back at the sender's
    /// signed sequence because an authentic frame far above it had moved it past the sender.
    pub(crate) window_rebased: Counter,
    /// AEAD attempts: the only cryptography a frame costs.
    pub(crate) aead_attempts: Counter,
    /// Attempts that failed: not this session's key, or altered.
    pub(crate) unauthentic: Counter,
    /// Frames that authenticated and were refused: a message or record that does not parse.
    pub(crate) malformed: Counter,
    /// Frames that authenticated and were taken.
    pub(crate) accepted: Counter,
    /// Messages read from accepted frames.
    pub(crate) messages: Counter,
    /// Messages dropped for a name id the table did not know within 50 ms, or because 64 were
    /// held already.
    pub(crate) unknown_name: Counter,
    /// Messages held for their bind.
    pub(crate) name_held: Counter,
    /// Messages dropped at once because the hold was full.
    pub(crate) hold_full: Counter,
    /// `BIND`s and `NAMED` messages whose id or name was refused.
    pub(crate) bad_bind: Counter,
    /// `STANDING` messages outside the standing bracket.
    pub(crate) standing_stray: Counter,
    /// `REPLAYED` messages whose original was delivered already.
    pub(crate) duplicates: Counter,
    /// Gaps told in `Reliable` and `Window`.
    pub(crate) gaps: Counter,
    /// Re-asks made because of a gap in `Window`.
    pub(crate) reasks: Counter,
    /// `CONTROL` frames taken.
    pub(crate) controls: Counter,
    /// `HELLO`s taken.
    pub(crate) hellos: Counter,
    /// `CHECKPOINT` frames taken (read, and judged when the sender's key verifies them).
    pub(crate) checkpoints: Counter,
    /// Checkpoints whose signature verified under the sender's key.
    pub(crate) checkpoints_verified: Counter,
    /// Checkpoints dropped unread because the channel's or the node's bucket was empty
    /// ([`Bucket`]): each verification costs a hash and an Ed25519 verify, and a holder of the
    /// channel key can seal a genuine checkpoint again at any number of fresh sequences. A
    /// dropped checkpoint is neither a forgery nor a bad checkpoint: what waited for it stays
    /// held, and the silence rule applies.
    pub(crate) checkpoints_over_rate: Counter,
    /// Checkpoints that could not be verified because this device holds no certificate of the
    /// sender's key (not a forgery: the silence rule applies).
    pub(crate) unverifiable_checkpoints: Counter,
    /// Checkpoints that opened under the channel key and did not verify under the sender's: the
    /// session was dropped.
    pub(crate) bad_checkpoints: Counter,
    /// Accepted frames a verified checkpoint contradicted (each is evidence).
    pub(crate) mismatches: Counter,
    /// Second authentic frames at an already accepted sequence (each is evidence; not delivered).
    pub(crate) conflicts: Counter,
    /// Frames no checkpoint judged: forgotten for the ring's bounds (4,096 frames, 4 MiB a
    /// channel, 16 MiB a node), or below a range that was verified without them.
    pub(crate) unchecked: Counter,
    /// Frames held for a lane that had to wait for a verified checkpoint.
    pub(crate) held: Counter,
    /// Held frames dropped, once for each lane that lost them: over the hold's bounds, or
    /// unlisted for good (a lost checkpoint), or 3 s old.
    pub(crate) held_dropped: Counter,
    /// Times the names a key holder wrote (a contradicted `CONTROL` frame) were taken back.
    pub(crate) resets: Counter,
    /// Sessions ended because no checkpoint verified in 3 s.
    pub(crate) unverifiable: Counter,
    /// Frames of a space no `Items` wants.
    pub(crate) no_sink: Counter,
    /// Sessions ended by the receiver (a removed sender, the sender's `END`).
    pub(crate) ended: Counter,
    /// Large messages (channel.md §19) whose first fragment started a run in a lane.
    pub(crate) frag_started: Counter,
    /// Large messages gathered whole and delivered.
    pub(crate) frag_completed: Counter,
    /// Runs of a name that a newer message of the name dropped in `Latest` (the mode: not told).
    pub(crate) frag_replaced: Counter,
    /// Runs a message that began (or an expired lane) abandoned: told as missed.
    pub(crate) frag_abandoned: Counter,
    /// Fragments that did not continue their run (an offset that was not the next, another
    /// total, name or origin): the run was dropped and told.
    pub(crate) frag_inconsistent: Counter,
    /// Fragments of a message whose start was lost, refused or abandoned: told as missed.
    pub(crate) frag_orphans: Counter,
    /// Starts the node's reassembly bound could not take: told as missed.
    pub(crate) frag_refused: Counter,
    /// Runs dropped for making no progress in 30 s.
    pub(crate) frag_expired: Counter,
    /// Frames of a channel id this device holds no session of that were refused because the hold
    /// had no room for them: their own face held the most already, or the frame is larger than a
    /// face's share.
    pub(crate) held_unknown_full: Counter,
    /// Frames held for an unknown channel id that were pushed out, before they were claimed or
    /// expired, to make room for a frame of a face that held less.
    pub(crate) held_unknown_evicted: Counter,
    /// Frames of an unknown channel id that were held 2 s without a session coming: dropped.
    pub(crate) held_unknown_expired: Counter,
    /// Frames the node could not keep for checkpoints (`unchecked` too) or hold for a `Verified`
    /// lane because the node's 16 MiB is taken by channels that hold more than their equal part,
    /// while this channel was within its own: the other channels give the excess back at the
    /// next maintenance pass. A count that keeps rising says a peer holds the keys of many
    /// channels. Told once in 30 s as a warning.
    pub(crate) budget_starved: Counter,
}

/// Why a frame was not delivered. Every reason is counted by the node (channel.md §12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dropped {
    /// Under 46 octets.
    Short,
    /// The first octet is not the side marker `0x00`: not a channel frame.
    NotASideFrame,
    /// A version other than 1.
    Version,
    /// A kind that is not assigned, is on a class it never uses, or is not sealed.
    Kind,
    /// Shorter than the 20-octet header.
    Truncated,
    /// A message count the kind does not allow.
    Count,
    /// A sequence at or above 2^63.
    Sequence,
    /// Over the limit of its class.
    Oversize,
    /// No session of that channel is held (or it ended while the frame waited): a datagram is
    /// lost, and so is a stream frame the hold has no room for (a face's share, §12.1 row 4).
    UnknownChannel,
    /// A `Reliable` or `Window` data frame on a datagram.
    WrongClass,
    /// Under a key epoch the session does not hold; the sender is asked again, at most once a
    /// second.
    UnknownEpoch,
    /// A sequence seen already.
    Replayed,
    /// A sequence below the replay window.
    TooOld,
    /// Authenticated, and its sequence is more than 2^24 above the highest this receiver has
    /// seen and the sender's last answer said (a receiver cut off longer than that is told by
    /// the sender's next answer, which this frame makes the receiver ask for, at most once a
    /// second).
    TooFar,
    /// The tag did not verify.
    Unauthentic,
    /// Authenticated, and a message or record in it does not parse.
    Malformed,
    /// The session is held for the holder's attached readers alone, which read the frames
    /// themselves from a ring: the node takes none of them (`NodeInner::chan_reads_only`).
    ReadsOnly,
}

/// What [`NodeHandle::deliver_frame`] did with a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Delivery {
    /// A data frame: its messages were read and pushed to the `Items` that want them (a message
    /// held for an unknown name or dropped as a duplicate is among `messages`).
    Delivered {
        /// Messages the frame carried.
        messages: usize,
    },
    /// A `CONTROL` frame was read and applied.
    Control,
    /// A `CHECKPOINT` frame was read: its signature was checked, and the frames it covers were
    /// settled, exposed or released.
    Checkpoint,
    /// The frame was accepted and is **not delivered yet**: it waits for a checkpoint that lists
    /// it (a `Trust::Verified` receiver) or for a verified checkpoint to lift the hold (frames
    /// went unchecked for longer than `max(4 x period, 100 ms)`). It is delivered or dropped, and
    /// counted, when one arrives.
    Deferred,
    /// A second authentic frame at a sequence that already holds an accepted frame of other
    /// octets (a holder of the channel key made one of the two): **an event, not a delivery**.
    /// The first accepted stays the one delivered; evidence was made at once, and neither face is
    /// barred nor named in an alert until a checkpoint that covers the sequence says which of the
    /// two frames the sender did not send (a sequence a checkpoint already listed is decided at
    /// once, against the second frame's face).
    Conflict,
    /// Not delivered, and why. Nothing was changed but a counter.
    Dropped(Dropped),
    /// The session ended with this frame: the sender no longer stands, or said `END`. The frame is
    /// not delivered, and every `Items` of the space is told.
    Ended(EndReason),
    /// A **stream** frame of a channel id this device holds no session of: kept at most 2 s for
    /// the session to be installed (it is the session Data that tells the channel's key; the frame
    /// is not decrypted and decides nothing), then dropped.
    Held,
}

/// The octets of `name` as a Name TLV's value.
fn name_octets(name: &Name) -> Bytes {
    let tlv = name.encode_to_tlv();
    let skip = match tlv.get(1) {
        Some(253) => 4,
        Some(254) => 6,
        Some(255) => 10,
        _ => 2,
    };
    tlv.slice(skip..)
}

/// What a frame leaves to do after its lock is let go.
#[derive(Default)]
struct Post {
    /// Ask the `Window` sender again for the sequences from here.
    reask: Option<u64>,
    /// The session ends with this reason (the sender said `END` and a checkpoint listed it, a
    /// checkpoint was not the sender's, nothing verified in time).
    end: Option<EndReason>,
    /// An authentic frame was too far ahead of the sequences held: ask the sender again.
    far: bool,
    /// Faces to bar from channel frames, each once.
    bars: Vec<u64>,
    /// What the host is told: each becomes a `Change::Alert` and a `warn` log.
    alerts: Vec<Alert>,
    /// A holder of the key wrote the names this receiver reads by: ask the sender again.
    resync: bool,
    /// A genuine-looking frame was refused as too old on a channel that sends no checkpoints: the
    /// window's highest then, to compare with what the sender's next answer says. Ask again.
    wedge: Option<u64>,
}

/// The class of sinks a frame is applied for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    /// [`Trust::Prompt`] sinks: the frame is applied as it is accepted.
    Prompt,
    /// [`Trust::Verified`] sinks: the frame is applied when a checkpoint that lists it verified.
    Verified,
}

/// The bit of a held frame that says the `Prompt` lane has not been given it yet (the receiver
/// held it because no checkpoint verified in time).
const PROMPT: u8 = 1;
/// The bit that says the `Verified` lane has not been given it yet.
const VERIFIED: u8 = 2;

/// The most frames a channel holds for its lanes: the replay window's size.
const HELD_MAX: usize = super::verify::SLOTS_MAX;

/// The sinks of a channel's space and mode, by what they trust.
struct Lanes {
    prompt: Arc<[Arc<Sink>]>,
    verified: Arc<[Arc<Sink>]>,
}

/// The messages of a parsed `DATA` frame, and the names they carry (a message says which name by
/// its index, [`Message::name_index`]): a buffer kept between frames, so a frame costs no
/// allocation for them.
#[derive(Clone, Default)]
struct Parsed {
    messages: Vec<Message>,
    names: Vec<Bytes>,
}

/// What a frame is, parsed: the messages of a `DATA` frame or the record of a `CONTROL` frame.
#[derive(Clone)]
enum Body {
    Data(Parsed),
    Control(Control),
}

/// A frame accepted and not yet applied to a lane.
struct Deferred {
    seq0: u64,
    header: Header,
    body: Body,
    at: Instant,
    /// The lanes that have not been given it ([`PROMPT`], [`VERIFIED`]).
    lanes: u8,
    /// Octets it is held for (the hold's own bound, [`HOLD_BYTES`](super::verify::HOLD_BYTES)).
    bytes: usize,
    /// Its octets are charged to the channel's share by the slot kept for the checkpoint (a frame
    /// of 32 KiB or more is kept as a handle: the same frame, counted once, security review 4
    /// H-1), so the hold does not charge them again. Cleared when the slot goes (judged,
    /// forgotten) while the frame is still held: [`ChannelRx::recharge`].
    covered: bool,
}

impl Deferred {
    /// The octets this frame is charged to the share for: none while its slot is.
    fn charged(&self) -> usize {
        if self.covered { 0 } else { self.bytes }
    }
}

/// What one class of sinks has been given of a channel: the name table it reads by, the
/// sequences it expects, the standing bracket, and the messages on their way to it. A channel
/// has a prompt pipe always and a verified one while a `Trust::Verified` `Items` takes it, so a
/// frame a key holder forged cannot rename what the verified sinks read until a checkpoint lists it.
struct Pipe {
    names: Names<Message>,
    seen: Seen,
    /// The sequence the next frame of the stream should start at.
    expected: Option<u64>,
    standing_open: bool,
    /// The messages of the frame being taken, on their way to the sinks (a buffer kept between
    /// frames, so a frame costs no allocation for them).
    out: Vec<Out>,
    /// The first sequence a `Window` re-ask is still owed from.
    pending_since: Option<u64>,
    reask_at: Option<Instant>,
    /// This is the verified pipe: what it carries was listed by a verified checkpoint before it
    /// was given ([`Emitted::verified`]).
    verified: bool,
    /// The message being gathered from fragments, if one is (channel.md §19.5).
    run: Run,
    /// A ring told a gap of the stream lane that the next frame's jump in sequences would tell
    /// again: that frame does not tell it.
    gap_told: bool,
}

impl Pipe {
    fn new(table: &[Bind], verified: bool) -> Pipe {
        Pipe {
            names: Self::names(table),
            seen: Seen::default(),
            expected: None,
            standing_open: false,
            out: Vec::new(),
            pending_since: None,
            reask_at: None,
            verified,
            run: Run::Idle,
            gap_told: false,
        }
    }

    fn names(table: &[Bind]) -> Names<Message> {
        let mut names = Names::default();
        for bind in table {
            // A table the sender signed: an id or name that is not valid is skipped.
            let _ = names.bind(bind.id, &name_octets(&bind.name));
        }
        names
    }

    /// Forget what a key holder may have written: the names go back to the session's table and the
    /// standing bracket closes. Returns the messages that were held for an id (they are dropped).
    fn reset(&mut self, table: &[Bind]) -> usize {
        let held = self.names.held();
        self.names = Self::names(table);
        self.standing_open = false;
        self.out.clear();
        self.run.clear();
        held
    }
}

struct RxState {
    replay: ReplayWindow,
    prompt: Pipe,
    verified: Option<Pipe>,
    /// The sequence the sender's last `HELLO` said its next message takes.
    hello: Option<u64>,
    /// Prepared ciphers by frame key: the key held and the one before it.
    ciphers: Vec<(FrameKey, FrameCipher)>,
    /// The messages of the frame being taken (a buffer kept between frames).
    parsed: Parsed,
    /// The face the last accepted frame came over.
    last_ingress: u64,
    ended: bool,
    /// The frames accepted and the checkpoint clock: present when the sender checkpoints.
    verify: Option<Verify>,
    /// Frames waiting for a lane: held by silence (`Prompt`) or by `Trust::Verified`.
    held: VecDeque<Deferred>,
    held_bytes: usize,
    /// A frame waited past `unchecked_max` with no verified checkpoint: what follows is held for
    /// the `Prompt` lane until one verifies.
    hold_active: bool,
    /// The sender's `END` waits here, by its sequence, until a checkpoint lists it.
    pending_end: Option<u64>,
    /// The highest sequence an accepted `DATA` or `CONTROL` frame took.
    highest: u64,
    /// `Verified` sinks already told that this channel cannot be verified (by address).
    refused: Vec<usize>,
    /// No frame asks the sender where it stands before this (a channel without checkpoints whose
    /// window is not ahead of the sender, or one that was asked a moment ago): see
    /// [`ChannelRx::window_checked`].
    probe_quiet_until: Option<Instant>,
    /// How many checkpoints this channel may have verified: [`Bucket::for_period`].
    checkpoint_bucket: Bucket,
    /// This channel's part of the node's bytes for frames kept for checkpoints and frames held:
    /// present when the sender checkpoints.
    share: Option<Arc<Share>>,
}

impl RxState {
    /// Held octets leave the hold: the node's budget has them back.
    fn give_back(&mut self, held: usize, charged: usize) {
        self.held_bytes -= held;
        if let Some(share) = &self.share {
            share.release(charged);
        }
    }

    fn cipher_index(&mut self, key: &FrameKey, aead: Aead) -> usize {
        if let Some(at) = self
            .ciphers
            .iter()
            .position(|(held, _)| held.expose() == key.expose())
        {
            return at;
        }
        // The key held and the one before it: a third evicts the oldest.
        if self.ciphers.len() >= 2 {
            self.ciphers.remove(0);
        }
        self.ciphers
            .push((key.clone(), FrameCipher::new(key, aead)));
        self.ciphers.len() - 1
    }
}

/// One channel as this device receives it: the session, the replay window, the name table, and
/// what a gap and a `HELLO` need.
pub(crate) struct ChannelRx {
    session: Arc<RecvSession>,
    channel: u64,
    space: Name,
    mode: ChannelMode,
    /// The author slot of the channel (0 for the sender's own node): what `Emitted::slot`,
    /// `GetNotice::Retracted` and the alerts name.
    slot: u16,
    /// The writer's person and device, shared by every item the channel delivers.
    author: Arc<Author>,
    aead: Aead,
    datagram_limit: usize,
    stream_limit: usize,
    message_limit: usize,
    /// Where the sequences of this receiver begin, as the session said (`S_SEQ`).
    start: u64,
    /// The checkpoint period the sender announced, `None` when it sends none.
    period: Option<Duration>,
    sinks: RwLock<(u64, Arc<Lanes>)>,
    reasking: Arc<AtomicBool>,
    /// How many frames of this channel wait for room in an `Items` that blocks (back pressure):
    /// while one does, this receiver is not reading the stream, so the silence of the sender's
    /// checkpoints is not counted (a checkpoint cannot arrive behind a frame that is not taken).
    waiting: AtomicUsize,
    state: Mutex<RxState>,
}

/// Counts a frame that waits for room in an `Items`, for as long as it is held.
struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Waiting(count)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ChannelRx {
    fn new(session: &Arc<RecvSession>, node: &RxNode<'_>) -> ChannelRx {
        let terms = session.terms();
        let writer = session.sender().clone();
        let frame_max = usize::try_from(terms.frame_max).unwrap_or(usize::MAX);
        let period =
            (terms.ckpt_ms > 0).then(|| Duration::from_millis(terms.ckpt_ms.clamp(1, 2_000)));
        let share = period.map(|_| node.rx.budget.share());
        ChannelRx {
            channel: session.id(),
            space: session.space().clone(),
            mode: session.mode(),
            slot: session.slot(),
            author: Author::shared(node.host.author_person(&writer), writer),
            aead: terms.aead,
            datagram_limit: frame_max.clamp(MIN_FRAME_LEN, STREAM_FRAME_MAX),
            stream_limit: frame_max.clamp(STREAM_FRAME_DEFAULT, STREAM_FRAME_MAX),
            message_limit: message_limit_for(
                frame_max.clamp(STREAM_FRAME_DEFAULT, STREAM_FRAME_MAX),
            ),
            start: terms.seq,
            period,
            sinks: RwLock::new((
                u64::MAX,
                Arc::new(Lanes {
                    prompt: Arc::from([]),
                    verified: Arc::from([]),
                }),
            )),
            reasking: Arc::new(AtomicBool::new(false)),
            waiting: AtomicUsize::new(0),
            state: Mutex::new(RxState {
                replay: ReplayWindow::new(),
                prompt: Pipe::new(&terms.table, false),
                verified: None,
                hello: None,
                ciphers: Vec::with_capacity(2),
                parsed: Parsed::default(),
                last_ingress: 0,
                ended: false,
                verify: period
                    .zip(share.as_ref())
                    .map(|(p, share)| Verify::new(p, Arc::clone(share))),
                held: VecDeque::new(),
                held_bytes: 0,
                hold_active: false,
                pending_end: None,
                highest: 0,
                refused: Vec::new(),
                probe_quiet_until: None,
                checkpoint_bucket: Bucket::for_period(period.unwrap_or(Duration::from_secs(1))),
                share,
            }),
            session: Arc::clone(session),
        }
    }

    /// The sinks of this channel's space that take its mode, as of the registry's generation.
    fn lanes(&self, rx: &Receivers) -> Arc<Lanes> {
        let generation = rx.sinks.generation();
        {
            let cached = self.sinks.read();
            if cached.0 == generation {
                return Arc::clone(&cached.1);
            }
        }
        let mine: Vec<Arc<Sink>> = rx
            .sinks
            .lock()
            .iter()
            .filter(|s| s.takes(&self.space, self.mode))
            .cloned()
            .collect();
        let (verified, prompt): (Vec<_>, Vec<_>) =
            mine.into_iter().partition(|s| s.trust == Trust::Verified);
        let lanes = Arc::new(Lanes {
            prompt: prompt.into(),
            verified: verified.into(),
        });
        *self.sinks.write() = (generation, Arc::clone(&lanes));
        lanes
    }

    /// A ring's reader says `missed` frames of one of its lanes were lost to it (it was lapped or
    /// demoted): every sink of the channel is told, in its place in the stream. A gap in the
    /// stream lane of `Reliable` and `Window` is told here and not again by the sequence rule
    /// when the next frame shows the jump; a `Window` receiver asks again for what it lost.
    pub(crate) fn ring_gap(&self, node: &RxNode<'_>, stream: bool, missed: u64) {
        let lanes = self.lanes(node.rx);
        let mut st = self.state.lock();
        if st.ended {
            return;
        }
        let sequenced = stream && self.mode != ChannelMode::Latest;
        st.prompt.gap_told |= sequenced;
        for sink in lanes.prompt.iter() {
            sink.gap(missed);
        }
        if let Some(verified) = st.verified.as_mut() {
            verified.gap_told |= sequenced;
            for sink in lanes.verified.iter() {
                sink.gap(missed);
            }
        }
        node.stats.gaps.bump();
    }

    /// The sequence the sender said its next message takes, if a `HELLO` came.
    #[cfg(test)]
    pub(crate) fn hello(&self) -> Option<u64> {
        self.state.lock().hello
    }

    /// The face the last accepted frame came over.
    #[cfg(test)]
    pub(crate) fn last_ingress(&self) -> u64 {
        self.state.lock().last_ingress
    }

    /// Messages held now for an unbound id.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.state.lock().prompt.names.held()
    }

    /// Frames held for a lane now, and the octets they are charged (a test asks).
    #[cfg(test)]
    pub(crate) fn deferred(&self) -> (usize, usize) {
        let st = self.state.lock();
        (st.held.len(), st.held_bytes)
    }

    /// The octets of sealed frames kept as slots for the checkpoints (a test asks).
    #[cfg(test)]
    pub(crate) fn slot_bytes(&self) -> usize {
        self.state.lock().verify.as_ref().map_or(0, Verify::bytes)
    }

    /// The octets of frames held that no slot charges for any more (their slot was judged or
    /// forgotten) and that are not charged to the share either: what the node's bound does not
    /// cover (a test asks; it is 0 once the recharge has run for every frame that lost its slot).
    #[cfg(test)]
    pub(crate) fn held_uncharged_without_slot(&self) -> usize {
        let st = self.state.lock();
        let Some(v) = st.verify.as_ref() else {
            return 0;
        };
        st.held
            .iter()
            .filter(|d| d.covered && !v.kept_pending(d.seq0))
            .map(|d| d.bytes)
            .sum()
    }

    /// The octets the held frames are charged to the share for (a test asks).
    #[cfg(test)]
    pub(crate) fn held_charged(&self) -> usize {
        self.state.lock().held.iter().map(Deferred::charged).sum()
    }

    /// Whether this channel is holding frames for the `Prompt` lane for want of a verified
    /// checkpoint (a test asks).
    #[cfg(test)]
    pub(crate) fn holding(&self) -> bool {
        self.state.lock().hold_active
    }

    fn sweep(&self, rx: &Receivers, stats: &RxStats, now: Instant) {
        let lanes = self.lanes(rx);
        let mut st = self.state.lock();
        let mut dropped = st.prompt.names.sweep(now);
        if let Some(verified) = st.verified.as_mut() {
            dropped += verified.names.sweep(now);
        }
        self.expire_runs(&mut st, stats, &lanes, now);
        drop(st);
        if dropped > 0 {
            rx.held.fetch_sub(dropped, Ordering::AcqRel);
            for _ in 0..dropped {
                stats.unknown_name.bump();
            }
        }
    }

    /// The checkpoint clocks of this channel at `now`, with nothing but time to go on: frames the
    /// `Verified` lane has held 3 s are dropped (counted, `Lagged`), and a channel whose accepted
    /// frames waited 3 s for a verified checkpoint ends. Called by the node's maintenance pass.
    fn sweep_checks(&self, rx: &Receivers, stats: &RxStats, now: Instant) -> Option<EndReason> {
        let lanes = self.lanes(rx);
        let mut st = self.state.lock();
        if st.ended {
            return None;
        }
        // A frame the `Verified` lane waited 3 s for is never going to be listed.
        let mut expired = Vec::new();
        for d in st.held.iter_mut() {
            if d.lanes & VERIFIED != 0
                && now.saturating_duration_since(d.at) > super::verify::UNVERIFIED_MAX
            {
                d.lanes &= !VERIFIED;
                expired.push((d.seq0, d.header.sequences()));
            }
        }
        for (seq0, sequences) in expired {
            self.lose_lane(&mut st, stats, &lanes, Lane::Verified, seq0, sequences);
        }
        self.shed(&mut st, stats, &lanes);
        self.drop_done(&mut st);
        // A receiver that is not reading cannot be told by checkpoints: its silence is its own.
        if self.waiting.load(Ordering::Acquire) > 0 {
            return None;
        }
        let silence = st.verify.as_ref().map(|v| v.silence(now))?;
        match silence {
            Silence::End => {
                let why = unverifiable(st.verify.as_ref()?, now);
                // The session ends with frames still waiting: each lane that was to be given one
                // is told it missed it, before the end.
                self.lose_all_held(&mut st, stats, &lanes);
                stats.unverifiable.bump();
                Some(why)
            }
            _ => None,
        }
    }

    async fn receive(
        &self,
        node: &RxNode<'_>,
        header: Header,
        frame: Bytes,
        ingress: u64,
        now: Instant,
    ) -> Delivery {
        let stats = node.stats;
        let limit = match header.class {
            SideClass::Datagram => self.datagram_limit,
            SideClass::Stream => self.stream_limit,
        };
        if frame.len() > limit {
            stats.oversize.bump();
            return Delivery::Dropped(Dropped::Oversize);
        }
        let fifo_mode = self.mode != ChannelMode::Latest;
        if fifo_mode && header.class == SideClass::Datagram {
            stats.wrong_class.bump();
            return Delivery::Dropped(Dropped::WrongClass);
        }
        let lanes = self.lanes(node.rx);
        // Back pressure: a stream frame is not taken while an `Items` that blocks has no room.
        let mut now = now;
        let mut waited = false;
        if fifo_mode && header.class == SideClass::Stream && header.kind == SideKind::Data {
            let blocked = lanes
                .prompt
                .iter()
                .chain(lanes.verified.iter())
                .any(|sink| sink.blocks());
            if blocked {
                let _waiting = Waiting::new(&self.waiting);
                for sink in lanes.prompt.iter().chain(lanes.verified.iter()) {
                    sink.wait_room().await;
                }
                // The stream was not read meanwhile, so the sender's checkpoints (behind this
                // frame) could not come. The clock of the frames waiting for one starts again
                // from now **if this frame is accepted** (`dispatch`): a frame that is not (no
                // key, a copy, too old) says nothing about the path, and the wait it spent is
                // not credited to a flood of frames.
                now = Instant::now();
                waited = true;
            }
        }
        // The generation check: the sender is judged again when the trust generation or the
        // space's record moved since, before this frame is taken.
        if !self.session.is_current()
            && let Err(why) = node.host.recheck(&self.session)
        {
            stats.not_member.bump();
            node.rx.end_channel(node.sessions, self.channel, &why);
            return Delivery::Ended(why);
        }
        let Some((key, epoch)) = self.session.frame_key_epoch(header.key_epoch, now) else {
            return self.unknown_epoch(node, now);
        };
        let mut post = Post::default();
        let delivery = {
            let mut st = self.state.lock();
            self.process(
                &mut st, node, &lanes, header, frame, limit, &key, epoch, ingress, now, waited,
                &mut post,
            )
        };
        self.finish(node, post, now, delivery)
    }

    /// What a frame left to do once its lock was let go: tell the host, bar faces, end the
    /// session, ask again.
    fn finish(&self, node: &RxNode<'_>, post: Post, now: Instant, delivery: Delivery) -> Delivery {
        let Post {
            reask,
            end,
            far,
            bars,
            alerts,
            resync,
            wedge,
        } = post;
        let host = node.host;
        for alert in alerts {
            match &alert {
                Alert::ChannelForgery {
                    writer,
                    channel,
                    seq,
                    via,
                    ..
                } => tracing::warn!(
                    %writer, channel = format_args!("{channel:016x}"), seq, via = via.0,
                    "a frame of this channel is not the sender's: a key holder made it; {}",
                    host.bar_said(via.0)
                ),
                Alert::ChannelCheckpoint {
                    writer,
                    channel,
                    via,
                    ..
                } => tracing::warn!(
                    %writer, channel = format_args!("{channel:016x}"), via = via.0,
                    "a checkpoint of this channel is not the sender's: the session was dropped; {}",
                    host.bar_said(via.0)
                ),
                _ => {}
            }
            host.alert(&self.space, alert);
        }
        for ingress in bars {
            host.bar(ingress);
        }
        if let Some(why) = end {
            self.session.end(why.clone());
            node.sessions.remove(self.channel);
            node.rx.end_channel(node.sessions, self.channel, &why);
            return Delivery::Ended(why);
        }
        if let Some(since) = reask {
            self.reask(node, since);
        }
        if far {
            self.ask_again(
                node,
                now,
                "a frame came far ahead of the sequences held",
                None,
            );
        }
        if wedge.is_some() {
            self.ask_again(
                node,
                now,
                "frames of the sender's sequences are refused as too old",
                wedge,
            );
        }
        if resync {
            self.ask_again(
                node,
                now,
                "a key holder wrote the names this device reads by",
                None,
            );
        }
        delivery
    }

    /// A frame under a key epoch the session does not hold: no AEAD attempt. The sender is asked
    /// again, at most once a second per sender.
    fn unknown_epoch(&self, node: &RxNode<'_>, now: Instant) -> Delivery {
        let stats = node.stats;
        stats.unknown_epoch.bump();
        if !self.ask_again(node, now, "a frame came under a new key epoch", None) {
            stats.unknown_channel.bump();
            return Delivery::Dropped(Dropped::UnknownChannel);
        }
        Delivery::Dropped(Dropped::UnknownEpoch)
    }

    /// Ask the sender for the session again, at most once a second per sender (one limit for every
    /// cause: a frame under an unknown key epoch, and an authentic frame far ahead of the
    /// sequences held). The answer brings the key epoch it holds and the sequence it has reached.
    /// With `probed` (the replay window's highest when frames were refused as too old) the answer
    /// is also what the window is checked against ([`Self::window_checked`]).
    /// False when this node holds no session of the channel any more.
    fn ask_again(
        &self,
        node: &RxNode<'_>,
        now: Instant,
        why: &'static str,
        probed: Option<u64>,
    ) -> bool {
        let stats = node.stats;
        match node.sessions.unknown_epoch(self.channel, now) {
            Unknown::Ask {
                space,
                sender,
                mode,
                slot,
            } => {
                stats.epoch_asks.bump();
                node.host.ask_again(AskAgain {
                    space,
                    sender,
                    mode,
                    slot,
                    channel: self.channel,
                    why,
                    probed,
                });
                true
            }
            Unknown::Limited => {
                stats.epoch_limited.bump();
                true
            }
            Unknown::NoSession => false,
        }
    }

    /// The sender answered after frames of its sequences were refused as too old on a channel
    /// that sends no checkpoints. `probed` is the window's highest when the sender was asked: every
    /// frame accepted by then was sent before the answer was made, so it is below the sequence
    /// the answer says the sender has reached ([`RecvSession::seq`], signed). A window that is
    /// not below it was moved by a frame the sender did not send (a holder of the key sealed one
    /// far ahead, within the jump bound): it is put back at the sender's sequence, and the
    /// frames the sender sends from there are taken again. Otherwise the refusals were of
    /// genuinely old frames, and nobody asks again for a while.
    fn window_checked(&self, node: &RxNode<'_>, probed: u64) {
        let signed = self.session.seq();
        let mut st = self.state.lock();
        if st.ended {
            return;
        }
        if probed >= signed && st.replay.ahead_of(signed) {
            st.replay.rebase(signed);
            node.stats.window_rebased.bump();
            tracing::warn!(
                writer = %self.author.writer, channel = format_args!("{:016x}", self.channel),
                window = probed, sender = signed,
                "the replay window of this channel was ahead of the sender (a holder of the channel key sealed a frame far above the sender's): put back at the sender's sequence"
            );
        } else {
            st.probe_quiet_until = Some(Instant::now() + PROBE_QUIET);
        }
    }

    /// Ask the `Window` sender again for the sequences from `since`.
    fn reask(&self, node: &RxNode<'_>, since: u64) {
        if self.reasking.swap(true, Ordering::AcqRel) {
            return;
        }
        node.stats.reasks.bump();
        node.host.ask_since(
            AskSince {
                space: self.space.clone(),
                sender: self.author.writer.clone(),
                mode: self.mode,
                slot: self.slot,
                since,
            },
            Arc::clone(&self.reasking),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        lanes: &Lanes,
        header: Header,
        frame: Bytes,
        limit: usize,
        key: &FrameKey,
        epoch: u32,
        ingress: u64,
        now: Instant,
        resumed: bool,
        post: &mut Post,
    ) -> Delivery {
        let stats = node.stats;
        if st.ended {
            stats.unknown_channel.bump();
            return Delivery::Dropped(Dropped::UnknownChannel);
        }
        // A frame of the channel sweeps what has been held 50 ms: no timer runs.
        let mut swept = st.prompt.names.sweep(now);
        if let Some(verified) = st.verified.as_mut() {
            swept += verified.names.sweep(now);
        }
        if swept > 0 {
            node.rx.held.fetch_sub(swept, Ordering::AcqRel);
            for _ in 0..swept {
                stats.unknown_name.bump();
            }
        }
        if !st.prompt.run.is_idle() || st.verified.as_ref().is_some_and(|p| !p.run.is_idle()) {
            self.expire_runs(st, stats, lanes, now);
        }
        // A frame at a sequence the window has seen is a copy; but a frame that differs from the
        // one accepted there gets one AEAD attempt (at most three a sequence), because a second
        // authentic frame at one sequence is a conflict a key holder made.
        let mut second = false;
        match st.replay.check(header.seq0) {
            Replay::Fresh => {}
            Replay::Replayed => match st.verify.as_mut().map(|v| v.seen(header.seq0, &frame)) {
                Some(Dup::Different) => second = true,
                _ => {
                    stats.replayed.bump();
                    return Delivery::Dropped(Dropped::Replayed);
                }
            },
            Replay::TooOld => {
                stats.too_old.bump();
                // On a channel with checkpoints the silence rule ends a session a far frame wedged;
                // on one without, nothing would: a frame at or above what the sender last signed
                // that the window calls too old is a reason to ask the sender where it stands.
                if st.verify.is_none()
                    && st.probe_quiet_until.is_none_or(|until| now >= until)
                    && header.seq0 >= self.session.seq()
                {
                    post.wedge = st.replay.highest();
                    st.probe_quiet_until = Some(now + REASK_EVERY);
                }
                return Delivery::Dropped(Dropped::TooOld);
            }
        }
        let at = st.cipher_index(key, self.aead);
        stats.aead_attempts.bump();
        // The octets as they came are kept for the checkpoint that judges them. A large frame
        // is kept as it is, a handle and no copy: it is a buffer of its own (a stream record
        // read into one, a pool's), and opening it copies it once into a buffer from the
        // node's pool, which a frame before it freed. A small one is copied: it may be a slice
        // of a larger buffer its reader shares, which a kept frame must not pin. (Opened in
        // place when no checkpoint keeps it.)
        let kept = st.verify.is_some().then(|| {
            if frame.len() >= POOLED_MIN {
                frame.clone()
            } else {
                Bytes::copy_from_slice(&frame)
            }
        });
        let opened = match open_in(&st.ciphers[at].1, frame, limit, node.pool) {
            Ok(opened) => opened,
            Err(FrameError::Authentication) => {
                stats.unauthentic.bump();
                return Delivery::Dropped(Dropped::Unauthentic);
            }
            Err(_) => {
                stats.malformed.bump();
                return Delivery::Dropped(Dropped::Malformed);
            }
        };
        if second {
            return self.second(
                st, node, lanes, &header, &opened, kept, ingress, epoch, now, post,
            );
        }
        // A frame far above everything this receiver has seen and the sender last said is refused
        // and marks nothing: a holder of the key can seal any `seq0`, and one such frame marked
        // would make every genuine frame after it too old. The sender's last answer moves the
        // floor (the receiver is asked again), so a receiver cut off for longer than the bound is
        // not stuck.
        if st.replay.beyond(self.start, header.seq0)
            && st
                .replay
                .beyond(self.start.max(self.session.seq()), header.seq0)
        {
            stats.too_far.bump();
            post.far = true;
            return Delivery::Dropped(Dropped::TooFar);
        }
        // Marked only now: a forged frame of a genuine `seq0` burned nothing.
        st.replay.mark(header.seq0);
        st.last_ingress = ingress;
        stats.accepted.bump();
        // A checkpoint takes a sequence too, but nothing is delivered under it: a retraction runs
        // to the highest sequence of a frame that carried something.
        if header.kind != SideKind::Checkpoint {
            st.highest = st
                .highest
                .max(header.seq0 + header.sequences().saturating_sub(1));
        }
        let body = match header.kind {
            SideKind::Data => {
                let mut messages = match opened.messages(self.message_limit) {
                    Ok(messages) => messages,
                    Err(_) => {
                        stats.malformed.bump();
                        return Delivery::Dropped(Dropped::Malformed);
                    }
                };
                st.parsed.messages.clear();
                st.parsed.names.clear();
                if messages
                    .parse_into(&mut st.parsed.messages, &mut st.parsed.names)
                    .is_err()
                {
                    st.parsed.messages.clear();
                    st.parsed.names.clear();
                    stats.malformed.bump();
                    return Delivery::Dropped(Dropped::Malformed);
                }
                if header.class != SideClass::Stream && messages.fragments() > 0 {
                    // A fragment is a frame of the stream: a datagram carries none.
                    st.parsed.messages.clear();
                    st.parsed.names.clear();
                    stats.malformed.bump();
                    return Delivery::Dropped(Dropped::Malformed);
                }
                Body::Data(std::mem::take(&mut st.parsed))
            }
            SideKind::Control => match Control::decode(opened.plaintext()) {
                Ok(control) => {
                    stats.controls.bump();
                    Body::Control(control)
                }
                Err(_) => {
                    stats.malformed.bump();
                    return Delivery::Dropped(Dropped::Malformed);
                }
            },
            SideKind::Checkpoint => {
                let delivery = self.on_checkpoint(
                    st,
                    node,
                    lanes,
                    &header,
                    opened.plaintext(),
                    kept,
                    ingress,
                    epoch,
                    now,
                    true,
                    post,
                );
                return self.after(st, now, post, delivery);
            }
            // `Header::new` refuses every other kind (`UP`, `QUERY`, `ANSWER`) before the AEAD, so
            // none reaches here; the arm stays so that a kind added later is dropped, not opened.
            _ => {
                stats.kind.bump();
                return Delivery::Dropped(Dropped::Kind);
            }
        };
        let plain = opened.plaintext().len() + FRAME_OVERHEAD;
        let delivery = self.dispatch(
            st, node, lanes, header, body, kept, plain, ingress, epoch, now, resumed, post,
        );
        self.after(st, now, post, delivery)
    }

    /// What follows every frame: a `Window` sender is asked again for a gap, at most once a second.
    fn after(
        &self,
        st: &mut RxState,
        now: Instant,
        post: &mut Post,
        delivery: Delivery,
    ) -> Delivery {
        if self.mode == ChannelMode::Window
            && st.prompt.pending_since.is_some()
            && st
                .prompt
                .reask_at
                .is_none_or(|at| now.saturating_duration_since(at) >= REASK_EVERY)
        {
            post.reask = st.prompt.pending_since.take();
            st.prompt.reask_at = Some(now);
        }
        delivery
    }

    /// An accepted `DATA` or `CONTROL` frame, parsed: record it for the checkpoint that will judge
    /// it, then give it to each lane that may have it now and hold it for the rest.
    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        lanes: &Lanes,
        header: Header,
        mut body: Body,
        kept: Option<Bytes>,
        plain: usize,
        ingress: u64,
        epoch: u32,
        now: Instant,
        resumed: bool,
        post: &mut Post,
    ) -> Delivery {
        let stats = node.stats;
        // `Verified` sinks of a channel whose sender sends no checkpoints are told, once each,
        // that nothing will be delivered to them.
        if st.verify.is_none() && !lanes.verified.is_empty() {
            self.refuse_verified(st, lanes);
        }
        let rebinds = match &body {
            Body::Data(parsed) => !parsed.names.is_empty(),
            Body::Control(control) => {
                matches!(control, Control::Bind { .. } | Control::Unbind { .. })
            }
        };
        let mut covered = false;
        let mut gone: Vec<u64> = Vec::new();
        if let (Some(v), Some(kept)) = (st.verify.as_mut(), kept) {
            if resumed {
                // The frame waited for room and is accepted: the stream was not read meanwhile.
                v.restart_clock(now);
            }
            v.note_accepted(now);
            // What was accepted earns the verification of the checkpoints that cover it
            // ([`Bucket::credit`]): a sender at the rate of its link signs more than two a period.
            st.checkpoint_bucket.credit(kept.len());
            let handle = kept.len() >= POOLED_MIN;
            let (forgot, kept) = v.offer(
                header.seq0,
                Accepted {
                    frame: kept,
                    ingress,
                    at: now,
                    sequences: header.sequences(),
                    kind: header.kind,
                    epoch,
                    rebinds,
                },
            );
            stats.unchecked.add(forgot + u64::from(kept.is_err()));
            covered = handle && kept.is_ok();
            if kept == Err(NotKept::Starved) {
                node.rx.starved(self, stats, now);
            }
            gone = v.take_forgotten();
            let silence = v.silence(now);
            let why = (silence == Silence::End).then(|| unverifiable(v, now));
            match (silence, why) {
                (Silence::End, Some(why)) => {
                    self.lose_all_held(st, stats, lanes);
                    post.end = Some(why.clone());
                    stats.unverifiable.bump();
                    return Delivery::Ended(why);
                }
                (Silence::Hold, _) => st.hold_active = true,
                _ => {}
            }
        }
        self.uncover(st, stats, lanes, gone);
        let verified_wanted = st.verify.is_some() && !lanes.verified.is_empty();
        if verified_wanted && st.verified.is_none() {
            st.verified = Some(Pipe::new(&self.session.terms().table, true));
        } else if lanes.verified.is_empty() {
            st.verified = None;
        }
        let prompt_now = !st.hold_active;
        let waiting =
            (if prompt_now { 0 } else { PROMPT }) | (if verified_wanted { VERIFIED } else { 0 });
        let held_body = (waiting != 0).then(|| body.clone());
        let mut delivery = Delivery::Deferred;
        if prompt_now {
            delivery = self.apply(
                st,
                Lane::Prompt,
                node,
                &lanes.prompt,
                &header,
                &mut body,
                now,
                post,
            );
        }
        // The `Prompt` lane has no sink: nothing was delivered to anyone, and the frame waits for
        // the checkpoint that lists it.
        if lanes.prompt.is_empty()
            && verified_wanted
            && matches!(delivery, Delivery::Delivered { .. })
        {
            delivery = Delivery::Deferred;
        }
        // The buffer the messages were parsed into is kept for the next frame.
        if let Body::Data(mut buffer) = body {
            buffer.names.clear();
            st.parsed = buffer;
        }
        if let Some(held_body) = held_body {
            stats.held.bump();
            let deferred = Deferred {
                seq0: header.seq0,
                header,
                body: held_body,
                at: now,
                lanes: waiting,
                bytes: plain,
                covered,
            };
            self.defer(st, node, now, lanes, deferred);
        }
        delivery
    }

    /// Tell each `Verified` sink, once, that this channel cannot be verified: its sender sends no
    /// checkpoints (its path has no stream), so nothing is delivered to it.
    fn refuse_verified(&self, st: &mut RxState, lanes: &Lanes) {
        for sink in lanes.verified.iter() {
            let id = Arc::as_ptr(sink) as usize;
            if st.refused.contains(&id) {
                continue;
            }
            st.refused.push(id);
            sink.end(
                self.channel,
                LiveEnd::Ended {
                    writer: self.author.writer.clone(),
                    reason: EndReason::Unverifiable {
                        why: format!(
                            "{} sends no checkpoints on this channel (its path has no stream), so \
                             nothing it sends can be verified: ask for `Trust::Prompt`, or use a \
                             path with a stream",
                            self.author.writer
                        ),
                    },
                },
            );
        }
    }

    /// Put a frame the lanes wait for in the hold, within its bounds: at most 4,096 frames and 4
    /// MiB of the channel's (counted apart from its slots), and the channel's part of the node's 16 MiB (its share, equal to every
    /// other channel's, [`Budget`]). Past a bound the oldest is dropped, counted and told as a
    /// `Lagged` to the lanes that had not been given it; when the node's bytes are taken by
    /// channels over their part the frame itself is dropped, and counted `budget_starved`.
    fn defer(&self, st: &mut RxState, node: &RxNode<'_>, now: Instant, lanes: &Lanes, d: Deferred) {
        let stats = node.stats;
        let Some(share) = st.share.clone() else {
            // Nothing is held for a channel without checkpoints.
            self.lose(st, stats, lanes, &d);
            return;
        };
        loop {
            if st.held.len() < HELD_MAX && st.held_bytes + d.bytes <= super::verify::HOLD_BYTES {
                if d.covered {
                    break;
                }
                match share.try_charge(d.bytes) {
                    Charge::Granted => break,
                    Charge::Starved => {
                        node.rx.starved(self, stats, now);
                        self.lose(st, stats, lanes, &d);
                        return;
                    }
                    Charge::OverShare => {}
                }
            }
            let Some(old) = st.held.pop_front() else {
                // Nothing of this channel's to give up: the frame itself cannot be held.
                self.lose(st, stats, lanes, &d);
                return;
            };
            st.give_back(old.bytes, old.charged());
            self.lose(st, stats, lanes, &old);
        }
        st.held_bytes += d.bytes;
        st.held.push_back(d);
    }

    /// A held frame whose slot is gone (judged by a checkpoint that left it held, or forgotten for
    /// room) is charged for itself from then on; the node's bytes taken, it is dropped, told.
    fn recharge(&self, st: &mut RxState, stats: &RxStats, lanes: &Lanes) {
        let (Some(share), Some(v)) = (st.share.clone(), st.verify.as_ref()) else {
            return;
        };
        if !st.held.iter().any(|d| d.covered && !v.kept_pending(d.seq0)) {
            return;
        }
        for mut d in std::mem::take(&mut st.held) {
            let slot = st.verify.as_ref().is_some_and(|v| v.kept_pending(d.seq0));
            if d.covered && !slot {
                if share.try_charge(d.bytes) == Charge::Granted {
                    d.covered = false;
                } else {
                    self.lose(st, stats, lanes, &d);
                    st.give_back(d.bytes, 0);
                    continue;
                }
            }
            st.held.push_back(d);
        }
    }

    /// The slots at `gone` were forgotten for room: a frame held for a lane whose octets such a
    /// slot charged is charged for itself **now**, or dropped and told when the share cannot take
    /// it (the cap, or the node's bytes), so the hold is never outside the node's bound, not even
    /// until the next checkpoint or tick. The held frames are in the order they were accepted, so
    /// each is found by a search, not a walk: the cost of a frame is the slots it forgot, not the
    /// frames held. (A frame the search misses is caught by [`ChannelRx::recharge`].)
    fn uncover(&self, st: &mut RxState, stats: &RxStats, lanes: &Lanes, gone: Vec<u64>) {
        if gone.is_empty() || st.held.is_empty() {
            return;
        }
        let Some(share) = st.share.clone() else {
            return;
        };
        for seq0 in gone {
            let at = st.held.partition_point(|d| d.seq0 < seq0);
            let Some(d) = st.held.get_mut(at) else {
                continue;
            };
            if d.seq0 != seq0 || !d.covered {
                continue;
            }
            if share.try_charge(d.bytes) == Charge::Granted {
                d.covered = false;
            } else if let Some(d) = st.held.remove(at) {
                self.lose(st, stats, lanes, &d);
                st.give_back(d.bytes, 0);
            }
        }
    }

    /// Give back what the channel holds above its part of the node's bytes: its frames kept for
    /// checkpoints (farthest first), then its held frames, oldest first (told as lost). The part
    /// shrinks when a channel is added, so the channels that came first make room for it here.
    fn shed(&self, st: &mut RxState, stats: &RxStats, lanes: &Lanes) {
        let gone = st
            .verify
            .as_mut()
            .map(|v| {
                stats.unchecked.add(v.shed());
                v.take_forgotten()
            })
            .unwrap_or_default();
        self.uncover(st, stats, lanes, gone);
        self.recharge(st, stats, lanes);
        let Some(share) = st.share.clone() else {
            return;
        };
        // A frame whose slot charges for it frees nothing when it goes: only the frames the share
        // is charged for are dropped to get under it.
        while share.over() > 0 {
            let Some(at) = st.held.iter().position(|d| d.charged() > 0) else {
                break;
            };
            let Some(old) = st.held.remove(at) else {
                break;
            };
            st.give_back(old.bytes, old.charged());
            self.lose(st, stats, lanes, &old);
        }
    }

    /// A held frame is dropped: each lane that had not been given it says so.
    fn lose(&self, st: &mut RxState, stats: &RxStats, lanes: &Lanes, d: &Deferred) {
        let sequences = d.header.sequences();
        for (bit, lane) in [(PROMPT, Lane::Prompt), (VERIFIED, Lane::Verified)] {
            if d.lanes & bit != 0 {
                self.lose_lane(st, stats, lanes, lane, d.seq0, sequences);
            }
        }
    }

    /// `sequences` sequences from `seq0` will never reach `lane`: its sinks are told a gap, and the
    /// lane's own gap rule does not count them twice.
    fn lose_lane(
        &self,
        st: &mut RxState,
        stats: &RxStats,
        lanes: &Lanes,
        lane: Lane,
        seq0: u64,
        sequences: u64,
    ) {
        stats.held_dropped.bump();
        let (sinks, pipe) = match lane {
            Lane::Prompt => (&lanes.prompt, Some(&mut st.prompt)),
            Lane::Verified => (&lanes.verified, st.verified.as_mut()),
        };
        for sink in sinks.iter() {
            sink.gap(sequences);
        }
        if let Some(pipe) = pipe
            && self.mode != ChannelMode::Latest
        {
            let next = seq0.saturating_add(sequences);
            pipe.expected = Some(pipe.expected.map_or(next, |e| e.max(next)));
        }
    }

    /// The session ends with frames still held: every lane that had not been given one is told it
    /// missed it (counted), and the octets go back.
    fn lose_all_held(&self, st: &mut RxState, stats: &RxStats, lanes: &Lanes) {
        for d in std::mem::take(&mut st.held) {
            self.lose(st, stats, lanes, &d);
            st.give_back(d.bytes, d.charged());
        }
    }

    /// Drop held frames no lane waits for any more, giving their octets back.
    fn drop_done(&self, st: &mut RxState) {
        let (mut held, mut charged) = (0, 0);
        st.held.retain(|d| {
            let keep = d.lanes != 0;
            if !keep {
                held += d.bytes;
                charged += d.charged();
            }
            keep
        });
        st.give_back(held, charged);
    }

    /// A second frame opened under the key at a sequence that already holds one of other octets.
    /// A checkpoint is read (it is what shows which of the two is the sender's); any other frame
    /// is a conflict: **an event, not a delivery**. The frame accepted first stays the one
    /// delivered; the second is evidence at once and the next checkpoint that covers the sequence
    /// says which of them the sender did not send.
    #[allow(clippy::too_many_arguments)]
    fn second(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        lanes: &Lanes,
        header: &Header,
        opened: &Opened,
        kept: Option<Bytes>,
        ingress: u64,
        epoch: u32,
        now: Instant,
        post: &mut Post,
    ) -> Delivery {
        let stats = node.stats;
        if header.kind == SideKind::Checkpoint {
            let delivery = self.on_checkpoint(
                st,
                node,
                lanes,
                header,
                opened.plaintext(),
                kept,
                ingress,
                epoch,
                now,
                false,
                post,
            );
            return self.after(st, now, post, delivery);
        }
        stats.conflicts.bump();
        let (Some(v), Some(frame)) = (st.verify.as_mut(), kept) else {
            return Delivery::Dropped(Dropped::Replayed);
        };
        let conflict = v.conflict(
            header.seq0,
            Accepted {
                frame: frame.clone(),
                ingress,
                at: now,
                sequences: header.sequences(),
                kind: header.kind,
                epoch,
                // A second frame is never applied: it binds nothing.
                rebinds: false,
            },
        );
        let gone = v.take_forgotten();
        self.uncover(st, stats, lanes, gone);
        // A frame at a sequence a verified checkpoint already listed is provably not the sender's
        // (a mismatch against that checkpoint: its face is barred and the host alerted). One set
        // against a frame nothing has vouched for yet is only a conflict, evidence and no more:
        // either of the two faces may be the honest one, so no link is barred and no alert names
        // one until the next checkpoint says which frame is the sender's.
        let (kind, proof) = match conflict.settled_by {
            Some(proof) => {
                stats.mismatches.bump();
                post.bars.push(ingress);
                post.alerts.push(Alert::ChannelForgery {
                    writer: self.author.writer.clone(),
                    channel: self.channel,
                    slot: self.slot,
                    key_epoch: epoch,
                    seq: header.seq0,
                    via: FaceId(ingress),
                });
                (EvidenceKind::Mismatch, proof)
            }
            None => (EvidenceKind::Conflict, conflict.first.unwrap_or_default()),
        };
        self.record(node, kind, frame, proof, header.seq0, ingress, epoch);
        Delivery::Conflict
    }

    /// Keep evidence: the last 64 are readable ([`NodeHandle::channel_evidence`]), within 4 MiB.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        node: &RxNode<'_>,
        kind: EvidenceKind,
        frame: Bytes,
        proof: Bytes,
        seq0: u64,
        ingress: u64,
        epoch: u32,
    ) {
        node.host.evidence(ChannelEvidence::new(
            kind,
            self.channel,
            self.author.writer.clone(),
            epoch,
            seq0,
            frame,
            FaceId(ingress),
            proof,
            Timestamp(node.host.clock_ms()),
        ));
    }

    /// A `CHECKPOINT` frame that authenticated under the channel key (see
    /// [`Self::judge_checkpoint`]). The checkpoint takes its own sequence in each lane **after**
    /// the frames it released: frames held for the lane are applied first, so the lane does not
    /// count them as lost because the checkpoint that follows them in the stream came first.
    #[allow(clippy::too_many_arguments)]
    fn on_checkpoint(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        lanes: &Lanes,
        header: &Header,
        plaintext: &Bytes,
        kept: Option<Bytes>,
        ingress: u64,
        epoch: u32,
        now: Instant,
        in_sequence: bool,
        post: &mut Post,
    ) -> Delivery {
        let delivery = self.judge_checkpoint(
            st, node, lanes, header, plaintext, kept, ingress, epoch, now, post,
        );
        if in_sequence {
            self.sequence(&mut st.prompt, node, &lanes.prompt, header, false);
            if let Some(verified) = st.verified.as_mut() {
                self.sequence(verified, node, &lanes.verified, header, false);
            }
        }
        delivery
    }

    /// A `CHECKPOINT` frame that authenticated under the channel key: its signature must verify
    /// under the sender's key, else the session is dropped. A verified checkpoint settles the
    /// frames it lists, exposes the accepted frames in its range that it does not list, and lets
    /// the lanes that waited for it have their frames.
    #[allow(clippy::too_many_arguments)]
    fn judge_checkpoint(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        lanes: &Lanes,
        header: &Header,
        plaintext: &Bytes,
        kept: Option<Bytes>,
        ingress: u64,
        epoch: u32,
        now: Instant,
        post: &mut Post,
    ) -> Delivery {
        let stats = node.stats;
        stats.checkpoints.bump();
        let (Some(_), Some(frame)) = (st.verify.as_ref(), kept) else {
            // The sender announced none: there is nothing to judge by, and nothing to refuse.
            return Delivery::Checkpoint;
        };
        // The cost is bounded before it is paid: a channel and the node verify so many a second,
        // and the rest are dropped here, read by nobody. The checkpoint took its sequence and
        // opened under the key; nothing is concluded about it.
        if !st.checkpoint_bucket.take(now) || !node.rx.ceiling.take(now) {
            stats.checkpoints_over_rate.bump();
            return Delivery::Checkpoint;
        }
        let record = match Record::decode(plaintext) {
            Ok(record) => record,
            Err(error) => {
                stats.malformed.bump();
                tracing::debug!(
                    channel = self.channel,
                    "a checkpoint does not parse: {error}"
                );
                return Delivery::Dropped(Dropped::Malformed);
            }
        };
        let Some(signer) = self.session.signer_key() else {
            // No certificate of the sender's key was found when its answer was taken: nothing can
            // be verified, which says nothing against the sender. The silence rule applies.
            stats.unverifiable_checkpoints.bump();
            return Delivery::Checkpoint;
        };
        // The key was decoded when the session took it; octets that are not a point verify
        // nothing, and the checkpoint is judged as any other that does not verify.
        if !signer
            .key()
            .is_some_and(|key| record.verify(self.channel, epoch, key))
        {
            return self.bad_checkpoint(node, header, frame, ingress, epoch, post);
        }
        stats.checkpoints_verified.bump();
        let Some(v) = st.verify.as_mut() else {
            return Delivery::Checkpoint;
        };
        let judged = v.judge(&record, &frame);
        stats.unchecked.add(judged.uncoverable);
        let Judged {
            settled,
            mismatches,
            ..
        } = judged;
        self.expose(st, node, lanes, mismatches, &frame, post);
        self.release(st, node, lanes, &record, &settled, now, post);
        if let Some(end) = st.pending_end
            && settled.binary_search(&end).is_ok()
        {
            // The `END` the sender said is listed by its own signature: now it ends the session.
            post.end.get_or_insert(EndReason::Closed);
        }
        Delivery::Checkpoint
    }

    /// A checkpoint opened under the channel key and was not signed by the sender: a holder of the
    /// key made it. The session is dropped, the face is barred, the host is alerted.
    fn bad_checkpoint(
        &self,
        node: &RxNode<'_>,
        header: &Header,
        frame: Bytes,
        ingress: u64,
        epoch: u32,
        post: &mut Post,
    ) -> Delivery {
        node.stats.bad_checkpoints.bump();
        self.record(
            node,
            EvidenceKind::BadCheckpoint,
            frame,
            Bytes::new(),
            header.seq0,
            ingress,
            epoch,
        );
        post.bars.push(ingress);
        post.alerts.push(Alert::ChannelCheckpoint {
            writer: self.author.writer.clone(),
            channel: self.channel,
            slot: self.slot,
            key_epoch: epoch,
            via: FaceId(ingress),
        });
        let why = EndReason::BadCheckpoint {
            why: format!(
                "a checkpoint of {w}'s channel opened under the channel key and its signature does \
                 not verify under {w}'s key, so a holder of the channel key made it; {}: ask {w} \
                 again once that link is dealt with",
                node.host.bar_said(ingress),
                w = self.author.writer
            ),
        };
        post.end = Some(why.clone());
        Delivery::Ended(why)
    }

    /// Frames a verified checkpoint contradicts: evidence, a retraction for each `Prompt` sink, one
    /// bar and one alert for each face that carried them. A contradicted `CONTROL` frame (a
    /// `BIND`, `UNBIND`, `HELLO`, standing bracket) may have been read: everything accepted since
    /// is retracted, the names go back to the session's table, and the sender is asked again.
    fn expose(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        lanes: &Lanes,
        mismatches: Vec<Mismatch>,
        proof: &Bytes,
        post: &mut Post,
    ) {
        let stats = node.stats;
        let mut poisoned = false;
        for m in mismatches {
            stats.mismatches.bump();
            let Mismatch {
                seq0,
                first,
                accepted,
            } = m;
            self.record(
                node,
                EvidenceKind::Mismatch,
                accepted.frame.clone(),
                proof.clone(),
                seq0,
                accepted.ingress,
                accepted.epoch,
            );
            if first {
                // A frame that wrote the name table (a `BIND`, an `UNBIND`, a message carrying its
                // own name) may have changed how everything after it was read.
                let to = if accepted.kind == SideKind::Data && !accepted.rebinds {
                    seq0 + accepted.sequences.saturating_sub(1)
                } else {
                    poisoned = true;
                    st.highest.max(seq0)
                };
                for sink in lanes.prompt.iter() {
                    sink.retract(&self.author.writer, self.slot, seq0, to);
                }
                if st.pending_end == Some(seq0) {
                    st.pending_end = None;
                }
            }
            if !post.bars.contains(&accepted.ingress) {
                post.bars.push(accepted.ingress);
                post.alerts.push(Alert::ChannelForgery {
                    writer: self.author.writer.clone(),
                    channel: self.channel,
                    slot: self.slot,
                    key_epoch: accepted.epoch,
                    seq: seq0,
                    via: FaceId(accepted.ingress),
                });
            }
        }
        if poisoned {
            stats.resets.bump();
            let dropped = st.prompt.reset(&self.session.terms().table);
            node.rx.held.fetch_sub(dropped, Ordering::AcqRel);
            post.resync = true;
        }
    }

    /// A checkpoint verified: the frames held for a lane are applied or dropped.
    ///
    /// * The `Prompt` lane's frames (held for want of a verified checkpoint) are applied, in the
    ///   order they were accepted, except any the checkpoint contradicts: the hold is over.
    /// * The `Verified` lane's frames are applied when this checkpoint lists them; one in its
    ///   range that it does not list is dropped (it is evidence); one below its range is dropped
    ///   and counted (**its checkpoint was lost**: ranges only rise, so none will cover it) and
    ///   told as a `Lagged`; one above its range waits for the next.
    #[allow(clippy::too_many_arguments)]
    fn release(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        lanes: &Lanes,
        record: &Record,
        settled: &[u64],
        now: Instant,
        post: &mut Post,
    ) {
        let stats = node.stats;
        // The hold is over when nothing accepted waits past `unchecked_max` any more: a checkpoint
        // that covers none of what waits (an old one, sealed again by a holder of the key) lifts
        // nothing.
        let still_held = st
            .verify
            .as_ref()
            .is_some_and(|v| v.silence(now) == Silence::Hold);
        st.hold_active = still_held;
        let held = std::mem::take(&mut st.held);
        for mut d in held {
            let covered = d.seq0 >= record.lo && d.seq0 < record.hi;
            let listed = settled.binary_search(&d.seq0).is_ok();
            if covered && !listed {
                // The checkpoint contradicts it: nothing of it reaches a lane.
                d.lanes = 0;
            }
            if d.lanes & PROMPT != 0 && !still_held {
                if d.lanes & VERIFIED != 0 {
                    let mut copy = d.body.clone();
                    self.apply(
                        st,
                        Lane::Prompt,
                        node,
                        &lanes.prompt,
                        &d.header,
                        &mut copy,
                        now,
                        post,
                    );
                } else {
                    self.apply(
                        st,
                        Lane::Prompt,
                        node,
                        &lanes.prompt,
                        &d.header,
                        &mut d.body,
                        now,
                        post,
                    );
                }
                d.lanes &= !PROMPT;
            }
            if d.lanes & VERIFIED != 0 {
                if listed {
                    if st.verified.is_some() {
                        self.apply(
                            st,
                            Lane::Verified,
                            node,
                            &lanes.verified,
                            &d.header,
                            &mut d.body,
                            now,
                            post,
                        );
                    }
                    d.lanes &= !VERIFIED;
                } else if d.seq0 < record.lo
                    || now.saturating_duration_since(d.at) > super::verify::UNVERIFIED_MAX
                {
                    self.lose_lane(
                        st,
                        stats,
                        lanes,
                        Lane::Verified,
                        d.seq0,
                        d.header.sequences(),
                    );
                    d.lanes &= !VERIFIED;
                }
            }
            if d.lanes != 0 {
                st.held.push_back(d);
            } else {
                st.give_back(d.bytes, d.charged());
            }
        }
        // A frame still held whose slot a checkpoint judged is charged for itself now.
        self.recharge(st, stats, lanes);
    }

    /// The gap rule: in `Reliable` and `Window` each stream frame must start where the last one
    /// ended; a frame that starts later says that many sequences are missing, which every sink is
    /// told in its place in the stream, and in `Window` is asked for again. `Latest` expects
    /// gaps and notices none.
    fn sequence(
        &self,
        pipe: &mut Pipe,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        header: &Header,
        hello: bool,
    ) {
        if self.mode == ChannelMode::Latest || header.class != SideClass::Stream {
            return;
        }
        let first = header.seq0;
        let next = first + header.sequences();
        // A `HELLO` is the sender saying where this receiver's stream begins; before one, the
        // session's own sequence is the start.
        let start = pipe
            .expected
            .unwrap_or(if hello { first } else { self.start.min(first) });
        pipe.expected = Some(start.max(next));
        if first > start {
            node.stats.gaps.bump();
            // A gap the ring told already ([`ChannelRx::ring_gap`]) is not told twice: the sinks
            // have it in its place in the stream, and this frame only moves the expectation.
            if !std::mem::take(&mut pipe.gap_told) {
                for sink in sinks {
                    sink.gap(first - start);
                }
            }
            if self.mode == ChannelMode::Window {
                pipe.pending_since = Some(pipe.pending_since.map_or(start, |p| p.min(start)));
            }
        }
    }

    /// Give a parsed frame to a lane: its messages go to the lane's sinks, its record is read.
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &self,
        st: &mut RxState,
        lane: Lane,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        header: &Header,
        body: &mut Body,
        now: Instant,
        post: &mut Post,
    ) -> Delivery {
        let stats = node.stats;
        let RxState {
            prompt,
            verified,
            hello,
            pending_end,
            ..
        } = st;
        let pipe = match lane {
            Lane::Prompt => prompt,
            Lane::Verified => match verified.as_mut() {
                Some(pipe) => pipe,
                None => return Delivery::Deferred,
            },
        };
        match body {
            Body::Data(parsed) => {
                self.sequence(pipe, node, sinks, header, false);
                let count = parsed.messages.len();
                node.stats.messages.add(count as u64);
                for message in parsed.messages.drain(..) {
                    self.accept(pipe, node, sinks, &parsed.names, message, now);
                }
                self.flush(pipe, node, sinks);
                Delivery::Delivered { messages: count }
            }
            Body::Control(control) => {
                let control = control.clone();
                self.sequence(
                    pipe,
                    node,
                    sinks,
                    header,
                    matches!(control, Control::Hello { .. }),
                );
                match control {
                    Control::Bind { id, name } => {
                        if pipe.names.bind(id, &name).is_ok() {
                            self.release_id(pipe, node, id, now);
                            self.flush(pipe, node, sinks);
                        } else {
                            stats.bad_bind.bump();
                        }
                    }
                    Control::Unbind { id } => pipe.names.unbind(id),
                    Control::Hello { seq } => {
                        if lane == Lane::Prompt {
                            *hello = Some(seq);
                            stats.hellos.bump();
                        }
                        for sink in sinks {
                            sink.hello_seen();
                        }
                    }
                    Control::End => {
                        // With checkpoints an `END` is a claim until the sender's signature lists
                        // it: any receiver can seal one, so it ends nothing by itself.
                        if lane == Lane::Prompt && self.period.is_some() {
                            *pending_end = Some(header.seq0);
                        } else {
                            post.end.get_or_insert(EndReason::Closed);
                        }
                    }
                    Control::StandingBegin => pipe.standing_open = true,
                    Control::StandingEnd => pipe.standing_open = false,
                }
                Delivery::Control
            }
        }
    }

    /// Take one message: bind its name if it carries one, hold it if its bare id is unknown, and
    /// otherwise queue it for the sinks.
    fn accept(
        &self,
        pipe: &mut Pipe,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        names: &[Bytes],
        message: Message,
        now: Instant,
    ) {
        let stats = node.stats;
        let named = message.name_index();
        let id = message.name_id();
        let resolved = match named {
            Some(at) => match pipe.names.bind(id, &names[at]) {
                Ok(binding) => Some((binding.name.clone(), binding.bound)),
                Err(_) => {
                    stats.bad_bind.bump();
                    return;
                }
            },
            None => pipe
                .names
                .get(id)
                .map(|binding| (binding.name.clone(), binding.bound)),
        };
        match resolved {
            Some((name, bound)) => {
                if message.is_fragment() {
                    self.fragment(pipe, node, sinks, message, name, bound, now);
                } else {
                    // A newer message of the name drops the run being gathered in `Latest`:
                    // the older message could only be delivered to be dropped as older.
                    if self.mode == ChannelMode::Latest
                        && !pipe.run.is_idle()
                        && pipe.run.replaced_by(id, bound, message.seq)
                    {
                        stats.frag_replaced.bump();
                    }
                    self.resolve(pipe, node, message, name, bound);
                }
                if named.is_some() {
                    self.release_id(pipe, node, id, now);
                }
            }
            None => match pipe.names.hold(id, message, now) {
                Held::Kept => {
                    stats.name_held.bump();
                    node.rx.held.fetch_add(1, Ordering::AcqRel);
                }
                Held::Full => {
                    stats.hold_full.bump();
                    stats.unknown_name.bump();
                }
            },
        }
    }

    /// A fragment of a message that fits no frame (channel.md §19.5): the lane's run takes it,
    /// and the message goes on as one whole message when its last fragment came. What cannot be
    /// delivered is counted and told (§19.6).
    #[allow(clippy::too_many_arguments)]
    fn fragment(
        &self,
        pipe: &mut Pipe,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        message: Message,
        name: Name,
        bound: u32,
        now: Instant,
    ) {
        let Some((offset, total)) = message.fragment() else {
            return;
        };
        let stats = node.stats;
        let fragment = Fragment {
            seq: message.seq,
            id: message.name_id(),
            bound,
            origin: message.origin(),
            total,
            offset,
            payload: &message.payload,
        };
        let seen = &pipe.seen;
        let (done, t) = pipe.run.fragment(
            &fragment,
            self.mode == ChannelMode::Latest,
            |original| seen.contains(original),
            &node.rx.large,
            now,
        );
        stats.frag_started.add(t.started);
        stats.frag_completed.add(t.completed);
        stats.frag_replaced.add(t.replaced);
        stats.frag_abandoned.add(t.abandoned);
        stats.frag_inconsistent.add(t.inconsistent);
        stats.frag_orphans.add(t.orphans);
        stats.frag_refused.add(t.refused);
        stats.duplicates.add(t.duplicates);
        if t.refused > 0 {
            tracing::warn!(
                channel = self.channel,
                held = node.rx.large.used(),
                limit = node.rx.large.limit(),
                "a message of {total} octets was refused: this node already holds as many octets \
                 of large messages as it may; read the Items that hold them, or ask the sender \
                 for less"
            );
        }
        self.tell_lost(sinks, t.lost);
        if let Some(done) = done {
            let whole = Message::assembled(&message, done.payload, done.seq);
            self.resolve(pipe, node, whole, name, bound);
        }
    }

    /// `missed` sequences of a large message cannot be delivered: every `Items` of the lane is
    /// told, in its place in the stream.
    fn tell_lost(&self, sinks: &[Arc<Sink>], missed: u64) {
        if missed > 0 {
            for sink in sinks {
                sink.lost(self.mode, missed);
            }
        }
    }

    /// A run that made no progress for 30 s is dropped, counted and told.
    fn expire_runs(&self, st: &mut RxState, stats: &RxStats, lanes: &Lanes, now: Instant) {
        if let Some(lost) = st.prompt.run.sweep(now) {
            stats.frag_expired.bump();
            self.tell_lost(&lanes.prompt, lost);
        }
        if let Some(verified) = st.verified.as_mut()
            && let Some(lost) = verified.run.sweep(now)
        {
            stats.frag_expired.bump();
            self.tell_lost(&lanes.verified, lost);
        }
    }

    /// `id` was bound just now: the messages held for it that are within 50 ms are queued, the
    /// older ones are dropped and counted.
    fn release_id(&self, pipe: &mut Pipe, node: &RxNode<'_>, id: u64, now: Instant) {
        let stats = node.stats;
        let (ready, late) = pipe.names.release(id, now);
        if ready.is_empty() && late == 0 {
            return;
        }
        node.rx.held.fetch_sub(ready.len() + late, Ordering::AcqRel);
        for _ in 0..late {
            stats.unknown_name.bump();
        }
        let Some((name, bound)) = pipe
            .names
            .get(id)
            .map(|binding| (binding.name.clone(), binding.bound))
        else {
            return;
        };
        for message in ready {
            self.resolve(pipe, node, message, name.clone(), bound);
        }
    }

    /// A message with its name: apply its origin and queue it.
    fn resolve(
        &self,
        pipe: &mut Pipe,
        node: &RxNode<'_>,
        message: Message,
        name: Name,
        bound: u32,
    ) {
        let stats = node.stats;
        let seq = match message.origin() {
            Some(Origin::Standing(original)) => {
                if !pipe.standing_open {
                    stats.standing_stray.bump();
                    return;
                }
                original
            }
            Some(Origin::Replayed(original)) => {
                if pipe.seen.contains(original) {
                    stats.duplicates.bump();
                    return;
                }
                pipe.seen.insert(original);
                original
            }
            None => {
                if self.mode != ChannelMode::Latest {
                    pipe.seen.insert(message.seq);
                }
                message.seq
            }
        };
        let weight = message.pinned();
        let stands = message.stand_secs().map(Duration::from_secs);
        pipe.out.push(Out {
            pair: Pair::remote(self.channel, message.name_id() as u32, bound),
            seq,
            weight,
            got: Some(Got {
                path: name,
                bytes: message.payload,
                author: Arc::clone(&self.author),
                kind: Kind::Emitted(Emitted {
                    slot: self.slot,
                    seq,
                    stands,
                    verified: pipe.verified,
                }),
            }),
        });
    }

    /// Push what the frame queued to the sinks.
    fn flush(&self, pipe: &mut Pipe, node: &RxNode<'_>, sinks: &[Arc<Sink>]) {
        if pipe.out.is_empty() {
            return;
        }
        if sinks.is_empty() {
            node.stats.no_sink.bump();
            pipe.out.clear();
            return;
        }
        let last = sinks.len() - 1;
        for (at, sink) in sinks.iter().enumerate() {
            sink.deliver(self.mode, &mut pipe.out, at == last);
        }
        pipe.out.clear();
    }
}

/// The reason a session ends when frames wait 3 s for a verified checkpoint, or when more is
/// accepted with none than an honest sender leaves uncovered.
fn unverifiable(verify: &Verify, now: Instant) -> EndReason {
    let period = verify.period();
    if verify.ended_by_count(now) {
        let (frames, octets) = verify.uncovered();
        return EndReason::Unverifiable {
            why: format!(
                "{frames} frames ({octets} octets) of this channel were accepted with no checkpoint \
                 that verifies (the sender's period is {} ms; an honest sender leaves at most {} \
                 frames or {} octets uncovered, and this is more than twice that, however slowly \
                 they were read), so they cannot be told from a key holder's: ask the sender \
                 again; if it keeps happening the link drops the sender's stream (checkpoints \
                 ride it), or the sender stopped signing",
                period.as_millis(),
                UNCOVERED_FRAMES,
                UNCOVERED_OCTETS
            ),
        };
    }
    EndReason::Unverifiable {
        why: format!(
            "frames of this channel waited 3 s for a checkpoint that verifies (the sender's period \
             is {} ms) and none came, so they cannot be told from a key holder's: ask the sender \
             again; if it keeps happening the link drops the sender's stream (checkpoints ride it), \
             or the sender stopped signing",
            period.as_millis()
        ),
    }
}

/// Octets of frames [`NodeHandle::deliver_frame`] takes before it hands the executor back once. A
/// read loop that never waits would otherwise run ahead of the consumers of `Items` until a queue
/// bound (1 MiB for the newest-per-name queue) evicts messages the node already opened and
/// checked: the consumer runs about every 64 KiB, a sixteenth of that bound, and the yield is one
/// in 56 frames of 1,162 octets, one in 7 of 9,000.
const COOPERATE_OCTETS: usize = 64 * 1024;

/// What a node's receiver holds: the channels it takes frames of and the `Items` it pushes to.
#[derive(Default)]
pub(crate) struct Receivers {
    channels: Mutex<FastMap<u64, Arc<ChannelRx>>>,
    /// The `Items` of the node, shared with the senders' local feed ([`super::local`]); its
    /// generation moves whenever the list does, so a channel knows its cached selection is stale.
    sinks: Arc<SinkSet>,
    /// Messages held for an unbound id across the channels: nothing to sweep while it is zero.
    held: AtomicUsize,
    /// Frames of channels with no session, held for one (see [`rx_hold`](super::rx_hold)).
    unknown: Mutex<UnknownHold>,
    /// How many frames `unknown` holds: nothing to sweep while it is zero.
    unknown_frames: AtomicUsize,
    /// How many channels have held frames being taken in: no frame is looked up against a
    /// session without this being read.
    replaying: AtomicUsize,
    /// The channel the last frame went through and the generation of the sessions held when it
    /// was found: the next frame of it needs no lookup while that generation stands.
    fast: RwLock<Option<(u64, Arc<ChannelRx>)>>,
    /// The octets of accepted frames and held messages all channels keep for checkpoints, against
    /// the node's 16 MiB.
    pub(crate) budget: Arc<Budget>,
    /// The octets of large messages (channel.md §19) this node reassembles or holds unread,
    /// across its channels: [`ASSEMBLY_NODE_MAX`](super::frag::ASSEMBLY_NODE_MAX).
    pub(crate) large: Arc<LargeBudget>,
    /// The node's ceiling on verified checkpoints across its channels.
    ceiling: Ceiling,
    /// When the last warning of budget starvation was told.
    starved_noted: Mutex<Option<Instant>>,
    /// Octets of frames delivered since the host's read loop last gave the executor back
    /// ([`Self::cooperate`]).
    since_yield: AtomicUsize,
}

impl Receivers {
    /// `octets` of frames came in: whether [`COOPERATE_OCTETS`] have since the last time this said
    /// so (and a new count begins). One relaxed counter, shared by every reader of the node.
    fn cooperate(&self, octets: usize) -> bool {
        let came = self.since_yield.fetch_add(octets, Ordering::Relaxed) + octets;
        if came < COOPERATE_OCTETS {
            return false;
        }
        self.since_yield.store(0, Ordering::Relaxed);
        true
    }

    /// A channel could not keep or hold a frame because the node's bytes for checkpoints and holds
    /// are taken by channels that hold more than their equal part while this one holds less:
    /// counted every time, and told as a warning once in [`STARVED_NOTICE`]. The channels over
    /// their part give the excess back at the next maintenance pass.
    fn starved(&self, ch: &ChannelRx, stats: &RxStats, now: Instant) {
        stats.budget_starved.bump();
        let mut noted = self.starved_noted.lock();
        if noted.is_some_and(|at| now.saturating_duration_since(at) < STARVED_NOTICE) {
            return;
        }
        *noted = Some(now);
        tracing::warn!(
            writer = %ch.author.writer, channel = format_args!("{:016x}", ch.channel),
            "the node's 16 MiB for frames kept for checkpoints and frames held is taken by channels \
             that hold more than their equal part: frames of this channel go unchecked or are \
             dropped from the hold until they give it back (counted `budget_starved`). If it keeps \
             on, a peer holds the keys of many channels: look at which senders and links the \
             channels come from, and remove the member that is not expected"
        );
    }

    pub(crate) fn add_sink(&self, sink: Arc<Sink>) {
        self.sinks.add(sink);
    }

    pub(crate) fn remove_sink(&self, sink: &Arc<Sink>) {
        self.sinks.remove(sink);
        // The frame layer looks at a session again: one held for attached readers alone is no
        // longer taken from the channel it was last found through.
        *self.fast.write() = None;
    }

    /// The node's `Items`, as the senders' local feed reads them.
    pub(crate) fn sink_set(&self) -> Arc<SinkSet> {
        Arc::clone(&self.sinks)
    }

    /// Whether any `Items` takes the channels of `space` in `mode`.
    pub(crate) fn wanted(&self, space: &Name, mode: ChannelMode) -> bool {
        self.sinks.lock().iter().any(|s| s.takes(space, mode))
    }

    /// Whether a `HELLO` came on channel `id`: the sender says the path works.
    pub(crate) fn path_seen(&self, id: u64) -> bool {
        self.channels
            .lock()
            .get(&id)
            .is_some_and(|ch| ch.state.lock().hello.is_some())
    }

    /// Tell every `Items` that takes `(space, mode)` that channel `id` has no path to its sender
    /// ([`LiveEnd::NoPath`]), after what it has queued. Returns whether any `Items` took it.
    pub(crate) fn tell_no_path(
        &self,
        space: &Name,
        mode: ChannelMode,
        id: u64,
        why: String,
    ) -> bool {
        let sinks: Vec<Arc<Sink>> = self
            .sinks
            .lock()
            .iter()
            .filter(|s| s.takes(space, mode))
            .cloned()
            .collect();
        for sink in &sinks {
            sink.end(id, LiveEnd::NoPath { why: why.clone() });
        }
        !sinks.is_empty()
    }

    /// A ring's reader told a gap of `missed` frames on its stream (`stream`) or datagram lane for
    /// channel `id`: the sinks of the channel are told ([`ChannelRx::ring_gap`]).
    pub(crate) fn ring_gap(&self, node: &RxNode<'_>, id: u64, stream: bool, missed: u64) {
        let Some(session) = node.sessions.get(id) else {
            return;
        };
        self.channel_for(&session, node)
            .ring_gap(node, stream, missed);
    }

    /// The channel `session` is received through, made at its first frame.
    pub(crate) fn channel_for(
        &self,
        session: &Arc<RecvSession>,
        node: &RxNode<'_>,
    ) -> Arc<ChannelRx> {
        let mut channels = self.channels.lock();
        if let Some(ch) = channels.get(&session.id())
            && Arc::ptr_eq(&ch.session, session)
        {
            return Arc::clone(ch);
        }
        let ch = Arc::new(ChannelRx::new(session, node));
        if let Some(old) = channels.insert(session.id(), Arc::clone(&ch)) {
            old.state.lock().ended = true;
            *self.fast.write() = None;
        }
        ch
    }

    /// The channel of `channel` that [`Self::remember`] kept, if the sessions held are still the
    /// ones it was found under (`generation`) and no channel has frames being taken in.
    fn fast_channel(&self, channel: u64, generation: u64) -> Option<Arc<ChannelRx>> {
        if self.replaying.load(Ordering::Acquire) > 0 {
            return None;
        }
        let fast = self.fast.read();
        let (found_at, ch) = fast.as_ref()?;
        (*found_at == generation && ch.channel == channel).then(|| Arc::clone(ch))
    }

    /// Keep `ch`, found while the sessions held stood at `generation`.
    fn remember(&self, generation: u64, ch: &Arc<ChannelRx>) {
        *self.fast.write() = Some((generation, Arc::clone(ch)));
    }

    /// The channel of `id`, if it has received a frame.
    pub(crate) fn channel(&self, id: u64) -> Option<Arc<ChannelRx>> {
        self.channels.lock().get(&id).cloned()
    }

    /// The channel of `id` was let go because no `Items` takes it any more: its receiving state
    /// goes and nobody is told (a sink made later has not seen the session it would be told of).
    pub(crate) fn release_channel(&self, id: u64) {
        *self.fast.write() = None;
        if let Some(ch) = self.channels.lock().remove(&id) {
            ch.state.lock().ended = true;
        }
    }

    /// The channel of `id` ended with `why`: every sink of its space and mode is told, after what
    /// it has queued. A channel replaced by a newer one of the same sender, mode and slot is not
    /// told: the sink goes on with the new one. A slot that ends while `sessions` still holds
    /// another usable session of the same sender and mode (another slot) is told
    /// [`GetNotice::AuthorEnded`](super::verbs::GetNotice::AuthorEnded) and the others go on; the
    /// last one is told [`LiveEnd::Ended`], as the only channel of a sender always is.
    pub(crate) fn end_channel(&self, sessions: &RecvSessions, id: u64, why: &EndReason) {
        *self.fast.write() = None;
        let Some(ch) = self.channels.lock().remove(&id) else {
            return;
        };
        ch.state.lock().ended = true;
        if *why == EndReason::Replaced {
            return;
        }
        let sinks: Vec<Arc<Sink>> = self
            .sinks
            .lock()
            .iter()
            .filter(|s| s.takes(&ch.space, ch.mode))
            .cloned()
            .collect();
        let others_go_on = sessions.sibling_live(&ch.session, Instant::now());
        for sink in sinks {
            if others_go_on {
                sink.author_end(id, &ch.author.writer, ch.slot, why.clone());
            } else {
                sink.end(
                    id,
                    LiveEnd::Ended {
                        writer: ch.author.writer.clone(),
                        reason: why.clone(),
                    },
                );
            }
        }
    }

    /// The maintenance pass: held messages past 50 ms are dropped, and a channel whose session
    /// ended or was replaced is ended here too (the receiver is told the moment a frame comes;
    /// this is for a session that ends without one).
    pub(crate) fn sweep(&self, node: &RxNode<'_>, now: Instant) {
        self.sweep_unknown(node.stats, now);
        let all: Vec<Arc<ChannelRx>> = self.channels.lock().values().cloned().collect();
        for ch in all {
            ch.sweep(self, node.stats, now);
            match ch.session.ended() {
                Some(why) => {
                    node.stats.ended.bump();
                    self.end_channel(node.sessions, ch.channel, &why);
                }
                None => {
                    let held = node.sessions.get(ch.channel);
                    if held.is_none_or(|s| !Arc::ptr_eq(&s, &ch.session)) {
                        self.end_channel(node.sessions, ch.channel, &EndReason::Replaced);
                    } else if let Some(why) = ch.sweep_checks(self, node.stats, now) {
                        // Frames waited 3 s for a checkpoint that verifies: no frame came to say so.
                        ch.session.end(why.clone());
                        node.sessions.remove(ch.channel);
                        node.stats.ended.bump();
                        self.end_channel(node.sessions, ch.channel, &why);
                    }
                }
            }
        }
    }

    /// Sweep the hold of every channel if anything is held: what an `Items` poll does. The clock is
    /// read only when something is held.
    pub(crate) fn sweep_held_if_any(&self, stats: &RxStats) {
        let held = self.held.load(Ordering::Acquire);
        if held == 0 && self.unknown_frames.load(Ordering::Acquire) == 0 {
            return;
        }
        let now = Instant::now();
        self.sweep_unknown(stats, now);
        if held == 0 {
            return;
        }
        let all: Vec<Arc<ChannelRx>> = self.channels.lock().values().cloned().collect();
        for ch in all {
            ch.sweep(self, stats, now);
        }
    }

    /// The node stops: every sink ends once its queues are read.
    pub(crate) fn close_all(&self) {
        for sink in self.sinks.lock().iter() {
            sink.close();
        }
    }

    /// The live part of every sink ends with `end`, told after what each has queued (the node is
    /// handing over to another holder: [`Node::demote`](crate::Node::demote)). Told before
    /// [`Self::close_all`], which a closed sink would refuse it after.
    #[cfg(feature = "attach")]
    pub(crate) fn tell_live_ended(&self, end: &super::verbs::LiveEnd) {
        for sink in self.sinks.lock().iter() {
            // No channel of the sink is meant: the end is the node's.
            sink.end(u64::MAX, end.clone());
        }
    }

    /// A session of channel `id` is about to be installed: frames of the id queue behind the
    /// held ones until the returned guard is dropped (the replay is over).
    pub(crate) fn begin_replay(&self, id: u64) -> Draining<'_> {
        let mut unknown = self.unknown.lock();
        unknown.replaying.push(id);
        self.replaying
            .store(unknown.replaying.len(), Ordering::Release);
        Draining { rx: self, id }
    }

    /// The sinks of `space` that take any of `modes`.
    #[cfg(feature = "attach")]
    fn sinks_taking(&self, space: &Name, modes: Modes) -> Vec<Arc<Sink>> {
        self.sinks
            .lock()
            .iter()
            .filter(|s| {
                [
                    ChannelMode::Latest,
                    ChannelMode::Reliable,
                    ChannelMode::Window,
                ]
                .into_iter()
                .any(|mode| modes.contains(mode) && s.takes(space, mode))
            })
            .cloned()
            .collect()
    }

    /// What these sinks were given came from one holder, and what follows comes from another:
    /// each sink of `space` that takes any of `modes` is fenced ([`Sink::holder_changed`]).
    #[cfg(feature = "attach")]
    pub(crate) fn fence_holder_changed(&self, space: &Name, modes: Modes) {
        for sink in self.sinks_taking(space, modes) {
            sink.holder_changed();
        }
    }

    /// The live part of each sink of `space` that takes any of `modes` ends with `end`, once
    /// each, told after what it has queued (a read the holder refused or ended whole).
    #[cfg(feature = "attach")]
    pub(crate) fn tell_ended(&self, space: &Name, modes: Modes, end: &LiveEnd) {
        for sink in self.sinks_taking(space, modes) {
            // No channel of the sink is meant: the end is the read's.
            sink.end(u64::MAX, end.clone());
        }
    }

    /// This process hands its node over: the sinks whose `Items` follow their cell are taken out
    /// of this receiver, so the node's stop does not close them and they are not told the live
    /// part ended; each goes on at the node its `Items` finds the cell at ([`Emission`'s]
    /// `follow_cell`). Returns them, for the handover to wake their readers.
    ///
    /// [`Emission`'s]: super::items::Emission
    #[cfg(feature = "attach")]
    pub(crate) fn take_carried(&self) -> Vec<Arc<Sink>> {
        let carried: Vec<Arc<Sink>> = self
            .sinks
            .lock()
            .iter()
            .filter(|s| s.is_carried())
            .cloned()
            .collect();
        for sink in &carried {
            self.remove_sink(sink);
        }
        carried
    }

    /// Whether `sink` is one of this receiver's.
    #[cfg(feature = "attach")]
    pub(crate) fn holds(&self, sink: &Arc<Sink>) -> bool {
        self.sinks.lock().iter().any(|s| Arc::ptr_eq(s, sink))
    }

    /// This process now holds a node (a promotion): every sink whose `Items` follows its cell
    /// moves to `to`, fenced ([`Sink::holder_changed`]) before it can be given anything of the
    /// node, at once, so an emission of the node made before the `Items` is next polled is not
    /// lost. Returns how many.
    #[cfg(feature = "attach")]
    pub(crate) fn move_carried_to(&self, to: &Receivers) -> usize {
        let carried: Vec<Arc<Sink>> = self
            .sinks
            .lock()
            .iter()
            .filter(|s| s.is_carried())
            .cloned()
            .collect();
        for sink in &carried {
            self.remove_sink(sink);
            sink.holder_changed();
            to.add_sink(Arc::clone(sink));
        }
        carried.len()
    }

    /// Whether frames of `id` queue behind a replay now.
    fn replaying(&self, id: u64) -> bool {
        self.replaying.load(Ordering::Acquire) > 0 && self.unknown.lock().replaying.contains(&id)
    }

    /// Hold a stream frame of channel `channel`, which no session takes frames of now. `None`: a
    /// session of it was installed since (and no replay is under way), so the frame is taken
    /// the usual way. A frame the hold has no room for is dropped, and counted: its own face
    /// holds its share already or the most of a full hold (`held_unknown_full`); frames of other
    /// faces pushed out for it are counted too (`held_unknown_evicted`).
    fn hold_unknown(
        &self,
        sessions: &RecvSessions,
        channel: u64,
        frame: &Bytes,
        ingress: u64,
        stats: &RxStats,
        now: Instant,
    ) -> Option<Delivery> {
        let mut unknown = self.unknown.lock();
        if !unknown.replaying.contains(&channel) && sessions.get(channel).is_some() {
            return None;
        }
        let expired = unknown.hold.sweep(now);
        let kept = unknown.hold.hold(channel, frame, ingress, now);
        self.unknown_frames
            .store(unknown.hold.size().0, Ordering::Release);
        drop(unknown);
        for _ in 0..expired {
            stats.held_unknown_expired.bump();
        }
        Some(match kept {
            Ok(evicted) => {
                for _ in 0..evicted {
                    stats.held_unknown_evicted.bump();
                }
                Delivery::Held
            }
            Err(why) => {
                stats.held_unknown_full.bump();
                tracing::debug!(
                    "frame of channel {channel:016x} from face {ingress} not held: {}",
                    why.why()
                );
                Delivery::Dropped(Dropped::UnknownChannel)
            }
        })
    }

    /// The frames held for `id`, swept first; `None` when none is left, and then the replay of
    /// `id` is over (the channel takes frames directly).
    fn take_unknown(
        &self,
        id: u64,
        stats: &RxStats,
        now: Instant,
    ) -> Option<Vec<super::rx_hold::Held>> {
        let mut unknown = self.unknown.lock();
        let expired = unknown.hold.sweep(now);
        let batch = unknown.hold.take(id);
        if batch.is_empty() {
            unknown.replaying.retain(|&r| r != id);
            self.replaying
                .store(unknown.replaying.len(), Ordering::Release);
        }
        self.unknown_frames
            .store(unknown.hold.size().0, Ordering::Release);
        drop(unknown);
        for _ in 0..expired {
            stats.held_unknown_expired.bump();
        }
        (!batch.is_empty()).then_some(batch)
    }

    /// Drop the held frames past their time: counted.
    fn sweep_unknown(&self, stats: &RxStats, now: Instant) {
        if self.unknown_frames.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut unknown = self.unknown.lock();
        let expired = unknown.hold.sweep(now);
        self.unknown_frames
            .store(unknown.hold.size().0, Ordering::Release);
        drop(unknown);
        for _ in 0..expired {
            stats.held_unknown_expired.bump();
        }
    }

    /// How many frames of unknown channels are held, and their octets (a test asks).
    #[cfg(test)]
    pub(crate) fn unknown_held(&self) -> (usize, usize) {
        self.unknown.lock().hold.size()
    }

    /// How many frames of unknown channels face `ingress` has held, and their octets (a test
    /// asks).
    #[cfg(test)]
    pub(crate) fn unknown_held_by(&self, ingress: u64) -> (usize, usize) {
        self.unknown.lock().hold.share_of(ingress)
    }
}

/// What frames of a channel queue behind while its held frames are taken in: dropping it ends
/// the replay.
pub(crate) struct Draining<'a> {
    rx: &'a Receivers,
    id: u64,
}

impl Drop for Draining<'_> {
    fn drop(&mut self) {
        let mut unknown = self.rx.unknown.lock();
        unknown.replaying.retain(|&r| r != self.id);
        self.rx
            .replaying
            .store(unknown.replaying.len(), Ordering::Release);
    }
}

/// What a node holds of frames of channels it has no session of: the hold, and the channels
/// whose held frames are being taken in.
#[derive(Default)]
struct UnknownHold {
    hold: Hold,
    replaying: Vec<u64>,
}

impl NodeInner {
    /// Take one channel frame the host read, at `now` (an injected clock for tests).
    pub(crate) async fn chan_deliver(&self, frame: Bytes, ingress: u64, now: Instant) -> Delivery {
        let node = self.rx_node();
        let stats = node.stats;
        stats.frames.bump();
        if frame.len() < MIN_FRAME_LEN {
            stats.short.bump();
            return Delivery::Dropped(Dropped::Short);
        }
        if frame.len() > STREAM_FRAME_MAX {
            stats.oversize.bump();
            return Delivery::Dropped(Dropped::Oversize);
        }
        let header = match Header::decode(&frame) {
            Ok(header) => header,
            Err(error) => return refuse_header(stats, error),
        };
        let rx = &self.chan.rx;
        // The steady state: the channel this frame's id went through last, while the sessions held
        // have not moved since, takes it with no lookup of the session or of the channel.
        let generation = self.chan.sessions.generation();
        if let Some(channel) = rx.fast_channel(header.channel, generation) {
            return channel.receive(&node, header, frame, ingress, now).await;
        }
        loop {
            let known = self.chan.sessions.get(header.channel);
            // A session whose held frames are being taken in is not yet taking frames: a stream
            // frame that arrives meanwhile queues behind them, so the order of arrival is kept.
            if let Some(session) = known.filter(|_| !rx.replaying(header.channel)) {
                // An `Ask` channel carries no emission and no checkpoint: its sender sends none,
                // and a frame of a data layout that names its id is dropped before any key is
                // tried (the channel key every asker holds opens no frame of it).
                if session.mode() == ChannelMode::Ask {
                    stats.kind.bump();
                    return Delivery::Dropped(Dropped::Kind);
                }
                // A session the holder keeps for its attached readers alone (they read the
                // frames themselves from a ring): no key, window or verification is spent.
                if self.chan_reads_only(session.space(), session.mode()) {
                    self.chan.readers.dropped.bump();
                    return Delivery::Dropped(Dropped::ReadsOnly);
                }
                let channel = rx.channel_for(&session, &node);
                rx.remember(generation, &channel);
                return channel.receive(&node, header, frame, ingress, now).await;
            }
            let unknown = self.chan.sessions.get(header.channel).is_none();
            // A datagram is not held: it is lost, as a datagram may be, whether it is early or
            // arrives while the held frames are taken in (it would overtake them). A `Latest`
            // channel is told by its next emission, and what stands is replayed on the stream.
            if header.class == SideClass::Datagram {
                if unknown {
                    stats.unknown_channel.bump();
                }
                return Delivery::Dropped(Dropped::UnknownChannel);
            }
            if let Some(delivery) = rx.hold_unknown(
                &self.chan.sessions,
                header.channel,
                &frame,
                ingress,
                stats,
                now,
            ) {
                if unknown {
                    stats.unknown_channel.bump();
                }
                return delivery;
            }
        }
    }

    /// A session of channel `id` was installed (`replay` was begun before it was): the frames
    /// held for it are taken in, in the order they arrived, then later ones that queued behind
    /// them, until none is left; only then does the channel take frames directly.
    pub(crate) async fn chan_replay_held(&self, id: u64, replay: Draining<'_>) {
        let node = self.rx_node();
        let stats = node.stats;
        loop {
            let now = Instant::now();
            let Some(batch) = self.chan.rx.take_unknown(id, stats, now) else {
                break;
            };
            for held in batch {
                let Some(session) = self.chan.sessions.get(id) else {
                    break;
                };
                if self.chan_reads_only(session.space(), session.mode()) {
                    self.chan.readers.dropped.bump();
                    continue;
                }
                if held.frame.len() < MIN_FRAME_LEN {
                    continue;
                }
                let Ok(header) = Header::decode(&held.frame) else {
                    continue;
                };
                let channel = self.chan.rx.channel_for(&session, &node);
                channel
                    .receive(&node, header, held.frame, held.ingress, now)
                    .await;
            }
        }
        drop(replay);
    }

    /// This node's side of the receiver ([`RxNode`]).
    pub(crate) fn rx_node(&self) -> RxNode<'_> {
        RxNode {
            rx: &self.chan.rx,
            stats: &self.chan.stats.rx,
            sessions: &self.chan.sessions,
            pool: &self.chan.pool,
            host: self,
        }
    }
}

/// Count a frame whose header is refused.
fn refuse_header(stats: &RxStats, error: FrameError) -> Delivery {
    let why = match error {
        FrameError::Header(HeaderError::NotASideFrame { .. }) => {
            stats.marker.bump();
            Dropped::NotASideFrame
        }
        FrameError::Header(HeaderError::Version { .. }) => {
            stats.version.bump();
            Dropped::Version
        }
        FrameError::Header(HeaderError::Truncated { .. }) | FrameError::Truncated { .. } => {
            stats.truncated.bump();
            Dropped::Truncated
        }
        FrameError::Count { .. } => {
            stats.count.bump();
            Dropped::Count
        }
        FrameError::SequenceExhausted { .. } => {
            stats.sequence.bump();
            Dropped::Sequence
        }
        _ => {
            stats.kind.bump();
            Dropped::Kind
        }
    };
    Delivery::Dropped(why)
}

impl RxHost for NodeInner {
    fn author_person(&self, device: &Name) -> Name {
        self.person_of(device)
    }

    fn clock_ms(&self) -> u64 {
        self.now()
    }

    fn recheck(&self, session: &RecvSession) -> Result<(), EndReason> {
        session.recheck(self)
    }

    fn bar_said(&self, face: u64) -> String {
        bar_said(self.chan.bar.get().is_some(), face)
    }

    fn bar(&self, ingress: u64) {
        if let Some(bar) = self.chan.bar.get() {
            bar.bar(ingress);
        }
    }

    fn evidence(&self, evidence: ChannelEvidence) {
        self.chan.evidence.push(evidence);
    }

    fn alert(&self, space: &Name, alert: Alert) {
        if let Some(space) = self.space_of(space) {
            space.tell(Change::Alert(alert));
        }
    }

    fn ask_again(&self, ask: AskAgain) {
        let AskAgain {
            space,
            sender,
            mode,
            slot,
            channel,
            why,
            probed,
        } = ask;
        let node = self.arc();
        self.tasks.spawn(async move {
            match node.chan_ask_slot(&space, &sender, mode, Some(slot)).await {
                Err(error) => {
                    tracing::debug!(%space, %sender, ?mode, "asking again ({why}) failed: {error}");
                }
                Ok(_) => {
                    if let Some(probed) = probed
                        && let Some(ch) = node.chan.rx.channel(channel)
                    {
                        ch.window_checked(&node.rx_node(), probed);
                    }
                }
            }
        });
    }

    fn ask_since(&self, ask: AskSince, done: Arc<AtomicBool>) {
        let node = self.arc();
        self.tasks.spawn(async move {
            if let Err(why) = node
                .chan_ask_since(
                    &ask.space,
                    &ask.sender,
                    ask.mode,
                    Some(ask.slot),
                    Some(ask.since),
                )
                .await
            {
                tracing::debug!(space = %ask.space, sender = %ask.sender, "asking again for a gap failed: {why}");
            }
            done.store(false, Ordering::Release);
        });
    }
}

impl Receivers {
    /// One frame of the channel `session` the caller holds, read from a ring that carries that
    /// channel alone (an attached app reads the rings the holder names; its sessions are installed
    /// before the ring is attached, so no frame waits for one). The length and header checks are
    /// [`NodeInner::chan_deliver`]'s; what the frame does after them is [`ChannelRx::receive`]'s,
    /// the code every receiver runs. A frame that names another channel than the ring's is
    /// dropped as of no channel held.
    #[cfg(feature = "attach")]
    pub(crate) async fn deliver_known(
        &self,
        node: &RxNode<'_>,
        session: &Arc<RecvSession>,
        frame: Bytes,
        ingress: u64,
    ) -> Delivery {
        let stats = node.stats;
        stats.frames.bump();
        let octets = frame.len();
        if octets < MIN_FRAME_LEN {
            stats.short.bump();
            return Delivery::Dropped(Dropped::Short);
        }
        if octets > STREAM_FRAME_MAX {
            stats.oversize.bump();
            return Delivery::Dropped(Dropped::Oversize);
        }
        let header = match Header::decode(&frame) {
            Ok(header) => header,
            Err(error) => return refuse_header(stats, error),
        };
        if header.channel != session.id() {
            stats.unknown_channel.bump();
            return Delivery::Dropped(Dropped::UnknownChannel);
        }
        if session.mode() == ChannelMode::Ask {
            stats.kind.bump();
            return Delivery::Dropped(Dropped::Kind);
        }
        let channel = self.channel_for(session, node);
        let delivery = channel
            .receive(node, header, frame, ingress, Instant::now())
            .await;
        if self.cooperate(octets) {
            crate::rt::yield_now().await;
        }
        delivery
    }
}

impl NodeHandle {
    /// Hand the node one channel frame the host read from a link: a datagram, or a frame of the
    /// stream (one whole frame; the host reads the stream's own framing). `ingress` is an opaque
    /// id of the face it came over: the hold of early frames is shared fairly between faces by it
    /// (a host that gives every frame of every face one id gives up that fairness), and it is kept
    /// for the evidence of checkpoints.
    ///
    /// The node does the peel-time work (docs/specs/channel.md, The receiver): a frame that is
    /// short, over its limit, malformed, a repeat, or under a key epoch it does not hold costs
    /// no cryptography; a stream frame of a channel it holds no session of is **held** (a copy,
    /// at most 16 frames and 2 MiB from one face, 64 frames and 4 MiB in all, 2 s each:
    /// [`Delivery::Held`]) and taken in, in order,
    /// when a session of that channel is installed; a frame of a session whose sender
    /// no longer stands is refused and the session ends; the first AEAD attempt is the first
    /// cryptography; messages go to the `Items` of the space.
    ///
    /// It **waits** only for a stream frame of a `Reliable` or `Window` channel while an `Items`
    /// that blocks has a full queue: awaiting it is the back pressure that stalls the sender.
    /// Every other frame is taken without waiting for anything. But after every
    /// 64 KiB of frames the call hands the executor back once (it returns pending,
    /// woken at once), so that a host's read loop, which never waits, lets the consumers of
    /// `Items` on its worker run between its bursts instead of running ahead of them until a queue
    /// bound evicts messages the node already opened.
    pub async fn deliver_frame(&self, frame: Bytes, ingress: u64) -> Delivery {
        let octets = frame.len();
        let delivery = self
            .inner
            .chan_deliver(frame, ingress, Instant::now())
            .await;
        if self.inner.chan.rx.cooperate(octets) {
            crate::rt::yield_now().await;
        }
        delivery
    }
}
