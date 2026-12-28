//! The receiver (docs/specs/channel.md, The receiver): what a process does with a channel frame
//! its forwarder routed to it ([`Hub::deliver`]), in the order the spec gives.
//!
//! **Before any cryptography**, each costs at most a length test, a header parse or one lookup:
//! a frame under 46 octets or over the largest any session may grant; a marker, version, kind or
//! class that is not assigned; a count or sequence the kind does not allow; a channel id this
//! device holds no session of (a **stream** frame is **held**, copied, and taken in when a session
//! of that id is installed: [`rx_hold`](super::rx_hold); a datagram is lost); a frame over the
//! limit that session grants for its class; a
//! `Reliable` or `Window` frame on a datagram; a key epoch the session was not given yet (no AEAD
//! attempt: a stream frame is held as above, and
//! the sender is asked again, at most once a second) or one that is over; a `seq0` below what a
//! checkpoint reached (nothing could prove it any more), or one the replay window has seen or
//! passed. A small frame is hashed next, for the checkpoint that will judge it: it is opened in
//! place. Only then one AEAD attempt, and a sequence is marked seen **after** the tag verified:
//! a forged copy of a genuine `seq0` is an attempt and a refusal and burns nothing.
//!
//! **After** the tag: the messages parse (the whole frame or none of it), a `CONTROL` frame is read
//! (`BIND`, `UNBIND`, `HELLO`, `END`), a gap in `Reliable` and `Window` is
//! told and, in `Window`, asked for again, a message with a name id the table does not know is held
//! 50 ms, and what is left is pushed to each [`Sink`] of the collection whose path filter keeps it.
//!
//! **Every message that was given is proven or taken back.** It is taken back when a checkpoint
//! covers it and does not list it, when a checkpoint begins above it, and when the session ends.
//! A frame that can change how others are read takes everything given after it with it, and what
//! it wrote is forgotten.
//!
//! Frames of one channel are processed one at a time, under one lock, in the order they were
//! handed in. No timer runs here: a channel says when it wants to be looked at again
//! ([`RxHost::look_by`]), and is, by the next frame, a read of an `Items`, or the task.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_transport::side_header::HeaderError;
use ndn_transport::{FramePool, POOLED_MIN, SideClass, SideKind};
use parking_lot::{Mutex, RwLock};

use super::FastMap;
use super::aead::{Aead, FrameCipher};
use super::api::Message as Item;
use super::checkpoint::Record;
use super::control::Control;
use super::frag::{Fragment, LargeBudget, Run};
use super::frame::{FrameError, Header, open_in};
use super::items::{Out, Sink};
use super::key::FrameKey;
use super::latest::Pair;
use super::limits::{
    FRAME_OVERHEAD, MIN_FRAME_LEN, STREAM_FRAME_DEFAULT, STREAM_FRAME_MAX, message_limit_for,
};
use super::local::{Author, SinkSet};
use super::message::Message;
use super::read_clock::{ReadClock, Stopped};
use super::refusal;
use super::replay::{Replay, ReplayWindow};
use super::ring::frame_hash;
use super::rx_hold::{self, Hold};
use super::rx_names::{Held, Names, Seen};
use super::sessions::{EndReason, KeyFor, RecvSession, RecvSessions};
use super::since::Since;
use super::table::name_octets;
use super::task::{Counter, Hub};
use super::verify::{
    Bucket, Budget, Ceiling, Charge, HOLD_BYTES, Kept, Share, Silence, UNCOVERED_FRAMES,
    UNCOVERED_OCTETS, Verify,
};
use super::wire::{Bind, ChannelMode};
use crate::rt::Instant;

/// The shortest time between two re-asks of a `Window` sender made because of a gap.
pub(crate) const REASK_EVERY: Duration = Duration::from_secs(1);

/// The parts of a process the receiver works with, borrowed for the length of one frame.
#[derive(Clone, Copy)]
pub(crate) struct RxNode<'a> {
    pub(crate) rx: &'a Receivers,
    pub(crate) stats: &'a RxStats,
    pub(crate) sessions: &'a RecvSessions,
    pub(crate) pool: &'a FramePool,
    pub(crate) host: &'a dyn RxHost,
}

/// A receiver wants the sender of a channel asked for its session again.
#[derive(Clone, Debug)]
pub(crate) struct AskAgain {
    pub(crate) session: Arc<RecvSession>,
    /// A `Window`'s messages from here are wanted again.
    pub(crate) since: Option<u64>,
    /// What was read of the channel is forgotten: the sender is to begin as for a new receiver
    /// (`ASK_NEW`), so that every name comes again.
    pub(crate) anew: bool,
    /// Not before then.
    pub(crate) at: Instant,
    pub(crate) why: &'static str,
}

/// What the receiver needs of the process it runs in, beyond its tables (see [`RxNode`]). Every
/// method is for an event that costs more than a frame (an ask, a bar, a judgement): none is called
/// per frame in the steady state, and none waits.
pub(crate) trait RxHost: Send + Sync {
    /// Bar the face `ingress` from channel frames.
    fn bar(&self, ingress: u64);
    /// Ask the sender again (see [`AskAgain`]).
    fn ask_again(&self, ask: AskAgain);
    /// Something moved since a session was judged: the task is to judge it.
    fn judge(&self);
    /// A channel is to be looked at by `at`, earlier than it said before.
    fn look_by(&self, at: Instant);
    /// `session` ended though its sender did not say so.
    fn lost(&self, session: &RecvSession);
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
    /// Frames under a key the session was not given yet: no AEAD attempt.
    pub(crate) unknown_epoch: Counter,
    /// Times the sender was not asked again because it was a moment ago.
    pub(crate) asks_limited: Counter,
    /// Times the sender was to be asked again.
    pub(crate) asks: Counter,
    /// Frames under a key that is over: dropped without an AEAD attempt.
    pub(crate) old_key: Counter,
    /// Frames below what a verified checkpoint reached: dropped before the AEAD.
    pub(crate) passed: Counter,
    /// Frames whose `seq0` the replay window had seen: dropped before the AEAD.
    pub(crate) replayed: Counter,
    /// Frames whose `seq0` is below the replay window: dropped before the AEAD.
    pub(crate) too_old: Counter,
    /// Frames that authenticated and whose `seq0` is more than 2^24 above what the window has
    /// seen and the sender's last answer said: refused, and the sender is asked again (a
    /// genuine frame can only be that far after the receiver was cut off).
    pub(crate) too_far: Counter,
    /// AEAD attempts: the only cryptography a frame costs beside its hash.
    pub(crate) aead_attempts: Counter,
    /// Attempts that failed: not this session's key, or altered.
    pub(crate) unauthentic: Counter,
    /// Frames that authenticated and were refused: a message or record that does not parse.
    pub(crate) malformed: Counter,
    /// Frames that authenticated and were taken.
    pub(crate) accepted: Counter,
    /// Messages read from accepted frames.
    pub(crate) messages: Counter,
    /// Messages dropped because nobody's right in the collection was known.
    pub(crate) paused: Counter,
    /// Messages dropped for a name id the table did not know within 50 ms, or because 64 were
    /// held already.
    pub(crate) unknown_name: Counter,
    /// Messages held for their bind.
    pub(crate) name_held: Counter,
    /// Messages dropped at once because the hold was full.
    pub(crate) hold_full: Counter,
    /// `BIND`s and `NAMED` messages whose id or name was refused.
    pub(crate) bad_bind: Counter,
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
    /// `CHECKPOINT` frames taken.
    pub(crate) checkpoints: Counter,
    /// Checkpoints whose signature verified under the channel's checkpoint key.
    pub(crate) checkpoints_verified: Counter,
    /// Checkpoints dropped unread because the channel's or the process's bucket was empty
    /// ([`Bucket`]): each verification costs a hash and an Ed25519 verify, and a holder of the
    /// channel key can seal a genuine checkpoint again at any number of fresh sequences. A
    /// dropped checkpoint is neither a forgery nor a bad checkpoint: what waited for it stays
    /// held, and the silence rule applies.
    pub(crate) checkpoints_over_rate: Counter,
    /// Checkpoints that opened under the channel key and did not verify: the
    /// session was dropped.
    pub(crate) bad_checkpoints: Counter,
    /// Accepted frames a verified checkpoint contradicted.
    pub(crate) mismatches: Counter,
    /// Accepted frames no checkpoint can cover any more.
    pub(crate) unproven: Counter,
    /// Frames held for want of a verified checkpoint.
    pub(crate) held: Counter,
    /// Held frames dropped: over the hold's bounds, or never to be proven.
    pub(crate) held_dropped: Counter,
    /// Times what a frame wrote was taken back with it.
    pub(crate) resets: Counter,
    /// Sessions ended because no checkpoint verified in time.
    pub(crate) unverifiable: Counter,
    /// Frames of a collection no `Items` wants.
    pub(crate) no_sink: Counter,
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
    /// Starts the process's reassembly bound could not take: told as missed.
    pub(crate) frag_refused: Counter,
    /// Runs dropped for making no progress in 30 s.
    pub(crate) frag_expired: Counter,
    /// Frames that could not be opened yet and that the hold had no room for: their own face held
    /// its share or the most already, or the frame is larger than a
    /// face's share.
    pub(crate) early_full: Counter,
    /// Early frames pushed out, before they were claimed or
    /// expired, to make room for a frame of a face that held less.
    pub(crate) early_evicted: Counter,
    /// Early frames held 2 s without what opens them coming: dropped.
    pub(crate) early_expired: Counter,
}

/// Why a frame was not delivered. Every reason is counted (channel.md §12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dropped {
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
    /// lost, and so is a stream frame the hold has no room for.
    UnknownChannel,
    /// A `Reliable` or `Window` data frame on a datagram.
    WrongClass,
    /// Under a key the session was not given yet; the sender is asked again, at most once a
    /// second.
    UnknownEpoch,
    /// Under a key that is over.
    OldKey,
    /// Below what a verified checkpoint reached: nothing could prove it.
    Passed,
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
}

/// What [`Hub::deliver`] did with a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    /// A data frame: its messages were read and pushed to the `Items` that want them (a message
    /// held for an unknown name or dropped as a duplicate is among `messages`).
    Delivered {
        /// Messages the frame carried.
        messages: usize,
    },
    /// A `CONTROL` frame was read and applied.
    Control,
    /// A `CHECKPOINT` frame was read: its signature was checked, and the frames it covers were
    /// settled, taken back or released.
    Checkpoint,
    /// The frame was accepted and is **not delivered yet**: frames
    /// went unproven for longer than `max(4 x period, 100 ms)`, and it waits for a checkpoint that
    /// verifies. It is delivered or dropped, and
    /// counted, when one arrives.
    Deferred,
    /// Not delivered, and why. Nothing was changed but a counter.
    Dropped(Dropped),
    /// The session ended with this frame, which is
    /// not delivered, and every `Items` of the collection is told.
    Ended(EndReason),
    /// A **stream** frame that cannot be opened yet: kept at most 2 s for
    /// the answer that brings its session or its key (it
    /// is not decrypted and decides nothing), then dropped.
    Held,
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
    /// What was read of the channel was forgotten: ask the sender again.
    resync: bool,
    /// Messages were dropped for want of their name: ask the sender for it.
    nameless: bool,
    /// The channel is to be looked at by then.
    look: Option<Instant>,
}

/// The most frames a channel holds for want of a verified checkpoint: the replay window's size.
const HELD_MAX: usize = UNCOVERED_FRAMES;

/// The messages of a parsed `DATA` frame, and the names they carry (a message says which name by
/// its index, [`Message::name_index`]): a buffer kept between frames, so a frame costs no
/// allocation for them.
#[derive(Default)]
struct Parsed {
    messages: Vec<Message>,
    names: Vec<Bytes>,
}

/// What a frame is, parsed: the messages of a `DATA` frame or the record of a `CONTROL` frame.
enum Body {
    Data(Parsed),
    Control(Control),
}

/// A frame accepted and held for want of a verified checkpoint.
struct Deferred {
    header: Header,
    body: Body,
    /// Octets it is charged for.
    bytes: usize,
}

/// What the readers have been given of a channel: the name table it is read by, the
/// sequence expected, and the messages on their way to them.
struct Pipe {
    /// A message waits with the sequence of the frame it came in.
    names: Names<(u64, Message)>,
    seen: Seen,
    /// What was taken back: nothing of it is given again.
    taken: Seen,
    /// The sequence the next frame of the stream should start at.
    expected: Option<u64>,
    /// The messages of the frame being taken, on their way to the sinks (a buffer kept between
    /// frames, so a frame costs no allocation for them).
    out: Vec<Out>,
    /// What was given while the frame being taken was read.
    gave: Gave,
    /// Of it, what waited for its name: by the frame it came in.
    woke: Vec<(u64, Gave)>,
    /// The first sequence a `Window` re-ask is still owed from.
    pending_since: Option<u64>,
    reask_at: Option<Instant>,
    /// The message being gathered from fragments, if one is (channel.md §19.5).
    run: Run,
    /// A message was dropped for want of its name.
    nameless: bool,
    /// The sequence of a `HELLO` that said the stream begins later than the session did, and the
    /// lowest read of the stream since: what lies before that is told as missed if the `HELLO` was
    /// not the sender's.
    began: Option<(u64, u64)>,
    /// The sender greeted this receiver, or was asked for all that its greeting brings.
    greeted: bool,
    /// The sequences, in runs, that checkpoints took which the sender did not sign as standing there: a
    /// copy may stand where a frame of the sender's was. Each run ends at a frame or a checkpoint of
    /// the sender's, so there are no more of them than frames nobody proved.
    stood: Vec<(u64, u64)>,
}

/// What was given: the first and the last of the messages under their own sequences, and the
/// sequences of the replayed ones, which keep those they were first sent with.
#[derive(Default)]
struct Gave {
    own: Option<(u64, u64)>,
    replays: Vec<(u64, u64)>,
}

fn join(a: Option<(u64, u64)>, b: Option<(u64, u64)>) -> Option<(u64, u64)> {
    match (a, b) {
        (Some((a, b)), Some((c, d))) => Some((a.min(c), b.max(d))),
        (one, other) => one.or(other),
    }
}

impl Gave {
    fn replayed(&mut self, seq: u64) {
        match self.replays.last_mut() {
            Some((_, last)) if *last + 1 == seq => *last = seq,
            _ => self.replays.push((seq, seq)),
        }
    }

    fn is_none(&self) -> bool {
        self.own.is_none() && self.replays.is_empty()
    }
}

/// Sequences given as replays by a frame: what lies between two of them was not.
struct Replayed {
    /// The frame's own sequence, and which frame read it was.
    frame: u64,
    nth: u64,
    from: u64,
    to: u64,
}

/// The most runs of replayed sequences kept for the checkpoints to come. A sender replays what it
/// kept in order, in few runs; past this the session ends.
const REPLAYS_MAX: usize = 8_192;

/// Bind what `table`, which the sender signed, says and `names` does not. An id or name that is not
/// valid is skipped.
fn learn(names: &mut Names<(u64, Message)>, table: &[Bind]) {
    for bind in table {
        if names.get(bind.id).is_none() {
            let _ = names.bind(bind.id, &name_octets(&bind.name));
        }
    }
}

impl Pipe {
    fn new(table: &[Bind]) -> Pipe {
        let mut names = Names::default();
        learn(&mut names, table);
        Pipe {
            names,
            seen: Seen::default(),
            taken: Seen::default(),
            expected: None,
            out: Vec::new(),
            gave: Gave::default(),
            woke: Vec::new(),
            pending_since: None,
            reask_at: None,
            run: Run::Idle,
            nameless: false,
            began: None,
            greeted: false,
            stood: Vec::new(),
        }
    }

    /// A checkpoint whose sender did not say so stands at `seq`.
    fn stands(&mut self, seq: u64) {
        match self.stood.last_mut() {
            Some((_, last)) if *last + 1 == seq => *last = seq,
            _ => self.stood.push((seq, seq)),
        }
    }

    /// Of the frames `record` lists, those that did not come (`settled` did) and that a checkpoint
    /// stood for: the first of them, and how many sequences they took.
    fn stood_for(&mut self, record: &Record, settled: &[u64]) -> Option<(u64, u64)> {
        let mut missing: Option<(u64, u64)> = None;
        self.stood.retain_mut(|(from, to)| {
            if *from >= record.hi {
                return true;
            }
            let end = (*to + 1).min(record.hi);
            let at = record.entries.partition_point(|(seq, _)| seq < from);
            let mut listed = record.entries[at..].iter().map(|(seq, _)| *seq).peekable();
            while let Some(seq) = listed.next_if(|seq| *seq < end) {
                let next = listed.peek().map_or(end, |next| end.min(*next));
                if settled.binary_search(&seq).is_err() {
                    let (first, count) = missing.unwrap_or((seq, 0));
                    missing = Some((first, count + next - seq));
                }
            }
            *from = end;
            from <= to
        });
        missing
    }
}

struct RxState {
    replay: ReplayWindow,
    pipe: Pipe,
    /// A frame of the stream came: the path works.
    streamed: bool,
    /// Prepared ciphers by frame key: the key held and the one before it.
    ciphers: Vec<(FrameKey, FrameCipher)>,
    /// The messages of the frame being taken (a buffer kept between frames).
    parsed: Parsed,
    ended: bool,
    /// The frames accepted and the checkpoint clock.
    verify: Verify,
    /// Frames held by silence.
    held: VecDeque<Deferred>,
    held_bytes: usize,
    /// This channel's part of the process's bytes for held frames, while it holds any.
    share: Option<Share>,
    /// A frame waited past `unchecked_max` with no verified checkpoint: what follows is held
    /// until one verifies.
    hold_active: bool,
    /// The sender's `END` waits here, by its sequence, until a checkpoint lists it.
    pending_end: Option<u64>,
    /// How many frames were read.
    read: u64,
    /// A frame that can change how others are read was read and not judged: from it on it is kept
    /// what was given under its own sequence.
    shifted: bool,
    own: Since,
    /// What was replayed by the frames that are not judged, and since the first that shifted.
    replays: VecDeque<Replayed>,
    /// What this channel took of its part of the checks the process makes ([`Ceiling`]).
    fair: Bucket,
    /// Messages were dropped for want of their name.
    nameless: bool,
    /// When this channel asked to be looked at.
    look_at: Option<Instant>,
}

impl RxState {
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

    /// `replays` were given by the frame at `frame`, now.
    fn replayed(&mut self, frame: u64, replays: Vec<(u64, u64)>) {
        let nth = self.read;
        self.replays
            .extend(replays.into_iter().map(|(from, to)| Replayed {
                frame,
                nth,
                from,
                to,
            }));
    }

    /// Forget the replays nothing can take back any more.
    fn settle_replays(&mut self) {
        if !self.replays.is_empty() {
            let (verify, first) = (&self.verify, self.verify.first_shift());
            self.replays
                .retain(|r| first.is_some_and(|nth| r.nth >= nth) || verify.gave(r.frame));
        }
    }

    /// Held octets leave the hold: the process's budget has them back.
    fn give_back(&mut self, bytes: usize) {
        self.held_bytes -= bytes;
        if let Some(share) = &self.share {
            share.release(bytes);
        }
        if self.held_bytes == 0 {
            self.share = None;
        }
    }
}

/// Sequences given and not proven.
#[derive(Clone, Copy)]
struct Range {
    from: u64,
    to: u64,
    /// The sender may have sent something there, which this receiver then did not get.
    lost: bool,
}

/// `ranges`, rising, those that meet joined.
fn joined(mut ranges: Vec<Range>) -> Vec<Range> {
    ranges.sort_by_key(|r| (r.from, r.to));
    let mut out: Vec<Range> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match out.last_mut() {
            Some(last)
                if range.from <= last.to
                    || (range.from == last.to + 1 && last.lost == range.lost) =>
            {
                last.to = last.to.max(range.to);
                last.lost |= range.lost;
            }
            _ => out.push(range),
        }
    }
    out
}

/// One channel as this device receives it: the session, the replay window, the name table, and
/// what a gap and a `HELLO` need.
pub(crate) struct ChannelRx {
    session: Arc<RecvSession>,
    channel: u64,
    policy: PolicyId,
    mode: ChannelMode,
    /// The sender's person and device, named by every item the channel delivers.
    author: Author,
    aead: Aead,
    datagram_limit: usize,
    stream_limit: usize,
    message_limit: usize,
    /// Where the sequences of this receiver begin, as the session said (`S_SEQ`).
    start: u64,
    sinks: RwLock<(u64, Arc<[Arc<Sink>]>)>,
    state: Mutex<RxState>,
}

/// What is known of one frame as it is taken.
struct Taken {
    key: FrameKey,
    /// The whole key epoch.
    epoch: u32,
    /// It opens under the new key and closes the one before.
    closes: bool,
    ingress: u64,
    now: Instant,
}

impl ChannelRx {
    fn new(session: &Arc<RecvSession>) -> ChannelRx {
        let terms = session.terms();
        let signer = session.signer();
        let frame_max = usize::try_from(terms.frame_max).unwrap_or(usize::MAX);
        let period = Duration::from_millis(terms.ckpt_ms);
        let stream_limit = frame_max.clamp(STREAM_FRAME_DEFAULT, STREAM_FRAME_MAX);
        ChannelRx {
            channel: session.id(),
            policy: session.policy().clone(),
            mode: session.mode(),
            author: Author {
                by: signer.person,
                device: signer.device,
            },
            aead: terms.aead,
            datagram_limit: frame_max.clamp(MIN_FRAME_LEN, STREAM_FRAME_MAX),
            stream_limit,
            message_limit: message_limit_for(stream_limit),
            start: terms.seq,
            sinks: RwLock::new((u64::MAX, Arc::from([]))),
            state: Mutex::new(RxState {
                replay: ReplayWindow::new(),
                pipe: Pipe::new(&terms.table),
                streamed: false,
                ciphers: Vec::with_capacity(2),
                parsed: Parsed::default(),
                ended: false,
                verify: Verify::new(period),
                held: VecDeque::new(),
                held_bytes: 0,
                share: None,
                hold_active: false,
                pending_end: None,
                read: 0,
                shifted: false,
                own: Since::default(),
                replays: VecDeque::new(),
                fair: Bucket::fair(),
                nameless: false,
                look_at: None,
            }),
            session: Arc::clone(session),
        }
    }

    /// The sinks of this channel's collection, as of the registry's generation.
    fn sinks(&self, rx: &Receivers) -> Arc<[Arc<Sink>]> {
        let generation = rx.sinks.generation();
        {
            let cached = self.sinks.read();
            if cached.0 == generation {
                return Arc::clone(&cached.1);
            }
        }
        let mine: Arc<[Arc<Sink>]> = rx
            .sinks
            .lock()
            .iter()
            .filter(|s| s.takes(&self.policy))
            .cloned()
            .collect();
        *self.sinks.write() = (generation, Arc::clone(&mine));
        mine
    }

    /// Messages held now for an unbound id.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.state.lock().pipe.names.held()
    }

    /// Frames held by silence now, and the octets they are charged (a test asks).
    #[cfg(test)]
    pub(crate) fn deferred(&self) -> (usize, usize) {
        let st = self.state.lock();
        (st.held.len(), st.held_bytes)
    }

    /// The frames and octets no checkpoint judged yet (a test asks).
    #[cfg(test)]
    pub(crate) fn uncovered(&self) -> (usize, usize) {
        self.state.lock().verify.uncovered()
    }

    /// Whether this channel is holding frames for want of a verified
    /// checkpoint (a test asks).
    #[cfg(test)]
    pub(crate) fn holding(&self) -> bool {
        self.state.lock().hold_active
    }

    /// When something of this channel runs out: a message held for its name, a run that makes no
    /// progress, the wait for a checkpoint (unless the receiver is the one that waits).
    fn due(&self, st: &RxState, rx: &Receivers) -> Option<Instant> {
        let silence = st.verify.ends_at().and_then(|at| rx.clock.shows(at));
        [st.pipe.names.due(), st.pipe.run.due(), silence]
            .into_iter()
            .flatten()
            .min()
    }

    /// Note when the channel is next due, for the task to be told when that is earlier than it
    /// knows.
    fn note_due(&self, st: &mut RxState, rx: &Receivers, post: &mut Post) {
        if let Some(due) = self.due(st, rx)
            && st.look_at.is_none_or(|at| due < at)
        {
            st.look_at = Some(due);
            post.look = Some(due);
        }
    }

    /// Drop what ran out at `now`: messages held for their name past 50 ms, a run that makes no
    /// progress. Each is told in the modes that promise every message.
    fn expire(&self, st: &mut RxState, rx: &Receivers, stats: &RxStats, now: Instant) {
        let dropped = st.pipe.names.sweep(now);
        if dropped > 0 {
            st.nameless = true;
            self.names_lost(rx, stats, dropped);
        }
        if !st.pipe.run.is_idle()
            && let Some(lost) = st.pipe.run.sweep(now)
        {
            stats.frag_expired.bump();
            self.tell_lost(&self.sinks(rx), lost);
        }
    }

    /// `n` messages held for their name are dropped.
    fn names_lost(&self, rx: &Receivers, stats: &RxStats, n: usize) {
        rx.held.fetch_sub(n, Ordering::AcqRel);
        stats.unknown_name.add(n as u64);
        self.tell_in_order(&self.sinks(rx), n as u64);
    }

    /// Look at this channel at `now` with nothing but time to go on. Returns why it ends if it
    /// waited too long for a checkpoint, and when to look next.
    fn look(&self, node: &RxNode<'_>, now: Instant) -> (Option<EndReason>, Option<Instant>) {
        let (rx, stats) = (node.rx, node.stats);
        let mut st = self.state.lock();
        if st.ended {
            return (None, None);
        }
        self.expire(&mut st, rx, stats, now);
        let read = rx.clock.at(now);
        if st.verify.silence(read) == Silence::End {
            stats.unverifiable.bump();
            return (Some(self.unverifiable(&st.verify, read)), None);
        }
        st.look_at = self.due(&st, rx);
        let (nameless, at) = (std::mem::take(&mut st.nameless), st.look_at);
        drop(st);
        if nameless {
            self.ask_for_names(node, now);
        }
        (None, at)
    }

    /// Messages were dropped for want of their name, whose `BIND` was lost on the way: no answer to
    /// a renewal says more than the first names, so the sender is asked to begin anew.
    fn ask_for_names(&self, node: &RxNode<'_>, now: Instant) {
        self.ask_again(node, now, None, true, "a name of its messages never came");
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
        let in_order = self.mode != ChannelMode::Latest;
        if in_order && header.class == SideClass::Datagram {
            stats.wrong_class.bump();
            return Delivery::Dropped(Dropped::WrongClass);
        }
        let sinks = self.sinks(node.rx);
        // Something moved since the sender was judged: the task judges it (a judgement waits, and a
        // frame cannot). This frame is taken.
        if !self.session.is_current() {
            node.host.judge();
        }
        let mut now = now;
        // Held until this frame is taken: from then on the clock runs again.
        let mut waited: Option<Stopped<'_>> = None;
        let taken = loop {
            let key_for = || self.session.key_for(header.key_epoch, header.class, now);
            let taken = match key_for() {
                KeyFor::Held { key, epoch, closes } => Taken {
                    key,
                    epoch,
                    closes,
                    ingress,
                    now,
                },
                KeyFor::Over => {
                    stats.old_key.bump();
                    return Delivery::Dropped(Dropped::OldKey);
                }
                KeyFor::Ended => {
                    stats.unknown_channel.bump();
                    return Delivery::Dropped(Dropped::UnknownChannel);
                }
                KeyFor::Newer => {
                    stats.unknown_epoch.bump();
                    self.ask_again(node, now, None, false, "a frame came under a new key");
                    if header.class == SideClass::Datagram {
                        return Delivery::Dropped(Dropped::UnknownEpoch);
                    }
                    // The stream's frames wait for the key, in order.
                    let still = || matches!(key_for(), KeyFor::Newer);
                    match node
                        .rx
                        .hold_early(node, self.channel, &frame, ingress, now, still)
                    {
                        Some(delivery) => return delivery,
                        None => continue,
                    }
                }
            };
            // Back pressure: a stream frame is not taken while an `Items` has no room.
            if waited.is_some()
                || !in_order
                || header.kind != SideKind::Data
                || !sinks.iter().any(|sink| sink.blocks())
            {
                break taken;
            }
            waited = Some(node.rx.clock.stop(node.host));
            for sink in sinks.iter() {
                sink.wait_room().await;
            }
            now = Instant::now();
        };
        let mut post = Post::default();
        let delivery = {
            let mut st = self.state.lock();
            let delivery = self.process(
                &mut st, node, &sinks, header, frame, limit, &taken, &mut post,
            );
            if post.end.is_none() && !st.ended {
                post.nameless = std::mem::take(&mut st.nameless);
                self.note_due(&mut st, node.rx, &mut post);
            }
            delivery
        };
        drop(waited);
        self.finish(node, post, now, delivery)
    }

    /// What a frame left to do once its lock was let go: bar faces, end the
    /// session, ask again.
    fn finish(&self, node: &RxNode<'_>, post: Post, now: Instant, delivery: Delivery) -> Delivery {
        for ingress in post.bars {
            node.host.bar(ingress);
        }
        if let Some(why) = post.end {
            node.end_session(&self.session, &why);
            return Delivery::Ended(why);
        }
        if let Some(at) = post.look {
            node.host.look_by(at);
        }
        if let Some(since) = post.reask {
            node.stats.reasks.bump();
            node.host.ask_again(AskAgain {
                session: Arc::clone(&self.session),
                since: Some(since),
                anew: false,
                at: now,
                why: "sequences are missing",
            });
        }
        if post.nameless {
            self.ask_for_names(node, now);
        }
        if post.far {
            self.ask_again(
                node,
                now,
                None,
                false,
                "a frame came far ahead of the sequences held",
            );
        }
        if post.resync {
            self.ask_again(
                node,
                now,
                None,
                true,
                "a frame that is not the sender's changed how others were read",
            );
        }
        delivery
    }

    /// Ask the sender for the session again, at most once a second per sender (one limit for every
    /// cause). The answer brings the key epoch it holds and the sequence it has reached. An ask
    /// that begins anew is made later when it may not be made now: without it the names stay
    /// unknown.
    fn ask_again(
        &self,
        node: &RxNode<'_>,
        now: Instant,
        since: Option<u64>,
        anew: bool,
        why: &'static str,
    ) {
        let at = node.sessions.may_ask(&self.session, now, anew);
        if at > now {
            node.stats.asks_limited.bump();
            if !anew {
                return;
            }
        }
        node.stats.asks.bump();
        node.host.ask_again(AskAgain {
            session: Arc::clone(&self.session),
            since,
            anew,
            at,
            why,
        });
    }

    /// The sender answered again: what its answer says of the names is learned where nothing is
    /// known of them (they were forgotten, or a bind was lost).
    pub(crate) fn renewed(&self) {
        let table = self.session.terms().table;
        learn(&mut self.state.lock().pipe.names, &table);
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        header: Header,
        frame: Bytes,
        limit: usize,
        taken: &Taken,
        post: &mut Post,
    ) -> Delivery {
        let stats = node.stats;
        if st.ended {
            stats.unknown_channel.bump();
            return Delivery::Dropped(Dropped::UnknownChannel);
        }
        self.expire(st, node.rx, stats, taken.now);
        if header.seq0 < st.verify.reached() {
            stats.passed.bump();
            return Delivery::Dropped(Dropped::Passed);
        }
        match st.replay.check(header.seq0) {
            Replay::Fresh => {}
            Replay::Replayed => {
                stats.replayed.bump();
                return Delivery::Dropped(Dropped::Replayed);
            }
            // Datagrams overtake the stream that carries the checkpoints, by any number of
            // sequences. One is judged by its own signature and what it covers.
            Replay::TooOld if header.kind == SideKind::Checkpoint => {}
            Replay::TooOld => {
                stats.too_old.bump();
                return Delivery::Dropped(Dropped::TooOld);
            }
        }
        let at = st.cipher_index(&taken.key, self.aead);
        let octets = frame.len();
        // What a checkpoint judges a frame by is the hash of its octets as they came. A small frame
        // is opened in place, so it is hashed first; a large one is opened into a buffer from the
        // pool, and hashed once it is known to be authentic. A checkpoint is judged by its own
        // signature.
        let (hash, large) = if header.kind == SideKind::Checkpoint {
            (None, None)
        } else if octets < POOLED_MIN {
            (Some(frame_hash(&frame)), None)
        } else {
            (None, Some(frame.clone()))
        };
        stats.aead_attempts.bump();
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
        if header.kind == SideKind::Checkpoint {
            st.replay.mark_within(header.seq0);
        } else {
            st.replay.mark(header.seq0);
        }
        self.session
            .opened(taken.epoch, header.class, taken.closes, taken.now);
        stats.accepted.bump();
        st.streamed |= header.class == SideClass::Stream;
        let (body, shifts) = match header.kind {
            SideKind::Data => {
                let mut messages = match opened.messages(self.message_limit) {
                    Ok(messages) => messages,
                    Err(_) => return self.unreadable(node, taken.ingress, post),
                };
                let parsed = &mut st.parsed;
                parsed.messages.clear();
                parsed.names.clear();
                let read = messages
                    .parse_into(&mut parsed.messages, &mut parsed.names)
                    .is_ok();
                let fragments = messages.fragments() > 0;
                // A fragment is a frame of the stream: a datagram carries none. Only a `Window`
                // sender keeps what it could replay.
                let replays = self.mode != ChannelMode::Window
                    && parsed.messages.iter().any(|m| m.origin().is_some());
                if !read || replays || (fragments && header.class != SideClass::Stream) {
                    parsed.messages.clear();
                    parsed.names.clear();
                    return self.unreadable(node, taken.ingress, post);
                }
                let shifts = fragments || !parsed.names.is_empty();
                (Body::Data(std::mem::take(parsed)), shifts)
            }
            SideKind::Control => match Control::decode(opened.plaintext()) {
                Ok(control) => {
                    stats.controls.bump();
                    (Body::Control(control), true)
                }
                Err(_) => return self.unreadable(node, taken.ingress, post),
            },
            SideKind::Checkpoint => {
                let delivery =
                    self.on_checkpoint(st, node, sinks, &header, opened.plaintext(), taken, post);
                return self.after(st, taken.now, post, delivery);
            }
            // `Header::new` refuses every other kind before the AEAD, so
            // none reaches here; the arm stays so that a kind added later is dropped, not opened.
            _ => {
                stats.kind.bump();
                return Delivery::Dropped(Dropped::Kind);
            }
        };
        let kept = Kept {
            seq0: header.seq0,
            sequences: header.sequences(),
            hash: hash
                .or_else(|| large.map(|frame| frame_hash(&frame)))
                .unwrap_or_default(),
            ingress: taken.ingress,
            at: node.rx.clock.at(taken.now),
            octets,
            applied: false,
            nth: 0,
            given: false,
            shifts,
            control: header.kind == SideKind::Control,
        };
        let plain = opened.plaintext().len() + FRAME_OVERHEAD;
        let delivery = self.dispatch(st, node, sinks, header, body, kept, plain, taken, post);
        self.after(st, taken.now, post, delivery)
    }

    /// What follows every frame: a `Window` sender is asked again for a gap, at most once a second;
    /// one that replayed more than is kept of it is not heard any more.
    fn after(
        &self,
        st: &mut RxState,
        now: Instant,
        post: &mut Post,
        delivery: Delivery,
    ) -> Delivery {
        if st.replays.len() > REPLAYS_MAX && post.end.is_none() {
            let why = EndReason::Told(refusal::unproven(format_args!(
                "{} replayed more than {REPLAYS_MAX} runs of messages with no checkpoint that \
                 proves them",
                self.author.device
            )));
            post.end = Some(why.clone());
            return Delivery::Ended(why);
        }
        let pipe = &mut st.pipe;
        if self.mode == ChannelMode::Window
            && pipe.pending_since.is_some()
            && pipe
                .reask_at
                .is_none_or(|at| now.saturating_duration_since(at) >= REASK_EVERY)
        {
            // Before the sender greeted it, this receiver was given no window.
            let since = pipe.pending_since.take();
            post.reask = since.map(|since| if pipe.greeted { since } else { 0 });
            pipe.greeted = true;
            pipe.reask_at = Some(now);
        }
        delivery
    }

    /// An accepted `DATA` or `CONTROL` frame, parsed: remember it for the checkpoint that will judge
    /// it, then give it to the readers, or hold it.
    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        header: Header,
        mut body: Body,
        kept: Kept,
        plain: usize,
        taken: &Taken,
        post: &mut Post,
    ) -> Delivery {
        let stats = node.stats;
        let read = kept.at;
        st.verify.offer(kept);
        match st.verify.silence(read) {
            Silence::End => {
                let why = self.unverifiable(&st.verify, read);
                stats.unverifiable.bump();
                post.end = Some(why.clone());
                return Delivery::Ended(why);
            }
            Silence::Hold => st.hold_active = true,
            Silence::Ok => {}
        }
        if st.hold_active {
            stats.held.bump();
            self.defer(
                st,
                node,
                sinks,
                Deferred {
                    header,
                    body,
                    bytes: plain,
                },
            );
            return Delivery::Deferred;
        }
        let delivery = self.apply(st, node, sinks, &header, &mut body, taken.now);
        // The buffer the messages were parsed into is kept for the next frame.
        if let Body::Data(mut buffer) = body {
            buffer.names.clear();
            st.parsed = buffer;
        }
        delivery
    }

    /// Put a frame in the hold, within its bounds: at most 4,096 frames and 4
    /// MiB of the channel's, and the channel's part of the process's 16 MiB (its share, equal to
    /// that of every other channel that holds some, [`Budget`]). Past a bound the oldest is
    /// dropped, counted and told; when the process's bytes are taken by
    /// channels over their part the frame itself is dropped.
    fn defer(&self, st: &mut RxState, node: &RxNode<'_>, sinks: &[Arc<Sink>], d: Deferred) {
        loop {
            if st.held.len() < HELD_MAX && st.held_bytes + d.bytes <= HOLD_BYTES {
                let share = st.share.get_or_insert_with(|| node.rx.budget.share());
                match share.try_charge(d.bytes) {
                    Charge::Granted => break,
                    Charge::Starved => {
                        node.rx.starved(self.channel);
                        self.lose(st, node.stats, sinks, &d.header);
                        return;
                    }
                    Charge::OverShare => {}
                }
            }
            let Some(old) = st.held.pop_front() else {
                // Nothing of this channel's to give up: the frame itself cannot be held.
                self.lose(st, node.stats, sinks, &d.header);
                return;
            };
            self.lose(st, node.stats, sinks, &old.header);
            // Not `give_back`: the share stays while a frame waits for it.
            st.held_bytes -= old.bytes;
            if let Some(share) = &st.share {
                share.release(old.bytes);
            }
        }
        st.held_bytes += d.bytes;
        st.held.push_back(d);
        // The part shrank since: the oldest make room.
        while st.share.as_ref().is_some_and(|share| share.over() > 0) {
            let Some(old) = st.held.pop_front() else {
                break;
            };
            self.lose(st, node.stats, sinks, &old.header);
            st.give_back(old.bytes);
        }
    }

    /// A held frame is dropped: its sequences are told as missed, and the
    /// gap rule does not count them twice.
    fn lose(&self, st: &mut RxState, stats: &RxStats, sinks: &[Arc<Sink>], header: &Header) {
        stats.held_dropped.bump();
        self.tell_lost(sinks, header.sequences());
        if self.mode != ChannelMode::Latest {
            let next = header.seq0.saturating_add(header.sequences());
            let expected = &mut st.pipe.expected;
            *expected = Some(expected.map_or(next, |e| e.max(next)));
        }
    }

    /// The session ends: what is held is lost, and what was given and never proven is taken back.
    fn close(&self, st: &mut RxState, rx: &Receivers, stats: &RxStats, sinks: &[Arc<Sink>]) {
        for d in std::mem::take(&mut st.held) {
            self.lose(st, stats, sinks, &d.header);
            st.give_back(d.bytes);
        }
        let held = st.pipe.names.clear();
        if held > 0 {
            self.names_lost(rx, stats, held);
        }
        let gathered = st.pipe.run.clear();
        self.tell_lost(sinks, gathered);
        let mut ranges = Vec::new();
        if let Some(nth) = st.verify.first_shift() {
            given_since(&mut ranges, st, nth);
        }
        st.settle_replays();
        ranges.extend(st.replays.drain(..).map(|r| unproven(r.from, r.to)));
        if let Some((hello, _)) = st.pipe.began
            && st.verify.get_mut(hello).is_some()
        {
            self.begins_before(&mut st.pipe, sinks);
        }
        let kept = st.verify.take_all();
        stats.unproven.add(kept.len() as u64);
        // Nothing between two of them was proven: they lie above what any checkpoint reached.
        let mut given = kept.iter().filter(|k| k.given);
        if let Some(first) = given.next() {
            let last = given.next_back().unwrap_or(first).last();
            ranges.push(unproven(first.seq0, last));
        }
        self.take_back(&mut st.pipe, sinks, ranges);
        st.ended = true;
    }

    /// Tell every reader that `ranges` were given and are not proven, joining those that meet.
    /// Nothing of them is given again.
    fn take_back(&self, pipe: &mut Pipe, sinks: &[Arc<Sink>], ranges: Vec<Range>) {
        let ranges = joined(ranges);
        for range in &ranges {
            pipe.taken.insert_range(range.from, range.to);
        }
        for sink in sinks {
            for range in &ranges {
                let seqs = (range.from, range.to);
                let device = &self.author.device;
                sink.retract(self.mode, device, self.channel, seqs, range.lost);
            }
        }
    }

    /// A `CHECKPOINT` frame that authenticated under the channel key: its signature must verify
    /// under the channel's checkpoint key, else the session is dropped. A verified checkpoint
    /// settles the frames it lists, takes back what it contradicts or leaves unproven, and lets
    /// the frames that waited for it go. It takes its own sequence **after**
    /// the frames it released: they come first, so they are not
    /// counted as lost because the checkpoint that follows them in the stream was read before.
    #[allow(clippy::too_many_arguments)]
    fn on_checkpoint(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        header: &Header,
        plaintext: &Bytes,
        taken: &Taken,
        post: &mut Post,
    ) -> Delivery {
        let (delivery, hi) = self.judge_checkpoint(st, node, sinks, plaintext, taken, post);
        // It takes a sequence of the stream like any frame. Whoever holds the key can seal one of
        // the sender's again at another: it is counted where the stream is, or where the sender's
        // own signature says it is.
        let next = st.pipe.expected.is_none_or(|next| header.seq0 <= next);
        let new = st.pipe.expected.is_none_or(|next| header.seq0 == next);
        if new && hi != Some(header.seq0) && self.mode != ChannelMode::Latest {
            st.pipe.stands(header.seq0);
        }
        if next || hi == Some(header.seq0) {
            self.sequence(&mut st.pipe, node.stats, sinks, header, false);
        }
        delivery
    }

    fn judge_checkpoint(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        plaintext: &Bytes,
        taken: &Taken,
        post: &mut Post,
    ) -> (Delivery, Option<u64>) {
        let stats = node.stats;
        stats.checkpoints.bump();
        let Ok(record) = Record::decode(plaintext) else {
            return (self.unreadable(node, taken.ingress, post), None);
        };
        // One that reaches no further than those verified can judge nothing: a copy, which any holder
        // of the key can seal again, costs no verification. So a channel verifies what its sender
        // signed, once each, and at most one that is false.
        if record.hi <= st.verify.reached() {
            return (Delivery::Checkpoint, None);
        }
        // A sender may sign more than this process will verify. The rest are dropped, and nothing is
        // concluded about them.
        let (ceiling, person) = (&node.rx.ceiling, &self.author.by);
        if !ceiling.take(taken.now, &mut st.fair, person) {
            stats.checkpoints_over_rate.bump();
            return (Delivery::Checkpoint, None);
        }
        if !record.verify(self.channel, taken.epoch, self.session.checkpoint_key()) {
            stats.bad_checkpoints.bump();
            let what = "a checkpoint of this channel is not the sender's";
            return (self.not_the_senders(what, taken.ingress, post), None);
        }
        stats.checkpoints_verified.bump();
        let judged = st.verify.judge(&record);
        let settled = |seq: u64| judged.settled.binary_search(&seq).is_ok();
        st.pipe.began = st.pipe.began.filter(|(hello, _)| !settled(*hello));
        let ends = st
            .pending_end
            .is_some_and(|end| judged.settled.contains(&end));
        self.expose(st, node, sinks, &judged, post);
        self.release(st, node, sinks, &record, &judged, taken.now);
        if let Some((first, count)) = st.pipe.stood_for(&record, &judged.settled) {
            stats.gaps.bump();
            self.tell_lost(sinks, count);
            if self.mode == ChannelMode::Window {
                let since = &mut st.pipe.pending_since;
                *since = Some(since.map_or(first, |since| since.min(first)));
            }
        }
        if ends {
            // The `END` the sender said is listed by its own signature: now it ends the session.
            post.end.get_or_insert_with(|| {
                EndReason::Told(refusal::sender_closed(&self.author.device))
            });
        }
        (Delivery::Checkpoint, Some(record.hi))
    }

    /// A frame opened under the channel's key and says nothing that can be read: no sender makes
    /// one. It took its sequence, so to drop it would silence whoever sends below it.
    fn unreadable(&self, node: &RxNode<'_>, ingress: u64, post: &mut Post) -> Delivery {
        node.stats.malformed.bump();
        let what = "a frame of this channel cannot be read and is not the sender's";
        self.not_the_senders(what, ingress, post)
    }

    /// `what` opened under the channel's key and is not the sender's: a holder of the key made it.
    /// The session ends, and the face it came over is barred.
    fn not_the_senders(&self, what: &str, ingress: u64, post: &mut Post) -> Delivery {
        tracing::warn!(
            sender = %self.session.sender(),
            channel = format_args!("{:016x}", self.channel),
            face = ingress,
            "{what}: somebody who holds the channel's key made it; the session ends and that link \
             is barred from channel frames"
        );
        post.bars.push(ingress);
        let why = EndReason::Told(refusal::unproven(format_args!(
            "a frame or a checkpoint of {} was not its own",
            self.author.device
        )));
        post.end = Some(why.clone());
        Delivery::Ended(why)
    }

    /// Take back what a verified checkpoint contradicts or leaves unproven. A
    /// contradicted frame bars the link it came over, with one line in the log; one that is only
    /// unproven says nothing against its link. What such a frame influenced goes with it: its
    /// messages that wait for their name, and, if it can change how others are read, all that was
    /// given since it was read; then the names are forgotten, a message being gathered is dropped,
    /// and the sender is asked again.
    fn expose(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        judged: &super::verify::Judged,
        post: &mut Post,
    ) {
        let stats = node.stats;
        stats.mismatches.add(judged.contradicted.len() as u64);
        stats.unproven.add(judged.unproven.len() as u64);
        for (k, _) in &judged.contradicted {
            if st.pending_end == Some(k.seq0) {
                st.pending_end = None;
            }
            if post.bars.contains(&k.ingress) {
                continue;
            }
            post.bars.push(k.ingress);
            tracing::warn!(
                sender = %self.session.sender(),
                channel = format_args!("{:016x}", self.channel),
                seq = k.seq0,
                face = k.ingress,
                "a frame of this channel is not the sender's: somebody who holds the channel's key \
                 made it; what it gave is taken back and that link is barred from channel frames"
            );
        }
        let bad = judged
            .unproven
            .iter()
            .map(|k| (k, true))
            .chain(judged.contradicted.iter().map(|(k, empty)| (k, !empty)))
            .filter(|(k, _)| k.applied);
        let mut ranges = Vec::new();
        // Rising, as `bad` is.
        let mut gave: Vec<u64> = Vec::new();
        let mut shift: Option<u64> = None;
        for (k, lost) in bad {
            if st.pipe.began.is_some_and(|(hello, _)| hello == k.seq0) {
                self.begins_before(&mut st.pipe, sinks);
            }
            let waited = st.pipe.names.drop_held(|(frame, _)| *frame == k.seq0);
            node.rx.held.fetch_sub(waited, Ordering::AcqRel);
            // A false frame may have come in the place of something of the sender's, though it gave
            // nothing itself.
            if lost {
                self.tell_in_order(sinks, waited as u64 + u64::from(k.control));
            }
            if k.given {
                ranges.push(Range {
                    from: k.seq0,
                    to: k.last(),
                    lost,
                });
                gave.push(k.seq0);
            }
            if k.shifts {
                shift = Some(shift.map_or(k.nth, |nth| nth.min(k.nth)));
            }
        }
        let theirs = |r: &&Replayed| gave.binary_search(&r.frame).is_ok();
        let replays = st.replays.iter().filter(theirs);
        ranges.extend(replays.map(|r| unproven(r.from, r.to)));
        if let Some(nth) = shift {
            given_since(&mut ranges, st, nth);
            st.replays.retain(|r| r.nth < nth);
            // What was read since stands for nothing any more: it is as if it were read now, with
            // no name known.
            st.read += 1;
            for k in st.verify.applied_mut().filter(|k| k.nth >= nth) {
                k.given = false;
                k.nth = st.read;
            }
            stats.resets.bump();
            let held = st.pipe.names.clear();
            if held > 0 {
                self.names_lost(node.rx, stats, held);
            }
            let gathered = st.pipe.run.clear();
            self.tell_lost(sinks, gathered);
            post.resync = true;
        }
        let first = st.verify.first_shift();
        st.shifted = first.is_some();
        st.own.forget(first);
        st.settle_replays();
        self.take_back(&mut st.pipe, sinks, ranges);
    }

    /// A checkpoint verified: the frames held for want of one are given, in the order they were
    /// accepted, once nothing accepted waits past `unchecked_max` any more (a checkpoint
    /// that covers none of what waits, sealed again by a holder of the key, lifts
    /// nothing). One in its range that it does not list, or below its range, is never given.
    fn release(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        record: &Record,
        judged: &super::verify::Judged,
        now: Instant,
    ) {
        st.hold_active = st.verify.silence(node.rx.clock.at(now)) != Silence::Ok;
        if st.held.is_empty() {
            return;
        }
        for mut d in std::mem::take(&mut st.held) {
            let seq0 = d.header.seq0;
            let judged_now = seq0 < record.hi;
            let listed = judged_now && judged.settled.binary_search(&seq0).is_ok();
            if judged_now && !listed {
                self.lose(st, node.stats, sinks, &d.header);
            } else if st.hold_active {
                st.held.push_back(d);
                continue;
            } else {
                self.apply(st, node, sinks, &d.header, &mut d.body, now);
            }
            st.give_back(d.bytes);
        }
    }

    /// The gap rule: in `Reliable` and `Window` each stream frame must start where the last one
    /// ended; a frame that starts later says that many sequences are missing, which every sink is
    /// told in its place in the stream, and in `Window` is asked for again. `Latest` expects
    /// gaps and notices none.
    fn sequence(
        &self,
        pipe: &mut Pipe,
        stats: &RxStats,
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
        if hello && pipe.expected.is_none() && first > self.start {
            pipe.began = Some((first, first));
        } else if let Some((_, lowest)) = &mut pipe.began {
            *lowest = first.min(*lowest);
        }
        pipe.expected = Some(start.max(next));
        if first > start {
            stats.gaps.bump();
            self.tell_lost(sinks, first - start);
            if self.mode == ChannelMode::Window {
                pipe.pending_since = Some(pipe.pending_since.map_or(start, |p| p.min(start)));
            }
        }
    }

    /// The `HELLO` that said where the stream begins is not the sender's: what came before the first
    /// frame read is missing.
    fn begins_before(&self, pipe: &mut Pipe, sinks: &[Arc<Sink>]) {
        if let Some((_, lowest)) = pipe.began.take() {
            // It may lie before this receiver's stream.
            self.tell_lost(sinks, lowest.saturating_sub(self.start));
        }
    }

    /// Give a parsed frame to the readers: its messages go to the sinks, its record is read. While
    /// nobody's right in the collection is known no message is given; what a frame says of names
    /// is read all the same.
    fn apply(
        &self,
        st: &mut RxState,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        header: &Header,
        body: &mut Body,
        now: Instant,
    ) -> Delivery {
        let stats = node.stats;
        let paused = self.session.is_undecided();
        let pipe = &mut st.pipe;
        let (delivery, given) = match body {
            Body::Data(parsed) => {
                self.sequence(pipe, stats, sinks, header, false);
                let count = parsed.messages.len();
                stats.messages.add(count as u64);
                let mut given = false;
                if paused {
                    stats.paused.add(count as u64);
                    for message in parsed.messages.drain(..) {
                        if let Some(at) = message.name_index() {
                            let _ = pipe.names.bind(message.name_id(), &parsed.names[at]);
                        }
                    }
                    self.tell_in_order(sinks, count as u64);
                } else {
                    for message in parsed.messages.drain(..) {
                        given |= self.accept(
                            pipe,
                            node,
                            sinks,
                            &parsed.names,
                            header.seq0,
                            message,
                            now,
                        );
                    }
                    self.flush(pipe, stats, sinks);
                }
                (Delivery::Delivered { messages: count }, given)
            }
            Body::Control(control) => {
                let hello = matches!(control, Control::Hello { .. });
                self.sequence(pipe, stats, sinks, header, hello);
                match control {
                    Control::Bind { id, name } => {
                        if pipe.names.bind(*id, name).is_ok() {
                            self.release_id(pipe, node, sinks, *id, now);
                            self.flush(pipe, stats, sinks);
                        } else {
                            stats.bad_bind.bump();
                        }
                    }
                    Control::Unbind { id } => pipe.names.unbind(*id),
                    Control::Hello { .. } => {
                        pipe.greeted = true;
                        stats.hellos.bump();
                    }
                    // An `END` is a claim until the sender's signature lists
                    // it: any receiver can seal one, so it ends nothing by itself.
                    Control::End => st.pending_end = Some(header.seq0),
                }
                (Delivery::Control, false)
            }
        };
        let gave = std::mem::take(&mut st.pipe.gave);
        st.nameless |= std::mem::take(&mut st.pipe.nameless);
        st.read += 1;
        let mut own = gave.own;
        if let Some(kept) = st.verify.get_mut(header.seq0) {
            kept.applied = true;
            kept.nth = st.read;
            kept.given = given;
            st.shifted |= kept.shifts;
        }
        st.replayed(header.seq0, gave.replays);
        let mut woke = std::mem::take(&mut st.pipe.woke);
        for (frame, gave) in woke.drain(..) {
            own = join(own, gave.own);
            if let Some(kept) = st.verify.get_mut(frame) {
                kept.given = true;
            }
            st.replayed(frame, gave.replays);
        }
        st.pipe.woke = woke;
        if st.shifted
            && let Some(own) = own
        {
            st.own.gave(st.read, own);
        }
        delivery
    }

    /// Take one message of the frame at `frame`: bind its name if it carries one, hold it if its
    /// bare id is unknown, and otherwise queue it for the sinks. Whether it was given.
    #[allow(clippy::too_many_arguments)]
    fn accept(
        &self,
        pipe: &mut Pipe,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        names: &[Bytes],
        frame: u64,
        message: Message,
        now: Instant,
    ) -> bool {
        let stats = node.stats;
        let named = message.name_index();
        let id = message.name_id();
        let resolved = match named {
            Some(at) => match pipe.names.bind(id, &names[at]) {
                Ok(binding) => Some((binding.name.clone(), binding.bound)),
                Err(_) => {
                    stats.bad_bind.bump();
                    self.tell_in_order(sinks, 1);
                    return false;
                }
            },
            None => pipe
                .names
                .get(id)
                .map(|binding| (binding.name.clone(), binding.bound)),
        };
        match resolved {
            Some((name, bound)) => {
                let given = if message.is_fragment() {
                    self.fragment(pipe, node, sinks, message, name, bound, now)
                } else {
                    // A newer message of the name drops the run being gathered in `Latest`:
                    // the older message could only be delivered to be dropped as older.
                    if self.mode == ChannelMode::Latest
                        && !pipe.run.is_idle()
                        && pipe.run.replaced_by(id, bound, message.seq)
                    {
                        stats.frag_replaced.bump();
                    }
                    self.resolve(pipe, stats, message, name, bound)
                };
                if named.is_some() {
                    self.release_id(pipe, node, sinks, id, now);
                }
                given
            }
            None => match pipe.names.hold(id, (frame, message), now) {
                Held::Kept => {
                    stats.name_held.bump();
                    node.rx.held.fetch_add(1, Ordering::AcqRel);
                    false
                }
                Held::Full => {
                    pipe.nameless = true;
                    stats.hold_full.bump();
                    stats.unknown_name.bump();
                    self.tell_in_order(sinks, 1);
                    false
                }
            },
        }
    }

    /// A fragment of a message that fits no frame (channel.md §19.5): the run takes it,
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
    ) -> bool {
        let Some((offset, total)) = message.fragment() else {
            return false;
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
                "a message of {total} octets was refused: this process already holds as many \
                 octets of large messages as it may; read the Items that hold them, or ask the \
                 sender for less"
            );
        }
        self.tell_lost(sinks, t.lost);
        done.is_some_and(|done| {
            let whole = Message::assembled(&message, done.payload, done.seq);
            self.resolve(pipe, stats, whole, name, bound)
        })
    }

    /// `missed` sequences cannot be delivered: every `Items` is
    /// told, in its place in the stream.
    fn tell_lost(&self, sinks: &[Arc<Sink>], missed: u64) {
        if missed > 0 {
            for sink in sinks {
                sink.lost(self.mode, missed);
            }
        }
    }

    /// [`Self::tell_lost`] in the modes that promise every message; `Latest` makes up for a lost
    /// one with the next.
    fn tell_in_order(&self, sinks: &[Arc<Sink>], missed: u64) {
        if self.mode != ChannelMode::Latest {
            self.tell_lost(sinks, missed);
        }
    }

    /// `id` was bound just now: the messages held for it that are within 50 ms are queued, the
    /// older ones are dropped and counted.
    fn release_id(
        &self,
        pipe: &mut Pipe,
        node: &RxNode<'_>,
        sinks: &[Arc<Sink>],
        id: u64,
        now: Instant,
    ) {
        let stats = node.stats;
        let (ready, late) = pipe.names.release(id, now);
        if ready.is_empty() && late == 0 {
            return;
        }
        node.rx.held.fetch_sub(ready.len() + late, Ordering::AcqRel);
        pipe.nameless |= late > 0;
        stats.unknown_name.add(late as u64);
        self.tell_in_order(sinks, late as u64);
        let Some((name, bound)) = pipe
            .names
            .get(id)
            .map(|binding| (binding.name.clone(), binding.bound))
        else {
            return;
        };
        for (frame, message) in ready {
            // It is the frame it came in that gives it, and that a checkpoint judges.
            let before = std::mem::take(&mut pipe.gave);
            self.resolve(pipe, stats, message, name.clone(), bound);
            let gave = std::mem::replace(&mut pipe.gave, before);
            if !gave.is_none() {
                pipe.woke.push((frame, gave));
            }
        }
    }

    /// A message with its name: apply its origin and queue it. Whether it was queued.
    fn resolve(
        &self,
        pipe: &mut Pipe,
        stats: &RxStats,
        message: Message,
        name: Name,
        bound: u32,
    ) -> bool {
        let sequence = message.origin().unwrap_or(message.seq);
        if pipe.taken.contains(sequence) {
            stats.duplicates.bump();
            return false;
        }
        let seq = match message.origin() {
            Some(original) => {
                if pipe.seen.contains(original) {
                    stats.duplicates.bump();
                    return false;
                }
                pipe.seen.insert(original);
                pipe.gave.replayed(original);
                original
            }
            None => {
                pipe.gave.own = join(pipe.gave.own, Some((sequence, sequence)));
                if self.mode != ChannelMode::Latest {
                    pipe.seen.insert(message.seq);
                }
                message.seq
            }
        };
        pipe.out.push(Out {
            pair: Pair::remote(self.channel, message.name_id() as u32, bound),
            weight: message.pinned(),
            got: Some(Item {
                path: name,
                bytes: message.payload,
                by: self.author.by.clone(),
                device: self.author.device.clone(),
                channel: self.channel,
                seq,
            }),
        });
        true
    }

    /// Push what the frame queued to the sinks.
    fn flush(&self, pipe: &mut Pipe, stats: &RxStats, sinks: &[Arc<Sink>]) {
        if pipe.out.is_empty() {
            return;
        }
        if sinks.is_empty() {
            stats.no_sink.bump();
            pipe.out.clear();
            return;
        }
        let last = sinks.len() - 1;
        for (at, sink) in sinks.iter().enumerate() {
            sink.deliver(self.mode, &mut pipe.out, at == last);
        }
        pipe.out.clear();
    }

    /// The reason a session ends when frames wait 3 s for a verified checkpoint, or when more is
    /// accepted with none than an honest sender leaves uncovered.
    fn unverifiable(&self, verify: &Verify, now: Instant) -> EndReason {
        let device = &self.author.device;
        EndReason::Told(if verify.ended_by_count(now) {
            let (frames, octets) = verify.uncovered();
            refusal::unproven(format_args!(
                "{frames} frames ({octets} octets) of {device} came with no checkpoint that proves \
                 them, more than twice the {UNCOVERED_FRAMES} frames or {UNCOVERED_OCTETS} octets \
                 it may leave unproven"
            ))
        } else {
            refusal::unproven(format_args!(
                "frames of {device} waited 3 s for the checkpoint that proves them (it sends one \
                 every {} ms) and none came: the link drops its stream, or it stopped",
                verify.period().as_millis()
            ))
        })
    }
}

/// Take back all that was given since the `nth` frame was read.
fn given_since(ranges: &mut Vec<Range>, st: &RxState, nth: u64) {
    ranges.extend(st.own.after(nth).map(|(from, to)| unproven(from, to)));
    let since = st.replays.iter().filter(|r| r.nth >= nth);
    ranges.extend(since.map(|r| unproven(r.from, r.to)));
}

fn unproven(from: u64, to: u64) -> Range {
    Range {
        from,
        to,
        lost: true,
    }
}

/// Octets of frames [`Hub::deliver`]'s caller takes before it hands the executor back once. A
/// read loop that never waits would otherwise run ahead of the consumers of `Items` until a queue
/// bound (1 MiB for the newest-per-name queue) evicts messages already opened and
/// checked: the consumer runs about every 64 KiB, a sixteenth of that bound, and the yield is one
/// in 56 frames of 1,162 octets, one in 7 of 9,000.
const COOPERATE_OCTETS: usize = 64 * 1024;

/// What a process's receiver holds: the channels it takes frames of and the `Items` it pushes to.
pub(crate) struct Receivers {
    channels: Mutex<FastMap<u64, Arc<ChannelRx>>>,
    /// The `Items` of the process, shared with the senders' local feed ([`super::local`]); its
    /// generation moves whenever the list does, so a channel knows its cached selection is stale.
    sinks: Arc<SinkSet>,
    /// Messages held for an unbound id across the channels: nothing to sweep while it is zero.
    held: AtomicUsize,
    /// Frames that cannot be opened yet (see [`rx_hold`](super::rx_hold)).
    early: Mutex<Early>,
    /// How many frames `early` holds: nothing to sweep while it is zero.
    early_frames: AtomicUsize,
    /// It stands still while a frame waits for room in an `Items`.
    pub(crate) clock: ReadClock,
    /// When it was last said that the bytes for held frames are used up.
    said_starved: Mutex<Option<Instant>>,
    /// How many channels have held frames being taken in: no frame is looked up against a
    /// session without this being read.
    replaying: AtomicUsize,
    /// The channel the last frame went through and the generation of the sessions held when it
    /// was found: the next frame of it needs no lookup while that generation stands.
    fast: RwLock<Option<(u64, Arc<ChannelRx>)>>,
    /// The octets of held frames of all channels, against
    /// the process's 16 MiB.
    pub(crate) budget: Arc<Budget>,
    /// The octets of large messages (channel.md §19) this process reassembles or holds unread,
    /// across its channels: [`ASSEMBLY_NODE_MAX`](super::frag::ASSEMBLY_NODE_MAX).
    pub(crate) large: Arc<LargeBudget>,
    /// The process's ceiling on verified checkpoints across its channels.
    ceiling: Ceiling,
    /// Octets of frames delivered since the read loop last gave the executor back
    /// ([`Self::cooperate`]).
    since_yield: AtomicUsize,
}

impl Default for Receivers {
    fn default() -> Self {
        Receivers {
            channels: Mutex::default(),
            sinks: Arc::default(),
            held: AtomicUsize::new(0),
            early: Mutex::default(),
            early_frames: AtomicUsize::new(0),
            clock: ReadClock::default(),
            said_starved: Mutex::new(None),
            replaying: AtomicUsize::new(0),
            fast: RwLock::new(None),
            budget: Arc::default(),
            large: Arc::default(),
            ceiling: Ceiling::default(),
            since_yield: AtomicUsize::new(0),
        }
    }
}

/// The frames that cannot be opened yet, and the channels whose held frames are being taken in.
#[derive(Default)]
struct Early {
    hold: Hold,
    replaying: Vec<u64>,
    /// When the oldest held frame was held, if it is known to the task.
    since: Option<Instant>,
}

/// How often it is said that the bytes for held frames are used up.
const SAY_STARVED_EVERY: Duration = Duration::from_secs(60);

impl Receivers {
    /// A frame of `channel` is dropped because other channels hold more than their part of the
    /// bytes for held frames.
    fn starved(&self, channel: u64) {
        let now = Instant::now();
        let mut said = self.said_starved.lock();
        let recently = |at: &Instant| now.saturating_duration_since(*at) < SAY_STARVED_EVERY;
        if !said.as_ref().is_some_and(recently) {
            *said = Some(now);
            tracing::warn!(
                channel = format_args!("{channel:016x}"),
                "frames that wait for their sender's proof are dropped: the {} MiB this process \
                 keeps for them are taken by other channels; their senders' checkpoints do not come \
                 through",
                super::verify::NODE_BYTES >> 20
            );
        }
    }

    /// `octets` of frames came in: whether [`COOPERATE_OCTETS`] have since the last time this said
    /// so (and a new count begins).
    pub(crate) fn cooperate(&self, octets: usize) -> bool {
        let came = self.since_yield.fetch_add(octets, Ordering::Relaxed) + octets;
        if came < COOPERATE_OCTETS {
            return false;
        }
        self.since_yield.store(0, Ordering::Relaxed);
        true
    }

    pub(crate) fn add_sink(&self, sink: Arc<Sink>) {
        self.sinks.add(sink);
    }

    pub(crate) fn remove_sink(&self, sink: &Arc<Sink>) {
        self.sinks.remove(sink);
    }

    /// The process's `Items`, as the senders' local feed reads them.
    pub(crate) fn sink_set(&self) -> Arc<SinkSet> {
        Arc::clone(&self.sinks)
    }

    /// Whether any `Items` takes the channels of `policy`.
    pub(crate) fn wanted(&self, policy: &PolicyId) -> bool {
        self.sinks.lock().iter().any(|s| s.takes(policy))
    }

    /// Whether a frame of the stream of channel `id` came: the path carries both kinds of frames.
    pub(crate) fn path_seen(&self, id: u64) -> bool {
        self.channel(id).is_some_and(|ch| ch.state.lock().streamed)
    }

    /// The channel `session` is received through, made at its first frame.
    pub(crate) fn channel_for(&self, session: &Arc<RecvSession>) -> Arc<ChannelRx> {
        let mut channels = self.channels.lock();
        if let Some(ch) = channels.get(&session.id())
            && Arc::ptr_eq(&ch.session, session)
        {
            return Arc::clone(ch);
        }
        let ch = Arc::new(ChannelRx::new(session));
        if let Some(old) = channels.insert(session.id(), Arc::clone(&ch)) {
            old.state.lock().ended = true;
            *self.fast.write() = None;
            self.ceiling.leaves(&old.author.by);
        }
        self.ceiling.joins(&ch.author.by);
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

    /// The channel of `session` ended with `why`: what it gave and could not prove is taken back,
    /// and every sink of its collection is told why, after what
    /// it has queued. One this process let go tells nobody.
    fn end_channel(&self, session: &Arc<RecvSession>, stats: &RxStats, why: &EndReason) {
        *self.fast.write() = None;
        let ch = {
            let mut channels = self.channels.lock();
            let of = |ch: &Arc<ChannelRx>| Arc::ptr_eq(&ch.session, session);
            match channels.get(&session.id()) {
                Some(ch) if of(ch) => channels.remove(&session.id()),
                _ => None,
            }
        };
        if let Some(ch) = &ch {
            self.ceiling.leaves(&ch.author.by);
        }
        let sinks: Vec<Arc<Sink>> = self
            .sinks
            .lock()
            .iter()
            .filter(|s| s.takes(session.policy()))
            .cloned()
            .collect();
        if let Some(ch) = ch {
            let mut st = ch.state.lock();
            if !st.ended {
                ch.close(&mut st, self, stats, &sinks);
            }
        }
        if let EndReason::Told(why) = why {
            let device = session.signer().device;
            for sink in sinks {
                sink.end(session.mode(), session.id(), &device, why.clone());
            }
        }
    }

    /// `device` cannot be heard in `policy`, because of `why`: the readers are told.
    pub(crate) fn cannot_hear(&self, policy: &PolicyId, device: &Name, why: &ndn_refusal::Refused) {
        let sinks = self.sinks.lock().clone();
        for sink in sinks.iter().filter(|s| s.takes(policy)) {
            sink.unheard(device, why.clone());
        }
    }

    /// Look at everything that waits, at `now`: a channel that waited too long for a checkpoint
    /// ends. Returns when to look next.
    pub(crate) fn look(&self, node: &RxNode<'_>, now: Instant) -> Option<Instant> {
        let mut next = self.sweep_early(node.stats, now);
        let all: Vec<Arc<ChannelRx>> = self.channels.lock().values().cloned().collect();
        for ch in all {
            let (end, at) = ch.look(node, now);
            if let Some(why) = end {
                node.end_session(&ch.session, &why);
            }
            next = [next, at].into_iter().flatten().min();
        }
        next
    }

    /// Drop what is held past its time if anything is held: what an `Items` poll does. The clock is
    /// read only when something is.
    pub(crate) fn sweep_held_if_any(&self, node: &RxNode<'_>) {
        let stats = node.stats;
        let held = self.held.load(Ordering::Acquire);
        if held == 0 && self.early_frames.load(Ordering::Acquire) == 0 {
            return;
        }
        let now = Instant::now();
        self.sweep_early(stats, now);
        if held == 0 {
            return;
        }
        let all: Vec<Arc<ChannelRx>> = self.channels.lock().values().cloned().collect();
        for ch in all {
            let mut st = ch.state.lock();
            if st.ended {
                continue;
            }
            ch.expire(&mut st, self, stats, now);
            let nameless = std::mem::take(&mut st.nameless);
            drop(st);
            if nameless {
                ch.ask_for_names(node, now);
            }
        }
    }

    /// The process closes: every sink ends once its queues are read.
    pub(crate) fn close_all(&self) {
        for sink in self.sinks.lock().iter() {
            sink.close();
        }
    }

    /// What opens the frames held of channel `id` is about to be installed: frames of the id queue
    /// behind the held ones until the returned guard is dropped (the replay is over).
    pub(crate) fn begin_replay(&self, id: u64) -> Draining<'_> {
        let mut early = self.early.lock();
        early.replaying.push(id);
        self.replaying
            .store(early.replaying.len(), Ordering::Release);
        Draining { rx: self, id }
    }

    /// Whether frames of `id` queue behind a replay now.
    fn replaying(&self, id: u64) -> bool {
        self.replaying.load(Ordering::Acquire) > 0 && self.early.lock().replaying.contains(&id)
    }

    /// Hold a stream frame of channel `channel` that cannot be opened now, as `needed` says again
    /// under the hold's lock. `None`: it can be
    /// since (and no replay is under way), so the frame is taken
    /// the usual way. A frame the hold has no room for is dropped, and counted: its own face
    /// holds its share already or the most of a full hold (`early_full`); frames of other
    /// faces pushed out for it are counted too (`early_evicted`).
    fn hold_early(
        &self,
        node: &RxNode<'_>,
        channel: u64,
        frame: &Bytes,
        ingress: u64,
        now: Instant,
        needed: impl Fn() -> bool,
    ) -> Option<Delivery> {
        let stats = node.stats;
        let mut early = self.early.lock();
        if !early.replaying.contains(&channel) && !needed() {
            return None;
        }
        let expired = early.hold.sweep(now);
        let kept = early.hold.hold(channel, frame, ingress, now);
        self.early_frames
            .store(early.hold.size().0, Ordering::Release);
        let first = kept.is_ok() && early.since.replace(now).is_none();
        drop(early);
        if first {
            node.host.look_by(now + rx_hold::FOR);
        }
        stats.early_expired.add(expired as u64);
        Some(match kept {
            Ok(evicted) => {
                stats.early_evicted.add(evicted as u64);
                Delivery::Held
            }
            Err(why) => {
                stats.early_full.bump();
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
    fn take_early(&self, id: u64, stats: &RxStats, now: Instant) -> Option<Vec<rx_hold::Held>> {
        let mut early = self.early.lock();
        let expired = early.hold.sweep(now);
        let batch = early.hold.take(id);
        if batch.is_empty() {
            self.end_replay(&mut early, id);
        }
        self.early_frames
            .store(early.hold.size().0, Ordering::Release);
        drop(early);
        stats.early_expired.add(expired as u64);
        (!batch.is_empty()).then_some(batch)
    }

    fn end_replay(&self, early: &mut Early, id: u64) {
        early.replaying.retain(|&r| r != id);
        self.replaying
            .store(early.replaying.len(), Ordering::Release);
    }

    /// Drop the early frames past their time: counted. Returns when to look again while any is
    /// held.
    fn sweep_early(&self, stats: &RxStats, now: Instant) -> Option<Instant> {
        if self.early_frames.load(Ordering::Acquire) == 0 {
            self.early.lock().since = None;
            return None;
        }
        let mut early = self.early.lock();
        let expired = early.hold.sweep(now);
        let left = early.hold.size().0;
        self.early_frames.store(left, Ordering::Release);
        early.since = (left > 0).then_some(now);
        drop(early);
        stats.early_expired.add(expired as u64);
        (left > 0).then(|| now + rx_hold::FOR)
    }

    /// How many early frames are held, and their octets (a test asks).
    #[cfg(test)]
    pub(crate) fn early_held(&self) -> (usize, usize) {
        self.early.lock().hold.size()
    }

    /// How many early frames face `ingress` has held, and their octets (a test
    /// asks).
    #[cfg(test)]
    pub(crate) fn early_held_by(&self, ingress: u64) -> (usize, usize) {
        self.early.lock().hold.share_of(ingress)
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
        let mut early = self.rx.early.lock();
        self.rx.end_replay(&mut early, self.id);
    }
}

impl RxNode<'_> {
    /// `session` ends with `why`: its key opens nothing more, it leaves the store, and its readers
    /// are told.
    pub(crate) fn end_session(&self, session: &Arc<RecvSession>, why: &EndReason) {
        session.end(why.clone());
        self.sessions.remove(session);
        self.rx.end_channel(session, self.stats, why);
        if let EndReason::Told(why) = why
            && refusal::lost(why)
        {
            self.host.lost(session);
        }
    }
}

impl Hub {
    /// Take one channel frame that came over the forwarder's face `ingress`, at `now`.
    ///
    /// It **waits** only for a stream frame of a `Reliable` or `Window` channel while an `Items`
    /// has a full queue: awaiting it is the back pressure that stalls the sender.
    /// Every other frame is taken without waiting for anything.
    pub(crate) async fn deliver(&self, frame: Bytes, ingress: u64, now: Instant) -> Delivery {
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
        let rx = &self.rx;
        // The steady state: the channel this frame's id went through last, while the sessions held
        // have not moved since, takes it with no lookup of the session or of the channel.
        let generation = self.sessions.generation();
        if let Some(channel) = rx.fast_channel(header.channel, generation) {
            return channel.receive(&node, header, frame, ingress, now).await;
        }
        loop {
            let known = self.sessions.get(header.channel);
            let unknown = known.is_none();
            // A session whose held frames are being taken in is not yet taking frames: a stream
            // frame that arrives meanwhile queues behind them, so the order of arrival is kept.
            if let Some(session) = known.filter(|_| !rx.replaying(header.channel)) {
                let channel = rx.channel_for(&session);
                rx.remember(generation, &channel);
                return channel.receive(&node, header, frame, ingress, now).await;
            }
            // A datagram is not held: it is lost, as a datagram may be, whether it is early or
            // arrives while the held frames are taken in (it would overtake them). A `Latest`
            // channel is told by its next emission.
            if header.class == SideClass::Datagram {
                if unknown {
                    stats.unknown_channel.bump();
                }
                return Delivery::Dropped(Dropped::UnknownChannel);
            }
            let needed = || self.sessions.get(header.channel).is_none();
            if let Some(delivery) =
                rx.hold_early(&node, header.channel, &frame, ingress, now, needed)
            {
                if unknown {
                    stats.unknown_channel.bump();
                }
                return delivery;
            }
        }
    }

    /// What opens the held frames of channel `id` was installed (`replay` was begun before it was):
    /// they are taken in, in the order they arrived, then later ones that queued behind
    /// them, until none is left; only then does the channel take frames directly. Frames under a
    /// key that is newer still go back to wait for the next answer.
    pub(crate) async fn replay_held(&self, id: u64, replay: Draining<'_>) {
        let node = self.rx_node();
        'all: loop {
            let now = Instant::now();
            let Some(batch) = self.rx.take_early(id, node.stats, now) else {
                break;
            };
            let mut batch = batch.into_iter();
            while let Some(held) = batch.next() {
                let (Some(session), Ok(header)) =
                    (self.sessions.get(id), Header::decode(&held.frame))
                else {
                    continue;
                };
                let channel = self.rx.channel_for(&session);
                if matches!(
                    session.key_for(header.key_epoch, header.class, now),
                    KeyFor::Newer
                ) {
                    let mut early = self.rx.early.lock();
                    // Those that came meanwhile stay behind these.
                    let later = early.hold.take(id);
                    for held in std::iter::once(held).chain(batch).chain(later) {
                        let kept = early.hold.hold(id, &held.frame, held.ingress, now);
                        node.stats.early_full.add(u64::from(kept.is_err()));
                    }
                    self.rx
                        .early_frames
                        .store(early.hold.size().0, Ordering::Release);
                    drop(early);
                    channel.ask_again(&node, now, None, false, "the key changed again");
                    break 'all;
                }
                channel
                    .receive(&node, header, held.frame, held.ingress, now)
                    .await;
            }
        }
        drop(replay);
    }

    /// This process's side of the receiver ([`RxNode`]).
    pub(crate) fn rx_node(&self) -> RxNode<'_> {
        RxNode {
            rx: &self.rx,
            stats: &self.stats.rx,
            sessions: &self.sessions,
            pool: &self.pool,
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
