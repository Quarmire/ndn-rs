//! The receiver's memory of the frames it accepted, and what a verified checkpoint does to it
//! (docs/specs/channel.md, Checkpoints, The receiver).
//!
//! Per channel the receiver keeps a [`Verify`]: one **slot** per `seq0` it accepted a frame at
//! (at most [`SLOTS_MAX`] = 4,096, the replay window's own size), each holding the frame octets as
//! they came (`Bytes`, a copy: the AEAD opened the original in place) until a checkpoint judges
//! it, then only the hash and the signed checkpoint frame that vouched for it. The octets kept
//! are bounded per channel ([`CHANNEL_BYTES`], 4 MiB; the opened frames held for the lanes are
//! counted apart, [`HOLD_BYTES`], 4 MiB) and per node ([`NODE_BYTES`], 16 MiB, one
//! [`Budget`] shared by every channel); past either bound the frame with the lowest `seq0` is
//! forgotten and **counted** (`unchecked`): a frame nobody judges is not a mismatch.
//!
//! * **A frame at a seen sequence.** The replay window drops a second frame of one `seq0` before
//!   the AEAD, which would let a key holder's second frame go unnoticed. [`Verify::seen`] answers
//!   for it: byte-identical to an accepted frame (or hashing to a settled one) is a copy and is
//!   dropped for a comparison; one that differs gets **one AEAD attempt** (at most
//!   [`ATTEMPTS_PER_SEQ`] per sequence, so garbage cannot cost more) and, if it opens, is a
//!   **conflict** ([`Verify::conflict`]): the first accepted wins and is the only one delivered, the
//!   second is an event. Both stay in the slot, so the next checkpoint that covers the sequence says
//!   which of them is the sender's. At most [`EXTRA_MAX`] such second frames are kept per channel.
//! * **A verified checkpoint** ([`Verify::judge`]) settles every frame with `lo <= seq0 < hi` that
//!   it lists with the same hash, and returns as a **mismatch** every accepted frame in the range
//!   that it does not list (or lists with another hash). A listed frame this receiver does not hold
//!   is ignored (loss is not forgery). A frame below `lo` that was never judged is forgotten: ranges
//!   only rise, so no checkpoint will cover it.
//! * **Silence.** [`Verify::silence`]: a frame accepted since the last verified checkpoint that is
//!   older than `unchecked_max = max(4 x period, 100 ms)` is [`Silence::Hold`]; older than 3 s,
//!   [`Silence::End`]. So is the **count**: more than [`UNCOVERED_FRAMES`] frames or
//!   [`UNCOVERED_OCTETS`] accepted since then is `Hold`, more than twice that is `End`, whatever
//!   the time (a consumer's pause restarts the clock, not the count): [`Verify::uncovered`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_transport::SideKind;

use super::checkpoint::Record;
use super::replay::REPLAY_WINDOW;
use super::ring::{HASH_LEN, RING_BYTES, RING_FRAMES, frame_hash};
use super::tx::{CHECKPOINT_FRAMES, CHECKPOINT_OCTETS};
use crate::rt::Instant;

/// The most sequences a channel holds a slot for: the replay window's size.
pub(crate) const SLOTS_MAX: usize = RING_FRAMES;

/// The octets of accepted frames (the sealed copies a checkpoint judges, the **slots**) one
/// channel keeps: 4 MiB, what a receiver accepts unverified before it holds
/// ([`UNCOVERED_OCTETS`]). An honest sender leaves at most `CHECKPOINT_OCTETS` + the frame that
/// crossed it + what its FIFO held ahead of the checkpoint uncovered (about 3.25 MiB at most,
/// asserted in `tx.rs`), so every frame it leaves uncovered has a slot.
pub(crate) const CHANNEL_BYTES: usize = UNCOVERED_OCTETS;

/// The octets of opened frames one channel **holds** for its lanes (a `Trust::Verified` lane
/// holds every frame until a checkpoint lists it; a `Prompt` lane holds what follows a silence),
/// counted **apart from the slots**: the sealed copy and the opened frame of one frame are two
/// buffers, and charging both against one 2 MiB bound shed an honest sender's frames at about
/// 1 MiB uncovered (channel.md §15.4, §15.7). 4 MiB, as the slots.
pub(crate) const HOLD_BYTES: usize = UNCOVERED_OCTETS;

/// The most one channel's [`Share`] charges: its slots and its hold, each at its own bound.
pub(crate) const SHARE_MAX: usize = CHANNEL_BYTES + HOLD_BYTES;

/// The octets of accepted frames and held frames a node keeps across its channels: 16 MiB, twice
/// what a channel at both bounds charges ([`SHARE_MAX`], 8 MiB), so that two channels of a node
/// can each hold what their honest senders leave uncovered (a node's 8 MiB, which this replaces,
/// let exactly one such channel exist and shrank its part when a second was added). The parts
/// stay equal ([`Budget`]): with more than two checkpointing channels each gets `16 MiB / n`.
pub(crate) const NODE_BYTES: usize = 16 << 20;

/// The most second frames (frames at an already-accepted sequence) one channel keeps.
pub(crate) const EXTRA_MAX: usize = 64;

/// How many frames differing from the accepted one are opened per sequence: a flood of garbage
/// at a seen sequence costs this many attempts and then comparisons.
pub(crate) const ATTEMPTS_PER_SEQ: u8 = 3;

/// How long a frame may wait for a verified checkpoint before the session ends: 3 s (the silence
/// rule, channel.md §15.7). Public so that a carrier that can hold a sender's stream (a ring's
/// writer waits for a reader and writes no checkpoint meanwhile, §14.9) can assert at compile
/// time that its wait is shorter.
pub const UNVERIFIED_MAX: Duration = Duration::from_secs(3);

/// The frames a receiver accepts with no verified checkpoint behind them before it holds what
/// follows, whatever the time: what an honest sender leaves uncovered at most, the ring's own
/// bound (§13.2 item 9: a sender keeps 4,096 frames and 4 MiB to list). The count is of what was
/// **accepted**, so it does not depend on how fast the consumer reads.
pub(crate) const UNCOVERED_FRAMES: usize = RING_FRAMES;

/// The octets accepted with no verified checkpoint before the receiver holds: the ring's 4 MiB.
pub(crate) const UNCOVERED_OCTETS: usize = RING_BYTES;

/// At this many times the two bounds above the session ends, as at 3 s for the time rule.
pub(crate) const UNCOVERED_END: usize = 2;

/// The age past which an unchecked frame makes the receiver hold what follows: four periods,
/// at least 100 ms.
pub(crate) fn unchecked_max(period: Duration) -> Duration {
    (period * 4).max(Duration::from_millis(100))
}

/// The checkpoints a channel may have verified a second, whatever its period: a channel of a
/// slow sender (2 s period, one checkpoint a second at most) is never starved by a bucket sized
/// to it.
const CHECKPOINTS_FLOOR_PER_SEC: f64 = 4.0;

/// How many checkpoints a channel may have verified in a burst: after congestion on a stream a
/// relay hands over what it held at once.
pub(crate) const CHECKPOINT_BURST: f64 = 64.0;

/// The checkpoints a node verifies a second across all its channels, and the burst: each costs a
/// hash of its list and an Ed25519 verification (about 41 µs), on the one task that reads every
/// channel's frames (channel.md, 13.12 item 15). 4,000 a second is a sixth of a core.
pub(crate) const NODE_CHECKPOINTS_PER_SEC: f64 = 4_000.0;

/// The burst of the node's ceiling.
pub(crate) const NODE_CHECKPOINT_BURST: f64 = 256.0;

/// A token bucket on the node's monotonic clock: `rate` tokens a second, at most `burst`, full
/// when made. It limits cost, never correctness: what it refuses is dropped and counted, and a
/// dropped checkpoint is neither a forgery nor a bad checkpoint.
#[derive(Debug)]
pub(crate) struct Bucket {
    tokens: f64,
    burst: f64,
    rate: f64,
    at: Option<Instant>,
}

impl Bucket {
    /// A full bucket.
    pub(crate) fn new(rate: f64, burst: f64) -> Bucket {
        Bucket {
            tokens: burst,
            burst,
            rate,
            at: None,
        }
    }

    /// The bucket of one channel whose sender checkpoints every `period`: two checkpoints a
    /// period (a genuine sender sends one, and one more at an `END` or after idle), at least
    /// [`CHECKPOINTS_FLOOR_PER_SEC`] a second, with [`CHECKPOINT_BURST`] in hand.
    pub(crate) fn for_period(period: Duration) -> Bucket {
        let per_sec = (2.0 / period.as_secs_f64().max(0.001)).max(CHECKPOINTS_FLOOR_PER_SEC);
        Bucket::new(per_sec, CHECKPOINT_BURST)
    }

    /// Take one token at `now`: false when none is left.
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        if let Some(at) = self.at {
            let elapsed = now.saturating_duration_since(at).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        }
        self.at = Some(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Credit what a frame that opened brought in: an honest sender signs a checkpoint for each
    /// [`CHECKPOINT_OCTETS`] or [`CHECKPOINT_FRAMES`] it writes (`tx.rs`), so a frame earns the
    /// larger of its share of the one and of the other, up to the burst. Time refills the bucket
    /// as well ([`Self::take`]).
    pub(crate) fn credit(&mut self, octets: usize) {
        let earned = (octets as f64 / CHECKPOINT_OCTETS as f64).max(1.0 / CHECKPOINT_FRAMES as f64);
        self.tokens = (self.tokens + earned).min(self.burst);
    }

    /// Credit what a checkpoint's request claims: the larger of its share of
    /// [`CHECKPOINT_OCTETS`] and of [`CHECKPOINT_FRAMES`], as a frame that opened earns it
    /// ([`Self::credit`]) turned around: a holder signing for an attached app credits the claim of
    /// the request it is asked to sign, and bounds what the claim can buy by its hard ceilings.
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    pub(crate) fn credit_claim(&mut self, octets: u64, frames: u64) {
        let earned = (octets as f64 / CHECKPOINT_OCTETS as f64)
            .max(frames as f64 / CHECKPOINT_FRAMES as f64);
        self.tokens = (self.tokens + earned).min(self.burst);
    }

    /// How long until a token is held again, after a [`Self::take`] that found none.
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    pub(crate) fn retry_after(&self) -> Duration {
        Duration::from_secs_f64((1.0 - self.tokens).max(0.0) / self.rate.max(1e-9))
    }

    /// The tokens it holds, as of the last [`Self::take`] (no refill is counted).
    #[cfg(test)]
    pub(crate) fn tokens(&self) -> f64 {
        self.tokens
    }
}

/// The node's ceiling on verified checkpoints ([`NODE_CHECKPOINTS_PER_SEC`]).
pub(crate) struct Ceiling(parking_lot::Mutex<Bucket>);

impl Default for Ceiling {
    fn default() -> Self {
        Ceiling(parking_lot::Mutex::new(Bucket::new(
            NODE_CHECKPOINTS_PER_SEC,
            NODE_CHECKPOINT_BURST,
        )))
    }
}

impl Ceiling {
    /// Take one verification of the node's at `now`: false when the node's are spent.
    pub(crate) fn take(&self, now: Instant) -> bool {
        self.0.lock().take(now)
    }
}

/// The least a channel's share of the node's budget may be: a node with more than 128 channels
/// that hold anything is past what the budget can guarantee each of them.
pub(crate) const SHARE_MIN: usize = 64 << 10;

/// The octets of accepted frames and held messages all the channels of a node keep, against
/// [`NODE_BYTES`], divided fairly: every channel that has a [`Share`] may hold up to an equal part
/// of the node's bytes (at most [`SHARE_MAX`], at least [`SHARE_MIN`]), so a peer that holds
/// the key of many channels cannot take what the others need. A channel's part shrinks when a
/// channel is added; a channel over its part gives the excess back ([`Share::over`]) the next
/// time it runs (a frame, or the node's maintenance pass).
#[derive(Debug, Default)]
pub(crate) struct Budget {
    state: parking_lot::Mutex<BudgetState>,
}

#[derive(Debug, Default)]
struct BudgetState {
    /// Octets charged by every share.
    used: usize,
    /// Shares alive.
    shares: usize,
}

impl Budget {
    /// A channel's share of the budget (one per channel, held by everything of it that is
    /// charged).
    pub(crate) fn share(self: &Arc<Self>) -> Arc<Share> {
        self.state.lock().shares += 1;
        Arc::new(Share {
            budget: Arc::clone(self),
            charged: AtomicUsize::new(0),
        })
    }

    /// What each share may hold now.
    fn cap(state: &BudgetState) -> usize {
        (NODE_BYTES / state.shares.max(1)).clamp(SHARE_MIN, SHARE_MAX)
    }

    /// Octets charged now.
    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.state.lock().used
    }
}

/// What a charge to a [`Share`] came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Charge {
    /// Charged.
    Granted,
    /// The channel would hold more than its part: give up something of its own first.
    OverShare,
    /// The channel is within its part and the node's bytes are all taken: channels that hold
    /// more than their part have not given the excess back yet (or there are more channels than
    /// [`SHARE_MIN`] divides the node into).
    Starved,
}

/// One channel's part of a [`Budget`]: what its frames kept for checkpoints and its held frames
/// are charged to. What is charged when it drops is given back.
#[derive(Debug)]
pub(crate) struct Share {
    budget: Arc<Budget>,
    charged: AtomicUsize,
}

impl Share {
    /// Charge `n` octets.
    pub(crate) fn try_charge(&self, n: usize) -> Charge {
        let mut node = self.budget.state.lock();
        let held = self.charged.load(Ordering::Acquire);
        if held.saturating_add(n) > Budget::cap(&node) {
            return Charge::OverShare;
        }
        if node.used.saturating_add(n) > NODE_BYTES {
            return Charge::Starved;
        }
        node.used += n;
        self.charged.store(held + n, Ordering::Release);
        Charge::Granted
    }

    /// Give `n` octets back.
    pub(crate) fn release(&self, n: usize) {
        let mut node = self.budget.state.lock();
        node.used = node.used.saturating_sub(n);
        let held = self.charged.load(Ordering::Acquire);
        self.charged
            .store(held.saturating_sub(n), Ordering::Release);
    }

    /// The octets this channel holds above its part now.
    pub(crate) fn over(&self) -> usize {
        let node = self.budget.state.lock();
        self.charged
            .load(Ordering::Acquire)
            .saturating_sub(Budget::cap(&node))
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut node = self.budget.state.lock();
        node.used = node
            .used
            .saturating_sub(self.charged.load(Ordering::Acquire));
        node.shares = node.shares.saturating_sub(1);
    }
}

/// Why a frame was not kept for a checkpoint to judge (the caller counts it `unchecked`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotKept {
    /// It is over what the channel may hold, alone or with everything of the channel's own given
    /// up.
    TooBig,
    /// The channel is full and the frame is far above everything it holds (more than the replay
    /// window): a frame like that cannot be judged until the sender reaches it, and keeping it
    /// would push out frames that can. A key holder seals such frames.
    Far,
    /// The node's bytes are taken by channels that hold more than their part
    /// ([`Charge::Starved`]).
    Starved,
}

/// A frame the receiver accepted: what a checkpoint judges and what evidence keeps.
#[derive(Clone, Debug)]
pub(crate) struct Accepted {
    /// The frame's octets as they came.
    pub(crate) frame: Bytes,
    /// The face it came over.
    pub(crate) ingress: u64,
    /// When it was accepted.
    pub(crate) at: Instant,
    /// The sequences it takes (`count`, or 1 for a `CONTROL` frame).
    pub(crate) sequences: u64,
    /// Its kind.
    pub(crate) kind: SideKind,
    /// The key epoch it was opened under (all 32 bits).
    pub(crate) epoch: u32,
    /// Whether it bound or unbound a name id (a `BIND` or `UNBIND` record, or a message that
    /// carries its own name): a frame a checkpoint contradicts that did is one the name table
    /// must not keep what it wrote.
    pub(crate) rebinds: bool,
}

#[derive(Debug)]
enum State {
    /// Not judged: the octets are kept.
    Pending(Bytes),
    /// A verified checkpoint listed it with this hash; `proof` is that checkpoint's frame.
    Settled { hash: [u8; HASH_LEN], proof: Bytes },
}

#[derive(Debug)]
struct Entry {
    state: State,
    ingress: u64,
    at: Instant,
    sequences: u64,
    kind: SideKind,
    epoch: u32,
    rebinds: bool,
}

impl Entry {
    fn octets(&self) -> usize {
        match &self.state {
            State::Pending(frame) => frame.len(),
            State::Settled { .. } => 0,
        }
    }
}

#[derive(Debug, Default)]
struct Slot {
    /// The frame accepted first, then any second frames that opened under the key.
    entries: Vec<Entry>,
    /// Frames unlike the accepted one that were opened for this sequence.
    attempts: u8,
}

/// What [`Verify::seen`] says of a frame at a sequence the replay window has marked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dup {
    /// The same octets as an accepted frame (or the hash of a settled one), or over the
    /// attempts allowed: a copy. Drop it.
    Same,
    /// Nothing is known of the sequence (it was forgotten): drop it as replayed.
    Unknown,
    /// Different octets than every frame accepted: open it once; if it authenticates it is a
    /// [`Verify::conflict`].
    Different,
}

/// What a second authentic frame at a seen sequence was set against.
#[derive(Clone, Debug)]
pub(crate) struct Conflict {
    /// The frame accepted first, if its octets are still kept (a settled one is only a hash).
    pub(crate) first: Option<Bytes>,
    /// The signed checkpoint frame that listed the frame accepted first, when one did: then the
    /// second frame is provably not the sender's.
    pub(crate) settled_by: Option<Bytes>,
}

/// An accepted frame a verified checkpoint contradicts.
#[derive(Clone, Debug)]
pub(crate) struct Mismatch {
    /// Its first sequence.
    pub(crate) seq0: u64,
    /// Whether it is the frame accepted first at its sequence (the one that was delivered), not a
    /// second frame that opened under the key and was only an event.
    pub(crate) first: bool,
    /// The frame, as it came.
    pub(crate) accepted: Accepted,
}

/// What a verified checkpoint did to the frames held.
#[derive(Debug, Default)]
pub(crate) struct Judged {
    /// The `seq0` of each slot whose **first** accepted frame (the one that was delivered) the
    /// checkpoint listed with the hash held, rising.
    pub(crate) settled: Vec<u64>,
    /// The accepted frames in the range the checkpoint does not list.
    pub(crate) mismatches: Vec<Mismatch>,
    /// Frames below the range that no checkpoint can cover any more (forgotten, counted).
    pub(crate) uncoverable: u64,
}

/// What the age of the oldest unverified frame asks of the receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Silence {
    /// Nothing waits too long.
    Ok,
    /// A frame waited past `unchecked_max`: hold what follows until a checkpoint verifies.
    Hold,
    /// A frame waited past [`UNVERIFIED_MAX`]: end the session.
    End,
}

/// One channel's accepted frames and checkpoint clock.
pub(crate) struct Verify {
    period: Duration,
    slots: BTreeMap<u64, Slot>,
    /// The slots that begin a **run**: a slot whose nearest lower slot is more than the replay
    /// window below it (the lowest slot begins the first run and is not listed). The lowest of
    /// the highest run, which [`Verify::forget_farthest`] forgets, is the highest of these, or the
    /// lowest slot when there is none: found without walking the slots.
    starts: BTreeSet<u64>,
    /// The slots that hold a frame no checkpoint has judged. A checkpoint judges these, not the
    /// settled slots that stay (up to 4,096) so that a repeat of a settled frame is known: it
    /// walks the slots from the first of these inside its range to the last, so it meets the
    /// settled slots between them but never those outside that span.
    pending: BTreeSet<u64>,
    /// Octets of `Pending` frames held.
    bytes: usize,
    /// Second frames held.
    extra: usize,
    share: Arc<Share>,
    /// When the oldest frame accepted since the last verified checkpoint was.
    pending_since: Option<Instant>,
    /// Frames accepted since the clock started that no checkpoint will judge now (forgotten for
    /// room, or not kept), their octets, and the highest `seq0` among them. They stay counted as
    /// uncovered until a verified checkpoint's range passes `forgotten_top` or the clock stops:
    /// forgetting a frame to make room does not make it verified.
    forgotten_frames: usize,
    forgotten_octets: usize,
    forgotten_top: u64,
    /// The `seq0` of each slot forgotten since the receiver last asked ([`Verify::take_forgotten`]):
    /// a frame held for a lane whose octets the slot charged is charged for itself from then on.
    forgotten_seqs: Vec<u64>,
    /// The highest `hi` of a verified checkpoint, if any verified.
    #[cfg(test)]
    verified_hi: Option<u64>,
    /// Slots all checkpoints visited (a test asks): each waiting slot below the range, and each
    /// slot of the walk over the span of the waiting slots inside it, a settled one among them
    /// included.
    #[cfg(test)]
    visited: usize,
}

impl Verify {
    /// A verifier of a channel whose sender checkpoints every `period`, charging `share`.
    pub(crate) fn new(period: Duration, share: Arc<Share>) -> Verify {
        Verify {
            period,
            slots: BTreeMap::new(),
            starts: BTreeSet::new(),
            pending: BTreeSet::new(),
            bytes: 0,
            extra: 0,
            share,
            pending_since: None,
            forgotten_frames: 0,
            forgotten_octets: 0,
            forgotten_top: 0,
            forgotten_seqs: Vec::new(),
            #[cfg(test)]
            verified_hi: None,
            #[cfg(test)]
            visited: 0,
        }
    }

    /// The period the sender announced.
    pub(crate) fn period(&self) -> Duration {
        self.period
    }

    /// Slots held (a test asks).
    #[cfg(test)]
    pub(crate) fn slots(&self) -> usize {
        self.slots.len()
    }

    /// Octets of frames held (a test asks).
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// The highest `hi` a verified checkpoint covered.
    #[cfg(test)]
    pub(crate) fn verified_hi(&self) -> Option<u64> {
        self.verified_hi
    }

    fn forget(&mut self, entries: Vec<Entry>) -> u64 {
        let mut n = 0;
        for entry in entries {
            let octets = entry.octets();
            if octets > 0 {
                self.bytes -= octets;
                self.share.release(octets);
                n += 1;
            }
        }
        n
    }

    /// Forget the slot at `seq0`, counting its pending frames.
    fn forget_slot(&mut self, seq0: u64) -> Option<u64> {
        let slot = self.remove_slot(seq0)?;
        self.extra = self
            .extra
            .saturating_sub(slot.entries.len().saturating_sub(1));
        let octets: usize = slot.entries.iter().map(Entry::octets).sum();
        let n = self.forget(slot.entries);
        if n > 0 {
            self.forgotten_frames += n as usize;
            self.forgotten_octets += octets;
            self.forgotten_top = self.forgotten_top.max(seq0);
            if self.forgotten_seqs.len() < SLOTS_MAX {
                self.forgotten_seqs.push(seq0);
            }
        }
        Some(n)
    }

    /// The `seq0` of each slot forgotten for room (by `offer`, `conflict` or `shed`) since the
    /// last call, which the receiver asks after each of them.
    pub(crate) fn take_forgotten(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.forgotten_seqs)
    }

    /// The slot at `seq0`, made if it is not there; the run starts around it are kept.
    fn slot_mut(&mut self, seq0: u64) -> &mut Slot {
        // A frame above every slot (the sender's next one) has no slot above it and the highest
        // one below it: no search for neighbours.
        let top = self.slots.last_key_value().map(|(&s, _)| s);
        match top {
            Some(top) if seq0 > top => {
                if seq0 - top > REPLAY_WINDOW {
                    self.starts.insert(seq0);
                }
            }
            Some(_) if !self.slots.contains_key(&seq0) => {
                let below = self.slots.range(..seq0).next_back().map(|(&s, _)| s);
                let above = self.slots.range(seq0..).next().map(|(&s, _)| s);
                if below.is_some_and(|below| seq0 - below > REPLAY_WINDOW) {
                    self.starts.insert(seq0);
                }
                if let Some(above) = above {
                    self.starts.remove(&above);
                    if above - seq0 > REPLAY_WINDOW {
                        self.starts.insert(above);
                    }
                }
            }
            _ => {}
        }
        self.slots.entry(seq0).or_default()
    }

    /// Remove the slot at `seq0`; the run starts around it are kept. The lowest slot (what a
    /// full channel forgets, and what a checkpoint settles first) is taken off the end of the
    /// tree without a search.
    fn remove_slot(&mut self, seq0: u64) -> Option<Slot> {
        let lowest = self
            .slots
            .first_key_value()
            .is_some_and(|(&s, _)| s == seq0);
        let (slot, below) = if lowest {
            (self.slots.pop_first()?.1, None)
        } else {
            let slot = self.slots.remove(&seq0)?;
            let below = self.slots.range(..seq0).next_back().map(|(&s, _)| s);
            (slot, below)
        };
        if !self.starts.is_empty() {
            self.starts.remove(&seq0);
        }
        if self.pending.first() == Some(&seq0) {
            self.pending.pop_first();
        } else {
            self.pending.remove(&seq0);
        }
        let above = if lowest {
            self.slots.first_key_value().map(|(&s, _)| s)
        } else {
            self.slots.range(seq0..).next().map(|(&s, _)| s)
        };
        if let Some(above) = above {
            if !self.starts.is_empty() {
                self.starts.remove(&above);
            }
            if below.is_some_and(|below| above - below > REPLAY_WINDOW) {
                self.starts.insert(above);
            }
        }
        Some(slot)
    }

    /// The lowest slot of the highest **run** of sequences (a run is broken by a gap of more than
    /// the replay window).
    fn run_low(&self) -> Option<u64> {
        self.starts
            .last()
            .or_else(|| self.slots.keys().next())
            .copied()
    }

    /// Forget the slot a checkpoint is least likely to judge soon, when octets are wanted: the
    /// lowest of the **highest run** of sequences. Frames of a sender are one run, and then this
    /// is the lowest, the oldest; a frame a key holder sealed far above them is a run of its own
    /// and is the first to go, not the sender's frames below it.
    fn forget_farthest(&mut self) -> Option<u64> {
        let low = self.run_low()?;
        self.forget_slot(low)
    }

    /// Whether `seq0` is above every slot held by more than the replay window.
    fn far_above(&self, seq0: u64) -> bool {
        self.slots
            .keys()
            .next_back()
            .is_some_and(|&top| seq0 > top.saturating_add(REPLAY_WINDOW))
    }

    /// The lowest slot none of whose frames waits for a checkpoint.
    ///
    /// Cost: O(1) for an honest sender, whose settled slots lie below the last checkpoint's range
    /// and whose waiting ones above it, so the lowest slot is settled. Otherwise it walks the
    /// waiting slots below the lowest settled one: a key holder can seal frames at sequences it
    /// is free to use below the settled slots (each waits until a checkpoint's `lo` passes it),
    /// and each later offer at a full table then walks that prefix, at most 4,096 steps of the
    /// slot map, to give up one settled slot. Bounded and modest (a rare regime, the settled slots
    /// being the sender's, which the holder cannot make; once none is left this returns at the
    /// first test), so no second index of the settled slots is kept (§13.12 item 66).
    fn lowest_settled(&self) -> Option<u64> {
        if self.slots.len() <= self.pending.len() {
            return None;
        }
        // Both are in order and `pending` is a subset of the slots: the first slot that is not
        // the next pending one is settled.
        let mut waiting = self.pending.iter().peekable();
        self.slots.keys().copied().find(|seq0| {
            let is_pending = waiting.peek() == Some(&seq0);
            if is_pending {
                waiting.next();
            }
            !is_pending
        })
    }

    /// Make room for `octets` more at `seq0`: forget this channel's own frames, the farthest
    /// first, until the channel's bound and its part of the node's hold. Returns the frames
    /// forgotten; a frame far above what is held is refused rather than pushing frames out.
    fn room(&mut self, octets: usize, seq0: u64) -> Result<u64, NotKept> {
        let mut forgotten = 0;
        loop {
            if self.bytes + octets <= CHANNEL_BYTES {
                match self.share.try_charge(octets) {
                    Charge::Granted => return Ok(forgotten),
                    Charge::Starved => return Err(NotKept::Starved),
                    Charge::OverShare => {}
                }
            }
            if self.far_above(seq0) {
                return Err(NotKept::Far);
            }
            forgotten += self.forget_farthest().ok_or(NotKept::TooBig)?;
        }
    }

    /// Give back what this channel holds above its part of the node's bytes (the part shrinks
    /// when channels are added). Returns the frames forgotten.
    pub(crate) fn shed(&mut self) -> u64 {
        let mut forgotten = 0;
        while self.share.over() > 0 {
            match self.forget_farthest() {
                Some(n) => forgotten += n,
                None => break,
            }
        }
        forgotten
    }

    /// A frame was accepted and delivered but cannot be kept: nothing will judge it, so it stays
    /// counted as uncovered until a verified checkpoint's range passes `seq0`.
    fn not_kept(&mut self, seq0: u64, octets: usize) {
        self.forgotten_frames += 1;
        self.forgotten_octets += octets;
        self.forgotten_top = self.forgotten_top.max(seq0);
    }

    /// Record the first frame accepted at `seq0`. Returns how many frames were forgotten to make
    /// room (counted `unchecked` by the caller), and whether this one was kept: a frame that
    /// cannot be kept is counted by the caller as unchecked too, and the reason says whether it
    /// was for the node's bytes ([`NotKept::Starved`]).
    pub(crate) fn offer(&mut self, seq0: u64, accepted: Accepted) -> (u64, Result<(), NotKept>) {
        let mut forgotten = 0;
        let absent = self.slots.len() >= SLOTS_MAX
            && self
                .slots
                .last_key_value()
                .is_none_or(|(&top, _)| seq0 > top || !self.slots.contains_key(&seq0));
        let octets = accepted.frame.len();
        if absent {
            // A slot that holds only settled frames (a checkpoint judged them: what is kept is
            // a hash, to know a copy of the frame) has nothing left to protect, so at the **slot
            // bound** it is the first to give way, whatever the sequence of the new frame. Only a
            // table whose every slot waits for a checkpoint refuses a frame far above the rest,
            // or forgets the sender's own frames: a sender that is flooded sends frames spaced by
            // more than the replay window (the messages it replaced took sequences it never
            // framed), and that must not read as a key holder sealing frames far ahead.
            // The **octet bound** (`room`) is not relaxed: a settled slot holds no octets, so
            // giving it up frees none, and the slots that free octets wait for a checkpoint,
            // which a frame far above them must not push out (a key holder could so hide its own
            // frames from the next checkpoint). A far frame at the octet bound is refused
            // (§13.12 item 65).
            if let Some(settled) = self.lowest_settled() {
                self.forget_slot(settled);
            } else if self.far_above(seq0) {
                self.not_kept(seq0, octets);
                return (0, Err(NotKept::Far));
            } else {
                forgotten += self.forget_farthest().unwrap_or(0);
            }
        }
        match self.room(octets, seq0) {
            Ok(more) => forgotten += more,
            Err(why) => {
                self.not_kept(seq0, octets);
                return (forgotten, Err(why));
            }
        }
        self.bytes += octets;
        let entry = Entry {
            state: State::Pending(accepted.frame),
            ingress: accepted.ingress,
            at: accepted.at,
            sequences: accepted.sequences,
            kind: accepted.kind,
            epoch: accepted.epoch,
            rebinds: accepted.rebinds,
        };
        self.slot_mut(seq0).entries.push(entry);
        self.pending.insert(seq0);
        (forgotten, Ok(()))
    }

    /// What the receiver should do with `frame`, which the replay window says it saw at `seq0`.
    pub(crate) fn seen(&mut self, seq0: u64, frame: &Bytes) -> Dup {
        let Some(slot) = self.slots.get_mut(&seq0) else {
            return Dup::Unknown;
        };
        let mut hashed = None;
        for entry in &slot.entries {
            let same = match &entry.state {
                State::Pending(kept) => kept == frame,
                State::Settled { hash, .. } => {
                    *hashed.get_or_insert_with(|| frame_hash(frame)) == *hash
                }
            };
            if same {
                return Dup::Same;
            }
        }
        if slot.attempts >= ATTEMPTS_PER_SEQ {
            return Dup::Same;
        }
        slot.attempts += 1;
        Dup::Different
    }

    /// A frame that opened under the key arrived at `seq0`, which already holds an accepted frame
    /// of other octets. Keeps `second` for the next checkpoint when there is room.
    pub(crate) fn conflict(&mut self, seq0: u64, second: Accepted) -> Conflict {
        let (first, settled_by) = match self
            .slots
            .get(&seq0)
            .and_then(|s| s.entries.first())
            .map(|e| &e.state)
        {
            Some(State::Pending(frame)) => (Some(frame.clone()), None),
            Some(State::Settled { proof, .. }) => (None, Some(proof.clone())),
            None => (None, None),
        };
        if settled_by.is_some() {
            // The frame accepted first was listed by a verified checkpoint: this one is not the
            // sender's, and needs no keeping to be told so.
            return Conflict { first, settled_by };
        }
        let octets = second.frame.len();
        if self.extra < EXTRA_MAX
            && self.slots.contains_key(&seq0)
            && self.room(octets, seq0).is_ok()
        {
            // Making room may have forgotten this very slot (the lowest): then nothing is kept
            // and what was charged is given back.
            match self.slots.get_mut(&seq0) {
                Some(slot) => {
                    slot.entries.push(Entry {
                        state: State::Pending(second.frame),
                        ingress: second.ingress,
                        at: second.at,
                        sequences: second.sequences,
                        kind: second.kind,
                        epoch: second.epoch,
                        rebinds: second.rebinds,
                    });
                    self.bytes += octets;
                    self.extra += 1;
                    self.pending.insert(seq0);
                }
                None => self.share.release(octets),
            }
        }
        Conflict { first, settled_by }
    }

    /// Whether a frame kept at `seq0` still waits for a checkpoint to judge it (its octets are
    /// charged to the share by its slot).
    pub(crate) fn kept_pending(&self, seq0: u64) -> bool {
        self.pending.contains(&seq0)
    }

    /// A frame was accepted at `now`: the clock of silence starts if it was not running.
    pub(crate) fn note_accepted(&mut self, now: Instant) {
        self.pending_since.get_or_insert(now);
    }

    /// The receiver did not read the stream for a while (it waited for room in an `Items`): the
    /// frames waiting for a checkpoint start their wait again at `now`, since the sender's
    /// checkpoints could not reach it meanwhile.
    pub(crate) fn restart_clock(&mut self, now: Instant) {
        if self.pending_since.is_some() {
            self.pending_since = Some(now);
        }
    }

    /// What the age of the oldest frame accepted since the last verified checkpoint asks.
    pub(crate) fn silence(&self, now: Instant) -> Silence {
        // With no frame waiting the clock is stopped, but frames forgotten or not kept still
        // count: only a checkpoint that reaches them clears the tally.
        let waited = self
            .pending_since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
        let (frames, octets) = self.uncovered();
        if waited > UNVERIFIED_MAX
            || frames > UNCOVERED_FRAMES * UNCOVERED_END
            || octets > UNCOVERED_OCTETS * UNCOVERED_END
        {
            Silence::End
        } else if waited > unchecked_max(self.period)
            || frames > UNCOVERED_FRAMES
            || octets > UNCOVERED_OCTETS
        {
            Silence::Hold
        } else {
            Silence::Ok
        }
    }

    /// What was accepted and no verified checkpoint has judged since the clock started, as
    /// `(frames, octets)`: the frames held for a checkpoint and those forgotten for room or not
    /// kept (still unverified: a delivered frame is not made verified by not being remembered).
    pub(crate) fn uncovered(&self) -> (usize, usize) {
        (
            self.pending.len() + self.forgotten_frames,
            self.bytes + self.forgotten_octets,
        )
    }

    /// Whether the session ends for what was accepted with no checkpoint and not for the 3 s
    /// of waiting (which had not passed): the reason of the end says which.
    pub(crate) fn ended_by_count(&self, now: Instant) -> bool {
        let waited = self
            .pending_since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
        let (frames, octets) = self.uncovered();
        waited <= UNVERIFIED_MAX
            && (frames > UNCOVERED_FRAMES * UNCOVERED_END
                || octets > UNCOVERED_OCTETS * UNCOVERED_END)
    }

    /// Judge the frames held by `record`, a checkpoint whose signature verified; `frame` is its
    /// octets (kept as the proof of each frame it settles). Settles the frames it lists with the
    /// hash held, hands back those in its range it does not list, forgets the frames below its
    /// range, and sets the silence clock to the oldest frame still waiting (a frame above its range:
    /// a checkpoint does not make a frame it does not cover look verified).
    pub(crate) fn judge(&mut self, record: &Record, frame: &Bytes) -> Judged {
        let mut judged = Judged::default();
        let range_hi = record.hi;
        #[cfg(test)]
        {
            self.verified_hi = Some(self.verified_hi.map_or(record.hi, |hi| hi.max(record.hi)));
        }
        // The waiting slots are split into the three parts of this checkpoint once (a split of the
        // set walks down the tree once; removing each slot from it, and looking each up in the map
        // again, cost a walk each, the largest part of what a covered frame costs here). What
        // stays waiting is what lies above the range.
        let mut inside = self.pending.split_off(&record.lo);
        let above = inside.split_off(&record.hi);
        let below = std::mem::replace(&mut self.pending, above);
        #[cfg(test)]
        {
            self.visited += below.len();
        }
        // Below the range: no later checkpoint covers it.
        for seq0 in below {
            let Some(slot) = self.slots.get_mut(&seq0) else {
                continue;
            };
            self.extra = self
                .extra
                .saturating_sub(slot.entries.len().saturating_sub(1));
            let (pending, settled): (Vec<Entry>, Vec<Entry>) = std::mem::take(&mut slot.entries)
                .into_iter()
                .partition(|e| matches!(e.state, State::Pending(_)));
            slot.entries = settled;
            if slot.entries.is_empty() {
                self.remove_slot(seq0);
            } else {
                self.extra += slot.entries.len() - 1;
            }
            judged.uncoverable += self.forget(pending);
        }
        // Inside it, in order of sequence: one walk over the slots from the first waiting one to
        // the last (none when nothing inside waits), which meets the waiting ones in the same
        // order as `inside` lists them; settled slots outside that span are never visited, those
        // between are passed over. A slot left with no entry is removed after the walk (it holds
        // the map).
        let mut released = 0usize;
        let mut emptied: Vec<u64> = Vec::new();
        #[cfg(test)]
        let mut walked = 0usize;
        {
            let Verify { slots, extra, .. } = self;
            let mut waiting = inside.iter().peekable();
            let span = inside.first().zip(inside.last());
            let walk = span
                .map(|(&first, &last)| slots.range_mut(first..=last))
                .into_iter()
                .flatten();
            for (&seq0, slot) in walk {
                #[cfg(test)]
                {
                    walked += 1;
                }
                while waiting.next_if(|&&s| s < seq0).is_some() {}
                if waiting.next_if_eq(&&seq0).is_none() {
                    continue;
                }
                *extra = extra.saturating_sub(slot.entries.len().saturating_sub(1));
                // `index` counts the entries as they were accepted: the first is the one delivered.
                let (mut at, mut index) = (0, 0);
                while at < slot.entries.len() {
                    let State::Pending(octets) = &slot.entries[at].state else {
                        at += 1;
                        index += 1;
                        continue;
                    };
                    released += octets.len();
                    let hash = frame_hash(octets);
                    if record.listed(seq0).any(|listed| *listed == hash) {
                        if index == 0 {
                            judged.settled.push(seq0);
                        }
                        slot.entries[at].state = State::Settled {
                            hash,
                            proof: frame.clone(),
                        };
                        at += 1;
                    } else {
                        let entry = slot.entries.remove(at);
                        if let State::Pending(octets) = entry.state {
                            judged.mismatches.push(Mismatch {
                                seq0,
                                first: index == 0,
                                accepted: Accepted {
                                    frame: octets,
                                    ingress: entry.ingress,
                                    at: entry.at,
                                    sequences: entry.sequences,
                                    kind: entry.kind,
                                    epoch: entry.epoch,
                                    rebinds: entry.rebinds,
                                },
                            });
                        }
                    }
                    index += 1;
                }
                if slot.entries.is_empty() {
                    emptied.push(seq0);
                } else {
                    *extra += slot.entries.len() - 1;
                }
            }
        }
        #[cfg(test)]
        {
            self.visited += walked;
        }
        for seq0 in emptied {
            self.remove_slot(seq0);
        }
        // Every frame judged left the slots: settled ones keep a hash, mismatches went to the
        // caller.
        self.bytes -= released.min(self.bytes);
        self.share.release(released);
        // The frames above the range are still unjudged: the clock runs from the oldest of them.
        self.pending_since = self
            .pending
            .range(range_hi..)
            .filter_map(|seq0| self.slots.get(seq0))
            .flat_map(|slot| slot.entries.iter())
            .filter(|e| matches!(e.state, State::Pending(_)))
            .map(|e| e.at)
            .min();
        // What was forgotten or not kept below this range is dealt with: nothing is left to judge
        // it. A checkpoint that does not reach it (a genuine one sealed again by a holder) clears
        // nothing, whether or not any frame is still kept.
        if range_hi > self.forgotten_top {
            self.forgotten_frames = 0;
            self.forgotten_octets = 0;
            self.forgotten_top = 0;
        }
        judged
    }

    /// Give back everything held (the channel ended).
    pub(crate) fn release_all(&mut self) {
        self.share.release(self.bytes);
        self.bytes = 0;
        self.extra = 0;
        self.slots.clear();
        self.starts.clear();
        self.pending.clear();
    }
}

impl Drop for Verify {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use ndn_foundation_types::Name;
    use ndn_security::Ed25519Signer;

    use super::*;
    use crate::chan::checkpoint;

    fn at(ms: u64) -> Instant {
        thread_local! {
            static ZERO: Instant = Instant::now();
        }
        ZERO.with(|zero| *zero + Duration::from_millis(ms))
    }

    /// A frame whose octets are `len` long and differ for every `tag`.
    fn frame(tag: u64, len: usize) -> Bytes {
        let mut octets = vec![0xA5u8; len.max(8)];
        octets[..8].copy_from_slice(&tag.to_be_bytes());
        Bytes::from(octets)
    }

    fn accepted(frame: &Bytes, ingress: u64, ms: u64) -> Accepted {
        Accepted {
            frame: frame.clone(),
            ingress,
            at: at(ms),
            sequences: 1,
            kind: SideKind::Data,
            epoch: 1,
            rebinds: false,
        }
    }

    fn verify(budget: &Arc<Budget>) -> Verify {
        Verify::new(Duration::from_millis(20), budget.share())
    }

    /// A checkpoint record over `[lo, hi)` listing `frames` (each at its `seq0`), signed.
    fn record(lo: u64, hi: u64, frames: &[(u64, &Bytes)]) -> Record {
        let signer =
            Ed25519Signer::from_seed(&[7; 32], "/bob/phone/KEY/1".parse::<Name>().unwrap());
        let entries: Vec<(u64, [u8; HASH_LEN])> = frames
            .iter()
            .map(|(seq0, frame)| (*seq0, frame_hash(frame)))
            .collect();
        let octets = checkpoint::sign(&signer, 1, 1, lo, hi, &entries).unwrap();
        Record::decode(&octets).unwrap()
    }

    /// The frames a channel holds are bounded at 4,096 (the replay window's size): the lowest
    /// sequence is forgotten and counted, and a frame at a forgotten sequence is no longer
    /// known (the replay window drops it as a copy).
    #[test]
    fn a_channel_keeps_4096_slots_and_forgets_and_counts_the_lowest() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let mut forgotten = 0;
        for seq0 in 0..(4_096u64 + 3) {
            let f = frame(seq0, 64);
            let (forgot, kept) = v.offer(seq0, accepted(&f, 1, 0));
            assert!(kept.is_ok());
            forgotten += forgot;
        }
        assert_eq!(forgotten, 3, "three frames over the bound");
        assert_eq!(SLOTS_MAX, 4_096);
        assert_eq!(v.slots(), 4_096);
        assert_eq!(v.bytes(), 4_096 * 64);
        assert_eq!(
            budget.used(),
            v.bytes(),
            "the node's budget is charged what the channel holds"
        );
        assert_eq!(
            v.seen(0, &frame(0, 64)),
            Dup::Unknown,
            "the lowest was forgotten"
        );
        assert_eq!(v.seen(2, &frame(2, 64)), Dup::Unknown);
        assert_eq!(
            v.seen(3, &frame(3, 64)),
            Dup::Same,
            "the next lowest is still held"
        );
    }

    /// A channel keeps at most 4 MiB of frame octets: the oldest sequences go, counted.
    #[test]
    fn a_channel_keeps_4_mib_of_frames_and_forgets_the_oldest_counted() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let each = 100 * 1024;
        assert_eq!(CHANNEL_BYTES, 4 * 1024 * 1024);
        let fits = 4 * 1024 * 1024 / each;
        assert_eq!(fits, 40);
        let mut forgotten = 0;
        for seq0 in 0..45u64 {
            let (forgot, kept) = v.offer(seq0, accepted(&frame(seq0, each), 1, 0));
            assert!(kept.is_ok());
            forgotten += forgot;
        }
        assert_eq!(forgotten, 5);
        assert_eq!(v.slots(), fits);
        assert!(v.bytes() <= 4 * 1024 * 1024);
        assert_eq!(v.bytes(), fits * each);
        assert_eq!(budget.used(), v.bytes());
        assert_eq!(
            v.seen(4, &frame(4, each)),
            Dup::Unknown,
            "sequences 0..5 were forgotten"
        );
        assert_eq!(v.seen(5, &frame(5, each)), Dup::Same);
        // A frame that alone is over the channel's bound cannot be kept at all.
        let big = frame(99, 4 * 1024 * 1024 + 1);
        let (_, kept) = v.offer(99, accepted(&big, 1, 0));
        assert_eq!(kept, Err(NotKept::TooBig), "over 4 MiB on its own");
    }

    /// All the channels of a node keep at most 16 MiB of frame octets between them, one budget
    /// divided fairly (security review M7): channels that hold more than an equal part give the
    /// excess back, so a channel that came late is not starved by those that came first, and
    /// what a channel gives back is another's room.
    #[test]
    fn a_node_keeps_16_mib_across_its_channels_and_each_has_an_equal_part() {
        let budget = Arc::new(Budget::default());
        let mib = 1024 * 1024;
        let mut early: Vec<Verify> = (0..4).map(|_| verify(&budget)).collect();
        for v in &mut early {
            for seq0 in 0..4u64 {
                assert!(v.offer(seq0, accepted(&frame(seq0, mib), 1, 0)).1.is_ok());
            }
            assert_eq!(v.bytes(), 4 * mib);
        }
        assert_eq!(budget.used(), 16 * mib);
        assert_eq!(NODE_BYTES, 16 * 1024 * 1024);

        // A fifth channel finds the node's bytes taken, and says so: nothing of its own to give.
        let mut fifth = verify(&budget);
        let (forgot, kept) = fifth.offer(0, accepted(&frame(0, mib / 2), 1, 0));
        assert_eq!((forgot, kept), (0, Err(NotKept::Starved)));
        assert_eq!(fifth.slots(), 0);
        assert_eq!(budget.used(), 16 * mib, "a refused frame is not charged");

        // Each channel is now over its fifth of the node (3.2 MiB): it gives the excess back.
        for v in &mut early {
            assert_eq!(v.shed(), 1, "one frame of the four went");
            assert_eq!(v.bytes(), 3 * mib);
        }
        assert_eq!(budget.used(), 12 * mib);

        // The late channel now keeps its part, and no more than that.
        for seq0 in 0..3u64 {
            assert!(
                fifth
                    .offer(seq0, accepted(&frame(seq0, mib), 1, 0))
                    .1
                    .is_ok()
            );
        }
        let (forgot, kept) = fifth.offer(3, accepted(&frame(3, mib), 1, 0));
        assert!(kept.is_ok());
        assert_eq!(
            forgot, 1,
            "its own oldest went: a fifth of 16 MiB is 3.2 MiB"
        );
        assert_eq!(fifth.bytes(), 3 * mib);
        assert!(budget.used() <= NODE_BYTES);

        // A channel that ends gives its octets back for the others.
        drop(early.pop());
        assert_eq!(budget.used(), 12 * mib);
    }

    /// A frame far above everything a channel holds is no way to push the sender's frames out
    /// (security review M7): when the channel is full it is refused, and when it was held already
    /// it is the first to go.
    #[test]
    fn a_frame_far_above_the_rest_never_pushes_out_the_senders_frames() {
        let budget = Arc::new(Budget::default());
        let each = 100 * 1024;
        let mut v = verify(&budget);
        for seq0 in 0..40u64 {
            assert!(v.offer(seq0, accepted(&frame(seq0, each), 1, 0)).1.is_ok());
        }
        // Full at 40 frames: one a holder sealed far ahead is refused, and nothing was forgotten.
        let far = 1u64 << 20;
        let (forgot, kept) = v.offer(far, accepted(&frame(far, each), 9, 0));
        assert_eq!((forgot, kept), (0, Err(NotKept::Far)));
        assert_eq!(
            v.seen(0, &frame(0, each)),
            Dup::Same,
            "the oldest is still held"
        );

        // Held while there was room, it is the first forgotten when the sender's frames need it.
        let mut v = verify(&budget);
        for seq0 in 0..30u64 {
            assert!(v.offer(seq0, accepted(&frame(seq0, each), 1, 0)).1.is_ok());
        }
        assert!(v.offer(far, accepted(&frame(far, each), 9, 0)).1.is_ok());
        let mut forgotten = 0;
        for seq0 in 30..41u64 {
            let (forgot, kept) = v.offer(seq0, accepted(&frame(seq0, each), 1, 0));
            assert!(kept.is_ok(), "seq {seq0}");
            forgotten += forgot;
        }
        assert_eq!(forgotten, 2, "the far frame, then (still full) the oldest");
        assert_eq!(
            v.seen(far, &frame(far, each)),
            Dup::Unknown,
            "the far frame went first"
        );
        assert_eq!(v.seen(0, &frame(0, each)), Dup::Unknown);
        assert_eq!(v.seen(1, &frame(1, each)), Dup::Same);
    }

    /// A `Latest` sender that is flooded replaces most of its messages before they are framed, so
    /// the frames it sends are spaced by far more than the replay window in sequence, and pauses
    /// (a datagram gate waiting for a checkpoint) widen the gap further. A channel whose 4,096
    /// slots all hold **settled** frames has nothing to protect in them: the next frame is kept
    /// at the cost of the lowest settled slot, however far it is above them. It is not refused as
    /// a frame a holder sealed far ahead (which the test above covers for a table whose frames
    /// still wait for a checkpoint), and nothing waiting is forgotten for it.
    #[test]
    fn a_gap_wider_than_the_window_after_settled_frames_keeps_the_senders_frames() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let spacing = 7u64;
        let frames: Vec<(u64, Bytes)> = (0..SLOTS_MAX as u64)
            .map(|i| (i * spacing, frame(i, 64)))
            .collect();
        for (seq0, f) in &frames {
            assert!(v.offer(*seq0, accepted(f, 1, 0)).1.is_ok());
        }
        let top = frames.last().unwrap().0;
        let listed: Vec<(u64, &Bytes)> = frames.iter().map(|(s, f)| (*s, f)).collect();
        v.judge(&record(0, top + 1, &listed), &frame(9_999, 64));
        assert_eq!(
            v.slots(),
            SLOTS_MAX,
            "the settled frames stay, to know a copy"
        );
        assert_eq!(v.uncovered(), (0, 0));

        // The sender's next frames come after a gap of three windows.
        let mut next = top + 3 * REPLAY_WINDOW;
        for i in 0..600u64 {
            let f = frame(100_000 + i, 64);
            let (forgot, kept) = v.offer(next, accepted(&f, 1, 1));
            assert_eq!((forgot, kept), (0, Ok(())), "frame {i} at {next}");
            next += spacing;
        }
        assert_eq!(
            v.uncovered(),
            (600, 600 * 64),
            "all 600 wait for a checkpoint and none was forgotten or refused"
        );
        assert_eq!(v.slots(), SLOTS_MAX);
    }

    /// The lowest slot with no frame waiting for a checkpoint is what a scan of every slot finds,
    /// on a table where settled and waiting slots are mixed: late frames (below, between and above
    /// the settled ones) wait for a checkpoint that may never reach them. Each settled slot is
    /// given up in turn, lowest first, and the waiting slots stay.
    #[test]
    fn the_lowest_settled_slot_is_what_a_scan_of_the_slots_finds() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let scan = |v: &Verify| {
            v.slots
                .iter()
                .find(|(_, slot)| {
                    slot.entries
                        .iter()
                        .all(|e| matches!(e.state, State::Settled { .. }))
                })
                .map(|(seq0, _)| *seq0)
        };
        assert_eq!(v.lowest_settled(), None, "an empty table");
        // Even sequences 100 to 198, settled by one checkpoint.
        let settled: Vec<(u64, Bytes)> = (100..200u64)
            .step_by(2)
            .map(|s| (s, frame(s, 64)))
            .collect();
        for (seq0, f) in &settled {
            assert!(v.offer(*seq0, accepted(f, 1, 0)).1.is_ok());
        }
        assert_eq!(v.lowest_settled(), None, "all of them wait");
        let listed: Vec<(u64, &Bytes)> = settled.iter().map(|(s, f)| (*s, f)).collect();
        v.judge(&record(100, 200, &listed), &frame(9_999, 64));
        assert_eq!((v.lowest_settled(), scan(&v)), (Some(100), Some(100)));
        // Late frames that wait: below the lowest, between settled ones, above the highest.
        for seq0 in [10u64, 11, 50, 101, 111, 151, 197, 201, 205] {
            assert!(
                v.offer(seq0, accepted(&frame(seq0, 64), 1, 0)).1.is_ok(),
                "{seq0}"
            );
        }
        assert_eq!(v.pending.len(), 9);
        let mut order = Vec::new();
        while let Some(low) = v.lowest_settled() {
            assert_eq!(Some(low), scan(&v), "after {} given up", order.len());
            order.push(low);
            v.forget_slot(low);
        }
        assert_eq!(scan(&v), None);
        assert_eq!(
            order,
            (100..200u64).step_by(2).collect::<Vec<_>>(),
            "the settled slots go lowest first"
        );
        assert_eq!(
            v.pending.len(),
            v.slots.len(),
            "what is left all waits: nothing waiting was given up"
        );
        assert_eq!(v.pending.len(), 9);
    }

    /// A table of 4,096 slots that all wait for a checkpoint has nothing to give up but the
    /// sender's own frames: a frame far above them (more than the replay window) is refused and
    /// forgets nothing, as a frame a key holder sealed far ahead must be; one inside the window is
    /// kept at the cost of the oldest.
    #[test]
    fn a_table_of_4096_waiting_slots_refuses_a_frame_far_above_and_forgets_nothing() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        for seq0 in 0..SLOTS_MAX as u64 {
            assert!(v.offer(seq0, accepted(&frame(seq0, 64), 1, 0)).1.is_ok());
        }
        assert_eq!((v.slots(), v.pending.len()), (SLOTS_MAX, SLOTS_MAX));
        let far = SLOTS_MAX as u64 + REPLAY_WINDOW + 10;
        let (forgot, kept) = v.offer(far, accepted(&frame(far, 64), 9, 0));
        assert_eq!((forgot, kept), (0, Err(NotKept::Far)));
        assert_eq!((v.slots(), v.pending.len()), (SLOTS_MAX, SLOTS_MAX));
        assert_eq!(
            v.seen(0, &frame(0, 64)),
            Dup::Same,
            "the oldest is still held"
        );
        let near = SLOTS_MAX as u64 + 5;
        let (forgot, kept) = v.offer(near, accepted(&frame(near, 64), 1, 0));
        assert_eq!(
            (forgot, kept),
            (1, Ok(())),
            "inside the window: the oldest goes"
        );
        assert_eq!(v.seen(0, &frame(0, 64)), Dup::Unknown);
        assert_eq!(v.seen(1, &frame(1, 64)), Dup::Same);
    }

    /// Across the end of the settled slots: 4,096 settled slots, then 5,000 frames offered one
    /// after the other (spaced by more than the window). The first 4,096 each take the lowest
    /// settled slot (nothing waiting is forgotten, nothing is refused, everything offered waits);
    /// after that the table is all waiting and each takes the oldest waiting slot, counted.
    #[test]
    fn offers_across_the_end_of_the_settled_slots_never_forget_a_waiting_frame_before_it() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let first: Vec<Bytes> = (0..SLOTS_MAX as u64).map(|s| frame(s, 64)).collect();
        for (seq0, f) in first.iter().enumerate() {
            assert!(v.offer(seq0 as u64, accepted(f, 1, 0)).1.is_ok());
        }
        let listed: Vec<(u64, &Bytes)> = first
            .iter()
            .enumerate()
            .map(|(s, f)| (s as u64, f))
            .collect();
        v.judge(&record(0, SLOTS_MAX as u64, &listed), &frame(9_999, 64));
        assert_eq!((v.slots(), v.pending.len()), (SLOTS_MAX, 0));
        // The first 4,096 are spaced by three windows (a flooded sender); the rest follow close,
        // as a sender does once its queue empties.
        let spacing = 3 * REPLAY_WINDOW;
        let last_far = SLOTS_MAX as u64 + (SLOTS_MAX as u64 - 1) * spacing;
        let mut waiting: Vec<(u64, Bytes)> = Vec::new();
        for i in 0..5_000u64 {
            let seq0 = if i < SLOTS_MAX as u64 {
                SLOTS_MAX as u64 + i * spacing
            } else {
                last_far + 10 * (i - SLOTS_MAX as u64 + 1)
            };
            let f = frame(100_000 + i, 64);
            let (forgot, kept) = v.offer(seq0, accepted(&f, 1, 1));
            waiting.push((seq0, f));
            if i < SLOTS_MAX as u64 {
                assert_eq!((forgot, kept), (0, Ok(())), "frame {i}");
                assert_eq!(
                    v.pending.len(),
                    (i + 1) as usize,
                    "none waiting was given up"
                );
                assert_eq!(v.uncovered(), ((i + 1) as usize, (i + 1) as usize * 64));
                assert_eq!(
                    v.seen(i, &first[i as usize]),
                    Dup::Unknown,
                    "the lowest settled slot went"
                );
            } else {
                assert_eq!(
                    (forgot, kept),
                    (1, Ok(())),
                    "frame {i}: one waiting slot goes"
                );
                assert_eq!(v.pending.len(), SLOTS_MAX);
            }
        }
        // The first frames of the far-spaced phase are runs of their own, below the run the
        // later ones joined, and are still held.
        for (seq0, f) in &waiting[..100] {
            assert_eq!(v.seen(*seq0, f), Dup::Same);
        }
        assert_eq!(v.slots(), SLOTS_MAX);
    }

    /// The octet bound is not relaxed by settled slots: a settled slot holds no octets, so giving
    /// it up frees none, and the slots that do free octets wait for a checkpoint, which a frame far
    /// above them must not push out (a key holder could so hide its own frames from the next
    /// checkpoint). A far frame at the octet bound is refused whatever else the table holds, and
    /// the waiting frames stay (§13.12 item 65).
    #[test]
    fn at_the_octet_bound_a_far_frame_is_refused_even_when_the_table_holds_settled_slots() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let small: Vec<(u64, Bytes)> = (0..30u64).map(|s| (s, frame(s, 64))).collect();
        for (seq0, f) in &small {
            assert!(v.offer(*seq0, accepted(f, 1, 0)).1.is_ok());
        }
        let listed: Vec<(u64, &Bytes)> = small.iter().map(|(s, f)| (*s, f)).collect();
        v.judge(&record(0, 30, &listed), &frame(9_999, 64));
        let each = 100 * 1024;
        for seq0 in 100..140u64 {
            assert!(v.offer(seq0, accepted(&frame(seq0, each), 1, 0)).1.is_ok());
        }
        let far = 139 + REPLAY_WINDOW + 5;
        let (forgot, kept) = v.offer(far, accepted(&frame(far, each), 9, 0));
        assert_eq!((forgot, kept), (0, Err(NotKept::Far)));
        assert_eq!(
            v.seen(100, &frame(100, each)),
            Dup::Same,
            "the oldest waiting stays"
        );
        assert_eq!(v.seen(5, &small[5].1), Dup::Same, "and the settled slots");
    }

    /// A frame at a sequence already accepted costs a comparison; one that differs gets an AEAD
    /// attempt, at most 3 for each sequence, and then is a copy too: garbage at one sequence
    /// cannot cost more than three attempts.
    #[test]
    fn at_most_three_aead_attempts_are_made_for_one_sequence() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let first = frame(1, 100);
        assert!(v.offer(10, accepted(&first, 1, 0)).1.is_ok());
        assert_eq!(v.seen(10, &first), Dup::Same, "the same octets are a copy");
        for n in 0..3u8 {
            assert_eq!(
                v.seen(10, &frame(100 + u64::from(n), 100)),
                Dup::Different,
                "attempt {n}"
            );
        }
        assert_eq!(
            v.seen(10, &frame(200, 100)),
            Dup::Same,
            "the fourth is not opened"
        );
        assert_eq!(v.seen(10, &frame(201, 100)), Dup::Same);
        assert_eq!(v.seen(10, &first), Dup::Same);
        // Another sequence has its own three.
        assert!(v.offer(11, accepted(&frame(2, 100), 1, 0)).1.is_ok());
        assert_eq!(v.seen(11, &frame(300, 100)), Dup::Different);
        // A sequence nothing is held for was forgotten.
        assert_eq!(v.seen(12, &frame(3, 100)), Dup::Unknown);
        assert_eq!(ATTEMPTS_PER_SEQ, 3);
    }

    /// A second authentic frame at a sequence is kept for the next checkpoint, at most 64 a
    /// channel; the checkpoint then says which of the two is the sender's.
    #[test]
    fn second_frames_are_kept_up_to_64_and_the_checkpoint_says_which_is_the_senders() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let genuine = frame(1, 100);
        assert!(v.offer(10, accepted(&genuine, 1, 0)).1.is_ok());
        assert_eq!(EXTRA_MAX, 64);
        for n in 0..70u64 {
            let second = frame(1_000 + n, 100);
            let conflict = v.conflict(10, accepted(&second, 9, 0));
            assert_eq!(conflict.first.as_ref(), Some(&genuine));
            assert!(
                conflict.settled_by.is_none(),
                "nothing vouched for the first yet"
            );
        }
        assert_eq!(
            v.bytes(),
            65 * 100,
            "the 65th second frame and later are not kept"
        );
        let proof = Bytes::from_static(b"checkpoint");
        let judged = v.judge(&record(10, 11, &[(10, &genuine)]), &proof);
        assert_eq!(judged.settled, [10]);
        assert_eq!(
            judged.mismatches.len(),
            64,
            "every kept second frame is a mismatch"
        );
        assert!(
            judged
                .mismatches
                .iter()
                .all(|m| !m.first && m.accepted.ingress == 9)
        );
        assert_eq!(v.bytes(), 0);
        assert_eq!(budget.used(), 0);
        // The settled frame is only a hash now; a second frame meets the checkpoint that listed
        // the first, and needs no keeping to be told so.
        let late = v.conflict(10, accepted(&frame(5_000, 100), 9, 0));
        assert_eq!(late.settled_by.as_deref(), Some(&b"checkpoint"[..]));
        assert_eq!(v.bytes(), 0);
    }

    /// What a verified checkpoint does to the frames held: it settles what it lists with the same
    /// hash, hands back what it does not list or lists with another hash, ignores a frame it lists
    /// that was not received (loss is not forgery), leaves a frame above its range for the next,
    /// and forgets, counted, a frame below its range that no checkpoint will cover.
    #[test]
    fn a_verified_checkpoint_settles_exposes_ignores_and_forgets() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let f: Vec<Bytes> = (0..8).map(|i| frame(i, 100)).collect();
        for (seq0, bytes) in f.iter().enumerate() {
            assert!(v.offer(seq0 as u64, accepted(bytes, 4, 0)).1.is_ok());
        }
        // Below the range [2, 6): 0 and 1. Inside: 2 listed, 3 not listed, 4 listed with another
        // hash, 5 listed. Above: 6 and 7.
        let other = frame(404, 100);
        let first = record(2, 6, &[(2, &f[2]), (4, &other), (5, &f[5])]);
        let proof = Bytes::from_static(b"the checkpoint frame");
        let judged = v.judge(&first, &proof);
        assert_eq!(judged.settled, [2, 5]);
        let mut mismatched: Vec<u64> = judged.mismatches.iter().map(|m| m.seq0).collect();
        mismatched.sort_unstable();
        assert_eq!(mismatched, [3, 4], "unlisted, and listed with another hash");
        assert!(
            judged
                .mismatches
                .iter()
                .all(|m| m.first && m.accepted.ingress == 4)
        );
        assert_eq!(judged.uncoverable, 2, "0 and 1 are below the range");
        // Settled frames are hashes now: the octets held are the two above the range.
        assert_eq!(v.bytes(), 2 * 100);
        assert_eq!(budget.used(), 2 * 100);
        assert_eq!(
            v.seen(2, &f[2]),
            Dup::Same,
            "a settled frame is a copy by its hash"
        );
        assert_eq!(v.seen(6, &f[6]), Dup::Same);
        assert_eq!(v.seen(0, &f[0]), Dup::Unknown);
        assert_eq!(
            v.seen(3, &f[3]),
            Dup::Unknown,
            "a mismatch left the slots for the caller"
        );
        assert_eq!(v.verified_hi(), Some(6));

        // A checkpoint that lists a frame this receiver does not hold (8 never came) settles what
        // it holds and objects to nothing: loss is not forgery.
        let f8 = frame(8, 100);
        let next = record(6, 9, &[(6, &f[6]), (7, &f[7]), (8, &f8)]);
        let judged = v.judge(&next, &proof);
        assert_eq!(judged.settled, [6, 7]);
        assert!(judged.mismatches.is_empty(), "loss is not forgery");
        assert_eq!(judged.uncoverable, 0);
        assert_eq!(v.bytes(), 0);
    }

    /// A frame at a sequence at or above the range's end is not yet covered: neither settled nor
    /// a mismatch.
    #[test]
    fn a_lone_frame_above_the_range_is_neither_settled_nor_a_mismatch() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let below = frame(1, 80);
        let above = frame(2, 80);
        assert!(v.offer(3, accepted(&below, 1, 0)).1.is_ok());
        assert!(v.offer(4, accepted(&above, 1, 0)).1.is_ok());
        let judged = v.judge(&record(0, 4, &[(3, &below)]), &Bytes::new());
        assert_eq!(judged.settled, [3]);
        assert!(judged.mismatches.is_empty());
        assert_eq!(
            v.bytes(),
            80,
            "the frame above waits for its own checkpoint"
        );
    }

    /// The silence clock: a frame accepted and not yet judged is `Ok` to `max(4 x period, 100 ms)`,
    /// holds what follows past it, and ends the session past 3 s.
    #[test]
    fn silence_holds_past_the_unchecked_maximum_and_ends_past_three_seconds() {
        assert_eq!(
            unchecked_max(Duration::from_millis(20)),
            Duration::from_millis(100)
        );
        assert_eq!(
            unchecked_max(Duration::from_millis(1)),
            Duration::from_millis(100)
        );
        assert_eq!(
            unchecked_max(Duration::from_millis(60)),
            Duration::from_millis(240)
        );
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        assert_eq!(
            v.silence(at(10_000)),
            Silence::Ok,
            "nothing accepted: nothing waits"
        );
        v.note_accepted(at(0));
        v.note_accepted(at(90));
        assert_eq!(
            v.silence(at(100)),
            Silence::Ok,
            "exactly the maximum is not past it"
        );
        assert_eq!(
            v.silence(at(101)),
            Silence::Hold,
            "the oldest frame counts, not the newest"
        );
        assert_eq!(v.silence(at(3_000)), Silence::Hold);
        assert_eq!(v.silence(at(3_001)), Silence::End);
        let f = frame(1, 50);
        assert!(v.offer(1, accepted(&f, 1, 0)).1.is_ok());
        v.judge(&record(0, 2, &[(1, &f)]), &Bytes::new());
        assert_eq!(
            v.silence(at(9_000)),
            Silence::Ok,
            "a verified checkpoint judged everything held"
        );
    }

    /// A verified checkpoint that covers only the older frames does not restart the clock of the
    /// frames above its range: they have still waited since they were accepted, so a link that
    /// lets one checkpoint through and drops the rest cannot keep them flowing.
    #[test]
    fn a_checkpoint_below_a_frame_does_not_restart_that_frames_silence_clock() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let old = frame(1, 50);
        let newer = frame(2, 50);
        v.note_accepted(at(0));
        assert!(v.offer(1, accepted(&old, 1, 0)).1.is_ok());
        v.note_accepted(at(10));
        assert!(v.offer(5, accepted(&newer, 1, 10)).1.is_ok());
        v.judge(&record(0, 3, &[(1, &old)]), &Bytes::new());
        assert_eq!(
            v.silence(at(3_000)),
            Silence::Hold,
            "the newer frame was accepted at 10 ms"
        );
        assert_eq!(
            v.silence(at(3_011)),
            Silence::End,
            "3 s after it was accepted, not after the checkpoint"
        );
        // A checkpoint that reaches it settles it and the clock stops.
        v.judge(&record(3, 6, &[(5, &newer)]), &Bytes::new());
        assert_eq!(v.silence(at(9_000)), Silence::Ok);
    }

    /// What is accepted with no verified checkpoint is bounded whatever the time (security review
    /// M1): past the ring's 4 MiB or 4,096 frames the receiver holds, and past twice that it
    /// ends. The clock stands still here (`at(0)` throughout), and frames forgotten for room
    /// count as much as those kept: a delivered frame is not made verified by being forgotten.
    #[test]
    fn what_is_accepted_with_no_checkpoint_holds_past_the_ring_and_ends_past_twice_it() {
        let mib = 1 << 20;
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let mut states = Vec::new();
        for seq0 in 0..9u64 {
            let f = frame(seq0, mib);
            v.note_accepted(at(0));
            let _ = v.offer(seq0, accepted(&f, 1, 0));
            states.push(v.silence(at(0)));
        }
        // 4 MiB are not past the bound; the fifth frame is; 8 MiB are not past twice it, the ninth
        // is. Only 4 MiB of them are kept as slots: the rest were forgotten and still count.
        assert_eq!(
            states,
            [
                Silence::Ok,
                Silence::Ok,
                Silence::Ok,
                Silence::Ok,
                Silence::Hold,
                Silence::Hold,
                Silence::Hold,
                Silence::Hold,
                Silence::End
            ]
        );
        assert!(v.bytes() <= CHANNEL_BYTES);
        assert!(v.ended_by_count(at(0)), "the count ended it, not the time");
        assert_eq!(v.uncovered(), (9, 9 * mib));

        // Frames, not octets: 4,097 small frames hold, 8,193 end.
        let mut v = verify(&budget);
        let mut first = (None, None);
        for seq0 in 0..8_194u64 {
            let f = frame(seq0, 16);
            v.note_accepted(at(0));
            let _ = v.offer(seq0, accepted(&f, 1, 0));
            match v.silence(at(0)) {
                Silence::Hold if first.0.is_none() => first.0 = Some(seq0 + 1),
                Silence::End if first.1.is_none() => first.1 = Some(seq0 + 1),
                _ => {}
            }
        }
        assert_eq!(first, (Some(4_097), Some(8_193)));
    }

    /// What was forgotten stays uncovered until a verified checkpoint's range passes it: a
    /// genuine checkpoint a holder seals again (an old range) clears nothing, one that reaches
    /// the frames does, and the clock stops with them.
    #[test]
    fn forgotten_frames_stay_uncovered_until_a_checkpoint_reaches_them() {
        let mib = 1 << 20;
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        for seq0 in 10..16u64 {
            let f = frame(seq0, mib);
            v.note_accepted(at(0));
            let _ = v.offer(seq0, accepted(&f, 1, 0));
        }
        assert_eq!(v.silence(at(0)), Silence::Hold);
        // An old checkpoint, sealed again: it covers none of them.
        v.judge(&record(0, 5, &[]), &Bytes::new());
        assert_eq!(
            v.silence(at(0)),
            Silence::Hold,
            "an old range clears nothing"
        );
        assert_eq!(v.uncovered().1, 6 * mib);
        // One that reaches them all, listing what is kept: nothing is left uncovered.
        let kept: Vec<(u64, Bytes)> = (10..16u64)
            .filter(|seq0| v.slots.contains_key(seq0))
            .map(|seq0| (seq0, frame(seq0, mib)))
            .collect();
        let listed: Vec<(u64, &Bytes)> = kept.iter().map(|(s, f)| (*s, f)).collect();
        v.judge(&record(0, 100, &listed), &Bytes::new());
        assert_eq!(v.silence(at(0)), Silence::Ok);
        assert_eq!(v.uncovered(), (0, 0));
    }

    /// The same when **no** frame was kept (each over what a channel may hold, `TooBig`): there is
    /// no slot, so the clock stops at the first verified checkpoint, and an old range, sealed again
    /// by a holder, still clears nothing: the tally of frames nothing will judge stays, and with
    /// it the hold, until a checkpoint reaches them (security review L-a).
    #[test]
    fn frames_not_kept_stay_uncovered_after_an_old_checkpoint_that_leaves_no_slot() {
        let mib = 1 << 20;
        let big = 4 * mib + 1;
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let f = frame(10, big);
        v.note_accepted(at(0));
        assert_eq!(v.offer(10, accepted(&f, 1, 0)).1, Err(NotKept::TooBig));
        assert_eq!(v.slots(), 0, "nothing was kept");
        assert_eq!(
            v.silence(at(0)),
            Silence::Hold,
            "4 MiB and an octet with no checkpoint"
        );
        // An old checkpoint, sealed again: it covers none of them and leaves no slot pending.
        v.judge(&record(0, 5, &[]), &Bytes::new());
        assert_eq!(v.uncovered(), (1, big), "an old range clears nothing");
        assert_eq!(
            v.silence(at(0)),
            Silence::Hold,
            "an old range does not lift the hold"
        );
        // The tally keeps counting what comes next.
        let f = frame(11, big);
        v.note_accepted(at(0));
        let _ = v.offer(11, accepted(&f, 1, 0));
        v.judge(&record(0, 5, &[]), &Bytes::new());
        assert_eq!(v.uncovered(), (2, 2 * big));
        assert_eq!(v.silence(at(0)), Silence::End, "past twice the bound");
        // One that reaches them clears the tally.
        v.judge(&record(0, 100, &[]), &Bytes::new());
        assert_eq!(v.uncovered(), (0, 0));
        assert_eq!(v.silence(at(0)), Silence::Ok);
    }

    /// A channel verifies a burst of checkpoints and then about two a period, whatever is sent
    /// (security review M1): a holder of the key that seals a genuine checkpoint again at fresh
    /// sequences cannot make the node pay a signature check for each.
    #[test]
    fn a_channel_bucket_lets_a_burst_then_two_a_period_through() {
        let mut bucket = Bucket::for_period(Duration::from_millis(20));
        let burst = (0..1_000).filter(|_| bucket.take(at(0))).count();
        assert_eq!(burst, CHECKPOINT_BURST as usize, "the burst, no more");
        // Two a period at 20 ms is 100 a second: 100 ms later, ten.
        let after = (0..1_000).filter(|_| bucket.take(at(100))).count();
        assert_eq!(after, 10);
        // Never more than the burst, however long it was idle.
        let idle = (0..1_000).filter(|_| bucket.take(at(600_000))).count();
        assert_eq!(idle, CHECKPOINT_BURST as usize);
    }

    /// A genuine sender never meets the bucket: a checkpoint each period, and one more at an
    /// `END` or after a quiet spell, for any period a session announces, the slowest included
    /// (where the floor serves it).
    #[test]
    fn a_genuine_sender_is_never_refused_by_its_bucket() {
        for period_ms in [1u64, 20, 100, 500, 2_000] {
            let mut bucket = Bucket::for_period(Duration::from_millis(period_ms));
            let mut now = 0;
            for n in 0..2_000u64 {
                assert!(
                    bucket.take(at(now)),
                    "period {period_ms} ms, checkpoint {n}"
                );
                if n % 7 == 0 {
                    // The extra one, a moment after.
                    assert!(
                        bucket.take(at(now + period_ms / 2)),
                        "period {period_ms} ms, extra {n}"
                    );
                }
                now += period_ms;
            }
        }
    }

    /// What a sender writes earns the receiver the right to verify the checkpoints that cover it:
    /// a sender signs one for each `CHECKPOINT_OCTETS` or `CHECKPOINT_FRAMES` it writes whatever
    /// the time (`tx.rs`), more than two a period once it writes faster than about 200 MB/s at
    /// the default period, and a bucket of time alone would drop the checkpoints of an honest
    /// sender at the rate of the link, and with them the cover the silence rule counts. The
    /// credit is what was accepted, so a holder earns tokens only by sending frames that opened,
    /// at a bandwidth cost far over the verification's, and the bucket never holds more than its
    /// burst.
    #[test]
    fn a_bucket_is_credited_by_what_was_accepted_up_to_its_burst() {
        let mut bucket = Bucket::for_period(Duration::from_millis(20));
        while bucket.take(at(0)) {}
        assert!(!bucket.take(at(0)), "the burst is spent");
        // A bound's worth of octets, one token.
        bucket.credit(CHECKPOINT_OCTETS);
        assert!(bucket.take(at(0)));
        assert!(!bucket.take(at(0)), "one token for one bound's worth");
        // Frames of a few octets earn a token for each CHECKPOINT_FRAMES of them.
        for _ in 0..CHECKPOINT_FRAMES {
            bucket.credit(10);
        }
        assert!(bucket.take(at(0)));
        assert!(!bucket.take(at(0)));
        // Never more than the burst.
        for _ in 0..100 {
            bucket.credit(CHECKPOINT_OCTETS);
        }
        let held = (0..1_000).filter(|_| bucket.take(at(0))).count();
        assert_eq!(held, CHECKPOINT_BURST as usize);
    }

    /// The node's ceiling is one bucket for every channel: it spends its burst, then
    /// [`NODE_CHECKPOINTS_PER_SEC`] a second.
    #[test]
    fn the_node_ceiling_bounds_every_channel_together() {
        let ceiling = Ceiling::default();
        let burst = (0..10_000).filter(|_| ceiling.take(at(0))).count();
        assert_eq!(burst, NODE_CHECKPOINT_BURST as usize);
        // Ten milliseconds later, a hundredth of the rate: 40.
        let later = (0..100_000).filter(|_| ceiling.take(at(10))).count();
        assert_eq!(later, (NODE_CHECKPOINTS_PER_SEC / 100.0) as usize);
    }

    /// The slot `forget_farthest` forgets, found the way it was before `starts` kept it (a walk
    /// down from the highest slot until a gap wider than the replay window), and the run starts
    /// found from scratch.
    fn scanned(v: &Verify) -> (Option<u64>, BTreeSet<u64>) {
        let keys: Vec<u64> = v.slots.keys().copied().collect();
        let mut low = keys.last().copied();
        for pair in keys.windows(2).rev() {
            if pair[1] - pair[0] > REPLAY_WINDOW {
                break;
            }
            low = Some(pair[0]);
        }
        let starts = keys
            .windows(2)
            .filter(|pair| pair[1] - pair[0] > REPLAY_WINDOW)
            .map(|pair| pair[1])
            .collect();
        (low, starts)
    }

    /// The frames of a sender 54 sequences apart (a full 64 B frame) span more than the replay
    /// window in a few dozen slots: the forgotten slot is still the lowest of the sender's run,
    /// and a frame sealed far above is still the first to go, without a walk over the slots.
    #[test]
    fn the_run_start_is_kept_for_frames_spaced_wider_than_the_window_in_total() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        for i in 0..200u64 {
            assert!(v.offer(i * 54, accepted(&frame(i, 64), 1, 0)).1.is_ok());
        }
        assert_eq!(v.run_low(), Some(0));
        let far = 200 * 54 + 3 * REPLAY_WINDOW;
        assert!(v.offer(far, accepted(&frame(far, 64), 9, 0)).1.is_ok());
        assert_eq!(v.run_low(), Some(far));
        assert_eq!(v.forget_farthest(), Some(1));
        assert_eq!(
            v.run_low(),
            Some(0),
            "the sender's frames are the run again"
        );
        assert_eq!(v.forget_farthest(), Some(1));
        assert_eq!(v.run_low(), Some(54));
        assert_eq!((v.run_low(), v.starts.clone()), scanned(&v));
    }

    /// Whatever is offered, judged, forgotten or shed, the run starts and the slot forgotten are
    /// what a walk over the slots finds.
    #[test]
    fn the_run_starts_always_match_a_walk_over_the_slots() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        // (the sender's counter starts above the table)
        // A full table to begin with, so that the walks below run on 4,096 slots.
        for at in 0..SLOTS_MAX as u64 {
            let _ = v.offer(at, accepted(&frame(at, 64), 1, 0));
        }
        let mut seq0 = SLOTS_MAX as u64;
        for step in 0..6_000u32 {
            let op = next() % 9;
            match op {
                0..=3 => {
                    // The sender's next frame, sometimes after a long silence.
                    seq0 += 1
                        + next() % 60
                        + if next() % 50 == 0 {
                            3 * REPLAY_WINDOW
                        } else {
                            0
                        };
                    let f = frame(seq0, 64 + (next() % 3_000) as usize);
                    let _ = v.offer(seq0, accepted(&f, 1, 0));
                }
                4 => {
                    // A frame at any sequence near or far that holds no frame yet (`offer` is for
                    // the first frame accepted at a sequence: the replay window and `seen` keep
                    // a second one away, and `conflict` takes it).
                    let at = next() % (seq0 + 2 * REPLAY_WINDOW + 1);
                    let f = frame(at, 64);
                    if !v.slots.contains_key(&at) {
                        let _ = v.offer(at, accepted(&f, 9, 0));
                    }
                }
                5 => {
                    v.forget_farthest();
                }
                6 => {
                    let lo = next() % (seq0 + 1);
                    let hi = lo + next() % (2 * REPLAY_WINDOW);
                    let _ = v.judge(&record(lo, hi, &[]), &Bytes::from_static(b"cp"));
                }
                8 => {
                    // A second authentic frame at a held slot.
                    let keys: Vec<u64> = v.slots.keys().copied().collect();
                    if !keys.is_empty() {
                        let at = keys[(next() % keys.len() as u64) as usize];
                        let _ = v.conflict(at, accepted(&frame(at ^ 0xFF, 64), 9, 0));
                    }
                }
                _ => {
                    // The slot a checkpoint empties by settling it.
                    let lo = v.slots.keys().next().copied().unwrap_or(0);
                    let held: Vec<(u64, Bytes)> = v
                        .slots
                        .range(lo..lo + 400)
                        .filter_map(|(s, slot)| match &slot.entries[0].state {
                            State::Pending(octets) => Some((*s, octets.clone())),
                            State::Settled { .. } => None,
                        })
                        .collect();
                    let listed: Vec<(u64, &Bytes)> = held.iter().map(|(s, f)| (*s, f)).collect();
                    let _ = v.judge(&record(lo, lo + 400, &listed), &Bytes::from_static(b"cp"));
                }
            }
            let scan = v
                .slots
                .iter()
                .find(|(_, slot)| {
                    slot.entries
                        .iter()
                        .all(|e| matches!(e.state, State::Settled { .. }))
                })
                .map(|(seq0, _)| *seq0);
            assert_eq!(v.lowest_settled(), scan, "lowest settled after step {step}");
            let (low, starts) = scanned(&v);
            assert_eq!(v.starts, starts, "run starts after step {step}");
            assert_eq!(v.run_low(), low, "run low after step {step}");
            let pending: BTreeSet<u64> = v
                .slots
                .iter()
                .filter(|(_, slot)| {
                    slot.entries
                        .iter()
                        .any(|e| matches!(e.state, State::Pending(_)))
                })
                .map(|(s, _)| *s)
                .collect();
            assert_eq!(v.pending, pending, "pending slots after step {step}");
            let extra: usize = v
                .slots
                .values()
                .map(|s| s.entries.len().saturating_sub(1))
                .sum();
            assert_eq!(v.extra, extra, "second frames after step {step} (op {op})");
        }
        v.release_all();
        assert!(v.starts.is_empty());
    }

    /// A checkpoint looks at the slots that hold frames it can judge, not at every settled slot
    /// the channel keeps so that a repeat is known. In a full table of 4,095 settled slots and
    /// one waiting slot, a checkpoint whose range covers all of them visits the waiting slot
    /// (the counter counts every slot the walk meets, settled ones it passes over included): at
    /// most the waiting slots of the range plus the settled slots strictly between the first and
    /// the last waiting one, here 1 + 0, not 4,096.
    #[test]
    fn a_checkpoint_visits_only_the_slots_it_can_judge() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let proof = Bytes::from_static(b"cp");
        let mut frames = Vec::new();
        for seq0 in 0..SLOTS_MAX as u64 {
            let f = frame(seq0, 64);
            assert!(v.offer(seq0, accepted(&f, 1, 0)).1.is_ok());
            frames.push(f);
        }
        // Settle all but the last, in checkpoints of 64.
        let last = SLOTS_MAX as u64 - 1;
        let mut from = 0u64;
        while from < last {
            let to = (from + 64).min(last);
            let listed: Vec<(u64, &Bytes)> = (from..to).map(|s| (s, &frames[s as usize])).collect();
            let judged = v.judge(&record(from, to, &listed), &proof);
            assert_eq!(judged.settled.len(), (to - from) as usize);
            from = to;
        }
        assert_eq!(
            (v.slots(), v.pending.len()),
            (SLOTS_MAX, 1),
            "the settled slots stay: a repeat is known"
        );
        assert_eq!(v.seen(7, &frames[7]), Dup::Same);
        v.visited = 0;
        let listed = [(last, &frames[last as usize])];
        let judged = v.judge(&record(0, SLOTS_MAX as u64, &listed), &proof);
        assert_eq!(judged.settled, [last]);
        assert!(judged.mismatches.is_empty());
        let (waiting, settled_between) = (1, 0);
        assert!(
            v.visited <= waiting + settled_between,
            "{} slots visited: at most the {waiting} waiting slot plus the {settled_between} \
             settled slots between the first and the last waiting one, not the {} settled slots \
             of the range",
            v.visited,
            SLOTS_MAX - 1
        );
        assert_eq!(v.seen(last, &frames[last as usize]), Dup::Same);
    }

    /// A range may hold settled slots among the waiting ones (a lower range that ended past a
    /// settled slot, a frame the checkpoint does not list in the middle): the walk over the range
    /// judges the waiting slots only, in order of sequence, and a slot that leaves the map (its
    /// frame is not listed) does not make the walk lose its place.
    #[test]
    fn a_range_holding_settled_slots_is_judged_by_its_waiting_slots_in_order() {
        let budget = Arc::new(Budget::default());
        let mut v = verify(&budget);
        let proof = Bytes::from_static(b"cp");
        let frames: Vec<Bytes> = (0..60u64).map(|s| frame(s, 64)).collect();
        for seq0 in 0..30u64 {
            assert!(
                v.offer(seq0, accepted(&frames[seq0 as usize], 1, 0))
                    .1
                    .is_ok()
            );
        }
        let first: Vec<(u64, &Bytes)> = (5..10u64).map(|s| (s, &frames[s as usize])).collect();
        let judged = v.judge(&record(5, 10, &first), &proof);
        assert_eq!(judged.settled, (5..10).collect::<Vec<u64>>());
        assert_eq!(judged.uncoverable, 5, "0 to 4 are below the range");
        // 35 and 40 to 45 wait above the settled slots and the other waiting ones.
        for seq0 in std::iter::once(35u64).chain(40..46) {
            assert!(
                v.offer(seq0, accepted(&frames[seq0 as usize], 1, 0))
                    .1
                    .is_ok()
            );
        }
        // [5, 46): 5 to 9 settled already, 10 to 29 and 40 to 44 listed, 35 and 45 not.
        let listed: Vec<(u64, &Bytes)> = (10..30u64)
            .chain(40..45)
            .map(|s| (s, &frames[s as usize]))
            .collect();
        v.visited = 0;
        let judged = v.judge(&record(5, 46, &listed), &proof);
        assert_eq!(
            judged.settled,
            (10..30).chain(40..45).collect::<Vec<u64>>(),
            "the listed waiting slots, in order"
        );
        let mut mismatched: Vec<u64> = judged.mismatches.iter().map(|m| m.seq0).collect();
        mismatched.sort_unstable();
        assert_eq!(
            mismatched,
            [35, 45],
            "the two waiting frames it does not list"
        );
        assert_eq!(judged.uncoverable, 0);
        // The walk meets the 27 waiting slots of the range and no settled slot strictly between
        // the first (10) and the last (45) of them; the settled 5 to 9 lie below the first.
        let (waiting, settled_between) = (27, 0);
        assert!(
            v.visited <= waiting + settled_between,
            "{} slots visited: at most the {waiting} waiting slots of the range plus the \
             {settled_between} settled slots between the first and the last of them",
            v.visited
        );
        assert_eq!((v.slots(), v.pending.len(), v.bytes()), (30, 0, 0));
        assert_eq!(v.seen(35, &frames[35]), Dup::Unknown, "it left the map");
        assert_eq!(v.seen(7, &frames[7]), Dup::Same, "a settled slot stays");
        assert_eq!(v.seen(44, &frames[44]), Dup::Same);
    }
}
