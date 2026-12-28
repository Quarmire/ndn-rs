//! What the receiver remembers of the frames it accepted, and what a verified checkpoint does to it
//! (docs/specs/channel.md, Checkpoints, The receiver).
//!
//! Per channel the receiver keeps a [`Verify`]: for each frame it accepted, until a checkpoint
//! judges it, its hash and what is needed to take it back ([`Kept`]). The frame itself is not kept.
//!
//! * **A verified checkpoint** ([`Verify::judge`]) settles every frame with `lo <= seq0 < hi` that
//!   it lists with the same hash: nothing of it is kept any more. A frame in the range
//!   that it does not list (or lists with another hash) is **contradicted**. A frame below `lo`
//!   is **unproven**: ranges
//!   only rise, so no checkpoint will cover it. A listed frame this receiver does not hold
//!   is ignored (loss is not forgery).
//! * **A frame below the highest `hi` a checkpoint reached** is never taken: nothing would prove it
//!   ([`Verify::reached`]).
//! * **Silence.** [`Verify::silence`]: a frame accepted since the last verified checkpoint that is
//!   older than `unchecked_max = max(4 x period, 100 ms)` is [`Silence::Hold`]; older than 3 s,
//!   [`Silence::End`]. So is the **count**: more than [`UNCOVERED_FRAMES`] frames or
//!   [`UNCOVERED_OCTETS`] accepted since then is `Hold`, more than twice that is `End`, whatever
//!   the time. So no more than twice [`UNCOVERED_FRAMES`] frames are ever remembered. The times are
//!   those of the [`ReadClock`](super::read_clock::ReadClock).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ndn_packet::Name;

use super::checkpoint::{CHECKPOINT_DEFAULT, Record};
use super::ring::{HASH_LEN, RING_BYTES, RING_FRAMES};
use super::tx::{CHECKPOINT_FRAMES, CHECKPOINT_OCTETS};
use crate::FastMap;
use crate::rt::Instant;

/// The octets a receiver accepts with no verified checkpoint, which an honest sender stays under
/// (about 3.25 MiB at most, asserted in `tx.rs`).
pub(crate) const CHANNEL_BYTES: usize = UNCOVERED_OCTETS;

/// The octets of opened frames one channel **holds** while the silence rule keeps them from its
/// readers: 4 MiB. The most one channel's [`Share`] charges.
pub(crate) const HOLD_BYTES: usize = UNCOVERED_OCTETS;

/// The octets of held frames a process keeps across its channels: 16 MiB, in equal parts
/// ([`Budget`]).
pub(crate) const NODE_BYTES: usize = 16 << 20;

/// How long a frame may wait for a verified checkpoint before the session ends: 3 s (the silence
/// rule, channel.md §15.7).
pub(crate) const UNVERIFIED_MAX: Duration = Duration::from_secs(3);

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

/// The checkpoints a process verifies a second across all its channels, and the burst: each costs a
/// hash of its list and an Ed25519 verification (about 41 µs), on the one task that reads every
/// channel's frames (channel.md, 13.12 item 15). 4,000 a second is a sixth of a core.
pub(crate) const NODE_CHECKPOINTS_PER_SEC: f64 = 4_000.0;

/// The burst of the process's ceiling.
pub(crate) const NODE_CHECKPOINT_BURST: f64 = 256.0;

/// The least burst of a channel's part of it.
const FAIR_BURST_MIN: f64 = 4.0;

/// A token bucket on the monotonic clock: `rate` tokens a second, at most `burst`, full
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

    /// The bucket of one channel whose sender says it checkpoints every `period`: two checkpoints a
    /// period (a genuine sender sends one, and one more at an `END` or after idle), at least
    /// [`CHECKPOINTS_FLOOR_PER_SEC`] a second and at most what a period of [`CHECKPOINT_DEFAULT`]
    /// needs, however short a one is named, with [`CHECKPOINT_BURST`] in hand.
    pub(crate) fn for_period(period: Duration) -> Bucket {
        let per_sec =
            (2.0 / period.max(CHECKPOINT_DEFAULT).as_secs_f64()).max(CHECKPOINTS_FLOOR_PER_SEC);
        Bucket::new(per_sec, CHECKPOINT_BURST)
    }

    /// One channel's fair part of the process's ceiling: see [`Ceiling::take`].
    pub(crate) fn fair() -> Bucket {
        Bucket::new(NODE_CHECKPOINTS_PER_SEC, NODE_CHECKPOINT_BURST)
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

    /// The tokens it holds, as of the last [`Self::take`] (no refill is counted).
    #[cfg(test)]
    pub(crate) fn tokens(&self) -> f64 {
        self.tokens
    }
}

/// The process's ceiling on verified checkpoints ([`NODE_CHECKPOINTS_PER_SEC`]), and how many
/// channels each person's devices send on here.
pub(crate) struct Ceiling(parking_lot::Mutex<(Bucket, FastMap<Name, usize>)>);

impl Default for Ceiling {
    fn default() -> Self {
        let all = Bucket::new(NODE_CHECKPOINTS_PER_SEC, NODE_CHECKPOINT_BURST);
        Ceiling(parking_lot::Mutex::new((all, FastMap::default())))
    }
}

impl Ceiling {
    /// A channel of `person`'s is heard.
    pub(crate) fn joins(&self, person: &Name) {
        *self.0.lock().1.entry(person.clone()).or_default() += 1;
    }

    /// One that [`Self::joins`] counted is heard no more.
    pub(crate) fn leaves(&self, person: &Name) {
        let people = &mut self.0.lock().1;
        if let Some(channels) = people.get_mut(person) {
            *channels -= 1;
            if *channels == 0 {
                people.remove(person);
            }
        }
    }

    /// Take one verification of the process's at `now`, for a channel of `person`'s, whose own
    /// part `fair` keeps: false when they are spent. The process's are divided equally between the
    /// persons heard, and a person's between that person's channels, so nobody has more for having
    /// more channels. A channel's part is its own, whatever the others take, and is taken from the
    /// process's all the same; past it a channel has what they leave.
    pub(crate) fn take(&self, now: Instant, fair: &mut Bucket, person: &Name) -> bool {
        let (all, people) = &mut *self.0.lock();
        let hers = people.get(person).copied().unwrap_or(1);
        let parts = (people.len().max(1) * hers) as f64;
        fair.rate = NODE_CHECKPOINTS_PER_SEC / parts;
        fair.burst = (NODE_CHECKPOINT_BURST / parts).max(FAIR_BURST_MIN);
        let own = fair.take(now);
        let left = all.take(now);
        if own && !left {
            all.tokens -= 1.0;
        }
        own || left
    }
}

/// The least a channel's share of the process's budget may be: a process with more than 256 channels
/// that hold anything is past what the budget can guarantee each of them.
pub(crate) const SHARE_MIN: usize = 64 << 10;

/// The octets of held frames all the channels of a process keep, against
/// [`NODE_BYTES`], divided fairly: every channel that has a [`Share`] may hold up to an equal part
/// of the process's bytes (at most [`HOLD_BYTES`], at least [`SHARE_MIN`]), so a peer that holds
/// the key of many channels cannot take what the others need. A channel's part shrinks when a
/// channel is added; a channel over its part gives the excess back ([`Share::over`]) the next
/// time it holds a frame.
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
    pub(crate) fn share(self: &Arc<Self>) -> Share {
        self.state.lock().shares += 1;
        Share {
            budget: Arc::clone(self),
            charged: AtomicUsize::new(0),
        }
    }

    /// What each share may hold now.
    fn cap(state: &BudgetState) -> usize {
        (NODE_BYTES / state.shares.max(1)).clamp(SHARE_MIN, HOLD_BYTES)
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
    /// The channel is within its part and the process's bytes are all taken: channels that hold
    /// more than their part have not given the excess back yet (or there are more channels than
    /// [`SHARE_MIN`] divides the process's bytes into).
    Starved,
}

/// One channel's part of a [`Budget`]: what its held frames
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

/// An accepted frame no checkpoint has judged: what a checkpoint judges it by, and what taking it
/// back needs.
#[derive(Clone, Debug)]
pub(crate) struct Kept {
    pub(crate) seq0: u64,
    /// The sequences it takes (`count`, or 1 for a `CONTROL` frame).
    pub(crate) sequences: u64,
    pub(crate) hash: [u8; HASH_LEN],
    /// The face it came over.
    pub(crate) ingress: u64,
    /// When it was accepted.
    pub(crate) at: Instant,
    /// The frame's octets.
    pub(crate) octets: usize,
    /// It was read into the names and the queues (it is not held back).
    pub(crate) applied: bool,
    /// Which frame read it was, once it was applied.
    pub(crate) nth: u64,
    /// Its messages were given and not taken back.
    pub(crate) given: bool,
    /// It can change how others are read: a control frame, a message that carries its name, a
    /// fragment.
    pub(crate) shifts: bool,
    /// It is a control frame: it gives nothing.
    pub(crate) control: bool,
}

impl Kept {
    /// The last sequence it takes.
    pub(crate) fn last(&self) -> u64 {
        self.seq0 + self.sequences.saturating_sub(1)
    }
}

/// What a verified checkpoint did to the frames held.
#[derive(Debug, Default)]
pub(crate) struct Judged {
    /// The `seq0` of each frame the checkpoint listed with the hash held, rising.
    pub(crate) settled: Vec<u64>,
    /// The frames in its range that it does not list, rising; `true`: it shows that the sender
    /// sent nothing at that frame's sequences.
    pub(crate) contradicted: Vec<(Kept, bool)>,
    /// The frames below its range: no checkpoint can cover them any more. Rising.
    pub(crate) unproven: Vec<Kept>,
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
    /// By `seq0`, rising.
    kept: VecDeque<Kept>,
    octets: usize,
    /// When the oldest frame accepted since the last verified checkpoint was.
    pending_since: Option<Instant>,
    /// One past the highest sequence a verified checkpoint covered.
    reached: u64,
}

impl Verify {
    /// A verifier of a channel whose sender checkpoints every `period`.
    pub(crate) fn new(period: Duration) -> Verify {
        Verify {
            period,
            kept: VecDeque::new(),
            octets: 0,
            pending_since: None,
            reached: 0,
        }
    }

    /// The period the sender announced.
    pub(crate) fn period(&self) -> Duration {
        self.period
    }

    /// One past the highest sequence a verified checkpoint covered: no frame below it can be proven
    /// any more.
    pub(crate) fn reached(&self) -> u64 {
        self.reached
    }

    fn at(&self, seq0: u64) -> Result<usize, usize> {
        match self.kept.back() {
            None => Err(0),
            Some(last) if last.seq0 < seq0 => Err(self.kept.len()),
            _ => self.kept.binary_search_by_key(&seq0, |k| k.seq0),
        }
    }

    /// Remember an accepted frame until a checkpoint judges it: the clock of silence starts if it
    /// was not running.
    pub(crate) fn offer(&mut self, kept: Kept) {
        self.pending_since.get_or_insert(kept.at);
        self.octets += kept.octets;
        // The replay window lets a sequence in once.
        let (Ok(at) | Err(at)) = self.at(kept.seq0);
        self.kept.insert(at, kept);
    }

    /// The frame kept at `seq0`.
    pub(crate) fn get_mut(&mut self, seq0: u64) -> Option<&mut Kept> {
        let at = self.at(seq0).ok()?;
        self.kept.get_mut(at)
    }

    /// Whether the frame at `seq0` was given and no checkpoint judged it.
    pub(crate) fn gave(&self, seq0: u64) -> bool {
        self.at(seq0).is_ok_and(|at| self.kept[at].given)
    }

    /// The frames that were read and that no checkpoint judged.
    pub(crate) fn applied_mut(&mut self) -> impl Iterator<Item = &mut Kept> {
        self.kept.iter_mut().filter(|k| k.applied)
    }

    /// The first frame read that no checkpoint judged and that can change how others are read.
    pub(crate) fn first_shift(&self) -> Option<u64> {
        let shifts = self.kept.iter().filter(|k| k.applied && k.shifts);
        shifts.map(|k| k.nth).min()
    }

    /// When the session ends for what waits now, if no checkpoint verifies before.
    pub(crate) fn ends_at(&self) -> Option<Instant> {
        self.pending_since.map(|since| since + UNVERIFIED_MAX)
    }

    fn waited(&self, now: Instant) -> Duration {
        self.pending_since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }

    fn over(&self, times: usize) -> bool {
        self.kept.len() > UNCOVERED_FRAMES * times || self.octets > UNCOVERED_OCTETS * times
    }

    /// What the age and the number of the frames accepted since the last verified checkpoint ask.
    pub(crate) fn silence(&self, now: Instant) -> Silence {
        let waited = self.waited(now);
        if waited >= UNVERIFIED_MAX || self.over(UNCOVERED_END) {
            Silence::End
        } else if waited > unchecked_max(self.period) || self.over(1) {
            Silence::Hold
        } else {
            Silence::Ok
        }
    }

    /// What was accepted and no verified checkpoint has judged, as `(frames, octets)`.
    pub(crate) fn uncovered(&self) -> (usize, usize) {
        (self.kept.len(), self.octets)
    }

    /// Whether the session ends for what was accepted with no checkpoint and not for the 3 s
    /// of waiting (which had not passed): the reason of the end says which.
    pub(crate) fn ended_by_count(&self, now: Instant) -> bool {
        self.waited(now) < UNVERIFIED_MAX && self.over(UNCOVERED_END)
    }

    /// Judge the frames held by `record`, a checkpoint whose signature verified: forgets the ones
    /// it lists with the hash held, hands back those in its range it does not list and those
    /// below its range, and sets the silence clock to the oldest frame still waiting (a frame
    /// above its range:
    /// a checkpoint does not make a frame it does not cover look verified).
    pub(crate) fn judge(&mut self, record: &Record) -> Judged {
        let mut judged = Judged::default();
        self.reached = self.reached.max(record.hi);
        // The sequences of the last listed frame this receiver holds end here.
        let mut listed_to: Option<(u64, u64)> = None;
        while self.kept.front().is_some_and(|k| k.seq0 < record.hi) {
            let Some(kept) = self.kept.pop_front() else {
                break;
            };
            self.octets -= kept.octets;
            if kept.seq0 < record.lo {
                judged.unproven.push(kept);
            } else if record.listed(kept.seq0).any(|listed| *listed == kept.hash) {
                listed_to = Some((kept.seq0, kept.last()));
                judged.settled.push(kept.seq0);
            } else {
                let empty = shown_empty(record, &kept, listed_to);
                judged.contradicted.push((kept, empty));
            }
        }
        self.pending_since = self.kept.iter().map(|k| k.at).min();
        judged
    }

    /// Everything still kept, at the end of the session.
    pub(crate) fn take_all(&mut self) -> VecDeque<Kept> {
        self.octets = 0;
        self.pending_since = None;
        std::mem::take(&mut self.kept)
    }
}

/// Whether `record`, whose range covers `kept` and which does not list it, shows that the sender
/// sent nothing at its sequences: it lists no frame that begins in them, and the listed frame
/// before them is held (`listed_to`: where it begins and ends) and ends below them. A frame
/// the receiver does not hold may reach into them, for a checkpoint does not say how long its
/// frames are.
fn shown_empty(record: &Record, kept: &Kept, listed_to: Option<(u64, u64)>) -> bool {
    let from = record
        .entries
        .partition_point(|(seq0, _)| *seq0 < kept.seq0);
    let begins_inside = record
        .entries
        .get(from)
        .is_some_and(|(seq0, _)| *seq0 <= kept.last());
    if begins_inside {
        return false;
    }
    match from.checked_sub(1).map(|at| record.entries[at].0) {
        // A range begins where no frame before it reaches.
        None => true,
        Some(before) => listed_to.is_some_and(|(seq0, last)| seq0 == before && last < kept.seq0),
    }
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
