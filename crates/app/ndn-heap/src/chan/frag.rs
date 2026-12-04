//! Large messages (docs/specs/channel.md §19): a message that does not fit one stream frame is
//! sent as a run of fragments and reassembled by the receiver, whole or not at all.
//!
//! This module holds what both ends share: the limits, the budget that bounds the octets of large
//! messages a node holds ([`LargeBudget`]), the receiver's per-lane state machine ([`Run`]) and the
//! sender's arithmetic. It does no I/O and takes no lock: the sender calls it under the channel's
//! lock and the receiver under the channel's receive lock.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;

use super::limits::MESSAGE_FRAME_SLACK;
use super::message::Origin;
use super::verify::CHANNEL_BYTES;
use crate::rt::Instant;
use ndn_transport::POOLED_MIN;

/// The most octets one message carries: the heap's value cap, 64 MiB.
pub(crate) const VALUE_MAX: usize = crate::wire::PAYLOAD_MAX as usize;

/// The payload of one fragment the writer builds: 256 KiB.
pub(crate) const FRAGMENT_SIZE: usize = 256 << 10;

/// The fragment octets after which the sender queues a checkpoint between fragments: 1 MiB.
pub(crate) const FRAGMENT_CHECKPOINT_OCTETS: usize = 1 << 20;
// A run's first checkpoint comes after at least two fragments, so none sits between its first
// fragment and its second: `Fifo::evict_oldest_data` takes the first fragment before
// `remove_run` takes the rest with the checkpoints between them.
const _: () = assert!(FRAGMENT_CHECKPOINT_OCTETS / FRAGMENT_SIZE >= 2);

/// The octets of the frames of one checkpoint group of a run: the fragments between two
/// checkpoints, each a frame of its payload and at most [`MESSAGE_FRAME_SLACK`] more (the frame's
/// and the message's headers). A receiver keeps each for the checkpoint that lists it and charges
/// it **once** to the channel's share, whether it is also held for a lane or not (security review
/// 4, H-1); a group, the frame that begins the next one and the one being taken must fit the share
/// of one channel, [`CHANNEL_BYTES`], so a run is never lost to the hold on any link. The cadence
/// and the share are one design: change one and this stops compiling.
pub(crate) const GROUP_FRAME_OCTETS: usize =
    (FRAGMENT_CHECKPOINT_OCTETS / FRAGMENT_SIZE) * (FRAGMENT_SIZE + MESSAGE_FRAME_SLACK);

const _: () = assert!(
    GROUP_FRAME_OCTETS + 2 * (FRAGMENT_SIZE + MESSAGE_FRAME_SLACK) <= CHANNEL_BYTES,
    "a checkpoint group of fragments and two more frames must fit a channel's share"
);

/// The receiver charges a frame it keeps for a checkpoint and holds for a lane **once** only when
/// the frame is kept as the handle it arrived in, that is from [`POOLED_MIN`] (32 KiB): below that
/// the frame is copied for the slot and charged for each copy, which a group could not bear. So a
/// fragment is never smaller than that ([`fragment_size`] refuses to fragment into less).
const _: () = assert!(
    FRAGMENT_SIZE >= POOLED_MIN,
    "a fragment must be a frame the receiver keeps as a handle"
);

/// The octets of large messages a node queues to send, across its channels: 256 MiB.
pub(crate) const SEND_NODE_MAX: usize = 256 << 20;

/// The octets of large messages a node reassembles or holds unread, across its channels: 256 MiB.
pub(crate) const ASSEMBLY_NODE_MAX: usize = 256 << 20;

/// How long a run may go without a fragment before the receiver drops it: 30 s.
pub(crate) const ASSEMBLY_IDLE_MAX: Duration = Duration::from_secs(30);

/// The octets of a fragment's payload when the stream takes frames of `stream_max` and a message
/// at most `message_limit`: [`FRAGMENT_SIZE`], less when the stream takes less. 0 when no fragment
/// of at least [`POOLED_MIN`] fits: a smaller fragment is a frame the receiver copies for its
/// slot, charged twice against the channel's share when it is held as well, so a checkpoint's
/// group of them would overflow it (channel.md §15.7); the writer refuses such a stream
/// (`TooLarge`: a message that fits no frame of the stream).
pub(crate) fn fragment_size(stream_max: usize, message_limit: usize) -> usize {
    let room = stream_max
        .saturating_sub(MESSAGE_FRAME_SLACK)
        .min(message_limit);
    let size = FRAGMENT_SIZE.min(room);
    if size < POOLED_MIN { 0 } else { size }
}

/// How many fragments of `size` octets a message of `total` octets takes.
pub(crate) fn fragments_of(total: usize, size: usize) -> usize {
    total.div_ceil(size.max(1))
}

/// How many checkpoints the sender queues between the fragments of a message of `count` fragments
/// of `size` octets: one after every [`FRAGMENT_CHECKPOINT_OCTETS`], none after the last fragment.
pub(crate) fn checkpoints_between(count: usize, size: usize) -> usize {
    let per = (FRAGMENT_CHECKPOINT_OCTETS / size.max(1)).max(1);
    count.saturating_sub(1) / per
}

/// The octets of large messages a node holds, against a limit: the sender's queue of them and the
/// receiver's reassembly are two of these (the two bounds are separate: a node may send and
/// receive at once).
#[derive(Debug)]
pub(crate) struct LargeBudget {
    used: AtomicUsize,
    limit: AtomicUsize,
}

impl LargeBudget {
    /// A budget of `limit` octets.
    #[cfg(test)]
    pub(crate) fn new(limit: usize) -> Arc<LargeBudget> {
        Arc::new(LargeBudget {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
        })
    }
    /// Charge `n` octets until the returned [`Charge`] is dropped; `Err(used)` when that would pass
    /// the limit (nothing is charged).
    pub(crate) fn try_charge(self: &Arc<Self>, n: usize) -> Result<Charge, usize> {
        let limit = self.limit.load(Ordering::Relaxed);
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            if used.saturating_add(n) > limit {
                return Err(used);
            }
            match self.used.compare_exchange_weak(
                used,
                used + n,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(Charge {
                        budget: Arc::clone(self),
                        n,
                    });
                }
                Err(now) => used = now,
            }
        }
    }

    /// Octets charged now.
    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// The limit.
    pub(crate) fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    /// Change the limit (tests).
    #[cfg(test)]
    pub(crate) fn set_limit(&self, limit: usize) {
        self.limit.store(limit, Ordering::Relaxed);
    }
}

impl Default for LargeBudget {
    /// A node's bound: [`SEND_NODE_MAX`] (the same number bounds what it reassembles, as
    /// [`ASSEMBLY_NODE_MAX`]).
    fn default() -> Self {
        const _: () = assert!(SEND_NODE_MAX == ASSEMBLY_NODE_MAX);
        LargeBudget {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(SEND_NODE_MAX),
        }
    }
}

/// Octets charged to a [`LargeBudget`], given back when this is dropped.
#[derive(Debug)]
pub(crate) struct Charge {
    budget: Arc<LargeBudget>,
    n: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.n, Ordering::AcqRel);
    }
}

/// A reassembled message's octets and the charge that is given back when the last reference to
/// them is dropped (after the consumer read the message).
struct Charged {
    buf: Vec<u8>,
    _charge: Charge,
}

impl AsRef<[u8]> for Charged {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

/// A fragment as the receiver's lane is given it.
pub(crate) struct Fragment<'a> {
    /// The sequence of the fragment's frame.
    pub(crate) seq: u64,
    /// The name id (a lane compares fragments by it).
    pub(crate) id: u64,
    /// The binding the id had when this fragment named it (`Binding::bound`): the same id bound
    /// to another name is another binding, and a run is compared with its first fragment by both.
    pub(crate) bound: u32,
    /// Set when the message is a `Window` replay.
    pub(crate) origin: Option<Origin>,
    /// The whole message's payload length.
    pub(crate) total: usize,
    /// Where this fragment's payload begins.
    pub(crate) offset: usize,
    /// The fragment's payload.
    pub(crate) payload: &'a [u8],
}

pub(crate) struct Assembly {
    id: u64,
    bound: u32,
    origin: Option<Origin>,
    total: usize,
    buf: Vec<u8>,
    fragments: u32,
    first_seq: u64,
    /// The sequence of the last fragment taken: the next must be above it (§19.5), so every
    /// fragment that fed a message has a sequence at or below the message's, and a retraction
    /// from a forged fragment's sequence reaches the message.
    last_seq: u64,
    at: Instant,
    charge: Charge,
}

/// What one lane is doing with the fragments it is given: at most one message at a time.
#[derive(Default)]
pub(crate) enum Run {
    #[default]
    Idle,
    /// A message is being gathered.
    Assembling(Box<Assembly>),
    /// The fragments of a replay of a message already delivered: swallowed, no buffer.
    Skipping {
        id: u64,
        total: usize,
        next: usize,
        at: Instant,
    },
}

/// What a fragment did, for the receiver to count and tell (§19.5, §19.6).
#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Tally {
    /// Sequences of frames whose octets can no longer be delivered: told as missed.
    pub(crate) lost: u64,
    pub(crate) started: u64,
    pub(crate) completed: u64,
    /// An older run of the same name dropped by a newer one in `Latest`: the mode, not told.
    pub(crate) replaced: u64,
    pub(crate) abandoned: u64,
    pub(crate) inconsistent: u64,
    pub(crate) orphans: u64,
    pub(crate) refused: u64,
    pub(crate) duplicates: u64,
}

/// A message gathered whole.
pub(crate) struct Done {
    /// The payload, owned by the charge that bounds the node.
    pub(crate) payload: Bytes,
    /// The sequence of the last fragment: the message's.
    pub(crate) seq: u64,
}

impl Run {
    /// Whether nothing is being gathered.
    pub(crate) fn is_idle(&self) -> bool {
        matches!(self, Run::Idle)
    }

    /// Take one fragment. `latest`: the channel is `Latest`, where a newer run of the name the
    /// older one has is the mode and not a loss. `delivered(original)` says whether a `Window`
    /// replay's original sequence was already delivered (asked of a replay's first fragment
    /// only). `budget` is the node's.
    pub(crate) fn fragment(
        &mut self,
        f: &Fragment<'_>,
        latest: bool,
        delivered: impl FnOnce(u64) -> bool,
        budget: &Arc<LargeBudget>,
        now: Instant,
    ) -> (Option<Done>, Tally) {
        let mut t = Tally::default();
        let len = f.payload.len();
        match self {
            Run::Assembling(a) if f.offset == 0 => {
                if latest && a.id == f.id && a.bound == f.bound {
                    t.replaced += 1;
                } else {
                    t.abandoned += 1;
                    t.lost += u64::from(a.fragments);
                }
                *self = Run::Idle;
            }
            Run::Assembling(a) => {
                let consistent = f.offset == a.buf.len()
                    && f.total == a.total
                    && f.id == a.id
                    && f.bound == a.bound
                    && f.origin == a.origin
                    && f.offset + len <= a.total
                    && f.seq > a.last_seq;
                if !consistent {
                    t.inconsistent += 1;
                    t.lost += u64::from(a.fragments) + 1;
                    *self = Run::Idle;
                    return (None, t);
                }
                a.buf.extend_from_slice(f.payload);
                a.fragments += 1;
                a.at = now;
                a.last_seq = f.seq;
                if a.buf.len() < a.total {
                    return (None, t);
                }
                return (self.finish(f.seq, &mut t), t);
            }
            Run::Skipping {
                id,
                total,
                next,
                at,
                ..
            } if f.offset != 0 => {
                if f.offset == *next && f.id == *id && f.total == *total && f.offset + len <= *total
                {
                    *next += len;
                    *at = now;
                    if *next >= *total {
                        *self = Run::Idle;
                    }
                } else {
                    // Not the run being swallowed: an orphan.
                    *self = Run::Idle;
                    t.orphans += 1;
                    t.lost += 1;
                }
                return (None, t);
            }
            _ => {}
        }
        if f.offset != 0 {
            t.orphans += 1;
            t.lost += 1;
            return (None, t);
        }
        if let Some(Origin::Replayed(original)) = f.origin
            && delivered(original)
        {
            t.duplicates += 1;
            if len < f.total {
                *self = Run::Skipping {
                    id: f.id,
                    total: f.total,
                    next: len,
                    at: now,
                };
            }
            return (None, t);
        }
        let charge = match budget.try_charge(f.total) {
            Ok(charge) => charge,
            Err(_) => {
                t.refused += 1;
                t.lost += 1;
                return (None, t);
            }
        };
        let mut buf = Vec::new();
        if buf.try_reserve_exact(f.total).is_err() {
            t.refused += 1;
            t.lost += 1;
            return (None, t);
        }
        buf.extend_from_slice(f.payload);
        t.started += 1;
        *self = Run::Assembling(Box::new(Assembly {
            id: f.id,
            bound: f.bound,
            origin: f.origin,
            total: f.total,
            buf,
            fragments: 1,
            first_seq: f.seq,
            last_seq: f.seq,
            at: now,
            charge,
        }));
        if len < f.total {
            return (None, t);
        }
        (self.finish(f.seq, &mut t), t)
    }

    fn finish(&mut self, seq: u64, t: &mut Tally) -> Option<Done> {
        let Run::Assembling(a) = std::mem::take(self) else {
            return None;
        };
        let a = *a;
        t.completed += 1;
        Some(Done {
            payload: Bytes::from_owner(Charged {
                buf: a.buf,
                _charge: a.charge,
            }),
            seq,
        })
    }

    /// A message of name `id` and sequence `seq` is newer than the run in progress, which is of
    /// the same name (`Latest`): the run is dropped, and the message is not told (the mode).
    /// Returns whether it was.
    pub(crate) fn replaced_by(&mut self, id: u64, bound: u32, seq: u64) -> bool {
        match self {
            Run::Assembling(a) if a.id == id && a.bound == bound && seq > a.first_seq => {
                *self = Run::Idle;
                true
            }
            _ => false,
        }
    }

    /// A run that made no progress for [`ASSEMBLY_IDLE_MAX`] is dropped. Returns the sequences it
    /// had received, to be told as missed, when one was.
    pub(crate) fn sweep(&mut self, now: Instant) -> Option<u64> {
        match self {
            Run::Assembling(a) if now.saturating_duration_since(a.at) >= ASSEMBLY_IDLE_MAX => {
                let lost = u64::from(a.fragments);
                *self = Run::Idle;
                Some(lost)
            }
            Run::Skipping { at, .. } if now.saturating_duration_since(*at) >= ASSEMBLY_IDLE_MAX => {
                *self = Run::Idle;
                None
            }
            _ => None,
        }
    }

    /// Forget the run (the lane was reset or ended): the octets go back to the budget.
    pub(crate) fn clear(&mut self) {
        *self = Run::Idle;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frag(seq: u64, id: u64, total: usize, offset: usize, payload: &[u8]) -> Fragment<'_> {
        Fragment {
            seq,
            id,
            bound: 1,
            origin: None,
            total,
            offset,
            payload,
        }
    }

    fn budget(limit: usize) -> Arc<LargeBudget> {
        LargeBudget::new(limit)
    }

    fn feed(run: &mut Run, budget: &Arc<LargeBudget>, f: &Fragment<'_>) -> (Option<Done>, Tally) {
        run.fragment(f, false, |_| false, budget, Instant::now())
    }

    #[test]
    fn fragments_in_order_make_one_message_and_the_charge_ends_with_the_message() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        let a = [1u8; 10];
        let c = [2u8; 10];
        let d = [3u8; 5];
        assert_eq!(feed(&mut run, &b, &frag(5, 1, 25, 0, &a)).1.started, 1);
        assert_eq!(b.used(), 25, "reserved at the start, at the declared total");
        assert!(feed(&mut run, &b, &frag(6, 1, 25, 10, &c)).0.is_none());
        let (done, t) = feed(&mut run, &b, &frag(7, 1, 25, 20, &d));
        let done = done.expect("complete");
        assert_eq!(t.completed, 1);
        assert_eq!(done.seq, 7, "the message's sequence is its last fragment's");
        assert_eq!(&done.payload[..10], &a);
        assert_eq!(&done.payload[10..20], &c);
        assert_eq!(&done.payload[20..], &d);
        assert!(run.is_idle());
        assert_eq!(b.used(), 25, "held until the message is dropped");
        drop(done);
        assert_eq!(b.used(), 0);
    }

    #[test]
    fn an_offset_that_is_not_the_next_a_changed_total_or_name_abandons_the_run_and_tells() {
        for (what, f) in [
            ("a gap", (2usize, 1u64, 40usize, 15usize)),
            ("an overlap", (2, 1, 40, 5)),
            ("another total", (2, 1, 41, 10)),
            ("another name", (2, 2, 40, 10)),
            ("past the total", (2, 1, 15, 10)),
        ] {
            let b = budget(1 << 20);
            let mut run = Run::Idle;
            feed(&mut run, &b, &frag(1, 1, 40, 0, &[0; 10]));
            let (done, t) = feed(&mut run, &b, &frag(f.0 as u64 + 1, f.1, f.2, f.3, &[9; 10]));
            assert!(done.is_none(), "{what}");
            assert_eq!(t.inconsistent, 1, "{what}");
            assert_eq!(
                t.lost, 2,
                "{what}: the received fragment and this one are told"
            );
            assert!(run.is_idle(), "{what}");
            assert_eq!(b.used(), 0, "{what}: the reservation went back");
        }
    }

    /// A fragment whose frame sequence does not rise above the run's last is inconsistent: so a
    /// fragment that fed a message never has a sequence above the message's own (§19.5), and a
    /// retraction from a forged fragment's sequence reaches the message.
    #[test]
    fn a_fragment_whose_sequence_does_not_rise_abandons_the_run_and_tells() {
        for (what, seq) in [("below", 3u64), ("equal", 5)] {
            let b = budget(1 << 20);
            let mut run = Run::Idle;
            feed(&mut run, &b, &frag(1, 1, 30, 0, &[0; 10]));
            feed(&mut run, &b, &frag(5, 1, 30, 10, &[0; 10]));
            let (done, t) = feed(&mut run, &b, &frag(seq, 1, 30, 20, &[9; 10]));
            assert!(done.is_none(), "{what}");
            assert_eq!((t.inconsistent, t.lost), (1, 3), "{what}");
            assert!(run.is_idle(), "{what}");
            assert_eq!(b.used(), 0, "{what}: the reservation went back");
        }
    }

    /// A run is compared with its first fragment by the binding of the id as well as the id
    /// (§19.5): the same id bound to another name is another message.
    #[test]
    fn a_fragment_of_the_same_id_under_another_binding_abandons_the_run_and_tells() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        feed(&mut run, &b, &frag(1, 1, 30, 0, &[0; 10]));
        let mut other = frag(2, 1, 30, 10, &[9; 10]);
        other.bound = 2;
        let (done, t) = feed(&mut run, &b, &other);
        assert!(done.is_none());
        assert_eq!((t.inconsistent, t.lost), (1, 2));
        assert!(run.is_idle());
        assert_eq!(b.used(), 0);
    }

    /// In `Latest` a start of the same id under another binding is another name, so the run it
    /// drops is a message lost and told, not the mode's replacement.
    #[test]
    fn in_latest_a_start_of_the_same_id_under_another_binding_is_not_a_replacement() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        feed(&mut run, &b, &frag(1, 1, 30, 0, &[0; 10]));
        let mut other = frag(2, 1, 20, 0, &[9; 10]);
        other.bound = 2;
        let (_, t) = run.fragment(&other, true, |_| false, &b, Instant::now());
        assert_eq!((t.replaced, t.abandoned, t.lost), (0, 1, 1));
        // A message of the id under another binding does not replace a run either.
        let mut run = Run::Idle;
        feed(&mut run, &b, &frag(1, 1, 30, 0, &[0; 10]));
        assert!(!run.replaced_by(1, 2, 5));
        assert!(run.replaced_by(1, 1, 5));
    }

    #[test]
    fn a_fragment_with_no_run_is_an_orphan_and_told_as_one_sequence() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        let (done, t) = feed(&mut run, &b, &frag(9, 1, 40, 10, &[1; 10]));
        assert!(done.is_none());
        assert_eq!((t.orphans, t.lost), (1, 1));
        assert_eq!(b.used(), 0);
    }

    #[test]
    fn a_new_start_abandons_the_older_run_and_tells_what_it_had() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        feed(&mut run, &b, &frag(1, 1, 40, 0, &[0; 10]));
        feed(&mut run, &b, &frag(2, 1, 40, 10, &[0; 10]));
        let (_, t) = feed(&mut run, &b, &frag(5, 2, 30, 0, &[7; 10]));
        assert_eq!((t.abandoned, t.lost, t.started), (1, 2, 1));
        assert_eq!(b.used(), 30, "the new run holds its own reservation only");
    }

    #[test]
    fn in_latest_a_newer_start_of_the_same_name_drops_the_older_partial_without_telling() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        feed(&mut run, &b, &frag(1, 1, 40, 0, &[0; 10]));
        let (_, t) = run.fragment(
            &frag(7, 1, 30, 0, &[7; 10]),
            true,
            |_| false,
            &b,
            Instant::now(),
        );
        assert_eq!((t.replaced, t.abandoned, t.lost, t.started), (1, 0, 0, 1));
        // A different name is a loss even in Latest.
        let (_, t) = run.fragment(
            &frag(9, 2, 30, 0, &[7; 10]),
            true,
            |_| false,
            &b,
            Instant::now(),
        );
        assert_eq!((t.replaced, t.abandoned, t.lost), (0, 1, 1));
    }

    #[test]
    fn a_newer_message_of_the_name_drops_the_partial_and_an_older_one_does_not() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        feed(&mut run, &b, &frag(10, 1, 40, 0, &[0; 10]));
        assert!(!run.replaced_by(2, 1, 11), "another name");
        assert!(!run.replaced_by(1, 2, 11), "another binding");
        assert!(!run.replaced_by(1, 1, 10), "not newer");
        assert!(run.replaced_by(1, 1, 11));
        assert!(run.is_idle());
        assert_eq!(b.used(), 0);
    }

    #[test]
    fn a_start_the_budget_cannot_reserve_is_refused_told_and_reserves_nothing() {
        let b = budget(100);
        let mut run = Run::Idle;
        let (_, t) = feed(&mut run, &b, &frag(1, 1, 101, 0, &[0; 10]));
        assert_eq!((t.refused, t.lost, t.started), (1, 1, 0));
        assert!(run.is_idle());
        assert_eq!(b.used(), 0);
        // The rest of the run arrives as orphans, each told.
        let (_, t) = feed(&mut run, &b, &frag(2, 1, 101, 10, &[0; 10]));
        assert_eq!((t.orphans, t.lost), (1, 1));
    }

    #[test]
    fn a_run_without_progress_for_30_seconds_is_dropped_and_told() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        let t0 = Instant::now();
        run.fragment(&frag(1, 1, 40, 0, &[0; 10]), false, |_| false, &b, t0);
        run.fragment(&frag(2, 1, 40, 10, &[0; 10]), false, |_| false, &b, t0);
        assert_eq!(run.sweep(t0 + Duration::from_secs(29)), None);
        assert_eq!(run.sweep(t0 + Duration::from_secs(30)), Some(2));
        assert!(run.is_idle());
        assert_eq!(b.used(), 0);
    }

    #[test]
    fn a_replay_of_a_message_already_delivered_is_swallowed_with_no_buffer() {
        let b = budget(1 << 20);
        let mut run = Run::Idle;
        let origin = Some(Origin::Replayed(4));
        let mut f = frag(10, 1, 25, 0, &[1; 10]);
        f.origin = origin;
        let (_, t) = run.fragment(&f, false, |o| o == 4, &b, Instant::now());
        assert_eq!(t.duplicates, 1);
        assert_eq!(b.used(), 0);
        let mut f = frag(11, 1, 25, 10, &[1; 10]);
        f.origin = origin;
        assert_eq!(
            run.fragment(&f, false, |_| false, &b, Instant::now()).1,
            Tally::default()
        );
        let mut f = frag(12, 1, 25, 20, &[1; 5]);
        f.origin = origin;
        run.fragment(&f, false, |_| false, &b, Instant::now());
        assert!(run.is_idle(), "the run ends at its total");
    }

    #[test]
    fn the_writers_arithmetic_matches_the_spec() {
        assert_eq!(fragment_size(1 << 20, 1 << 20), FRAGMENT_SIZE);
        assert_eq!(
            fragment_size(100 << 10, 1 << 20),
            100 * 1024 - MESSAGE_FRAME_SLACK
        );
        assert_eq!(fragment_size(2_000, 1 << 20), 0);
        // No fragment under 32 KiB (`POOLED_MIN`): the receiver copies a smaller frame for its
        // slot and would charge a held one twice.
        assert_eq!(
            fragment_size(POOLED_MIN + MESSAGE_FRAME_SLACK, 1 << 20),
            POOLED_MIN
        );
        assert_eq!(
            fragment_size(POOLED_MIN + MESSAGE_FRAME_SLACK - 1, 1 << 20),
            0
        );
        assert_eq!(fragment_size(1 << 20, POOLED_MIN - 1), 0);
        let k = fragments_of(VALUE_MAX, FRAGMENT_SIZE);
        assert_eq!(k, 256);
        assert_eq!(checkpoints_between(k, FRAGMENT_SIZE), 63);
        assert_eq!(checkpoints_between(1, FRAGMENT_SIZE), 0);
        assert_eq!(checkpoints_between(5, FRAGMENT_SIZE), 1);
        assert_eq!(checkpoints_between(4, FRAGMENT_SIZE), 0);
    }
}
