//! What waits to be written (docs/specs/channel.md, Batching): the coalescing set of `Latest` and
//! the FIFO of `Reliable` and `Window`.
//!
//! Both hold [`Pending`] messages that already took their sequence (the sequence is taken when the
//! message is emitted, so the order of the queue is the order of the sequences and a message that is
//! dropped leaves a gap a receiver can see). Both are only touched under the channel's lock, so
//! neither synchronises. A message **stays** in its queue until the frame that carries it was
//! handed to the carrier (the writer packs from the front without removing, then commits): a
//! frame the carrier refused loses nothing, and a message that was replaced while the frame was
//! sealed is not sent twice.

use std::collections::VecDeque;
use std::sync::Arc;

use bytes::Bytes;

use super::frag::Charge;
use super::limits;
use super::message::{Origin, OutMessage};
use crate::rt::Instant;

/// The least a data message weighs in the sender's FIFO. A message of 8 octets or more weighs its
/// payload, so the bytes bound the payload of ordinary messages as they always did; an empty or
/// one-octet message weighs 8, so a queue of them is bounded in number: `QUEUE_BYTES / 8` =
/// 131,072 messages, the number 8-octet messages already reach: about 515 frames of 255, and
/// 18 MiB of entries (an `Item` is 144 octets). Without it a megabyte of empty messages is a
/// million entries and thousands of frames (security review 2, L-b). The receiver's FIFO charges
/// each entry 64 octets (`fifo::ENTRY_OVERHEAD`); the sender's does not: that left room for
/// 14,563 messages of 8 octets instead of 131,072, and ndf's `Reliable` row of 8-octet messages
/// lost 17 % of its rate. The frames ahead of a checkpoint are bounded by the cut
/// (`State::cut_if_due`), so this bound is the number of entries, not of frames.
pub(crate) const MIN_WEIGHT: usize = 8;

/// What a data message of `payload` octets weighs in the sender's FIFO: its payload, and at least
/// [`MIN_WEIGHT`].
pub(crate) fn weight(payload: usize) -> usize {
    payload.max(MIN_WEIGHT)
}

/// What a fragment of a message that fits no frame carries beside its payload (channel.md §19).
#[derive(Clone, Debug)]
pub(crate) struct FragPart {
    /// Where this fragment's payload begins in the message.
    pub(crate) offset: u64,
    /// The message's whole payload length.
    pub(crate) total: u64,
    /// The sequence of the message's first fragment: it names the run.
    pub(crate) first_seq: u64,
    /// On the last fragment only: the whole payload (what a `Window` keeps).
    pub(crate) whole: Option<Bytes>,
    /// The node's bound on queued large messages, charged until the last fragment is gone.
    pub(crate) _charge: Option<Arc<Charge>>,
}

/// A message that took its sequence and waits to be written.
#[derive(Clone, Debug)]
pub(crate) struct Pending {
    /// The sequence the message took when it was emitted (the original one for a replay: a replay
    /// takes a new one, see `origin`).
    pub(crate) seq: u64,
    /// The name id.
    pub(crate) id: u64,
    /// The name's octets (a replay and the window's history need them whether or not this message
    /// carries them).
    pub(crate) name: Bytes,
    /// Whether the message carries the name inline.
    pub(crate) named: bool,
    /// Seconds the emission stands for, as the message says.
    pub(crate) stand: Option<u64>,
    /// Set for a replay: the original sequence.
    pub(crate) origin: Option<Origin>,
    /// The payload.
    pub(crate) payload: Bytes,
    /// Whether the message was already packed once into a frame the path's size fell under.
    pub(crate) repacked: bool,
    /// When the message was emitted (what the window's age counts from).
    pub(crate) at: Instant,
    /// Whether the message is in a frame being written (set by the writer, under the lock).
    pub(crate) inflight: bool,
    /// Set for a fragment of a message that fits no frame (channel.md §19). Boxed: an ordinary
    /// message does not carry the room of a fragment's fields in every queue entry (144 octets,
    /// not 208).
    pub(crate) frag: Option<Box<FragPart>>,
}

impl Pending {
    /// The message as the writer appends it.
    pub(crate) fn out(&self) -> OutMessage<'_> {
        OutMessage {
            name_id: self.id,
            name: self.named.then_some(&self.name[..]),
            stand_secs: self.stand,
            origin: self.origin,
            payload: &self.payload,
            frag: self.frag.as_ref().map(|f| (f.offset, f.total)),
        }
    }

    /// The octets this message takes inside a frame: its header, its name when it is inline, its
    /// payload (the codec's own count, [`OutMessage::encoded_len`]). A message the codec would
    /// refuse is counted at the most a message header takes.
    pub(crate) fn wire_len(&self) -> usize {
        self.out()
            .encoded_len(usize::MAX)
            .unwrap_or(limits::MESSAGE_OVERHEAD_MAX + self.payload.len())
    }

    /// Whether this is the first fragment of a message (or a message that is not fragmented).
    pub(crate) fn begins_message(&self) -> bool {
        self.frag.as_ref().is_none_or(|f| f.offset == 0)
    }
}

/// `Latest`: one slot per name id, in the order of the sequences.
#[derive(Default)]
pub(crate) struct LatestSet {
    /// Index = name id.
    slots: Vec<Option<Pending>>,
    /// `(sequence, id)` in the order of the sequences; an entry whose slot holds another sequence
    /// is a tombstone (the message was replaced, taken or moved).
    order: VecDeque<(u64, u32)>,
    live: usize,
    bytes: usize,
}

impl LatestSet {
    /// How many names have a message waiting.
    pub(crate) fn len(&self) -> usize {
        self.live
    }

    /// Whether nothing waits.
    pub(crate) fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// Payload octets waiting.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn is_live(&self, seq: u64, id: u32) -> bool {
        self.slots
            .get(id as usize)
            .and_then(|s| s.as_ref())
            .is_some_and(|p| p.seq == seq)
    }

    /// Put `message` in its name's slot. Returns the message it replaced, which is never sent.
    pub(crate) fn put(&mut self, message: Pending) -> Option<Pending> {
        let id = message.id as usize;
        if self.slots.len() <= id {
            self.slots.resize_with(id + 1, || None);
        }
        let entry = (message.seq, message.id as u32);
        match self.order.back() {
            Some(&(tail, _)) if tail > entry.0 => {
                let at = self.order.partition_point(|&(s, _)| s < entry.0);
                self.order.insert(at, entry);
            }
            _ => self.order.push_back(entry),
        }
        self.bytes += message.payload.len();
        let old = self.slots[id].replace(message);
        match &old {
            Some(old) => self.bytes -= old.payload.len(),
            None => self.live += 1,
        }
        if self.order.len() > 2 * self.live + 64 {
            let slots = &self.slots;
            self.order.retain(|&(seq, id)| {
                slots
                    .get(id as usize)
                    .and_then(|s| s.as_ref())
                    .is_some_and(|p| p.seq == seq)
            });
        }
        old
    }

    /// The message of name `id`, taken out.
    pub(crate) fn take(&mut self, id: u64) -> Option<Pending> {
        let old = self.slots.get_mut(id as usize)?.take()?;
        self.live -= 1;
        self.bytes -= old.payload.len();
        Some(old)
    }

    /// The message of name `id` and sequence `seq` was written: take it out, unless a newer one
    /// replaced it meanwhile (that one waits). Returns whether it was taken.
    pub(crate) fn commit(&mut self, id: u64, seq: u64) -> bool {
        if self.is_live(seq, id as u32) {
            self.take(id);
            true
        } else {
            false
        }
    }

    /// The message of name `id` if it holds sequence `seq` (not a newer one), taken out and no
    /// longer in a frame being written.
    pub(crate) fn take_if(&mut self, id: u64, seq: u64) -> Option<Pending> {
        if !self.is_live(seq, id as u32) {
            return None;
        }
        let mut p = self.take(id)?;
        p.inflight = false;
        Some(p)
    }

    /// Give the message of name `id` and sequence `old` the sequence `new` (a re-pack takes new
    /// sequences) and mark it repacked. Returns whether it was still waiting under `old`.
    pub(crate) fn resequence(&mut self, id: u64, old: u64, new: u64) -> bool {
        if !self.is_live(old, id as u32) {
            return false;
        }
        if let Some(p) = self.slots[id as usize].as_mut() {
            p.seq = new;
            p.repacked = true;
            p.inflight = false;
        }
        self.order.push_back((new, id as u32));
        true
    }

    /// The waiting messages, oldest sequence first.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Pending> + '_ {
        self.order.iter().filter_map(|&(seq, id)| {
            self.slots
                .get(id as usize)
                .and_then(|s| s.as_ref())
                .filter(|p| p.seq == seq)
        })
    }

    /// Forget the tombstones at the front.
    pub(crate) fn prune_front(&mut self) {
        while let Some(&(seq, id)) = self.order.front() {
            if self.is_live(seq, id) {
                break;
            }
            self.order.pop_front();
        }
    }

    /// The oldest waiting message that is not in a frame being written, taken out: what a full
    /// queue drops.
    pub(crate) fn pop_oldest(&mut self) -> Option<Pending> {
        self.prune_front();
        let slots = &self.slots;
        let at = self.order.iter().position(|&(seq, id)| {
            slots
                .get(id as usize)
                .and_then(|s| s.as_ref())
                .is_some_and(|p| p.seq == seq && !p.inflight)
        })?;
        let (_, id) = self.order.remove(at)?;
        self.take(u64::from(id))
    }

    /// The messages `(id, sequence)` are in a frame being written: a full queue does not drop
    /// them, and one a newer message replaces is not counted replaced (it is sent).
    pub(crate) fn mark_inflight(&mut self, sent: &[(u64, u64)]) {
        for &(id, seq) in sent {
            if let Some(Some(p)) = self.slots.get_mut(id as usize)
                && p.seq == seq
            {
                p.inflight = true;
            }
        }
    }

    /// The frame was not written: its messages are waiting again. Returns how many of them a
    /// newer message replaced meanwhile (those are not sent, and nothing else will count them).
    pub(crate) fn unmark_inflight(&mut self, sent: &[(u64, u64)]) -> usize {
        let mut replaced = 0;
        for &(id, seq) in sent {
            match self.slots.get_mut(id as usize) {
                Some(Some(p)) if p.seq == seq => p.inflight = false,
                _ => replaced += 1,
            }
        }
        replaced
    }

    /// A writer unwound with a frame in flight that may have left: every message in a frame
    /// being written is taken out (as `commit` takes the ones a frame carried), and how many
    /// were is returned.
    pub(crate) fn drop_inflight(&mut self) -> usize {
        let mut taken = 0;
        for id in 0..self.slots.len() {
            if self.slots[id].as_ref().is_some_and(|p| p.inflight) {
                self.take(id as u64);
                taken += 1;
            }
        }
        taken
    }

    /// A writer unwound before a frame was handed over: its messages wait again.
    pub(crate) fn unmark_all_inflight(&mut self) {
        for p in self.slots.iter_mut().flatten() {
            p.inflight = false;
        }
    }

    /// Every waiting message, taken out, oldest first.
    pub(crate) fn drain_all(&mut self) -> Vec<Pending> {
        let mut out = Vec::with_capacity(self.live);
        loop {
            self.prune_front();
            let Some((_, id)) = self.order.pop_front() else {
                break;
            };
            if let Some(p) = self.take(u64::from(id)) {
                out.push(p);
            }
        }
        out
    }
}

/// What the stream carries: data, and the control frames (which take a sequence each).
#[derive(Clone, Debug)]
pub(crate) enum Item {
    /// A message.
    Data(Pending),
    /// A `CONTROL` frame: its sequence and its record.
    Control {
        /// The frame's sequence.
        seq: u64,
        /// The encoded record.
        body: Bytes,
    },
    /// A `CHECKPOINT` frame: it holds its place in the order of the sequences, and is written (the
    /// frames it lists taken from the ring, hashed and signed) when it reaches the head, so it
    /// lists every frame sent before it.
    Checkpoint {
        /// The frame's sequence.
        seq: u64,
    },
}

impl Item {
    /// The sequence the item took.
    pub(crate) fn seq(&self) -> u64 {
        match self {
            Item::Data(p) => p.seq,
            Item::Control { seq, .. } | Item::Checkpoint { seq } => *seq,
        }
    }
}

/// The FIFO of the stream: items in the order of their sequences.
#[derive(Default)]
pub(crate) struct Fifo {
    items: VecDeque<Item>,
    data_bytes: usize,
    /// The first this many items are in a frame being written.
    inflight: usize,
    /// Items that are fragments (so a queue with none skips the scans below).
    frags: usize,
    /// Items that are checkpoints, the one in a frame being written included.
    checkpoints: u32,
    /// Frames the items pushed since the last checkpoint item will take (see
    /// [`Self::frames_since_checkpoint`]), and the messages in the one still open to the next.
    cut_frames: usize,
    cut_run: usize,
    /// The frame octets the items pushed since the last checkpoint item will take, as far as
    /// they are known when they are queued (see [`Self::octets_since_checkpoint`]).
    cut_octets: usize,
}

impl Fifo {
    /// Items waiting, written ones excluded once committed.
    #[cfg_attr(not(any(test, feature = "attach")), allow(dead_code))]
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing waits.
    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// What the data waiting weighs, those in a frame being written included: what `queue_bytes`
    /// bounds. A message weighs its payload, or [`MIN_WEIGHT`] if that is less ([`weight`]), so
    /// a queue of empty or one-octet messages is no longer than one of 8-octet messages.
    pub(crate) fn data_bytes(&self) -> usize {
        self.data_bytes
    }

    /// What the data that a full queue may drop weighs: all but a frame being written, and
    /// all but the rest of a message that has begun to be written (a message is dropped whole or
    /// kept whole, channel.md §19.4).
    pub(crate) fn evictable_bytes(&self) -> usize {
        let mut run = None;
        let mut sum = 0;
        for item in self.items.iter().skip(self.inflight) {
            let Item::Data(p) = item else { continue };
            match &p.frag {
                None => sum += weight(p.payload.len()),
                Some(f) => {
                    if f.offset == 0 {
                        run = Some(f.first_seq);
                    }
                    if run == Some(f.first_seq) {
                        sum += weight(p.payload.len());
                    }
                }
            }
        }
        sum
    }

    /// Whether any queued item is a fragment.
    pub(crate) fn has_fragments(&self) -> bool {
        self.frags > 0
    }

    /// How many checkpoints wait, the one in a frame being written included.
    pub(crate) fn checkpoints(&self) -> u32 {
        self.checkpoints
    }

    fn forget(&mut self, p: &Pending) {
        self.data_bytes -= weight(p.payload.len());
        if p.frag.is_some() {
            self.frags -= 1;
        }
    }

    /// Append at the end.
    pub(crate) fn push(&mut self, item: Item) {
        match &item {
            Item::Data(p) => {
                self.data_bytes += weight(p.payload.len());
                if p.frag.is_some() {
                    self.frags += 1;
                    // A fragment is a frame of its own, cut by the checkpoints of its run
                    // (channel.md §19.4 item 3), not by the octets counted here.
                    self.cut_frames += 1;
                    self.cut_run = 0;
                } else {
                    self.cut_octets += p.wire_len();
                    if self.cut_run > 0 && self.cut_run < limits::MESSAGES_PER_FRAME {
                        // The frame the last message opened takes this one too.
                        self.cut_run += 1;
                    } else {
                        self.cut_frames += 1;
                        self.cut_run = 1;
                        self.cut_octets += limits::FRAME_OVERHEAD;
                    }
                }
            }
            Item::Control { body, .. } => {
                self.cut_frames += 1;
                self.cut_run = 0;
                self.cut_octets += limits::FRAME_OVERHEAD + body.len();
            }
            Item::Checkpoint { .. } => {
                self.checkpoints += 1;
                self.cut_frames = 0;
                self.cut_run = 0;
                self.cut_octets = 0;
            }
        }
        self.items.push_back(item);
    }

    /// The frames the items pushed since the last checkpoint item will take, as far as their
    /// number goes: a control frame, a fragment and a run of up to 255 consecutive messages are
    /// a frame each. What a checkpoint queued now would have ahead of it (control frames weigh
    /// nothing in [`Self::data_bytes`], so the bytes do not bound them).
    pub(crate) fn frames_since_checkpoint(&self) -> usize {
        self.cut_frames
    }

    /// The frame octets the items pushed since the last checkpoint item will take: the messages'
    /// own encoding (their name when it is inline, [`Pending::wire_len`]), a header and a tag
    /// for each frame, a control frame whole. What a checkpoint queued now would have ahead of
    /// it **on the wire**, which [`Self::data_bytes`] does not say (a message weighs its payload
    /// or 8, and its name travels in the clear of that: 131,072 messages of 8 octets under a
    /// 255-octet name are 34 MiB of frames), and what a receiver holds uncovered until it
    /// arrives. The fragments of a message are cut by their own checkpoints and are not counted.
    pub(crate) fn octets_since_checkpoint(&self) -> usize {
        self.cut_octets
    }

    /// The items in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Item> + '_ {
        self.items.iter()
    }

    /// The first `n` items are in a frame being written: they are not dropped.
    pub(crate) fn mark_inflight(&mut self, n: usize) {
        self.inflight = n.min(self.items.len());
    }

    /// The frame was written: remove its `inflight` items, handing each to `each`.
    pub(crate) fn finish(&mut self, mut each: impl FnMut(Item)) {
        for _ in 0..self.inflight {
            if let Some(item) = self.items.pop_front() {
                match &item {
                    Item::Data(p) => self.forget(p),
                    Item::Checkpoint { .. } => self.checkpoints -= 1,
                    Item::Control { .. } => {}
                }
                each(item);
            }
        }
        self.inflight = 0;
    }

    /// The frame being written was not: its items stay.
    pub(crate) fn unmark(&mut self) {
        self.inflight = 0;
    }

    /// Drop the oldest data message that is not in a frame being written and has not begun to
    /// be written (control frames are never dropped): all its fragments when it is fragmented.
    /// `None` when there is none.
    pub(crate) fn evict_oldest_data(&mut self) -> Option<Pending> {
        let mut run = None;
        let mut at = None;
        for (i, item) in self.items.iter().enumerate().skip(self.inflight) {
            let Item::Data(p) = item else { continue };
            match &p.frag {
                None => {
                    at = Some((i, None));
                    break;
                }
                Some(f) => {
                    if f.offset == 0 {
                        run = Some(f.first_seq);
                    }
                    if run == Some(f.first_seq) {
                        at = Some((i, run));
                        break;
                    }
                }
            }
        }
        let (at, run) = at?;
        let first = match self.items.remove(at) {
            Some(Item::Data(p)) => p,
            _ => return None,
        };
        self.forget(&first);
        if let Some(run) = run {
            self.remove_run(run);
        }
        Some(first)
    }

    /// Remove every fragment of the run that began at `first_seq`, and the checkpoints between
    /// them: they were queued with the run (channel.md §19.4 item 3), cut nothing once it is gone,
    /// and left behind they are written, each signed, before what was queued after them (control
    /// items between the fragments stay). The run has not begun: all its fragments are queued.
    fn remove_run(&mut self, first_seq: u64) {
        let of_run = |item: &Item| match item {
            Item::Data(p) => p.frag.as_ref().is_some_and(|f| f.first_seq == first_seq),
            _ => false,
        };
        let Some(lo) = self.items.iter().position(of_run) else {
            return;
        };
        let hi = self.items.iter().rposition(of_run).unwrap_or(lo);
        let (mut bytes, mut n, mut checkpoints, mut at) = (0usize, 0usize, 0u32, 0usize);
        self.items.retain(|item| {
            let i = at;
            at += 1;
            match item {
                Item::Data(p) if of_run(item) => {
                    bytes += weight(p.payload.len());
                    n += 1;
                    false
                }
                Item::Checkpoint { .. } if lo < i && i < hi => {
                    checkpoints += 1;
                    false
                }
                _ => true,
            }
        });
        self.data_bytes -= bytes;
        self.frags -= n;
        self.checkpoints -= checkpoints;
    }

    /// A newer message of name `id` replaces the older ones that have not begun to be written:
    /// remove their fragments. Returns how many messages that was.
    pub(crate) fn remove_unstarted_runs(&mut self, id: u64) -> usize {
        if self.frags == 0 {
            return 0;
        }
        let runs: Vec<u64> = self
            .items
            .iter()
            .skip(self.inflight)
            .filter_map(|item| match item {
                Item::Data(p) if p.id == id => p
                    .frag
                    .as_ref()
                    .filter(|f| f.offset == 0)
                    .map(|f| f.first_seq),
                _ => None,
            })
            .collect();
        for run in &runs {
            self.remove_run(*run);
        }
        runs.len()
    }

    /// Everything, taken out (the channel is gone or the carrier closed).
    pub(crate) fn drain_all(&mut self) -> Vec<Item> {
        self.inflight = 0;
        self.data_bytes = 0;
        self.frags = 0;
        self.checkpoints = 0;
        self.cut_run = 0;
        self.cut_octets = 0;
        self.items.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(seq: u64, id: u64, payload: &'static [u8]) -> Pending {
        Pending {
            seq,
            id,
            name: Bytes::new(),
            named: false,
            stand: None,
            origin: None,
            payload: Bytes::from_static(payload),
            repacked: false,
            at: Instant::now(),
            inflight: false,
            frag: None,
        }
    }

    fn seqs(set: &LatestSet) -> Vec<u64> {
        set.iter().map(|p| p.seq).collect()
    }

    #[test]
    fn a_newer_message_replaces_an_unsent_older_one_of_its_name_and_moves_to_the_back() {
        let mut set = LatestSet::default();
        assert!(set.put(msg(1, 1, b"a1")).is_none());
        assert!(set.put(msg(2, 2, b"b1")).is_none());
        assert!(set.put(msg(3, 3, b"c1")).is_none());
        let old = set.put(msg(4, 2, b"b2")).expect("b1 was replaced");
        assert_eq!(old.seq, 2);
        assert_eq!(seqs(&set), [1, 3, 4], "the replaced sequence is never sent");
        assert_eq!(set.len(), 3);
        assert_eq!(set.bytes(), 6);
    }

    #[test]
    fn a_commit_takes_what_was_sent_and_leaves_a_message_that_replaced_it_meanwhile() {
        let mut set = LatestSet::default();
        set.put(msg(1, 1, b"a1"));
        set.put(msg(2, 2, b"b1"));
        // The frame carrying a1 and b1 is being sealed; b2 arrives.
        set.put(msg(3, 2, b"b2"));
        assert!(set.commit(1, 1));
        assert!(!set.commit(2, 2), "b1 was replaced: b2 still waits");
        assert_eq!(seqs(&set), [3]);
        assert!(set.commit(2, 3));
        assert!(set.is_empty());
        assert_eq!(set.bytes(), 0);
    }

    #[test]
    fn replacements_do_not_grow_the_order_without_bound() {
        let mut set = LatestSet::default();
        for seq in 1..=10_000u64 {
            set.put(msg(seq, 1 + seq % 3, b"x"));
        }
        assert_eq!(set.len(), 3);
        assert!(set.order.len() <= 2 * 3 + 64 + 1, "{}", set.order.len());
        assert_eq!(seqs(&set), [9_998, 9_999, 10_000]);
    }

    #[test]
    fn a_resequenced_message_goes_to_the_back_under_its_new_sequence() {
        let mut set = LatestSet::default();
        set.put(msg(1, 1, b"a"));
        set.put(msg(2, 2, b"b"));
        assert!(set.resequence(1, 1, 3));
        assert!(!set.resequence(1, 1, 4), "it holds 3 now");
        assert_eq!(seqs(&set), [2, 3]);
        assert!(set.iter().find(|p| p.id == 1).unwrap().repacked);
        // One a newer emission replaced is not resequenced.
        set.put(msg(4, 2, b"b2"));
        assert!(!set.resequence(2, 2, 5));
    }

    #[test]
    fn a_message_moved_in_from_another_set_keeps_the_order_of_the_sequences() {
        let mut set = LatestSet::default();
        set.put(msg(5, 1, b"a"));
        set.put(msg(3, 2, b"b"));
        assert_eq!(seqs(&set), [3, 5]);
    }

    #[test]
    fn the_oldest_is_dropped_first_and_drain_empties_in_order() {
        let mut set = LatestSet::default();
        set.put(msg(1, 1, b"a"));
        set.put(msg(2, 2, b"b"));
        set.put(msg(3, 1, b"a2"));
        assert_eq!(set.pop_oldest().unwrap().seq, 2);
        let rest: Vec<u64> = set.drain_all().iter().map(|p| p.seq).collect();
        assert_eq!(rest, [3]);
        assert!(set.pop_oldest().is_none());
    }

    #[test]
    fn the_fifo_never_drops_a_control_frame_or_a_message_in_a_frame_being_written() {
        let mut fifo = Fifo::default();
        fifo.push(Item::Data(msg(1, 1, b"aa")));
        fifo.push(Item::Control {
            seq: 2,
            body: Bytes::from_static(b"\x04"),
        });
        fifo.push(Item::Data(msg(3, 1, b"bb")));
        fifo.push(Item::Data(msg(4, 1, b"cc")));
        assert_eq!(
            fifo.data_bytes(),
            3 * weight(2),
            "a payload and its overhead each"
        );
        fifo.mark_inflight(1);
        assert_eq!(
            fifo.evict_oldest_data().unwrap().seq,
            3,
            "1 is in flight, 2 is control"
        );
        assert_eq!(fifo.data_bytes(), 2 * weight(2));
        let mut done = Vec::new();
        fifo.finish(|item| done.push(item.seq()));
        assert_eq!(done, [1]);
        assert_eq!(fifo.data_bytes(), weight(2));
        assert_eq!(fifo.evict_oldest_data().unwrap().seq, 4);
        assert!(
            fifo.evict_oldest_data().is_none(),
            "only the control frame is left"
        );
        assert_eq!(fifo.len(), 1);
    }

    /// A queue entry is what the 131,072 messages the FIFO's bound allows pin (`MIN_WEIGHT`), and
    /// what the producer copies in and out for each message: a fragment's fields are boxed, so an
    /// ordinary message does not carry their room (an entry of 208 octets, 27 MiB at the bound,
    /// cost the sender about 3 % of its time for each 8-octet message).
    #[test]
    fn a_queue_entry_stays_under_160_octets() {
        assert!(
            std::mem::size_of::<Item>() <= 160,
            "a queue entry is {} octets",
            std::mem::size_of::<Item>()
        );
    }
}
