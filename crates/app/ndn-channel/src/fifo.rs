//! The bounded FIFO of a `Reliable` or `Window` receiver (docs/specs/channel.md, The receiver's
//! queues): every message in the channel's order, at most `queue_bytes` queued, and a `Lagged`
//! entry in the place where messages are known to be missing.
//!
//! A queued message weighs what it pins plus [`ENTRY_OVERHEAD`] (the receiver passes the octets of
//! the frame a message shares, or its own payload when it was copied out of a large frame), so a
//! flood of empty messages, or of tiny ones in padded frames, is bounded too. When
//! [`Fifo::is_full`] says it is, the caller stops taking frames from the stream (back pressure).
//! What the reader is told about messages it was given stands in the queue behind them and weighs an
//! entry, so it is bounded like them.

use std::collections::VecDeque;

use super::api::Notice;

/// What a queued message costs beyond its payload.
pub(crate) const ENTRY_OVERHEAD: usize = 64;

/// The bound: 1 MiB.
pub(crate) const QUEUE_BYTES: usize = 1 << 20;

/// One place in the queue.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Entry<T> {
    /// A message.
    Item(T),
    /// That many messages are missing here.
    Lagged(u64),
    /// Something to tell of what came before.
    Note(Box<Notice>),
}

struct Weighed<T> {
    entry: Entry<T>,
    weight: usize,
}

/// The queue.
pub(crate) struct Fifo<T> {
    queue: VecDeque<Weighed<T>>,
    bytes: usize,
    cap: usize,
}

impl<T> Fifo<T> {
    /// An empty queue holding at most `cap` bytes (see [`ENTRY_OVERHEAD`]).
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            bytes: 0,
            cap: cap.max(1),
        }
    }

    /// The weight of a message of `payload` octets.
    pub(crate) const fn weight(payload: usize) -> usize {
        payload.saturating_add(ENTRY_OVERHEAD)
    }

    /// Queued bytes.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Queued entries.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether the queue is at or over its bound: a caller that applies back pressure takes no
    /// further frame while this holds. The bound can be passed by the one frame in hand when the
    /// last check was made, never by more.
    pub(crate) fn is_full(&self) -> bool {
        self.bytes >= self.cap
    }

    /// Whether a message of `payload` octets stays within the bound when queued, or the queue
    /// holds nothing (one message over the bound is taken alone, as the sender's own queue takes
    /// one): a caller that waits for room before it queues (the local feed) queues no message
    /// for which this is false.
    pub(crate) fn fits(&self, payload: usize) -> bool {
        self.bytes == 0 || self.bytes.saturating_add(Self::weight(payload)) <= self.cap
    }

    /// Queue a message of `payload` octets at the back, bound or not (the caller applies its
    /// policy first).
    pub(crate) fn push(&mut self, item: T, payload: usize) {
        let weight = Self::weight(payload);
        self.bytes += weight;
        self.queue.push_back(Weighed {
            entry: Entry::Item(item),
            weight,
        });
    }

    /// `missed` messages are missing at the back (a gap in the sequence): a `Lagged` entry joins
    /// a `Lagged` entry already at the back.
    pub(crate) fn lagged(&mut self, missed: u64) {
        if missed == 0 {
            return;
        }
        if let Some(Weighed {
            entry: Entry::Lagged(n),
            ..
        }) = self.queue.back_mut()
        {
            *n += missed;
        } else {
            self.queue.push_back(Weighed {
                entry: Entry::Lagged(missed),
                weight: 0,
            });
        }
    }

    /// `note` is told once what is queued now was read.
    pub(crate) fn note(&mut self, note: Notice) {
        self.bytes += ENTRY_OVERHEAD;
        self.queue.push_back(Weighed {
            entry: Entry::Note(Box::new(note)),
            weight: ENTRY_OVERHEAD,
        });
    }

    /// The oldest entry.
    pub(crate) fn pop(&mut self) -> Option<Entry<T>> {
        let w = self.queue.pop_front()?;
        self.bytes -= w.weight;
        Some(w.entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: usize = ENTRY_OVERHEAD;

    #[test]
    fn messages_come_out_in_the_order_they_went_in_and_bytes_are_counted() {
        let mut q = Fifo::new(1_000);
        q.push("a", 10);
        q.push("b", 20);
        assert_eq!(q.bytes(), 30 + 2 * W);
        assert_eq!(q.pop(), Some(Entry::Item("a")));
        assert_eq!(q.bytes(), 20 + W);
        assert_eq!(q.pop(), Some(Entry::Item("b")));
        assert_eq!(q.bytes(), 0);
        assert!(q.pop().is_none());
    }

    #[test]
    fn the_queue_says_it_is_full_at_its_bound_and_not_before() {
        let mut q = Fifo::new(3 * W);
        q.push(1, 0);
        q.push(2, 0);
        assert!(!q.is_full());
        q.push(3, 0);
        assert!(q.is_full(), "back pressure starts at the bound");
        q.pop();
        assert!(!q.is_full());
    }

    #[test]
    fn lagged_entries_merge_and_weigh_nothing() {
        let mut q: Fifo<u8> = Fifo::new(100);
        q.lagged(2);
        q.lagged(3);
        q.lagged(0);
        assert_eq!(q.len(), 1);
        assert_eq!(q.bytes(), 0);
        assert_eq!(q.pop(), Some(Entry::Lagged(5)));
    }

    #[test]
    fn one_message_larger_than_the_bound_fits_when_the_queue_is_empty_and_only_then() {
        let mut q = Fifo::new(100);
        assert!(q.fits(10_000));
        q.push("small", 0);
        assert!(!q.fits(10_000));
        assert!(!q.fits(0), "two entries weigh 128");
        q.pop();
        q.push("big", 10_000);
        assert!(!q.fits(0));
        assert_eq!(q.pop(), Some(Entry::Item("big")));
    }
}
