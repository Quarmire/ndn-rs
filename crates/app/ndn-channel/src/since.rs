//! Which sequences a channel gave **since** a frame was read. A frame that can change how others are
//! read (it binds a name, it is a piece of a message) and turns out not to be the sender's takes back
//! all of them: whatever came out after it may have come out wrong. The order that counts is that in
//! which the receiver read the frames; a false one may carry any sequence.
//!
//! For each frame read, counted from 1, that gave something: [`Since::gave`]. Only the lowest and the
//! highest sequence since a frame are asked for, so of what was given only the entries are kept that
//! are the lowest or the highest of all from them on: usually one of the one kind, and as many of the
//! other as messages were given while a frame of the kind above waits to be proven.

use std::collections::VecDeque;

/// The most entries kept of a kind. Past it the two oldest are joined: what is answered for a frame
/// between them then reaches further back than it need.
const ENTRIES_MAX: usize = 4_096;

/// See the module.
#[derive(Default)]
pub(crate) struct Since {
    /// `(frame, sequence)`, both rising: the lowest given by it or later.
    low: VecDeque<(u64, u64)>,
    /// `(frame, sequence)`, the sequences falling: the highest given by it or later.
    high: VecDeque<(u64, u64)>,
}

impl Since {
    /// The `nth` frame read, the last so far, gave the sequences `from` to `to`.
    pub(crate) fn gave(&mut self, nth: u64, (from, to): (u64, u64)) {
        while self.low.back().is_some_and(|(_, seq)| *seq >= from) {
            self.low.pop_back();
        }
        self.low.push_back((nth, from));
        while self.high.back().is_some_and(|(_, seq)| *seq <= to) {
            self.high.pop_back();
        }
        self.high.push_back((nth, to));
        for kept in [&mut self.low, &mut self.high] {
            if kept.len() > ENTRIES_MAX
                && let Some((_, seq)) = kept.pop_front()
                && let Some(next) = kept.front_mut()
            {
                next.1 = seq;
            }
        }
    }

    /// The lowest and the highest sequence given by the `nth` frame read or a later one.
    pub(crate) fn after(&self, nth: u64) -> Option<(u64, u64)> {
        let of = |kept: &VecDeque<(u64, u64)>| {
            let at = kept.partition_point(|(frame, _)| *frame < nth);
            kept.get(at).map(|(_, seq)| *seq)
        };
        Some((of(&self.low)?, of(&self.high)?))
    }

    /// Nobody asks for a frame before the `nth` any more; none: for no frame read so far.
    pub(crate) fn forget(&mut self, nth: Option<u64>) {
        for kept in [&mut self.low, &mut self.high] {
            match nth {
                None => kept.clear(),
                Some(nth) => {
                    while kept.front().is_some_and(|(frame, _)| *frame < nth) {
                        kept.pop_front();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// The answer is that of the whole list, whatever was given and forgotten.
        #[test]
        fn the_ends_since_a_frame_are_those_of_all_that_was_given(
            given in prop::collection::vec((0u64..50, 0u64..4), 1..60),
            from in 0u64..60,
            forgotten in 0u64..60,
        ) {
            let mut since = Since::default();
            for (at, (seq, more)) in given.iter().enumerate() {
                since.gave(at as u64, (*seq, seq + more));
            }
            since.forget(Some(forgotten.min(from)));
            let after = given.iter().skip(from as usize);
            let low = after.clone().map(|(seq, _)| *seq).min();
            let high = after.map(|(seq, more)| seq + more).max();
            prop_assert_eq!(since.after(from), low.zip(high));
            since.forget(None);
            prop_assert_eq!(since.after(0), None);
        }
    }

    /// The memory is bounded, and what is joined answers no less than it should.
    #[test]
    fn what_is_kept_is_bounded_and_never_answers_too_little() {
        let mut since = Since::default();
        for at in 0..3 * ENTRIES_MAX as u64 {
            since.gave(at, (at, at));
        }
        assert_eq!(since.low.len(), ENTRIES_MAX);
        let (low, high) = since.after(10).unwrap();
        assert!(low <= 10 && high == 3 * ENTRIES_MAX as u64 - 1);
        assert_eq!(since.after(high), Some((high, high)));
    }
}
