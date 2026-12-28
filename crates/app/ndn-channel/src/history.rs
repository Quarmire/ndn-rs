//! What a sender keeps for receivers that join later (docs/specs/channel.md, Modes): the window
//! of a `Window` channel. Pure state; every operation takes the instant it happens at.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;

use crate::rt::Instant;

/// What a `Window` channel's sender keeps and replays to a joiner: the least of the three limits
/// holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Window {
    /// The most messages kept.
    pub(crate) messages: usize,
    /// The most payload octets kept.
    pub(crate) bytes: usize,
    /// How long a message stays in the window.
    pub(crate) age: Duration,
}

impl Window {
    /// The last `n` messages (1 to 4,096), 1 MiB, 10 s, whichever is least.
    pub(crate) fn of(n: u32) -> Window {
        Window {
            messages: n.clamp(1, 4_096) as usize,
            bytes: 1 << 20,
            age: Duration::from_secs(10),
        }
    }
}

/// A message the window holds: what was sent.
#[derive(Clone, Debug)]
pub(crate) struct Held {
    /// The sequence it went out under.
    pub(crate) seq: u64,
    /// The name's octets.
    pub(crate) name: Bytes,
    /// The payload.
    pub(crate) payload: Bytes,
    /// When it was sent.
    pub(crate) at: Instant,
}

/// The last messages a `Window` sender sent: at most `messages`, `bytes` and `age`, whichever is
/// least.
#[derive(Default)]
pub(crate) struct History {
    items: VecDeque<Held>,
    bytes: usize,
}

impl History {
    /// Messages held.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    /// Payload octets held.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn prune(&mut self, window: &Window, now: Instant) {
        while let Some(front) = self.items.front() {
            let over = self.items.len() > window.messages
                || self.bytes > window.bytes
                || now.saturating_duration_since(front.at) > window.age;
            if !over {
                break;
            }
            if let Some(gone) = self.items.pop_front() {
                self.bytes -= gone.payload.len();
            }
        }
    }

    /// Hold a message that was just sent; the oldest that no longer fit the window are forgotten.
    /// A message over the window's octets is not kept, and the older ones stay: pushing it first
    /// would prune everything before it.
    pub(crate) fn record(&mut self, held: Held, window: &Window, now: Instant) {
        if held.payload.len() > window.bytes {
            return;
        }
        self.bytes += held.payload.len();
        self.items.push_back(held);
        self.prune(window, now);
    }

    /// What a joiner that needs everything from `since` on (everything held when `None`) is given,
    /// oldest first.
    pub(crate) fn since(&mut self, since: Option<u64>, window: &Window, now: Instant) -> Vec<Held> {
        self.prune(window, now);
        self.items
            .iter()
            .filter(|h| since.is_none_or(|s| h.seq >= s))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(seq: u64, len: usize, at: Instant) -> Held {
        Held {
            seq,
            name: Bytes::from_static(b"n"),
            payload: Bytes::from(vec![0u8; len]),
            at,
        }
    }

    fn window(messages: usize, bytes: usize, secs: u64) -> Window {
        Window {
            messages,
            bytes,
            age: Duration::from_secs(secs),
        }
    }

    #[test]
    fn a_window_is_1_to_4096_messages() {
        for (asked, messages) in [(0, 1), (1, 1), (4_096, 4_096), (4_097, 4_096)] {
            assert_eq!(Window::of(asked), window(messages, 1 << 20, 10));
        }
    }

    #[test]
    fn a_window_keeps_the_least_of_its_messages_bytes_and_age() {
        let t0 = Instant::now();
        // Messages: the last 3 of 5.
        let w = window(3, 1 << 20, 10);
        let mut h = History::default();
        for seq in 1..=5 {
            h.record(held(seq, 10, t0), &w, t0);
        }
        assert_eq!(
            h.since(None, &w, t0)
                .iter()
                .map(|x| x.seq)
                .collect::<Vec<_>>(),
            [3, 4, 5]
        );
        // Bytes: 100-octet messages in a 250-octet window leave two.
        let w = window(256, 250, 10);
        let mut h = History::default();
        for seq in 1..=5 {
            h.record(held(seq, 100, t0), &w, t0);
        }
        assert_eq!(h.len(), 2);
        assert_eq!(h.bytes(), 200);
        // Age: a message older than the window goes, the newer stay.
        let w = window(256, 1 << 20, 10);
        let mut h = History::default();
        h.record(held(1, 1, t0), &w, t0);
        h.record(
            held(2, 1, t0 + Duration::from_secs(6)),
            &w,
            t0 + Duration::from_secs(6),
        );
        let at = t0 + Duration::from_secs(11);
        assert_eq!(
            h.since(None, &w, at)
                .iter()
                .map(|x| x.seq)
                .collect::<Vec<_>>(),
            [2]
        );
        assert_eq!(h.bytes(), 1);
        // A joiner that needs from a sequence on gets that and later.
        let mut h = History::default();
        for seq in 1..=5 {
            h.record(held(seq, 1, t0), &w, t0);
        }
        assert_eq!(
            h.since(Some(4), &w, t0)
                .iter()
                .map(|x| x.seq)
                .collect::<Vec<_>>(),
            [4, 5]
        );
        assert!(h.since(Some(9), &w, t0).is_empty());
    }

    #[test]
    fn a_message_larger_than_the_window_is_not_kept() {
        let t0 = Instant::now();
        let w = window(256, 50, 10);
        let mut h = History::default();
        h.record(held(1, 100, t0), &w, t0);
        assert_eq!(h.len(), 0);
        assert_eq!(h.bytes(), 0);
    }

    /// A message that no window could hold is not kept and costs the older messages nothing: it
    /// is refused before it is pushed, not pushed and pruned from the front (which would evict
    /// everything older first).
    #[test]
    fn a_message_larger_than_the_window_leaves_the_older_messages_held() {
        let t0 = Instant::now();
        let w = window(256, 250, 10);
        let mut h = History::default();
        for seq in 1..=2 {
            h.record(held(seq, 100, t0), &w, t0);
        }
        h.record(held(3, 251, t0), &w, t0);
        assert_eq!(
            h.since(None, &w, t0)
                .iter()
                .map(|x| x.seq)
                .collect::<Vec<_>>(),
            [1, 2],
            "the oversize message evicted the messages the window could hold"
        );
        assert_eq!(h.bytes(), 200);
    }
}
