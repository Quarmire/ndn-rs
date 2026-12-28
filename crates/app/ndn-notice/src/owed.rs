//! What is still to be fetched for one device's notices, or for one writer's versions
//! (`docs/specs/notice.md`, What is owed): each name with its own pause, asked in order.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use ndn_packet::Name;

use crate::rt::Instant;

/// The pause after a round of sources brought nothing, doubling up to the longest.
const PAUSE: Duration = Duration::from_millis(250);
const PAUSE_MAX: Duration = Duration::from_secs(64);

/// `base` doubled `tries` times, at most `max`.
pub(crate) fn doubled(base: Duration, tries: u32, max: Duration) -> Duration {
    base.saturating_mul(1 << tries.min(16)).min(max)
}

/// One thing to fetch.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Owe {
    /// The device's notice of this number, by its digest when a held one names it.
    Notice(u64, Option<[u8; 32]>),
    /// A version, by the full name a notice lists, or by its own Name.
    Version(Name),
    /// The value in pieces of a held version.
    Value(Name),
    /// A certificate, by the KeyLocator's Name.
    Cert(Name),
}

/// The order things are asked in: notices, then `pol`, `acl` and `key` versions and what held
/// versions wait for, then data; within each the newest notice's first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Rank(pub u8, pub Reverse<u64>, pub usize);

#[derive(Clone, Copy, Debug)]
struct Item {
    rank: Rank,
    tries: u32,
    state: Where,
    /// Something changed while it was asked for: no pause after that.
    eased: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Where {
    Ready,
    Asking,
    Paused(Instant),
    /// Not asked until something happens ([`Queue::unpark`]).
    Parked,
}

#[derive(Debug, Default)]
pub(crate) struct Queue {
    items: HashMap<Owe, Item>,
    ready: BTreeMap<(Rank, Owe), ()>,
    paused: BTreeSet<(Instant, Owe)>,
}

impl Queue {
    /// `what` is owed; a no-op when it is already.
    pub(crate) fn add(&mut self, what: Owe, rank: Rank) {
        if self.items.contains_key(&what) {
            return;
        }
        self.ready.insert((rank, what.clone()), ());
        let state = Where::Ready;
        let item = Item {
            rank,
            tries: 0,
            state,
            eased: false,
        };
        self.items.insert(what, item);
    }

    pub(crate) fn remove(&mut self, what: &Owe) {
        if let Some(i) = self.items.remove(what) {
            self.unlist(what, i);
        }
    }

    fn unlist(&mut self, what: &Owe, i: Item) {
        match i.state {
            Where::Ready => {
                self.ready.remove(&(i.rank, what.clone()));
            }
            Where::Paused(at) => {
                self.paused.remove(&(at, what.clone()));
            }
            Where::Asking | Where::Parked => {}
        }
    }

    /// Exactly `wanted` is owed of what `of` selects.
    pub(crate) fn reset(&mut self, of: impl Fn(&Owe) -> bool, wanted: Vec<(Owe, Rank)>) {
        let keep: BTreeSet<&Owe> = wanted.iter().map(|(w, _)| w).collect();
        let gone: Vec<Owe> = (self.items.keys())
            .filter(|w| of(w) && !keep.contains(w))
            .cloned()
            .collect();
        for w in gone {
            self.remove(&w);
        }
        for (w, r) in wanted {
            self.add(w, r);
        }
    }

    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// The next thing to ask for, and whether it is for the first time.
    pub(crate) fn start(&mut self) -> Option<(Owe, bool)> {
        let ((_, what), ()) = self.ready.pop_first()?;
        let i = self.items.get_mut(&what)?;
        i.state = Where::Asking;
        Some((what, i.tries == 0))
    }

    /// `what` was asked for and is still owed. Only of the ask in flight: one owed anew since
    /// then waits for its own.
    pub(crate) fn missed(&mut self, what: &Owe, now: Instant) {
        if let Some(i) = self
            .items
            .get_mut(what)
            .filter(|i| i.state == Where::Asking)
        {
            let at = now + doubled(PAUSE, i.tries, PAUSE_MAX);
            i.tries += 1;
            if std::mem::take(&mut i.eased) {
                i.state = Where::Ready;
                self.ready.insert((i.rank, what.clone()), ());
                return;
            }
            i.state = Where::Paused(at);
            self.paused.insert((at, what.clone()));
        }
    }

    /// `what` is not asked for again before something happens.
    pub(crate) fn park(&mut self, what: &Owe) {
        if let Some(i) = self
            .items
            .get_mut(what)
            .filter(|i| i.state == Where::Asking)
        {
            i.state = Where::Parked;
        }
    }

    pub(crate) fn unpark(&mut self) {
        for (w, i) in &mut self.items {
            if i.state == Where::Parked {
                i.state = Where::Ready;
                self.ready.insert((i.rank, w.clone()), ());
            }
        }
    }

    /// Every pause ends, and there is none after what is asked for now. Whether that is new for
    /// anything.
    pub(crate) fn ease(&mut self) -> bool {
        let mut any = !self.paused.is_empty();
        for (_, w) in std::mem::take(&mut self.paused) {
            if let Some(i) = self.items.get_mut(&w) {
                i.state = Where::Ready;
                self.ready.insert((i.rank, w), ());
            }
        }
        let asking = |i: &&mut Item| i.state == Where::Asking && !i.eased;
        for i in self.items.values_mut().filter(asking) {
            i.eased = true;
            any = true;
        }
        any
    }

    /// The pauses over by `now` end.
    pub(crate) fn wake(&mut self, now: Instant) {
        while let Some((at, _)) = self.paused.first()
            && *at <= now
            && let Some((_, w)) = self.paused.pop_first()
            && let Some(i) = self.items.get_mut(&w)
        {
            i.state = Where::Ready;
            self.ready.insert((i.rank, w), ());
        }
    }

    /// When the next pause ends.
    pub(crate) fn next(&self) -> Option<Instant> {
        self.paused.first().map(|(at, _)| *at)
    }

    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    pub(crate) fn versions(&self) -> impl Iterator<Item = &Name> {
        self.items.keys().filter_map(|w| match w {
            Owe::Version(n) => Some(n),
            _ => None,
        })
    }
}
