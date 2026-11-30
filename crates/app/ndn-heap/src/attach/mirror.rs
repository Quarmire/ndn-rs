//! What an attached `Heap` answers without a round trip (`SHAPES-ATTACH.md` §4.10): the state
//! mirror, and the set of entries this handle was told are applied.
//!
//! **The mirror** is the last `SPACE_STATE` the holder pushed for the space. `members()`,
//! `ready()`, `epoch()` and the rest read it; a state feed of an attached `get` is told its
//! changes. The holder pushes the state after `OPEN`, whenever it changes (coalesced to one push
//! per window) and **before** it answers a call that changed it, so `change(..).await` then
//! `members()` shows the change. After the app lets the space go (`RELEASE`) or the holder
//! withdraws the right, nothing is pushed and the mirror keeps the last state.
//!
//! **Applied.** [`Applied`] answers `Heap::applied` for the entries the holder told this handle
//! are applied: the answer of its own `put` or `change`, the items its `get` gave, the heads a
//! `kept` read. It holds at most the latest [`APPLIED_MAX`] of them, so it is `false` for an
//! entry that is applied and that this handle never heard of, or heard of long ago.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Weak};

use parking_lot::Mutex;

use super::auth::Right;
use super::wire::SpaceStateBody;
use crate::chan::verbs::StateNotices;
use crate::fold::Readers;
use crate::log::Members;
use crate::register::EntryId;
use crate::space::{Snapshot, StateFeed, StateQueue};

/// How many entries a space remembers as applied: the latest this many.
pub const APPLIED_MAX: usize = 8_192;

/// The state of a space the holder pushed, and the state feeds that follow it.
pub(crate) struct Mirror {
    inner: Mutex<Inner>,
}

struct Inner {
    /// The last state pushed; `None` before the first.
    state: Option<Arc<SpaceStateBody>>,
    /// The state feeds of `get`, told each change.
    feeds: Vec<Weak<StateQueue>>,
}

/// What a mirror says before the holder has pushed anything: nothing known, nothing allowed. It
/// is never what a handle answers (a handle is made after the first push), and what it says fails
/// closed.
fn unknown() -> SpaceStateBody {
    SpaceStateBody {
        members: Members {
            owner: ndn_foundation_types::Name::root(),
            writers: Vec::new(),
            readers: Readers::Persons(Vec::new()),
        },
        members_known: false,
        ready: false,
        holds_epoch_key: false,
        epoch: None,
        owner_device: Err("the holder has not said what this space is yet".into()),
        started_unclean: false,
        rolled_back: false,
        rollbacks: 0,
        writer: false,
        right: Right::Read,
    }
}

fn snapshot(body: &SpaceStateBody) -> Snapshot {
    Snapshot {
        members: body.members.clone(),
        epoch: body.epoch.clone(),
        ready: body.ready,
        key: body.holds_epoch_key,
    }
}

impl Mirror {
    pub(crate) fn new() -> Mirror {
        Mirror {
            inner: Mutex::new(Inner {
                state: None,
                feeds: Vec::new(),
            }),
        }
    }

    /// The holder pushed `body`: it is the state now, and each feed is told what differs.
    pub(crate) fn apply(&self, body: SpaceStateBody) {
        let mut inner = self.inner.lock();
        let now = snapshot(&body);
        inner.state = Some(Arc::new(body));
        inner.feeds.retain(|feed| match feed.upgrade() {
            Some(queue) => {
                queue.offer(&now);
                true
            }
            None => false,
        });
    }

    /// Whether the holder has pushed a state.
    pub(crate) fn known(&self) -> bool {
        self.inner.lock().state.is_some()
    }

    /// The last state pushed (or the state of nothing known, before the first).
    pub(crate) fn now(&self) -> Arc<SpaceStateBody> {
        self.inner
            .lock()
            .state
            .clone()
            .unwrap_or_else(|| Arc::new(unknown()))
    }

    /// A state feed of `get` asking `ask`: what the mirror holds now, then each change. `None`
    /// before the holder has pushed a state. The feed is registered in the step that reads the
    /// state, so no push lies between them.
    pub(crate) fn subscribe(self: &Arc<Self>, ask: StateNotices) -> Option<StateFeed> {
        let mut inner = self.inner.lock();
        let now = snapshot(inner.state.as_ref()?);
        let (feed, queue) = StateFeed::mirrored(ask, now, self);
        inner.feeds.push(Arc::downgrade(&queue));
        Some(feed)
    }

    /// A state feed whose cell moved to this mirror (a demotion, or a promotion over another
    /// node): what the mirror says now is told to it as a change from what it last had, and each
    /// change after. `false` before the holder has pushed a state (the feed waits).
    pub(crate) fn follow_by(&self, queue: &Arc<StateQueue>) -> bool {
        let mut inner = self.inner.lock();
        let Some(state) = inner.state.as_ref() else {
            return false;
        };
        queue.offer(&snapshot(state));
        inner.feeds.push(Arc::downgrade(queue));
        true
    }

    /// A state feed was dropped.
    pub(crate) fn unregister(&self, queue: &Arc<StateQueue>) {
        self.inner
            .lock()
            .feeds
            .retain(|feed| feed.upgrade().is_some_and(|q| !Arc::ptr_eq(&q, queue)));
    }

    /// Wake the readers of the state feeds: this process holds the space now (`promote`), and
    /// a feed that waits finds its owner changed when it is polled.
    pub(crate) fn wake_feeds(&self) {
        for feed in &self.inner.lock().feeds {
            if let Some(queue) = feed.upgrade() {
                queue.wake();
            }
        }
    }
}

/// The entries the holder told a handle are applied, the latest [`APPLIED_MAX`] of them.
pub(crate) struct Applied {
    inner: Mutex<AppliedInner>,
    max: usize,
}

struct AppliedInner {
    order: VecDeque<EntryId>,
    set: HashSet<EntryId>,
}

impl Applied {
    pub(crate) fn new() -> Applied {
        Applied::bounded(APPLIED_MAX)
    }

    fn bounded(max: usize) -> Applied {
        Applied {
            inner: Mutex::new(AppliedInner {
                order: VecDeque::new(),
                set: HashSet::new(),
            }),
            max,
        }
    }

    /// The holder said `id` is applied.
    pub(crate) fn note(&self, id: &EntryId) {
        let mut inner = self.inner.lock();
        if !inner.set.insert(id.clone()) {
            return;
        }
        inner.order.push_back(id.clone());
        while inner.order.len() > self.max {
            if let Some(oldest) = inner.order.pop_front() {
                inner.set.remove(&oldest);
            }
        }
    }

    /// Whether the holder said `id` is applied, among the latest it said.
    pub(crate) fn contains(&self, id: &EntryId) -> bool {
        self.inner.lock().set.contains(id)
    }

    /// Forget what the old holder said: a new holder has said nothing, and `applied` answers
    /// `false` for what it has not told (never `true` for what only a holder that is gone said).
    pub(crate) fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.order.clear();
        inner.set.clear();
    }

    /// An `Applied` that holds at most `max`: what a test fills without 8,192 entries.
    #[cfg(test)]
    pub(crate) fn with_max(max: usize) -> Applied {
        Applied::bounded(max)
    }
}
