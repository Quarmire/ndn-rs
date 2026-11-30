//! The state feed of `get` (`GetOptions::state`): what a space says of itself as notices.
//!
//! A state feed is the part of an `Items` that tells, as [`GetNotice`]s, who the space lists, its
//! epoch, whether it is ready and whether the key is held ([`StateNotices::MEMBERS`]) and the
//! alerts it raises ([`StateNotices::ALERTS`]). It is registered with the space and told by the
//! one place effects are routed ([`SpaceInner::route`]) and by [`SpaceInner::tell`]:
//!
//! * **At start**, under the log's lock (so nothing lies between what is told and what follows):
//!   the values now, then the standing and refused alerts the space kept, then `StoreFailed` if
//!   the flusher failed. They are the feed's own list, never lagged.
//! * **Each change**, coalesced: the values are compared with those the feed last had, and a
//!   kind that differs replaces any of its kind still waiting (a slow feed is told the latest,
//!   never a lag); an alert is queued, up to [`ALERTS_QUEUE_MAX`] unread, and the ones past it
//!   are counted and told as [`GetNotice::Lagged`] once the queue is read.
//!
//! A space with no state feed does none of this: [`SpaceInner::route`] reads one relaxed count.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use futures::task::AtomicWaker;
use parking_lot::Mutex;

use super::SpaceInner;
#[cfg(feature = "attach")]
use super::{Backend, Follow};
use crate::chan::verbs::{GetNotice, StateNotices};
use crate::error::HeapError;
use crate::log::{Alert, Log, Members};
use crate::node::NodeInner;
use crate::wire::EpochId;

/// The most alerts a state feed leaves unread: past it they are dropped and counted, and the
/// feed is told [`GetNotice::Lagged`] when it has read the ones queued.
pub(crate) const ALERTS_QUEUE_MAX: usize = 64;

/// What a state feed tells of the space, as the space's synchronous reads answer it.
#[derive(Clone, PartialEq)]
pub(crate) struct Snapshot {
    pub(crate) members: Members,
    pub(crate) epoch: Option<(EpochId, bool)>,
    pub(crate) ready: bool,
    pub(crate) key: bool,
}

impl Snapshot {
    fn of(space: &SpaceInner, log: &Log) -> Snapshot {
        Snapshot {
            members: log.members(),
            epoch: SpaceInner::epoch_of(log),
            ready: SpaceInner::ready_of(log),
            key: space.key_held(log),
        }
    }

    /// The four values as notices, in the order they are told.
    fn notices(&self) -> [GetNotice; 4] {
        [
            GetNotice::Members(self.members.clone()),
            GetNotice::Epoch(self.epoch.clone()),
            GetNotice::Ready(self.ready),
            GetNotice::EpochKey(self.key),
        ]
    }
}

#[derive(Default)]
struct QueueState {
    /// What waits to be told, in the order it was raised.
    queue: VecDeque<GetNotice>,
    /// How many of `queue` are alerts.
    alerts: usize,
    /// Alerts dropped since the feed last read them all.
    missed: u64,
    closed: bool,
}

/// One state feed's live notices.
pub(crate) struct StateQueue {
    ask: StateNotices,
    st: Mutex<QueueState>,
    /// The values the feed was last told (or had at start): a change is what differs.
    last: Mutex<Snapshot>,
    waker: AtomicWaker,
}

impl StateQueue {
    pub(crate) fn new(ask: StateNotices, now: Snapshot) -> StateQueue {
        StateQueue {
            ask,
            st: Mutex::default(),
            last: Mutex::new(now),
            waker: AtomicWaker::new(),
        }
    }

    /// Tell what of `now` differs from what the feed last had, each kind replacing its own
    /// waiting notice.
    pub(crate) fn offer(&self, now: &Snapshot) {
        if !self.ask.members {
            return;
        }
        let mut last = self.last.lock();
        if *last == *now {
            return;
        }
        {
            let mut st = self.st.lock();
            if st.closed {
                return;
            }
            let (was, is) = (last.notices(), now.notices());
            for (was, is) in was.into_iter().zip(is) {
                if was != is {
                    let kind = std::mem::discriminant(&is);
                    st.queue.retain(|n| std::mem::discriminant(n) != kind);
                    st.queue.push_back(is);
                }
            }
        }
        *last = now.clone();
        drop(last);
        self.waker.wake();
    }

    /// Wake the feed's reader.
    #[cfg(feature = "attach")]
    pub(crate) fn wake(&self) {
        self.waker.wake();
    }

    /// Queue `alert` unless the feed is [`ALERTS_QUEUE_MAX`] behind: then it is counted.
    fn alert(&self, alert: &Alert) {
        if !self.ask.alerts {
            return;
        }
        {
            let mut st = self.st.lock();
            if st.closed {
                return;
            }
            if st.missed > 0 || st.alerts >= ALERTS_QUEUE_MAX {
                st.missed += 1;
            } else {
                st.alerts += 1;
                st.queue.push_back(GetNotice::Alert(alert.clone()));
            }
        }
        self.waker.wake();
    }

    pub(crate) fn close(&self) {
        self.st.lock().closed = true;
        self.waker.wake();
    }

    /// The owner that closed the queue (a node that stopped) has been left: the queue takes
    /// notices again, and keeps what it held.
    #[cfg(feature = "attach")]
    pub(crate) fn reopen(&self) {
        self.st.lock().closed = false;
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<Option<GetNotice>> {
        self.waker.register(cx.waker());
        let mut st = self.st.lock();
        // The alerts that were dropped are told once the ones queued before them are read.
        if st.missed > 0 && st.alerts == 0 {
            let missed = std::mem::take(&mut st.missed);
            return Poll::Ready(Some(GetNotice::Lagged { missed }));
        }
        if let Some(notice) = st.queue.pop_front() {
            if matches!(notice, GetNotice::Alert(_)) {
                st.alerts -= 1;
            }
            return Poll::Ready(Some(notice));
        }
        if st.closed {
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

/// Whose subscriber a state feed is: the space of a held node, which tells it from where effects
/// are routed, or the state mirror of an attached space, which tells it when the holder pushes.
enum StateOwner {
    Space(Arc<SpaceInner>),
    #[cfg(feature = "attach")]
    Mirror(Arc<crate::attach::mirror::Mirror>),
}

/// The state side of an `Items`: what the feed tells at start, then its queue. Dropping it
/// leaves its owner with one subscriber fewer.
pub(crate) struct StateFeed {
    listed: VecDeque<GetNotice>,
    queue: Arc<StateQueue>,
    owner: StateOwner,
}

impl StateFeed {
    /// The next notice; `None` once the node stopped or the space was left and what was queued
    /// is read.
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<GetNotice>> {
        if let Some(notice) = self.listed.pop_front() {
            return Poll::Ready(Some(notice));
        }
        self.queue.poll(cx)
    }

    /// A feed of an attached space's mirror: the values `now` (told first, when `ask` has
    /// members) and then each change the mirror is pushed. Alerts are never told here.
    #[cfg(feature = "attach")]
    pub(crate) fn mirrored(
        ask: StateNotices,
        now: Snapshot,
        mirror: &Arc<crate::attach::mirror::Mirror>,
    ) -> (StateFeed, Arc<StateQueue>) {
        let mut listed = VecDeque::new();
        if ask.members {
            listed.extend(now.notices());
        }
        let queue = Arc::new(StateQueue::new(ask, now));
        let feed = StateFeed {
            listed,
            queue: Arc::clone(&queue),
            owner: StateOwner::Mirror(Arc::clone(mirror)),
        };
        (feed, queue)
    }
}

#[cfg(feature = "attach")]
impl StateFeed {
    /// The cell behind this `Items` moved to the other kind of backend, or to another node's (a
    /// promotion, a demotion): this feed is told by the new owner from now on, the space where
    /// effects are routed or the mirror of the attached space the holder pushes into. What the
    /// feed last had is what it compares the new owner's state with, so what differs is told as a
    /// change; what was queued stays queued (a queue the old owner closed when it stopped is
    /// opened again). A person who is no reader of a held space is told nothing more: the feed
    /// ends. [`Follow::Waiting`] while the mirror has been told no state.
    pub(crate) fn follow_cell(&mut self, backend: &Backend) -> Follow {
        match (backend, &self.owner) {
            (Backend::Held(held), StateOwner::Mirror(old)) => {
                let old = Arc::clone(old);
                self.adopt_space(&held.inner);
                old.unregister(&self.queue);
                Follow::Moved
            }
            (Backend::Held(held), StateOwner::Space(old)) if !Arc::ptr_eq(old, &held.inner) => {
                let old = Arc::clone(old);
                self.queue.reopen();
                self.adopt_space(&held.inner);
                old.unregister_state(&self.queue);
                Follow::Moved
            }
            (Backend::Attached(space), StateOwner::Space(old)) => {
                let old = Arc::clone(old);
                self.queue.reopen();
                if !space.mirror().follow_by(&self.queue) {
                    return Follow::Waiting;
                }
                old.unregister_state(&self.queue);
                self.owner = StateOwner::Mirror(Arc::clone(space.mirror()));
                Follow::Moved
            }
            (Backend::Attached(space), StateOwner::Mirror(old))
                if !Arc::ptr_eq(old, space.mirror()) =>
            {
                let old = Arc::clone(old);
                if !space.mirror().follow_by(&self.queue) {
                    return Follow::Waiting;
                }
                old.unregister(&self.queue);
                self.owner = StateOwner::Mirror(Arc::clone(space.mirror()));
                Follow::Moved
            }
            _ => Follow::Settled,
        }
    }

    /// Be told by `space` from where effects are routed: what it says now is compared with what
    /// the feed last had.
    fn adopt_space(&mut self, space: &Arc<SpaceInner>) {
        {
            let log = space.log.lock();
            if space.check_reader(&log).is_err() {
                self.queue.close();
            } else {
                self.queue.offer(&Snapshot::of(space, &log));
                space.state_feeds.lock().push(Arc::clone(&self.queue));
                space.state_open.fetch_add(1, Ordering::Release);
            }
        }
        self.owner = StateOwner::Space(Arc::clone(space));
    }
}

impl Drop for StateFeed {
    fn drop(&mut self) {
        match &self.owner {
            StateOwner::Space(space) => space.unregister_state(&self.queue),
            #[cfg(feature = "attach")]
            StateOwner::Mirror(mirror) => mirror.unregister(&self.queue),
        }
    }
}

impl SpaceInner {
    /// The epoch writers seal in, as the fold holds it ([`Heap::epoch`](crate::Heap::epoch)).
    pub(super) fn epoch_of(log: &Log) -> Option<(EpochId, bool)> {
        let epoch = log.fold.in_force()?;
        Some((epoch, log.fold.complete()))
    }

    /// Whether the first catch-up is done ([`Heap::ready`](crate::Heap::ready)).
    pub(super) fn ready_of(log: &Log) -> bool {
        log.fold.create().is_some() && log.missing().is_empty()
    }

    /// Whether a put seals now ([`Heap::holds_epoch_key`](crate::Heap::holds_epoch_key)).
    pub(super) fn key_held(&self, log: &Log) -> bool {
        match log.fold.create() {
            None => false,
            Some(true) => true,
            Some(false) => log
                .fold
                .in_force()
                .is_some_and(|epoch| log.keys.key(&self.name, &epoch).is_some()),
        }
    }

    /// A state feed asking `ask`: the values now and the alerts kept, listed, and the feed
    /// registered in the same step under the log's lock, so no change lies between them.
    /// [`HeapError::Sealed`] for a person a sealed space does not list as a reader.
    pub(crate) fn state_feed(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        ask: StateNotices,
    ) -> Result<StateFeed, HeapError> {
        let log = self.log.lock();
        self.check_reader(&log)?;
        let now = Snapshot::of(self, &log);
        let mut listed = VecDeque::new();
        if ask.members {
            listed.extend(now.notices());
        }
        if ask.alerts {
            listed.extend(self.alerts.lock().kept().cloned().map(GetNotice::Alert));
            if let Some(why) = node.flusher.failure() {
                listed.push_back(GetNotice::Alert(Alert::StoreFailed {
                    why: why.to_string(),
                }));
            }
        }
        let queue = Arc::new(StateQueue::new(ask, now));
        self.state_feeds.lock().push(Arc::clone(&queue));
        self.state_open.fetch_add(1, Ordering::Release);
        drop(log);
        Ok(StateFeed {
            listed,
            queue,
            owner: StateOwner::Space(Arc::clone(self)),
        })
    }

    /// The state of the space after a routed call, told to the feeds that asked for it: called
    /// with the log's lock, only when a state feed is open.
    pub(super) fn tell_state(&self, log: &Log) {
        let feeds = self.state_feeds.lock();
        if !feeds.iter().any(|q| q.ask.members) {
            return;
        }
        let now = Snapshot::of(self, log);
        for queue in feeds.iter() {
            queue.offer(&now);
        }
    }

    /// An alert raised, told to the feeds that asked for alerts.
    pub(super) fn tell_alert(&self, alert: &Alert) {
        if self.state_open.load(Ordering::Acquire) == 0 {
            return;
        }
        for queue in self.state_feeds.lock().iter() {
            queue.alert(alert);
        }
    }

    /// The space is over: every state feed ends once what it holds is read.
    pub(super) fn close_state_feeds(&self) {
        for queue in self.state_feeds.lock().iter() {
            queue.close();
        }
    }

    /// A state feed was dropped.
    fn unregister_state(&self, queue: &Arc<StateQueue>) {
        let mut feeds = self.state_feeds.lock();
        if let Some(at) = feeds.iter().position(|q| Arc::ptr_eq(q, queue)) {
            feeds.remove(at);
            self.state_open.fetch_sub(1, Ordering::Release);
        }
    }

    /// How many state feeds are open: what the tests count to see that a space with none keeps
    /// none, and that a feed is a subscriber for as long as it lives.
    #[cfg(test)]
    pub(crate) fn state_feeds(&self) -> usize {
        self.state_feeds.lock().len()
    }
}
