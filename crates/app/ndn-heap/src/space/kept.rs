//! The kept part of an `Items` (`Heap::get`): the source seam and the memory every source shares.
//!
//! An [`Items`](crate::Items) reads its kept values from a [`KeptFeed`], which has two sources:
//!
//! * **Register**: the feed of a held space, fed by the register's own changes
//!   ([`RegisterFeed`](super::RegisterFeed));
//! * **Remote** (feature `attach`): the feed of an attached `Heap`, fed by the `ITEM`, `NOTICE`
//!   and `DONE` of a `WATCH` the holder runs (`crate::attach::feed::RemoteFeed`).
//!
//! `Items` is the same code over both: the kept listing first, then the changes, the same
//! `caught_up`, the same `next_batch`. What the two sources also share is what a feed **remembers**
//! of what it told ([`Told`]): the entry it gave at each path (never given again, and the thing a
//! removal is built from when the source holds no head of the path any more), the heads it told
//! under [`Heads::All`] and the paths it said have more heads than are told.

use std::collections::{BTreeMap, BTreeSet};
use std::task::Waker;

use ndn_foundation_types::Name;

#[cfg(feature = "attach")]
use std::collections::VecDeque;

use super::RegisterFeed;
use crate::chan::verbs::{GetNotice, Got};
#[cfg(feature = "attach")]
use crate::chan::verbs::{Heads, Select};
use crate::register::EntryId;
#[cfg(feature = "attach")]
use crate::space::cell::Backend;

/// What a feed told at one path and still stands: the entry and the writer's person, which a
/// removal told after a lag is built from when the source holds no head of the path any more.
#[derive(Clone)]
pub(crate) struct Delivered {
    pub(crate) id: EntryId,
    pub(crate) person: Name,
}

/// What [`KeptFeed::step`] found.
pub(crate) enum KeptStep {
    Got(Got),
    Notice(GetNotice),
    Pending,
    Ended,
}

/// What [`KeptFeed::listing`] found: an item of the kept listing, the end of it, or that the
/// source has not told all of it yet (a remote source's listing is on its way).
pub(crate) enum KeptListing {
    Got(Got),
    Done,
    /// Only a remote source's listing is ever on its way.
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    Waiting,
}

/// What a kept feed remembers of what it told.
///
/// [`Heads::Winner`](crate::Heads) tells the winner of each path (one entry per path is
/// remembered); [`Heads::All`](crate::Heads) tells every head, and what it told is a set per path
/// that each change of the heads is compared with.
#[derive(Default, Clone)]
pub(crate) struct Told {
    /// The entries told at each path that has one now, in the order told: the winner's alone for
    /// `Winner`, the heads told for `All`.
    by_path: BTreeMap<Name, Vec<Delivered>>,
    /// The entries behind `by_path`, so that a withdrawal is looked up and not searched for.
    ids: BTreeSet<EntryId>,
    /// The paths with more heads than are told and how many are not, so that the gap is said when
    /// it changes, not at every change of the path (`All`).
    capped: BTreeMap<Name, u32>,
}

impl Told {
    /// Whether the entry `id` was told at `path` and still stands.
    pub(crate) fn has(&self, path: &Name, id: &EntryId) -> bool {
        self.by_path
            .get(path)
            .is_some_and(|told| told.iter().any(|d| d.id == *id))
    }

    /// The winner told at `path` is now `d`: what was told there is forgotten.
    pub(crate) fn give_winner(&mut self, path: Name, d: Delivered) {
        let id = d.id.clone();
        if let Some(was) = self.by_path.insert(path, vec![d]) {
            for gone in was {
                self.ids.remove(&gone.id);
            }
        }
        self.ids.insert(id);
    }

    /// `path` has no value now: forget what was told there. Whether anything was.
    pub(crate) fn take_path(&mut self, path: &Name) -> bool {
        let Some(told) = self.by_path.remove(path) else {
            return false;
        };
        for gone in told {
            self.ids.remove(&gone.id);
        }
        true
    }

    /// Whether the entry `id` is one this feed told and still stands.
    pub(crate) fn knows(&self, id: &EntryId) -> bool {
        self.ids.contains(id)
    }

    /// The entries told at `path`, in the order told.
    pub(crate) fn at(&self, path: &Name) -> &[Delivered] {
        self.by_path.get(path).map_or(&[], Vec::as_slice)
    }

    /// The first entry told at `path`: the winner's, for a feed of winners.
    pub(crate) fn first(&self, path: &Name) -> Option<&Delivered> {
        self.by_path.get(path).and_then(|told| told.first())
    }

    /// Every path something stands at, with what, in path order.
    pub(crate) fn paths(&self) -> impl Iterator<Item = (&Name, &[Delivered])> {
        self.by_path
            .iter()
            .map(|(path, told)| (path, told.as_slice()))
    }

    /// Heads told at `path`: those of `retired` are no longer heads, `fresh` are new ones.
    pub(crate) fn replace_heads(
        &mut self,
        path: &Name,
        retired: &[EntryId],
        fresh: Vec<Delivered>,
    ) {
        let entries = self.by_path.entry(path.clone()).or_default();
        entries.retain(|d| !retired.contains(&d.id));
        for id in retired {
            self.ids.remove(id);
        }
        for d in fresh {
            self.ids.insert(d.id.clone());
            entries.push(d);
        }
    }

    /// The heads `retired` told at `path` are no longer heads and nothing replaces them.
    pub(crate) fn retire_heads(&mut self, path: &Name, retired: &[EntryId]) {
        if let Some(entries) = self.by_path.get_mut(path) {
            entries.retain(|d| !retired.contains(&d.id));
            if entries.is_empty() {
                self.by_path.remove(path);
            }
        }
        for id in retired {
            self.ids.remove(id);
        }
    }

    /// How many heads of `path` were said not to be told.
    pub(crate) fn capped(&self, path: &Name) -> Option<u32> {
        self.capped.get(path).copied()
    }

    /// `path` has `hidden` heads that are not told.
    pub(crate) fn set_capped(&mut self, path: &Name, hidden: u32) {
        self.capped.insert(path.clone(), hidden);
    }

    /// `path` has no heads that are not told.
    pub(crate) fn clear_capped(&mut self, path: &Name) {
        self.capped.remove(path);
    }
}

/// What a feed that goes on from another source takes with it: what it told, what it selects,
/// whether its first listing was told, and the notices it still held (with
/// [`GetNotice::WithdrawalsMissed`] last for the withdrawals its queue dropped or still holds and
/// had not told: the new source cannot say which entries were refused).
#[cfg(feature = "attach")]
pub(crate) struct Parts {
    pub(crate) told: Told,
    pub(crate) select: Select,
    pub(crate) heads: Heads,
    pub(crate) listing_done: bool,
    pub(crate) notices: VecDeque<GetNotice>,
}

/// What [`KeptFeed::follow_cell`] did.
#[cfg(feature = "attach")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Follow {
    /// The feed is on the source the cell has: nothing more to do.
    Settled,
    /// The source changed: the caller reads the feed again.
    Moved,
    /// The feed cannot go on yet (it has something to give of the old source, or the new one is
    /// not reachable yet): look again at the next poll.
    Waiting,
}

/// The kept part of an `Items`, from one of its two sources.
pub(crate) enum KeptFeed {
    /// The register of a held space.
    Register(RegisterFeed),
    /// The `WATCH` of the holder of an attached space.
    #[cfg(feature = "attach")]
    Remote(crate::attach::feed::RemoteFeed),
}

impl KeptFeed {
    /// Have the source wake `waker` when it holds something.
    pub(crate) fn watch(&self, waker: &Waker) {
        match self {
            KeptFeed::Register(feed) => feed.watch(waker),
            #[cfg(feature = "attach")]
            KeptFeed::Remote(feed) => feed.watch(waker),
        }
    }

    /// The next of the kept listing, its end, or that it is not all here yet. With a `waker` the
    /// source has it woken when the listing moves; a source that holds its listing already (the
    /// register) never says [`KeptListing::Waiting`].
    #[cfg_attr(not(feature = "attach"), allow(unused_variables))]
    pub(crate) fn listing(&mut self, waker: Option<&Waker>) -> KeptListing {
        match self {
            KeptFeed::Register(feed) => match feed.listing_next() {
                Some(got) => KeptListing::Got(got),
                // A parked feed (its cell moved to another holder) has the rest of its listing
                // from that holder: it waits, and is woken when the holder is reached.
                None if feed.listing_blocked() => {
                    if let Some(waker) = waker {
                        feed.watch(waker);
                    }
                    KeptListing::Waiting
                }
                None => KeptListing::Done,
            },
            #[cfg(feature = "attach")]
            KeptFeed::Remote(feed) => feed.listing(waker),
        }
    }

    /// The next thing the changes say, without waiting; the caller has registered its waker
    /// ([`Self::watch`]).
    pub(crate) fn step(&mut self) -> KeptStep {
        match self {
            KeptFeed::Register(feed) => feed.step(),
            #[cfg(feature = "attach")]
            KeptFeed::Remote(feed) => feed.step(),
        }
    }

    /// The next item the changes say if the next thing is an item, never a notice (which stays
    /// for [`Self::step`]).
    pub(crate) fn next_item(&mut self) -> Option<Got> {
        match self {
            KeptFeed::Register(feed) => feed.next_item(),
            #[cfg(feature = "attach")]
            KeptFeed::Remote(feed) => feed.next_item(),
        }
    }

    /// The cell behind this `Items` moved to the other kind of backend (a promotion, a demotion),
    /// or to another node's: this feed goes on from `backend` with the same memory of what it
    /// told, so no entry is told again, a removal comes for each path it told that has nothing
    /// now (and with `Heads::All` `HeadsEnded` for the heads that are no longer heads), and
    /// [`GetNotice::HolderChanged`] is told before the first thing the new source gives.
    ///
    /// * a remote feed that has given everything it read from the old holder goes on from the
    ///   register of a held space (`AttachedNode::promote`);
    /// * a register feed whose space is no longer the cell's held one goes on from the register
    ///   of the new node's space (a promotion after a demotion that did not finish);
    /// * a register feed whose cell is attached now (`Node::demote`) is **parked**: it gives
    ///   what it had read and queues no more, and goes on as a remote feed once the attached
    ///   node is live ([`Follow::Waiting`] until then). What its queue still held is not
    ///   given: the new holder's listing says it (the latest value of each path), and the
    ///   withdrawals it held are told as [`GetNotice::WithdrawalsMissed`];
    /// * a remote feed of another attached node goes on at the cell's node.
    ///
    /// A feed that still has something to give of the old source, or that ended, is left as it
    /// is; one the register may not feed (this device's person is no reader of the space) ends
    /// with the reason.
    #[cfg(feature = "attach")]
    pub(crate) fn follow_cell(&mut self, backend: &Backend) -> Follow {
        match (backend, &mut *self) {
            (Backend::Held(held), KeptFeed::Remote(remote)) => {
                if !remote.idle() {
                    return Follow::Waiting;
                }
                let parts = remote.take_over();
                match held.inner.kept_feed_resumed(
                    &held.node,
                    parts.select,
                    parts.heads,
                    parts.told,
                    parts.listing_done,
                    parts.notices,
                ) {
                    Ok(feed) => *self = KeptFeed::Register(feed),
                    Err(e) => remote.end_with(format!(
                        "this process holds the space now and its kept values are no longer \
                         given: {e}"
                    )),
                }
                Follow::Moved
            }
            (Backend::Held(held), KeptFeed::Register(feed)) => {
                if feed.is_of(&held.inner) {
                    return Follow::Settled;
                }
                feed.park();
                if !feed.idle() {
                    return Follow::Waiting;
                }
                let parts = feed.take_over();
                match held.inner.kept_feed_resumed(
                    &held.node,
                    parts.select,
                    parts.heads,
                    parts.told,
                    parts.listing_done,
                    parts.notices,
                ) {
                    Ok(resumed) => *self = KeptFeed::Register(resumed),
                    Err(e) => feed.end_with(format!(
                        "this process holds the space now and its kept values are no longer \
                         given: {e}"
                    )),
                }
                Follow::Moved
            }
            (Backend::Attached(space), KeptFeed::Register(feed)) => {
                feed.park();
                if !feed.idle() {
                    return Follow::Waiting;
                }
                match crate::attach::feed::RemoteFeed::resume(space, feed.take_over()) {
                    Some(remote) => {
                        *self = KeptFeed::Remote(remote);
                        Follow::Moved
                    }
                    None => Follow::Waiting,
                }
            }
            (Backend::Attached(space), KeptFeed::Remote(remote)) => {
                if remote.on(space.node()) {
                    return Follow::Settled;
                }
                if !remote.idle() {
                    return Follow::Waiting;
                }
                match crate::attach::feed::RemoteFeed::resume(space, remote.take_over()) {
                    Some(next) => {
                        *self = KeptFeed::Remote(next);
                        Follow::Moved
                    }
                    None => Follow::Waiting,
                }
            }
        }
    }
}
