//! One space: put, get, change (spec §10).
//!
//! A [`Heap`] is a handle on one space of a [`Node`](crate::node::Node). The
//! space's state is a [`Log`] behind one `parking_lot::Mutex`, never held
//! across an `.await`: a call signs or admits under the lock, routes what
//! came of it ([`SpaceInner::route`], the one place effects are acted on) and
//! lets go before it waits for anything.
//!
//! **Effects routing.** After every `Log` call that wrote, a flush ticket is
//! taken (`Flusher::note_write`, after the log's batch reached the store);
//! the own entry it made is submitted to the in-order publisher, held for the
//! ticket when it is a Members or Epoch entry; changes go to the feeds of
//! `get` in the order the log made them, alerts are kept (the standing and refused ones, for
//! a state feed that begins later) and told to the state feeds, and the state of the space
//! (members, epoch, ready, key) is told to them when it changed, **only when one is open**;
//! a change of members is told to the judge so it adopts the persons the space lists.
//!
//! **Feeds.** The kept part of `Heap::get` ([`KeptFeed`]) is a queue: first
//! every head the space holds at the moment it registered (never lagged),
//! then live changes up to `Config.watch_queue`. A change that does not fit is
//! dropped and counted, and the changes after the drop are dropped until the
//! feed has read what was queued; a feed whose queue overflowed reads the
//! heads again and is never told it lagged.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use futures::task::AtomicWaker;
use ndn_foundation_types::Name;
use ndn_packet::Data;
use ndn_sync::{DataStore, StoreOp};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

#[cfg(doc)]
use crate::chan::verbs::HEADS_MAX;
use crate::chan::verbs::{Author, GetNotice, Got, Heads, Kept, Kind as GotKind, Select};
use crate::error::{Access, HeapError, Refusal};
use crate::fold::Readers;
use crate::log::{Alert, Blob, Change, Effects, Log, Members, Step, WriteAt};
use crate::node::NodeInner;
use crate::pieces;
use crate::register::{EntryId, Head, HeadsChange, Item, highest};
use crate::reserve::{FlushError, Publisher, Ticket};
use crate::rt;
use crate::seal;
use crate::store::Kind;
use crate::sync::{Group, TIMELINE};
use crate::trust::{Judged, Listing};
use crate::wire::{
    AUDIENCE_MAX, BLOB_FLOOR, ChunksBody, EpochId, GrantAsk, INLINE_MAX, MembersBody, Op,
    PAYLOAD_MAX, Payload, Role, Shape, device_of, log_name, parse_log_name, parse_piece_name,
    piece_name, signed_digest_of,
};

mod alerts;
mod cell;
mod kept;
mod state;
use self::alerts::Alerts;
pub use self::cell::Heap;
#[cfg(feature = "attach")]
pub(crate) use self::cell::{Backend, SpaceCell};
pub(crate) use self::kept::{Delivered, KeptFeed, KeptListing, KeptStep, Told};
#[cfg(feature = "attach")]
pub(crate) use self::kept::{Follow, Parts};
#[cfg(feature = "attach")]
pub(crate) use self::state::Snapshot;
pub(crate) use self::state::{StateFeed, StateQueue};

#[cfg(test)]
#[path = "space_tests.rs"]
mod tests;

// -- Values the host passes --------------------------------------------------------

/// Who a new space is shared with. The owner is an implicit writer and,
/// unless the space is public, an implicit reader.
#[derive(Clone, Debug, PartialEq)]
pub struct Share {
    /// Who may read.
    pub readers: Readers,
    /// The persons that may write besides the owner.
    pub writers: Vec<Name>,
}

/// A change of who a space lists. A removal takes the person from both roles.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MembersChange {
    /// Persons to admit as writers.
    pub add_writers: Vec<Name>,
    /// Persons to admit as readers.
    pub add_readers: Vec<Name>,
    /// Persons to remove from both roles.
    pub remove: Vec<Name>,
}

/// How a put writes and returns.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PutOptions {
    /// Whether `put` returns only after a flush covering the entry. `None`:
    /// yes when no peer is known in the space (nobody else holds the entry
    /// yet), no otherwise.
    pub durable: Option<bool>,
    /// Write a value of 1,025 to 6,144 octets in pieces rather than `INLINE` (spec §3.5, the
    /// writer's choice of the band): for a value the caller may later forget, or does not want
    /// copied while it is superseded (a superseded value in pieces is fetched only when read,
    /// [`HeldHeap::kept_entry`]). It changes nothing for a value of 1,024 octets or fewer
    /// (always `INLINE`) or over 6,144 (always in pieces).
    pub pieces: bool,
}

/// The most superseded values [`HeldHeap::kept_entry`] keeps owed their pieces at once: a newer
/// ask drops the oldest (spec §8.5, the `asked` set).
pub const ASKED_MAX: usize = 16;

/// The most values one [`HeldHeap::forget`] names, or forgets by [`Forget::Below`] (spec
/// §10.3).
pub const FORGET_MAX: usize = 64;

/// The most entries one [`Forget::Below`] call reads on its walk (spec §10.3): the bound on its
/// work, whatever the history. The walk goes on where it stopped at the next call with the same
/// prefix and `keep_last` ([`Forgotten::more`]).
pub const FORGET_VISIT_MAX: usize = 256;

/// Which superseded values [`HeldHeap::forget`] forgets the pieces of (spec §8.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Forget {
    /// These applied write entries, each written in pieces and the value of no head held here:
    /// 1 to [`FORGET_MAX`], all or none.
    Entries(Vec<EntryId>),
    /// The values in pieces of every path under `path_prefix` (the empty name: every path)
    /// older than its nearest `keep_last` superseded versions, walked back from the path's heads
    /// by each entry's signed `after`: at most [`FORGET_MAX`] forgotten and
    /// [`FORGET_VISIT_MAX`] entries read per call, the ones forgotten already skipped (call
    /// again while [`Forgotten::more`]).
    Below {
        /// The paths walked: those under it.
        path_prefix: Name,
        /// How many superseded versions of each path nearest its heads are kept.
        keep_last: u32,
    },
}

/// What a [`HeldHeap::forget`] dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Forgotten {
    /// The entries whose pieces are forgotten here now.
    pub entries: Vec<EntryId>,
    /// The pieces removed from the store.
    pub pieces: u64,
    /// A value this device wrote is among them and the node names no holder
    /// (`Config::holders`), so no other copy may be held anywhere (spec §8.8 rule 6): done only
    /// with the caller's `allow_last_copy`.
    pub last_copy_risk: bool,
    /// [`Forget::Below`] stopped at its bound ([`FORGET_MAX`] values or [`FORGET_VISIT_MAX`]
    /// entries read) before the end of its walk: call again with the same prefix and
    /// `keep_last` and it goes on from there. Always `false` for [`Forget::Entries`].
    pub more: bool,
}

/// A [`Forget::Below`] walk that stopped at its bound, kept for the next call (spec §10.3).
struct BelowWalk {
    prefix: Name,
    keep_last: u32,
    /// The path being walked, or the last one walked: the next is the first after it.
    path: Option<Name>,
    /// The walk of `path`, while it has entries left.
    at: Option<PathWalk>,
}

/// The walk back of one path from its heads.
struct PathWalk {
    seen: HashSet<EntryId>,
    /// The entries to read, each with whether it is a head (a head is not superseded).
    queue: VecDeque<(EntryId, bool)>,
    /// The superseded versions met so far.
    superseded: u64,
}

/// The most heads one entry can supersede: what [`Heap::put_merged`] names at most, and what
/// [`Heap::put`] names of the heads it holds (the rest remain heads until a later write names
/// them).
pub const MERGED_MAX: usize = crate::wire::AFTER_MAX;

/// What [`Heap::put_merged`] wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merged {
    /// The entry that was written.
    pub id: EntryId,
    /// The heads of the path other than `id` as of the put, in rank order: those a concurrent
    /// writer's entry made that this merge did not name. Empty: the put left a single head.
    pub open: Vec<EntryId>,
}

/// The most puts of one [`Heap::put_many`] (one Puts entry); 2 are the fewest.
pub const PUTS_MAX: usize = crate::wire::PUTS_MAX;

/// One put of a [`Heap::put_many`]: a path, its value (empty removes the path) and the heads
/// it merged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutOne {
    /// The path, relative to the space.
    pub path: Name,
    /// The value, at most 6,144 octets (it is carried in the entry; a larger one is written
    /// with [`Heap::put`]); empty removes the path.
    pub bytes: Bytes,
    /// `None`: the put supersedes the heads of `path` held when the entry is signed, as
    /// [`Heap::put`], within what the entry can name: the 64 refs of one entry left by the
    /// `Some` puts are spread over the `None` ones by rank, every path's winner first (the
    /// rest stay heads). `Some(ids)`: exactly `ids`, as [`Heap::put_merged`].
    pub merged: Option<Vec<EntryId>>,
}

/// What [`Heap::forget`] refuses before anything is read or sent, the same for a held and an
/// attached space: no ids or more than [`FORGET_MAX`], a prefix the codec refuses.
pub(crate) fn check_forget(which: &Forget) -> Result<(), HeapError> {
    match which {
        Forget::Entries(ids) if ids.is_empty() || ids.len() > FORGET_MAX => {
            Err(HeapError::BadRequest {
                why: format!("forget names {} entries; name 1 to {FORGET_MAX}", ids.len()),
            })
        }
        Forget::Below { path_prefix, .. } if !path_prefix.is_empty() => check_path(path_prefix)
            .map_err(|e| HeapError::BadName {
                name: path_prefix.clone(),
                why: e.to_string(),
            }),
        _ => Ok(()),
    }
}

/// What [`Heap::put_many`] refuses before anything is signed or sent, the same for a held and
/// an attached space: the number of puts, a path twice or one the codec refuses, a value over
/// the inline limit, a merge naming more than [`MERGED_MAX`] distinct ids. The entry's size and
/// the refs over all the puts are the signer's to judge.
pub(crate) fn check_puts(puts: &[PutOne]) -> Result<(), HeapError> {
    if !(2..=PUTS_MAX).contains(&puts.len()) {
        return Err(HeapError::BadRequest {
            why: format!(
                "put_many writes 2 to {PUTS_MAX} paths in one entry and this names {}: write \
                 one path with put, and split more over several calls",
                puts.len()
            ),
        });
    }
    let mut seen = BTreeSet::new();
    for put in puts {
        check_path(&put.path)?;
        if !seen.insert(&put.path) {
            return Err(HeapError::BadRequest {
                why: format!(
                    "{} is named twice: one entry writes a path once; put each path once",
                    put.path
                ),
            });
        }
        if put.bytes.len() > INLINE_MAX {
            return Err(HeapError::TooLarge {
                name: put.path.clone(),
                limit: INLINE_MAX as u64,
            });
        }
        let distinct = put.merged.iter().flatten().collect::<BTreeSet<_>>().len();
        if distinct > MERGED_MAX {
            return Err(HeapError::BadRequest {
                why: format!(
                    "the put at {} merges {distinct} distinct heads, more than the \
                     {MERGED_MAX} an entry can name; merge in rounds with put_merged",
                    put.path
                ),
            });
        }
    }
    Ok(())
}

/// What a write signed: the entry, the ticket after its writes and, for a merge, the heads
/// beside it.
struct Written {
    id: EntryId,
    ticket: Ticket,
    open: Vec<EntryId>,
}

/// For a merge, when the step signed: the heads of `path` other than the entry just applied,
/// read under the lock that signed it.
fn note_open(
    log: &Log,
    path: &Name,
    merged: Option<&[EntryId]>,
    step: &Step,
    open: &mut Vec<EntryId>,
) {
    if let (Some(_), Step::Done(id, _)) = (merged, step) {
        let heads = log.register.heads_of(path);
        *open = heads
            .iter()
            .filter(|head| head.entry != *id)
            .map(|head| head.entry.clone())
            .collect();
    }
}

// -- The feeds of `get` ------------------------------------------------------------

/// One place in a feed's queue: a change, or a value in pieces that is
/// read from the store when the feed reaches it. The queue holds the
/// reference (an entry's id, a size, a digest), never the value: a space of
/// many 64 MiB values costs a feed that reads slowly a few hundred octets
/// each, not the values.
enum Slot {
    Change(Change),
    Blob(Blob),
    /// The heads of a path after a change, for a feed that tells every head.
    Heads(Arc<HeadsEvent>),
}

/// The heads of a path as they were after a change of them: references (entries, their writers
/// and what they remove), never values; a feed reads a value from the store when it tells it.
/// It holds the [`HEADS_MAX`] heads of highest rank and how many there are in all, which is all
/// a feed tells, so a queue of them costs the same whatever the number of heads of a path.
pub(crate) struct HeadsEvent {
    path: Name,
    /// The [`HEADS_MAX`] heads of highest rank, the winner first.
    now: Vec<Head>,
    /// How many heads the path has in all.
    total: usize,
}

impl HeadsEvent {
    /// The event of the heads `heads` of `path` (the winner first).
    fn of(path: &Name, heads: &[Head]) -> HeadsEvent {
        HeadsEvent {
            path: path.clone(),
            now: highest(heads).to_vec(),
            total: heads.len(),
        }
    }
}

#[derive(Default)]
struct QueueState {
    /// Live changes, at most the queue's capacity.
    live: VecDeque<Slot>,
    /// Changes dropped since the feed last read.
    missed: u64,
    /// How many of them were withdrawals: not recoverable from the register, so the feed is
    /// told this many when it reads again.
    withdrawn_missed: u64,
    closed: bool,
}

/// One feed's live changes.
pub(crate) struct Queue {
    st: Mutex<QueueState>,
    waker: AtomicWaker,
    cap: usize,
    /// What the feed wants: only the values under this selector, and the withdrawals of
    /// entries written at a path under it (or at a path not known, which no selector can
    /// exclude). A change the feed does not want would only fill its queue and make it read the
    /// heads again (a scan of every head under the log's lock) for nothing.
    only: Select,
    /// A kept feed that tells every head ([`Heads::All`]): it is told the changes of a path's
    /// heads ([`Slot::Heads`]) and not the changes of its winner, which the other feeds are told
    /// and it has no use for. No other feed is told heads, or pays for them.
    heads: bool,
}

impl Queue {
    fn new(cap: usize, only: Select, heads: bool) -> Arc<Queue> {
        Arc::new(Queue {
            st: Mutex::default(),
            waker: AtomicWaker::new(),
            cap: cap.max(1),
            only,
            heads,
        })
    }

    /// The withdrawals the queue holds or dropped and has not told: the changes of a path are
    /// read again from the new source, a refusal is not among them.
    #[cfg(feature = "attach")]
    fn withdrawals_pending(&self) -> u64 {
        let st = self.st.lock();
        let queued = st
            .live
            .iter()
            .filter(|slot| matches!(slot, Slot::Change(Change::Withdrawn { .. })))
            .count() as u64;
        st.withdrawn_missed + queued
    }

    /// Whether this feed is told of a change at `path`.
    fn wants(&self, path: &Name) -> bool {
        self.only.matches(path)
    }

    pub(crate) fn push(&self, change: Change) {
        let wanted = match &change {
            Change::Put(item) | Change::Removed(item) => !self.heads && self.wants(&item.path),
            // The entry's paths decide, as for a value: a feed that selects none of them could
            // not have held it. Unknown (a members entry, a sealed write whose key is gone), it
            // is told to every feed.
            Change::Withdrawn { paths, .. } => {
                paths.is_empty() || paths.iter().any(|path| self.wants(path))
            }
            // Not a value of a path: told to the state feeds, never queued here.
            Change::Alert(_) => false,
        };
        if wanted {
            self.put(Slot::Change(change));
        }
    }

    fn put(&self, slot: Slot) {
        {
            let mut st = self.st.lock();
            if st.closed {
                return;
            }
            if st.missed > 0 || st.live.len() >= self.cap {
                st.missed += 1;
                if matches!(slot, Slot::Change(Change::Withdrawn { .. })) {
                    st.withdrawn_missed += 1;
                }
            } else {
                st.live.push_back(slot);
            }
        }
        self.waker.wake();
    }

    pub(crate) fn close(&self) {
        self.st.lock().closed = true;
        self.waker.wake();
    }

    fn is_closed(&self) -> bool {
        self.st.lock().closed
    }

    /// A slot taken and not used: back at the front. The queue may hold one more than its
    /// capacity for the moment, if a change was queued meanwhile.
    fn put_back(&self, slot: Slot) {
        self.st.lock().live.push_front(slot);
    }

    /// The next thing for a feed: a queued slot, that changes were dropped (told only once what
    /// was queued has been read, so the feed reads the heads again and is never told a number),
    /// that the queue is closed, or nothing yet. The caller registers its waker.
    fn take(&self) -> Taken {
        let mut st = self.st.lock();
        if let Some(slot) = st.live.pop_front() {
            return Taken::Slot(slot);
        }
        if st.missed > 0 {
            return Taken::Behind;
        }
        if st.closed {
            return Taken::Closed;
        }
        Taken::Empty
    }

    /// Forget what was dropped, and queue again from now on; the answer is how many withdrawals
    /// were among it (the heads read again do not say them). Called with the log's lock held by
    /// a feed that reads the state under it: changes are told under that lock, so none lies
    /// between the forgetting and the read.
    fn caught_up(&self) -> u64 {
        let mut st = self.st.lock();
        st.missed = 0;
        std::mem::take(&mut st.withdrawn_missed)
    }

    /// The withdrawals still queued, taken out; the rest of the queue is dropped (a feed that
    /// ends tells nothing else of it).
    fn withdrawn(&self) -> Vec<(EntryId, Refusal)> {
        let live = std::mem::take(&mut self.st.lock().live);
        live.into_iter()
            .filter_map(|slot| match slot {
                Slot::Change(Change::Withdrawn { id, why, .. }) => Some((id, why)),
                _ => None,
            })
            .collect()
    }
}

// -- The kept part of `get` --------------------------------------------------------------

/// What a [`Queue`] holds for a [`RegisterFeed`].
enum Taken {
    Slot(Slot),
    /// Changes were dropped: nothing is queued, and nothing will be until
    /// [`Queue::caught_up`].
    Behind,
    Empty,
    Closed,
}

/// What the store says of a head a feed is about to tell.
enum HeadRead {
    /// The value (empty for a removal).
    Value(Bytes),
    /// A value in pieces that is not whole here yet: told when its last piece is held.
    Pending,
    /// Its payload is not held: it is not told (as a winner whose payload is not held is not).
    Absent,
}

/// The kept part of an `Items` (`Heap::get`) of a held space: the heads under the selector as
/// they were when it was made, in path order, then the register's changes, in a queue of
/// [`Config::watch_queue`](crate::node::Config) changes. It is never told it lagged: a
/// feed whose queue overflowed reads the heads again under the log's lock, in the same step that
/// forgets what was dropped, and goes on from there. It remembers the entries it told at each
/// path, so what it told is not told twice and what changed while it was behind is
/// ([`Told`], which an attached space's feed keeps in the same way).
///
/// [`Heads::Winner`] tells the winner of each path (one entry per path is remembered);
/// [`Heads::All`] tells every head, and what it told is a set per path that each change of the
/// heads is compared with.
pub(crate) struct RegisterFeed {
    /// The heads of the selector when the feed was made, in path order.
    listed: VecDeque<Slot>,
    /// What the last catch-up read and has not told: before anything the queue holds.
    again: VecDeque<Slot>,
    /// What a change of heads made and has not been given yet, in the order it is told.
    ready: VecDeque<Result<Got, GetNotice>>,
    /// Notices that `listing_next` or `next_item` found before an item and gave back.
    held: VecDeque<GetNotice>,
    queue: Arc<Queue>,
    space: Arc<SpaceInner>,
    node: Arc<NodeInner>,
    select: Select,
    /// Which heads are told.
    heads: Heads,
    /// What this feed told, and what stands of it.
    told: Told,
    /// The feed is over (its reader was removed, or it cannot trust the register): nothing more
    /// is told.
    ended: bool,
    /// The space's fold version ([`crate::fold::Fold::version`]) and the one the reader was last
    /// checked at: the check takes the log's lock, so it is made when the fold moved.
    fold_version: Arc<AtomicU64>,
    checked: u64,
    /// The cell behind the `Items` left this space (a demotion): the feed gives what it had read
    /// and reads nothing more ([`Self::park`]).
    parked: bool,
}

fn kept_got(item: Item, removed: bool) -> Got {
    let mut kept = Kept::new(item.id);
    kept.as_of = item.as_of;
    kept.removed = removed;
    kept.heads = item.heads;
    Got {
        path: item.path,
        bytes: item.bytes,
        author: Author::shared(item.by, item.writer),
        kind: GotKind::Kept(kept),
    }
}

impl RegisterFeed {
    /// Have the queue wake `waker` when it holds something.
    pub(crate) fn watch(&self, waker: &std::task::Waker) {
        self.queue.waker.register(waker);
    }

    /// Whether this feed reads `space`'s register.
    #[cfg(feature = "attach")]
    pub(crate) fn is_of(&self, space: &Arc<SpaceInner>) -> bool {
        Arc::ptr_eq(&self.space, space)
    }

    /// The cell behind this feed's `Items` left the space this feed reads (a demotion: the node
    /// stopped): from now on the feed gives what it had read and reads nothing more, neither
    /// the register nor the store; its `Items` goes on from the holder the cell went to
    /// ([`KeptFeed::follow_cell`]).
    #[cfg(feature = "attach")]
    pub(crate) fn park(&mut self) {
        self.parked = true;
    }

    /// Whether a parked feed's first listing is not all told, and the rest is to come from
    /// another source.
    pub(crate) fn listing_blocked(&self) -> bool {
        self.parked && !self.ended && !self.listed.is_empty()
    }

    /// Whether nothing is read and not given yet: only then does the feed go on from another
    /// source, so what it had read is all given first, in order.
    #[cfg(feature = "attach")]
    pub(crate) fn idle(&self) -> bool {
        self.ready.is_empty()
    }

    /// What a feed that goes on from another source needs (the feed is left as it was: if the
    /// other source cannot be reached yet, it is asked again). What the queue still holds of
    /// changes is not taken: the other source's listing says the latest value of each path; the
    /// withdrawals it holds or dropped are told as a count, since the other source cannot say
    /// which entries were refused.
    #[cfg(feature = "attach")]
    pub(crate) fn take_over(&self) -> kept::Parts {
        let mut notices = self.held.clone();
        let missed = self.queue.withdrawals_pending();
        if missed > 0 {
            notices.push_back(GetNotice::WithdrawalsMissed { missed });
        }
        kept::Parts {
            told: self.told.clone(),
            select: self.select.clone(),
            heads: self.heads,
            listing_done: self.listed.is_empty(),
            notices,
        }
    }

    /// The kept part ends here with `why` as its last word.
    #[cfg(feature = "attach")]
    pub(crate) fn end_with(&mut self, why: String) {
        self.end(why);
    }

    /// Bytes of values this feed holds read and has not given yet: what
    /// [`Config::heads_read`](crate::node::Config) bounds.
    #[cfg(test)]
    pub(crate) fn read_ahead(&self) -> u64 {
        self.ready
            .iter()
            .filter_map(|ready| ready.as_ref().ok())
            .map(|got| got.bytes.len() as u64)
            .sum()
    }

    /// The next head of the listing, `None` once it is told. A value in pieces is read now, and
    /// told only while it is the head of its path and whole (it is told as a change when its
    /// last piece is held). A notice the listing makes is held for [`Self::step`].
    pub(crate) fn listing_next(&mut self) -> Option<Got> {
        self.reader_gone();
        if self.ended {
            return None;
        }
        loop {
            match self.ready.pop_front() {
                Some(Ok(got)) => return Some(got),
                Some(Err(notice)) => {
                    self.held.push_back(notice);
                    continue;
                }
                None => {}
            }
            // A parked feed lists nothing more: the holder its cell went to says the rest.
            if self.parked {
                return None;
            }
            match self.listed.pop_front()? {
                Slot::Heads(event) => {
                    if let Some(rest) = self.tell_heads(&event) {
                        self.listed.push_front(Slot::Heads(rest));
                    }
                }
                slot => {
                    let Some(Change::Put(item)) = self.resolve(slot) else {
                        continue;
                    };
                    if let Some(KeptStep::Got(got)) = self.admit(Change::Put(item)) {
                        return Some(got);
                    }
                }
            }
        }
    }

    fn resolve(&self, slot: Slot) -> Option<Change> {
        match slot {
            Slot::Change(change) => Some(change),
            Slot::Blob(blob) => self.space.blob_change(&self.node, &blob),
            Slot::Heads(_) => None,
        }
    }

    /// What a change is to this feed: an item or a notice if it says something about what the
    /// feed told, nothing if it does not (another path, a head already told, the members, an
    /// alert). The changes of the winners only: a feed of every head is told those of the heads
    /// ([`Self::tell_heads`]).
    fn admit(&mut self, change: Change) -> Option<KeptStep> {
        match change {
            Change::Put(item) => {
                if !self.select.matches(&item.path) || self.told.has(&item.path, &item.id) {
                    return None;
                }
                let told = Delivered {
                    id: item.id.clone(),
                    person: item.by.clone(),
                };
                self.told.give_winner(item.path.clone(), told);
                Some(KeptStep::Got(kept_got(item, false)))
            }
            Change::Removed(item) => {
                // Told only for a path this feed told a value of: it has nothing to take back
                // otherwise.
                if !(self.select.matches(&item.path) && self.told.take_path(&item.path)) {
                    return None;
                }
                Some(KeptStep::Got(kept_got(item, true)))
            }
            // Every applied entry refused after the fact that the queue was given (the ones at a
            // path under the selector, or at none that is known), whether or not this feed told
            // it: it may have told it and told a later value over it since.
            Change::Withdrawn { id, why, .. } => {
                Some(KeptStep::Notice(GetNotice::Withdrawn { id, why }))
            }
            Change::Alert(_) => None,
        }
    }

    /// What the store says of `head`: its value, read now, or that it is a value in pieces not
    /// whole here, or that its payload is not held.
    fn read_head(&self, head: &Head) -> HeadRead {
        if head.removal {
            return HeadRead::Value(Bytes::new());
        }
        let shown = self.space.log.lock().shown(head);
        match shown {
            Some(Ok(item)) => HeadRead::Value(item.bytes),
            Some(Err(blob)) => match self.space.read_blob(&self.node, &blob) {
                Ok(bytes) => HeadRead::Value(bytes),
                Err(_) => HeadRead::Pending,
            },
            None => HeadRead::Absent,
        }
    }

    /// Tell what the heads of `event` (the winner first) are to a feed that tells every
    /// head, by comparing them with what it told at the path:
    ///
    /// - each of the [`HEADS_MAX`] of highest rank it has not told is an item, the winner among
    ///   them marked; the first carries `supersedes`: every head told that is no head of those
    ///   any more (so a reader that deletes them and inserts the item holds what the register
    ///   does, whatever chain of entries the stream did not see lies between);
    /// - with no item to carry them, those heads are told as [`GetNotice::HeadsEnded`], unless a
    ///   value in pieces that is not whole yet is what will replace them;
    /// - a path with more heads than are told says how many are not, when that number changes.
    ///
    /// The items and notices are queued in `ready`, in the order they are told. The values are
    /// read in rank order while they stay within [`Config::heads_read`](crate::node::Config)
    /// (the first is always read): what is not read is returned as the event to tell next, once
    /// the reader has taken what was queued, so a path of many large heads is never held read
    /// whole at once.
    fn tell_heads(&mut self, event: &Arc<HeadsEvent>) -> Option<Arc<HeadsEvent>> {
        let (path, now) = (&event.path, &event.now[..]);
        if !self.select.matches(path) {
            return None;
        }
        let hidden = (event.total - now.len()) as u32;
        let told: &[Delivered] = self.told.at(path);
        let mut fresh: Vec<(&Head, Bytes)> = Vec::new();
        let mut pending = false;
        let (budget, mut spent, mut deferred) = (self.node.config.heads_read, 0u64, false);
        for head in now {
            if told.iter().any(|d| d.id == head.entry) {
                continue;
            }
            if !fresh.is_empty() && spent.saturating_add(head.size) > budget {
                deferred = true;
                break;
            }
            match self.read_head(head) {
                HeadRead::Value(bytes) => {
                    spent = spent.saturating_add(bytes.len() as u64);
                    fresh.push((head, bytes));
                }
                HeadRead::Pending => pending = true,
                HeadRead::Absent => {}
            }
        }
        let retired: Vec<EntryId> = told
            .iter()
            .filter(|d| !now.iter().any(|h| h.entry == d.id))
            .map(|d| d.id.clone())
            .collect();
        if !fresh.is_empty() {
            let winner = &now[0].entry;
            let mut delivered = Vec::with_capacity(fresh.len());
            for (i, (head, bytes)) in fresh.into_iter().enumerate() {
                delivered.push(Delivered {
                    id: head.entry.clone(),
                    person: head.person.clone(),
                });
                let mut kept = Kept::new(head.entry.clone());
                kept.removed = head.removal;
                kept.heads = event.total;
                kept.winner = head.entry == *winner;
                if i == 0 {
                    kept.supersedes = retired.clone();
                }
                self.ready.push_back(Ok(Got {
                    path: path.clone(),
                    bytes,
                    author: Author::shared(head.person.clone(), head.entry.device.clone()),
                    kind: GotKind::Kept(kept),
                }));
            }
            self.told.replace_heads(path, &retired, delivered);
        } else if !retired.is_empty() && !pending {
            self.told.retire_heads(path, &retired);
            self.ready.push_back(Err(GetNotice::HeadsEnded {
                path: path.clone(),
                ids: retired,
            }));
        }
        if deferred {
            return Some(Arc::clone(event));
        }
        match (hidden, self.told.capped(path)) {
            (0, Some(_)) => self.told.clear_capped(path),
            (hidden, was) if hidden > 0 && was != Some(hidden) => {
                self.told.set_capped(path, hidden);
                self.ready.push_back(Err(GetNotice::HeadsCapped {
                    path: path.clone(),
                    hidden,
                }));
            }
            _ => {}
        }
        None
    }

    /// The next thing the changes say, without waiting; the caller has registered its waker
    /// ([`Self::watch`]).
    pub(crate) fn step(&mut self) -> KeptStep {
        if let Some(notice) = self.held.pop_front() {
            return KeptStep::Notice(notice);
        }
        self.reader_gone();
        self.advance()
    }

    /// [`Self::step`] past the check of the reader.
    fn advance(&mut self) -> KeptStep {
        if let Some(notice) = self.held.pop_front() {
            return KeptStep::Notice(notice);
        }
        loop {
            if self.ended {
                return KeptStep::Ended;
            }
            match self.ready.pop_front() {
                Some(Ok(got)) => return KeptStep::Got(got),
                Some(Err(notice)) => return KeptStep::Notice(notice),
                None => {}
            }
            // A parked feed reads nothing more: the holder its cell went to says the rest.
            if self.parked {
                return KeptStep::Pending;
            }
            let slot = match self.again.pop_front() {
                Some(slot) => slot,
                None => match self.queue.take() {
                    Taken::Slot(slot) => {
                        // A removal moves the fold and queues its withdrawals in one locked
                        // step: if that was after the check, this slot may be one of them (or
                        // a value queued before it), so the reader is looked at again with the
                        // slot back in the queue, where `end` filters it as it does the rest.
                        if self.fold_version.load(Ordering::SeqCst) != self.checked {
                            self.queue.put_back(slot);
                            self.reader_gone();
                            if let Some(notice) = self.held.pop_front() {
                                return KeptStep::Notice(notice);
                            }
                            continue;
                        }
                        slot
                    }
                    Taken::Behind => {
                        self.catch_up();
                        if let Some(notice) = self.held.pop_front() {
                            return KeptStep::Notice(notice);
                        }
                        continue;
                    }
                    Taken::Empty => return KeptStep::Pending,
                    Taken::Closed => return KeptStep::Ended,
                },
            };
            match slot {
                Slot::Heads(event) => {
                    if let Some(rest) = self.tell_heads(&event) {
                        self.again.push_front(Slot::Heads(rest));
                    }
                }
                // A value in pieces became whole: it is told if it is a head still.
                Slot::Blob(blob) if self.heads == Heads::All => {
                    if let Some(event) = self.space.blob_heads(&blob)
                        && let Some(rest) = self.tell_heads(&event)
                    {
                        self.again.push_front(Slot::Heads(rest));
                    }
                }
                slot => {
                    let Some(change) = self.resolve(slot) else {
                        continue;
                    };
                    if let Some(step) = self.admit(change) {
                        return step;
                    }
                }
            }
        }
    }

    /// The next item the changes say if the next thing is an item, never a notice (which stays
    /// for [`Self::step`]).
    pub(crate) fn next_item(&mut self) -> Option<Got> {
        match self.step() {
            KeptStep::Got(got) => Some(got),
            KeptStep::Notice(notice) => {
                self.held.push_front(notice);
                None
            }
            KeptStep::Pending | KeptStep::Ended => None,
        }
    }

    /// The kept part is over: nothing more is told, and what was read ahead is forgotten. The
    /// withdrawals still queued of the entries the feed told **and still holds as told** are the
    /// last thing told (the record that ended it queued its effects under the lock that moved
    /// the fold, so they are all here when the end is found): the reader holds those entries,
    /// and a withdrawal names no more than the entry and why. An entry the feed told and a later
    /// value superseded ([`Told`] forgets it) is not held as told, so its withdrawal is not
    /// told, nor is any other entry's, nor anything else that was queued. All of it is held for
    /// [`Self::step`], in order, ending with the notice of the end.
    fn end(&mut self, why: String) {
        self.ended = true;
        self.listed.clear();
        self.again.clear();
        self.ready.clear();
        for (id, why) in self.queue.withdrawn() {
            if self.told.knows(&id) {
                self.held.push_back(GetNotice::Withdrawn { id, why });
            }
        }
        self.held.push_back(GetNotice::KeptEnded { why });
    }

    /// End the feed, saying so, when this device's person is no reader of the space any more,
    /// looked for when the fold moved since the last look (a removal is an entry, and an entry
    /// that changes the fold moves it). What was queued before the removal reached this node is
    /// not told, bar what [`Self::end`] tells: a removed member gets no kept value.
    fn reader_gone(&mut self) {
        if self.ended {
            return;
        }
        let version = self.fold_version.load(Ordering::SeqCst);
        if version == self.checked {
            return;
        }
        let space = Arc::clone(&self.space);
        let log = space.log.lock();
        // Read before the lock: a move meanwhile is looked at on the next call.
        self.checked = version;
        if space.check_reader(&log).is_err() {
            self.end(format!(
                "this device's person is no reader of {} any more (a removal reached this node), \
                 so its kept values are no longer given: ask the owner to add this person as a \
                 reader",
                space.name
            ));
        }
    }

    /// The queue overflowed: the changes it dropped are not told as a number, the heads are read
    /// again. Under the log's lock the queue forgets what it dropped and the register is read,
    /// so each change is either in what is read or queued after it. What is owed is every head
    /// under the selector that is not the entry already told at its path, and a removal for each
    /// path told that has no value now, in path order (for [`Heads::All`]: the heads of every
    /// path under the selector, which [`Self::tell_heads`] compares with what was told, and of
    /// every path told that has none now). The register does not say which entries were refused,
    /// so the withdrawals the queue dropped are told as a number
    /// ([`GetNotice::WithdrawalsMissed`]), before the heads. The feed ends instead (a notice
    /// says why) when its reader was removed (and nothing is told of what was dropped), or while
    /// an entry of a sealed space is held closed: its path is unknown, so a head may be an older
    /// value of it, or a removal's target, and `kept` is refused for the same reason.
    fn catch_up(&mut self) {
        let space = Arc::clone(&self.space);
        let log = space.log.lock();
        let withdrawn = self.queue.caught_up();
        if space.check_reader(&log).is_err() {
            self.end(format!(
                "this device's person is no reader of {} any more, so its kept values are no \
                 longer given: ask the owner to add this person as a reader",
                space.name
            ));
            return;
        }
        if withdrawn > 0 {
            self.held
                .push_back(GetNotice::WithdrawalsMissed { missed: withdrawn });
        }
        if log.sealed() && log.has_closed() {
            self.end(format!(
                "the kept values cannot be read again while an entry of {} is held closed \
                 (sealed in an epoch whose key this device does not hold yet, its path unknown): \
                 {}",
                space.name,
                space.sealed_error(&log)
            ));
            return;
        }
        if self.heads == Heads::All {
            let mut owed: BTreeMap<Name, Slot> = BTreeMap::new();
            let mut owe = |path: &Name, now: &[Head]| {
                let event = HeadsEvent::of(path, now);
                owed.insert(path.clone(), Slot::Heads(Arc::new(event)));
            };
            match &self.select {
                Select::Path(path) => {
                    if !log.register.heads_of(path).is_empty() {
                        owe(path, log.register.heads_of(path));
                    }
                }
                Select::Prefix(_) => {
                    for (path, heads) in log.register.paths_with_heads() {
                        if self.select.matches(path) {
                            owe(path, heads);
                        }
                    }
                }
            }
            owed.extend(gone_slots(&log, &self.told, Heads::All));
            self.again.extend(owed.into_values());
            return;
        }
        let mut owed: BTreeMap<Name, Slot> = BTreeMap::new();
        let heads: Vec<&Head> = match &self.select {
            Select::Path(path) => log.register.value(path).into_iter().collect(),
            Select::Prefix(_) => log
                .register
                .values()
                .filter(|head| self.select.matches(&head.path))
                .collect(),
        };
        for head in heads {
            let told = self.told.first(&head.path);
            if told.is_some_and(|told| told.id == head.entry) {
                continue;
            }
            match log.shown(head) {
                Some(Ok(item)) => {
                    owed.insert(head.path.clone(), Slot::Change(Change::Put(item)));
                }
                Some(Err(blob)) => {
                    owed.insert(head.path.clone(), Slot::Blob(blob));
                }
                None => {}
            }
        }
        owed.extend(gone_slots(&log, &self.told, Heads::Winner));
        self.again.extend(owed.into_values());
    }
}

/// What a feed that told `told` owes for the paths that have no value now (`Winner`) or no head
/// (`All`): a removal, or `HeadsEnded` for every head it told there. A path the register still
/// holds a value for is not owed (its change, if any, is the listing's).
fn gone_slots(log: &Log, told: &Told, heads: Heads) -> Vec<(Name, Slot)> {
    let mut out = Vec::new();
    for (path, delivered) in told.paths() {
        match heads {
            Heads::All => {
                if log.register.heads_of(path).is_empty() {
                    out.push((
                        path.clone(),
                        Slot::Heads(Arc::new(HeadsEvent::of(path, &[]))),
                    ));
                }
            }
            Heads::Winner => {
                if log.register.value(path).is_some() {
                    continue;
                }
                let Some(told) = delivered.first() else {
                    continue;
                };
                let item = match log.register.winner(path) {
                    Some(removal) => removal.item(Bytes::new(), log.register.heads_of(path).len()),
                    None => Item {
                        path: path.clone(),
                        bytes: Bytes::new(),
                        by: told.person.clone(),
                        writer: told.id.device.clone(),
                        id: told.id.clone(),
                        as_of: None,
                        heads: 0,
                    },
                };
                out.push((path.clone(), Slot::Change(Change::Removed(item))));
            }
        }
    }
    out
}

impl Drop for RegisterFeed {
    fn drop(&mut self) {
        self.queue.close();
    }
}

impl SpaceInner {
    /// The kept part of an `Items` over `select`: the heads under it now, in path order, and a
    /// feed registered in the same step under the log's lock, so no change lies between the
    /// listing and the queue. `heads` says which: the winner of each path, or every head. A
    /// feed of every head also owes the values in pieces of the heads that do not win and are
    /// among the [`HEADS_MAX`] of highest rank (the ones it tells): they are gathered (they are
    /// fetched when only a winner is wanted). [`HeapError::Sealed`] for a
    /// person a sealed space does not list as a reader.
    pub(crate) fn kept_feed(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        select: Select,
        heads: Heads,
    ) -> Result<RegisterFeed, HeapError> {
        self.kept_feed_from(node, select, heads, None)
    }

    /// [`Self::kept_feed`] for a feed that goes on from another source (`AttachedNode::promote`:
    /// the remote feed of an attached `get`, over the same space now held here): it remembers
    /// what the other told (`told`), so no entry is told again, owes a removal (or `HeadsEnded`)
    /// for each path it told that has nothing now, tells [`GetNotice::HolderChanged`] before the
    /// first of what it gives, and with `listing_done` gives what changed as changes. Everything is
    /// read in the step that registers its queue, under the log's lock.
    #[cfg(feature = "attach")]
    pub(crate) fn kept_feed_resumed(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        select: Select,
        heads: Heads,
        told: Told,
        listing_done: bool,
        notices: VecDeque<GetNotice>,
    ) -> Result<RegisterFeed, HeapError> {
        let mut feed = self.kept_feed_from(node, select, heads, Some((told, listing_done)))?;
        // What the old source still held to say comes first, then that the holder changed.
        feed.held = notices;
        feed.held.push_back(GetNotice::HolderChanged);
        Ok(feed)
    }

    fn kept_feed_from(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        select: Select,
        heads: Heads,
        resume: Option<(Told, bool)>,
    ) -> Result<RegisterFeed, HeapError> {
        let mut gather: Vec<Blob> = Vec::new();
        let (listed, queue, fold_version, checked, gone) = {
            let log = self.log.lock();
            self.check_reader(&log)?;
            if log.sealed() && log.has_closed() {
                return Err(self.sealed_error(&log));
            }
            let mut listed = VecDeque::new();
            match heads {
                Heads::Winner => {
                    let mut list = |head: &Head| match log.shown(head) {
                        Some(Ok(item)) => listed.push_back(Slot::Change(Change::Put(item))),
                        Some(Err(blob)) => listed.push_back(Slot::Blob(blob)),
                        None => {}
                    };
                    match &select {
                        Select::Path(path) => {
                            log.register.value(path).into_iter().for_each(&mut list)
                        }
                        Select::Prefix(_) => log
                            .register
                            .values()
                            .filter(|head| select.matches(&head.path))
                            .for_each(&mut list),
                    }
                }
                Heads::All => {
                    let mut list = |path: &Name, now: &[Head]| {
                        // The winner's pieces are gathered as any winner's are.
                        let event = HeadsEvent::of(path, now);
                        for head in event.now.iter().skip(1).filter(|head| !head.removal) {
                            if let Some(Err(blob)) = log.shown(head) {
                                gather.push(blob);
                            }
                        }
                        listed.push_back(Slot::Heads(Arc::new(event)));
                    };
                    match &select {
                        Select::Path(path) => {
                            let now = log.register.heads_of(path);
                            if !now.is_empty() {
                                list(path, now);
                            }
                        }
                        Select::Prefix(_) => {
                            for (path, now) in log.register.paths_with_heads() {
                                if select.matches(path) {
                                    list(path, now);
                                }
                            }
                        }
                    }
                }
            }
            // What a feed that is resumed owes for the paths it told that have nothing now,
            // read in the step that registers its queue: nothing lies between.
            let gone = resume
                .as_ref()
                .map_or_else(Vec::new, |(told, _)| gone_slots(&log, told, heads));
            let queue = Queue::new(node.config.watch_queue, select.clone(), heads == Heads::All);
            self.watchers.lock().push(Arc::clone(&queue));
            let version = log.fold.version();
            let at = version.load(Ordering::SeqCst);
            (listed, queue, version, at, gone)
        };
        if !gather.is_empty() {
            {
                let mut owed = self.owed.lock();
                for blob in gather.into_iter().filter(|b| !self.is_whole(node, b)) {
                    owed.insert(blob.id.clone(), blob);
                }
            }
            node.nudge(&self.name);
        }
        let mut feed = RegisterFeed {
            listed,
            again: VecDeque::new(),
            ready: VecDeque::new(),
            held: VecDeque::new(),
            queue,
            space: Arc::clone(self),
            node: Arc::clone(node),
            select,
            heads,
            told: Told::default(),
            ended: false,
            parked: false,
            checked,
            fold_version,
        };
        if let Some((told, listing_done)) = resume {
            feed.told = told;
            // A feed that had told its whole listing is told what changed since as changes, not
            // as a listing: Items does not read a listing again.
            if listing_done {
                feed.again.extend(feed.listed.drain(..));
            }
            feed.again.extend(gone.into_iter().map(|(_, slot)| slot));
        }
        Ok(feed)
    }

    /// The heads of the path of the value in pieces `blob`, if it is one of them now: what a
    /// feed of every head reads again when the value became whole.
    fn blob_heads(&self, blob: &Blob) -> Option<Arc<HeadsEvent>> {
        let log = self.log.lock();
        let head = log.register.head(&blob.id)?;
        Some(Arc::new(HeadsEvent::of(
            &head.path,
            log.register.heads_of(&head.path),
        )))
    }

    /// Tell the feeds of every head that the heads of a path changed. Nothing is read or built
    /// for a space with no such feed. A head among the [`HEADS_MAX`] of highest rank that is new
    /// there (the change holds no more) and does not win is a value in pieces to gather when it
    /// is one (the winner's is [`Effects::blobs`]): they are added to `blobs`. A head beyond
    /// them is not told by any feed, so its pieces are not fetched for one; they are when it
    /// rises into the 64.
    fn tell_heads(&self, log: &Log, change: HeadsChange, blobs: &mut Vec<Blob>) {
        let mut watchers = self.watchers.lock();
        watchers.retain(|q| !q.is_closed());
        let wanting: Vec<&Arc<Queue>> = watchers
            .iter()
            .filter(|q| q.heads && q.wants(&change.path))
            .collect();
        if wanting.is_empty() {
            return;
        }
        let new = |head: &&Head| !change.before.contains(&head.entry) && !head.removal;
        for head in change.after.iter().skip(1).filter(new) {
            if let Some(Err(blob)) = log.shown(head) {
                blobs.push(blob);
            }
        }
        let event = Arc::new(HeadsEvent {
            path: change.path,
            now: change.after,
            total: change.total,
        });
        for q in wanting {
            q.put(Slot::Heads(Arc::clone(&event)));
        }
    }
}

// -- The space ---------------------------------------------------------------------

/// What one `Log` call asks of the node once the lock is let go.
pub(crate) struct Routed {
    /// The flush ticket taken after the call's writes; `None` when it wrote
    /// nothing.
    pub ticket: Option<Ticket>,
    blobs: Vec<Blob>,
    repair: bool,
    nudge: bool,
}

/// One space on one node: the log, its publication and its feeds.
pub(crate) struct SpaceInner {
    pub(crate) name: Name,
    pub(crate) log: Mutex<Log>,
    pub(crate) publisher: Publisher,
    pub(crate) group: Arc<Group>,
    watchers: Mutex<Vec<Arc<Queue>>>,
    /// The queues [`Self::close_watchers`] closed, weakly: a feed parked on one (its cell moved to
    /// another holder by a demotion) is still reached by [`Self::wake_feeds`] at the rebind or
    /// the promotion that follows, which is its only way on.
    #[cfg(feature = "attach")]
    closed_watchers: Mutex<Vec<std::sync::Weak<Queue>>>,
    /// A carrier signs nothing and keeps no read key.
    pub(crate) follower: bool,
    pub(crate) closing: AtomicBool,
    /// The blob heads whose pieces are not all held, by entry: what
    /// [`Self::unassembled`] lists. The pieces' own marker (`assembled/`)
    /// says when one is whole; nothing is read to know it.
    owed: Mutex<HashMap<EntryId, Blob>>,
    /// The superseded values [`HeldHeap::kept_entry`] asked for, oldest first, at most
    /// [`ASKED_MAX`]: each with whether it was asked again since its gathering's last turn
    /// (spec §8.5). In memory only.
    asked: Mutex<VecDeque<(Blob, bool)>>,
    /// Where the last [`Forget::Below`] that stopped at its bound stopped: the next call with
    /// the same prefix and `keep_last` goes on from there (spec §10.3). In memory only.
    below: Mutex<Option<BelowWalk>>,
    /// Test seam: run once by the next `forget`, after it chose and named what it forgets and
    /// before it applies its batch, so a case can interleave a change there.
    #[cfg(test)]
    pub(crate) forget_seam: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The alerts kept for a state feed that begins later: the standing and the refused ones.
    alerts: Mutex<Alerts>,
    /// The [`Alert::RolledBack`] raised since the space was opened, standing or not
    /// ([`Heap::rollbacks`]).
    rollbacks: AtomicU64,
    /// The open state feeds of `get` (`GetOptions::state`), and how many there are: a routed
    /// call reads the count (relaxed) and does nothing more for a space with none.
    state_feeds: Mutex<Vec<Arc<StateQueue>>>,
    state_open: AtomicUsize,
    /// The keys of devices of readers this owner device granted epoch keys to whose
    /// certificates lapsed by this node's clock, as the last [`Self::sweep_lapsed`] found
    /// them: what owes the space a new epoch until one is signed (spec §6.5).
    lapsed: Mutex<BTreeSet<Name>>,
    /// For each granted key the last sweep could not judge, how many sweeps in a row it has
    /// stayed undecided ([`PENDING_SWEEPS_MAX`]): in memory only, so a restart counts again.
    pending: Mutex<BTreeMap<Name, u32>>,
    /// When this owner device last signed an epoch because keys of readers' devices were lost,
    /// by this node's clock ([`LOSS_EPOCH_INTERVAL_MS`]): in memory only, so a restart allows
    /// one more.
    last_loss_epoch: Mutex<Option<u64>>,
    /// The senders `Heap::emit` uses, kept so an emission does not look one up by the space's name.
    pub(crate) senders: crate::chan::tx::SenderCache,
}

/// The most devices of one person an owner device keeps of those it granted epoch keys of one
/// space to (spec §6.5). A reader chooses how many devices she asks with, so the record is
/// bounded per person: no reader can fill it for the others. A person has few devices, and one
/// whose certificate lapsed leaves the record when the epoch it owes is signed.
pub(crate) const GRANTEES_PER_PERSON: usize = 32;

/// How many sweeps in a row ([`SpaceInner::sweep_lapsed`]) a grantee may stay undecided
/// (`Pending`: the certificates it is judged by can be had neither from the record nor from
/// this node) before it owes the epoch (spec §6.5, §9.9). It counts sweeps and not time: no
/// verdict is read off a clock. A node whose trust contexts or certificates are still being
/// loaded stays undecided for a sweep or two; one still undecided after five (five minutes at
/// the default `lapse_sweep`) cannot vouch for that key any more, and a key nobody can vouch
/// for is re-keyed, never trusted by default.
pub(crate) const PENDING_SWEEPS_MAX: u32 = 5;

/// The shortest time between two epochs an owner device signs because keys of readers'
/// devices are lost (revoked, suspected or lapsed), in ms by this node's clock: ten minutes.
/// Every epoch makes each reader device ask again, and nothing else bounds how often one
/// reader can lose keys (she mints a key and forks it, or a certificate lapses: spec §9.8,
/// §9.9). The losses that come inside the interval stay owed, are folded into one epoch (it
/// accounts for all those known when it is signed) and are rotated away when the interval ends,
/// never dropped. A cost bound, not a verdict: nothing is accepted or refused by it; a key
/// lost during the interval holds the key in force for at most that long after this node knows
/// of it. The mark of the last such epoch is kept in memory: a restart allows one more.
pub(crate) const LOSS_EPOCH_INTERVAL_MS: u64 = 10 * 60 * 1000;

/// A signing step run under the lock: `None` when there is nothing to sign.
type Sign<'a> = &'a mut (dyn FnMut(&mut Log) -> Result<Option<Step>, HeapError> + Send);

/// A sealed space lists at most [`AUDIENCE_MAX`] readers, the owner among
/// them: an epoch names them all. Checked before anything is signed.
pub(crate) fn check_audience(readers: usize) -> Result<(), HeapError> {
    if readers > AUDIENCE_MAX {
        return Err(HeapError::BadRequest {
            why: format!(
                "a sealed space lists at most {AUDIENCE_MAX} readers, the owner included, and \
                 this asks for {readers}: list fewer readers, or make the space public"
            ),
        });
    }
    Ok(())
}

/// The digest of a set of revoked keys: what an epoch signed accounts for.
fn revocations_digest(revoked: &BTreeSet<Name>) -> [u8; 32] {
    let mut hash = Sha256::new();
    for key in revoked {
        hash.update(key.encode_to_tlv());
    }
    hash.finalize().into()
}

/// A path is the codec's: 1 to 8 generic components within its octet limit
/// (`wire::check_path`, the one definition).
fn check_path(path: &Name) -> Result<(), HeapError> {
    crate::wire::check_path(path).map_err(|e| HeapError::BadName {
        name: path.clone(),
        why: e.to_string(),
    })
}

/// The wait a refusal for want of a listing becomes for a device an offer
/// admitted.
const LISTING_AWAITED: &str = "an offer's answer admitted this device to the space, but the \
    members entry that lists its person has not arrived here yet; put again, or join again with \
    the same code (the offer answers the device it admitted)";

impl SpaceInner {
    pub(crate) fn new(
        log: Log,
        publisher: Publisher,
        group: Arc<Group>,
        follower: bool,
    ) -> SpaceInner {
        SpaceInner {
            name: log.space.clone(),
            log: Mutex::new(log),
            publisher,
            group,
            watchers: Mutex::new(Vec::new()),
            #[cfg(feature = "attach")]
            closed_watchers: Mutex::new(Vec::new()),
            follower,
            closing: AtomicBool::new(false),
            owed: Mutex::new(HashMap::new()),
            asked: Mutex::new(VecDeque::new()),
            below: Mutex::new(None),
            #[cfg(test)]
            forget_seam: Mutex::new(None),
            alerts: Mutex::new(Alerts::default()),
            rollbacks: AtomicU64::new(0),
            state_feeds: Mutex::new(Vec::new()),
            state_open: AtomicUsize::new(0),
            lapsed: Mutex::new(BTreeSet::new()),
            pending: Mutex::new(BTreeMap::new()),
            last_loss_epoch: Mutex::new(None),
            senders: crate::chan::tx::SenderCache::default(),
        }
    }

    /// Tell the feeds of `get` a change. An alert is no change of a path: it is kept when it is
    /// of a kind a later state feed is told, and told to the state feeds there are.
    pub(crate) fn tell(&self, change: Change) {
        if let Change::Alert(alert) = change {
            self.raise(&alert, None);
            self.tell_alert(&alert);
            return;
        }
        let mut watchers = self.watchers.lock();
        watchers.retain(|q| !q.is_closed());
        for q in watchers.iter() {
            tracing::trace!(target: TIMELINE, "watch_send");
            q.push(change.clone());
        }
    }

    /// Count an alert the space raises when it is a rollback and keep it when it is of a kind a
    /// state feed that begins later is told (`packet`: the packet a refusal is told for).
    /// `false` for a refusal already told.
    fn raise(&self, alert: &Alert, packet: Option<Name>) -> bool {
        if matches!(alert, Alert::RolledBack { .. }) {
            self.rollbacks.fetch_add(1, Ordering::AcqRel);
        }
        self.alerts.lock().record(alert.clone(), packet)
    }

    /// Wake the readers of the kept feeds and the state feeds: after a demotion, a promotion or a
    /// rebind a parked feed finds its cell's backend changed when it is polled, and only a wake
    /// makes its reader poll. The feeds parked on a queue the space's close closed are woken too.
    #[cfg(feature = "attach")]
    pub(crate) fn wake_feeds(&self) {
        for q in self.watchers.lock().iter() {
            q.waker.wake();
        }
        self.closed_watchers.lock().retain(|q| match q.upgrade() {
            Some(q) => {
                q.waker.wake();
                true
            }
            None => false,
        });
        for q in self.state_feeds.lock().iter() {
            q.wake();
        }
    }

    /// The space is over: the feeds end.
    pub(crate) fn close_watchers(&self) {
        let closed: Vec<Arc<Queue>> = self.watchers.lock().drain(..).collect();
        for q in &closed {
            q.close();
        }
        #[cfg(feature = "attach")]
        self.closed_watchers
            .lock()
            .extend(closed.iter().map(Arc::downgrade));
        self.close_state_feeds();
    }

    /// How many feeds are open (the kept feed of each `Items`): what
    /// the tests of `Heap::get` count to see a feed closed.
    #[cfg(test)]
    pub(crate) fn watching(&self) -> usize {
        self.watchers
            .lock()
            .iter()
            .filter(|q| !q.is_closed())
            .count()
    }

    /// How many open feeds dropped changes and have not read since (a kept feed that has to
    /// read the heads again is one): what the tests count to see that a change a feed does not
    /// want never takes a place in its queue.
    #[cfg(test)]
    pub(crate) fn overflowed(&self) -> usize {
        self.watchers
            .lock()
            .iter()
            .filter(|q| !q.is_closed() && q.st.lock().missed > 0)
            .count()
    }

    /// The persons the space lists, as the judge adopts them.
    pub(crate) fn listing(log: &Log) -> Listing {
        let fold = &log.fold;
        Listing {
            writers: fold.writers(),
            readers: match fold.readers() {
                Readers::Anyone => Vec::new(),
                Readers::Persons(p) => p,
            },
            cut: fold
                .removed_writers()
                .into_iter()
                .map(|(person, _)| person)
                .collect(),
        }
    }

    /// Act on what a `Log` call returned, under the space's lock: the one
    /// place effects are routed. `wrote`: the call stored something.
    pub(crate) fn route(&self, node: &NodeInner, log: &Log, fx: Effects, wrote: bool) -> Routed {
        let ticket = wrote.then(|| node.flusher.note_write());
        if let Some(p) = fx.publish {
            node.signatures.fetch_add(1, Ordering::Relaxed);
            let gate = if p.structural { ticket } else { None };
            self.publisher.submit(p.seq, gate);
        }
        // A device caught signing two packets at one name is suspected (by the call that
        // returned this alert): if it is a reader's device it holds the key in force.
        let equivocated = fx
            .alerts
            .iter()
            .any(|alert| matches!(alert, Alert::Equivocation { .. }));
        for change in fx.changes {
            self.tell(change);
        }
        // The heads of a path that changed, for the feeds that tell every head; a head that
        // does not win and is a value in pieces is gathered as a winner is.
        let mut blobs = fx.blobs;
        for change in fx.heads {
            self.tell_heads(log, change, &mut blobs);
        }
        for alert in fx.alerts {
            tracing::warn!(space = %self.name, ?alert, "alert");
            self.raise(&alert, None);
            self.tell_alert(&alert);
        }
        // A space with no state feed pays this one load, and nothing else.
        if self.state_open.load(Ordering::Relaxed) != 0 {
            self.tell_state(log);
        }
        let mut repair = false;
        if fx.membership {
            node.judge.note(&self.name, &Self::listing(log));
            // The channels of this space judge their receivers (and the sender itself) again
            // at once, and announce.
            node.chan.wake();
            node.release_joined(log);
            // A reader removed from the space ends the records of her devices at once.
            self.forget_non_readers(node, log);
            repair = !self.follower
                && log.sealed()
                && log.owner_only().is_ok()
                && (!log.fold.complete() || self.loss_owed(node, log) || self.rule_owed(log));
        }
        if equivocated && !repair {
            repair = self.loss_owed(node, log);
        }
        Routed {
            ticket,
            blobs,
            repair,
            nudge: !fx.wants.is_empty() || fx.membership,
        }
    }

    /// What follows a routed call once the lock is let go: blobs whose
    /// pieces are all held to tell, the epoch to repair, the fetch to wake (also when a value
    /// became owed its pieces: a key that opens a closed entry makes it a head whose pieces
    /// nothing else asks for).
    pub(crate) fn finish(self: &Arc<Self>, node: &Arc<NodeInner>, routed: Routed) {
        let mut nudge = routed.nudge;
        for blob in routed.blobs {
            // One still to gather is told when its last piece is held.
            if self.is_whole(node, &blob) {
                self.tell_blob(&blob);
            } else {
                self.owed.lock().insert(blob.id.clone(), blob);
                nudge = true;
            }
        }
        if routed.repair {
            self.spawn_repair(node);
        }
        if nudge {
            node.nudge(&self.name);
        }
    }

    /// Run `step` under the lock until it signs, waiting outside the lock
    /// whenever the reservation covering the seq is not yet durable. `step`
    /// answers `None` when there is nothing to sign. The entry's id and the
    /// ticket after its writes.
    async fn attempt(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        step: Sign<'_>,
    ) -> Result<Option<(EntryId, Ticket)>, HeapError> {
        loop {
            if self.closing.load(Ordering::Relaxed) {
                return Err(FlushError::Stopped.into());
            }
            let wait = {
                let mut log = self.log.lock();
                self.own_key_refusal(node, &log)?;
                match step(&mut log).map_err(|e| self.awaiting_listing(node, &log, e))? {
                    None => return Ok(None),
                    Some(Step::Done(id, fx)) => {
                        let mut routed = self.route(node, &log, fx, true);
                        // The epoch an own Members entry owes is signed by its
                        // signer, in line ([`Self::sign_members`]): a task of
                        // its own could sign it after the caller returned, or
                        // before the caller's own repair and leave that one
                        // with nothing to sign and a ticket that does not cover
                        // the epoch.
                        routed.repair = false;
                        drop(log);
                        let ticket = routed.ticket.expect("a signed entry was written");
                        self.finish(node, routed);
                        return Ok(Some((id, ticket)));
                    }
                    Some(Step::Wait(ticket)) => ticket,
                }
            };
            node.flusher.wait_durable(wait).await?;
        }
    }

    /// [`Self::attempt`] for a step that always has something to sign.
    pub(crate) async fn sign_with(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        mut step: impl FnMut(&mut Log) -> Result<Step, HeapError> + Send,
    ) -> Result<(EntryId, Ticket), HeapError> {
        let signed = self
            .attempt(node, &mut |log| step(log).map(Some))
            .await?
            .expect("a step that signs always yields");
        Ok(signed)
    }

    /// The keys of devices of a person the space reads for that may hold an epoch key and are
    /// lost, as this node knows it: the revocations held here of keys under the person's
    /// namespace, and the keys this node marks suspected under it (spec §9.8).
    fn reader_losses(&self, node: &NodeInner, log: &Log) -> BTreeSet<Name> {
        let Readers::Persons(readers) = log.fold.readers() else {
            return BTreeSet::new();
        };
        let suspected = node.suspicion.keys();
        readers
            .iter()
            .flat_map(|person| {
                node.judge
                    .revoked_under(person, &self.name)
                    .into_iter()
                    .chain(
                        suspected
                            .iter()
                            .filter(|key| key.has_prefix(person))
                            .cloned(),
                    )
            })
            .collect()
    }

    /// Whether this owner device owes the sealed space an epoch because a key
    /// of a reader's device is lost (spec §6.6, §9.8): revoked, suspected here or lapsed
    /// ([`Self::loss_debt`]), and the last epoch signed for lost keys is at least
    /// [`LOSS_EPOCH_INTERVAL_MS`] old (§9.9): inside the interval the debt waits, whole, to be
    /// folded into the one epoch that follows it.
    fn loss_owed(&self, node: &NodeInner, log: &Log) -> bool {
        self.loss_debt(node, log) && self.loss_epoch_due(node.now())
    }

    /// Whether an epoch for lost keys may be signed at `now`: none was signed in the last
    /// [`LOSS_EPOCH_INTERVAL_MS`]. A clock that went back before the last one allows it, so the
    /// bound never holds a lost key un-rotated for longer than the interval.
    fn loss_epoch_due(&self, now: u64) -> bool {
        self.last_loss_epoch
            .lock()
            .is_none_or(|last| now < last || now - last >= LOSS_EPOCH_INTERVAL_MS)
    }

    /// Whether a key of a reader's device is lost and no epoch signed here accounts for it: it
    /// changes no member, but the lost device holds the key in force and would open every later
    /// write. Owed while the lost keys known here are not those the last epoch this device
    /// signed accounted for (`revoked/<S>`), or a granted device's certificate lapsed.
    fn loss_debt(&self, node: &NodeInner, log: &Log) -> bool {
        if self.follower
            || !log.sealed()
            || log.fold.create() != Some(false)
            || log.owner_only().is_err()
        {
            return false;
        }
        let lost = self.reader_losses(node, log);
        !self.lapsed_readers(log).is_empty()
            || (!lost.is_empty()
                && node.store.get(&Kind::REVOKED.of(&self.name)).as_deref()
                    != Some(&revocations_digest(&lost)[..]))
    }

    /// The granted devices of a person the space reads for whose certificate lapsed.
    fn lapsed_readers(&self, log: &Log) -> BTreeSet<Name> {
        let Readers::Persons(readers) = log.fold.readers() else {
            return BTreeSet::new();
        };
        self.lapsed
            .lock()
            .iter()
            .filter(|key| readers.iter().any(|person| key.has_prefix(person)))
            .cloned()
            .collect()
    }

    /// The persons the space lists as readers (none for a public space).
    fn reading_persons(log: &Log) -> BTreeSet<Name> {
        match log.fold.readers() {
            Readers::Persons(readers) => readers.into_iter().collect(),
            Readers::Anyone => BTreeSet::new(),
        }
    }

    /// End the records of the devices of every person the space does not list as a reader
    /// now (spec §6.5): she is granted nothing more and an epoch has already left her out
    /// (or will be signed), so her records no longer owe anything and must not take the
    /// room of another person's.
    fn forget_non_readers(&self, node: &NodeInner, log: &Log) {
        if self.follower {
            return;
        }
        let readers = Self::reading_persons(log);
        for (at, _) in node.store.scan_under(&Kind::GRANTED.listing(&self.name), 0) {
            let reads = Kind::GRANTED
                .parse_pair(&self.name, &at)
                .is_some_and(|(person, _)| readers.contains(&person));
            if !reads {
                node.store.remove(&at);
            }
        }
    }

    /// Look at the devices this owner device granted epoch keys of the space to
    /// ([`NodeInner::note_grantee`]); a lapse moves no counter, so this runs on a timer
    /// (`Config.lapse_sweep`). It first ends the records of persons who no longer read the
    /// space and of revoked keys (an epoch accounts for a revoked key by `revoked/<S>`, not by
    /// the record). Each other record is judged by the seal key packet it was granted by,
    /// with the certificate chain the ask carried, so a restart that lost every certificate of
    /// another person's device does not hide a lapse (nothing is fetched). A key whose
    /// certificate is `Lapsed` by this node's clock owes the epoch; a renewed certificate held
    /// here ends the lapse. One that stays undecided for [`PENDING_SWEEPS_MAX`] sweeps in a
    /// row owes it too (it fails closed).
    pub(crate) async fn sweep_lapsed(&self, node: &Arc<NodeInner>) {
        if self.follower {
            return;
        }
        let readers = Self::reading_persons(&self.log.lock());
        let before = self.pending.lock().clone();
        let (mut lapsed, mut undecided) = (BTreeMap::new(), BTreeMap::new());
        for (at, wire) in node.store.scan_under(&Kind::GRANTED.listing(&self.name), 0) {
            let Some((person, key)) = Kind::GRANTED.parse_pair(&self.name, &at) else {
                node.store.remove(&at);
                continue;
            };
            if !readers.contains(&person) || node.judge.key_revoked(&key, &self.name) {
                node.store.remove(&at);
                continue;
            }
            let judged = match (GrantAsk::decode(wire), device_of(&key)) {
                (Ok(ask), Some(device)) => match Data::decode(ask.seal_packet.clone()) {
                    Ok(data) => Some(
                        node.judge
                            .validate_asker_packet(&data, &device, &self.name, &ask.chain)
                            .await,
                    ),
                    Err(_) => None,
                },
                _ => None,
            };
            match judged {
                Some(Judged::Refused(Refusal::Lapsed { .. })) => {
                    lapsed.insert(key, at);
                }
                Some(Judged::Valid(_) | Judged::Refused(_)) => {}
                // Undecided, or a record that cannot be read: counted.
                Some(Judged::Pending(_)) | None => {
                    let waited = before.get(&key).map_or(1, |n| n.saturating_add(1));
                    if waited >= PENDING_SWEEPS_MAX {
                        lapsed.insert(key.clone(), at);
                    }
                    undecided.insert(key, waited);
                }
            }
        }
        // An epoch signed while this sweep judged ended some records: they owe nothing.
        lapsed.retain(|_, at| node.store.get(at).is_some());
        *self.lapsed.lock() = lapsed.into_keys().collect();
        *self.pending.lock() = undecided;
    }

    /// The epoch signed for the lapsed devices ends their record: they are granted no
    /// key until they renew and ask again.
    fn forget_lapsed(&self, node: &NodeInner) {
        let lapsed = std::mem::take(&mut *self.lapsed.lock());
        self.pending.lock().retain(|key, _| !lapsed.contains(key));
        for (at, _) in node.store.scan_under(&Kind::GRANTED.listing(&self.name), 0) {
            let owed = Kind::GRANTED
                .parse_pair(&self.name, &at)
                .is_some_and(|(_, key)| lapsed.contains(&key));
            if owed {
                node.store.remove(&at);
            }
        }
    }

    /// Whether this owner device owes the sealed space a fresh epoch because
    /// the space was stored under an older owner rule (spec §9.9): a guest
    /// or node device of the owner may hold the key in force, and would open
    /// every later write. Owed until the epoch is signed and the rule is
    /// recorded.
    fn rule_owed(&self, log: &Log) -> bool {
        log.rule_stale
            && !self.follower
            && log.sealed()
            && log.fold.create() == Some(false)
            && log.owner_only().is_ok()
    }

    /// Look again at what the space wants at once, and spawn the epoch a
    /// revocation of a reader's device key owes, if any.
    pub(crate) fn settle(self: &Arc<Self>, node: &Arc<NodeInner>) {
        node.nudge(&self.name);
        let owed = {
            let log = self.log.lock();
            node.release_joined(&log);
            self.loss_owed(node, &log) || self.rule_owed(&log)
        };
        if owed {
            self.spawn_repair(node);
        }
    }

    fn spawn_repair(self: &Arc<Self>, node: &Arc<NodeInner>) {
        let (space, node) = (Arc::clone(self), Arc::clone(node));
        rt::spawn(async move {
            if let Err(e) = space.repair_epoch(&node).await {
                tracing::warn!(space = %space.name, "the epoch is not repaired: {e}");
            }
        });
    }

    /// Sign a new Epoch for exactly the readers when the space is sealed and
    /// the epoch in force is not for them (spec §3.3, rule 7), or when a key of
    /// a reader's device is revoked and no epoch signed here accounts for it:
    /// an owner device owes it after every change of members, whoever signed
    /// it.
    pub(crate) async fn repair_epoch(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
    ) -> Result<Option<(EntryId, Ticket)>, HeapError> {
        let now = node.now();
        self.attempt(node, &mut |log| {
            let fold = &log.fold;
            let owed = self.loss_owed(node, log);
            let rule = self.rule_owed(log);
            if fold.create() != Some(false)
                || (fold.complete() && !owed && !rule)
                || log.owner_only().is_err()
            {
                return Ok(None);
            }
            let Readers::Persons(audience) = fold.readers() else {
                return Ok(None);
            };
            let accounted = revocations_digest(&self.reader_losses(node, log));
            let step = log.sign_epoch(audience, now)?;
            if matches!(step, Step::Done(..)) {
                node.store.insert(
                    Kind::REVOKED.of(&self.name),
                    Bytes::copy_from_slice(&accounted),
                );
                self.forget_lapsed(node);
                if owed {
                    *self.last_loss_epoch.lock() = Some(now);
                }
                if rule {
                    // The fresh epoch is the one in force: no key a guest or
                    // node device of the owner held opens what is written now.
                    log.rule_stale = false;
                    node.record_rule(&self.name);
                }
            }
            Ok(Some(step))
        })
        .await
    }

    /// Sign `ops` as Members entries, as many as the entry limits need (the
    /// first carries `create`, and one is signed for it even with no
    /// operations), then the epoch the new members owe. The entry signed
    /// last: its id and flush ticket.
    async fn sign_members(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        mut create: Option<bool>,
        ops: Vec<Op>,
    ) -> Result<Option<(EntryId, Ticket)>, HeapError> {
        let mut batches = crate::log::pack_ops(ops);
        if create.is_some() && batches.is_empty() {
            batches.push(Vec::new());
        }
        let mut last = None;
        for ops in batches {
            let (create, now) = (create.take(), node.now());
            let body = |log: &mut Log| {
                let members = MembersBody {
                    create,
                    ops: ops.clone(),
                };
                log.sign_members(members, now)
            };
            last = Some(self.sign_with(node, body).await?);
        }
        Ok(self.repair_epoch(node).await?.or(last))
    }

    /// Sign the creation of a new space: its Members entries, then its first
    /// epoch when it is private. Returns after the covering flush.
    pub(crate) async fn sign_creation(
        self: &Arc<Self>,
        node: &Arc<NodeInner>,
        share: &Share,
    ) -> Result<(), HeapError> {
        let (anyone, readers) = match &share.readers {
            Readers::Anyone => (true, &[][..]),
            Readers::Persons(persons) => (false, &persons[..]),
        };
        let ops = adds(&share.writers, readers, None, |who, _| *who == node.ns);
        if let Some((_, ticket)) = self.sign_members(node, Some(anyone), ops).await? {
            node.flusher.wait_durable(ticket).await?;
        }
        Ok(())
    }

    /// Before a removal binds what this device holds of the removed persons'
    /// devices, give entries it has heard of and not yet fetched
    /// `Config.first_look` to arrive: what it never held is left outside the
    /// cut. Devices it has not heard of are not waited for.
    pub(crate) async fn look_for_removed(&self, node: &Arc<NodeInner>, removed: &[Name]) {
        if removed.is_empty() {
            return;
        }
        let deadline = rt::Instant::now() + node.config.first_look;
        loop {
            let owed = self.log.lock().missing().into_iter().any(|want| {
                want.digest.is_none() && removed.contains(&node.person_of(&want.device))
            }) || self
                .group
                .probes()
                .iter()
                .any(|(device, _)| removed.contains(&node.person_of(device)));
            if !owed || rt::Instant::now() >= deadline {
                return;
            }
            node.nudge(&self.name);
            rt::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// A device whose own key is revoked by a context held here, or marked
    /// suspected, signs nothing: peers would refuse it, and the host should
    /// hear why now.
    fn own_key_refusal(&self, node: &NodeInner, log: &Log) -> Result<(), HeapError> {
        let key = &log.key;
        let ctx = node.judge.validator.keyring().context_for(key);
        let why = if ctx.is_revoked(key) {
            Refusal::Untrusted {
                why: format!(
                    "the trust context of {} revokes this device's key {key}: it signs nothing \
                     until the namespace's owner enrolls the device with a new key",
                    ctx.namespace()
                ),
            }
        } else if let Some(since) = node.suspicion.since(key) {
            Refusal::Suspected {
                key: key.clone(),
                since,
            }
        } else {
            return Ok(());
        };
        Err(HeapError::Refused {
            name: log_name(&log.device, &self.name, log.next_seq()),
            why,
        })
    }

    /// `refused`, a refusal to write for want of a listing, as it stands for
    /// this device: [`HeapError::NotAllowed`] ("ask the owner") becomes
    /// [`HeapError::NotReady`] while an offer's answer admitted the device
    /// ([`crate::Node::note_joined`]) and the fold does not list its person yet:
    /// the entry that does is on its way. Only a device that really is no
    /// member is told to ask the owner. Any other error is returned as it is.
    fn awaiting_listing(&self, node: &NodeInner, log: &Log, refused: HeapError) -> HeapError {
        if matches!(refused, HeapError::NotAllowed { .. }) && node.joining(log) {
            return HeapError::NotReady {
                name: self.name.clone(),
                why: LISTING_AWAITED.into(),
            };
        }
        refused
    }

    /// A writer that is no reader of a sealed space cannot seal in it: told
    /// as it is, not as a wait that never ends, unless the owner's logs have a
    /// hole below an entry held ([`Log::owner_whole`]): the audience is then
    /// only partly known, and the refusal waits for the hole.
    fn may_seal(&self, log: &Log) -> Result<(), HeapError> {
        let (fold, person) = (&log.fold, &log.person);
        if log.sealed() && fold.is_writer(person) && !fold.is_reader(person) {
            log.owner_whole()?;
            return Err(HeapError::NotAllowed {
                space: self.name.clone(),
                refused: Access::Write,
                why: "the space is sealed and this device's person may write but is not in its \
                      audience, so nothing it writes could be sealed for the readers; ask the \
                      owner to add this person as a reader"
                    .into(),
            });
        }
        Ok(())
    }

    /// What a read of a sealed space with an entry held closed answers: a
    /// wait when the keys of the closed entries are to be granted to this
    /// device ([`Log::awaits_keys`]; the key comes by the grant pull), else
    /// [`HeapError::Sealed`].
    fn sealed_error(&self, log: &Log) -> HeapError {
        if log.awaits_keys() {
            HeapError::NotReady {
                name: self.name.clone(),
                why: "an entry of it is sealed in an epoch whose key this device is entitled to \
                      and is being fetched from the devices that hold it (the grant pull)"
                    .into(),
            }
        } else {
            HeapError::Sealed {
                space: self.name.clone(),
            }
        }
    }

    /// Record, once per entry, that `why` refused the packet
    /// `data`: the judge's refusals and the mark on its key, which the log
    /// alerts nothing of. A transient bad signature, a cut (the log alerts
    /// it) and the rest are not told here.
    pub(crate) fn alert_refused_packet(&self, data: &Data, why: &Refusal) {
        let name: &Name = &data.name;
        let told_here = matches!(
            why,
            Refusal::Lapsed { .. } | Refusal::Untrusted { .. } | Refusal::Suspected { .. }
        );
        let Some(entry) = parse_log_name(name).filter(|_| told_here) else {
            return;
        };
        let alert = Alert::Refused {
            id: EntryId {
                device: entry.device,
                seq: entry.seq,
                digest: signed_digest_of(data),
            },
            why: why.clone(),
            next: why.next(),
        };
        if self.raise(&alert, Some(name.clone())) {
            tracing::warn!(space = %self.name, entry = %name, ?why, "an entry is refused");
            self.tell_alert(&alert);
        }
    }

    /// The reader check of `get`: a sealed space shows nothing
    /// to a person outside its audience.
    pub(crate) fn check_reader(&self, log: &Log) -> Result<(), HeapError> {
        if log.sealed() && !log.fold.is_reader(&log.person) {
            return Err(HeapError::Sealed {
                space: self.name.clone(),
            });
        }
        Ok(())
    }

    /// Whether every piece of `blob` is held here and the value recorded
    /// whole (`assembled/<entry>`): one lookup, nothing read.
    fn is_whole(&self, node: &NodeInner, blob: &Blob) -> bool {
        node.store
            .contains(&Kind::ASSEMBLED.of(&blob.id.name(&self.name)))
    }

    /// How many heads `path` has now.
    fn heads_at(&self, path: &Name) -> usize {
        self.log.lock().register.heads_of(path).len()
    }

    /// The value in pieces of `blob`, joined from the store and opened
    /// (under its epoch key when the space is private): outside the lock. A
    /// value not recorded whole is not read at all, so nothing of the size
    /// its entry declares (up to 64 MiB) is allocated for one that cannot be
    /// returned.
    fn read_blob(&self, node: &NodeInner, blob: &Blob) -> Result<Bytes, HeapError> {
        let name = blob.id.name(&self.name);
        let key = (self.log.lock().entry_key(&blob.id))
            .ok_or_else(|| HeapError::Unavailable { name: name.clone() })?;
        if !self.is_whole(node, blob) {
            return Err(HeapError::Unavailable { name });
        }
        let body = ChunksBody {
            size: blob.size,
            root: blob.root,
        };
        let stored = pieces::read(&*node.store, &name, &body).map_err(|e| {
            // The store lost or damaged a piece it recorded whole: the value
            // is gathered again, from what the store still holds and the peers.
            node.store.remove(&Kind::ASSEMBLED.of(&name));
            node.flusher.note_write();
            self.owed.lock().insert(blob.id.clone(), blob.clone());
            node.nudge(&self.name);
            match e {
                pieces::PieceError::Incomplete { .. } => {
                    HeapError::Unavailable { name: name.clone() }
                }
                other => HeapError::local(other),
            }
        })?;
        match key {
            None => Ok(Bytes::from(stored)),
            Some(key) => seal::open_payload(&key, &name, &stored)
                .map(Bytes::from)
                .ok_or_else(|| {
                    HeapError::local(format!(
                        "the sealed value of {name} does not open under its epoch key"
                    ))
                }),
        }
    }

    /// The change that puts the value of `blob`, if it is still the head of
    /// its path and whole: read now, by the feed that reaches it.
    fn blob_change(&self, node: &NodeInner, blob: &Blob) -> Option<Change> {
        let bytes = self.read_blob(node, blob).ok()?;
        let log = self.log.lock();
        let head = log.register.values().find(|h| h.entry == blob.id)?;
        let heads = log.register.heads_of(&head.path).len();
        Some(Change::Put(head.item(bytes, heads)))
    }

    /// Tell every feed a blob head that is whole: the queues hold the
    /// reference and each feed reads the value when it gets to it. A feed of every head is
    /// told whichever head it is; the others only the winner (nothing is told for a head that
    /// something newer superseded).
    fn tell_blob(&self, blob: &Blob) {
        let (path, wins) = {
            let log = self.log.lock();
            let Some(head) = log.register.head(&blob.id) else {
                return;
            };
            let wins = log
                .register
                .winner(&head.path)
                .is_some_and(|winner| winner.entry == blob.id);
            (head.path.clone(), wins)
        };
        let mut watchers = self.watchers.lock();
        watchers.retain(|q| !q.is_closed());
        for q in watchers
            .iter()
            .filter(|q| q.wants(&path) && (q.heads || wins))
        {
            q.put(Slot::Blob(blob.clone()));
        }
    }

    /// The last piece of `blob` is held: record the value whole (after its
    /// pieces, in write order) and tell. A value whose pieces were forgotten here is recorded
    /// whole only while it is owed again and every piece of it is held (one may have been
    /// dropped in flight while it was not owed), and its `forgotten/` record goes in the same
    /// batch (spec §8.8). It decides under the log's lock, where [`HeldHeap::forget`] applies
    /// its batch, so a forget never lands between the look and the record. Whether it was
    /// recorded whole: `false` tells the gathering to go on.
    pub(crate) fn assembled(self: &Arc<Self>, node: &Arc<NodeInner>, blob: &Blob) -> bool {
        let entry = blob.id.name(&self.name);
        let forgotten = Kind::FORGOTTEN.of(&entry);
        let whole = Kind::ASSEMBLED.of(&entry);
        let one = Bytes::from_static(&[1]);
        // Read before the log's lock (it takes it); a forget after this look leaves it false.
        let owes = node.store.contains(&forgotten) && self.owes(&blob.id);
        {
            let _log = self.log.lock();
            if node.store.contains(&forgotten) {
                let held = || {
                    Shape::of(blob.size)
                        .kinds()
                        .all(|kind| node.store.contains(&piece_name(&entry, kind)))
                };
                if !owes || !held() {
                    return false;
                }
                node.store.apply(vec![
                    StoreOp::Insert(whole, one),
                    StoreOp::Remove(forgotten),
                ]);
            } else {
                node.store.insert(whole, one);
            }
        }
        node.flusher.note_write();
        self.owed.lock().remove(&blob.id);
        self.asked.lock().retain(|(b, _)| b.id != blob.id);
        self.tell_blob(blob);
        true
    }

    /// Whether `id`'s value is owed its pieces now ([`Self::unassembled`]).
    fn owes(&self, id: &EntryId) -> bool {
        self.unassembled().iter().any(|b| b.id == *id)
    }

    /// Drop from `ops` the pieces of values forgotten here and not owed again (spec §8.8): a
    /// piece in flight when its value was forgotten is not kept.
    pub(crate) fn drop_forgotten(&self, store: &dyn DataStore, ops: &mut Vec<StoreOp>) {
        let mut owed: Option<HashSet<Name>> = None;
        let mut keep: HashMap<Name, bool> = HashMap::new();
        ops.retain(|op| {
            let StoreOp::Insert(name, _) = op else {
                return true;
            };
            let Some(piece) = parse_piece_name(name) else {
                return true;
            };
            *keep.entry(piece.entry).or_insert_with_key(|entry| {
                !store.contains(&Kind::FORGOTTEN.of(entry))
                    || owed
                        .get_or_insert_with(|| {
                            let owed = self.unassembled().into_iter();
                            owed.map(|b| b.id.name(&self.name)).collect()
                        })
                        .contains(entry)
            })
        });
    }

    /// The value in pieces the applied write entry `id` wrote, if it may be forgotten: the
    /// value of no head held here (spec §8.8).
    fn forgettable(&self, log: &Log, id: &EntryId) -> Result<Blob, HeapError> {
        let writes = match log.written(id) {
            Err(HeapError::Sealed { .. }) => return Err(self.sealed_error(log)),
            other => other?,
        };
        if log.register.head(id).is_some() {
            return Err(self.current_value(id));
        }
        let name = id.name(&self.name);
        writes
            .into_iter()
            .find_map(|w| w.value.err())
            .ok_or_else(|| HeapError::BadRequest {
                why: format!(
                    "{name} carries its value inside the entry (INLINE), which is never \
                     forgotten; only a value written in pieces is"
                ),
            })
    }

    /// The refusal of forgetting `id`'s value: it is the value of a head held here.
    fn current_value(&self, id: &EntryId) -> HeapError {
        let name = id.name(&self.name);
        HeapError::BadRequest {
            why: format!(
                "{name} is the head of a path here: this is a current value, never \
                 forgotten; write over it first, or forget a superseded value"
            ),
        }
    }

    /// [`Forget::Below`]: the values in pieces of the paths under `prefix` older than the
    /// nearest `keep_last` superseded versions of each, walked back from the path's heads by
    /// each entry's signed `after`, not forgotten already: at most [`FORGET_MAX`], and at most
    /// [`FORGET_VISIT_MAX`] entries read and paths looked at. The walk takes the log's lock
    /// for one entry at a time (an entry never changes), so no call holds it for long; where
    /// it stopped is kept, and the next call with the same prefix and `keep_last` goes on from
    /// there. A ref the walk cannot read ends that branch. Whether it stopped before its end.
    fn older(&self, node: &NodeInner, prefix: &Name, keep_last: u32) -> (Vec<Blob>, bool) {
        let mut walk = self
            .below
            .lock()
            .take()
            .filter(|w| w.prefix == *prefix && w.keep_last == keep_last)
            .unwrap_or_else(|| BelowWalk {
                prefix: prefix.clone(),
                keep_last,
                path: None,
                at: None,
            });
        let mut chosen = Vec::new();
        let mut visits = 0usize;
        let more = loop {
            if chosen.len() == FORGET_MAX || visits >= FORGET_VISIT_MAX {
                break true;
            }
            let Some(at) = walk.at.as_mut() else {
                visits += 1;
                let log = self.log.lock();
                let Some((path, heads)) = log.register.path_after(prefix, walk.path.as_ref())
                else {
                    break false;
                };
                walk.at = Some(PathWalk {
                    seen: HashSet::new(),
                    queue: heads.iter().map(|h| (h.entry.clone(), true)).collect(),
                    superseded: 0,
                });
                walk.path = Some(path.clone());
                continue;
            };
            let Some((id, is_head)) = at.queue.pop_front() else {
                walk.at = None;
                continue;
            };
            if !at.seen.insert(id.clone()) {
                continue;
            }
            visits += 1;
            let path = walk.path.as_ref().expect("a path's walk has its path");
            let (write, head) = {
                let log = self.log.lock();
                (log.write_at(&id, path), log.register.head(&id).is_some())
            };
            let Ok(write) = write else {
                continue;
            };
            at.queue.extend(write.after.into_iter().map(|r| (r, false)));
            if is_head {
                continue;
            }
            at.superseded += 1;
            if at.superseded <= u64::from(keep_last) || head {
                continue;
            }
            let Err(blob) = write.value else {
                continue;
            };
            if !node
                .store
                .contains(&Kind::FORGOTTEN.of(&id.name(&self.name)))
            {
                chosen.push(blob);
            }
        };
        if more {
            *self.below.lock() = Some(walk);
        }
        (chosen, more)
    }

    /// Forget the pieces of `chosen` in one store batch: every piece held, `assembled/` out,
    /// `forgotten/` in; and no more asks for them. The piece names follow from each value's
    /// size ([`Shape`]): what is held is looked up by name, outside the log's lock, and no
    /// piece is read. The batch is decided and applied under the log's lock: a value that is
    /// the value of a head again by then (a withdrawal restored it) is not forgotten, so no
    /// head loses its pieces (spec §8.8). With `all_or_none` ([`Forget::Entries`]) such a value
    /// refuses the call and nothing is forgotten; otherwise it is left out. A value this device
    /// wrote, while the node names no holder, refuses the call unless `allow_last_copy`: its
    /// pieces here may be its last copy (spec §8.8 rule 6).
    fn drop_pieces(
        &self,
        node: &NodeInner,
        chosen: Vec<Blob>,
        all_or_none: bool,
        allow_last_copy: bool,
    ) -> Result<Forgotten, HeapError> {
        let holders = node.config.holders.iter().any(|h| *h != node.device);
        if !allow_last_copy
            && !holders
            && let Some(own) = chosen.iter().find(|b| b.id.device == node.device)
        {
            return Err(HeapError::BadRequest {
                why: format!(
                    "{} is a value this device wrote and the node names no holder \
                     (Config::holders): its pieces here may be its last copy anywhere, \
                     and forgetting them may lose it for good; name a holder first, or \
                     call forget with allow_last_copy to forget it anyway",
                    own.id.name(&self.name)
                ),
            });
        }
        let named: Vec<(Blob, Vec<Name>)> = chosen
            .into_iter()
            .map(|blob| {
                let entry = blob.id.name(&self.name);
                let held = Shape::of(blob.size)
                    .kinds()
                    .map(|kind| piece_name(&entry, kind))
                    .filter(|piece| node.store.contains(piece))
                    .collect();
                (blob, held)
            })
            .collect();
        #[cfg(test)]
        if let Some(seam) = self.forget_seam.lock().take() {
            seam();
        }
        let mut ops = Vec::new();
        let mut pieces = 0u64;
        let mut entries = Vec::with_capacity(named.len());
        {
            let log = self.log.lock();
            for (blob, held) in named {
                if log.register.head(&blob.id).is_some() {
                    if all_or_none {
                        return Err(self.current_value(&blob.id));
                    }
                    continue;
                }
                let entry = blob.id.name(&self.name);
                pieces += held.len() as u64;
                ops.extend(held.into_iter().map(StoreOp::Remove));
                ops.push(StoreOp::Remove(Kind::ASSEMBLED.of(&entry)));
                ops.push(StoreOp::Insert(
                    Kind::FORGOTTEN.of(&entry),
                    Bytes::from_static(&[1]),
                ));
                entries.push(blob.id);
            }
            if !ops.is_empty() {
                node.store.apply(ops);
            }
        }
        if !entries.is_empty() {
            self.asked
                .lock()
                .retain(|(b, _)| entries.iter().all(|id| *id != b.id));
            node.flusher.note_write();
        }
        let own = entries.iter().any(|id| id.device == node.device);
        Ok(Forgotten {
            last_copy_risk: own && !holders,
            pieces,
            entries,
            more: false,
        })
    }

    /// The blob heads of the log, as they stand at start, whose pieces are
    /// not all held: owed. One read of each head's entry, once; afterwards
    /// [`Self::finish`] adds what an entry newly makes a head.
    pub(crate) fn seed_owed(&self, node: &NodeInner) {
        let blobs = self.log.lock().blob_heads();
        let owed = blobs.into_iter().filter(|b| !self.is_whole(node, b));
        self.owed.lock().extend(owed.map(|b| (b.id.clone(), b)));
    }

    /// The values owed their pieces that are still the head of their path (the winner, or any
    /// head while a feed of every head is open), then the superseded ones a caller asked for
    /// ([`Self::ask`]): what is fetched, and asked again while owed. One superseded and not
    /// asked for is dropped (it comes back if a removal makes it the head again).
    pub(crate) fn unassembled(&self) -> Vec<Blob> {
        let every = self
            .watchers
            .lock()
            .iter()
            .any(|q| q.heads && !q.is_closed());
        let mut owed = self.owed.lock();
        if !owed.is_empty() {
            let heads: HashSet<EntryId> = {
                let log = self.log.lock();
                if every {
                    let all = log.register.paths_with_heads();
                    all.flat_map(|(_, heads)| heads.iter().map(|h| h.entry.clone()))
                        .collect()
                } else {
                    log.register.values().map(|h| h.entry.clone()).collect()
                }
            };
            owed.retain(|id, _| heads.contains(id));
        }
        let mut blobs: Vec<Blob> = owed.values().cloned().collect();
        let asked = self.asked.lock();
        let more = asked.iter().filter(|(b, _)| !owed.contains_key(&b.id));
        blobs.extend(more.map(|(b, _)| b.clone()));
        blobs
    }

    /// A caller read the superseded value `blob` and found it not whole: it is owed its pieces
    /// in the `asked` set, as the newest ask (the oldest dropped past [`ASKED_MAX`]), and marked
    /// asked again for its gathering's next turn.
    fn ask(&self, node: &NodeInner, blob: Blob) {
        {
            let mut asked = self.asked.lock();
            if let Some(at) = asked.iter().position(|(b, _)| b.id == blob.id) {
                asked.remove(at);
            }
            asked.push_back((blob, true));
            while asked.len() > ASKED_MAX {
                asked.pop_front();
            }
        }
        node.nudge(&self.name);
    }

    /// Whether the gathering of `id` takes another turn: a value owed as a head always does;
    /// an asked one only if a caller asked again since the last turn, which this takes (so a
    /// caller that stops asking costs one turn more at most, and no clock decides it).
    pub(crate) fn still_owed(&self, id: &EntryId) -> bool {
        if self.unassembled().iter().all(|b| b.id != *id) {
            return false;
        }
        if self.owed.lock().contains_key(id) {
            return true;
        }
        let mut asked = self.asked.lock();
        let Some(at) = asked.iter().position(|(b, _)| b.id == *id) else {
            return false;
        };
        if std::mem::take(&mut asked[at].1) {
            return true;
        }
        asked.remove(at);
        false
    }
}

// -- The held heap -----------------------------------------------------------------

/// A space of a node this process holds: what a host reads, writes and serves, reaching the
/// node's store, keyring and channels directly. [`Heap`] is the handle an application keeps
/// (it reaches this through a cell that a takeover can rebind); this is what
/// the holder side of the node works on, and the sibling surface of a host that is the holder
/// itself ([`HeldHeap::removed_by`], which a [`Heap`] has not).
#[derive(Clone)]
pub struct HeldHeap {
    pub(crate) inner: Arc<SpaceInner>,
    pub(crate) node: Arc<NodeInner>,
}

impl std::fmt::Debug for HeldHeap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldHeap")
            .field("name", &self.inner.name)
            .finish()
    }
}

impl HeldHeap {
    pub(crate) fn new(inner: Arc<SpaceInner>, node: Arc<NodeInner>) -> HeldHeap {
        HeldHeap { inner, node }
    }

    /// The space's name, `<owner>/32=data/…`.
    pub fn name(&self) -> &Name {
        &self.inner.name
    }

    /// Write `bytes` at `path` (relative to the space); empty bytes remove
    /// the path. Returns when the entry is signed, stored and applied, and
    /// served and announced at once (a Members or Epoch entry excepted); with
    /// `opts.durable` after the flush that covers it. Never waits for a peer.
    ///
    /// The entry supersedes every head of `path` this device holds when it signs (at most
    /// [`MERGED_MAX`]; the rest stay heads). A library that merges concurrent writes itself
    /// does not use this: a head that arrived after it read the heads would be superseded
    /// without having been merged. It uses [`Self::put_merged`].
    ///
    /// A value over the inline limit goes in pieces under the entry, written
    /// in the entry's own batch, and is sealed whole first in a private space.
    pub async fn put(
        &self,
        path: &Name,
        bytes: Bytes,
        opts: PutOptions,
    ) -> Result<EntryId, HeapError> {
        Ok(self.write(path, bytes, opts, None).await?.0)
    }

    /// Write `bytes` at `path` as the merge of exactly the heads `merged`: the entry supersedes
    /// those and no others (sorted and without repeats), where [`Self::put`] supersedes every
    /// head held when it signs. This is the put of a library that merges concurrent writes
    /// itself ([`GetOptions::heads`](crate::GetOptions) of [`Heads::All`](crate::Heads) tells every head, and
    /// [`Self::kept_all`] reads them): a head that arrived between the read and the put is
    /// **not** named, so it stays a head, the next read tells it, and the library merges again.
    /// Nothing the library did not merge is superseded, so nothing is lost without being seen.
    ///
    /// [`Merged::open`] is the heads of `path` other than the new entry as of the put, read
    /// under the lock that signed it: empty means this put left a single head. At most
    /// [`MERGED_MAX`] heads can be named, so a fork of `N` heads takes `⌈(N-1)/7⌉` rounds: merge
    /// [`MERGED_MAX`] of them, then the heads left and that merge, and so on.
    ///
    /// **The library's contract** (not enforced; it is what makes replicas converge):
    ///
    /// 1. Merge deterministically: the same heads give the same bytes, whatever order they are
    ///    given in and whichever replica merges.
    /// 2. With the heads `S` read and their merge `R`, put **only if some head's bytes differ
    ///    from `R`** (then `put_merged(R, S)`); if every head already holds `R`, write nothing.
    ///    Two replicas that merge the same heads each put an entry of bytes `R`; a library that
    ///    merged again whenever it saw two heads would merge those two forever, and one that
    ///    follows the rule leaves two heads of equal bytes (the winner is the same on every
    ///    replica) and writes nothing more.
    ///
    /// # Errors
    ///
    /// As [`Self::put`], and: [`HeapError::BadRequest`] (fix the request) for more than
    /// [`MERGED_MAX`] distinct ids and for an id that is applied at another path; and
    /// [`HeapError::NotReady`] (retry later, or read the heads again) for an id that is not an
    /// applied entry here (not held yet, refused, held closed or outside a cut). An id that is
    /// applied at `path` and is no head any more (something superseded it) is accepted and
    /// changes nothing: whatever superseded it stays a head, concurrent with the new entry.
    /// Nothing is signed when it refuses.
    pub async fn put_merged(
        &self,
        path: &Name,
        bytes: Bytes,
        merged: &[EntryId],
        opts: PutOptions,
    ) -> Result<Merged, HeapError> {
        let (id, open) = self.write(path, bytes, opts, Some(merged)).await?;
        Ok(Merged { id, open })
    }

    /// Write 2 to [`PUTS_MAX`] distinct paths as **one** Puts entry: one signature, one batch,
    /// applied, withdrawn and refused whole (atomic within this space; an act over two spaces
    /// is two calls, ordered by the caller). Each put is [`Self::put`]'s (`merged: None`) or
    /// [`Self::put_merged`]'s (`Some`, with its refusals), at its own path; an empty value
    /// removes its path. Returns as [`Self::put`] with [`PutOptions::default`].
    ///
    /// # Errors
    ///
    /// Before anything is signed: [`HeapError::BadRequest`] for fewer than 2 or more than
    /// [`PUTS_MAX`] puts, a path named twice, a merge of more than [`MERGED_MAX`] ids, or
    /// `Some` merges naming more than 64 heads in all; [`HeapError::BadName`] for a path the codec refuses;
    /// [`HeapError::TooLarge`] for a value over 6,144 octets (write it with [`Self::put`]) and
    /// for puts that do not fit one entry (8,000 octets, less in a sealed space): split them
    /// over several calls. Then whatever [`Self::put`] answers.
    pub async fn put_many(&self, puts: &[PutOne]) -> Result<EntryId, HeapError> {
        check_puts(puts)?;
        let puts: Vec<(Name, Bytes, Option<Vec<EntryId>>)> = puts
            .iter()
            .map(|p| (p.path.clone(), p.bytes.clone(), p.merged.clone()))
            .collect();
        let now = self.node.now();
        let (id, ticket) = self
            .inner
            .sign_with(&self.node, |log| {
                self.inner.may_seal(log)?;
                log.put_many(&puts, now)
            })
            .await?;
        let durable = !self.inner.log.lock().has_peers();
        if durable {
            self.node.flusher.wait_durable(ticket).await?;
        }
        tracing::trace!(target: TIMELINE, seq = id.seq, durable, "put_returns");
        Ok(id)
    }

    /// [`Self::put`] and [`Self::put_merged`]: `merged` is `None` for the heads held at signing
    /// time, else exactly the heads merged. The entry and, for a merge, the heads beside it.
    async fn write(
        &self,
        path: &Name,
        bytes: Bytes,
        opts: PutOptions,
        merged: Option<&[EntryId]>,
    ) -> Result<(EntryId, Vec<EntryId>), HeapError> {
        check_path(path)?;
        if bytes.len() as u64 > PAYLOAD_MAX {
            return Err(HeapError::TooLarge {
                name: path.clone(),
                limit: PAYLOAD_MAX,
            });
        }
        // The band (spec §3.5): INLINE up to the floor, pieces over the inline limit, the
        // caller's choice between.
        let inline =
            bytes.len() as u64 <= BLOB_FLOOR || (!opts.pieces && bytes.len() <= INLINE_MAX);
        let written = if inline {
            self.put_inline(path, bytes, merged).await?
        } else {
            self.put_blob(path, bytes, merged).await?
        };
        let durable = opts
            .durable
            .unwrap_or_else(|| !self.inner.log.lock().has_peers());
        if durable {
            self.node.flusher.wait_durable(written.ticket).await?;
        }
        tracing::trace!(target: TIMELINE, seq = written.id.seq, durable, "put_returns");
        Ok((written.id, written.open))
    }

    async fn put_inline(
        &self,
        path: &Name,
        bytes: Bytes,
        merged: Option<&[EntryId]>,
    ) -> Result<Written, HeapError> {
        let now = self.node.now();
        let mut open = Vec::new();
        let (id, ticket) = self
            .inner
            .sign_with(&self.node, |log| {
                self.inner.may_seal(log)?;
                let step = log.put(path, Payload::Inline(bytes.clone()), vec![], merged, now)?;
                note_open(log, path, merged, &step, &mut open);
                Ok(step)
            })
            .await?;
        Ok(Written { id, ticket, open })
    }

    /// A value in pieces: sealed whole, cut, and written with its entry. The
    /// work is done outside the lock for the seq and epoch the lock showed;
    /// if either moved before the entry is signed it is done again.
    async fn put_blob(
        &self,
        path: &Name,
        bytes: Bytes,
        merged: Option<&[EntryId]>,
    ) -> Result<Written, HeapError> {
        let inner = &self.inner;
        let mut open = Vec::new();
        loop {
            let (seq, epoch, key) = {
                let log = inner.log.lock();
                inner.may_seal(&log)?;
                let epoch = log.judge_own()?;
                let key = epoch
                    .as_ref()
                    .and_then(|e| log.keys.key(&inner.name, e).cloned());
                (log.next_seq(), epoch, key)
            };
            let name = log_name(self.node.device(), &inner.name, seq);
            let carried = match &key {
                None => bytes.clone(),
                Some(key) => seal::seal_payload(key, &name, &bytes),
            };
            let cut = pieces::split(&name, &carried).map_err(HeapError::local)?;
            let (blob, now) = (
                Payload::Blob {
                    size: cut.size,
                    root: cut.root,
                },
                self.node.now(),
            );
            let signed = inner
                .attempt(&self.node, &mut |log| {
                    inner.may_seal(log)?;
                    if log.next_seq() != seq || log.judge_own()? != epoch {
                        return Ok(None);
                    }
                    // The pieces and the mark that the value is whole go in
                    // the entry's own batch.
                    let mut ops = cut.ops();
                    ops.push(StoreOp::Insert(
                        Kind::ASSEMBLED.of(&name),
                        Bytes::from_static(&[1]),
                    ));
                    let step = log.put(path, blob.clone(), ops, merged, now)?;
                    note_open(log, path, merged, &step, &mut open);
                    Ok(Some(step))
                })
                .await?;
            if let Some((id, ticket)) = signed {
                return Ok(Written { id, ticket, open });
            }
        }
    }

    /// The value at `path`, from what this node holds: it never waits for
    /// the network. `None` when the path has no value (or was removed).
    /// [`HeapError::Sealed`] when the space is sealed and this node's person
    /// is outside its audience, or when an entry is held closed (its path is
    /// unknown); [`HeapError::Unavailable`] for a value in pieces not yet
    /// whole here.
    pub async fn kept(&self, path: &Name) -> Result<Option<Item>, HeapError> {
        let inner = &self.inner;
        let blob = {
            let log = inner.log.lock();
            inner.check_reader(&log)?;
            match log.get(path) {
                Err(HeapError::Sealed { .. }) => return Err(inner.sealed_error(&log)),
                Err(e @ HeapError::Unavailable { .. }) => match log.blob_head(path) {
                    Some(blob) => blob,
                    None => return Err(e),
                },
                other => return other,
            }
        };
        let bytes = inner.read_blob(&self.node, &blob)?;
        let log = inner.log.lock();
        match log.register.value(path) {
            Some(head) if head.entry == blob.id => {
                Ok(Some(head.item(bytes, log.register.heads_of(path).len())))
            }
            _ => log.get(path),
        }
    }

    /// Every head of `path` now, the winner first, from what this node holds: it never waits for
    /// the network. Empty when the path has no head. A removal that is a head is an item with
    /// empty bytes (it is concurrent with the values: `put_merged` names it like any head).
    /// Unlike [`Self::kept`] it returns more than one value when writers wrote concurrently,
    /// every one of them (more than the [`HEADS_MAX`] a stream
    /// tells, if there are): it is the point read for the library that merges (the stream is
    /// `get` with [`Heads::All`](crate::Heads)).
    ///
    /// [`HeapError::Sealed`] when the space is sealed and this node's person is outside its
    /// audience, or when an entry is held closed (its path is unknown), as `kept`;
    /// [`HeapError::Unavailable`] when a head's value in pieces is not whole here: a head that
    /// does not win is gathered while a [`Heads::All`](crate::Heads) stream is open, and only
    /// among the [`HEADS_MAX`] of highest rank; this call also owes the pieces
    /// of every head it finds not whole (all of them, past the 64 as well), which are fetched
    /// while such a stream is open: open one and read again.
    pub async fn kept_all(&self, path: &Name) -> Result<Vec<Item>, HeapError> {
        let inner = &self.inner;
        let heads: Vec<Head> = {
            let log = inner.log.lock();
            inner.check_reader(&log)?;
            if log.sealed() && log.has_closed() {
                return Err(inner.sealed_error(&log));
            }
            log.register.heads_of(path).to_vec()
        };
        let mut items = Vec::with_capacity(heads.len());
        let mut missing: Vec<Blob> = Vec::new();
        for head in &heads {
            if head.removal {
                items.push(head.item(Bytes::new(), heads.len()));
                continue;
            }
            let shown = inner.log.lock().shown(head);
            match shown {
                Some(Ok(item)) => items.push(item),
                Some(Err(blob)) if !inner.is_whole(&self.node, &blob) => missing.push(blob),
                // The answer is an error already: a value is not read for it.
                Some(Err(_)) if !missing.is_empty() => {}
                Some(Err(blob)) => {
                    let bytes = inner.read_blob(&self.node, &blob)?;
                    items.push(head.item(bytes, heads.len()));
                }
                None => {
                    return Err(HeapError::Unavailable {
                        name: head.entry.name(&inner.name),
                    });
                }
            }
        }
        if let Some(first) = missing.first() {
            let name = first.id.name(&inner.name);
            // The reader wants them: they are owed their pieces, which are fetched while a
            // stream of every head is open, past the 64 it tells as well.
            inner
                .owed
                .lock()
                .extend(missing.into_iter().map(|b| (b.id.clone(), b)));
            self.node.nudge(&inner.name);
            return Err(HeapError::Unavailable { name });
        }
        Ok(items)
    }

    /// The value the applied write entry `id` wrote at `path`, whether or not it is still a
    /// head (a superseded value: history), from what this node holds; for a Puts entry `path`
    /// picks the put. An inline value answers at once from the held entry, with no network; a
    /// removal is an item with empty bytes. A value in pieces answers once it is whole here;
    /// until then [`HeapError::Unavailable`] (retry later), and the ask owes its pieces while the
    /// caller keeps asking (at most [`ASKED_MAX`] such values at once, the oldest ask dropped).
    ///
    /// # Errors
    ///
    /// [`HeapError::Sealed`] for a person outside a sealed space's audience, and for an entry
    /// held closed or whose epoch key is not held (as [`Self::kept`]: `NotReady` while a reader's
    /// keys are on their way); [`HeapError::NotReady`] for an id that is not an applied entry
    /// here; [`HeapError::BadName`] for a path the codec refuses; [`HeapError::BadRequest`] for an
    /// entry that writes nothing at `path`.
    pub async fn kept_entry(&self, id: &EntryId, path: &Name) -> Result<Item, HeapError> {
        let inner = &self.inner;
        let at = self.write_at(id, path)?;
        let blob = match at.value {
            Ok(bytes) => return Ok(at.head.item(bytes, inner.heads_at(path))),
            Err(blob) => blob,
        };
        if !inner.is_whole(&self.node, &blob) {
            let name = blob.id.name(&inner.name);
            inner.ask(&self.node, blob);
            return Err(HeapError::Unavailable { name });
        }
        let bytes = inner.read_blob(&self.node, &blob)?;
        Ok(at.head.item(bytes, inner.heads_at(path)))
    }

    /// The heads of `path` the applied write entry `id` superseded when it was signed (its
    /// `after` there; for a Puts entry, the put's at `path`), at most [`MERGED_MAX`], read from
    /// the held entry with no network: one step back in the path's history. A caller walks back
    /// by asking again of each, and reads each value with [`Self::kept_entry`]; how far is its
    /// own policy. A ref may name an entry not held or not applied here.
    ///
    /// # Errors
    ///
    /// As [`Self::kept_entry`].
    pub async fn earlier(&self, id: &EntryId, path: &Name) -> Result<Vec<EntryId>, HeapError> {
        Ok(self.write_at(id, path)?.after)
    }

    /// Forget the pieces of superseded values (spec §8.8) in one store batch: for each value
    /// chosen it removes every piece held and `assembled/<entry>` and writes
    /// `forgotten/<entry>`. The entries, their markers and the register are untouched, so the
    /// value is owed again when it is a head again or a caller reads it ([`Self::kept_entry`]).
    /// Whether a value is the value of a head is decided again as the batch is applied: one
    /// that became a head again since it was chosen keeps its pieces.
    /// A value this device wrote, while the node names no holder (`Config::holders`), may have
    /// its last copy here: forgetting it is refused unless `allow_last_copy`, and then
    /// [`Forgotten::last_copy_risk`] says it was done.
    ///
    /// # Errors
    ///
    /// For both forms, all or none: [`HeapError::BadRequest`] for a value this device wrote
    /// while the node names no holder and `allow_last_copy` is false ("may be its last copy").
    /// For [`Forget::Entries`]: [`HeapError::BadRequest`] for no ids or more than
    /// [`FORGET_MAX`], an entry whose value is the value of a head held here ("this is a current
    /// value"), an `INLINE` value and a Members or Epoch entry; [`HeapError::NotReady`] and
    /// [`HeapError::Sealed`] as [`Self::kept_entry`]. For [`Forget::Below`],
    /// [`HeapError::BadName`] for a prefix the codec refuses and [`HeapError::Sealed`] for a
    /// person outside a sealed space's audience.
    pub async fn forget(
        &self,
        which: Forget,
        allow_last_copy: bool,
    ) -> Result<Forgotten, HeapError> {
        let inner = &self.inner;
        check_forget(&which)?;
        let (chosen, all_or_none, more) = match which {
            Forget::Entries(ids) => {
                let log = inner.log.lock();
                inner.check_reader(&log)?;
                let mut chosen: Vec<Blob> = Vec::with_capacity(ids.len());
                for id in &ids {
                    let blob = inner.forgettable(&log, id)?;
                    if chosen.iter().all(|b| b.id != blob.id) {
                        chosen.push(blob);
                    }
                }
                (chosen, true, false)
            }
            Forget::Below {
                path_prefix,
                keep_last,
            } => {
                inner.check_reader(&inner.log.lock())?;
                let (chosen, more) = inner.older(&self.node, &path_prefix, keep_last);
                (chosen, false, more)
            }
        };
        match inner.drop_pieces(&self.node, chosen, all_or_none, allow_last_copy) {
            Ok(mut forgotten) => {
                forgotten.more = more;
                Ok(forgotten)
            }
            Err(e) => {
                // What the walk chose was not forgotten: the next call walks it again.
                if !all_or_none {
                    *inner.below.lock() = None;
                }
                Err(e)
            }
        }
    }

    /// [`Log::write_at`] for a reader: a person outside a sealed space's audience, or an entry
    /// that cannot be opened, answers as [`Self::kept`] does.
    fn write_at(&self, id: &EntryId, path: &Name) -> Result<WriteAt, HeapError> {
        check_path(path)?;
        let inner = &self.inner;
        let log = inner.log.lock();
        inner.check_reader(&log)?;
        match log.write_at(id, path) {
            Err(HeapError::Sealed { .. }) => Err(inner.sealed_error(&log)),
            other => other,
        }
    }

    /// Who the space lists, the owner first.
    pub fn members(&self) -> Members {
        self.inner.log.lock().members()
    }

    /// Whether this node has seen the space's creation: until then [`Self::members`] lists only the
    /// owner (named by the space), and whether the space is public is not known.
    pub fn members_known(&self) -> bool {
        self.inner.log.lock().fold.create().is_some()
    }

    /// Whether this device is an owner device of the space: its name is under the owner's, its
    /// key is vouched for as the owner's person and its role is `admin` or `member` (a guest or
    /// node device of the owner is none), the standing [`Self::change`] needs. `Err` is the
    /// [`HeapError::NotOwner`] a `change` would answer, with its next step: use a device of the
    /// owner that is one. A host that hands out something only an owner device can make good
    /// (an offer) asks first, so it never shows what cannot be used.
    pub fn owner_device(&self) -> Result<(), HeapError> {
        self.inner.log.lock().owner_only()
    }

    /// Whether the run before this node opened the space left it without a clean close (a stop
    /// the node did not make, or an image copied while it ran): a fixed fact of this open, which
    /// a restored old copy of the store can also show. A host that keeps its own notes beside
    /// the space reads it as: those notes may be older than what peers hold of this device.
    pub fn started_unclean(&self) -> bool {
        self.inner.log.lock().unclean()
    }

    /// Whether this node raised [`Alert::RolledBack`] for the space and keeps it standing: an
    /// entry under this device's own name lies above what it reserved, so the store here is an
    /// old image or a copy of it. A host that keeps its own notes beside the space reads it as:
    /// those notes may be older than what peers hold of this device.
    pub fn rolled_back(&self) -> bool {
        self.inner.alerts.lock().rolled_back()
    }

    /// How many times this node has raised [`Alert::RolledBack`] for the space since it was
    /// opened. It only grows and counts every alert, also those the standing list behind
    /// [`Self::rolled_back`] no longer holds (it keeps 32 distinct ones). A
    /// host that acted on a rollback compares it with the count it acted on: a later rollback
    /// is a new reason to distrust the notes it wrote since, which a standing flag cannot say.
    pub fn rollbacks(&self) -> u64 {
        self.inner.rollbacks.load(Ordering::Acquire)
    }

    /// The epoch writers seal in, as this node's fold holds it: its id (the owner device that
    /// signed the Epoch entry, and its seq) and whether it is for exactly the readers. `None` for
    /// a public space, or while no epoch is in force.
    pub fn epoch(&self) -> Option<(crate::wire::EpochId, bool)> {
        SpaceInner::epoch_of(&self.inner.log.lock())
    }

    /// Whether a put of this node seals now instead of answering [`HeapError::NotReady`] while
    /// the key of the epoch in force is asked for (§6.5): it holds that key, or the space is
    /// public and needs none. `false` while the space's creation is not seen and, in a sealed
    /// space, while no epoch is in force.
    pub fn holds_epoch_key(&self) -> bool {
        self.inner.key_held(&self.inner.log.lock())
    }

    /// Whether this node has applied the entry `id`: it holds exactly those
    /// signed bytes (the id's digest is the signed-region digest), verified
    /// and chained to its writer's log, and admitted it: the writer's person
    /// was a member, inside the cut if removed. An entry refused (not a
    /// member, outside a cut, a plain write in a sealed space, ...),
    /// waiting for the cut of a removed writer, held closed for want of its
    /// epoch's key, unreadable, withdrawn since, never held, or held as
    /// other bytes is not applied. Every applied entry counts, one a later
    /// write has superseded too, which [`get`](Self::get) no longer shows. It
    /// reads what is held under the space's lock and never waits for the
    /// network.
    pub fn applied(&self, id: &EntryId) -> bool {
        self.inner.log.lock().applied(id)
    }

    /// Whether the first catch-up is done: the space's creation is seen and
    /// everything heard of is held.
    pub fn ready(&self) -> bool {
        SpaceInner::ready_of(&self.inner.log.lock())
    }

    /// Change who the space lists. Only an owner device signs members
    /// ([`HeapError::NotOwner`], next step `UseOwnerDevice`, otherwise). A
    /// removal binds what this device holds of the person's devices; when the
    /// change leaves a sealed space without an epoch for exactly its readers,
    /// a new one is signed. Returns after the flush covering every entry
    /// signed: members and epochs are not served before it.
    pub async fn change(&self, c: MembersChange) -> Result<EntryId, HeapError> {
        let (inner, node) = (&self.inner, &self.node);
        inner.log.lock().owner_only()?;
        inner.look_for_removed(node, &c.remove).await;
        let ops = {
            let log = inner.log.lock();
            let fold = &log.fold;
            if let Readers::Persons(current) = fold.readers() {
                let mut after: BTreeSet<Name> = current.into_iter().collect();
                for person in &c.remove {
                    after.remove(person);
                }
                after.extend(c.add_readers.iter().cloned());
                after.insert(fold.owner().clone());
                check_audience(after.len())?;
            }
            let mut ops: Vec<Op> = c.remove.iter().flat_map(|p| log.remove_ops(p)).collect();
            ops.extend(adds(
                &c.add_writers,
                &c.add_readers,
                fold.in_force(),
                // What already stands is what stands once the removals are made.
                |who, role| {
                    let removed = c.remove.contains(who) && who != fold.owner();
                    !removed
                        && match role {
                            Role::Writer => fold.is_writer(who),
                            Role::Reader => fold.is_reader(who),
                        }
                },
            ));
            ops
        };
        let Some((id, ticket)) = inner.sign_members(node, None, ops).await? else {
            return Err(HeapError::BadRequest {
                why: "the change lists nobody to add or remove and the epoch is whole: nothing to \
                      sign"
                    .into(),
            });
        };
        node.flusher.wait_durable(ticket).await?;
        Ok(id)
    }
}

/// A fresh id for an Add.
pub(crate) fn new_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).expect("the operating system provides randomness");
    id
}

/// The Adds of `writers` and `readers` that `standing` does not say already
/// stand, each once. A reader's Add names `epoch`, the one in force: the
/// reader reads its history (spec §6.6).
fn adds(
    writers: &[Name],
    readers: &[Name],
    epoch: Option<EpochId>,
    standing: impl Fn(&Name, Role) -> bool,
) -> Vec<Op> {
    let mut added = BTreeSet::new();
    writers
        .iter()
        .map(|w| (w, Role::Writer))
        .chain(readers.iter().map(|r| (r, Role::Reader)))
        .filter(|&(who, role)| !standing(who, role) && added.insert((who, role as u8)))
        .map(|(who, role)| Op::Add {
            id: new_id(),
            who: who.clone(),
            role,
            epoch: epoch.clone().filter(|_| role == Role::Reader),
        })
        .collect()
}

// -- The carrier -------------------------------------------------------------------

/// A carrier of a space: it joins, verifies, stores and serves, publishes no
/// vector entry and needs no read key.
pub struct Follower {
    pub(crate) node: Arc<NodeInner>,
    pub(crate) space: Arc<SpaceInner>,
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Follower")
            .field("space", &self.space.name)
            .finish()
    }
}

impl Follower {
    /// Entries of the space held here (copies).
    pub fn held(&self) -> u64 {
        self.space.log.lock().held_count()
    }

    /// Stop carrying the space: it is left, and not carried after a restart.
    /// What was stored stays in the store.
    pub async fn close(self) {
        self.node.leave(&self.space.name).await;
    }
}
