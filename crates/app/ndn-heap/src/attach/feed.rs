//! The kept part and the answers of an attached `get` (`SHAPES-ATTACH.md` §4.4): a `WATCH` the
//! holder runs, read here as the same `Items` that a held `get` returns.
//!
//! ```text
//!  holder: held get ──► ITEM / NOTICE / DONE ──► reader task ──► KeptRoute ──► RemoteQueue ──► RemoteFeed ─┐
//!                                                          └──► AnswersRoute ──► AnswerSink ───────────────┼─► Items
//!  mirror ─────────────────────────────────────────────────────────────────────► StateFeed ────────────────┘
//! ```
//!
//! **A kept feed is the `Remote` source of the kept part of an `Items`** (`space::KeptFeed`): the
//! same `Items` code reads it as it reads a held space's register, with the same memory of what
//! it told ([`Told`]: an entry told at a path is never told again, a removal is built from it,
//! the heads told under `Heads::All` are a set per path), the same `caught_up`, the same
//! `next_batch`. The listing comes first: nothing else is told before `NOTICE 1` has been read,
//! so a listing still on its way holds the stream ([`KeptListing::Waiting`]).
//!
//! **A slow reader loses no value and is told no lag** (it is told how many withdrawals it
//! missed). The queue between the reader task and the
//! feed is bounded by `AttachedConfig::watch_queue` changes (and by octets of values: a value is
//! in memory here, where the held feed queues references). The listing of the first stream is
//! bounded by octets only, as the held feed's listing is not bounded by its queue. When the queue
//! cannot hold an item it drops it and what follows until the feed has read what was queued; then
//! the feed **reopens the `WATCH`** (an `UNWATCH` of the old request id and a `WATCH` under a new
//! one), reads the listing again, and gives what it had not given and a removal for each path it
//! gave that has no value now (with `Heads::All`: [`GetNotice::HeadsEnded`] for the heads it told
//! that are no longer heads). The same reopening is what a holder that is reached again needs
//! ([`RemoteQueue::restart`], with [`GetNotice::HolderChanged`] told before the first reopened
//! item). The reopened listing does not say which entries were refused: the withdrawals the
//! queue dropped (and those a restart dropped with what was queued) are counted and told as
//! [`GetNotice::WithdrawalsMissed`], after what was queued. Notices weigh nothing in octets, so
//! the count bounds them too, `NOTICE 1` or not.
//!
//! **The answers** of a `get` with an `ask` come on a `WATCH` of their own (`no_kept`), so a kept
//! feed that reopens never asks the servers again: they go into the same [`AnswerSink`] a held
//! query uses, with the same bounds.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::task::Waker;

use futures::task::AtomicWaker;
use ndn_foundation_types::Name;
use parking_lot::Mutex;

use super::error_map::Failure;
use super::mirror::Applied;
use super::node::{Pending, Shared};
use super::space::AttachedSpace;
use super::wire::{ItemBody, ItemRecord, NoticeBody, Record, Unwatch, Value, Watch};
use crate::chan::error::ChanError;
use crate::chan::items::Items;
use crate::chan::verbs::{
    Author, GetNotice, GetOptions, Got, Heads, Kept, Kind, Select, StateNotices,
};
use crate::error::{HeapError, NextStep};
use crate::query::{AnswerSink, Answered, QueryError};
use crate::register::EntryId;
use crate::space::{Delivered, KeptFeed, KeptListing, KeptStep, Parts, SpaceCell, Told};

use super::link::Blob;

/// What an `Items` keeps while it is read: its space's cell (the last handle on it sends
/// `RELEASE`, and a cell is what a promotion or a demotion swaps under it), the guard of its
/// query's `WATCH`, and the epoch of the cell it last followed.
pub(crate) struct Hold {
    cell: Arc<SpaceCell>,
    _query: Option<QueryWatch>,
    /// The cell's epoch when this `Items` last went on from its backend.
    seen: u64,
}

impl Hold {
    fn new(cell: &Arc<SpaceCell>, query: Option<QueryWatch>) -> Hold {
        Hold {
            cell: Arc::clone(cell),
            _query: query,
            seen: cell.epoch(),
        }
    }

    /// The hold of a held `get`: the cell, and no query guard (a held query is the node's task).
    pub(crate) fn of(cell: &Arc<SpaceCell>) -> Hold {
        Hold::new(cell, None)
    }

    /// Whether the cell's backend was replaced since this `Items` last went on from it: one
    /// atomic load.
    pub(crate) fn moved(&self) -> bool {
        self.cell.epoch() != self.seen
    }

    /// The cell's epoch now.
    pub(crate) fn epoch(&self) -> u64 {
        self.cell.epoch()
    }

    /// What answers for the space now.
    pub(crate) fn backend(&self) -> Arc<crate::space::Backend> {
        self.cell.backend_now()
    }

    /// The `Items` went on from the backend of epoch `epoch`; the guard of a query's `WATCH` is
    /// let go unless the kept part still reads an attached node's stream (`attached`).
    pub(crate) fn settle(&mut self, epoch: u64, attached: bool) {
        self.seen = epoch;
        if !attached {
            self._query = None;
        }
    }
}

/// A query's `WATCH`: ended with `UNWATCH` when the `Items` is dropped.
struct QueryWatch {
    node: Arc<Shared>,
    req: u64,
}

impl Drop for QueryWatch {
    fn drop(&mut self) {
        self.node.unregister(self.req);
        self.node
            .send_control(Record::Unwatch(Unwatch { req: self.req }));
    }
}

/// What a kept `WATCH` is: the same for the first request and for every reopening of it.
pub(crate) struct WatchSpec {
    pub(crate) space: Name,
    pub(crate) path: Name,
    pub(crate) below: bool,
    pub(crate) heads: Heads,
    pub(crate) applied: Arc<Applied>,
}

impl WatchSpec {
    /// The `WATCH` under request id `req`.
    pub(crate) fn request(&self, req: u64) -> Record {
        Record::Watch(Watch {
            req,
            space: self.space.clone(),
            path: self.path.clone(),
            below: self.below,
            heads: self.heads,
            ask: None,
            no_kept: false,
        })
    }
}

// -- The queue ----------------------------------------------------------------------------------

/// What the reader task hands the feed, in the holder's order.
enum Entry {
    Item(Got),
    Notice(GetNotice),
    /// `NOTICE 1`: the listing of this stream is read.
    CaughtUp,
}

/// How many withdrawals `entry` tells: one for a `Withdrawn`, the number it says for a count of
/// dropped ones, none for anything else.
fn withdrawals(entry: &Entry) -> u64 {
    match entry {
        Entry::Notice(GetNotice::Withdrawn { .. }) => 1,
        Entry::Notice(GetNotice::WithdrawalsMissed { missed }) => *missed,
        _ => 0,
    }
}

/// What a feed finds in its queue.
enum Taken {
    /// The next entry, and the generation of the stream it came on.
    Entry(Entry, u64),
    /// The queue overflowed and what it held is read: the kept values are to be read again.
    Behind,
    /// The kept part ended.
    Ended(GetNotice),
    Done,
    Empty,
}

struct QState {
    entries: VecDeque<(Entry, usize)>,
    /// Octets of values `entries` holds.
    bytes: usize,
    /// Something did not fit: what follows is dropped until the feed has read the queue and
    /// reopened the `WATCH`.
    behind: bool,
    /// Which stream the entries are of: a reopening starts a new one, and a late record of the
    /// old one is dropped.
    generation: u64,
    /// `NOTICE 1` of this generation was read: from then on the count bounds the queue.
    caught_up: bool,
    /// Notices queued before `NOTICE 1`: they weigh nothing, so the count bounds them from the
    /// start (an honest holder tells none before it).
    early_notices: usize,
    /// Withdrawals dropped (not queued, or queued and dropped by a restart) and not told yet:
    /// the heads read again do not say which entries were refused.
    withdrawn_missed: u64,
    /// The holder ended the kept part (`NOTICE 5`, or a refusal of the `WATCH`): told once, after
    /// what was queued.
    ended: Option<String>,
    /// The stream is over: nothing more is queued.
    done: bool,
    /// The request id of the stream now.
    req: u64,
}

/// What the reader task fills and a kept feed reads.
pub(crate) struct RemoteQueue {
    st: Mutex<QState>,
    waker: AtomicWaker,
    cap_items: usize,
    cap_bytes: usize,
}

impl RemoteQueue {
    fn new(cap_items: usize, cap_bytes: usize, req: u64) -> RemoteQueue {
        RemoteQueue {
            st: Mutex::new(QState {
                entries: VecDeque::new(),
                bytes: 0,
                behind: false,
                generation: 0,
                caught_up: false,
                early_notices: 0,
                withdrawn_missed: 0,
                ended: None,
                done: false,
                req,
            }),
            waker: AtomicWaker::new(),
            cap_items: cap_items.max(1),
            cap_bytes: cap_bytes.max(1),
        }
    }

    /// Queue `entry` of stream `generation`, or note that the queue is behind.
    fn push(&self, generation: u64, entry: Entry, weight: usize) {
        {
            let mut st = self.st.lock();
            if st.generation != generation || st.done {
                return;
            }
            // `NOTICE 1` is never dropped for the count: a reopened listing is bounded by octets
            // only, and ending it is what lets the feed settle what it owes.
            let caught_up = matches!(entry, Entry::CaughtUp);
            let early_notice = !st.caught_up && matches!(entry, Entry::Notice(_));
            if st.behind {
                st.caught_up |= caught_up;
                st.withdrawn_missed = st.withdrawn_missed.saturating_add(withdrawals(&entry));
                return;
            }
            let over_count = !caught_up
                && if st.caught_up {
                    st.entries.len() >= self.cap_items
                } else {
                    early_notice && st.early_notices >= self.cap_items
                };
            let over_bytes =
                !caught_up && !st.entries.is_empty() && st.bytes + weight > self.cap_bytes;
            if over_count || over_bytes {
                st.behind = true;
                st.withdrawn_missed = st.withdrawn_missed.saturating_add(withdrawals(&entry));
            } else {
                st.bytes += weight;
                st.early_notices += usize::from(early_notice);
                st.entries.push_back((entry, weight));
                st.caught_up |= caught_up;
            }
        }
        self.waker.wake();
    }

    /// The kept part ended on the holder's side: `why` is told once (a refusal's words, or
    /// `NOTICE 5`'s), and with `done` nothing follows.
    fn end(&self, generation: u64, why: Option<String>, done: bool) {
        {
            let mut st = self.st.lock();
            if st.generation != generation {
                return;
            }
            if why.is_some() {
                st.ended = why;
            }
            st.done |= done;
        }
        self.waker.wake();
    }

    fn take(&self) -> Taken {
        let mut st = self.st.lock();
        if let Some((entry, weight)) = st.entries.pop_front() {
            st.bytes -= weight;
            return Taken::Entry(entry, st.generation);
        }
        let terminal = st.ended.is_some() || st.done;
        if st.behind && !terminal {
            return Taken::Behind;
        }
        // After what was queued and the reopening of a stream that fell behind: the number of
        // withdrawals dropped, once.
        if st.withdrawn_missed > 0 {
            let missed = std::mem::take(&mut st.withdrawn_missed);
            let notice = GetNotice::WithdrawalsMissed { missed };
            return Taken::Entry(Entry::Notice(notice), st.generation);
        }
        if let Some(why) = st.ended.take() {
            return Taken::Ended(GetNotice::KeptEnded { why });
        }
        if st.done {
            return Taken::Done;
        }
        Taken::Empty
    }

    /// Begin a new stream under request id `req`: what was queued is dropped (the reopened
    /// listing gives what was not given), and with `holder_changed` the first thing the new
    /// stream tells is [`GetNotice::HolderChanged`]. Returns the stream's generation and the old
    /// request id.
    pub(crate) fn restart(&self, holder_changed: bool, req: u64) -> (u64, u64) {
        let (generation, old) = {
            let mut st = self.st.lock();
            st.generation += 1;
            let dropped = (st.entries.iter()).fold(0u64, |sum, (entry, _)| {
                sum.saturating_add(withdrawals(entry))
            });
            st.withdrawn_missed = st.withdrawn_missed.saturating_add(dropped);
            st.entries.clear();
            st.bytes = 0;
            st.behind = false;
            st.caught_up = false;
            st.early_notices = 0;
            let old = std::mem::replace(&mut st.req, req);
            if holder_changed {
                st.entries
                    .push_back((Entry::Notice(GetNotice::HolderChanged), 0));
            }
            (st.generation, old)
        };
        self.waker.wake();
        (generation, old)
    }

    pub(crate) fn req(&self) -> u64 {
        self.st.lock().req
    }

    /// Wake the feed's reader.
    pub(crate) fn wake(&self) {
        self.waker.wake();
    }

    /// The feed was dropped: nothing more is queued.
    fn close(&self) {
        self.st.lock().done = true;
    }

    /// Whether nothing is queued and nothing ended the stream. A count of dropped withdrawals
    /// that is owed does not make the queue busy: it is read as a notice by `take` while the
    /// stream is read, and handed on by [`Self::take_owed`] when the feed goes on from another
    /// source (a queue that is behind has no holder to read again once the node is promoted,
    /// so a feed that waited for the count would wait for good).
    fn is_quiet(&self) -> bool {
        let st = self.st.lock();
        st.entries.is_empty() && st.ended.is_none() && !st.done
    }

    /// The withdrawals dropped and not told yet.
    fn owed(&self) -> u64 {
        self.st.lock().withdrawn_missed
    }

    /// The withdrawals dropped and not told yet, taken.
    #[cfg(test)]
    fn take_owed(&self) -> u64 {
        std::mem::take(&mut self.st.lock().withdrawn_missed)
    }
}

// -- The reader's side --------------------------------------------------------------------------

/// What the request table holds for a kept `WATCH`: where the reader task puts its records.
#[derive(Clone)]
pub(crate) struct KeptRoute {
    queue: Arc<RemoteQueue>,
    generation: u64,
    spec: Arc<WatchSpec>,
}

impl KeptRoute {
    pub(crate) fn new(
        queue: &Arc<RemoteQueue>,
        generation: u64,
        spec: &Arc<WatchSpec>,
    ) -> KeptRoute {
        KeptRoute {
            queue: Arc::clone(queue),
            generation,
            spec: Arc::clone(spec),
        }
    }

    /// The stream's queue and what it watches: what a reopening needs.
    pub(crate) fn queue_and_spec(&self) -> (Arc<RemoteQueue>, Arc<WatchSpec>) {
        (Arc::clone(&self.queue), Arc::clone(&self.spec))
    }

    /// The stream ends here, with `why` as the kept part's last word: what a rebind to a holder
    /// whose grant no longer names the space does to the feeds of that space.
    pub(crate) fn ended_by(&self, why: String) {
        self.queue.end(self.generation, Some(why), true);
    }

    /// An `ITEM` of the stream.
    pub(crate) fn item(&self, shared: &Shared, rec: ItemRecord, blob: Option<Blob>) {
        // A kept stream is asked for no answers.
        let ItemBody::Kept(w) = rec.item else {
            return;
        };
        let bytes = match (w.value, blob) {
            (Value::Inline(bytes), _) => bytes,
            (Value::Blob(_), Some(blob)) => blob.into_bytes(),
            (Value::Blob(_), None) => {
                return shared.protocol_fault("an ITEM names a blob and none came with it");
            }
        };
        self.spec.applied.note(&w.id);
        for id in &w.supersedes {
            self.spec.applied.note(id);
        }
        let weight = bytes.len() + 128;
        let mut kept = Kept::new(w.id);
        kept.removed = bytes.is_empty();
        kept.winner = w.winner;
        kept.supersedes = w.supersedes;
        kept.heads = w.heads;
        let got = Got {
            path: w.path,
            bytes,
            author: Author::shared(w.by, w.writer),
            kind: Kind::Kept(kept),
        };
        self.queue.push(self.generation, Entry::Item(got), weight);
    }

    /// A `NOTICE` of the stream.
    pub(crate) fn notice(&self, shared: &Shared, body: NoticeBody) {
        match body {
            NoticeBody::CaughtUp => self.queue.push(self.generation, Entry::CaughtUp, 0),
            NoticeBody::KeptEnded { why } => self.queue.end(self.generation, Some(why), false),
            body => match body.into_notice() {
                Ok(Some(notice)) => self.queue.push(self.generation, Entry::Notice(notice), 0),
                Ok(None) => {}
                Err(e) => shared.protocol_fault(&format!("a NOTICE does not hold up: {e}")),
            },
        }
    }

    /// `DONE`: the holder ended the stream.
    pub(crate) fn done(&self) {
        self.queue.end(self.generation, None, true);
    }

    /// `REFUSED`: the holder would not run the stream. The kept part ends with its words.
    pub(crate) fn refused(&self, failure: Failure) {
        self.queue.end(self.generation, Some(failure.text()), true);
    }
}

/// What the request table holds for a query's `WATCH`.
#[derive(Clone)]
pub(crate) struct AnswersRoute {
    sink: Arc<AnswerSink>,
    space: Name,
}

impl AnswersRoute {
    /// An `ITEM`: an answer.
    pub(crate) fn item(&self, _shared: &Shared, rec: ItemRecord) {
        let ItemBody::Answered(a) = rec.item else {
            return;
        };
        self.sink.push(Got {
            path: a.path,
            bytes: a.value,
            author: Author::shared(a.by, a.writer),
            kind: Kind::Answered(Answered {
                query: a.query,
                via: a.via,
                refusal: a.refusal,
                proof: a.proof,
            }),
        });
    }

    /// A `NOTICE`: a failed server, a lag, the end of the query.
    pub(crate) fn notice(&self, shared: &Shared, body: NoticeBody) {
        match body.into_notice() {
            Ok(Some(
                notice @ (GetNotice::QueryFailed { .. }
                | GetNotice::Lagged { .. }
                | GetNotice::AnswersDone { .. }),
            )) => self.sink.notice(notice),
            Ok(_) => {}
            Err(e) => shared.protocol_fault(&format!("a NOTICE does not hold up: {e}")),
        }
    }

    /// `DONE`: the query is over; if the holder did not say so, it is told now.
    pub(crate) fn done(&self) {
        self.sink.notice(GetNotice::AnswersDone {
            asked: 0,
            answered: 0,
            refused: 0,
            failed: 0,
            silent: 0,
            not_asked: 0,
        });
    }

    /// `REFUSED`: the holder would not run the query: the one server asked, the holder, failed.
    pub(crate) fn refused(&self, failure: Failure) {
        self.fail(failure.text(), failure.next());
    }

    /// The link was lost while the query ran: its answers are over. A query is asked once and
    /// the holder that was asked it is gone, so it is not asked again behind the caller's back:
    /// it ends with the holder-lost reason, and asking again is the caller's (a new `get`).
    pub(crate) fn lost(&self) {
        self.fail(
            "the holder went away while this query ran: its answers are over, and the query is \
             not asked again when the holder is reached (ask again with a new `get`)"
                .into(),
            NextStep::RetryLater,
        );
    }

    /// The one server asked, the holder, failed with `text`; the query is over.
    fn fail(&self, text: String, next: NextStep) {
        end_query(&self.sink, &self.space, text, next);
    }
}

/// The query of `sink` is over without its run having said so: the one server asked, the holder
/// of `space`, failed with `text` (the same words an attached query ends with when its link is
/// lost), and `AnswersDone` follows. A query that is over already (its `AnswersDone` is queued)
/// is left as it is.
pub(crate) fn end_query(sink: &AnswerSink, space: &Name, text: String, next: NextStep) {
    sink.notice(GetNotice::QueryFailed {
        server: space.clone(),
        why: QueryError::NoSession {
            why: ChanError::Holder { text, next },
        },
    });
    sink.notice(GetNotice::AnswersDone {
        asked: 1,
        answered: 0,
        refused: 0,
        failed: 1,
        silent: 0,
        not_asked: 0,
    });
}

// -- The feed -----------------------------------------------------------------------------------

/// The kept part of an attached `Items`: the `Remote` source of [`KeptFeed`].
pub(crate) struct RemoteFeed {
    queue: Arc<RemoteQueue>,
    node: Arc<Shared>,
    spec: Arc<WatchSpec>,
    /// What this feed told, and what stands of it.
    told: Told,
    /// What processing made and has not been given yet.
    ready: VecDeque<Result<Got, GetNotice>>,
    /// Notices the listing found before an item, kept for `step`.
    held: VecDeque<GetNotice>,
    /// The first listing is told.
    listing_done: bool,
    /// The stream whose entries were last taken, and, for a stream that is a reopening, what its
    /// listing told, to compare with what the feed had told.
    stream: u64,
    seen: Option<BTreeMap<Name, BTreeSet<EntryId>>>,
}

impl RemoteFeed {
    /// Register the stream and send `WATCH`. [`HeapError::NotReady`] while the link is down.
    fn open(node: &Arc<Shared>, spec: Arc<WatchSpec>) -> Result<RemoteFeed, HeapError> {
        let space = spec.space.clone();
        let down = move || node.down_failure().heap_read(&space);
        let req = node.alloc_req();
        let queue = Arc::new(RemoteQueue::new(
            node.config.watch_queue,
            node.config.watch_queue_bytes,
            req,
        ));
        if !node.register(req, Pending::Kept(KeptRoute::new(&queue, 0, &spec))) {
            return Err(down());
        }
        let feed = RemoteFeed {
            queue,
            node: Arc::clone(node),
            spec,
            told: Told::default(),
            ready: VecDeque::new(),
            held: VecDeque::new(),
            listing_done: false,
            stream: 0,
            seen: None,
        };
        // A failed send leaves the feed to its drop, which forgets the route.
        node.send_request(&feed.spec.request(req))
            .map_err(|_| down())?;
        Ok(feed)
    }

    /// Have the queue wake `waker` when it holds something.
    pub(crate) fn watch(&self, waker: &Waker) {
        self.queue.waker.register(waker);
    }

    /// Whether the feed has nothing left to give that the old holder told: nothing read and not
    /// given, nothing queued, and no ending to tell. Only then does it go on from another
    /// source ([`KeptFeed::follow_cell`]), so what the old holder told is all given first, in order.
    /// (Notices the listing found before an item are held for the end of the listing, which
    /// the new source gives: they go with the feed, and so does the count of withdrawals the
    /// queue dropped, as one more notice: [`Self::take_over`].)
    pub(crate) fn idle(&self) -> bool {
        self.ready.is_empty()
            && (self.held.is_empty() || !self.listing_done)
            && self.queue.is_quiet()
    }

    /// What a feed that goes on from another source needs (the feed is left as it was: if the
    /// other source cannot be reached yet, it is asked again): what this one told, what it
    /// selects, whether its first listing was told, and the notices it still held, with
    /// [`GetNotice::WithdrawalsMissed`] last for the withdrawals its queue dropped and had not
    /// told (the register tells the entries it still holds as removals, and the withdrawals of
    /// the old stream are not among what it can say).
    pub(crate) fn take_over(&self) -> Parts {
        let select = if self.spec.below {
            Select::Prefix(self.spec.path.clone())
        } else {
            Select::Path(self.spec.path.clone())
        };
        let mut notices = self.held.clone();
        let missed = self.queue.owed();
        if missed > 0 {
            notices.push_back(GetNotice::WithdrawalsMissed { missed });
        }
        Parts {
            told: self.told.clone(),
            select,
            heads: self.spec.heads,
            listing_done: self.listing_done,
            notices,
        }
    }

    /// Whether this feed reads a stream of `node`.
    pub(crate) fn on(&self, node: &Arc<Shared>) -> bool {
        Arc::ptr_eq(&self.node, node)
    }

    /// A feed that goes on at `space`'s node (its cell moved there: this process handed its node
    /// over, or the node it was attached to changed) with what the source it left told
    /// ([`Parts`]): it opens a `WATCH` of the same selector, tells
    /// [`GetNotice::HolderChanged`] first, gives what the listing says it did not tell, a
    /// removal for each path it told that the listing lacks, and with `Heads::All` `HeadsEnded`
    /// for the heads told that are no longer heads. `None` while the node takes no new stream
    /// (it is not live: a rebind is yet to be done), with nothing changed: the caller asks
    /// again at its next poll. A `WATCH` that cannot be sent at once stays in the node's table
    /// and is sent again by the next `rebind`.
    pub(crate) fn resume(space: &AttachedSpace, parts: Parts) -> Option<RemoteFeed> {
        let node = space.node();
        let (path, below) = match parts.select {
            Select::Path(path) => (path, false),
            Select::Prefix(path) => (path, true),
        };
        let spec = Arc::new(WatchSpec {
            space: space.name().clone(),
            path,
            below,
            heads: parts.heads,
            applied: Arc::clone(space.applied_set()),
        });
        let req = node.alloc_req();
        let queue = Arc::new(RemoteQueue::new(
            node.config.watch_queue,
            node.config.watch_queue_bytes,
            req,
        ));
        queue.push(0, Entry::Notice(GetNotice::HolderChanged), 0);
        if !node.register(req, Pending::Kept(KeptRoute::new(&queue, 0, &spec))) {
            return None;
        }
        let feed = RemoteFeed {
            queue,
            node: Arc::clone(node),
            spec,
            told: parts.told,
            ready: VecDeque::new(),
            held: parts.notices,
            listing_done: parts.listing_done,
            // The first entry of the stream starts the account of what its listing tells, as the
            // first entry of a reopening does.
            stream: u64::MAX,
            seen: None,
        };
        if node.send_request(&feed.spec.request(req)).is_err() {
            tracing::debug!("the WATCH of a carried feed waits for the next rebind");
        }
        Some(feed)
    }

    /// The kept part ends here with `why` as its last word.
    pub(crate) fn end_with(&self, why: String) {
        let generation = self.queue.st.lock().generation;
        self.queue.end(generation, Some(why), true);
    }

    /// The next of the first listing: its end, or that it is not all here yet.
    pub(crate) fn listing(&mut self, waker: Option<&Waker>) -> KeptListing {
        if self.listing_done {
            return KeptListing::Done;
        }
        if let Some(listing) = self.listing_try() {
            return listing;
        }
        if let Some(waker) = waker {
            // Registered before the second look, so what is queued between them is not missed.
            self.queue.waker.register(waker);
            if let Some(listing) = self.listing_try() {
                return listing;
            }
        }
        KeptListing::Waiting
    }

    fn listing_try(&mut self) -> Option<KeptListing> {
        loop {
            match self.queue.take() {
                Taken::Entry(entry, generation) => {
                    self.enter(generation);
                    match entry {
                        Entry::Item(got) => {
                            if let Some(got) = self.admit_item(got) {
                                return Some(KeptListing::Got(got));
                            }
                        }
                        Entry::Notice(notice) => {
                            if let Some(notice) = self.admit_notice(notice) {
                                self.held.push_back(notice);
                            }
                        }
                        Entry::CaughtUp => {
                            self.complete();
                            return Some(KeptListing::Done);
                        }
                    }
                }
                Taken::Behind => {
                    if !self.reread() {
                        return None;
                    }
                }
                Taken::Ended(notice) => {
                    self.held.push_back(notice);
                    self.listing_done = true;
                    return Some(KeptListing::Done);
                }
                Taken::Done => {
                    self.listing_done = true;
                    return Some(KeptListing::Done);
                }
                Taken::Empty => return None,
            }
        }
    }

    /// The next thing the changes say, without waiting; the caller has registered its waker.
    pub(crate) fn step(&mut self) -> KeptStep {
        if let Some(notice) = self.held.pop_front() {
            return KeptStep::Notice(notice);
        }
        loop {
            if let Some(next) = self.ready.pop_front() {
                return match next {
                    Ok(got) => KeptStep::Got(got),
                    Err(notice) => KeptStep::Notice(notice),
                };
            }
            // The first listing is read first: `Items` reads it before it asks for the changes.
            if !self.listing_done {
                return KeptStep::Pending;
            }
            match self.queue.take() {
                Taken::Entry(entry, generation) => {
                    self.enter(generation);
                    let next = match entry {
                        Entry::Item(got) => self.admit_item(got).map(Ok),
                        Entry::Notice(notice) => self.admit_notice(notice).map(Err),
                        Entry::CaughtUp => {
                            self.complete();
                            None
                        }
                    };
                    if let Some(next) = next {
                        self.ready.push_back(next);
                    }
                }
                Taken::Behind => {
                    if !self.reread() {
                        return KeptStep::Pending;
                    }
                }
                Taken::Ended(notice) => return KeptStep::Notice(notice),
                Taken::Done => return KeptStep::Ended,
                Taken::Empty => return KeptStep::Pending,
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

    /// An entry of stream `generation` is taken: the first of a stream that reopens the `WATCH`
    /// starts the account of what its listing tells.
    fn enter(&mut self, generation: u64) {
        if generation != self.stream {
            self.stream = generation;
            self.seen = Some(BTreeMap::new());
        }
    }

    /// The queue overflowed and is read: ask the holder for the kept values again. `false` while
    /// the link is down (the feed waits, and the queue stays behind).
    fn reread(&mut self) -> bool {
        self.node.rewatch(&self.queue, &self.spec, false)
    }

    /// An item of the stream, if it is news: what was told at its path is not told again, and
    /// what it supersedes is forgotten.
    fn admit_item(&mut self, got: Got) -> Option<Got> {
        let Kind::Kept(kept) = &got.kind else {
            return None;
        };
        let id = kept.id.clone();
        if let Some(seen) = &mut self.seen {
            seen.entry(got.path.clone()).or_default().insert(id.clone());
        }
        match self.spec.heads {
            Heads::Winner => {
                if kept.removed {
                    // Told only for a path this feed told a value of.
                    return self.told.take_path(&got.path).then_some(got);
                }
                if self.told.has(&got.path, &id) {
                    return None;
                }
                let told = Delivered {
                    id,
                    person: got.author.by.clone(),
                };
                self.told.give_winner(got.path.clone(), told);
                Some(got)
            }
            Heads::All => {
                if self.told.has(&got.path, &id) {
                    return None;
                }
                let told = Delivered {
                    id,
                    person: got.author.by.clone(),
                };
                self.told
                    .replace_heads(&got.path, &kept.supersedes, vec![told]);
                Some(got)
            }
        }
    }

    /// A notice of the stream, if it says something about what this feed told.
    fn admit_notice(&mut self, notice: GetNotice) -> Option<GetNotice> {
        match notice {
            GetNotice::HeadsEnded { path, ids } => {
                let ids: Vec<EntryId> = ids.into_iter().filter(|id| self.told.knows(id)).collect();
                if ids.is_empty() {
                    return None;
                }
                self.told.retire_heads(&path, &ids);
                Some(GetNotice::HeadsEnded { path, ids })
            }
            GetNotice::HeadsCapped { path, hidden } => match (hidden, self.told.capped(&path)) {
                (0, Some(_)) => {
                    self.told.clear_capped(&path);
                    None
                }
                (hidden, was) if hidden > 0 && was != Some(hidden) => {
                    self.told.set_capped(&path, hidden);
                    Some(GetNotice::HeadsCapped { path, hidden })
                }
                _ => None,
            },
            other => Some(other),
        }
    }

    /// `NOTICE 1`: the listing is read. For a stream that reopened the `WATCH`, what the feed
    /// had told and the listing did not tell is owed: a removal for a path it gave, and with
    /// `Heads::All` `HeadsEnded` for the heads that are no longer heads.
    fn complete(&mut self) {
        self.listing_done = true;
        let Some(seen) = self.seen.take() else {
            return;
        };
        let owed: Vec<(Name, Vec<(EntryId, Name)>)> = self
            .told
            .paths()
            .map(|(path, told)| {
                (
                    path.clone(),
                    told.iter()
                        .map(|d| (d.id.clone(), d.person.clone()))
                        .collect(),
                )
            })
            .collect();
        for (path, told) in owed {
            match self.spec.heads {
                Heads::Winner => {
                    if seen.contains_key(&path) {
                        continue;
                    }
                    let Some((id, person)) = told.into_iter().next() else {
                        continue;
                    };
                    self.told.take_path(&path);
                    let mut kept = Kept::new(id.clone());
                    kept.removed = true;
                    self.ready.push_back(Ok(Got {
                        path,
                        bytes: bytes::Bytes::new(),
                        author: Author::shared(person, id.device),
                        kind: Kind::Kept(kept),
                    }));
                }
                Heads::All => {
                    let now = seen.get(&path);
                    let retired: Vec<EntryId> = told
                        .into_iter()
                        .map(|(id, _)| id)
                        .filter(|id| !now.is_some_and(|now| now.contains(id)))
                        .collect();
                    if retired.is_empty() {
                        continue;
                    }
                    self.told.retire_heads(&path, &retired);
                    self.ready
                        .push_back(Err(GetNotice::HeadsEnded { path, ids: retired }));
                }
            }
        }
    }
}

impl Drop for RemoteFeed {
    fn drop(&mut self) {
        self.queue.close();
        let req = self.queue.req();
        self.node.unregister(req);
        self.node.send_control(Record::Unwatch(Unwatch { req }));
    }
}

// -- `get` --------------------------------------------------------------------------------------

/// The attached `get`: registers its feeds before it returns, as a held `get` does, and spawns
/// nothing (the reader task fills what they read). Whatever the codec refuses is refused here,
/// before anything is registered.
pub(crate) fn get(
    space: &AttachedSpace,
    cell: &Arc<SpaceCell>,
    what: Select,
    opts: GetOptions,
    state: StateNotices,
) -> Result<Items, HeapError> {
    let node = space.node();
    let name = space.name();
    let select = what.clone();
    let (path, below) = match what {
        Select::Path(path) => (path, false),
        Select::Prefix(path) => (path, true),
    };
    let bad = |e: super::wire::WireError| HeapError::BadRequest {
        why: format!("the holder cannot be asked this: {e}"),
    };
    let spec = opts.kept.then(|| WatchSpec {
        space: name.clone(),
        path: path.clone(),
        below,
        heads: opts.heads,
        applied: Arc::clone(space.applied_set()),
    });
    let query = |req: u64| {
        Record::Watch(Watch {
            req,
            space: name.clone(),
            path: path.clone(),
            below,
            heads: opts.heads,
            ask: opts.ask.clone(),
            no_kept: true,
        })
    };
    if let Some(spec) = &spec {
        spec.request(1).encode().map_err(bad)?;
    }
    if opts.ask.is_some() {
        query(1).encode().map_err(bad)?;
    }
    let down = || node.down_failure().heap_read(name);
    if node.down() {
        return Err(down());
    }
    let state_feed = if state.members {
        Some(
            space
                .mirror()
                .subscribe(state)
                .ok_or_else(|| HeapError::NotReady {
                    name: name.clone(),
                    why: "the holder has not said what this space is yet".into(),
                })?,
        )
    } else {
        None
    };
    let kept = match spec {
        Some(spec) => Some(KeptFeed::Remote(RemoteFeed::open(node, Arc::new(spec))?)),
        None => None,
    };
    let (answers, watch) = match &opts.ask {
        Some(_) => {
            let sink = Arc::new(AnswerSink::default());
            let req = node.alloc_req();
            let route = AnswersRoute {
                sink: Arc::clone(&sink),
                space: name.clone(),
            };
            if !node.register(req, Pending::Answers(route)) {
                return Err(down());
            }
            let watch = QueryWatch {
                node: Arc::clone(node),
                req,
            };
            node.send_request(&query(req)).map_err(|_| down())?;
            (Some(sink), Some(watch))
        }
        None => (None, None),
    };
    // The app's own emissions reach this `get` in process, before they are sealed, at the
    // channel-only node's local feed (what the holder reads for it joins them with `READ_OPEN`).
    let live = (opts.live == crate::chan::verbs::Live::Emitted)
        .then(|| crate::chan::items::Emission::attached(node, name.clone(), select, &opts));
    Ok(Items::attached(
        name.clone(),
        live,
        kept,
        answers,
        state_feed,
        Hold::new(cell, watch),
    ))
}

#[cfg(test)]
#[path = "feed_tests.rs"]
mod tests;
