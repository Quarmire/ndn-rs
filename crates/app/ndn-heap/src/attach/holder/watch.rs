//! `WATCH` (`SHAPES-ATTACH.md` §4.4, §5.3): a held `get` streamed as `ITEM`, `NOTICE` and `DONE`.
//!
//! The holder calls the held `get` with `GetOptions { kept: !no_kept, heads, live: Off, ask,
//! state: NONE }` and translates what its [`Items`] gives, in order: each kept item or answer as
//! an `ITEM`, `NOTICE 1` after the last item of the listing, each [`GetNotice`] as the notice of
//! the table of §4.4 (the live side's and the state's are never told here), and `DONE` when the
//! stream ends (a query alone after `AnswersDone`, or the space left).
//!
//! **A stream task pulls the next item only while the connection's bulk queue has room.** A
//! stream the app does not read therefore costs the holder the bulk queue and the stream's own
//! `Items`, which is bounded (its kept queue is O(paths), never values), and it resumes where the
//! app resumes. The listing is read with [`Items::listing_next`], one item at a time: nothing
//! reads the rest of it ahead.

use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use futures::Stream as _;
use ndn_foundation_types::Name;
use tokio::task::AbortHandle;

use super::conn::{Conn, Flow};
use super::gate::{Permit, pull};
use super::judge::Pass;
use super::queues::{Out, StreamCtl};
use super::verbs::value_of;
use crate::attach::error_map::AttachReason;
use crate::attach::wire::{
    Done, ItemBody, ItemRecord, NoticeBody, NoticeRecord, Record, TEXT_MAX, Watch, WireAnswer,
    WireItem,
};
use crate::chan::items::Items;
use crate::chan::verbs::{GetNotice, GetOptions, Got, Kind, Live, Select, StateNotices};

/// A `WATCH` stream the connection runs: counted against the holder's bound until it is dropped.
pub(super) struct Stream {
    pub(super) space: Name,
    pub(super) ctl: Arc<StreamCtl>,
    abort: Option<AbortHandle>,
    /// The stream holds an `ask`: it takes slots of the node's pool of outstanding queries.
    ask: bool,
    /// Paths its listing holds, charged against the holder's listing budget.
    listed: u64,
    counters: Arc<super::stats::Counters>,
}

impl Stream {
    /// End the task that feeds the stream.
    pub(super) fn abort(&self) {
        if let Some(abort) = &self.abort {
            abort.abort();
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.counters.sub(&self.counters.watches, 1);
        self.counters.sub(&self.counters.watch_listing, self.listed);
    }
}

impl Conn {
    /// `WATCH`: refused when over a bound or when the held `get` refuses; else the stream starts
    /// and nothing is answered until it has something to say.
    pub(super) fn verb_watch(self: &Arc<Self>, r: Watch, pass: Pass) -> Flow {
        let limits = &self.shared.limits;
        let counters = self.counters();
        let (per_conn, in_holder) = (limits.watches_per_connection, limits.watches_per_holder);
        {
            let st = self.st.lock();
            if st.requests.contains(&r.req)
                || st.streams.contains_key(&r.req)
                || st.serves.contains_key(&r.req)
            {
                return Flow::Close(crate::attach::link::CloseWhy::Protocol(format!(
                    "request id {} is in use by a request that is still open on this connection: \
                     an app uses a new id for every request",
                    r.req
                )));
            }
            if st.streams.len() >= per_conn {
                let n = st.streams.len();
                drop(st);
                self.refuse_limit(
                    r.req,
                    AttachReason::TooMany,
                    format!(
                        "this connection has {n} watches open, the most the holder allows \
                         ({per_conn}, watches per connection): UNWATCH one first"
                    ),
                    None,
                );
                return Flow::Go;
            }
            let asks_limit = limits.asks_in_flight;
            if r.ask.is_some() {
                let asks = st.streams.values().filter(|s| s.ask).count();
                if asks >= asks_limit {
                    drop(st);
                    self.refuse_limit(
                        r.req,
                        AttachReason::TooMany,
                        format!(
                            "this connection has {asks} watches that ask the servers of a space \
                             open, the most the holder allows ({asks_limit}, asks in flight): \
                             the node's outstanding queries are shared by every app; UNWATCH one \
                             first"
                        ),
                        None,
                    );
                    return Flow::Go;
                }
            }
        }
        // The holder's bound is taken in one atomic step.
        let taken = counters.watches.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |n| (n < in_holder as u64).then_some(n + 1),
        );
        if taken.is_err() {
            self.refuse_limit(
                r.req,
                AttachReason::TooMany,
                format!(
                    "the holder has its most watches open for all apps together ({in_holder}, \
                     watches in the holder): try again later, or UNWATCH one"
                ),
                Some(limits.request_retry * 100),
            );
            return Flow::Go;
        }
        let slot = |abort| Stream {
            space: r.space.clone(),
            ctl: super::conn::ctl(),
            abort,
            ask: r.ask.is_some(),
            listed: 0,
            counters: Arc::clone(&self.shared.counters),
        };
        let heap = match self.reach(&pass) {
            Ok(heap) => heap,
            Err(e) => {
                // The slot taken above is given back by the stream's drop.
                drop(slot(None));
                self.refuse_heap(r.req, &e);
                return Flow::Go;
            }
        };
        let select = if r.below {
            Select::Prefix(r.path.clone())
        } else {
            Select::Path(r.path.clone())
        };
        // The listing the stream will pin is charged before it is made.
        let listed = if r.no_kept {
            0
        } else {
            heap.inner.log.lock().register.values().count() as u64
        };
        let listing_limit = limits.watch_listing_per_holder;
        let charged = counters.watch_listing.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |held| (held + listed <= listing_limit).then_some(held + listed),
        );
        if charged.is_err() {
            drop(slot(None));
            self.refuse_limit(
                r.req,
                AttachReason::TooMany,
                format!(
                    "the listings of the open watches hold {} paths for all apps together and \
                     this one would add {listed}, over the most the holder allows \
                     ({listing_limit}, listed paths in the holder): watch a narrower prefix, or \
                     UNWATCH one",
                    counters
                        .watch_listing
                        .load(std::sync::atomic::Ordering::Acquire)
                ),
                Some(limits.request_retry * 100),
            );
            return Flow::Go;
        }
        let opts = GetOptions {
            kept: !r.no_kept,
            heads: r.heads,
            live: Live::Off,
            ask: r.ask.clone(),
            state: StateNotices::NONE,
            ..GetOptions::default()
        };
        let items = match heap.get(select, opts) {
            Ok(items) => items,
            Err(e) => {
                counters.sub(&counters.watch_listing, listed);
                drop(slot(None));
                self.refuse_heap(r.req, &e);
                return Flow::Go;
            }
        };
        let mut stream = slot(None);
        stream.listed = listed;
        let ctl = Arc::clone(&stream.ctl);
        self.st.lock().streams.insert(r.req, stream);
        let task = Arc::clone(self).stream(r.req, ctl, items, !r.no_kept);
        let abort = self.tasks.spawn(task);
        {
            let mut st = self.st.lock();
            match (st.streams.get_mut(&r.req), abort) {
                (Some(stream), Some(abort)) => stream.abort = Some(abort),
                // The connection ended meanwhile, or the stream already did.
                (_, Some(abort)) => abort.abort(),
                _ => {}
            }
        }
        Flow::Go
    }

    pub(super) fn verb_unwatch(self: &Arc<Self>, req: u64) {
        let stream = self.st.lock().streams.remove(&req);
        if let Some(stream) = stream {
            stream.abort();
            self.out.drop_stream(&stream.ctl, req);
        }
        // A stream the holder ended already: the app's `UNWATCH` crossed its `DONE`.
    }

    /// The stream task.
    async fn stream(
        self: Arc<Self>,
        req: u64,
        ctl: Arc<StreamCtl>,
        mut items: Items,
        listing: bool,
    ) {
        if listing {
            let mut given = 0usize;
            loop {
                self.out.wait_room().await;
                if ctl.ended() {
                    return;
                }
                // The listing is read one item at a time, and only under a permit.
                let (got, permit) = pull(
                    &self.pull,
                    &self.shared.pull,
                    &self.shared.counters,
                    |_cx| Poll::Ready(items.listing_next()),
                )
                .await;
                let Some(got) = got else {
                    break;
                };
                if !self.push_got(&ctl, req, &got, permit).await {
                    return;
                }
                given += 1;
                if given.is_multiple_of(16) {
                    tokio::task::yield_now().await;
                }
            }
        }
        if !self.push_notice(&ctl, req, NoticeBody::CaughtUp) {
            return;
        }
        loop {
            self.out.wait_room().await;
            let (next, permit) = pull(&self.pull, &self.shared.pull, &self.shared.counters, |cx| {
                Pin::new(&mut items).poll_next(cx)
            })
            .await;
            match next {
                None => {
                    drop(permit);
                    self.finish(&ctl, req);
                    return;
                }
                Some(Ok(got)) => {
                    if !self.push_got(&ctl, req, &got, permit).await {
                        return;
                    }
                }
                Some(Err(notice)) => {
                    drop(permit);
                    if let Some(body) = notice_of(notice)
                        && !self.push_notice(&ctl, req, body)
                    {
                        return;
                    }
                }
            }
        }
    }

    /// The stream ended on the holder's side: `DONE` follows what it queued, and the stream is
    /// forgotten.
    fn finish(&self, ctl: &StreamCtl, req: u64) {
        let done = Record::Done(Done {
            req,
            entry: None,
            open: None,
        });
        if let Ok(octets) = done.encode() {
            self.out.end_stream_after(ctl, vec![Out::new(octets)]);
        }
        self.st.lock().streams.remove(&req);
    }

    fn push_notice(&self, ctl: &StreamCtl, req: u64, notice: NoticeBody) -> bool {
        let record = Record::Notice(NoticeRecord { req, notice });
        match record.encode() {
            Ok(record) => self.out.push_stream(
                ctl,
                Out {
                    record,
                    blob: None,
                    tag: req,
                    hold: None,
                },
            ),
            Err(e) => {
                self.end_unencodable(ctl, req, &e.to_string());
                false
            }
        }
    }

    /// Queue one item or answer: its value is reserved against the connection's and the
    /// holder's octet budgets, and the reservation is held until the writer has sent it. The
    /// item is already read (the held `get` reads a value as it hands it out), and `permit` is
    /// the pull gate's: it is held until the octets are reserved, so at most one item per
    /// connection and the gate's few per holder are ever read and unreserved. The wait for
    /// budget is bounded by the stall bound.
    /// `false` when the stream is over.
    async fn push_got(
        self: &Arc<Self>,
        ctl: &StreamCtl,
        req: u64,
        got: &Got,
        permit: Permit,
    ) -> bool {
        let Some((item, blob)) = wire_item(got) else {
            return true;
        };
        let hold = if got.bytes.is_empty() {
            drop(permit);
            None
        } else {
            match self.reserve_wait(got.bytes.len() as u64).await {
                Some(budget) => {
                    // Reserved: nothing is unaccounted any more, so the next stream may read.
                    drop(permit);
                    Some(Box::new(budget) as Box<dyn Send + Sync>)
                }
                None => {
                    self.end_unencodable(
                        ctl,
                        req,
                        &format!(
                            "{}: the app did not read what was queued within the stall bound, \
                             so no octet budget was free for this value",
                            got.path
                        ),
                    );
                    return false;
                }
            }
        };
        let record = Record::Item(ItemRecord { req, item });
        match record.encode() {
            Ok(record) => {
                self.counters().add(&self.counters().items_sent);
                self.out
                    .push_fit(
                        Some(ctl),
                        Out {
                            record,
                            blob,
                            tag: req,
                            hold,
                        },
                        &|| true,
                    )
                    .await
            }
            Err(e) => {
                self.end_unencodable(ctl, req, &format!("{}: {e}", got.path));
                false
            }
        }
    }

    /// An item the codec cannot carry (a name over its bound): the stream ends and says why, so
    /// that nothing is dropped silently.
    fn end_unencodable(&self, ctl: &StreamCtl, req: u64, why: &str) {
        let text =
            format!("the holder could not send an item ({why}); the watch ended: open it again");
        let tail: Vec<Out> = [
            Record::Notice(NoticeRecord {
                req,
                notice: NoticeBody::KeptEnded {
                    why: cut(&text, TEXT_MAX),
                },
            }),
            Record::Done(Done {
                req,
                entry: None,
                open: None,
            }),
        ]
        .iter()
        .filter_map(|r| r.encode().ok().map(Out::new))
        .collect();
        self.out.end_stream_now(ctl, req, tail);
        self.st.lock().streams.remove(&req);
    }
}

fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut at = max;
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    text[..at].to_owned()
}

/// The `ITEM` of a `Got`: a kept value or an answer; nothing for what a `WATCH` never gets.
fn wire_item(got: &Got) -> Option<(ItemBody, Option<Bytes>)> {
    match &got.kind {
        Kind::Kept(kept) => {
            let (value, blob) = value_of(&got.bytes);
            Some((
                ItemBody::Kept(WireItem {
                    path: got.path.clone(),
                    value,
                    by: got.author.by.clone(),
                    writer: got.author.writer.clone(),
                    id: kept.id.clone(),
                    winner: kept.winner,
                    supersedes: kept.supersedes.clone(),
                    heads: kept.heads,
                }),
                blob,
            ))
        }
        Kind::Answered(answered) => Some((
            ItemBody::Answered(WireAnswer {
                path: got.path.clone(),
                value: got.bytes.clone(),
                by: got.author.by.clone(),
                writer: got.author.writer.clone(),
                query: answered.query,
                via: answered.via,
                refusal: answered.refusal.clone(),
                proof: answered.proof.clone(),
            }),
            None,
        )),
        _ => None,
    }
}

/// The notice of a [`GetNotice`] for the wire; `None` for what is never told on a `WATCH`: the
/// live side's, the state's and the app's own (`NoticeBody::of`).
fn notice_of(notice: GetNotice) -> Option<NoticeBody> {
    NoticeBody::of(&notice)
}
