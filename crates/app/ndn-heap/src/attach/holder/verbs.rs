//! The kept and space verbs (`SHAPES-ATTACH.md` §4.2, §4.8): `OPEN`, `CREATE`, `JOIN`, `INVITE`,
//! `CHANGE`, `SPACES`, `PUT`, `KEPT`, `VERIFY`. Each is judged before it gets here (it holds the
//! [`Pass`](super::judge::Pass) that says so) and each answers once.
//!
//! **Order.** `SPACE_STATE` is queued before the answer of a call that changed it, in the same
//! urgent queue, by the same task: `OPEN`, `CREATE`, `JOIN` (state, then `SPACE_IS`) and `CHANGE`,
//! `INVITE` (state, then `DONE`, `CODE_IS`).

use std::sync::Arc;

use bytes::Bytes;
use futures::FutureExt;
use futures::future::BoxFuture;
use ndn_foundation_types::Name;
use ndn_tlv::writer::tlv_size;

use super::conn::{BlobBudget, Conn, InFlight};
use super::judge::Pass;
use crate::attach::auth::{AuthError, OfferRequest, Right};
use crate::attach::error_map::AttachReason;
use crate::attach::link::Blob;
use crate::attach::wire::{
    self, Change, Create, Done, Earlier, INLINE_MAX, Invite, Join, Kept, KeptEntry, KeptIs, Open,
    Put, PutMany, Record, Refused, SpaceIs, Spaces, SpacesAre, Value, Verified, Verify, WireItem,
};
use crate::error::{HeapError, NextStep};
use crate::space::{HeldHeap, PutOptions};

/// The most octets of the fields of one record that the splitting of a list counts on; the
/// codec's own bound is checked when the record is made.
const CHUNK: usize = 100_000;

impl Conn {
    pub(super) fn verb_open(
        self: Arc<Self>,
        r: Open,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach_open(&pass).await {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            self.hold_and_say(r.req, &heap);
        }
        .boxed()
    }

    /// May the app make or join one more space? Asked of `AttachAuth` before anything is made, so
    /// that a refusal makes nothing.
    fn may_make(self: &Arc<Self>, req: u64, what: &str) -> bool {
        match self.shared.auth.may_make(&self.peer) {
            Ok(()) => true,
            Err(e @ AuthError::TooMany { .. }) => {
                let c = self.counters();
                c.add(&c.refused_too_many);
                self.refuse(Refused::attach(
                    req,
                    AttachReason::TooMany,
                    NextStep::AskOwner,
                    format!("no space was {what}: {e}"),
                    None,
                ));
                false
            }
            Err(AuthError::Local { reason }) => {
                self.refuse_heap(req, &HeapError::Local { reason });
                false
            }
        }
    }

    /// Hold the space's state for this connection, push it, and answer `SPACE_IS` after it.
    fn hold_and_say(self: &Arc<Self>, req: u64, heap: &HeldHeap) {
        if let Err(refused) = self.hold_interest(heap, req) {
            return self.refuse(refused);
        }
        // Never `SPACE_IS` without the state before it.
        if !self.push_state(heap.name(), true) {
            return self.refuse_heap(
                req,
                &HeapError::BadRequest {
                    why: "the state of this space cannot be told over the link, even cut down: \
                          the holder cannot open it for an attached app"
                        .into(),
                },
            );
        }
        self.reply(Record::SpaceIs(SpaceIs {
            req,
            space: heap.name().clone(),
        }));
    }

    pub(super) fn verb_create(
        self: Arc<Self>,
        r: Create,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            if !self.may_make(r.req, "made") {
                return;
            }
            self.counters().add(&self.counters().heap_reached);
            let made = self.shared.spaces.create(r.sharing).await;
            self.own_and_say(r.req, made, "made");
        }
        .boxed()
    }

    pub(super) fn verb_join(self: Arc<Self>, r: Join, flight: InFlight) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            if !self.may_make(r.req, "joined") {
                return;
            }
            self.counters().add(&self.counters().heap_reached);
            let joined = self.shared.spaces.join(&r.code).await;
            self.own_and_say(r.req, joined, "joined");
        }
        .boxed()
    }

    /// The space `made` (made or joined) is the app's: `AttachAuth::own`, then its state, then
    /// `SPACE_IS`. A failed `own` after the space exists says what happened.
    fn own_and_say(self: &Arc<Self>, req: u64, made: Result<HeldHeap, HeapError>, what: &str) {
        let heap = match made {
            Ok(heap) => heap,
            Err(e) => return self.refuse_heap(req, &e),
        };
        let space = heap.name().clone();
        if let Err(e) = self.shared.auth.own(&self.peer, &space) {
            let text = format!(
                "the space {space} was {what}, but the app's right on it could not be recorded \
                 ({e}); the space exists: ask the person to allow this app in the space"
            );
            let refused = match e {
                AuthError::TooMany { .. } => {
                    let c = self.counters();
                    c.add(&c.refused_too_many);
                    Refused::attach(req, AttachReason::TooMany, NextStep::AskOwner, text, None)
                }
                AuthError::Local { .. } => {
                    return self.refuse_heap(req, &HeapError::Local { reason: text });
                }
            };
            return self.refuse(refused);
        }
        // `own` moved the table: the grant the push reads is the new one.
        self.refresh_grant();
        self.hold_and_say(req, &heap);
    }

    pub(super) fn verb_invite(
        self: Arc<Self>,
        r: Invite,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            if let Err(e) = heap.owner_device() {
                return self.refuse_heap(r.req, &e);
            }
            let offer = OfferRequest {
                role: r.offer.role,
                for_s: r.offer.for_s.map(|s| {
                    s.clamp(
                        self.shared.limits.invite_for_s_min,
                        self.shared.limits.invite_for_s_max,
                    )
                }),
                tries: r
                    .offer
                    .tries
                    .map(|t| t.clamp(1, self.shared.limits.invite_tries_max.max(1))),
            };
            match self.shared.spaces.invite(&heap, offer).await {
                Ok(code) => {
                    self.push_state(heap.name(), false);
                    self.reply(Record::CodeIs(wire::CodeIs { req: r.req, code }));
                }
                Err(e) => self.refuse_heap(r.req, &e),
            }
        }
        .boxed()
    }

    pub(super) fn verb_change(
        self: Arc<Self>,
        r: Change,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            if let Err(e) = heap.owner_device() {
                return self.refuse_heap(r.req, &e);
            }
            match heap.change(r.change).await {
                Ok(id) => {
                    // The state that shows the change goes first.
                    self.push_state(heap.name(), true);
                    self.reply(Record::Done(Done {
                        req: r.req,
                        entry: Some(id),
                        open: None,
                    }));
                }
                Err(e) => self.refuse_heap(r.req, &e),
            }
        }
        .boxed()
    }

    pub(super) fn verb_spaces(
        self: Arc<Self>,
        r: Spaces,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            // The spaces the grant reaches that are open at the holder, and no other.
            let grant = self.st.lock().grant.clone();
            let node = self.shared.spaces.node();
            let open: Vec<Name> = node
                .inner
                .member_spaces()
                .into_iter()
                .filter(|name| grant.right(name).is_some())
                .collect();
            let mut chunks: Vec<Vec<Name>> = vec![Vec::new()];
            let mut size = 0;
            for name in open {
                let cost = 8 + name
                    .components()
                    .iter()
                    .map(|c| tlv_size(c.typ, c.value.len()))
                    .sum::<usize>();
                if size + cost > CHUNK || chunks.last().is_some_and(|c| c.len() >= LIST_CHUNK) {
                    chunks.push(Vec::new());
                    size = 0;
                }
                size += cost;
                chunks.last_mut().expect("a chunk").push(name);
            }
            let last = chunks.len() - 1;
            for (at, spaces) in chunks.into_iter().enumerate() {
                let record = Record::SpacesAre(SpacesAre {
                    req: r.req,
                    spaces,
                    more: at < last,
                });
                self.reply_bulk(record, None, 0, None, None).await;
            }
        }
        .boxed()
    }

    pub(super) fn verb_put(
        self: Arc<Self>,
        r: Put,
        blob: Option<Blob>,
        pass: Pass,
        flight: InFlight,
        budget: Option<BlobBudget>,
    ) -> BoxFuture<'static, ()> {
        async move {
            // Held until `put` returns, whatever becomes of the link.
            let _flight = flight;
            let _budget = budget;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            let bytes = match (r.value, blob) {
                (Value::Inline(bytes), _) => bytes,
                // The blob's own octets, mapped read-only: straight to `put`, no copy.
                (Value::Blob(_), Some(blob)) => blob.into_bytes(),
                (Value::Blob(_), None) => {
                    return self.refuse_heap(
                        r.req,
                        &HeapError::BadRequest {
                            why: "the record names a blob and none came with it".into(),
                        },
                    );
                }
            };
            let opts = PutOptions {
                durable: r.durable,
                pieces: r.pieces,
            };
            let done = match r.merged {
                None => heap.put(&r.path, bytes, opts).await.map(|id| (id, None)),
                Some(merged) => heap
                    .put_merged(&r.path, bytes, &merged, opts)
                    .await
                    .map(|m| (m.id, Some(m.open))),
            };
            match done {
                Ok((id, open)) => self.reply(Record::Done(Done {
                    req: r.req,
                    entry: Some(id),
                    open,
                })),
                Err(e) => self.refuse_heap(r.req, &e),
            }
        }
        .boxed()
    }

    /// `PUT_MANY`: the held `put_many`, the entry stored and applied before `DONE`; it runs to
    /// completion after the link is lost, as a `PUT`.
    pub(super) fn verb_put_many(
        self: Arc<Self>,
        r: PutMany,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            match heap.put_many(&r.puts).await {
                Ok(id) => self.reply(Record::Done(Done {
                    req: r.req,
                    entry: Some(id),
                    open: None,
                })),
                Err(e) => self.refuse_heap(r.req, &e),
            }
        }
        .boxed()
    }

    pub(super) fn verb_kept(
        self: Arc<Self>,
        r: Kept,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            let Some(space) = pass.space().cloned() else {
                return;
            };
            // The octets of what is about to be read are reserved first, against the
            // connection's budget and the holder's, and held until the writer has sent them.
            let cost = read_cost(&heap, &r.path, r.all);
            let mut holds = Vec::new();
            match self.try_reserve(cost) {
                Ok(budget) => holds.push(budget),
                Err(text) => {
                    return self.refuse_limit(
                        r.req,
                        AttachReason::Busy,
                        text,
                        Some(self.shared.limits.request_retry * 10),
                    );
                }
            }
            let items = if r.all {
                heap.kept_all(&r.path).await
            } else {
                heap.kept(&r.path)
                    .await
                    .map(|item| item.into_iter().collect())
            };
            let items: Vec<crate::register::Item> = match items {
                Ok(items) => items,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            // A value that grew between the estimate and the read is reserved for too.
            let actual: u64 = items.iter().map(|i| i.bytes.len() as u64 + 4096).sum();
            if actual > cost {
                match self.try_reserve(actual - cost) {
                    Ok(budget) => holds.push(budget),
                    Err(text) => {
                        return self.refuse_limit(
                            r.req,
                            AttachReason::Busy,
                            text,
                            Some(self.shared.limits.request_retry * 10),
                        );
                    }
                }
            }
            let wire_items: Vec<(WireItem, Option<Bytes>)> = items
                .into_iter()
                .enumerate()
                .map(|(at, item)| {
                    let (value, blob) = value_of(&item.bytes);
                    (
                        WireItem {
                            path: item.path,
                            value,
                            by: item.by,
                            writer: item.writer,
                            id: item.id,
                            winner: at == 0,
                            supersedes: Vec::new(),
                            heads: item.heads,
                        },
                        blob,
                    )
                })
                .collect();
            let records = kept_is(r.req, wire_items);
            let last = records.len() - 1;
            let mut hold: Option<Box<dyn Send + Sync>> = Some(Box::new(holds));
            for (at, (record, blob)) in records.into_iter().enumerate() {
                // The octets are given back when the last record has been sent.
                let held = if at == last { hold.take() } else { None };
                self.reply_bulk(record, blob, 0, held, Some((&space, Right::Read)))
                    .await;
            }
        }
        .boxed()
    }

    /// `KEPT_ENTRY`: the held `kept_entry`; the octets of the value are reserved from the size
    /// the held entry declares **before** it is read, and held until the one item is sent (a
    /// value over the link's inline limit crosses as a blob).
    pub(super) fn verb_kept_entry(
        self: Arc<Self>,
        r: KeptEntry,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            let Some(space) = pass.space().cloned() else {
                return;
            };
            let budget = match self.try_reserve(entry_cost(&heap, &r.id, &r.path)) {
                Ok(budget) => budget,
                Err(text) => {
                    return self.refuse_limit(
                        r.req,
                        AttachReason::Busy,
                        text,
                        Some(self.shared.limits.request_retry * 10),
                    );
                }
            };
            let item = match heap.kept_entry(&r.id, &r.path).await {
                Ok(item) => item,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            let (value, blob) = value_of(&item.bytes);
            let record = Record::KeptIs(KeptIs {
                req: r.req,
                items: vec![WireItem {
                    path: item.path,
                    value,
                    by: item.by,
                    writer: item.writer,
                    id: item.id,
                    winner: false,
                    supersedes: Vec::new(),
                    heads: item.heads,
                }],
                more: false,
            });
            let held: Option<Box<dyn Send + Sync>> = Some(Box::new(budget));
            self.reply_bulk(record, blob, 0, held, Some((&space, Right::Read)))
                .await;
        }
        .boxed()
    }

    /// `EARLIER`: the held `earlier`, answered `DONE` whose body lists the refs.
    pub(super) fn verb_earlier(
        self: Arc<Self>,
        r: Earlier,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            match heap.earlier(&r.id, &r.path).await {
                Ok(refs) => self.reply(Record::Done(Done {
                    req: r.req,
                    entry: None,
                    open: Some(refs),
                })),
                Err(e) => self.refuse_heap(r.req, &e),
            }
        }
        .boxed()
    }

    /// `FORGET`: the held `forget`, answered `FORGOTTEN`.
    pub(super) fn verb_forget(
        self: Arc<Self>,
        r: wire::Forget,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            match heap.forget(r.which, r.allow_last_copy).await {
                Ok(forgotten) => self.reply(Record::Forgotten(wire::Forgotten {
                    req: r.req,
                    forgotten,
                })),
                Err(e) => self.refuse_heap(r.req, &e),
            }
        }
        .boxed()
    }

    pub(super) fn verb_verify(
        self: Arc<Self>,
        r: Verify,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            match heap.verify_answer_proof(&r.proof).await {
                Ok(answer) => self.reply(Record::Verified(Verified { req: r.req, answer })),
                Err(e) => self.refuse(Refused::from_proof(r.req, &e)),
            }
        }
        .boxed()
    }
}

/// A value as a record carries it: inline up to the limit, a blob over it.
pub(super) fn value_of(bytes: &Bytes) -> (Value, Option<Bytes>) {
    if bytes.len() > INLINE_MAX {
        (Value::Blob(bytes.len() as u64), Some(bytes.clone()))
    } else {
        (Value::Inline(bytes.clone()), None)
    }
}

/// What a `KEPT_IS` for `req` is: the items split across records with `A_MORE`, each record
/// under the codec's size and naming at most one blob.
fn kept_is(req: u64, items: Vec<(WireItem, Option<Bytes>)>) -> Vec<(Record, Option<Bytes>)> {
    let mut records: Vec<(Record, Option<Bytes>)> = Vec::new();
    let mut current: Vec<WireItem> = Vec::new();
    let mut blob: Option<Bytes> = None;
    let mut size = 0usize;
    let flush = |records: &mut Vec<(Record, Option<Bytes>)>,
                 current: &mut Vec<WireItem>,
                 blob: &mut Option<Bytes>,
                 size: &mut usize| {
        records.push((
            Record::KeptIs(KeptIs {
                req,
                items: std::mem::take(current),
                more: true,
            }),
            blob.take(),
        ));
        *size = 0;
    };
    for (item, item_blob) in items {
        let inline = match &item.value {
            Value::Inline(b) => b.len(),
            Value::Blob(_) => 0,
        };
        let cost = inline + 3 * 1024;
        if !current.is_empty() && (size + cost > CHUNK || (item_blob.is_some() && blob.is_some())) {
            flush(&mut records, &mut current, &mut blob, &mut size);
        }
        size += cost;
        if item_blob.is_some() {
            blob = item_blob;
        }
        current.push(item);
    }
    records.push((
        Record::KeptIs(KeptIs {
            req,
            items: current,
            more: false,
        }),
        blob,
    ));
    records
}

/// The most names in one `SPACES_ARE` record (the codec's list bound is 1,024).
const LIST_CHUNK: usize = 1000;

/// What reading `path` costs in octets, estimated from what is stored before anything is read:
/// the size of a value in pieces, the length of an inline one, and 4 KiB of fields for each head.
fn read_cost(heap: &HeldHeap, path: &Name, all: bool) -> u64 {
    let log = heap.inner.log.lock();
    if !all {
        let value = log
            .blob_head(path)
            .map_or(INLINE_MAX as u64, |blob| blob.size);
        return value + 4096;
    }
    log.register
        .heads_of(path)
        .iter()
        .map(|head| {
            4096 + match log.shown(head) {
                Some(Err(blob)) => blob.size,
                Some(Ok(item)) => item.bytes.len() as u64,
                None => 0,
            }
        })
        .sum()
}

/// What `KEPT_ENTRY` of `id` at `path` costs in octets, from the held entry before the value
/// is read: the size of a value in pieces or the length of an inline one, and 4 KiB of fields.
/// An entry this person may not read, or that cannot be read, costs the fields alone: the call
/// refuses it.
fn entry_cost(heap: &HeldHeap, id: &crate::register::EntryId, path: &Name) -> u64 {
    let log = heap.inner.log.lock();
    if heap.inner.check_reader(&log).is_err() {
        return 4096;
    }
    4096 + match log.write_at(id, path).map(|at| at.value) {
        Ok(Ok(bytes)) => bytes.len() as u64,
        Ok(Err(blob)) => blob.size,
        Err(_) => 0,
    }
}
