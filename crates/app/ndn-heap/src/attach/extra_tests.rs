//! Another block's records on the attach link (R19) and the direct write of a ready record
//! (R17 (b)): a block the dispatcher does not serve reaches its own handler on both sides, never
//! the judge; its replies take the connection's urgent queue, its bound and its teardown; and a
//! record that can be written at once goes into the link from the task that made it, in order.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;
use parking_lot::Mutex;

use super::auth::Right;
use super::error_map::AttachReason;
use super::extra::{ExtraBlock, ExtraRecords, Notices, ReplyTo};
use super::holder_kit::{Bed, PATIENCE, eventually, peer_of};
use super::holder_tests::{octets, open, refused, watch_all};
use super::limits::DispatcherLimits;
use super::link::{
    AttachLink, CloseWhy, ClosedFuture, Peer, RING_SLOTS, RecvFuture, SendFuture, TrySend,
};
use super::node::{AttachedConfig, AttachedNode};
use super::test_kit::{Loopback, pair};
use super::wire::{
    self, Create, Done, ItemRecord, NoticeBody, NoticeRecord, Record, Spaces, SpacesAre,
};
use crate::error::{HeapError, NextStep};
use crate::node::tests::space;
use crate::space::PutOptions;
use crate::test_kit::n;

fn limited(f: impl FnOnce(&mut DispatcherLimits)) -> DispatcherLimits {
    let mut limits = DispatcherLimits::default();
    f(&mut limits);
    limits
}

/// A record of the person's block `0x0800-0x083F`: type `0x08` `lo`, the body as given.
fn person(lo: u8, body: &[u8]) -> Bytes {
    let mut v = vec![0xFD, 0x08, lo, body.len() as u8];
    v.extend_from_slice(body);
    Bytes::from(v)
}

fn is_person(record: &Bytes, lo: u8) -> bool {
    record.len() >= 3 && record[..3] == [0xFD, 0x08, lo]
}

/// Octets that count themselves alive: a reply made of them is dropped when nobody holds it.
struct Tracked {
    bytes: Vec<u8>,
    live: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for Tracked {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The person's handler: `0x0801` is answered by `0x0803` with the same body.
#[derive(Default)]
struct PersonBlock {
    got: Mutex<Vec<Bytes>>,
    /// The peer each record came from.
    from: Mutex<Vec<Peer>>,
    replies: Mutex<Vec<ReplyTo>>,
    sent: Mutex<Vec<Result<(), HeapError>>>,
    /// When set, each reply's octets are counted alive here.
    live: Option<Arc<AtomicUsize>>,
    /// When set, the handler answers with this record instead.
    answer: Option<Bytes>,
}

impl ExtraRecords for PersonBlock {
    fn handles(&self, ty: u64) -> bool {
        (0x0800..=0x083F).contains(&ty)
    }

    fn record(&self, record: Bytes, from: &Peer, reply: ReplyTo) {
        self.got.lock().push(record.clone());
        self.from.lock().push(from.clone());
        let answer = match (&self.answer, &self.live) {
            (Some(answer), _) => answer.clone(),
            (None, Some(live)) => {
                live.fetch_add(1, Ordering::AcqRel);
                Bytes::from_owner(Tracked {
                    bytes: person(0x03, &record[4..]).to_vec(),
                    live: Arc::clone(live),
                })
            }
            (None, None) => person(0x03, &record[4..]),
        };
        self.sent.lock().push(reply.urgent(answer));
        self.replies.lock().push(reply);
    }

    fn busy(&self, _record: Bytes, _from: &Peer, _retry: Duration, _reply: ReplyTo) {
        panic!("these tests stay under the bound of requests in flight");
    }
}

/// A handler that claims `ty` besides the person's block.
struct Claims(u64);

impl ExtraRecords for Claims {
    fn handles(&self, ty: u64) -> bool {
        ty == self.0 || (0x0800..=0x083F).contains(&ty)
    }

    fn record(&self, _record: Bytes, _from: &Peer, _reply: ReplyTo) {}

    fn busy(&self, _record: Bytes, _from: &Peer, _retry: Duration, _reply: ReplyTo) {}
}

fn block(handler: &Arc<PersonBlock>) -> ExtraBlock {
    ExtraBlock::new(Arc::clone(handler) as Arc<dyn ExtraRecords>)
        .expect("the person's block is outside ndn-heap's")
}

async fn raw(link: &Loopback) -> Bytes {
    tokio::time::timeout(PATIENCE, link.recv())
        .await
        .expect("the other side says something in time")
        .expect("the link is up")
        .record
}

// -- R19, the holder ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_of_another_block_reaches_its_handler_and_not_the_judge() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let handler = Arc::new(PersonBlock::default());
    let attached = bed.rig.attach_with("app", Some(block(&handler)));
    let app = &attached.app;

    app.link.send(person(0x01, b"hi")).await.unwrap();
    let answer = raw(&app.link).await;
    assert!(
        is_person(&answer, 0x03),
        "the handler's reply comes back: {answer:?}"
    );
    assert_eq!(&answer[4..], b"hi");
    assert_eq!(handler.got.lock().as_slice(), &[person(0x01, b"hi")]);
    assert_eq!(
        handler.from.lock().as_slice(),
        &[peer_of("app")],
        "the handler is told which connection the record came on"
    );
    assert!(handler.sent.lock().iter().all(Result::is_ok));
    let stats = bed.rig.dispatcher.stats();
    assert_eq!(stats.records_malformed, 0, "the judge never saw it");
    assert_eq!(stats.extra_records, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_extra_reply_passes_the_items_already_in_the_bulk_queue() {
    let bed = Bed::new().await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    let total = 100;
    for i in 0..total {
        bed.heap
            .put(
                &n(&format!("/k{i:03}")),
                octets(64, i as u8),
                PutOptions::default(),
            )
            .await
            .unwrap();
    }
    let handler = Arc::new(PersonBlock::default());
    let attached = bed.rig.attach_with("viewer", Some(block(&handler)));
    let app = &attached.app;
    app.link.stall_recv(true);
    app.send(watch_all(app.req(), &space())).await;
    eventually("the stream queues every item", || {
        bed.rig.dispatcher.stats().items_sent == total as u64
    })
    .await;
    app.link.send(person(0x01, b"now")).await.unwrap();
    eventually("the handler has the record", || {
        handler.got.lock().len() == 1
    })
    .await;
    app.link.stall_recv(false);

    let mut at = None;
    let mut items_after = 0;
    let mut seen = 0;
    loop {
        let record = raw(&app.link).await;
        if is_person(&record, 0x03) {
            at = Some(seen);
        } else {
            match wire::decode(record).expect("the holder speaks the codec") {
                Some(Record::Item(ItemRecord { .. })) if at.is_some() => items_after += 1,
                Some(Record::Notice(NoticeRecord {
                    notice: NoticeBody::CaughtUp,
                    ..
                })) => break,
                _ => {}
            }
        }
        seen += 1;
    }
    let at = at.expect("the reply came");
    assert!(
        at <= RING_SLOTS + 1,
        "the reply waits only for the records already in the ring ({RING_SLOTS}) and the one the \
         writer holds: it came {at}th"
    );
    assert!(
        items_after > 0,
        "items that were in the bulk queue came after the reply"
    );
}

#[test]
fn a_handler_that_claims_a_type_of_ndn_heap_is_refused() {
    for ty in [0x0700, 0x0799, wire::DONE, 0x07FF] {
        let e = ExtraBlock::new(Arc::new(Claims(ty)) as Arc<dyn ExtraRecords>)
            .expect_err("a handler that claims ndn-heap's type is refused");
        assert!(matches!(e, HeapError::BadRequest { .. }), "{e}");
        assert_eq!(e.next(), NextStep::FixRequest);
        assert!(
            e.to_string().contains(&format!("{ty:#06x}")),
            "the words name the type: {e}"
        );
    }
    assert!(ExtraBlock::new(Arc::new(Claims(0x0901)) as Arc<dyn ExtraRecords>).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_of_a_type_of_ndn_heap_is_refused_and_never_sent() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let forged = Record::Done(Done {
        req: 1,
        entry: None,
        open: None,
    })
    .encode()
    .unwrap();
    let handler = Arc::new(PersonBlock {
        answer: Some(forged),
        ..PersonBlock::default()
    });
    let attached = bed.rig.attach_with("app", Some(block(&handler)));
    let app = &attached.app;
    app.link.send(person(0x01, b"x")).await.unwrap();
    eventually("the handler has the record", || {
        handler.sent.lock().len() == 1
    })
    .await;
    let sent = handler.sent.lock().pop().unwrap();
    let e = sent.expect_err("a reply of ndn-heap's type is refused");
    assert_eq!(e.next(), NextStep::FixRequest);
    assert!(app.pending().await.is_empty(), "nothing reached the app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_teardown_drops_the_extra_replies_not_yet_sent() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let live = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(PersonBlock {
        live: Some(Arc::clone(&live)),
        ..PersonBlock::default()
    });
    let mut attached = bed.rig.attach_with("app", Some(block(&handler)));
    attached.app.link.stall_recv(true);
    let asked = RING_SLOTS + 8;
    for i in 0..asked {
        attached
            .app
            .link
            .send(person(0x01, &[i as u8]))
            .await
            .unwrap();
    }
    eventually("the handler answered every record", || {
        handler.sent.lock().len() == asked
    })
    .await;
    assert!(handler.sent.lock().iter().all(Result::is_ok));
    assert_eq!(live.load(Ordering::Acquire), asked);

    attached.app.link.close(CloseWhy::Normal);
    attached.lost().await;
    // The writer task, aborted by the teardown, drops the record it held as it ends.
    eventually(
        "the replies the ring had not taken are dropped with the connection",
        || live.load(Ordering::Acquire) == RING_SLOTS,
    )
    .await;
    let late = handler.replies.lock()[0].urgent(person(0x03, b"late"));
    let e = late.expect_err("a reply after the teardown is refused");
    assert_eq!(e.next(), NextStep::RetryLater, "{e}");
}

/// A handler that answers nothing and holds every `ReplyTo`: each record stays in flight.
#[derive(Default)]
struct Holding {
    got: Mutex<Vec<Bytes>>,
    replies: Mutex<Vec<ReplyTo>>,
    /// The retry delay of each record refused busy.
    busy: Mutex<Vec<Duration>>,
}

impl ExtraRecords for Holding {
    fn handles(&self, ty: u64) -> bool {
        (0x0800..=0x083F).contains(&ty)
    }

    fn record(&self, record: Bytes, _from: &Peer, reply: ReplyTo) {
        self.got.lock().push(record);
        self.replies.lock().push(reply);
    }

    fn busy(&self, _record: Bytes, _from: &Peer, retry: Duration, _reply: ReplyTo) {
        self.busy.lock().push(retry);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_records_count_against_the_requests_in_flight() {
    let bed = Bed::with(limited(|l| l.requests_in_flight = 2)).await;
    bed.rig.auth.set("app", &[]);
    let handler = Arc::new(Holding::default());
    let attached = bed.rig.attach_with(
        "app",
        Some(ExtraBlock::new(Arc::clone(&handler) as Arc<dyn ExtraRecords>).unwrap()),
    );
    let app = &attached.app;
    // The handler holds each reply: each record is in flight until its `ReplyTo` drops.
    for i in 0..3 {
        app.link.send(person(0x01, &[i])).await.unwrap();
    }
    let req = app.req();
    app.send(Record::Create(Create { req, sharing: 1 })).await;
    let r = refused(app.answer_of(req).await.record);
    assert_eq!(
        r.reason,
        AttachReason::Busy.number(),
        "the two held records fill the bound the heap's requests share"
    );
    assert_eq!(
        handler.got.lock().len(),
        2,
        "the third record is not handed"
    );
    assert_eq!(
        handler.busy.lock().as_slice(),
        &[Duration::from_millis(10)],
        "the third is the handler's to refuse, with the delay to ask again after"
    );
    handler.replies.lock().clear();
    app.link.send(person(0x01, b"again")).await.unwrap();
    eventually("a released slot takes the next record", || {
        handler.got.lock().len() == 3
    })
    .await;
}

/// A person's record that carries an `H_REQ` field, as ndn-heap's requests do: the holder must
/// never answer it with its own `REFUSED`.
fn person_with_req(lo: u8, req: u8) -> Bytes {
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(0x0800 | u64::from(lo), |w| w.write_tlv(wire::H_REQ, &[req]));
    w.finish()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_extra_record_over_the_record_rate_goes_to_busy_and_is_never_refused_by_the_heap() {
    let bed = Bed::with(limited(|l| {
        l.record_rate = super::limits::Rate {
            per_second: 1,
            burst: 1,
        };
    }))
    .await;
    bed.rig.auth.set("app", &[]);
    let handler = Arc::new(Holding::default());
    let attached = bed.rig.attach_with(
        "app",
        Some(ExtraBlock::new(Arc::clone(&handler) as Arc<dyn ExtraRecords>).unwrap()),
    );
    let app = &attached.app;
    app.link.send(person_with_req(0x01, 1)).await.unwrap();
    app.link.send(person_with_req(0x01, 2)).await.unwrap();
    eventually("the second record reaches busy", || {
        handler.busy.lock().len() == 1
    })
    .await;
    assert_eq!(handler.got.lock().len(), 1, "the first is handed");
    let wait = handler.busy.lock()[0];
    assert!(
        wait > Duration::ZERO && wait <= Duration::from_secs(1),
        "busy gets the record rate's delay: {wait:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), app.link.recv())
            .await
            .is_err(),
        "the holder writes no REFUSED of its own for the block's record"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_records_never_end_a_run_of_malformed_records() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[]);
    let handler = Arc::new(Holding::default());
    let mut attached = bed.rig.attach_with(
        "app",
        Some(ExtraBlock::new(Arc::clone(&handler) as Arc<dyn ExtraRecords>).unwrap()),
    );
    for i in 1..=8u8 {
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_nested(wire::RETIRED_RECORDS[0], |w| w.write_tlv(wire::H_REQ, &[i]));
        let _ = attached.app.link.send(w.finish()).await;
        let _ = attached.app.link.send(person(0x02, b"")).await;
    }
    let lost = attached.lost().await;
    assert!(
        matches!(&lost.why, super::link::LostWhy::Protocol(w) if w.contains("malformed")),
        "eight malformed records close the link, whatever extra records come between: {lost:?}"
    );
}

/// A follower: each record's reply is released into notices, which hold no place in flight.
/// A release over `notices_per_connection` is refused and its record answered as it stands.
#[derive(Default)]
struct Following {
    got: Mutex<Vec<Bytes>>,
    notices: Mutex<Vec<Notices>>,
    /// Records whose release was refused.
    refused: AtomicUsize,
}

impl ExtraRecords for Following {
    fn handles(&self, ty: u64) -> bool {
        (0x0800..=0x083F).contains(&ty)
    }

    fn record(&self, record: Bytes, _from: &Peer, reply: ReplyTo) {
        self.got.lock().push(record);
        match reply.release() {
            Ok(notices) => self.notices.lock().push(notices),
            Err(_reply) => {
                self.refused.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    fn busy(&self, _record: Bytes, _from: &Peer, _retry: Duration, _reply: ReplyTo) {
        panic!("a released reply holds no place in flight");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_reply_frees_its_place_in_flight_and_still_sends_notices_until_the_teardown() {
    let bed = Bed::with(limited(|l| l.requests_in_flight = 1)).await;
    bed.rig.auth.set("app", &[]);
    let handler = Arc::new(Following::default());
    let mut attached = bed.rig.attach_with(
        "app",
        Some(ExtraBlock::new(Arc::clone(&handler) as Arc<dyn ExtraRecords>).unwrap()),
    );
    for i in 0..3 {
        attached.app.link.send(person(0x01, &[i])).await.unwrap();
    }
    eventually("every record is handed: none holds the one place", || {
        handler.got.lock().len() == 3
    })
    .await;
    handler.notices.lock()[0]
        .urgent(person(0x03, b"n"))
        .expect("the notice is sent");
    let notice = raw(&attached.app.link).await;
    assert!(is_person(&notice, 0x03));
    assert_eq!(&notice[4..], b"n");
    attached.app.link.close(CloseWhy::Normal);
    attached.lost().await;
    let e = handler.notices.lock()[0]
        .urgent(person(0x03, b"late"))
        .expect_err("the teardown ends the notices");
    assert_eq!(e.next(), NextStep::RetryLater, "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_over_the_notices_of_a_connection_is_refused_and_a_dropped_notices_frees_a_place()
{
    let bed = Bed::with(limited(|l| {
        l.requests_in_flight = 8;
        l.notices_per_connection = 2;
    }))
    .await;
    bed.rig.auth.set("app", &[]);
    let handler = Arc::new(Following::default());
    let attached = bed.rig.attach_with(
        "app",
        Some(ExtraBlock::new(Arc::clone(&handler) as Arc<dyn ExtraRecords>).unwrap()),
    );
    for i in 0..3 {
        attached.app.link.send(person(0x01, &[i])).await.unwrap();
    }
    eventually("every record is handed", || handler.got.lock().len() == 3).await;
    assert_eq!(handler.notices.lock().len(), 2, "two notices, the most");
    assert_eq!(
        handler.refused.load(Ordering::Acquire),
        1,
        "the third is refused"
    );
    drop(handler.notices.lock().remove(0));
    attached
        .app
        .link
        .send(person(0x01, b"again"))
        .await
        .unwrap();
    eventually("the next record is handed", || {
        handler.got.lock().len() == 4
    })
    .await;
    assert_eq!(
        handler.notices.lock().len(),
        2,
        "the dropped one's place is taken"
    );
    assert_eq!(handler.refused.load(Ordering::Acquire), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_with_an_extra_record_closes_the_link_even_over_the_record_rate() {
    let bed = Bed::with(limited(|l| {
        l.record_rate = super::limits::Rate {
            per_second: 1,
            burst: 1,
        };
    }))
    .await;
    bed.rig.auth.set("app", &[]);
    let handler = Arc::new(Holding::default());
    let mut attached = bed.rig.attach_with(
        "app",
        Some(ExtraBlock::new(Arc::clone(&handler) as Arc<dyn ExtraRecords>).unwrap()),
    );
    attached.app.link.send(person(0x01, b"a")).await.unwrap();
    let _ = attached
        .app
        .link
        .send_with_blob(person(0x01, b"b"), octets(16, 1))
        .await;
    let lost = attached.lost().await;
    assert!(
        matches!(&lost.why, super::link::LostWhy::Protocol(w) if w.contains("blob")),
        "{lost:?}"
    );
    assert!(handler.busy.lock().is_empty(), "busy never gets it");
}

// -- R19, the attached node -----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_of_another_block_from_the_holder_reaches_the_attached_nodes_handler() {
    let (holder_end, app_end) = pair();
    let handler = Arc::new(PersonBlock::default());
    let mut config = AttachedConfig::new("app");
    config.extra = Some(block(&handler));
    let node = AttachedNode::new(Arc::new(app_end), config);

    holder_end.send(person(0x01, b"yo")).await.unwrap();
    let answer = raw(&holder_end).await;
    assert!(is_person(&answer, 0x03), "the node's handler answered");
    assert_eq!(&answer[4..], b"yo");
    assert!(
        node.lost().now_or_never().is_none(),
        "the node did not count it a fault of the holder"
    );
}

// -- R17 (b), the direct write --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_with_empty_queues_is_written_by_the_task_that_made_it() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let attached = bed.rig.attach("app");
    let app = &attached.app;
    assert!(matches!(
        app.call(open(app.req(), &space())).await,
        Record::SpaceIs(_)
    ));
    let before = bed.rig.dispatcher.stats();
    for _ in 0..100 {
        let req = app.req();
        assert!(matches!(
            app.call(Record::Spaces(Spaces { req })).await,
            Record::SpacesAre(SpacesAre { .. })
        ));
    }
    // The counter is bumped just after the write, so the app may read the last answer first.
    eventually("every answer is counted as written directly", || {
        bed.rig.dispatcher.stats().records_sent_direct - before.records_sent_direct >= 100
    })
    .await;
    let after = bed.rig.dispatcher.stats();
    assert_eq!(
        after.records_sent_queued - before.records_sent_queued,
        0,
        "the writer task sent none of the answers"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_keep_their_order_across_the_direct_write_and_the_queues() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let attached = bed.rig.attach("app");
    let app = &attached.app;
    // The ring fills with answers written directly; the rest wait in the queues.
    app.link.stall_recv(true);
    let asked = RING_SLOTS + 8;
    let mut reqs = Vec::new();
    for _ in 0..asked {
        let req = app.req();
        reqs.push(req);
        app.send(Record::Spaces(Spaces { req })).await;
    }
    let open_req = app.req();
    app.send(open(open_req, &space())).await;
    eventually("the holder read every record", || {
        bed.rig.dispatcher.stats().records > asked as u64
    })
    .await;
    app.link.stall_recv(false);

    let mut answered = Vec::new();
    let mut last = None;
    let mut opened = false;
    while answered.len() < asked || !opened {
        let record = app.recv().await;
        match &record {
            Record::SpacesAre(SpacesAre { req, .. }) => answered.push(*req),
            Record::SpaceState(_) => {}
            Record::SpaceIs(s) => {
                assert_eq!(s.req, open_req);
                assert!(
                    matches!(last, Some(Record::SpaceState(_))),
                    "the space's state comes just before SPACE_IS, whichever way each went"
                );
                opened = true;
            }
            other => panic!("unexpected {other:?}"),
        }
        last = Some(record);
    }
    assert_eq!(answered, reqs, "the answers keep the order of the requests");
    let stats = bed.rig.dispatcher.stats();
    assert!(
        stats.records_sent_direct > 0 && stats.records_sent_queued > 0,
        "both ways were taken: {stats:?}"
    );
}

/// A link that answers `SPACES` from inside the send that carries it: the answer is in the
/// app's ring before the send returns.
struct Instant {
    app_end: Loopback,
    holder_end: Loopback,
}

impl Instant {
    fn answer(&self, record: &Bytes) {
        if let Ok(Some(Record::Spaces(Spaces { req }))) = wire::decode(record.clone()) {
            let answer = Record::SpacesAre(SpacesAre {
                req,
                spaces: vec![space()],
                more: false,
            })
            .encode()
            .unwrap();
            self.holder_end
                .try_send(answer)
                .expect("the app's ring has room");
        }
    }

    /// The holder's side reads what the app sent, so that the app's ring never fills.
    fn drain(&self) {
        while let Some(Ok(_)) = self.holder_end.recv().now_or_never() {}
    }
}

impl AttachLink for Instant {
    fn peer(&self) -> &Peer {
        self.app_end.peer()
    }

    fn send(&self, record: Bytes) -> SendFuture<'_> {
        self.answer(&record);
        Box::pin(async move {
            self.app_end.send(record).await?;
            self.drain();
            Ok(())
        })
    }

    fn try_send(&self, record: Bytes) -> Result<(), TrySend> {
        self.answer(&record);
        self.app_end.try_send(record)?;
        self.drain();
        Ok(())
    }

    fn send_with_blob(&self, record: Bytes, blob: Bytes) -> SendFuture<'_> {
        self.app_end.send_with_blob(record, blob)
    }

    fn recv(&self) -> RecvFuture<'_> {
        self.app_end.recv()
    }

    fn close(&self, why: CloseWhy) {
        self.app_end.close(why);
    }

    fn closed(&self) -> ClosedFuture<'_> {
        self.app_end.closed()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_whose_reply_is_instant_is_registered_before_it_is_sent() {
    let (holder_end, app_end) = pair();
    let link = Arc::new(Instant {
        app_end,
        holder_end,
    });
    let node = AttachedNode::new(link, AttachedConfig::new("app"));
    for _ in 0..100 {
        let spaces = tokio::time::timeout(PATIENCE, node.spaces())
            .await
            .expect("an instant answer is not lost")
            .expect("the answer is the call's");
        assert_eq!(spaces, vec![space()]);
    }
}
