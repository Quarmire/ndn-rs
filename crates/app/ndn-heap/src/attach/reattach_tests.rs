//! Reattach (`SHAPES-ATTACH.md` §6, with the owner's rulings of §11 applied): what an attached
//! node does when the holder is lost or leaves, and what `rebind` makes of a new holder. The
//! holder is a driver the test speaks through (the exact records are the assertions) or a real
//! dispatcher over a real node.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_foundation_types::Name;
use tokio::sync::Semaphore;

use super::auth::{OfferRequest, Right};
use super::holder_kit::{App, Bed, eventually};
use super::link::{AttachLink, CloseWhy};
use super::node::AttachedNode;
use super::node_kit::{fake_holder, link_node, open_by_hand, relink, state_body};
use super::test_kit::pair_with;
use super::wire::{
    Done, ItemBody, ItemRecord, NoticeBody, NoticeRecord, Question, Record, Refused, SpaceIs,
    Value, WireItem,
};
use crate::chan::error::ChanError;
use crate::chan::items::Items;
use crate::chan::verbs::{GetNotice, GetOptions, Got, Heads, Kind, Live, Select};
use crate::error::{HeapError, NextStep};
use crate::node::tests::space;
use crate::query::{Ask, Query, QueryError, QueryId, QueryPath, Reply, ServeError, Via};
use crate::register::EntryId;
use crate::space::PutOptions;
use crate::test_kit::n;

const REATTACHING: &str = "the holder is being reattached (retry)";
const UNKNOWN_OUTCOME: &str = "the holder went away before answering; the write may or may not \
    have been applied: read it with `kept` before writing again";

pub(crate) fn other_space() -> Name {
    n("/alice/32=data/other")
}

pub(crate) fn id(seq: u64) -> EntryId {
    EntryId {
        device: n("/alice/laptop"),
        seq,
        digest: [seq as u8; 32],
    }
}

/// A new link: the driver's end, and the app's end that `rebind` takes.
pub(crate) fn new_link(app: &str) -> (App, Arc<dyn AttachLink>) {
    let (holder_end, app_end) = pair_with(
        super::holder_kit::peer_of(app),
        super::holder_kit::peer_of("the-holder"),
    );
    (App::new(holder_end), Arc::new(app_end))
}

/// `node.rebind(link)` while the driver `holder` answers the `OPEN` of each of `spaces`, in the
/// order given (the node asks in name order), pushing the state first as a holder does.
async fn rebind_answering(
    node: &AttachedNode,
    link: Arc<dyn AttachLink>,
    holder: &App,
    spaces: &[(Name, Right)],
) -> Result<(), HeapError> {
    let rebinding = {
        let node = node.clone();
        tokio::spawn(async move { node.rebind(link).await })
    };
    for (space, right) in spaces {
        let Record::Open(open) = holder.recv().await else {
            panic!("a rebind opens each space again, first");
        };
        assert_eq!(&open.space, space, "the spaces are opened in name order");
        holder
            .send(super::node_kit::state_record(space, state_body(*right)))
            .await;
        holder
            .send(Record::SpaceIs(SpaceIs {
                req: open.req,
                space: space.clone(),
            }))
            .await;
    }
    rebinding.await.expect("rebind does not panic")
}

pub(crate) fn assert_reattaching(e: &HeapError) {
    let HeapError::NotReady { why, .. } = e else {
        panic!("not NotReady: {e:?}");
    };
    assert_eq!(why, REATTACHING);
    assert_eq!(e.next(), NextStep::RetryLater);
}

fn assert_unknown_outcome(e: &HeapError) {
    let HeapError::NotReady { why, .. } = e else {
        panic!("not NotReady: {e:?}");
    };
    assert_eq!(why, UNKNOWN_OUTCOME);
    assert_eq!(e.next(), NextStep::RetryLater);
}

/// What an `Items` says next within `ms`: outer `None` for quiet, `Some(None)` for its end.
pub(crate) async fn next_within(
    items: &mut Items,
    ms: u64,
) -> Option<Option<Result<Got, GetNotice>>> {
    tokio::time::timeout(Duration::from_millis(ms), items.next())
        .await
        .ok()
}

pub(crate) fn kept_item(req: u64, path: &str, value: &str, seq: u64, winner: bool) -> Record {
    Record::Item(ItemRecord {
        req,
        item: ItemBody::Kept(WireItem {
            path: n(path),
            value: Value::Inline(Bytes::from(value.to_owned())),
            by: n("/alice"),
            writer: n("/alice/laptop"),
            id: id(seq),
            winner,
            supersedes: vec![],
            heads: 1,
        }),
    })
}

pub(crate) fn caught_up(req: u64) -> Record {
    Record::Notice(NoticeRecord {
        req,
        notice: NoticeBody::CaughtUp,
    })
}

pub(crate) async fn watch_req(holder: &App) -> u64 {
    let Record::Watch(w) = holder.recv().await else {
        panic!("the node asks the holder to watch");
    };
    w.req
}

pub(crate) fn all_heads() -> GetOptions {
    GetOptions {
        live: Live::Off,
        heads: Heads::All,
        ..GetOptions::default()
    }
}

pub(crate) fn kept_only() -> GetOptions {
    GetOptions {
        live: Live::Off,
        ..GetOptions::default()
    }
}

// -- HOLDER_LEAVING -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn holder_leaving_reattaches_at_once() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    holder.send(Record::HolderLeaving).await;
    eventually("the node has read HOLDER_LEAVING", || node.shared().down()).await;

    // No grace, no hidden wait: every call is refused at once, and nothing is sent.
    let started = Instant::now();
    let bound = Duration::from_millis(200);
    let put = tokio::time::timeout(
        bound,
        heap.put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default()),
    )
    .await
    .expect("a put does not wait");
    assert_reattaching(&put.unwrap_err());
    let kept = tokio::time::timeout(bound, heap.kept(&n("/a")))
        .await
        .expect("a read does not wait");
    assert_reattaching(&kept.unwrap_err());
    let change = tokio::time::timeout(bound, heap.change(Default::default()))
        .await
        .expect("a change does not wait");
    assert_reattaching(&change.unwrap_err());
    let open = tokio::time::timeout(bound, node.open(&other_space()))
        .await
        .expect("an open does not wait");
    assert_reattaching(&open.unwrap_err());
    let serve = tokio::time::timeout(
        bound,
        heap.serve(n("/q"), |_q: Query| async { Reply::Pass }),
    )
    .await
    .expect("a serve does not wait");
    match serve.unwrap_err() {
        ServeError::NotReady { why, .. } => assert_eq!(why, REATTACHING),
        other => panic!("{other:?}"),
    }
    let get = heap.get(Select::Prefix(Name::root()), kept_only());
    assert_reattaching(&get.unwrap_err());
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(
        holder.pending().await.is_empty(),
        "a node whose holder is leaving sends nothing new"
    );
}

// -- Reattaching and rebind --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_while_reattaching_answer_not_ready_and_succeed_after_rebind() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    // The old holder said an entry of a put is applied.
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/seen"), Bytes::from_static(b"x"), PutOptions::default())
                .await
        })
    };
    let Record::Put(first) = holder.recv().await else {
        panic!("a put crosses");
    };
    holder
        .send(Record::Done(Done {
            req: first.req,
            entry: Some(id(5)),
            open: None,
        }))
        .await;
    putting.await.unwrap().unwrap();
    assert!(heap.applied(&id(5)));
    drop(holder);
    node.lost().await;

    let bound = Duration::from_millis(200);
    let put = tokio::time::timeout(
        bound,
        heap.put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default()),
    )
    .await
    .expect("a put does not wait for a holder");
    assert_reattaching(&put.unwrap_err());
    let kept = tokio::time::timeout(bound, heap.kept(&n("/a")))
        .await
        .expect("a read does not wait for a holder");
    assert_reattaching(&kept.unwrap_err());

    // The new holder says something else of the space: the first push replaces the mirror.
    let (holder2, link2) = new_link("app");
    assert!(!heap.members().writers.contains(&n("/carol")));
    let rebinding = {
        let node = node.clone();
        tokio::spawn(async move { node.rebind(link2).await })
    };
    let Record::Open(open) = holder2.recv().await else {
        panic!("a rebind opens the space again");
    };
    let mut body = state_body(Right::Own);
    body.members.writers.push(n("/carol"));
    holder2
        .send(super::node_kit::state_record(&space(), body))
        .await;
    holder2
        .send(Record::SpaceIs(SpaceIs {
            req: open.req,
            space: space(),
        }))
        .await;
    rebinding.await.unwrap().expect("the rebind succeeds");
    assert!(
        !heap.applied(&id(5)),
        "what the old holder said is applied is not said by the new one: false until it tells"
    );
    assert!(
        heap.members().writers.contains(&n("/carol")),
        "the first push of the new holder is the state"
    );

    // Calls go to the new holder.
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
                .await
        })
    };
    let Record::Put(put) = holder2.recv().await else {
        panic!("the put goes to the new holder");
    };
    holder2
        .send(Record::Done(Done {
            req: put.req,
            entry: Some(id(7)),
            open: None,
        }))
        .await;
    assert_eq!(putting.await.unwrap().unwrap(), id(7));

    // `lost()` is armed again for the new link, and the node is live.
    assert!(
        tokio::time::timeout(Duration::from_millis(150), node.lost())
            .await
            .is_err(),
        "the new link is not lost"
    );
    drop(holder2);
    let lost = tokio::time::timeout(Duration::from_secs(5), node.lost())
        .await
        .expect("the loss of the new link is told");
    assert_eq!(lost.why, super::link::LostWhy::PeerClosed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebind_to_a_dead_link_leaves_nothing_half_applied() {
    let (node, holder) = fake_holder("app");
    let a = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    let _b = open_by_hand(&node, &holder, &other_space(), state_body(Right::Own)).await;
    let mut items = a
        .get(Select::Prefix(Name::root()), kept_only())
        .expect("a get");
    let req = watch_req(&holder).await;
    holder.send(caught_up(req)).await;
    items.caught_up().await;
    drop(holder);
    node.lost().await;
    let routes = node.shared().requests();
    assert_eq!(
        routes, 1,
        "the kept stream's route stays for the next holder"
    );

    // A link that is dead when it is handed over.
    let (dead, link_dead) = new_link("app");
    drop(dead);
    let e = node.rebind(link_dead).await.unwrap_err();
    assert!(
        matches!(e, HeapError::NotReady { .. }),
        "a lost link is a retry: {e:?}"
    );

    // A link whose holder opens the first space and dies before the second.
    let (half, link_half) = new_link("app");
    let rebinding = {
        let node = node.clone();
        tokio::spawn(async move { node.rebind(link_half).await })
    };
    let Record::Open(open) = half.recv().await else {
        panic!("a rebind opens the first space again");
    };
    assert_eq!(open.space, space());
    half.send(super::node_kit::state_record(
        &space(),
        state_body(Right::Own),
    ))
    .await;
    half.send(Record::SpaceIs(SpaceIs {
        req: open.req,
        space: space(),
    }))
    .await;
    let Record::Open(second) = half.recv().await else {
        panic!("and then the second");
    };
    assert_eq!(second.space, other_space());
    drop(half);
    let e = rebinding.await.unwrap().unwrap_err();
    assert!(matches!(e, HeapError::NotReady { .. }), "{e:?}");

    // Nothing was applied to the streams or the table, and the node still says it is
    // reattaching.
    assert_eq!(node.shared().rewatches(), 0, "no stream was reopened");
    assert_eq!(node.shared().requests(), routes, "the table is what it was");
    assert!(
        next_within(&mut items, 200).await.is_none(),
        "no notice yet"
    );
    let put = a
        .put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
        .await;
    assert_reattaching(&put.unwrap_err());

    // The next link that holds, takes the node up: the stream is reopened once.
    let (holder3, link3) = new_link("app");
    let spaces = [(space(), Right::Own), (other_space(), Right::Own)];
    rebind_answering(&node, link3, &holder3, &spaces)
        .await
        .expect("a live link rebinds");
    let req3 = watch_req(&holder3).await;
    holder3.send(caught_up(req3)).await;
    assert!(matches!(
        next_within(&mut items, 2000).await,
        Some(Some(Err(GetNotice::HolderChanged)))
    ));
    assert!(next_within(&mut items, 200).await.is_none());
    assert_eq!(node.shared().rewatches(), 1, "reopened exactly once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebind_refuses_while_the_holder_is_alive_and_says_what_to_do() {
    let (node, holder) = fake_holder("app");
    let _heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    let (_holder2, link2) = new_link("app");
    let e = node.rebind(link2).await.unwrap_err();
    let HeapError::BadRequest { why } = &e else {
        panic!("{e:?}");
    };
    assert!(why.contains("link is live"), "{why}");
    assert_eq!(e.next(), NextStep::FixRequest);
    // The node is untouched: the old holder still answers.
    assert!(holder.pending().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebind_after_holder_leaving_closes_the_old_link_and_takes_the_new() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    holder.send(Record::HolderLeaving).await;
    eventually("the node has read HOLDER_LEAVING", || node.shared().down()).await;
    let (holder2, link2) = new_link("app");
    rebind_answering(&node, link2, &holder2, &[(space(), Right::Own)])
        .await
        .expect("a leaving holder is reattached");
    // The old link was let go: the old holder sees it end.
    let ended = tokio::time::timeout(Duration::from_secs(2), holder.link.recv()).await;
    assert!(
        matches!(ended, Ok(Err(_))),
        "the old link is closed: {ended:?}"
    );
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
                .await
        })
    };
    let Record::Put(put) = holder2.recv().await else {
        panic!("the put goes to the new holder");
    };
    holder2
        .send(Record::Done(Done {
            req: put.req,
            entry: Some(id(1)),
            open: None,
        }))
        .await;
    putting.await.unwrap().expect("the put succeeds");
}

// -- What is in flight --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_create_join_invite_and_put_are_not_resent_and_fail_with_the_unknown_outcome_text() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;

    // Round one: a put, a change, an invite and a create are in flight when the link is lost.
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
                .await
        })
    };
    let changing = {
        let heap = heap.clone();
        tokio::spawn(async move { heap.change(Default::default()).await })
    };
    let inviting = {
        let (node, heap) = (node.clone(), heap.clone());
        tokio::spawn(async move { node.invite(&heap, OfferRequest::default()).await })
    };
    let creating = {
        let node = node.clone();
        tokio::spawn(async move { node.create(2).await })
    };
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push(holder.recv().await.name());
    }
    seen.sort_unstable();
    assert_eq!(seen, ["CHANGE", "CREATE", "INVITE", "PUT"]);
    drop(holder);
    assert_unknown_outcome(&putting.await.unwrap().unwrap_err());
    assert_unknown_outcome(&changing.await.unwrap().unwrap_err());
    assert_unknown_outcome(&inviting.await.unwrap().unwrap_err());
    assert_unknown_outcome(&creating.await.unwrap().unwrap_err());

    // The second holder reads the OPEN and nothing else: no record of round one is sent again.
    let (holder2, link2) = new_link("app");
    rebind_answering(&node, link2, &holder2, &[(space(), Right::Own)])
        .await
        .expect("rebind");

    // Round two: a join is in flight when the second link is lost.
    let joining = {
        let node = node.clone();
        tokio::spawn(async move { node.join("a-code").await })
    };
    let Record::Join(_) = holder2.recv().await else {
        panic!("the join goes to the second holder");
    };
    drop(holder2);
    assert_unknown_outcome(&joining.await.unwrap().unwrap_err());

    let (holder3, link3) = new_link("app");
    rebind_answering(&node, link3, &holder3, &[(space(), Right::Own)])
        .await
        .expect("rebind");
    let records: Vec<_> = holder3
        .pending()
        .await
        .into_iter()
        .map(|o| o.record.name())
        .collect();
    assert!(
        records.is_empty(),
        "the third holder is sent no PUT, CHANGE, INVITE, CREATE or JOIN: {records:?}"
    );
    // And the node works: a put now crosses once.
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/b"), Bytes::from_static(b"y"), PutOptions::default())
                .await
        })
    };
    let Record::Put(put) = holder3.recv().await else {
        panic!("a new put goes to the new holder");
    };
    holder3
        .send(Record::Done(Done {
            req: put.req,
            entry: Some(id(2)),
            open: None,
        }))
        .await;
    putting.await.unwrap().unwrap();
    assert!(holder3.pending().await.is_empty(), "and only once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_in_flight_at_the_loss_is_not_resent_and_says_it_changed_nothing() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    let reading = {
        let heap = heap.clone();
        tokio::spawn(async move { heap.kept(&n("/a")).await })
    };
    let Record::Kept(_) = holder.recv().await else {
        panic!("the read goes to the holder");
    };
    drop(holder);
    let e = reading.await.unwrap().unwrap_err();
    let HeapError::NotReady { why, .. } = &e else {
        panic!("{e:?}");
    };
    assert!(why.contains("nothing was changed"), "{why}");
    assert_eq!(e.next(), NextStep::RetryLater);

    let (holder2, link2) = new_link("app");
    rebind_answering(&node, link2, &holder2, &[(space(), Right::Own)])
        .await
        .unwrap();
    assert!(
        holder2.pending().await.is_empty(),
        "the read was not asked of the new holder behind the caller's back"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ask_get_ends_with_the_holder_lost_reason() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Read)).await;
    // A query alone: no kept values, no emissions.
    let mut items = heap
        .get(
            Select::Path(n("/world")),
            GetOptions {
                kept: false,
                live: Live::Off,
                ask: Some(Ask {
                    via: QueryPath::Signed,
                    deadline: Duration::from_secs(5),
                    ..Ask::new(Bytes::from_static(b"hi"))
                }),
                ..GetOptions::default()
            },
        )
        .unwrap();
    let Record::Watch(w) = holder.recv().await else {
        panic!("the query goes to the holder as a WATCH");
    };
    assert!(w.ask.is_some() && w.no_kept);
    drop(holder);

    let failed = next_within(&mut items, 2000).await;
    let Some(Some(Err(GetNotice::QueryFailed { server, why }))) = failed else {
        panic!("a failed query is told first: {failed:?}");
    };
    assert_eq!(server, space());
    let QueryError::NoSession {
        why: ChanError::Holder { text, next },
    } = &why
    else {
        panic!("{why:?}");
    };
    assert!(text.contains("went away"), "{text}");
    assert_eq!(*next, NextStep::RetryLater);
    assert_eq!(why.next(), NextStep::RetryLater);
    let done = next_within(&mut items, 2000).await;
    assert!(
        matches!(
            done,
            Some(Some(Err(GetNotice::AnswersDone {
                asked: 1,
                failed: 1,
                answered: 0,
                ..
            })))
        ),
        "{done:?}"
    );
    assert!(
        matches!(next_within(&mut items, 2000).await, Some(None)),
        "a query alone ends after the loss"
    );

    // The query is not asked again by a rebind.
    let (holder2, link2) = new_link("app");
    rebind_answering(&node, link2, &holder2, &[(space(), Right::Read)])
        .await
        .unwrap();
    assert!(
        holder2.pending().await.is_empty(),
        "no WATCH is sent for it"
    );
}

// -- Streams ------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reopened_watch_repeats_no_entry_it_gave_and_removes_a_path_that_is_gone_and_says_holder_changed_first()
 {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();
    for (path, value) in [("/a", "one"), ("/b", "two"), ("/c", "three")] {
        bed.heap
            .put(&n(path), Bytes::from(value), PutOptions::default())
            .await
            .unwrap();
    }
    let mut items = heap.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    items.caught_up().await;
    for _ in 0..3 {
        items.next().await.expect("an item").expect("not a notice");
    }

    // The link is lost; the new holder (the same store) moved on: /b is removed, /c changed,
    // /d appeared.
    linked.link.close(CloseWhy::Normal);
    linked.node.lost().await;
    bed.heap
        .put(&n("/b"), Bytes::new(), PutOptions::default())
        .await
        .unwrap();
    bed.heap
        .put(&n("/c"), Bytes::from("three!"), PutOptions::default())
        .await
        .unwrap();
    bed.heap
        .put(&n("/d"), Bytes::from("four"), PutOptions::default())
        .await
        .unwrap();
    linked
        .node
        .rebind(relink(&bed.rig, "app"))
        .await
        .expect("the rebind to the new link succeeds");

    let mut told = Vec::new();
    while let Some(next) = next_within(&mut items, 1500).await {
        told.push(next.expect("the stream does not end").map(|got| {
            (
                got.path.to_string(),
                String::from_utf8_lossy(&got.bytes).into_owned(),
                matches!(&got.kind, Kind::Kept(k) if k.removed),
            )
        }));
    }
    assert_eq!(
        told.first(),
        Some(&Err(GetNotice::HolderChanged)),
        "{told:?}"
    );
    let given: Vec<_> = told
        .iter()
        .filter_map(|t| t.as_ref().ok())
        .cloned()
        .collect();
    assert!(!given.iter().any(|(p, ..)| p == "/a"), "{given:?}");
    assert!(
        given.contains(&("/b".into(), String::new(), true)),
        "{given:?}"
    );
    assert!(
        given.contains(&("/c".into(), "three!".into(), false)),
        "{given:?}"
    );
    assert!(
        given.contains(&("/d".into(), "four".into(), false)),
        "{given:?}"
    );
    assert_eq!(given.len(), 3, "{given:?}");
    assert_eq!(
        told.iter()
            .filter(|t| matches!(t, Err(GetNotice::HolderChanged)))
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reopened_heads_all_watch_retires_the_heads_the_new_listing_does_not_tell() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Read)).await;
    let mut items = heap.get(Select::Prefix(Name::root()), all_heads()).unwrap();
    let req = watch_req(&holder).await;
    // Two heads at /p and one at /q.
    holder.send(kept_item(req, "/p", "win", 1, true)).await;
    holder.send(kept_item(req, "/p", "other", 2, false)).await;
    holder.send(kept_item(req, "/q", "solo", 3, true)).await;
    holder.send(caught_up(req)).await;
    items.caught_up().await;
    let mut first = Vec::new();
    for _ in 0..3 {
        let got = items.next().await.unwrap().unwrap();
        first.push((
            got.path.to_string(),
            String::from_utf8_lossy(&got.bytes).into_owned(),
        ));
    }
    assert_eq!(first.len(), 3);

    drop(holder);
    node.lost().await;
    let (holder2, link2) = new_link("app");
    rebind_answering(&node, link2, &holder2, &[(space(), Right::Read)])
        .await
        .unwrap();
    let req2 = watch_req(&holder2).await;
    // The new holder's listing: /p has its winner only (the other head is gone), /q is gone.
    holder2.send(kept_item(req2, "/p", "win", 1, true)).await;
    holder2.send(caught_up(req2)).await;

    let mut told = Vec::new();
    while let Some(next) = next_within(&mut items, 1000).await {
        told.push(
            next.expect("the stream goes on")
                .map(|got| got.path.to_string()),
        );
    }
    assert_eq!(
        told.first(),
        Some(&Err(GetNotice::HolderChanged)),
        "{told:?}"
    );
    let ended: Vec<_> = told
        .iter()
        .filter_map(|t| match t {
            Err(GetNotice::HeadsEnded { path, ids }) => Some((path.to_string(), ids.clone())),
            _ => None,
        })
        .collect();
    assert!(
        ended.contains(&("/p".to_owned(), vec![id(2)])),
        "the head the new listing does not tell is retired: {told:?}"
    );
    assert!(
        ended.contains(&("/q".to_owned(), vec![id(3)])),
        "a path with no head at all is retired too: {told:?}"
    );
    assert!(
        told.iter().all(|t| t.is_err()),
        "the winner /p was given before and is not given again: {told:?}"
    );
}

// -- Serve --------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_reregisters_and_an_inflight_query_is_silent() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let gate = Arc::new(Semaphore::new(0));
    let serving = {
        let heap = heap.clone();
        let gate = Arc::clone(&gate);
        tokio::spawn(async move {
            heap.serve(n("/q"), move |_q: Query| {
                let gate = Arc::clone(&gate);
                async move {
                    gate.acquire().await.unwrap().forget();
                    Reply::Answer(Bytes::from_static(b"answer"))
                }
            })
            .await
        })
    };
    let Record::Serve(serve) = holder.recv().await else {
        panic!("a serve is registered at the holder");
    };
    holder
        .send(Record::Done(Done {
            req: serve.req,
            entry: None,
            open: None,
        }))
        .await;
    let _serving = serving.await.unwrap().expect("registered");
    let question = |req: u64, ticket: u64| {
        Record::Question(Question {
            req,
            ticket,
            path: n("/q/x"),
            query: Bytes::from_static(b"?"),
            by: n("/bob"),
            writer: n("/bob/phone"),
            id: QueryId(ticket),
            via: Via::Signed,
            deadline_ms: 5000,
        })
    };
    // A query is in flight (the handler waits) when the holder is lost.
    holder.send(question(serve.req, 1)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(holder);
    node.lost().await;

    let (holder2, link2) = new_link("app");
    rebind_answering(&node, link2, &holder2, &[(space(), Right::Write)])
        .await
        .unwrap();
    let Record::Serve(again) = holder2.recv().await else {
        panic!("the prefix is registered at the new holder");
    };
    assert_eq!((again.space, again.prefix), (space(), n("/q")));
    holder2
        .send(Record::Done(Done {
            req: again.req,
            entry: None,
            open: None,
        }))
        .await;

    // The handler of the lost query finishes now: its answer is for a holder that is gone, and
    // goes nowhere. The asker of that query saw silence.
    gate.add_permits(1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        holder2.pending().await.is_empty(),
        "the answer to a question of the lost link is not sent to the new holder"
    );

    // A question of the new holder is answered.
    gate.add_permits(1);
    holder2.send(question(again.req, 2)).await;
    let Record::Reply(reply) = holder2.recv().await else {
        panic!("the new question is answered");
    };
    assert_eq!(reply.ticket, 2);
}

// -- A grant that no longer names a space --------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_the_new_holders_grant_no_longer_names_ends_its_feeds_and_refuses_its_calls() {
    let (node, holder) = fake_holder("app");
    let a = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    let b = open_by_hand(&node, &holder, &other_space(), state_body(Right::Own)).await;
    let mut items_a = a.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    let req_a = watch_req(&holder).await;
    holder.send(caught_up(req_a)).await;
    items_a.caught_up().await;
    let mut items_b = b.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    let req_b = watch_req(&holder).await;
    holder.send(caught_up(req_b)).await;
    items_b.caught_up().await;
    drop(holder);
    node.lost().await;

    // The new holder's grant names the first space and not the second.
    let (holder2, link2) = new_link("app");
    let rebinding = {
        let node = node.clone();
        tokio::spawn(async move { node.rebind(link2).await })
    };
    let Record::Open(open_a) = holder2.recv().await else {
        panic!("OPEN");
    };
    holder2
        .send(super::node_kit::state_record(
            &space(),
            state_body(Right::Own),
        ))
        .await;
    holder2
        .send(Record::SpaceIs(SpaceIs {
            req: open_a.req,
            space: space(),
        }))
        .await;
    let Record::Open(open_b) = holder2.recv().await else {
        panic!("OPEN");
    };
    let why = "the person has not allowed app in this space: ask the person to allow this app in \
               the space";
    holder2
        .send(Record::Refused(Refused::from_heap(
            open_b.req,
            &HeapError::NotAllowed {
                space: other_space(),
                refused: crate::Access::Read,
                why: why.into(),
            },
        )))
        .await;
    rebinding.await.unwrap().expect("the rebind goes on");

    // The first space's stream was reopened; the second's ends with the holder's words.
    let req = watch_req(&holder2).await;
    holder2.send(caught_up(req)).await;
    assert!(matches!(
        next_within(&mut items_a, 2000).await,
        Some(Some(Err(GetNotice::HolderChanged)))
    ));
    let ended = next_within(&mut items_b, 2000).await;
    let Some(Some(Err(GetNotice::KeptEnded { why: text }))) = ended else {
        panic!("{ended:?}");
    };
    assert!(text.contains(why), "the holder's words: {text}");
    assert!(matches!(next_within(&mut items_b, 2000).await, Some(None)));

    // Its calls refuse as NotAllowed, with the holder's words, and send nothing.
    let e = b
        .put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
        .await
        .unwrap_err();
    let HeapError::NotAllowed { why: text, .. } = &e else {
        panic!("{e:?}");
    };
    assert!(text.contains(why), "{text}");
    assert!(matches!(
        b.kept(&n("/a")).await.unwrap_err(),
        HeapError::NotAllowed { .. }
    ));
    assert!(matches!(
        b.serve(n("/q"), |_q: Query| async { Reply::Pass })
            .await
            .unwrap_err(),
        ServeError::NotWriter { .. }
    ));
    assert!(matches!(
        b.get(Select::Prefix(Name::root()), kept_only())
            .unwrap_err(),
        HeapError::NotAllowed { .. }
    ));
    assert!(holder2.pending().await.is_empty());
}

/// A rebind that fails with its new link still alive (the holder asks for a retry), and one whose
/// future is dropped part way, each close that link and leave the node `Lost` and ready for the
/// next: the staging guard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebind_that_fails_or_is_dropped_on_a_live_link_closes_it_and_the_next_rebind_works() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;
    drop(holder);
    node.lost().await;

    // The new holder is alive and answers the OPEN with a retry, not a denial.
    let (holder2, link2) = new_link("app");
    let rebinding = {
        let node = node.clone();
        tokio::spawn(async move { node.rebind(link2).await })
    };
    let Record::Open(open) = holder2.recv().await else {
        panic!("OPEN");
    };
    holder2
        .send(Record::Refused(Refused::from_heap(
            open.req,
            &HeapError::NotReady {
                name: space(),
                why: "busy".into(),
            },
        )))
        .await;
    let e = rebinding.await.unwrap().unwrap_err();
    assert!(matches!(e, HeapError::NotReady { .. }), "{e:?}");
    let closed = tokio::time::timeout(Duration::from_secs(2), holder2.link.recv()).await;
    assert!(
        matches!(closed, Ok(Err(_))),
        "the new link is closed: {closed:?}"
    );

    // A rebind whose future is dropped while it waits for the OPEN's answer.
    let (holder3, link3) = new_link("app");
    let rebinding = {
        let node = node.clone();
        tokio::spawn(async move { node.rebind(link3).await })
    };
    let Record::Open(_) = holder3.recv().await else {
        panic!("OPEN");
    };
    rebinding.abort();
    let _ = rebinding.await;
    let closed = tokio::time::timeout(Duration::from_secs(2), holder3.link.recv()).await;
    assert!(
        matches!(closed, Ok(Err(_))),
        "the dropped rebind's link is closed: {closed:?}"
    );

    // The node is still `Lost`, not stuck staging: the next rebind is taken up.
    assert_reattaching(
        &heap
            .put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
            .await
            .unwrap_err(),
    );
    let (holder4, link4) = new_link("app");
    rebind_answering(&node, link4, &holder4, &[(space(), Right::Own)])
        .await
        .expect("the next rebind succeeds");
}
