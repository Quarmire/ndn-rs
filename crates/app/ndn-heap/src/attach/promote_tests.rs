//! Promotion (`SHAPES-ATTACH.md` §6.5, §11 item 2): the process that attached becomes the holder,
//! and the handles it made keep working in place. The node is a real `Node` over the store of the
//! holder that went; the holder is a real dispatcher (the whole flow) or a driver (the exact
//! states a refusal needs).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::auth::Right;
use super::link::CloseWhy;
use super::node::AttachedNode;
use super::node_kit::{duo, fake_holder, link_node, link_node_with, open_by_hand, state_body};
use super::reattach_tests::{
    all_heads, assert_reattaching, caught_up, id, kept_item, kept_only, new_link, next_within,
    other_space, watch_req,
};
use super::wire::{Done, Record};
use crate::Heap;
use crate::chan::items::Items;
use crate::chan::verbs::{GetNotice, GetOptions, Kind, Live, Select, StateNotices};
use crate::error::{HeapError, NextStep};
use crate::node::Node;
use crate::node::tests::{Dev, boot, cfg, public, solo, space};
use crate::query::{Ask, Query, QueryPath, Reply, ServeError};
use crate::space::{MembersChange, PutOptions};
use crate::test_kit::n;

fn opts() -> PutOptions {
    PutOptions::default()
}

/// What an `Items` tells, as `(path, value, removed)` for an item and the notice for a notice,
/// until it is quiet for `ms`.
pub(super) async fn told_until_quiet(
    items: &mut Items,
    ms: u64,
) -> Vec<Result<(String, String, bool), GetNotice>> {
    let mut told = Vec::new();
    while let Some(next) = next_within(items, ms).await {
        let next = next.expect("the stream does not end");
        told.push(next.map(|got| {
            (
                got.path.to_string(),
                String::from_utf8_lossy(&got.bytes).into_owned(),
                matches!(&got.kind, Kind::Kept(k) if k.removed),
            )
        }));
    }
    told
}

/// A real node of one device with the public space made, and an attached node over a driver that
/// opened that space (and `more` other spaces the node does not hold), its link then lost.
struct Lost {
    node: Arc<Node>,
    held: Heap,
    attached: AttachedNode,
    heap: Heap,
    _dev: Dev,
}

async fn lost_over_a_real_node() -> Lost {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let held = node.create(&space(), public()).await.unwrap();
    let (attached, holder) = fake_holder("app");
    let heap = open_by_hand(&attached, &holder, &space(), state_body(Right::Write)).await;
    drop(holder);
    attached.lost().await;
    Lost {
        node: Arc::new(node),
        held,
        attached,
        heap,
        _dev: dev,
    }
}

// -- The flow of the design ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promote_keeps_handles_items_and_servings_alive() {
    // The editor holds the node; the preview is attached, with a live `Heap`, `Items` mid-stream,
    // a `Serving` and a state `get`.
    let mut d = duo().await;
    d.holder.auth.set("preview", &[(space(), Right::Write)]);
    let linked = link_node(&d.holder, "preview");
    let heap = linked.node.open(&space()).await.unwrap();
    d.alice
        .put(&n("/a"), Bytes::from("one"), opts())
        .await
        .unwrap();

    let mut items = heap.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    let mut state = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                live: Live::Off,
                state: StateNotices {
                    members: true,
                    alerts: false,
                },
                ..GetOptions::default()
            },
        )
        .unwrap();
    let serving = heap
        .serve(n("/q"), |q: Query| async move {
            Reply::Answer(Bytes::from(format!(
                "preview:{}",
                String::from_utf8_lossy(&q.bytes)
            )))
        })
        .await
        .expect("the editor registers the prefix");
    items.caught_up().await;
    let first = items.next().await.unwrap().unwrap();
    assert_eq!(
        (first.path.to_string(), &first.bytes[..]),
        ("/a".into(), &b"one"[..])
    );
    for _ in 0..4 {
        let notice = tokio::time::timeout(Duration::from_secs(5), state.next())
            .await
            .expect("the state is told at start")
            .unwrap();
        assert!(notice.is_err(), "state notices only: {notice:?}");
    }

    // The editor closes: its node dies and its link ends. The process that took its place starts
    // a node on the same store; before it is promoted over the handles, it moved on.
    drop(d.alice);
    linked.link.close(CloseWhy::Normal);
    linked.node.lost().await;
    d._nodes.kill_and_replace(0).await;
    let node = &d._nodes.nodes[0];
    let own = node.space(&space()).expect("the new node holds the space");
    own.put(&n("/a"), Bytes::from("one!"), opts())
        .await
        .unwrap();
    own.put(&n("/b"), Bytes::from("two"), opts()).await.unwrap();

    linked
        .node
        .promote(node)
        .await
        .expect("the process becomes the holder");

    // The same `Heap`: a put through the old handle lands in the node's store.
    heap.put(&n("/c"), Bytes::from("three"), opts())
        .await
        .unwrap();
    assert_eq!(
        &own.kept(&n("/c"))
            .await
            .unwrap()
            .expect("in the store")
            .bytes[..],
        b"three"
    );
    let _held = heap.held();

    // The same `Items`: HolderChanged first, then what the register says it did not tell, each
    // path once, and the old value of /a never after the new.
    let told = told_until_quiet(&mut items, 700).await;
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
    for want in [("/a", "one!"), ("/b", "two"), ("/c", "three")] {
        let at: Vec<_> = given.iter().filter(|(p, ..)| p == want.0).collect();
        assert_eq!(at.len(), 1, "{} is given once: {given:?}", want.0);
        assert_eq!(at[0].1, want.1, "{given:?}");
    }
    assert_eq!(given.len(), 3, "no repeat of /a one: {given:?}");

    // The same state feed: told by the space now.
    own.change(MembersChange {
        add_writers: vec![n("/carol")],
        ..MembersChange::default()
    })
    .await
    .unwrap();
    let mut members = None;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(5), state.next()).await {
            Ok(Some(Err(GetNotice::Members(m)))) if m.writers.contains(&n("/carol")) => {
                members = Some(m);
                break;
            }
            Ok(Some(_)) => {}
            other => panic!("the state feed goes on: {other:?}"),
        }
    }
    assert!(
        members.is_some(),
        "a change of the members is told by the node now"
    );

    // The same `Serving`: a second device's query is answered by the handler of the preview.
    assert_eq!(serving.ended(), None);
    let mut asking = d
        .bob
        .get(
            Select::Path(n("/q")),
            GetOptions {
                kept: false,
                live: Live::Off,
                ask: Some(Ask {
                    via: QueryPath::Signed,
                    deadline: Duration::from_secs(10),
                    ..Ask::new(Bytes::from_static(b"hi"))
                }),
                ..GetOptions::default()
            },
        )
        .unwrap();
    let mut answered = Vec::new();
    let mut notices = Vec::new();
    loop {
        let next = tokio::time::timeout(Duration::from_secs(30), asking.next())
            .await
            .expect("the query is resolved")
            .expect("the stream goes on until the query is done");
        match next {
            Ok(got) => answered.push((got.bytes.clone(), got.author.writer.clone())),
            Err(done @ GetNotice::AnswersDone { .. }) => {
                notices.push(done);
                break;
            }
            Err(other) => notices.push(other),
        }
    }
    assert_eq!(
        answered,
        [(Bytes::from_static(b"preview:hi"), n("/alice/laptop"))],
        "{notices:?}"
    );
}

// -- Exactly once, exclusive, and only when the holder is gone -----------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promote_is_exclusive_and_exactly_once() {
    let l = lost_over_a_real_node().await;

    // Callers use the handle all the while: each call is a refusal (attached, being reattached)
    // or a held success, never anything else, and after the promotion each is a success.
    let callers: Vec<_> = (0..8)
        .map(|k| {
            let heap = l.heap.clone();
            tokio::spawn(async move {
                let mut done = 0;
                for i in 0..150 {
                    match heap
                        .put(&n(&format!("/p{k}")), Bytes::from(format!("v{i}")), opts())
                        .await
                    {
                        Ok(_) => done += 1,
                        Err(e) => assert_reattaching(&e),
                    }
                    tokio::task::yield_now().await;
                }
                done
            })
        })
        .collect();
    // Many tasks race to promote.
    let racers: Vec<_> = (0..16)
        .map(|_| {
            let (attached, node) = (l.attached.clone(), Arc::clone(&l.node));
            tokio::spawn(async move { attached.promote(&node).await })
        })
        .collect();
    let mut results = Vec::new();
    for racer in racers {
        results.push(racer.await.unwrap());
    }
    let promoted = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(promoted, 1, "exactly one promotion: {results:?}");
    for refused in results.iter().filter_map(|r| r.as_ref().err()) {
        let HeapError::BadRequest { why } = refused else {
            panic!("a clear refusal: {refused:?}");
        };
        assert!(why.contains("promoted already"), "{why}");
        assert_eq!(refused.next(), NextStep::FixRequest);
    }
    let mut done = 0;
    for caller in callers {
        done += caller.await.unwrap();
    }
    assert!(done > 0, "the held backend answered calls");

    // After it, every call is held.
    let _held = l.heap.held();
    l.heap
        .put(&n("/after"), Bytes::from("x"), opts())
        .await
        .unwrap();
    assert!(l.held.kept(&n("/after")).await.unwrap().is_some());
    // A second promotion, and a rebind, are refused with their reasons.
    let again = l.attached.promote(&l.node).await.unwrap_err();
    assert!(matches!(&again, HeapError::BadRequest { why } if why.contains("promoted already")));
    let (_h, link) = new_link("app");
    let rebind = l.attached.rebind(link).await.unwrap_err();
    assert!(
        matches!(&rebind, HeapError::BadRequest { why } if why.contains("promoted")),
        "{rebind:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promote_refuses_while_the_holder_is_alive() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let _held = node.create(&space(), public()).await.unwrap();
    let (attached, holder) = fake_holder("app");
    let heap = open_by_hand(&attached, &holder, &space(), state_body(Right::Write)).await;

    // The link is live: the holder is there.
    let e = attached.promote(&node).await.unwrap_err();
    let HeapError::NotReady { why, .. } = &e else {
        panic!("{e:?}");
    };
    assert!(why.contains("the holder is still there"), "{why}");
    assert_eq!(e.next(), NextStep::RetryLater);

    // The holder says it is leaving, its link is up: still there.
    holder.send(Record::HolderLeaving).await;
    super::holder_kit::eventually("the node read HOLDER_LEAVING", || attached.shared().down())
        .await;
    let e = attached.promote(&node).await.unwrap_err();
    assert!(
        matches!(&e, HeapError::NotReady { why, .. } if why.contains("still there")),
        "{e:?}"
    );

    // Nothing changed: the handle is attached still (a put goes to the driver), the node is
    // not promoted.
    assert!(holder.pending().await.is_empty());
    drop(holder);
    attached.lost().await;
    attached
        .promote(&node)
        .await
        .expect("promoted once the link is lost");
    let _held = heap.held();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promotion_that_cannot_open_a_space_changes_nothing() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let _held = node.create(&space(), public()).await.unwrap();
    let (attached, holder) = fake_holder("app");
    let a = open_by_hand(&attached, &holder, &space(), state_body(Right::Write)).await;
    let b = open_by_hand(&attached, &holder, &other_space(), state_body(Right::Write)).await;
    drop(holder);
    attached.lost().await;

    // The node cannot open the spaces: it stopped. Nothing is swapped, nothing is promoted.
    node.shutdown();
    let e = attached.promote(&node).await.unwrap_err();
    assert!(matches!(e, HeapError::Local { .. }), "{e:?}");
    // Neither cell was swapped: both are attached and say so.
    for heap in [&a, &b] {
        let e = heap
            .put(&n("/x"), Bytes::from("x"), opts())
            .await
            .unwrap_err();
        assert_reattaching(&e);
    }
    // The node is still unpromoted: a rebind is still allowed, and a promotion is tried again.
    let (holder2, link2) = new_link("app");
    drop(holder2);
    assert!(matches!(
        attached.rebind(link2).await.unwrap_err(),
        HeapError::NotReady { .. }
    ));
    assert!(attached.promote(&node).await.is_err());
}

/// The two guards of exclusivity, each at its own layer: `promote` refuses a node that is
/// promoted (`check_promotable`), and the install step refuses one that is not `Lost` by
/// itself, so a caller that passed the first check (a race, were the transition lock absent)
/// still cannot swap twice. The transition lock only makes the loser wait for the winner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_install_step_refuses_a_second_promotion_on_its_own() {
    let l = lost_over_a_real_node().await;
    let held = l.node.handle().open_held(&space()).await.unwrap();
    let opened = vec![(space(), Arc::clone(l.heap.cell()), held)];
    l.attached
        .shared
        .install_promotion(&l.node.inner, &opened)
        .expect("the first install swaps");
    let second = l
        .attached
        .shared
        .install_promotion(&l.node.inner, &opened)
        .unwrap_err();
    assert!(
        matches!(&second, HeapError::BadRequest { why } if why.contains("promoted already")),
        "{second:?}"
    );
}

// -- Servings -----------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serving_that_overlaps_a_prefix_the_node_holds_ends_with_the_exact_serve_error() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let held = node.create(&space(), public()).await.unwrap();
    let (attached, holder) = fake_holder("app");
    let heap = open_by_hand(&attached, &holder, &space(), state_body(Right::Write)).await;
    let serving = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.serve(n("/q"), |_q: Query| async {
                Reply::Answer(Bytes::from("x"))
            })
            .await
        })
    };
    let Record::Serve(serve) = holder.recv().await else {
        panic!("SERVE");
    };
    holder
        .send(Record::Done(Done {
            req: serve.req,
            entry: None,
            open: None,
        }))
        .await;
    let serving = serving.await.unwrap().unwrap();
    // A second serving of another prefix, which does not overlap.
    let other = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.serve(n("/free"), |_q: Query| async { Reply::Pass })
                .await
        })
    };
    let Record::Serve(serve2) = holder.recv().await else {
        panic!("SERVE");
    };
    holder
        .send(Record::Done(Done {
            req: serve2.req,
            entry: None,
            open: None,
        }))
        .await;
    let other = other.await.unwrap().unwrap();
    drop(holder);
    attached.lost().await;

    // The node already serves /q.
    let _own = held
        .serve(n("/q"), |_q: Query| async { Reply::Pass })
        .await
        .expect("the node serves /q");
    attached.promote(&node).await.expect("promoted");

    assert_eq!(
        serving.ended(),
        Some(ServeError::Overlap { existing: n("/q") }),
        "the exact refusal the registration at the node made"
    );
    assert_eq!(other.ended(), None);
    // /free is registered at the node: a second serve of it overlaps.
    let again = held
        .serve(n("/free"), |_q: Query| async { Reply::Pass })
        .await;
    assert!(
        matches!(again, Err(ServeError::Overlap { .. })),
        "the promoted serving holds its prefix: {:?}",
        again.map(|_| ())
    );
    // Dropping it frees it.
    drop(other);
    let _again = held
        .serve(n("/free"), |_q: Query| async { Reply::Pass })
        .await
        .expect("a dropped serving unregisters at the node");
}

// -- Feeds --------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promoted_items_remove_what_the_node_does_not_hold_and_give_what_it_holds() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let held = node.create(&space(), public()).await.unwrap();
    held.put(&n("/real"), Bytes::from("r"), opts())
        .await
        .unwrap();
    let (attached, holder) = fake_holder("app");
    let heap = open_by_hand(&attached, &holder, &space(), state_body(Right::Write)).await;
    let mut winners = heap.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    let req = watch_req(&holder).await;
    holder.send(kept_item(req, "/gone", "old", 1, true)).await;
    holder.send(caught_up(req)).await;
    winners.caught_up().await;
    let got = winners.next().await.unwrap().unwrap();
    assert_eq!(got.path.to_string(), "/gone");
    let mut every = heap.get(Select::Prefix(Name::root()), all_heads()).unwrap();
    let req = watch_req(&holder).await;
    holder.send(kept_item(req, "/p", "head one", 2, true)).await;
    holder
        .send(kept_item(req, "/p", "head two", 3, false))
        .await;
    holder.send(caught_up(req)).await;
    every.caught_up().await;
    for _ in 0..2 {
        every.next().await.unwrap().unwrap();
    }
    drop(holder);
    attached.lost().await;
    attached.promote(&node).await.unwrap();

    let told = told_until_quiet(&mut winners, 700).await;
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
    assert!(
        given.contains(&("/real".into(), "r".into(), false)),
        "{given:?}"
    );
    assert!(
        given.contains(&("/gone".into(), String::new(), true)),
        "{given:?}"
    );
    assert_eq!(given.len(), 2, "{given:?}");

    let told = told_until_quiet(&mut every, 700).await;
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
    assert_eq!(ended.len(), 1, "{told:?}");
    assert_eq!(ended[0].0, "/p");
    let mut ids = ended[0].1.clone();
    ids.sort();
    assert_eq!(
        ids,
        [id(2), id(3)],
        "both heads the node does not hold are retired"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promoted_items_give_what_the_old_holder_had_told_first_then_holder_changed_then_the_register()
 {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let held = node.create(&space(), public()).await.unwrap();
    held.put(&n("/real"), Bytes::from("r"), opts())
        .await
        .unwrap();
    let (attached, holder) = fake_holder("app");
    let heap = open_by_hand(&attached, &holder, &space(), state_body(Right::Write)).await;
    let mut items = heap.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    let req = watch_req(&holder).await;
    // The old holder told a listing and a change, and the reader has read none of it.
    holder.send(kept_item(req, "/x", "ex", 1, true)).await;
    holder.send(kept_item(req, "/y", "why", 2, true)).await;
    holder.send(caught_up(req)).await;
    holder.send(kept_item(req, "/z", "zed", 3, true)).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(holder);
    attached.lost().await;
    attached.promote(&node).await.unwrap();

    let told = told_until_quiet(&mut items, 700).await;
    let changed = told
        .iter()
        .position(|t| t == &Err(GetNotice::HolderChanged))
        .expect("holder changed is told");
    let before: Vec<_> = told[..changed]
        .iter()
        .filter_map(|t| t.as_ref().ok())
        .collect();
    assert_eq!(
        before,
        [
            &("/x".to_owned(), "ex".to_owned(), false),
            &("/y".to_owned(), "why".to_owned(), false),
            &("/z".to_owned(), "zed".to_owned(), false)
        ],
        "what the old holder told is all given first, in its order: {told:?}"
    );
    assert_eq!(told[..changed].len(), 3, "{told:?}");
    let after: Vec<_> = told[changed + 1..]
        .iter()
        .filter_map(|t| t.as_ref().ok())
        .cloned()
        .collect();
    assert!(
        after.contains(&("/real".into(), "r".into(), false)),
        "{after:?}"
    );
    for gone in ["/x", "/y", "/z"] {
        assert!(
            after.contains(&(gone.into(), String::new(), true)),
            "{gone}: {after:?}"
        );
    }
    assert_eq!(after.len(), 4, "{after:?}");
}

// -- After a promotion --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_after_a_promotion_opens_held_handles_and_leaves_policy_to_the_holder() {
    let l = lost_over_a_real_node().await;
    l.attached.promote(&l.node).await.unwrap();

    // A handle made now is held-backed; so is the one this node gives for the space again.
    let opened = l.attached.open(&space()).await.unwrap();
    let _held = opened.held();
    let again = l.attached.space(&space()).expect("the handle of the space");
    let _held = again.held();
    assert_eq!(l.attached.spaces().await.unwrap(), vec![space()]);
    // `create`, `join` and `invite` are the holder's policy.
    for refused in [
        l.attached.create(2).await.map(|_| ()),
        l.attached.join("a-code").await.map(|_| ()),
        l.attached
            .invite(&l.heap, Default::default())
            .await
            .map(|_| ()),
    ] {
        let HeapError::BadRequest { why } = refused.unwrap_err() else {
            panic!("a refusal that says what to do");
        };
        assert!(why.contains("promoted"), "{why}");
    }
    // A space this node has not seen opens as held, as `Node::open` does for any name.
    let fresh = l.attached.open(&other_space()).await.unwrap();
    let _held = fresh.held();
}

/// A kept `get` whose queue dropped withdrawals and has not been read when the holder is lost
/// still goes on from the register after the promotion: the count it owes is told (before
/// `HolderChanged`, as what the old holder's stream left), not held back until a reading that
/// can no longer happen (the reopening of a `WATCH` has no holder to go to).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_get_that_owes_a_count_of_dropped_withdrawals_is_promoted_and_tells_it() {
    let mut d = duo().await;
    d.holder.auth.set("preview", &[(space(), Right::Write)]);
    let linked = link_node_with(&d.holder, "preview", |config| config.watch_queue = 2);
    let heap = linked.node.open(&space()).await.unwrap();
    let mut items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                live: Live::Off,
                ..GetOptions::default()
            },
        )
        .unwrap();
    items.caught_up().await;
    // Six values: the queue of two holds the first two and is behind from the third on.
    let mut ids = Vec::new();
    for i in 0..6 {
        let put = d
            .alice
            .put(&n(&format!("/k{i}")), Bytes::from("v"), opts())
            .await
            .unwrap();
        ids.push(put);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Their withdrawals are all dropped by the queue that is behind, and counted.
    for id in &ids {
        let held = d.alice.held();
        let mut log = held.inner.log.lock();
        let fx = log.withdraw(&id.device, id.seq, crate::error::Refusal::NotMember);
        held.inner.route(&d._nodes.nodes[0].inner, &log, fx, false);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    drop(d.alice);
    linked.link.close(CloseWhy::Normal);
    linked.node.lost().await;
    d._nodes.kill_and_replace(0).await;
    linked
        .node
        .promote(&d._nodes.nodes[0])
        .await
        .expect("the process becomes the holder");

    let told = told_until_quiet(&mut items, 700).await;
    let changed = told
        .iter()
        .position(|t| t == &Err(GetNotice::HolderChanged))
        .unwrap_or_else(|| panic!("the feed went on from the register: {told:?}"));
    let missed: u64 = told[..changed]
        .iter()
        .filter_map(|t| match t {
            Err(GetNotice::WithdrawalsMissed { missed }) => Some(*missed),
            _ => None,
        })
        .sum();
    assert_eq!(
        missed, 6,
        "the withdrawals the queue dropped are told before HolderChanged: {told:?}"
    );
}
