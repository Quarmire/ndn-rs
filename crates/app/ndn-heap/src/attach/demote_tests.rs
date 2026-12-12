//! Demotion in place (`SHAPES-ATTACH.md` §6.7, R10): the process that holds the node becomes an
//! attached process of another holder, and the handles it made keep working. The mirror of
//! `promote_tests`: the held node is a real node of the query rig (alice, with bob asking), the
//! process that takes over is a second real node on the same store with a real dispatcher, and a
//! scripted driver stands for the holder where a case needs its exact words.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::auth::Right;
use super::holder_kit::{Bed, Rig, eventually};
use super::limits::DispatcherLimits;
use super::link::{AttachLink, LostWhy};
use super::node::{AttachedConfig, AttachedNode, HANDOVER};
use super::node_kit::{Duo, duo, relink, state_record};
use super::promote_tests::told_until_quiet;
use super::reattach_tests::{
    all_heads, caught_up, id, kept_item, kept_only, new_link, next_within, watch_req,
};
use super::wire::{Record, Refused, SpaceIs};
use crate::Heap;
use crate::chan::items::Items;
use crate::chan::verbs::{EmitOptions, GetNotice, GetOptions, Live, Select};
use crate::chan::verbs::{Heads, StateNotices};
use crate::error::{HeapError, NextStep};
use crate::node::Node;
use crate::node::tests::{Dev, boot, cfg, public, solo, space};
use crate::query::{Ask, Query, QueryPath, Reply, ServeError};
use crate::space::{MembersChange, PutOptions};
use crate::test_kit::n;

fn opts() -> PutOptions {
    PutOptions::default()
}

fn config() -> AttachedConfig {
    AttachedConfig::new("editor")
}

/// The words of a call made while the process is between holders.
fn assert_handover(e: &HeapError) {
    let HeapError::NotReady { why, .. } = e else {
        panic!("not NotReady: {e:?}");
    };
    assert_eq!(why, "the holder is being handed over (retry)");
    assert_eq!(why, HANDOVER);
    assert_eq!(e.next(), NextStep::RetryLater);
}

/// The process that takes the node over: its node is started on the store of the one that
/// handed it over, and a dispatcher serves it. The editor is granted its space.
async fn the_agent_starts(d: &mut Duo) -> Rig {
    d._nodes.kill_and_replace(0).await;
    let rig = Rig::over(
        d._nodes.nodes[0].handle(),
        None,
        DispatcherLimits::default(),
    );
    rig.auth.set("editor", &[(space(), Right::Own)]);
    rig
}

/// Bob asks `/q` of the space with `query`: what answered, with who signed it.
async fn ask_q(bob: &Heap, query: &str) -> Vec<(Bytes, Name)> {
    let mut asking = bob
        .get(
            Select::Path(n("/q")),
            GetOptions {
                kept: false,
                live: Live::Off,
                ask: Some(Ask {
                    via: QueryPath::Signed,
                    deadline: Duration::from_secs(10),
                    ..Ask::new(Bytes::from(query.to_owned()))
                }),
                ..GetOptions::default()
            },
        )
        .unwrap();
    let mut answered = Vec::new();
    loop {
        let next = tokio::time::timeout(Duration::from_secs(30), asking.next())
            .await
            .expect("the query is resolved")
            .expect("the stream goes on until the query is done");
        match next {
            Ok(got) => answered.push((got.bytes.clone(), got.author.writer.clone())),
            Err(GetNotice::AnswersDone { .. }) => return answered,
            Err(_) => {}
        }
    }
}

fn state_only() -> GetOptions {
    GetOptions {
        kept: false,
        live: Live::Off,
        state: StateNotices {
            members: true,
            alerts: false,
        },
        ..GetOptions::default()
    }
}

// -- The flow of the design ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn demote_keeps_handles_items_and_servings_alive() {
    // The editor holds the node, with a `Heap`, a kept `get` mid-stream, a state `get` and a
    // `Serving`; every put it made was acknowledged.
    let mut d = duo().await;
    let heap = d.alice.clone();
    let mut acknowledged = Vec::new();
    for i in 0..5 {
        let (path, value) = (format!("/p{i}"), format!("v{i}"));
        heap.put(&n(&path), Bytes::from(value.clone()), opts())
            .await
            .unwrap();
        acknowledged.push((path, value));
    }
    let mut items = heap.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    let mut state = heap
        .get(Select::Prefix(Name::root()), state_only())
        .unwrap();
    let serving = heap
        .serve(n("/q"), |q: Query| async move {
            Reply::Answer(Bytes::from(format!(
                "editor:{}",
                String::from_utf8_lossy(&q.bytes)
            )))
        })
        .await
        .expect("the editor registers the prefix");
    items.caught_up().await;
    for _ in 0..5 {
        items.next().await.unwrap().unwrap();
    }
    for _ in 0..4 {
        let notice = tokio::time::timeout(Duration::from_secs(5), state.next())
            .await
            .expect("the state is told at start")
            .unwrap();
        assert!(notice.is_err(), "state notices only: {notice:?}");
    }
    // Written and acknowledged, and not read by the `get` yet: a new path, a removal, a change.
    for (path, value) in [("/late", "late"), ("/p1", ""), ("/p2", "two")] {
        heap.put(&n(path), Bytes::from(value), opts())
            .await
            .unwrap();
        acknowledged.push((path.into(), value.into()));
    }

    // Part 1: the node is closed, the cells stay.
    let attached = d._nodes.nodes[0]
        .demote(config())
        .await
        .expect("the process lets the node go");
    assert_eq!(attached.lost().await.why, LostWhy::Closed);
    assert_handover(
        &heap
            .put(&n("/x"), Bytes::from("x"), opts())
            .await
            .unwrap_err(),
    );
    assert!(
        heap.members().writers.contains(&n("/alice")),
        "the state the handle answered stays"
    );

    // The agent starts its node on the same store and takes the editor in as an app.
    let agent = the_agent_starts(&mut d).await;
    attached
        .rebind(relink(&agent, "editor"))
        .await
        .expect("part 2: the editor is attached");
    let own = d._nodes.nodes[0]
        .space(&space())
        .expect("the agent's node holds the space");
    own.put(&n("/p2"), Bytes::from("two!"), opts())
        .await
        .unwrap();
    own.put(&n("/new"), Bytes::from("n"), opts()).await.unwrap();

    // No put acknowledged before the handover is lost: the agent holds each.
    for (path, value) in &acknowledged {
        let got = own.kept(&n(path)).await.unwrap();
        match (path.as_str(), got) {
            ("/p1", got) => assert!(got.is_none(), "the removal was acknowledged: {got:?}"),
            ("/p2", Some(item)) => assert_eq!(&item.bytes[..], b"two!"),
            (path, Some(item)) => assert_eq!(&item.bytes[..], value.as_bytes(), "{path}"),
            (path, None) => panic!("{path} was acknowledged and is lost"),
        }
    }

    // The same `Heap`: a put through the old handle lands in the agent's store.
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

    // The same `Items`: HolderChanged first, then what the agent's register says it did not
    // tell, each path once, the removal of what it gave and is gone, nothing again.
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
    for want in [
        ("/late", "late", false),
        ("/p1", "", true),
        ("/p2", "two!", false),
        ("/new", "n", false),
        ("/c", "three", false),
    ] {
        let at: Vec<_> = given.iter().filter(|(p, ..)| p == want.0).collect();
        assert_eq!(at.len(), 1, "{} is given once: {given:?}", want.0);
        assert_eq!((at[0].1.as_str(), at[0].2), (want.1, want.2), "{given:?}");
    }
    assert_eq!(
        given.len(),
        5,
        "/p0, /p3 and /p4 are not given again: {given:?}"
    );

    // The same state feed, told by the agent's pushes now.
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
    assert!(members.is_some(), "a change of the members is told");

    // The same `Serving`: a second device's question, asked through the agent, reaches the
    // editor's handler.
    eventually("the agent has the serving", || {
        !d._nodes.nodes[0]
            .inner
            .query
            .table
            .prefixes(&space())
            .is_empty()
    })
    .await;
    assert_eq!(serving.ended(), None);
    assert_eq!(
        ask_q(&d.bob, "hi").await,
        [(Bytes::from_static(b"editor:hi"), n("/alice/laptop"))]
    );
}

/// What a reader of `items` is told until it reads `/new` (within 2 s), and for 300 ms after.
fn read_until_new(mut items: Items) -> tokio::task::JoinHandle<Vec<String>> {
    tokio::spawn(async move {
        let mut told = Vec::new();
        let mut new_at: Option<std::time::Instant> = None;
        loop {
            let wait = match new_at {
                Some(at) => Duration::from_millis(300).saturating_sub(at.elapsed()),
                None => Duration::from_secs(3600),
            };
            let Ok(Some(next)) = tokio::time::timeout(wait, items.next()).await else {
                return told;
            };
            match next {
                Err(GetNotice::HolderChanged) => told.push("HolderChanged".to_owned()),
                Ok(got) => {
                    told.push(got.path.to_string());
                    if got.path == n("/new") && new_at.is_none() {
                        new_at = Some(std::time::Instant::now());
                    }
                }
                Err(other) => told.push(format!("{other:?}")),
            }
        }
    })
}

/// The reader resumed within the bound, was told `HolderChanged` exactly once, and read `/new`.
async fn assert_resumed_once(reader: tokio::task::JoinHandle<Vec<String>>) {
    let told = tokio::time::timeout(Duration::from_secs(2), reader)
        .await
        .expect("the reader resumed after the handover and read /new")
        .unwrap();
    let changed = told.iter().filter(|t| *t == "HolderChanged").count();
    assert_eq!(changed, 1, "HolderChanged is told exactly once: {told:?}");
    let at = told.iter().position(|t| t == "HolderChanged").unwrap();
    let new = told.iter().position(|t| t == "/new").expect("/new is read");
    assert!(at < new, "HolderChanged comes before /new: {told:?}");
}

/// R22: an `Items` its reader parks in `next()` from before `demote`, so it is polled in the
/// window, resumes after `rebind` (or `promote`) and is told `HolderChanged` exactly once.
async fn a_reader_parked_across_the_handover_resumes(get: GetOptions, promote: bool) {
    let mut d = duo().await;
    let heap = d.alice.clone();
    let items = heap.get(Select::Prefix(Name::root()), get).unwrap();
    let reader = read_until_new(items);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    // The window: the reader is woken by the demotion and polls while no holder is reached.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let own = if promote {
        d._nodes.kill_and_replace(0).await;
        let own = d._nodes.nodes[0].open(&space()).await.unwrap();
        attached
            .promote(&d._nodes.nodes[0])
            .await
            .expect("promoted");
        own
    } else {
        let agent = the_agent_starts(&mut d).await;
        attached.rebind(relink(&agent, "editor")).await.unwrap();
        d._nodes.nodes[0].space(&space()).unwrap()
    };
    own.put(&n("/new"), Bytes::from("n"), opts()).await.unwrap();
    assert_resumed_once(reader).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_parked_across_demote_and_rebind_resumes_told_holder_changed_once() {
    a_reader_parked_across_the_handover_resumes(GetOptions::default(), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_parked_across_demote_and_rebind_without_live_resumes_told_holder_changed_once() {
    let get = GetOptions {
        live: Live::Off,
        ..GetOptions::default()
    };
    a_reader_parked_across_the_handover_resumes(get, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_parked_across_demote_and_promote_resumes_told_holder_changed_once() {
    a_reader_parked_across_the_handover_resumes(GetOptions::default(), true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_parked_across_demote_and_promote_without_live_resumes_told_holder_changed_once() {
    let get = GetOptions {
        live: Live::Off,
        ..GetOptions::default()
    };
    a_reader_parked_across_the_handover_resumes(get, true).await;
}

/// R22: an `Items` first polled after the rebind is told `HolderChanged` exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_polled_only_after_the_rebind_is_told_holder_changed_once() {
    let mut d = duo().await;
    let heap = d.alice.clone();
    let items = heap
        .get(Select::Prefix(Name::root()), GetOptions::default())
        .unwrap();
    let attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    let agent = the_agent_starts(&mut d).await;
    attached.rebind(relink(&agent, "editor")).await.unwrap();
    let own = d._nodes.nodes[0].space(&space()).unwrap();
    own.put(&n("/new"), Bytes::from("n"), opts()).await.unwrap();
    assert_resumed_once(read_until_new(items)).await;
}

// -- Part 1 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_during_the_handover_say_so_and_a_call_in_flight_finishes_and_survives() {
    let mut d = duo().await;
    let heap = d.alice.clone();
    // Writers that never stop: each put either lands (and is acknowledged) or says the holder
    // is being handed over. An acknowledged put is in the agent's store.
    let writers: Vec<_> = (0..6)
        .map(|k| {
            let heap = heap.clone();
            tokio::spawn(async move {
                let (mut last, mut refused) = (None, 0);
                for i in 0..400u32 {
                    match heap
                        .put(&n(&format!("/w{k}")), Bytes::from(format!("{i}")), opts())
                        .await
                    {
                        Ok(_) => last = Some(i),
                        Err(e) => {
                            assert_handover(&e);
                            refused += 1;
                        }
                    }
                    tokio::task::yield_now().await;
                }
                (k, last, refused)
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    let mut results = Vec::new();
    for w in writers {
        results.push(w.await.unwrap());
    }
    assert!(
        results.iter().any(|(_, last, _)| last.is_some()),
        "calls before the handover were held calls"
    );
    assert!(
        results.iter().all(|(_, _, refused)| *refused > 0),
        "calls after it said so: {results:?}"
    );

    let agent = the_agent_starts(&mut d).await;
    attached
        .rebind(relink(&agent, "editor"))
        .await
        .expect("part 2");
    let own = d._nodes.nodes[0].space(&space()).unwrap();
    for (k, last, _) in results {
        let Some(last) = last else { continue };
        let item = own
            .kept(&n(&format!("/w{k}")))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("/w{k} was acknowledged and is lost"));
        let got: u32 = String::from_utf8_lossy(&item.bytes).parse().unwrap();
        assert!(
            got >= last,
            "/w{k}: acknowledged {last}, the agent has {got}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_call_of_a_demoted_handle_says_it_is_being_handed_over_and_the_reads_that_need_no_call_answer()
 {
    let d = duo().await;
    let heap = d.alice.clone();
    heap.put(&n("/a"), Bytes::from("one"), opts())
        .await
        .unwrap();
    let before = (heap.members(), heap.ready(), heap.epoch());
    let attached = d._nodes.nodes[0].demote(config()).await.unwrap();

    assert_handover(
        &heap
            .put(&n("/a"), Bytes::from("x"), opts())
            .await
            .unwrap_err(),
    );
    assert_handover(&heap.kept(&n("/a")).await.unwrap_err());
    assert_handover(&heap.kept_all(&n("/a")).await.unwrap_err());
    assert_handover(
        &heap
            .change(MembersChange {
                add_writers: vec![n("/dave")],
                ..MembersChange::default()
            })
            .await
            .unwrap_err(),
    );
    assert_handover(
        &heap
            .get(Select::Prefix(Name::root()), kept_only())
            .map(|_| ())
            .unwrap_err(),
    );
    match heap.serve(n("/z"), |_q: Query| async { Reply::Pass }).await {
        Err(ServeError::NotReady { why, .. }) => assert_eq!(why, HANDOVER),
        other => panic!("{:?}", other.map(|_| ())),
    }
    let emit = heap
        .emit(&n("/e"), Bytes::from("x"), EmitOptions::latest())
        .await
        .unwrap_err();
    assert!(
        matches!(&emit, crate::EmitError::NotReady { why, .. } if why == HANDOVER),
        "{emit:?}"
    );
    // What needs no call answers from the state the handle had.
    assert_eq!((heap.members(), heap.ready(), heap.epoch()), before);
    // The node: a space it has a handle on opens again as that handle, others are refused alike.
    let same = attached
        .open(&space())
        .await
        .expect("the handle is the cell");
    assert_eq!(same.name(), heap.name());
    assert_handover(&attached.spaces().await.unwrap_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn part_one_flushes_what_a_put_did_not_wait_for_and_a_second_node_opens_the_store() {
    // A put that waits for no flush is in the store's journal and not on the disk; a power cut
    // keeps the disk as the last flush left it. The demotion's close is that flush.
    let dir = tempfile::tempdir().unwrap();
    let mut dev = solo().await;
    dev.store = Arc::new(crate::test_kit::PowerCut::open(
        crate::test_kit::Engine::Fjall,
        dir.path(),
    ));
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    heap.put(
        &n("/a"),
        Bytes::from("kept"),
        PutOptions {
            durable: Some(false),
            pieces: false,
        },
    )
    .await
    .unwrap();
    let attached = node.demote(config()).await.unwrap();
    assert!(attached.lost().await.why == LostWhy::Closed);

    // The disk after a power cut now: a second node on it holds the put.
    let image = crate::test_kit::PowerCut::image(dir.path());
    let copy = dir.path().join("after-the-cut");
    crate::test_kit::copy_tree(&image, &copy);
    let _ = std::mem::replace(
        &mut dev.store,
        Arc::new(ndn_sync::store::BackendStore::open_fjall(&copy).unwrap()),
    );
    let (second, _) = boot(&dev, cfg()).await;
    let held = second
        .open(&space())
        .await
        .expect("the space is on the disk");
    let item = held
        .kept(&n("/a"))
        .await
        .unwrap()
        .expect("the put was flushed");
    assert_eq!(&item.bytes[..], b"kept");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn part_one_lets_go_of_the_store_while_the_handles_live() {
    // The store's lock is a file lock: a second node on the directory opens only if the
    // demoted process holds nothing of it, and its handles are alive.
    let dir = tempfile::tempdir().unwrap();
    let live = crate::test_kit::Engine::Fjall.live(dir.path());
    let mut dev = solo().await;
    dev.store = Arc::new(ndn_sync::store::BackendStore::open_fjall(&live).unwrap());
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    heap.put(&n("/a"), Bytes::from("one"), opts())
        .await
        .unwrap();
    let mut items = heap.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    items.caught_up().await;
    let serving = heap
        .serve(n("/q"), |_q: Query| async { Reply::Pass })
        .await
        .unwrap();
    let attached = node.demote(config()).await.unwrap();

    // The test's own handle on the store goes; nothing of the demoted process holds it.
    let released = std::mem::replace(&mut dev.store, Arc::new(ndn_sync::MemoryStore::new()));
    drop(released);
    let store = ndn_sync::store::BackendStore::open_fjall(&live)
        .unwrap_or_else(|e| panic!("the directory does not open while the handles live: {e}"));
    drop(store);
    // The handles are still there.
    assert_eq!(serving.ended(), None);
    assert_handover(&heap.kept(&n("/a")).await.unwrap_err());
    drop((items, attached));
}

// -- Exactly once, exclusive --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn demote_is_exactly_once_and_racing_calls_are_refused() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let node = Arc::new(node);
    let heap = node.create(&space(), public()).await.unwrap();

    let racers: Vec<_> = (0..16)
        .map(|_| {
            let node = Arc::clone(&node);
            tokio::spawn(async move { node.demote(config()).await })
        })
        .collect();
    let mut results = Vec::new();
    for racer in racers {
        results.push(racer.await.unwrap());
    }
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one demotion: {:?}",
        results
            .iter()
            .map(|r| r.as_ref().map(|_| ()))
            .collect::<Vec<_>>()
    );
    for refused in results.iter().filter_map(|r| r.as_ref().err()) {
        let HeapError::BadRequest { why } = refused else {
            panic!("a clear refusal: {refused:?}");
        };
        assert!(
            why.contains("demoted already") || why.contains("under way"),
            "{why}"
        );
        assert_eq!(refused.next(), NextStep::FixRequest);
    }
    let again = node.demote(config()).await.unwrap_err();
    assert!(
        matches!(&again, HeapError::BadRequest { why } if why.contains("demoted already")),
        "{again:?}"
    );
    assert_handover(
        &heap
            .put(&n("/x"), Bytes::from("x"), opts())
            .await
            .unwrap_err(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_demotion_a_rebind_and_a_promote_race_and_exactly_one_wins() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    let attached = node.demote(config()).await.unwrap();
    // The process that takes the node over.
    let (second, _) = boot(&dev, cfg()).await;
    let second = Arc::new(second);
    let _own = second.open(&space()).await.unwrap();
    let agent = Rig::over(second.handle(), None, DispatcherLimits::default());
    agent.auth.set("editor", &[(space(), Right::Own)]);

    let rebinds: Vec<_> = (0..4)
        .map(|_| {
            let (attached, link) = (attached.clone(), relink(&agent, "editor"));
            tokio::spawn(async move { attached.rebind(link).await })
        })
        .collect();
    let promotes: Vec<_> = (0..4)
        .map(|_| {
            let (attached, second) = (attached.clone(), Arc::clone(&second));
            tokio::spawn(async move { attached.promote(&second).await })
        })
        .collect();
    let mut results = Vec::new();
    for t in rebinds {
        results.push(t.await.unwrap());
    }
    for t in promotes {
        results.push(t.await.unwrap());
    }
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one transition: {results:?}"
    );
    for refused in results.iter().filter_map(|r| r.as_ref().err()) {
        assert!(
            matches!(
                refused,
                HeapError::BadRequest { .. } | HeapError::NotReady { .. }
            ),
            "{refused:?}"
        );
    }
    // Whoever won, the handle answers: held at the second node, or attached to its holder.
    heap.put(&n("/after"), Bytes::from("x"), opts())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_demoted_node_holds_nothing_and_is_not_promoted_over() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let _heap = node.create(&space(), public()).await.unwrap();
    // An attached node over a driver, lost, which would promote over `node`.
    let (attached, holder) = super::node_kit::fake_holder("app");
    let _h = super::node_kit::open_by_hand(
        &attached,
        &holder,
        &space(),
        super::node_kit::state_body(Right::Write),
    )
    .await;
    drop(holder);
    attached.lost().await;

    let _gone = node.demote(config()).await.unwrap();
    let e = attached.promote(&node).await.unwrap_err();
    assert!(
        matches!(&e, HeapError::BadRequest { why } if why.contains("demoted")),
        "{e:?}"
    );
}

// -- Refusals before anything changes -----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demote_refuses_while_an_attached_apps_connection_is_live_and_changes_nothing() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Write)]);
    let app = bed.rig.attach("app");
    // The connection counts once it has reached the node: it opens the space.
    app.app
        .send(super::holder_tests::open(app.app.req(), &space()))
        .await;
    eventually("the dispatcher serves the link", || {
        bed.node.inner.links() == 1
    })
    .await;

    let e = bed.node.demote(config()).await.unwrap_err();
    let HeapError::NotReady { why, .. } = &e else {
        panic!("{e:?}");
    };
    assert!(why.contains("still served"), "{why}");
    assert_eq!(e.next(), NextStep::RetryLater);
    // Nothing changed: the handle is held and answers.
    bed.heap
        .put(&n("/a"), Bytes::from("x"), opts())
        .await
        .unwrap();

    // Once the connection is torn down (the dispatcher's run ended), the demotion goes.
    app.app.link.close(super::link::CloseWhy::Normal);
    eventually("the run ends", || bed.node.inner.links() == 0).await;
    let _attached = bed
        .node
        .demote(config())
        .await
        .expect("no connection is live");
}

/// A demotion refused for a served connection never shows the node as demoting: the refusal is
/// made before the claim, so no request of an app is refused for it, not even for a moment. A
/// thread watches `is_demoting` while many refused demotions run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_demote_refused_for_a_served_connection_never_shows_the_node_as_demoting() {
    let bed = Bed::new().await;
    bed.node.inner.link_begins();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watcher = {
        let (inner, stop, seen) = (
            Arc::clone(&bed.node.inner),
            Arc::clone(&stop),
            Arc::clone(&seen),
        );
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if inner.is_demoting() {
                    seen.store(true, Ordering::Release);
                }
            }
        })
    };
    for _ in 0..20_000 {
        let e = bed.node.demote(config()).await.unwrap_err();
        assert!(matches!(e, HeapError::NotReady { .. }), "{e:?}");
    }
    stop.store(true, Ordering::Release);
    watcher.join().unwrap();
    assert!(
        !seen.load(Ordering::Acquire),
        "a refused demotion showed the node as demoting"
    );
    assert!(!bed.node.inner.is_demoting());
    bed.node.inner.link_ends();
    let _attached = bed
        .node
        .demote(config())
        .await
        .expect("no connection is live");
}

/// R23: a handover that panics inside leaves the demotion failed for good, and says so with its
/// own variant, not "under way" for ever and not a stopped node's `Local`: the node is half
/// handed over, can never be served again, and every later call on it that would serve it is
/// refused with the same variant (close the holding and reopen).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_that_panics_leaves_the_demotion_failed_for_good_and_says_so() {
    let bed = Bed::new().await;
    bed.node
        .inner
        .fail_handover
        .store(true, std::sync::atomic::Ordering::Release);
    for attempt in 0..2 {
        let e = bed.node.demote(config()).await.unwrap_err();
        assert!(
            matches!(e, HeapError::HalfHandedOver { .. }),
            "attempt {attempt}: {e:?}"
        );
        assert_eq!(e.next(), NextStep::FixLocal);
    }
    let e = bed.node.open(&space()).await.unwrap_err();
    assert!(matches!(e, HeapError::HalfHandedOver { .. }), "{e:?}");
    let other = n("/alice/32=data/other");
    let e = bed.node.create(&other, public()).await.unwrap_err();
    assert!(matches!(e, HeapError::HalfHandedOver { .. }), "{e:?}");
}

/// Review 3 and 7: a node a failed demotion left half handed over serves nothing more: it is
/// stopped (no space of it is given out), and the handles whose cells were swapped say
/// `HalfHandedOver`, not "retry" for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_handed_over_node_serves_nothing_and_its_handles_say_so() {
    let bed = Bed::new().await;
    bed.node
        .inner
        .fail_handover
        .store(true, std::sync::atomic::Ordering::Release);
    let e = bed.node.demote(config()).await.unwrap_err();
    assert!(matches!(e, HeapError::HalfHandedOver { .. }), "{e:?}");
    assert!(bed.node.inner.is_stopped(), "the node is stopped");
    assert!(bed.node.space(&space()).is_none(), "no space is served");
    assert!(bed.node.handle().space(&space()).is_none());
    let e = bed
        .heap
        .put(&n("/a"), Bytes::from("x"), opts())
        .await
        .unwrap_err();
    assert!(matches!(e, HeapError::HalfHandedOver { .. }), "{e:?}");
}

/// Review 6: an attached app that reaches a half-handed-over node is told to reattach to the
/// next holder (`RetryLater`), not the holder's own "open it from its store".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_reaching_a_half_handed_over_node_is_told_to_reattach() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Write)]);
    bed.node
        .inner
        .fail_handover
        .store(true, std::sync::atomic::Ordering::Release);
    bed.node.demote(config()).await.unwrap_err();
    let app = bed.rig.attach("app");
    app.app
        .send(super::holder_tests::open(app.app.req(), &space()))
        .await;
    let refused = loop {
        match app.app.recv().await {
            Record::Refused(r) => break r,
            _ => continue,
        }
    };
    assert_eq!(refused.next, NextStep::RetryLater, "{refused:?}");
    assert_ne!(
        refused.reason, 11,
        "not the holder's own variant: {refused:?}"
    );
    assert!(
        refused.text.as_deref().unwrap_or("").contains("reattach"),
        "{refused:?}"
    );
}

/// Review 1 and 4: a live-only `get` parked in `next()` from before `demote` is woken, follows
/// the cell to the node it is promoted over, is told `HolderChanged` once, and reads the new
/// node's emission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_only_reader_parked_across_demote_and_promote_resumes_told_holder_changed_once() {
    let mut d = duo().await;
    let heap = d.alice.clone();
    let get = GetOptions {
        kept: false,
        ..GetOptions::default()
    };
    let reader = read_until_new(heap.get(Select::Prefix(Name::root()), get).unwrap());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    d._nodes.kill_and_replace(0).await;
    let own = d._nodes.nodes[0].open(&space()).await.unwrap();
    attached
        .promote(&d._nodes.nodes[0])
        .await
        .expect("promoted");
    let emitting = tokio::spawn(async move {
        for _ in 0..40 {
            let _ = own
                .emit(&n("/new"), Bytes::from("n"), EmitOptions::latest())
                .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    assert_resumed_once(reader).await;
    emitting.abort();
}

/// Review 1: a live-only `get` parked from before `demote` is woken by the handover (it would
/// otherwise sleep for ever: its sink is in no receiver and it has no kept queue).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_only_reader_parked_across_demote_is_woken_and_told_holder_changed() {
    let d = duo().await;
    let heap = d.alice.clone();
    let get = GetOptions {
        kept: false,
        ..GetOptions::default()
    };
    let mut items = heap.get(Select::Prefix(Name::root()), get).unwrap();
    let reader = tokio::spawn(async move { items.next().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), reader)
        .await
        .expect("the parked reader is woken by the handover")
        .unwrap();
    assert_eq!(first, Some(Err(GetNotice::HolderChanged)));
}

/// Review 5: an emission the old holder queued and the reader had not read is given before
/// `HolderChanged`, and the new holder's after it, for a `get` with both parts: the boundary is
/// kept and the two values of `/e` are not merged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_with_both_parts_keeps_the_emission_boundary_across_demote_and_promote() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    let mut items = heap
        .get(Select::Prefix(Name::root()), GetOptions::default())
        .unwrap();
    items.caught_up().await;
    heap.emit(&n("/e"), Bytes::from("old"), EmitOptions::latest())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let attached = node.demote(config()).await.unwrap();
    let (second, _) = boot(&dev, cfg()).await;
    let own = second.open(&space()).await.unwrap();
    attached.promote(&second).await.expect("promoted");
    own.emit(&n("/e"), Bytes::from("new"), EmitOptions::latest())
        .await
        .unwrap();
    let mut told = Vec::new();
    while let Some(next) = next_within(&mut items, 700).await {
        match next.unwrap() {
            Ok(got) => told.push(String::from_utf8_lossy(&got.bytes).into_owned()),
            Err(GetNotice::HolderChanged) => told.push("HolderChanged".into()),
            Err(other) => told.push(format!("{other:?}")),
        }
    }
    let at = |w: &str| told.iter().position(|t| t == w);
    let (old, changed, new) = (at("old"), at("HolderChanged"), at("new"));
    assert!(
        old.is_some() && changed.is_some() && new.is_some(),
        "{told:?}"
    );
    assert!(old < changed && changed < new, "{told:?}");
    assert_eq!(
        told.iter().filter(|t| *t == "HolderChanged").count(),
        1,
        "{told:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demote_refuses_a_serving_that_cannot_move_and_changes_nothing() {
    let bed = Bed::new().await;
    // A prefix registered on the held space itself, with no handle that could carry it.
    let held = bed.node.handle().open_held(&space()).await.unwrap();
    let serving = held
        .serve(n("/direct"), |_q: Query| async { Reply::Pass })
        .await
        .unwrap();
    let e = bed.node.demote(config()).await.unwrap_err();
    let HeapError::BadRequest { why } = &e else {
        panic!("{e:?}");
    };
    assert!(why.contains("/direct"), "{why}");
    assert_eq!(e.next(), NextStep::FixRequest);
    bed.heap
        .put(&n("/a"), Bytes::from("x"), opts())
        .await
        .unwrap();
    drop(serving);
    bed.node
        .demote(config())
        .await
        .expect("nothing is left that cannot move");
}

// -- A failed part 2 ----------------------------------------------------------------------------

/// A held node with a space, a `Heap`, a kept `get` that has read its listing, and a `Serving`;
/// demoted: `Lost` between holders.
struct Between {
    dev: Dev,
    _node: Node,
    heap: Heap,
    items: Items,
    serving: crate::Serving,
    attached: AttachedNode,
}

async fn between() -> Between {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    heap.put(&n("/a"), Bytes::from("one"), opts())
        .await
        .unwrap();
    let mut items = heap.get(Select::Prefix(Name::root()), kept_only()).unwrap();
    items.caught_up().await;
    assert_eq!(items.next().await.unwrap().unwrap().path, n("/a"));
    let serving = heap
        .serve(n("/q"), |_q: Query| async { Reply::Pass })
        .await
        .unwrap();
    let attached = node.demote(config()).await.unwrap();
    Between {
        dev,
        _node: node,
        heap,
        items,
        serving,
        attached,
    }
}

impl Between {
    /// Nothing moved: the handle says so, the feed tells nothing, the serving did not end.
    async fn assert_untouched(&mut self) {
        assert_handover(
            &self
                .heap
                .put(&n("/x"), Bytes::from("x"), opts())
                .await
                .unwrap_err(),
        );
        assert!(
            next_within(&mut self.items, 300).await.is_none(),
            "the feed is quiet: it was told nothing and did not end"
        );
        assert_eq!(self.serving.ended(), None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_part_two_leaves_the_process_lost_and_a_later_rebind_succeeds() {
    let mut b = between().await;

    // A holder that answers the OPEN with a refusal that is no denial: the rebind fails.
    let (holder, link) = new_link("editor");
    let rebinding = {
        let attached = b.attached.clone();
        tokio::spawn(async move { attached.rebind(link).await })
    };
    let Record::Open(open) = holder.recv().await else {
        panic!("part 2 opens each live space on the new link");
    };
    assert_eq!(open.space, space());
    holder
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
    b.assert_untouched().await;

    // A holder whose link is dead when it is tried.
    let (dead, link) = new_link("editor");
    drop(dead);
    let e = b.attached.rebind(link).await.unwrap_err();
    assert!(matches!(e, HeapError::NotReady { .. }), "{e:?}");
    b.assert_untouched().await;

    // The next link holds: the process is attached, and the feed tells the holder changed.
    let (holder, link) = new_link("editor");
    let rebinding = {
        let attached = b.attached.clone();
        tokio::spawn(async move { attached.rebind(link).await })
    };
    let Record::Open(open) = holder.recv().await else {
        panic!("OPEN");
    };
    holder
        .send(state_record(
            &space(),
            super::node_kit::state_body(Right::Own),
        ))
        .await;
    holder
        .send(Record::SpaceIs(SpaceIs {
            req: open.req,
            space: space(),
        }))
        .await;
    rebinding.await.unwrap().expect("the next rebind succeeds");
    // The serving is registered again under the same handler, the feed reopens its watch.
    let Record::Serve(serve) = holder.recv().await else {
        panic!("SERVE of the carried prefix");
    };
    assert_eq!((serve.space, serve.prefix), (space(), n("/q")));
    let polling = tokio::spawn(async move {
        let first = b.items.next().await;
        (b.items, first)
    });
    let req = watch_req(&holder).await;
    holder.send(kept_item(req, "/a", "one", 1, true)).await;
    holder.send(kept_item(req, "/b", "two", 2, true)).await;
    holder.send(caught_up(req)).await;
    let (_items, first) = polling.await.unwrap();
    assert_eq!(first, Some(Err(GetNotice::HolderChanged)));
    drop(b.serving);
}

/// One holder answers a rebind: the `OPEN`, the state and `SPACE_IS`; then the carried `SERVE`.
async fn answer_rebind(attached: &AttachedNode) -> super::holder_kit::App {
    let (holder, link) = new_link("editor");
    let rebinding = {
        let attached = attached.clone();
        tokio::spawn(async move { attached.rebind(link).await })
    };
    let Record::Open(open) = holder.recv().await else {
        panic!("OPEN");
    };
    holder
        .send(state_record(
            &space(),
            super::node_kit::state_body(Right::Own),
        ))
        .await;
    holder
        .send(Record::SpaceIs(SpaceIs {
            req: open.req,
            space: space(),
        }))
        .await;
    rebinding.await.unwrap().expect("the rebind succeeds");
    let Record::Serve(_) = holder.recv().await else {
        panic!("SERVE of the carried prefix");
    };
    holder
}

/// Review 2: a feed that polls only after a rebind whose link was lost again (so it cannot
/// reopen, and parks) is woken by the next rebind, not left asleep because the handover's one
/// wake was spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_parked_after_a_lost_rebind_resumes_at_the_next_rebind() {
    let b = between().await;
    let Between {
        attached,
        mut items,
        serving: _serving,
        ..
    } = b;
    let first_holder = answer_rebind(&attached).await;
    drop(first_holder);
    tokio::time::timeout(Duration::from_secs(5), attached.lost())
        .await
        .expect("the first link is lost");
    // The reader polls now: the node is not live, the feed parks.
    let polling = tokio::spawn(async move {
        let first = items.next().await;
        (items, first)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let holder = answer_rebind(&attached).await;
    let req = tokio::time::timeout(Duration::from_secs(2), watch_req(&holder))
        .await
        .expect("the parked feed is woken by the second rebind and reopens its WATCH");
    holder.send(kept_item(req, "/a", "one", 1, true)).await;
    holder.send(caught_up(req)).await;
    let (_items, first) = tokio::time::timeout(Duration::from_secs(2), polling)
        .await
        .expect("the reader resumes")
        .unwrap();
    assert_eq!(first, Some(Err(GetNotice::HolderChanged)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_failed_part_two_the_process_can_be_promoted_over_a_new_node() {
    let mut b = between().await;
    // The new holder refuses.
    let (holder, link) = new_link("editor");
    let rebinding = {
        let attached = b.attached.clone();
        tokio::spawn(async move { attached.rebind(link).await })
    };
    let Record::Open(open) = holder.recv().await else {
        panic!("OPEN");
    };
    holder
        .send(Record::Refused(Refused::from_heap(
            open.req,
            &HeapError::Local {
                reason: "the holder failed locally".into(),
            },
        )))
        .await;
    assert!(rebinding.await.unwrap().is_err());
    b.assert_untouched().await;

    // This process takes the node itself: a node started on the store, cells carry both ways.
    let (second, _) = boot(&b.dev, cfg()).await;
    let own = second.open(&space()).await.unwrap();
    own.put(&n("/a"), Bytes::from("one!"), opts())
        .await
        .unwrap();
    b.attached
        .promote(&second)
        .await
        .expect("promoted over the new node");

    b.heap
        .put(&n("/c"), Bytes::from("three"), opts())
        .await
        .unwrap();
    assert!(own.kept(&n("/c")).await.unwrap().is_some());
    let told = told_until_quiet(&mut b.items, 700).await;
    assert_eq!(
        told.first(),
        Some(&Err(GetNotice::HolderChanged)),
        "{told:?}"
    );
    assert!(
        told.iter()
            .any(|t| matches!(t, Ok((p, v, false)) if p == "/a" && v == "one!")),
        "{told:?}"
    );
    assert!(
        told.iter()
            .any(|t| matches!(t, Ok((p, v, false)) if p == "/c" && v == "three")),
        "{told:?}"
    );
    assert_eq!(b.serving.ended(), None);
    assert_eq!(
        second.inner.query.table.prefixes(&space()),
        [n("/q")],
        "the serving is registered at the new node under its handler"
    );
    // A second promotion and a rebind are refused with their reasons.
    assert!(matches!(
        b.attached.promote(&second).await.unwrap_err(),
        HeapError::BadRequest { why } if why.contains("promoted already")
    ));
}

// -- What the feeds remember --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_feed_with_every_head_diffs_what_it_told_against_the_new_holders_listing() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    let told_id = heap.put(&n("/h"), Bytes::from("x"), opts()).await.unwrap();
    let mut items = heap.get(Select::Prefix(Name::root()), all_heads()).unwrap();
    items.caught_up().await;
    let first = items.next().await.unwrap().unwrap();
    assert_eq!(first.path, n("/h"));
    let attached = node.demote(config()).await.unwrap();

    // The new holder lists another head of /h, and none of what the feed told.
    let (holder, link) = new_link("editor");
    let rebinding = {
        let attached = attached.clone();
        tokio::spawn(async move { attached.rebind(link).await })
    };
    let Record::Open(open) = holder.recv().await else {
        panic!("OPEN");
    };
    holder
        .send(state_record(
            &space(),
            super::node_kit::state_body(Right::Own),
        ))
        .await;
    holder
        .send(Record::SpaceIs(SpaceIs {
            req: open.req,
            space: space(),
        }))
        .await;
    rebinding.await.unwrap().unwrap();
    let polling = tokio::spawn(async move {
        let mut told = Vec::new();
        while let Some(next) = next_within(&mut items, 500).await {
            told.push(next.unwrap());
        }
        told
    });
    let req = watch_req(&holder).await;
    holder.send(kept_item(req, "/h", "y", 99, true)).await;
    holder.send(caught_up(req)).await;
    let told = polling.await.unwrap();
    assert_eq!(
        told.first(),
        Some(&Err(GetNotice::HolderChanged)),
        "{told:?}"
    );
    assert!(
        matches!(&told[1], Ok(got) if got.path == n("/h") && &got.bytes[..] == b"y"),
        "{told:?}"
    );
    assert_eq!(
        told[2],
        Err(GetNotice::HeadsEnded {
            path: n("/h"),
            ids: vec![told_id]
        }),
        "the head the feed told and the listing does not is retired: {told:?}"
    );
    assert_eq!(told.len(), 3, "{told:?}");
    let _ = id(1);
    let _ = Heads::Winner;
}

// -- Live emissions -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_with_live_emitted_over_a_demoted_process_keeps_reading() {
    use crate::chan::ring_kit::Host;
    let mut d = duo().await;
    let heap = d.alice.clone();
    let mut items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .unwrap();
    let attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    // The live part is not ended: it goes on at the new holder, and says the holder changed.
    let told = tokio::time::timeout(Duration::from_secs(5), items.next())
        .await
        .expect("told that the source changed")
        .expect("the stream goes on");
    assert_eq!(told, Err(GetNotice::HolderChanged));

    // The agent starts with channels and a ring host; the editor is attached to it, and a
    // sibling app of the agent emits.
    let host = Host::new();
    attached.attach_ring_host(Arc::new(Arc::clone(&host)));
    d._nodes.kill_and_replace(0).await;
    d._nodes.nodes[0]
        .handle()
        .attach_ring_host(Arc::new(Arc::clone(&host)));
    let agent = Rig::over(
        d._nodes.nodes[0].handle(),
        None,
        super::holder_delegate_tests::limits(),
    );
    agent.auth.set("editor", &[(space(), Right::Own)]);
    agent.auth.set("author", &[(space(), Right::Write)]);
    attached.rebind(relink(&agent, "editor")).await.unwrap();
    let author = super::node_kit::link_node_with(&agent, "author", |c| {
        *c = AttachedConfig::new("author").welcomed(n("/alice"), d._nodes.nodes[0].name().clone());
    });
    author.node.attach_ring_host(Arc::new(Arc::clone(&host)));
    let author_heap = author.node.open(&space()).await.unwrap();
    let emitting = tokio::spawn(async move {
        for i in 0..200u32 {
            let _ = author_heap
                .emit(
                    &n("/e"),
                    Bytes::from(format!("m{i}")),
                    EmitOptions::latest(),
                )
                .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let got = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(got) = items.next().await.unwrap() {
                return got;
            }
        }
    })
    .await
    .expect("the demoted process's get reads the author's emission at the new holder");
    assert_eq!(got.path, n("/e"));
    emitting.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_over_a_node_demoted_and_then_promoted_before_it_is_polled_is_told_the_holder_changed_and_goes_on_at_the_new_node()
 {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    let mut items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .unwrap();
    // Demoted, and the process takes a new node over at once: `items` sees the cell at the new
    // node, though it followed the old one when it was last polled.
    let attached = node.demote(config()).await.unwrap();
    let (second, _) = boot(&dev, cfg()).await;
    let second = Arc::new(second);
    let own = second.open(&space()).await.unwrap();
    attached.promote(&second).await.expect("promoted");
    let told = tokio::time::timeout(Duration::from_secs(5), items.next())
        .await
        .expect("told that the source changed")
        .expect("the stream goes on");
    assert_eq!(told, Err(GetNotice::HolderChanged));
    own.emit(&n("/e"), Bytes::from("hello"), EmitOptions::latest())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), items.next())
        .await
        .expect("the new node's emission is read")
        .expect("the stream goes on")
        .expect("an item");
    assert_eq!(got.bytes, Bytes::from("hello"));
}

// -- Own channels, the query of a `get`, a refused serving, a stranger ---------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn part_one_ends_the_nodes_own_channel() {
    let d = duo().await;
    // Bob listens to alice's emissions; alice's slot-0 channel is made when he asks.
    let bob = d
        .bob
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .unwrap();
    // Bob asks alice for a session: she opens her slot-0 channel to answer.
    d._nodes.nodes[1]
        .ask_channel_in(
            &space(),
            d._nodes.nodes[0].name(),
            crate::chan::wire::ChannelMode::Latest,
        )
        .await
        .expect("alice is a writer");
    // The session is made; alice sends a message on it (best effort: nothing asserted of it).
    let _ = d
        .alice
        .emit(&n("/e"), Bytes::from("x"), EmitOptions::latest())
        .await;
    assert!(
        !d._nodes.nodes[0].inner.chan.channels.spaces().is_empty(),
        "alice has a channel of her own"
    );

    let _attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    assert!(
        d._nodes.nodes[0].inner.chan.channels.spaces().is_empty(),
        "the channels the node sent on ended with it"
    );
    drop(bob);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_of_a_get_that_ran_here_ends_with_the_handed_over_words() {
    let d = duo().await;
    // Bob serves and never answers in time: the query is in flight at the demotion.
    let _serving = d
        .bob
        .serve(n("/q"), |_q: Query| async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Reply::Pass
        })
        .await
        .unwrap();
    let mut asking = d
        .alice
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
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _attached = d._nodes.nodes[0].demote(config()).await.unwrap();
    let mut notices = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(10), asking.next()).await {
            Ok(Some(Err(done @ GetNotice::AnswersDone { .. }))) => {
                notices.push(done);
                break;
            }
            Ok(Some(Err(other))) => notices.push(other),
            Ok(Some(Ok(_))) => {}
            other => panic!("the query is ended, not left hanging: {other:?} after {notices:?}"),
        }
    }
    let failed = notices
        .iter()
        .find_map(|n| match n {
            GetNotice::QueryFailed { why, .. } => Some(why.to_string()),
            _ => None,
        })
        .expect("the query failed, with words");
    assert!(failed.contains("handed the node over"), "{failed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carried_serving_the_new_holder_refuses_ends_with_the_exact_error() {
    let b = between().await;
    let (holder, link) = new_link("editor");
    let rebinding = {
        let attached = b.attached.clone();
        tokio::spawn(async move { attached.rebind(link).await })
    };
    let Record::Open(open) = holder.recv().await else {
        panic!("OPEN");
    };
    holder
        .send(state_record(
            &space(),
            super::node_kit::state_body(Right::Own),
        ))
        .await;
    holder
        .send(Record::SpaceIs(SpaceIs {
            req: open.req,
            space: space(),
        }))
        .await;
    rebinding.await.unwrap().unwrap();
    let Record::Serve(serve) = holder.recv().await else {
        panic!("SERVE of the carried prefix");
    };
    assert_eq!(
        b.serving.ended(),
        None,
        "registered until the holder says no"
    );
    let refusal = ServeError::Overlap { existing: n("/q") };
    holder
        .send(Record::Refused(Refused::from_serve(serve.req, &refusal)))
        .await;
    eventually("the refusal reaches the serving", || {
        b.serving.ended().is_some()
    })
    .await;
    assert_eq!(b.serving.ended(), Some(refusal));

    // The carried space is open at this holder now: the last handle gone, it says RELEASE.
    let Between {
        heap,
        items,
        serving,
        attached,
        ..
    } = b;
    drop((heap, items, serving));
    let mut released = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(5), holder.recv()).await {
            Ok(Record::Release(r)) if r.space == space() => {
                released = true;
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert!(
        released,
        "a space open at the holder is released when its last handle goes"
    );
    drop(attached);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_record_a_connection_can_send_demotes_the_node() {
    // The dispatcher serves apps with a `NodeHandle`, which has no `demote` (only the `Node`
    // the program started has): the invariant is also held on the wire. A record only a holder
    // sends (HOLDER_LEAVING and the rest the judgement refuses) counts as malformed, and a run of
    // `malformed_in_a_row` of them breaks the link; BYE ends it. None of them changes the node's
    // state.
    let bed = Bed::new().await;
    bed.rig.auth.set("stranger", &[(space(), Right::Own)]);
    let run = DispatcherLimits::default().malformed_in_a_row;
    for (record, times) in [(Record::HolderLeaving, run), (Record::Bye, 1)] {
        let mut app = bed.rig.attach("stranger");
        app.app
            .send(super::holder_tests::open(app.app.req(), &space()))
            .await;
        for _ in 0..times {
            app.app.send(record.clone()).await;
        }
        app.lost().await;
        assert_eq!(
            bed.node
                .inner
                .demotion
                .load(std::sync::atomic::Ordering::Acquire),
            0,
            "the node is not demoted"
        );
        assert!(!bed.node.inner.is_stopped(), "the node still runs");
    }
    bed.heap
        .put(&n("/a"), Bytes::from("x"), opts())
        .await
        .expect("the held handle still answers");
}

/// A connection that was not counted when the demotion checked (it had not reached the node)
/// reaches it while part 1 is under way: a delegated open is refused, and no channel is there
/// when the node closes or signs for it after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegated_open_after_part_one_began_is_refused_and_no_channel_survives() {
    use super::holder_delegate_tests::{limits, ringed};
    use super::holder_tests::refused;
    use crate::chan::wire::ChannelMode;

    let t = ringed(limits()).await;
    t.bed.rig.auth.set("late", &[(space(), Right::Write)]);
    // A call in flight holds part 1 in its drain for up to 2 s.
    let hold = t.bed.heap.cell().backend_now();
    let node = Arc::clone(&t.bed.node);
    let demotion = tokio::spawn(async move { node.demote(config()).await });
    eventually("part 1 has begun", || t.bed.node.inner.is_demoting()).await;

    let late = t.bed.rig.attach("late");
    let (answer, _ring) = t.open(&late.app, "/ring/late", ChannelMode::Latest).await;
    let r = refused(answer);
    assert!(
        matches!(r.next, NextStep::RetryLater | NextStep::FixRequest),
        "{r:?}"
    );
    assert_eq!(
        t.bed.rig.dispatcher.delegate().unwrap().live_count(),
        0,
        "no channel was made"
    );
    assert!(
        t.bed.node.inner.chan.channels.spaces().is_empty(),
        "nor is there one in the node's table"
    );
    drop(hold);
    demotion.await.unwrap().expect("the demotion finishes");
}

/// The table refuses every channel from the moment part 1 stops making them, and keeps the
/// ones there are for `close_all` to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_table_that_stopped_making_channels_refuses_each_and_keeps_the_rest_for_close_all() {
    use crate::chan::channels::{Asker, Cap, Channels};
    use crate::chan::wire::ChannelMode;

    // A bare table: a node's own tasks would rejudge a space this one never made.
    let channels = Channels::default();
    let (device, person, key) = (n("/bob/phone"), n("/bob"), n("/bob/phone/KEY/1"));
    let asker = |slot| Asker {
        device: &device,
        person: &person,
        key: &key,
        wanted: 3600,
        new: false,
        stream: true,
        slot,
    };
    let now = crate::rt::Instant::now();
    channels
        .admit(
            &space(),
            ChannelMode::Latest,
            &asker(None),
            None,
            (0, 0),
            now,
        )
        .expect("slot 0 is made before");
    channels.stop_making();
    let after = channels.admit(
        &space(),
        ChannelMode::Reliable,
        &asker(None),
        None,
        (0, 0),
        now,
    );
    assert!(
        matches!(after, Err(Cap::Closed)),
        "a new channel is refused"
    );
    assert!(!channels.spaces().is_empty(), "the one there is stays");
    assert_eq!(channels.close_all().len(), 1, "and close_all ends it");
}

/// Dropping the future of `demote` after the cells were swapped does not leave the node at
/// "under way" for good with the attached node lost: the handover finishes on its own, and the
/// next `demote` returns the attached node, whose `rebind` works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_demote_future_dropped_in_the_drain_still_finishes_and_hands_back_the_attached_node() {
    let mut d = duo().await;
    let heap = d.alice.clone();
    let hold = heap.cell().backend_now();
    {
        let demotion = d._nodes.nodes[0].demote(config());
        tokio::pin!(demotion);
        tokio::select! {
            _ = &mut demotion => panic!("the demotion waits for the call in flight"),
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
        // The future is dropped here, in the drain.
    }
    assert!(d._nodes.nodes[0].inner.is_demoting());
    drop(hold);
    eventually("the handover finished without its caller", || {
        d._nodes.nodes[0]
            .inner
            .demotion
            .load(std::sync::atomic::Ordering::Acquire)
            == 2
    })
    .await;
    assert_handover(
        &heap
            .put(&n("/x"), Bytes::from("x"), opts())
            .await
            .unwrap_err(),
    );
    let attached = d._nodes.nodes[0]
        .demote(config())
        .await
        .expect("the attached node the finished handover kept");
    let again = d._nodes.nodes[0].demote(config()).await.unwrap_err();
    assert!(
        matches!(&again, HeapError::BadRequest { why } if why.contains("demoted already")),
        "it is handed back once: {again:?}"
    );
    let agent = the_agent_starts(&mut d).await;
    attached
        .rebind(relink(&agent, "editor"))
        .await
        .expect("part 2 on the node that was kept");
}
