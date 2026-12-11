//! The attached `Heap` over the loopback link (`SHAPES-ATTACH.md` §4, A3): the calls that cross, the
//! state mirror, the end of a handle, the loss of the link and the one-second rule. Each case that
//! needs a holder's own words runs against a real dispatcher over a real node; each case that
//! needs a holder that misbehaves (silent, gone) runs against a driver the test speaks through.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::auth::Right;
use super::error_map_tests::{heap_errors, proof_errors, serve_errors};
use super::holder_kit::{App, Bed, eventually};
use super::holder_tests::refused;
use super::link::{LostWhy, Peer};
use super::node_kit::{duo, fake_holder, fake_holder_as, link_node, open_by_hand, state_body};
use super::reattach_tests::kept_only;
use super::wire::{self, Record, Refused};
use crate::Alert;
use crate::chan::items::Items;
use crate::chan::verbs::{GetNotice, GetOptions, Got, Kind, Live, Select, StateNotices};
use crate::error::{HeapError, NextStep};
use crate::node::tests::space;
use crate::query::{Ask, ProofError, Query, QueryPath, Reply, ServeError};
use crate::space::{MembersChange, PutOptions};
use crate::test_kit::n;

const UNKNOWN_OUTCOME: &str = "the holder went away before answering; the write may or may not \
    have been applied: read it with `kept` before writing again";

fn put_options() -> PutOptions {
    PutOptions::default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_then_kept_then_members_after_change_is_read_your_write() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Own)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked
        .node
        .open(&space())
        .await
        .expect("the grant names it");
    assert_eq!(heap.name(), &space());

    let id = heap
        .put(&n("/a"), Bytes::from_static(b"one"), put_options())
        .await
        .unwrap();
    let item = heap
        .kept(&n("/a"))
        .await
        .unwrap()
        .expect("a put is read at once");
    assert_eq!((item.bytes.as_ref(), &item.id), (&b"one"[..], &id));
    assert_eq!(
        bed.heap.kept(&n("/a")).await.unwrap().unwrap().id,
        id,
        "the holder's own space holds it"
    );

    assert!(!heap.members().writers.contains(&n("/bob")));
    heap.change(MembersChange {
        add_writers: vec![n("/bob")],
        ..MembersChange::default()
    })
    .await
    .unwrap();
    assert!(
        heap.members().writers.contains(&n("/bob")),
        "the holder pushes the state before it answers the change, so members() shows it at once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_ready_epoch_and_the_rest_answer_from_the_mirror_and_follow_the_holder() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();

    // What the holder's own space says is what the mirror says.
    let held = &bed.heap;
    assert_eq!(heap.members(), held.members());
    assert_eq!(heap.members_known(), held.members_known());
    assert_eq!(heap.ready(), held.ready());
    assert_eq!(heap.epoch(), held.epoch());
    assert_eq!(heap.holds_epoch_key(), held.holds_epoch_key());
    assert_eq!(heap.owner_device(), held.owner_device());
    assert_eq!(heap.started_unclean(), held.started_unclean());
    assert_eq!(heap.rolled_back(), held.rolled_back());
    assert_eq!(heap.rollbacks(), held.rollbacks());
    assert_eq!(heap.name(), held.name());

    // A change at the holder reaches the mirror without the app asking.
    held.change(MembersChange {
        add_writers: vec![n("/carol")],
        ..MembersChange::default()
    })
    .await
    .unwrap();
    eventually("the mirror follows the holder", || {
        heap.members().writers.contains(&n("/carol"))
    })
    .await;
    assert_eq!(heap.members(), held.members());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_last_handle_sends_release_and_the_state_push_stops() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();
    let other = heap.clone();
    assert_eq!(bed.rig.dispatcher.stats().interests, 1);

    drop(heap);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        bed.rig.dispatcher.stats().interests,
        1,
        "a clone is still a handle"
    );
    assert!(linked.node.space(&space()).is_some(), "the node knows it");

    drop(other);
    eventually("RELEASE reaches the holder", || {
        bed.rig.dispatcher.stats().interests == 0
    })
    .await;
    assert!(
        linked.node.space(&space()).is_none(),
        "nothing holds it now"
    );

    let pushes = bed.rig.dispatcher.stats().state_pushes;
    bed.heap
        .change(MembersChange {
            add_writers: vec![n("/dave")],
            ..MembersChange::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        bed.rig.dispatcher.stats().state_pushes,
        pushes,
        "the holder pushes nothing for a space the app let go"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_in_flight_at_link_loss_is_answered_with_the_unknown_outcome_text() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/a"), Bytes::from_static(b"x"), put_options())
                .await
        })
    };
    // The holder reads the PUT and goes away without answering it.
    let record = holder.recv().await;
    assert!(matches!(record, super::wire::Record::Put(_)), "{record:?}");
    drop(holder);

    let err = putting.await.unwrap().unwrap_err();
    assert_eq!(
        err,
        HeapError::NotReady {
            name: space(),
            why: UNKNOWN_OUTCOME.into()
        }
    );
    assert_eq!(err.next(), NextStep::RetryLater);
    let lost = node.lost().await;
    assert_eq!(lost.why, LostWhy::PeerClosed);

    // Later calls say the holder is being reattached, and that retrying is right.
    let later = heap.kept(&n("/a")).await.unwrap_err();
    let HeapError::NotReady { why, .. } = &later else {
        panic!("not NotReady: {later:?}");
    };
    assert_eq!(why, "the holder is being reattached (retry)");
    assert_eq!(later.next(), NextStep::RetryLater);
}

/// The holder as the link says it is: the claimed name and the pid.
fn holder_peer(claimed: &str, pid: u32) -> Peer {
    Peer {
        uid: 1000,
        pid,
        claimed: claimed.to_owned(),
        flatpak: None,
    }
}

/// Hold the holder silent: a `put` that waits for no flush is not answered for a second.
async fn put_unanswered(
    heap: &crate::Heap,
    holder: &super::holder_kit::App,
    path: &str,
) -> tokio::task::JoinHandle<Result<crate::EntryId, HeapError>> {
    let putting = {
        let heap = heap.clone();
        let path = n(path);
        tokio::spawn(async move {
            heap.put(
                &path,
                Bytes::from_static(b"x"),
                PutOptions {
                    durable: Some(false),
                    pieces: false,
                },
            )
            .await
        })
    };
    let record = holder.recv().await;
    assert!(matches!(record, super::wire::Record::Put(_)), "{record:?}");
    putting
}

#[tokio::test(start_paused = true)]
async fn a_hung_holder_fails_calls_in_one_second_and_names_the_holder_by_the_links_peer() {
    let (node, holder) = fake_holder_as("app", holder_peer("notes", 4711));
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let putting = put_unanswered(&heap, &holder, "/a").await;

    tokio::time::advance(Duration::from_millis(990)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!putting.is_finished(), "not before the second");

    tokio::time::advance(Duration::from_millis(20)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(putting.is_finished(), "at the second");
    let err = putting.await.unwrap().unwrap_err();
    assert_eq!(err, hung("notes", 4711));
    assert_eq!(err.next(), NextStep::FixLocal);
    // The link was closed as silent.
    let lost = node.lost().await;
    assert_eq!(lost.why, LostWhy::Silent);
}

/// The sentence a hung holder is named in.
fn hung(name: &str, pid: u32) -> HeapError {
    HeapError::Local {
        reason: format!(
            "the holder ({name}, pid {pid}) did not answer for 1 s: close it, or restart the agent"
        ),
    }
}

#[tokio::test(start_paused = true)]
async fn calls_in_flight_at_the_silence_and_calls_after_it_all_name_the_holder() {
    let (node, holder) = fake_holder_as("app", holder_peer("notes", 4711));
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    // Three calls in flight: one that is bounded and fires the deadline, a read that is bounded
    // too, and a durable `put` whose wait has no bound of its own.
    let first = put_unanswered(&heap, &holder, "/a").await;
    let read = {
        let heap = heap.clone();
        tokio::spawn(async move { heap.kept(&n("/a")).await })
    };
    let durable = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/b"), Bytes::from_static(b"x"), put_options())
                .await
        })
    };
    for _ in 0..2 {
        holder.recv().await;
    }

    assert_eq!(first.await.unwrap().unwrap_err(), hung("notes", 4711));
    assert_eq!(read.await.unwrap().unwrap_err(), hung("notes", 4711));
    assert_eq!(durable.await.unwrap().unwrap_err(), hung("notes", 4711));
    assert_eq!(node.lost().await.why, LostWhy::Silent);

    // Calls made after the silence say the same, whatever they are: the holder is hung, so
    // "retry" would be false advice.
    let sentence = |e: HeapError| {
        assert_eq!(e.next(), NextStep::FixLocal, "{e:?}");
        e
    };
    assert_eq!(
        sentence(heap.kept(&n("/a")).await.unwrap_err()),
        hung("notes", 4711)
    );
    assert_eq!(
        sentence(
            heap.put(&n("/c"), Bytes::from_static(b"x"), put_options())
                .await
                .unwrap_err()
        ),
        hung("notes", 4711)
    );
    let get = heap.get(Select::Prefix(Name::root()), kept_only());
    assert_eq!(sentence(get.map(|_| ()).unwrap_err()), hung("notes", 4711));
    let serve = heap
        .serve(n("/world"), |_q: Query| async { Reply::Pass })
        .await;
    match serve {
        Err(ServeError::NotReady { why, .. }) => assert_eq!(
            why,
            "the holder (notes, pid 4711) did not answer for 1 s: close it, or restart the agent"
        ),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[tokio::test(start_paused = true)]
async fn a_name_the_peer_claims_cannot_reach_the_person_as_anything_but_a_bounded_plain_label() {
    let claimed = "ev\u{1b}[31mil\u{1b}]0;pwned\u{7}\nHOLDER (root, pid 1)\r\u{9b}2Jx\u{202e}y";
    let (node, holder) = fake_holder_as("app", holder_peer(claimed, 4711));
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let putting = put_unanswered(&heap, &holder, "/a").await;
    let HeapError::Local { reason } = putting.await.unwrap().unwrap_err() else {
        panic!("a hung holder is Local");
    };
    assert_eq!(
        reason,
        "the holder (evil HOLDER [root; pid 1] xy, pid 4711) did not answer for 1 s: close it, \
         or restart the agent"
    );
    assert!(!reason.chars().any(char::is_control), "{reason:?}");
}

#[test]
fn peer_label_keeps_plain_names_and_strips_escapes_controls_and_the_rest_to_a_bound() {
    let long = "x".repeat(200);
    let cut = format!("{}…", "x".repeat(63));
    let wide = "é".repeat(100);
    let wide_cut = format!("{}…", "é".repeat(63));
    let exact = "y".repeat(64);
    let over = "y".repeat(65);
    let over_cut = format!("{}…", "y".repeat(63));
    let flood = format!("{}name", "\u{1b}[1m".repeat(4096));
    let cases: [(&str, &str); 17] = [
        ("notes", "notes"),
        ("my notes v2", "my notes v2"),
        ("", "unnamed"),
        ("   ", "unnamed"),
        ("\u{1b}[0m", "unnamed"),
        ("a\tb\nc\r\nd", "a b c d"),
        ("a\u{0}b\u{7}c\u{7f}d", "abcd"),
        ("ok\u{1b}]0;title", "ok"),
        ("ok\u{1b}", "ok"),
        ("a\u{1b}]0;t\u{1b}\\b", "ab"),
        ("a\u{1b}(Bb", "ab"),
        ("a\u{9b}31mb\u{9d}x\u{9c}c", "abc"),
        ("a\u{202e}b\u{200b}c\u{feff}d", "abcd"),
        ("x (root, pid 1)", "x [root; pid 1]"),
        (&long, &cut),
        (&wide, &wide_cut),
        (&exact, &exact),
    ];
    for (claimed, want) in cases {
        assert_eq!(super::node::peer_label(claimed), want, "{claimed:?}");
    }
    assert_eq!(super::node::peer_label(&over), over_cut);
    // A flood of escapes before the name costs bounded work and never reaches the person.
    let label = super::node::peer_label(&flood);
    assert!(label.chars().count() <= 64, "{label:?}");
    assert!(!label.chars().any(char::is_control), "{label:?}");
}

// -- Errors ------------------------------------------------------------------------------------

/// The variants of the error types a call returns, under exhaustive matches (as ndf's
/// `From<HeapError>` is): a variant added to one fails to compile here, so it is decided.
fn heap_kind(e: &HeapError) -> &'static str {
    match e {
        HeapError::Unavailable { .. } => "Unavailable",
        HeapError::NotReady { .. } => "NotReady",
        HeapError::BadName { .. } => "BadName",
        HeapError::TooLarge { .. } => "TooLarge",
        HeapError::NotAllowed { .. } => "NotAllowed",
        HeapError::Sealed { .. } => "Sealed",
        HeapError::NotOwner { .. } => "NotOwner",
        HeapError::Refused { .. } => "Refused",
        HeapError::BadRequest { .. } => "BadRequest",
        HeapError::Local { .. } => "Local",
        HeapError::HalfHandedOver { .. } => "HalfHandedOver",
        HeapError::Introduction { .. } => "Introduction",
    }
}

fn serve_kind(e: &ServeError) -> &'static str {
    match e {
        ServeError::NotWriter { .. } => "NotWriter",
        ServeError::NotReady { .. } => "NotReady",
        ServeError::Overlap { .. } => "Overlap",
        ServeError::TooMany { .. } => "TooMany",
        ServeError::BadPrefix { .. } => "BadPrefix",
    }
}

fn proof_kind(e: &ProofError) -> &'static str {
    match e {
        ProofError::Malformed { .. } => "Malformed",
        ProofError::OtherSpace { .. } => "OtherSpace",
        ProofError::NoRecord => "NoRecord",
        ProofError::Question { .. } => "Question",
        ProofError::AskerNotListed { .. } => "AskerNotListed",
        ProofError::Unrelated { .. } => "Unrelated",
        ProofError::Answer { .. } => "Answer",
        ProofError::ServerNotWriter { .. } => "ServerNotWriter",
        ProofError::NotJudged { .. } => "NotJudged",
    }
}

/// The holder reads the next request and refuses it as `refused` makes it.
async fn refuse_next(holder: &App, refused: impl FnOnce(u64) -> Refused) {
    let record = holder.recv().await;
    let req = record.req().expect("a request names its id");
    holder.send(Record::Refused(refused(req))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_of_every_variant_reaches_the_attached_caller_as_the_same_variant() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Own)).await;

    // The calls that return a HeapError: a read, a write and a change.
    let mut kinds = BTreeSet::new();
    for e in heap_errors() {
        for call in 0..3 {
            let heap = heap.clone();
            let calling = tokio::spawn(async move {
                match call {
                    0 => heap.kept(&n("/a")).await.map(|_| ()),
                    1 => heap
                        .put(&n("/a"), Bytes::from_static(b"x"), put_options())
                        .await
                        .map(|_| ()),
                    _ => heap.change(MembersChange::default()).await.map(|_| ()),
                }
            });
            refuse_next(&holder, |req| Refused::from_heap(req, &e)).await;
            let got = calling.await.unwrap().unwrap_err();
            assert_eq!(got, e, "call {call}");
            kinds.insert(heap_kind(&got));
        }
    }
    assert_eq!(kinds.len(), 12, "every variant of HeapError was seen");

    // `serve`: a ServeError.
    let mut kinds = BTreeSet::new();
    for (at, e) in serve_errors().into_iter().enumerate() {
        let serving = {
            let heap = heap.clone();
            let prefix = n(&format!("/p{at}"));
            tokio::spawn(async move { heap.serve(prefix, |_q: Query| async { Reply::Pass }).await })
        };
        refuse_next(&holder, |req| Refused::from_serve(req, &e)).await;
        let got = serving.await.unwrap().unwrap_err();
        assert_eq!(got, e);
        kinds.insert(serve_kind(&got));
    }
    assert_eq!(kinds.len(), 5, "every variant of ServeError was seen");

    // `verify_answer_proof`: a ProofError.
    let mut kinds = BTreeSet::new();
    for e in proof_errors() {
        let verifying = {
            let heap = heap.clone();
            tokio::spawn(async move { heap.verify_answer_proof(b"a proof").await })
        };
        refuse_next(&holder, |req| Refused::from_proof(req, &e)).await;
        let got = verifying.await.unwrap().unwrap_err();
        assert_eq!(got, e);
        kinds.insert(proof_kind(&got));
    }
    assert_eq!(kinds.len(), 9, "every variant of ProofError was seen");
}

// -- Blobs, bounds and unknown records ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_over_112_kib_goes_as_a_blob_and_one_over_64_mib_is_refused_before_anything_is_sent()
 {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Write)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();
    let big = Bytes::from(vec![7u8; 300 * 1024]);
    let id = heap
        .put(&n("/big"), big.clone(), put_options())
        .await
        .unwrap();
    let item = heap.kept(&n("/big")).await.unwrap().expect("the value");
    assert_eq!(item.id, id);
    assert_eq!(item.bytes, big, "a blob in, a blob out");

    // Over 64 MiB: TooLarge in the app, with nothing on the link.
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let huge = Bytes::from(vec![0u8; 64 * 1024 * 1024 + 1]);
    let err = heap
        .put(&n("/huge"), huge, put_options())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        HeapError::TooLarge {
            name: n("/huge"),
            limit: 64 * 1024 * 1024
        }
    );
    assert!(holder.pending().await.is_empty(), "nothing was sent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_for_an_id_the_table_does_not_hold_is_dropped_and_calls_go_on() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    holder
        .send(Record::Done(wire::Done {
            req: 9_999,
            entry: None,
            open: None,
        }))
        .await;
    let calling = {
        let heap = heap.clone();
        tokio::spawn(async move { heap.kept(&n("/a")).await })
    };
    let Record::Kept(k) = holder.recv().await else {
        panic!("KEPT");
    };
    holder
        .send(Record::KeptIs(wire::KeptIs {
            req: k.req,
            items: vec![],
            more: false,
        }))
        .await;
    assert_eq!(calling.await.unwrap().unwrap(), None);
    assert_eq!(node.shared().dropped_records(), 1);
    assert_eq!(node.shared().requests(), 0, "nothing waits in the table");
}

// -- The grant ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_get_over_a_read_only_grant_reads_and_a_put_is_refused_with_the_holders_words()
{
    let bed = Bed::new().await;
    bed.heap
        .put(&n("/a"), Bytes::from_static(b"one"), put_options())
        .await
        .unwrap();
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();

    // It reads.
    let mut items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                live: Live::Off,
                ..GetOptions::default()
            },
        )
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(20), items.next())
        .await
        .expect("in time")
        .expect("an item")
        .expect("not a notice");
    assert_eq!((got.path, got.bytes.as_ref()), (n("/a"), &b"one"[..]));

    // A put is refused here, and the holder says the same to a raw PUT of the same app.
    let err = heap
        .put(&n("/b"), Bytes::from_static(b"two"), put_options())
        .await
        .unwrap_err();
    let HeapError::NotAllowed { why, .. } = &err else {
        panic!("not NotAllowed: {err:?}");
    };
    assert!(why.contains("may only read"), "{why}");
    let raw = bed.rig.attach("app");
    let req = raw.app.req();
    let theirs = refused(
        raw.app
            .call(super::holder_tests::put(req, &space(), "/b", b"two"))
            .await,
    );
    assert_eq!(
        theirs.failure().text(),
        err.to_string(),
        "the holder's words, to the letter"
    );
    assert_eq!(
        bed.heap.kept(&n("/b")).await.unwrap(),
        None,
        "nothing was written"
    );

    // And the app does not even ask: with the mirror's right at read, nothing crosses the link.
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Read)).await;
    let err = heap
        .put(&n("/b"), Bytes::from_static(b"two"), put_options())
        .await
        .unwrap_err();
    assert!(matches!(err, HeapError::NotAllowed { .. }), "{err:?}");
    assert!(holder.pending().await.is_empty(), "no PUT was sent");
}

// -- Applied -----------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applied_is_true_for_a_put_returned_and_false_for_an_unknown_id() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Write)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();

    let mine = heap
        .put(&n("/a"), Bytes::from_static(b"one"), put_options())
        .await
        .unwrap();
    assert!(heap.applied(&mine), "an entry this handle's put returned");

    // An entry applied at the holder that this handle never heard of.
    let theirs = bed
        .heap
        .put(&n("/b"), Bytes::from_static(b"two"), put_options())
        .await
        .unwrap();
    assert!(bed.heap.applied(&theirs));
    assert!(
        !heap.applied(&theirs),
        "false for an entry it has not been told of: the documented limit"
    );
    // It is told when the handle reads it.
    heap.kept(&n("/b")).await.unwrap().expect("a value");
    assert!(heap.applied(&theirs));
}

#[test]
fn applied_keeps_the_latest_ids_and_forgets_the_oldest() {
    let id = |seq: u64| crate::EntryId {
        device: n("/d"),
        seq,
        digest: [seq as u8; 32],
    };
    let applied = super::mirror::Applied::with_max(3);
    for seq in 1..=5 {
        applied.note(&id(seq));
    }
    assert!(!applied.contains(&id(1)) && !applied.contains(&id(2)));
    assert!(applied.contains(&id(3)) && applied.contains(&id(4)) && applied.contains(&id(5)));
    assert_eq!(super::mirror::APPLIED_MAX, 8_192);
}

// -- serve -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_awaits_the_holders_answer_and_returns_its_refusal() {
    let bed = Bed::new().await;
    for app in ["a", "b", "c"] {
        bed.rig.auth.set(app, &[(space(), Right::Write)]);
    }
    bed.rig.auth.set("r", &[(space(), Right::Read)]);
    let (a, b, c, r) = (
        link_node(&bed.rig, "a"),
        link_node(&bed.rig, "b"),
        link_node(&bed.rig, "c"),
        link_node(&bed.rig, "r"),
    );
    let (ha, hb, hc, hr) = (
        a.node.open(&space()).await.unwrap(),
        b.node.open(&space()).await.unwrap(),
        c.node.open(&space()).await.unwrap(),
        r.node.open(&space()).await.unwrap(),
    );
    let handler = |_q: Query| async { Reply::Pass };

    let first = ha.serve(n("/game"), handler).await.expect("registered");
    assert_eq!(first.prefix(), &n("/game"));

    // Another app's prefix: the holder's `Overlap`.
    let err = hb.serve(n("/game"), handler).await.unwrap_err();
    assert_eq!(
        err,
        ServeError::Overlap {
            existing: n("/game")
        }
    );

    // The holder's per-connection limit: `TooMany`.
    let mut held = Vec::new();
    for i in 0..16 {
        held.push(hc.serve(n(&format!("/p{i}")), handler).await.expect("room"));
    }
    let err = hc.serve(n("/p16"), handler).await.unwrap_err();
    assert_eq!(err, ServeError::TooMany { max: 16 });

    // A read-only grant: `NotWriter`, with the holder's words, and nothing sent.
    let err = hr.serve(n("/x"), handler).await.unwrap_err();
    assert!(matches!(err, ServeError::NotWriter { .. }), "{err:?}");
    let raw = bed.rig.attach("r");
    let req = raw.app.req();
    let theirs = refused(
        raw.app
            .call(super::holder_tests::serve(req, &space(), "/x"))
            .await,
    );
    assert_eq!(theirs.failure().text(), err.to_string());

    // Dropping a Serving frees its prefix at the holder.
    drop(first);
    let mut freed = false;
    for _ in 0..200 {
        if hb.serve(n("/game"), handler).await.is_ok() {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(freed, "UNSERVE reached the holder");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_runs_the_attached_handler_and_its_reply_reaches_the_asker() {
    let d = duo().await;
    d.holder.auth.set("server", &[(space(), Right::Write)]);
    let linked = link_node(&d.holder, "server");
    let heap = linked.node.open(&space()).await.unwrap();
    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let _serving = heap
        .serve(n("/game"), move |q: Query| {
            log.lock()
                .push((q.path.clone(), q.bytes.clone(), q.asker.clone()));
            async move {
                match q.bytes.as_ref() {
                    b"pass" => Reply::Pass,
                    b"refuse" => Reply::refuse(7, "not today"),
                    b"huge" => Reply::Answer(Bytes::from(vec![1u8; 65_537])),
                    other => Reply::Answer(Bytes::from(format!(
                        "echo:{}",
                        String::from_utf8_lossy(other)
                    ))),
                }
            }
        })
        .await
        .expect("registered");

    let ask = |path: &str, query: &str, deadline: Duration| {
        d.bob
            .get(
                Select::Path(n(path)),
                GetOptions {
                    kept: false,
                    live: Live::Off,
                    ask: Some(Ask {
                        via: QueryPath::Signed,
                        deadline,
                        ..Ask::new(Bytes::copy_from_slice(query.as_bytes()))
                    }),
                    ..GetOptions::default()
                },
            )
            .expect("a query")
    };
    async fn words(items: &mut Items) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            let next = tokio::time::timeout(Duration::from_secs(20), items.next())
                .await
                .expect("the query ends in time");
            match next {
                Some(Ok(got)) => match &got.kind {
                    Kind::Answered(a) => match &a.refusal {
                        Some(r) => out.push(format!("refused:{}:{}", r.code, r.text)),
                        None => out.push(format!("answer:{}", String::from_utf8_lossy(&got.bytes))),
                    },
                    other => out.push(format!("{other:?}")),
                },
                Some(Err(GetNotice::AnswersDone {
                    answered,
                    refused,
                    silent,
                    ..
                })) => {
                    out.push(format!("done:{answered},{refused},{silent}"));
                }
                Some(Err(other)) => out.push(format!("{other:?}")),
                None => return out,
            }
        }
    }

    let mut items = ask("/game/x", "hi", Duration::from_secs(5));
    assert_eq!(words(&mut items).await, ["answer:echo:hi", "done:1,0,0"]);
    let mut items = ask("/game/y", "refuse", Duration::from_secs(5));
    assert_eq!(
        words(&mut items).await,
        ["refused:7:not today", "done:0,1,0"]
    );
    let mut items = ask("/game/z", "pass", Duration::from_millis(1500));
    assert_eq!(words(&mut items).await, ["done:0,0,1"], "a pass is silent");
    // An answer over 65,536 octets cannot cross: the asker counts the server silent.
    let mut items = ask("/game/w", "huge", Duration::from_millis(1500));
    assert_eq!(words(&mut items).await, ["done:0,0,1"]);

    let seen = seen.lock();
    assert_eq!(seen[0].0, n("/game/x"));
    assert_eq!(seen[0].1, Bytes::from_static(b"hi"));
    assert_eq!(
        (seen[0].2.person.clone(), seen[0].2.device.clone()),
        (n("/bob"), n("/bob/phone")),
        "the asker as the holder's space judged it"
    );
}

// -- get ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_ask_runs_at_the_holder_and_answers_arrive_as_answered_items() {
    let d = duo().await;
    let _serving = d
        .bob
        .serve(n("/world"), |q: Query| async move {
            Reply::Answer(Bytes::from(format!(
                "echo:{}",
                String::from_utf8_lossy(&q.bytes)
            )))
        })
        .await
        .expect("bob serves");
    d.holder.auth.set("asker", &[(space(), Right::Read)]);
    let linked = link_node(&d.holder, "asker");
    let heap = linked.node.open(&space()).await.unwrap();
    d.alice
        .put(&n("/world"), Bytes::from_static(b"kept"), put_options())
        .await
        .unwrap();

    // Kept values and a query in one stream: both sources are told.
    let mut items = heap
        .get(
            Select::Path(n("/world")),
            GetOptions {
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
    let (mut kept, mut answered, mut done) = (Vec::new(), Vec::new(), None);
    while done.is_none() {
        let next = tokio::time::timeout(Duration::from_secs(20), items.next())
            .await
            .expect("the stream goes on")
            .expect("it does not end");
        match next {
            Ok(got) => match &got.kind {
                Kind::Kept(_) => kept.push((got.path.to_string(), got.bytes.clone())),
                Kind::Answered(a) => {
                    assert_eq!(a.via, crate::Via::Signed);
                    answered.push((
                        got.path.to_string(),
                        got.bytes.clone(),
                        got.author.writer.clone(),
                    ));
                }
                other => panic!("{other:?}"),
            },
            Err(GetNotice::AnswersDone { answered, .. }) => done = Some(answered),
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(kept, [("/world".to_owned(), Bytes::from_static(b"kept"))]);
    assert_eq!(
        answered,
        [(
            "/world".to_owned(),
            Bytes::from_static(b"echo:hi"),
            n("/bob/phone")
        )]
    );
    assert_eq!(done, Some(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_state_get_tells_the_mirrors_changes_and_never_alerts() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();
    let opts = GetOptions {
        kept: false,
        live: Live::Off,
        state: StateNotices {
            members: true,
            alerts: true,
        },
        ..GetOptions::default()
    };
    let mut items = heap.get(Select::Prefix(Name::root()), opts).unwrap();
    async fn next(items: &mut Items) -> GetNotice {
        tokio::time::timeout(Duration::from_secs(20), items.next())
            .await
            .expect("the state feed tells in time")
            .expect("it does not end")
            .expect_err("a state feed tells notices only")
    }
    // At start: the four values now, in the order of a held state feed.
    assert_eq!(next(&mut items).await, GetNotice::Members(heap.members()));
    assert_eq!(next(&mut items).await, GetNotice::Epoch(heap.epoch()));
    assert_eq!(next(&mut items).await, GetNotice::Ready(heap.ready()));
    assert_eq!(
        next(&mut items).await,
        GetNotice::EpochKey(heap.holds_epoch_key())
    );

    // An alert at the holder is never told; a change of members is.
    bed.heap
        .held()
        .inner
        .tell(crate::log::Change::Alert(Alert::StoreFailed {
            why: "the holder's disk".into(),
        }));
    bed.heap
        .change(MembersChange {
            add_writers: vec![n("/erin")],
            ..MembersChange::default()
        })
        .await
        .unwrap();
    let GetNotice::Members(members) = next(&mut items).await else {
        panic!("a change of members is told, and no alert");
    };
    assert!(members.writers.contains(&n("/erin")));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), items.next())
            .await
            .is_err(),
        "nothing else: an attached get never tells an alert"
    );

    // Asking for alerts alone asks for nothing.
    let err = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                live: Live::Off,
                state: StateNotices::ALERTS,
                ..GetOptions::default()
            },
        )
        .unwrap_err();
    assert!(matches!(err, HeapError::BadRequest { .. }), "{err:?}");
}

/// An attached `get` is told the withdrawals the holder's register makes under its selector, as a
/// held one is (heap.md §10.3 `get` item 5): the entry a later value superseded in the stream
/// (the app was given both), and not one at a path the stream does not select.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_get_is_told_each_withdrawal_under_its_selector_a_superseded_entry_included() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();
    async fn next(items: &mut Items) -> Result<Got, GetNotice> {
        tokio::time::timeout(Duration::from_secs(20), items.next())
            .await
            .expect("the stream tells in time")
            .expect("it does not end")
    }
    let mut items = heap
        .get(
            Select::Prefix(n("/a")),
            GetOptions {
                live: Live::Off,
                ..GetOptions::default()
            },
        )
        .unwrap();
    // The holder opens the `WATCH` when it reads the record, not when `get` returns: a put
    // made before that is in the listing (as its winner alone), not told as a change. The
    // listing's end says the stream is open at the holder, so what follows is told as it comes.
    items.caught_up().await;
    let first = bed
        .heap
        .put(&n("/a"), Bytes::from("v1"), put_options())
        .await
        .unwrap();
    let second = bed
        .heap
        .put(&n("/a"), Bytes::from("v2"), put_options())
        .await
        .unwrap();
    let elsewhere = bed
        .heap
        .put(&n("/b"), Bytes::from("w"), put_options())
        .await
        .unwrap();
    for want in [&first, &second] {
        let got = next(&mut items).await.expect("a value");
        assert!(
            matches!(&got.kind, Kind::Kept(k) if k.id == *want),
            "{got:?}"
        );
    }

    for id in [&first, &elsewhere] {
        let held = bed.heap.held();
        let mut log = held.inner.log.lock();
        let fx = log.withdraw(&id.device, id.seq, crate::error::Refusal::NotMember);
        held.inner.route(&bed.node.inner, &log, fx, false);
    }
    assert_eq!(
        next(&mut items).await.expect_err("a notice"),
        GetNotice::Withdrawn {
            id: first.clone(),
            why: crate::error::Refusal::NotMember
        }
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(500), items.next())
            .await
            .is_err(),
        "the refusal of an entry at /b is not told to a stream over /a"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_consumer_overflows_reads_again_and_loses_no_kept_value() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = super::node_kit::link_node_with(&bed.rig, "app", |config| {
        config.watch_queue = 4;
    });
    let heap = linked.node.open(&space()).await.unwrap();
    for i in 0..20 {
        bed.heap
            .put(
                &n(&format!("/k{i:02}")),
                Bytes::from(format!("v{i}-0")),
                put_options(),
            )
            .await
            .unwrap();
    }
    let mut items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                live: Live::Off,
                ..GetOptions::default()
            },
        )
        .unwrap();
    // The listing is read and given (it is not bounded by the queue's count).
    items.caught_up().await;
    let mut state: BTreeMap<String, String> = BTreeMap::new();
    fn take(state: &mut BTreeMap<String, String>, got: Got) {
        let path = got.path.to_string();
        let value = String::from_utf8_lossy(&got.bytes).into_owned();
        match &got.kind {
            Kind::Kept(k) if k.removed => {
                state.remove(&path);
            }
            Kind::Kept(_) => {
                state.insert(path, value);
            }
            other => panic!("{other:?}"),
        }
    }
    for _ in 0..20 {
        let got = items.next().await.expect("an item").expect("not a notice");
        take(&mut state, got);
    }
    assert_eq!(state.len(), 20);

    // The reader is slow: 12 changes pass the queue of 4, one path is removed, one is new.
    for round in 1..=3 {
        for i in 0..4 {
            bed.heap
                .put(
                    &n(&format!("/k{i:02}")),
                    Bytes::from(format!("v{i}-{round}")),
                    put_options(),
                )
                .await
                .unwrap();
        }
    }
    bed.heap
        .put(&n("/k10"), Bytes::new(), put_options())
        .await
        .unwrap();
    bed.heap
        .put(&n("/new"), Bytes::from_static(b"fresh"), put_options())
        .await
        .unwrap();
    // Let the reader task meet them all.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Everything it owes arrives: no notice, no loss, the latest value of each path.
    loop {
        match tokio::time::timeout(Duration::from_millis(1500), items.next()).await {
            Ok(Some(Ok(got))) => take(&mut state, got),
            Ok(Some(Err(notice))) => panic!("a slow reader is told nothing: {notice:?}"),
            Ok(None) => panic!("the stream does not end"),
            Err(_) => break,
        }
    }
    let mut want: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..20 {
        let path = format!("/k{i:02}");
        if let Some(item) = bed.heap.kept(&n(&path)).await.unwrap() {
            want.insert(path, String::from_utf8_lossy(&item.bytes).into_owned());
        }
    }
    let item = bed.heap.kept(&n("/new")).await.unwrap().expect("new");
    want.insert(
        "/new".into(),
        String::from_utf8_lossy(&item.bytes).into_owned(),
    );
    assert_eq!(state, want, "the reader holds what the holder holds");
    assert!(
        !state.contains_key("/k10"),
        "a removal the queue dropped is told"
    );
    assert_eq!(state["/k00"], "v0-3");
    assert!(
        linked.node.shared().rewatches() >= 1,
        "it read again by reopening the WATCH"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reopened_feed_says_holder_changed_first_repeats_nothing_and_removes_what_is_gone() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Read)]);
    let linked = link_node(&bed.rig, "app");
    let heap = linked.node.open(&space()).await.unwrap();
    for (path, value) in [("/a", "one"), ("/b", "two"), ("/c", "three")] {
        bed.heap
            .put(&n(path), Bytes::from(value), put_options())
            .await
            .unwrap();
    }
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
    for _ in 0..3 {
        items.next().await.expect("an item").expect("not a notice");
    }

    // The holder changes while nobody reads: /b is removed, /c changes, /d appears.
    bed.heap
        .put(&n("/b"), Bytes::new(), put_options())
        .await
        .unwrap();
    bed.heap
        .put(&n("/c"), Bytes::from("three!"), put_options())
        .await
        .unwrap();
    bed.heap
        .put(&n("/d"), Bytes::from("four"), put_options())
        .await
        .unwrap();
    // The kept feeds are reopened as for a new holder.
    linked.node.shared().reopen_kept_feeds(true);

    let mut told = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(1500), items.next()).await {
            Ok(Some(next)) => told.push(next.map(|got| {
                (
                    got.path.to_string(),
                    String::from_utf8_lossy(&got.bytes).into_owned(),
                    matches!(&got.kind, Kind::Kept(k) if k.removed),
                )
            })),
            Ok(None) => panic!("the stream does not end"),
            Err(_) => break,
        }
    }
    assert_eq!(
        told.first(),
        Some(&Err(GetNotice::HolderChanged)),
        "{told:?}"
    );
    let items_told: Vec<_> = told
        .iter()
        .filter_map(|t| t.as_ref().ok())
        .cloned()
        .collect();
    // /a was given and is unchanged: not given again. /b is a removal, /c and /d are news.
    assert!(
        !items_told.iter().any(|(p, ..)| p == "/a"),
        "{items_told:?}"
    );
    assert!(
        items_told.contains(&("/b".into(), String::new(), true)),
        "{items_told:?}"
    );
    assert!(
        items_told.contains(&("/c".into(), "three!".into(), false)),
        "{items_told:?}"
    );
    assert!(
        items_told.contains(&("/d".into(), "four".into(), false)),
        "{items_told:?}"
    );
    assert_eq!(items_told.len(), 3, "{items_told:?}");
}

/// A ring's owner is another program of the user's, and its reason for declining an attach is its
/// own text, which reaches the app's logs and errors: the words of a `RingRefused` carry no escape
/// or control character, whoever made them.
#[test]
fn a_ring_owners_declining_words_reach_a_person_clean() {
    use crate::chan::carrier::RingRefused;
    let hostile = "no\u{1b}[31m thanks\u{1b}]0;x\u{7}\u{202e}!\r\nuser denied";
    for refused in [
        RingRefused::Declined(hostile.into()),
        RingRefused::Unavailable(hostile.into()),
    ] {
        let words = refused.to_string();
        assert!(!words.chars().any(char::is_control), "{words:?}");
        assert!(!words.contains('\u{202e}'), "{words:?}");
        assert!(words.contains("no thanks!"), "{words:?}");
    }
    // What to do about it still reads the owner's words (here: a user).
    assert_eq!(
        RingRefused::Declined(hostile.into()).next(),
        crate::error::NextStep::AskOwner
    );
}

/// A refused create or join names the right it refused, making a space, never owning `/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_create_or_join_says_the_app_may_not_make_a_space() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[]);
    *bed.rig.auth.make_fails.lock() = Some(super::auth::AuthError::TooMany { limit: 3 });
    let linked = link_node(&bed.rig, "app");
    let created = linked.node.create(3).await.expect_err("over the cap");
    let joined = linked.node.join("x").await.expect_err("over the cap");
    for err in [created, joined] {
        let words = err.to_string();
        assert!(
            words.starts_with("this device may not make or join a space under /"),
            "{words}"
        );
    }
}
