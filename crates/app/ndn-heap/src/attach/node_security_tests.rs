//! What an attached app does with a holder that is buggy or hostile (the review's L-6): it
//! trusts no size, count or deadline the holder sends, and a holder that is slow at the disk is
//! not a holder that hangs.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;

use super::auth::Right;
use super::link::{AttachLink, LostWhy};
use super::node_kit::{fake_holder, open_by_hand, state_body};
use super::wire::{self, Record, Value, WireItem};
use crate::error::HeapError;
use crate::node::tests::space;
use crate::query::{Query, Reply};
use crate::space::PutOptions;
use crate::test_kit::n;

fn id(seq: u64) -> crate::EntryId {
    crate::EntryId {
        device: n("/d"),
        seq,
        digest: [seq as u8; 32],
    }
}

fn item(seq: u64, value: Bytes) -> WireItem {
    WireItem {
        path: n("/a"),
        value: Value::Inline(value),
        by: n("/alice"),
        writer: n("/alice/laptop"),
        id: id(seq),
        winner: seq == 0,
        supersedes: vec![],
        heads: 1,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_that_streams_kept_is_forever_is_cut_off_at_the_cap() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let calling = {
        let heap = heap.clone();
        tokio::spawn(async move { heap.kept_all(&n("/a")).await })
    };
    let Record::Kept(k) = holder.recv().await else {
        panic!("KEPT");
    };
    // 100 KB a record, `A_MORE` every time: the app must stop at 8 MiB, not at memory.
    let mut sent = 0usize;
    for seq in 0..400u64 {
        let record = Record::KeptIs(wire::KeptIs {
            req: k.req,
            items: vec![item(seq, Bytes::from(vec![1u8; 100_000]))],
            more: true,
        })
        .encode()
        .unwrap();
        if holder.link.send(record).await.is_err() {
            break;
        }
        sent += 1;
    }
    assert!(
        sent < 200,
        "the holder was cut off after {sent} records of 100 KB (the cap is 8 MiB)"
    );
    let err = calling.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("nothing was changed"), "{err:?}");
    let lost = node.lost().await;
    assert!(matches!(lost.why, LostWhy::Protocol(_)), "{lost:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_that_streams_tiny_replies_is_cut_off_at_the_record_count() {
    let (node, holder) = fake_holder("app");
    let calling = {
        let node = node.clone();
        tokio::spawn(async move { node.spaces().await })
    };
    let Record::Spaces(s) = holder.recv().await else {
        panic!("SPACES");
    };
    let mut sent = 0usize;
    for _ in 0..5_000 {
        let record = Record::SpacesAre(wire::SpacesAre {
            req: s.req,
            spaces: vec![n("/s")],
            more: true,
        })
        .encode()
        .unwrap();
        if holder.link.send(record).await.is_err() {
            break;
        }
        sent += 1;
    }
    assert!(sent < 1_000, "cut off after {sent} records");
    assert!(calling.await.unwrap().is_err());
    assert!(matches!(node.lost().await.why, LostWhy::Protocol(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_flood_is_capped_at_8_per_serve_and_32_per_node_and_the_rest_is_counted() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let started: Arc<Vec<AtomicUsize>> = Arc::new((0..5).map(|_| AtomicUsize::new(0)).collect());
    let mut serves = Vec::new();
    let mut held = Vec::new();
    for i in 0..5 {
        let counted = Arc::clone(&started);
        let serving = {
            let heap = heap.clone();
            tokio::spawn(async move {
                heap.serve(n(&format!("/p{i}")), move |_q: Query| {
                    counted[i].fetch_add(1, Ordering::SeqCst);
                    async { std::future::pending::<Reply>().await }
                })
                .await
            })
        };
        let Record::Serve(s) = holder.recv().await else {
            panic!("SERVE");
        };
        holder
            .send(Record::Done(wire::Done {
                req: s.req,
                entry: None,
                open: None,
            }))
            .await;
        held.push(serving.await.unwrap().expect("registered"));
        serves.push(s.req);
    }
    let mut ticket = 1;
    for req in &serves {
        for _ in 0..10 {
            holder
                .send(Record::Question(wire::Question {
                    req: *req,
                    ticket,
                    path: n("/x"),
                    query: Bytes::from_static(b"q"),
                    by: n("/bob"),
                    writer: n("/bob/phone"),
                    id: crate::query::QueryId(ticket),
                    via: crate::query::Via::Signed,
                    deadline_ms: 5_000,
                }))
                .await;
            ticket += 1;
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let per_serve: Vec<usize> = started.iter().map(|c| c.load(Ordering::SeqCst)).collect();
    assert_eq!(
        per_serve,
        [8, 8, 8, 8, 0],
        "8 for each of four serves, and then the node's 32 are taken"
    );
    assert_eq!(node.shared().questions_dropped(), 18);
}

#[tokio::test(start_paused = true)]
async fn a_question_deadline_over_10_s_is_clamped_to_10_s() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let serving = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.serve(n("/p"), |_q: Query| async {
                std::future::pending::<Reply>().await
            })
            .await
        })
    };
    let Record::Serve(s) = holder.recv().await else {
        panic!("SERVE");
    };
    holder
        .send(Record::Done(wire::Done {
            req: s.req,
            entry: None,
            open: None,
        }))
        .await;
    let _held = serving.await.unwrap().expect("registered");
    let asked = tokio::time::Instant::now();
    holder
        .send(Record::Question(wire::Question {
            req: s.req,
            ticket: 1,
            path: n("/x"),
            query: Bytes::from_static(b"q"),
            by: n("/bob"),
            writer: n("/bob/phone"),
            id: crate::query::QueryId(1),
            via: crate::query::Via::Signed,
            deadline_ms: u32::MAX,
        }))
        .await;
    // The handler never answers: the app's own bound ends it, and says nothing for it.
    let Record::Reply(r) = holder.recv().await else {
        panic!("REPLY");
    };
    assert_eq!(r.answer, Reply::Pass);
    assert!(
        tokio::time::Instant::now() - asked <= Duration::from_millis(10_100),
        "clamped to 10 s, not 49 days"
    );
}

// -- The one-second rule and a slow disk -------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_put_whose_flush_takes_seconds_does_not_close_the_link_but_a_non_durable_one_is_bounded()
{
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    // `durable: None` may be resolved to a flush at the holder: a slow disk is not a hung holder.
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
                .await
        })
    };
    let Record::Put(p) = holder.recv().await else {
        panic!("PUT");
    };
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(!putting.is_finished(), "still waiting for the flush");
    holder
        .send(Record::Done(wire::Done {
            req: p.req,
            entry: Some(id(1)),
            open: None,
        }))
        .await;
    assert_eq!(putting.await.unwrap().unwrap(), id(1));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), node.lost())
            .await
            .is_err(),
        "the link is up"
    );

    // `Some(false)` waits for no flush: the holder that does not answer it in a second is hung.
    let putting = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(
                &n("/b"),
                Bytes::from_static(b"x"),
                PutOptions {
                    durable: Some(false),
                    pieces: false,
                },
            )
            .await
        })
    };
    let Record::Put(_) = holder.recv().await else {
        panic!("PUT");
    };
    let err = putting.await.unwrap().unwrap_err();
    assert!(
        matches!(&err, HeapError::Local { reason } if reason.contains("did not answer for 1 s")),
        "{err:?}"
    );
}

// -- What a lost read says ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_in_flight_at_link_loss_says_it_changed_nothing_and_a_write_says_it_may_have() {
    let (node, holder) = fake_holder("app");
    let heap = open_by_hand(&node, &holder, &space(), state_body(Right::Write)).await;
    let spaces = {
        let node = node.clone();
        tokio::spawn(async move { node.spaces().await })
    };
    let kept = {
        let heap = heap.clone();
        tokio::spawn(async move { heap.kept(&n("/a")).await })
    };
    let put = {
        let heap = heap.clone();
        tokio::spawn(async move {
            heap.put(&n("/a"), Bytes::from_static(b"x"), PutOptions::default())
                .await
        })
    };
    for _ in 0..3 {
        holder.recv().await;
    }
    drop(holder);
    for err in [
        spaces.await.unwrap().unwrap_err(),
        kept.await.unwrap().unwrap_err(),
    ] {
        assert!(
            matches!(&err, HeapError::NotReady { why, .. } if why.contains("nothing was changed")),
            "a read changed nothing, and says so: {err:?}"
        );
    }
    let err = put.await.unwrap().unwrap_err();
    assert!(
        err.to_string().contains("may or may not have been applied"),
        "{err:?}"
    );
}
