//! `SERVE`, `QUESTION` and `REPLY` (`SHAPES-ATTACH.md` §4.5): the holder registers a proxy under
//! the held `serve`, asks the app, and signs only what the app answers. The asker is a second
//! real node of the query rig.

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;

use super::auth::Right;
use super::holder_kit::{Attached, Rig, eventually};
use super::holder_tests::{done, refused, serve};
use super::limits::DispatcherLimits;
use super::wire::{self, Record, Reply, Unserve};
use crate::chan::items::Items;
use crate::chan::verbs::{GetNotice, GetOptions, Kind, Live, Select};
use crate::node::tests::space;
use crate::query::rig::{Rig as Nodes, public, rig};
use crate::query::{Ask, QueryPath, Reply as AppReply};
use crate::space::Heap;
use crate::test_kit::n;

/// Alice holds and bob asks.
struct Bed {
    nodes: Nodes,
    holder: Rig,
    bob: Heap,
}

async fn bed(limits: DispatcherLimits) -> Bed {
    let nodes = rig(&["/alice/laptop", "/bob/phone"]).await;
    let _alice = public(&nodes, &["/bob"]).await;
    let holder = Rig::over(nodes.nodes[0].handle(), None, limits);
    holder.auth.set("server", &[(space(), Right::Write)]);
    let bob = nodes.nodes[1].space(&space()).expect("bob holds the space");
    Bed { nodes, holder, bob }
}

fn ask(bob: &Heap, path: &str, query: &str, deadline: Duration) -> Items {
    bob.get(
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
}

async fn serving(bed: &Bed, name: &str, prefix: &str) -> (Attached, u64) {
    let attached = bed.holder.attach(name);
    let req = attached.app.req();
    done(attached.app.call(serve(req, &space(), prefix)).await);
    (attached, req)
}

/// The next answer or notice of a query, in the words the cases compare.
async fn next_of(items: &mut Items) -> String {
    match tokio::time::timeout(Duration::from_secs(20), items.next())
        .await
        .expect("the query ends in time")
    {
        Some(Ok(got)) => match &got.kind {
            Kind::Answered(a) => match &a.refusal {
                Some(r) => format!("refused:{}:{}", r.code, r.text),
                None => format!("answer:{}", String::from_utf8_lossy(&got.bytes)),
            },
            other => format!("{other:?}"),
        },
        Some(Err(GetNotice::AnswersDone {
            answered,
            refused,
            silent,
            failed,
            ..
        })) => {
            format!("done:answered={answered},refused={refused},silent={silent},failed={failed}")
        }
        Some(Err(other)) => format!("{other:?}"),
        None => "end".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_registers_a_proxy_and_a_slow_handler_is_silent_at_the_askers_deadline() {
    let bed = bed(DispatcherLimits::default()).await;
    let (attached, serve_req) = serving(&bed, "server", "/game").await;
    let app = &attached.app;

    // A query reaches the app as a QUESTION, and the app's answer is the asker's answer.
    let mut items = ask(&bed.bob, "/game/x", "hi", Duration::from_secs(5));
    let Record::Question(q) = app.recv().await else {
        panic!("a QUESTION");
    };
    assert_eq!(
        q.req, serve_req,
        "the question carries the SERVE's request id"
    );
    assert_eq!(q.path, n("/game/x"));
    assert_eq!(q.query, Bytes::from_static(b"hi"));
    assert_eq!(q.by, n("/bob"));
    assert_eq!(q.writer, n("/bob/phone"));
    assert!(q.deadline_ms <= 5_000 && q.deadline_ms > 0);
    app.send(Record::Reply(Reply {
        req: serve_req,
        ticket: q.ticket,
        answer: AppReply::Answer(Bytes::from_static(b"hello")),
    }))
    .await;
    assert_eq!(next_of(&mut items).await, "answer:hello");
    assert_eq!(
        next_of(&mut items).await,
        "done:answered=1,refused=0,silent=0,failed=0"
    );

    // The app refuses with its own code: the asker is told it as an answer.
    let mut items = ask(&bed.bob, "/game/y", "no", Duration::from_secs(5));
    let Record::Question(q) = app.recv().await else {
        panic!("a QUESTION");
    };
    app.send(Record::Reply(Reply {
        req: serve_req,
        ticket: q.ticket,
        answer: AppReply::refuse(7, "not today"),
    }))
    .await;
    assert_eq!(next_of(&mut items).await, "refused:7:not today");
    next_of(&mut items).await;

    // A slow handler: the asker's deadline passes and it counts the server silent.
    let mut items = ask(&bed.bob, "/game/z", "slow", Duration::from_millis(1500));
    let Record::Question(late) = app.recv().await else {
        panic!("a QUESTION");
    };
    assert_eq!(
        next_of(&mut items).await,
        "done:answered=0,refused=0,silent=1,failed=0"
    );
    eventually("the ticket is gone with the deadline", || {
        bed.holder.dispatcher.stats().questions == 0
    })
    .await;
    // The app answers late: the ticket is unknown by now, dropped and counted.
    let dropped = bed.holder.dispatcher.stats().reply_dropped;
    app.send(Record::Reply(Reply {
        req: serve_req,
        ticket: late.ticket,
        answer: AppReply::Answer(Bytes::from_static(b"too late")),
    }))
    .await;
    eventually("the late reply is counted", || {
        bed.holder.dispatcher.stats().reply_dropped == dropped + 1
    })
    .await;

    // UNSERVE frees the prefix at once.
    app.send(Record::Unserve(Unserve { req: serve_req })).await;
    let held = bed.nodes.nodes[0].space(&space()).unwrap();
    eventually("the prefix is free", || {
        held.serve(n("/game"), |_q: crate::query::Query| async {
            AppReply::Pass
        })
        .is_ok()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn questions_over_the_limit_are_passed_and_counted() {
    let limits = DispatcherLimits {
        questions_per_serve: 1,
        ..DispatcherLimits::default()
    };
    let bed = bed(limits).await;
    let (attached, serve_req) = serving(&bed, "server", "/game").await;
    let app = &attached.app;
    let mut first = ask(&bed.bob, "/game/a", "one", Duration::from_secs(5));
    let Record::Question(q) = app.recv().await else {
        panic!("a QUESTION");
    };
    // A second query while the first is open: passed (the asker counts the server silent).
    let mut second = ask(&bed.bob, "/game/b", "two", Duration::from_millis(1500));
    assert_eq!(
        next_of(&mut second).await,
        "done:answered=0,refused=0,silent=1,failed=0"
    );
    assert_eq!(bed.holder.dispatcher.stats().question_dropped, 1);
    app.send(Record::Reply(Reply {
        req: serve_req,
        ticket: q.ticket,
        answer: AppReply::Answer(Bytes::from_static(b"one")),
    }))
    .await;
    assert_eq!(next_of(&mut first).await, "answer:one");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_reply_for_an_unknown_ticket_is_dropped_and_counted() {
    let bed = bed(DispatcherLimits::default()).await;
    let (attached, serve_req) = serving(&bed, "server", "/game").await;
    let app = &attached.app;
    let stats = bed.holder.dispatcher.stats();
    // A ticket nobody issued, for the app's own SERVE.
    app.send(Record::Reply(Reply {
        req: serve_req,
        ticket: 424_242,
        answer: AppReply::Answer(Bytes::from_static(b"forged")),
    }))
    .await;
    // A real question, answered by the app's other serve: the ticket is not that serve's.
    let other_req = app.req();
    done(app.call(serve(other_req, &space(), "/other")).await);
    let mut items = ask(&bed.bob, "/game/forged", "q", Duration::from_secs(5));
    let Record::Question(q) = app.recv().await else {
        panic!("a QUESTION");
    };
    let dropped = bed.holder.dispatcher.stats().reply_dropped;
    app.send(Record::Reply(Reply {
        req: other_req,
        ticket: q.ticket,
        answer: AppReply::Answer(Bytes::from_static(b"cross")),
    }))
    .await;
    eventually("the cross-serve reply is dropped", || {
        bed.holder.dispatcher.stats().reply_dropped == dropped + 1
    })
    .await;
    app.send(Record::Reply(Reply {
        req: serve_req,
        ticket: q.ticket,
        answer: AppReply::Answer(Bytes::from_static(b"honest")),
    }))
    .await;
    assert_eq!(next_of(&mut items).await, "answer:honest");
    // A serve the app never made.
    app.send(Record::Reply(Reply {
        req: serve_req + 1000,
        ticket: 1,
        answer: AppReply::Pass,
    }))
    .await;
    eventually("both are counted", || {
        let s = bed.holder.dispatcher.stats();
        s.reply_dropped == stats.reply_dropped + 2
            && s.unknown_req_replies == stats.unknown_req_replies + 1
    })
    .await;
    // The link is up and the serve is untouched: a real query still reaches the app.
    let mut items = ask(&bed.bob, "/game/q", "real", Duration::from_secs(5));
    let Record::Question(q) = app.recv().await else {
        panic!("a QUESTION");
    };
    app.send(Record::Reply(Reply {
        req: serve_req,
        ticket: q.ticket,
        answer: AppReply::Answer(Bytes::from_static(b"genuine")),
    }))
    .await;
    assert_eq!(next_of(&mut items).await, "answer:genuine");
    let _ = Ordering::SeqCst;
    let _ = refused;
    let _ = wire::A_QUERY;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_connections_never_see_each_others_tickets_or_requests() {
    let bed = bed(DispatcherLimits::default()).await;
    bed.holder.auth.set("other", &[(space(), Right::Write)]);
    // Both use request id 1 for their SERVE: ids are the connection's own.
    let (a, req_a) = serving(&bed, "server", "/a").await;
    let (b, req_b) = serving(&bed, "other", "/b").await;
    assert_eq!(req_a, req_b, "the same id on two connections");

    // A question for /b reaches b only.
    let mut items = ask(&bed.bob, "/b/x", "who", Duration::from_secs(5));
    let Record::Question(q) = b.app.recv().await else {
        panic!("a QUESTION");
    };
    assert!(
        a.app
            .pending()
            .await
            .iter()
            .all(|o| !matches!(o.record, Record::Question(_))),
        "a was not asked b's question"
    );
    // a answers with b's ticket under its own request id: it has no such ticket.
    let before = bed.holder.dispatcher.stats().reply_dropped;
    a.app
        .send(Record::Reply(Reply {
            req: req_a,
            ticket: q.ticket,
            answer: AppReply::Answer(Bytes::from_static(b"evil")),
        }))
        .await;
    eventually("a's reply is dropped and counted", || {
        bed.holder.dispatcher.stats().reply_dropped == before + 1
    })
    .await;
    // b answers: first and only.
    b.app
        .send(Record::Reply(Reply {
            req: req_b,
            ticket: q.ticket,
            answer: AppReply::Answer(Bytes::from_static(b"good")),
        }))
        .await;
    assert_eq!(next_of(&mut items).await, "answer:good");

    // A's UNSERVE of id 1 frees /a and leaves b's /b served.
    a.app.send(Record::Unserve(Unserve { req: req_a })).await;
    let held = bed.nodes.nodes[0].space(&space()).unwrap();
    eventually("/a is free", || {
        held.serve(n("/a"), |_q: crate::query::Query| async { AppReply::Pass })
            .is_ok()
    })
    .await;
    assert!(
        held.serve(n("/b"), |_q: crate::query::Query| async { AppReply::Pass })
            .is_err(),
        "/b is still served by the other connection"
    );
}
