//! A changed grant (`SHAPES-ATTACH.md` §5.5), the teardown on `LinkLost` (§5.4), the records of
//! R9's block this holder does not offer, and the state hub.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use super::auth::Right;
use super::error_map::AttachReason;
use super::holder::judge::{Row, row};
use super::holder_kit::{Attached, Bed, eventually};
use super::holder_tests::{done, octets, open, put, put_blob, refused, serve, watch_all};
use super::limits::DispatcherLimits;
use super::link::LostWhy;
use super::r9_wire_tests::r9_goldens;
use super::wire::{self, NoticeBody, NoticeRecord, Record};
use crate::node::tests::{solo, space};
use crate::query::Reply as AppReply;
use crate::space::PutOptions;
use crate::test_kit::{Held, n};

/// Records until one that is `GRANT_CHANGED`, the last of them that one.
async fn until_grant_changed(attached: &Attached) -> Vec<Record> {
    let mut seen = Vec::new();
    loop {
        let record = attached.app.recv().await;
        let last = matches!(record, Record::GrantChanged(_));
        seen.push(record);
        if last {
            return seen;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_withdrawn_ends_the_watch_and_the_serve_with_the_reason_before_grant_changed() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Own)]);
    let attached = bed.rig.attach("app");
    let app = &attached.app;
    let s = space();

    let open_req = app.req();
    assert!(matches!(
        app.call(open(open_req, &s)).await,
        Record::SpaceIs(_)
    ));
    let (watch, serve_req) = (app.req(), app.req());
    app.send(watch_all(watch, &s)).await;
    done(app.call(serve(serve_req, &s, "/p")).await);
    // The watch has told the listing's end.
    loop {
        if let Record::Notice(NoticeRecord {
            notice: NoticeBody::CaughtUp,
            ..
        }) = app.recv().await
        {
            break;
        }
    }

    // The person withdraws the app: the app is idle, the holder sees it at once.
    bed.rig.auth.set("app", &[]);
    let seen = until_grant_changed(&attached).await;
    let (mut ended_watch, mut refused_serve) = (None, None);
    for (at, record) in seen.iter().enumerate() {
        match record {
            Record::Notice(NoticeRecord {
                req,
                notice: NoticeBody::KeptEnded { why },
            }) if *req == watch => {
                assert!(
                    why.contains("withdrew") && why.contains(&s.to_string()),
                    "{why}"
                );
                ended_watch = Some(at);
            }
            Record::Done(d) if d.req == watch => {
                assert!(
                    ended_watch.is_some_and(|n| n < at),
                    "NOTICE 5 comes before DONE"
                );
            }
            Record::Refused(r) if r.req == serve_req => {
                assert_eq!(r.reason, AttachReason::GrantWithdrawn.number());
                assert!(r.text.as_deref().unwrap().contains("withdrew"));
                refused_serve = Some(at);
            }
            Record::GrantChanged(g) => {
                assert!(g.grant.spaces.is_empty());
                assert_eq!(at, seen.len() - 1);
            }
            other => panic!("only the endings and GRANT_CHANGED come: {other:?}"),
        }
    }
    assert!(
        ended_watch.is_some(),
        "the watch ended with NOTICE 5 and DONE"
    );
    assert!(
        seen.iter()
            .any(|r| matches!(r, Record::Done(d) if d.req == watch))
    );
    assert!(refused_serve.is_some(), "the serve ended with a REFUSED");

    // Nothing more reaches the app for the space: no item, no state.
    bed.heap
        .put(
            &n("/after"),
            Bytes::from_static(b"x"),
            PutOptions::default(),
        )
        .await
        .unwrap();
    bed.heap
        .change(crate::space::MembersChange {
            add_writers: vec![n("/bob")],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        app.pending().await.is_empty(),
        "the stream and the state push have stopped"
    );
    // The prefix is free.
    assert!(
        bed.heap
            .serve(n("/p"), |_q: crate::query::Query| async { AppReply::Pass })
            .await
            .is_ok()
    );
    // The app asks for it again: refused, as for any space the grant does not name.
    let r = refused(app.call(put(app.req(), &s, "/a", b"x")).await);
    assert_eq!(r.reason, 5);

    // A grant that gives the right back resumes the state push, after GRANT_CHANGED.
    bed.rig.auth.set("app", &[(s.clone(), Right::Read)]);
    let record = app.recv().await;
    assert!(matches!(record, Record::GrantChanged(_)), "{record:?}");
    let Record::SpaceState(state) = app.recv().await else {
        panic!("the push resumes with the state");
    };
    assert_eq!(state.state.right, Right::Read);
    assert!(state.state.members.writers.contains(&n("/bob")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teardown_on_link_lost_frees_every_prefix_interest_and_blob_budget() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Own)]);
    let attached = bed.rig.attach("app");
    let s = space();
    {
        let app = &attached.app;
        let req = app.req();
        assert!(matches!(app.call(open(req, &s)).await, Record::SpaceIs(_)));
        app.send(watch_all(app.req(), &s)).await;
        done(app.call(serve(app.req(), &s, "/p")).await);
        let size = 300 * 1024;
        let req = app.req();
        app.send_with_blob(put_blob(req, &s, "/big", size), octets(size, 4))
            .await;
        done(app.answer_of(req).await.record);
    }
    let stats = bed.rig.dispatcher.stats();
    assert_eq!(
        (
            stats.connections,
            stats.watches,
            stats.serves,
            stats.interests,
            stats.hub_spaces
        ),
        (1, 1, 1, 1, 1)
    );
    assert!(
        bed.heap
            .serve(n("/p"), |_q: crate::query::Query| async { AppReply::Pass })
            .await
            .is_err(),
        "the prefix is the app's while it is there"
    );

    // The app goes away.
    let Attached { app, run } = attached;
    drop(app);
    let lost = tokio::time::timeout(super::holder_kit::PATIENCE, run.unwrap())
        .await
        .expect("run ends")
        .unwrap();
    assert_eq!(lost.why, LostWhy::PeerClosed);

    let stats = bed.rig.dispatcher.stats();
    assert_eq!(
        (
            stats.connections,
            stats.watches,
            stats.serves,
            stats.interests,
            stats.hub_spaces,
            stats.blob_octets,
            stats.questions
        ),
        (0, 0, 0, 0, 0, 0, 0),
        "every budget and interest is free when run returns"
    );
    assert_eq!(stats.link_lost_peer_closed, 1);
    assert!(
        bed.heap
            .serve(n("/p"), |_q: crate::query::Query| async { AppReply::Pass })
            .await
            .is_ok(),
        "the prefix is free at once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_already_read_runs_to_completion_after_the_link_is_lost() {
    let mut dev = solo().await;
    let held = Arc::new(Held::default());
    dev.store = Arc::clone(&held) as Arc<dyn ndn_sync::DataStore>;
    let limits = DispatcherLimits {
        drain: Duration::from_millis(400),
        ..DispatcherLimits::default()
    };
    let bed = Bed::on(dev, limits).await;
    bed.rig.auth.set("app", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("app");
    let s = space();
    let hold = held.hold();
    let size = 200 * 1024;
    let req = attached.app.req();
    attached
        .app
        .send_with_blob(put_blob(req, &s, "/late", size), octets(size, 9))
        .await;
    eventually("the put is counted", || {
        bed.rig.dispatcher.stats().blob_octets == size as u64
    })
    .await;
    assert_eq!(bed.rig.dispatcher.stats().blob_octets, size as u64);

    // The link is lost while the put waits for the disk.
    let Attached { app, run } = attached;
    drop(app);
    let started = tokio::time::Instant::now();
    let lost = tokio::time::timeout(Duration::from_secs(10), run.unwrap())
        .await
        .expect("run ends within the drain bound")
        .unwrap();
    assert_eq!(lost.why, LostWhy::PeerClosed);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the teardown waited for the put, up to the drain bound"
    );
    assert_eq!(
        bed.rig.dispatcher.stats().blob_octets,
        size as u64,
        "the put still runs, and still counts its octets"
    );

    // The disk answers: the put completes, its answer is discarded, its octets are free.
    drop(hold);
    eventually("the put finished", || {
        bed.rig.dispatcher.stats().blob_octets == 0
    })
    .await;
    assert_eq!(bed.rig.dispatcher.stats().answers_discarded, 1);
    assert_eq!(
        bed.heap.kept(&n("/late")).await.unwrap().unwrap().bytes,
        octets(size, 9),
        "the value the app sent before the loss is kept"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_r9_request_is_decoded_judged_and_refused_as_not_enabled() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Own)]);
    let attached = bed.rig.attach("app");
    let app = &attached.app;
    let mut types = BTreeSet::new();
    for (name, mut record, _) in r9_goldens() {
        if !matches!(row(&record), Row::Space { .. } | Row::Free | Row::Issued(_))
            || !types.insert(record.record_type())
        {
            continue;
        }
        // The app's own request id, and the space its grant names.
        let req = app.req();
        match &mut record {
            Record::ChanOpen(r) => {
                r.req = req;
                r.space = space();
            }
            Record::ReadOpen(r) => {
                r.req = req;
                r.space = space();
            }
            Record::ChanState(r) => r.req = req,
            Record::CkptSign(r) => r.req = req,
            Record::ReadClose(r) => r.req = req,
            Record::ChanClose(_) | Record::Evidence(_) => {}
            other => panic!("{name}: a record the table does not judge as the app's: {other:?}"),
        }
        let answered = record.req().is_some();
        app.send(record).await;
        if !answered {
            continue;
        }
        let r = refused(app.answer_of(req).await.record);
        assert_eq!(r.reason, AttachReason::NotAttached.number(), "{name}");
        let text = r.text.unwrap();
        assert!(
            text.contains("R9") && text.contains("not enabled on this dispatcher"),
            "{name}: it says what this holder lacks: {text}"
        );
        assert_ne!(
            r.next,
            crate::error::NextStep::None,
            "{name}: and what to do"
        );
    }
    assert_eq!(
        types.len(),
        7,
        "the app's seven R9 records: open, state, sign, read, two closes, evidence"
    );
    // The connection goes on, and each was counted.
    done(app.call(put(app.req(), &space(), "/ok", b"1")).await);
    assert_eq!(
        bed.rig.dispatcher.stats().delegated_refused,
        types.len() as u64
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_r9_record_the_holder_sends_is_refused_as_malformed_when_an_app_sends_it() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Own)]);
    let attached = bed.rig.attach("app");
    let app = &attached.app;
    let mut types = BTreeSet::new();
    for (name, mut record, _) in r9_goldens() {
        if !matches!(row(&record), Row::Misdirected) || !types.insert(record.record_type()) {
            continue;
        }
        // A run of malformed records ends at a handled one: the connection is not closed.
        done(app.call(put(app.req(), &space(), "/ok", b"1")).await);
        let req = app.req();
        match &mut record {
            Record::ChanOpened(r) => r.req = req,
            Record::ChanStateAsk(r) => r.req = req,
            Record::CkptSigned(r) => r.req = req,
            Record::CkptRefused(r) => r.req = req,
            Record::ReadOpened(r) => r.req = req,
            Record::ReadEnd(r) => r.req = req,
            Record::ReceiverAdded(_)
            | Record::Rekey(_)
            | Record::ChanEnd(_)
            | Record::ReadRekey(_) => {}
            other => panic!("{name}: a record the table judges as the app's: {other:?}"),
        }
        let answered = record.req().is_some();
        app.send(record).await;
        if answered {
            let r = refused(app.answer_of(req).await.record);
            assert_eq!(r.reason, AttachReason::Malformed.number(), "{name}");
            assert!(
                r.text.unwrap().contains("holder sends"),
                "{name}: says whose record it is"
            );
        }
    }
    assert_eq!(
        types.len(),
        10,
        "the ten records of R9 that only the holder sends"
    );
    done(app.call(put(app.req(), &space(), "/ok", b"1")).await);
    assert_eq!(bed.rig.dispatcher.stats().delegated_refused, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_state_hub_pushes_once_per_window_and_ends_with_the_last_release() {
    assert_eq!(
        DispatcherLimits::default().state_push_window,
        Duration::from_millis(20),
        "the default window is 20 ms"
    );
    let limits = DispatcherLimits {
        state_push_window: Duration::from_millis(2000),
        ..DispatcherLimits::default()
    };
    let bed = Bed::with(limits).await;
    for app in ["a", "b"] {
        bed.rig.auth.set(app, &[(space(), Right::Own)]);
    }
    let (a, b) = (bed.rig.attach("a"), bed.rig.attach("b"));
    for x in [&a, &b] {
        assert!(matches!(
            x.app.call(open(x.app.req(), &space())).await,
            Record::SpaceIs(_)
        ));
    }
    let stats = bed.rig.dispatcher.stats();
    assert_eq!(
        (stats.hub_spaces, stats.interests),
        (1, 2),
        "one get for the space, shared by both connections"
    );
    // Whatever the first notices pushed settles.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    a.app.pending().await;
    b.app.pending().await;
    let pushes_before = bed.rig.dispatcher.stats().state_pushes;

    // Five members changes in quick succession, well inside one window.
    for k in 0..5 {
        bed.heap
            .change(crate::space::MembersChange {
                add_writers: vec![n(&format!("/p{k}"))],
                ..Default::default()
            })
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(3000)).await;
    for x in [&a, &b] {
        let states: Vec<_> = x
            .app
            .pending()
            .await
            .into_iter()
            .filter_map(|o| match o.record {
                Record::SpaceState(s) => Some(s),
                _ => None,
            })
            .collect();
        // Five changes are told in fewer pushes: a push at the first change and one for the
        // changes of the rest of the window (a loaded machine may spread them over a third).
        assert!(
            (1..=3).contains(&states.len()),
            "five changes in a window are coalesced, and {} were pushed",
            states.len()
        );
        let last = states.last().unwrap();
        assert!(
            (0..5).all(|k| last.state.members.writers.contains(&n(&format!("/p{k}")))),
            "the last push shows every change"
        );
    }
    assert!(
        (2..=6).contains(&(bed.rig.dispatcher.stats().state_pushes - pushes_before)),
        "the two connections were pushed the same few states"
    );

    // The hub ends when the last interest is released.
    a.app
        .send(Record::Release(wire::Release { space: space() }))
        .await;
    eventually("a's interest is released", || {
        bed.rig.dispatcher.stats().interests == 1
    })
    .await;
    assert_eq!(bed.rig.dispatcher.stats().hub_spaces, 1, "b still listens");
    b.app
        .send(Record::Release(wire::Release { space: space() }))
        .await;
    eventually("the hub ends", || {
        let s = bed.rig.dispatcher.stats();
        s.hub_spaces == 0 && s.interests == 0
    })
    .await;
}
