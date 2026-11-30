//! The limits of `SHAPES-ATTACH.md` §5.2: each over-limit answer is a `REFUSED` that names the
//! limit and says what to do, and a flood or a hostile stream closes the link.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Semaphore;

use super::auth::Right;
use super::error_map::AttachReason;
use super::holder_kit::Bed;
use super::holder_tests::{
    done, octets, open, other_space, put, put_blob, refused, serve, watch_all,
};
use super::limits::{DispatcherLimits, Rate};
use super::link::{AttachLink, LostWhy};
use super::wire::{self, Create, Record, Reply, Spaces};
use crate::node::tests::{public, solo, space};
use crate::query::Reply as AppReply;
use crate::test_kit::Held;

fn text_of(r: &wire::Refused) -> String {
    r.text.clone().unwrap_or_default()
}

fn limited(f: impl FnOnce(&mut DispatcherLimits)) -> DispatcherLimits {
    let mut limits = DispatcherLimits::default();
    f(&mut limits);
    limits
}

/// A record that is well-formed TLV of an unknown critical type and names `req`.
fn raw_unknown(req: u64) -> Bytes {
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(wire::RETIRED_RECORDS[0], |w| {
        w.write_tlv(wire::H_REQ, &[req as u8]);
    });
    w.finish()
}

async fn requests_in_flight() {
    let bed = Bed::with(limited(|l| l.requests_in_flight = 2)).await;
    bed.rig.auth.set("busy", &[]);
    let gate = Arc::new(Semaphore::new(0));
    *bed.rig.spaces.gate.lock() = Some(Arc::clone(&gate));
    let attached = bed.rig.attach("busy");
    let app = &attached.app;
    let reqs: Vec<u64> = (0..3).map(|_| app.req()).collect();
    for req in &reqs {
        app.send(Record::Create(Create {
            req: *req,
            sharing: 1,
        }))
        .await;
    }
    let r = refused(app.answer_of(reqs[2]).await.record);
    assert_eq!(r.reason, AttachReason::Busy.number());
    assert_eq!(r.retry_ms, Some(10), "it says when to ask again");
    let text = text_of(&r);
    assert!(text.contains("(2, requests in flight)"), "{text}");
    gate.add_permits(2);
    for req in &reqs[..2] {
        assert!(matches!(
            app.answer_of(*req).await.record,
            Record::SpaceIs(_)
        ));
    }
}

async fn open_interests() {
    let bed = Bed::with(limited(|l| l.open_interests = 1)).await;
    bed.node.create(&other_space(), public()).await.unwrap();
    bed.rig.auth.set(
        "many",
        &[(space(), Right::Read), (other_space(), Right::Read)],
    );
    let attached = bed.rig.attach("many");
    let app = &attached.app;
    assert!(matches!(
        app.call(open(app.req(), &space())).await,
        Record::SpaceIs(_)
    ));
    let r = refused(app.call(open(app.req(), &other_space())).await);
    assert_eq!(r.reason, AttachReason::TooMany.number());
    let text = text_of(&r);
    assert!(
        text.contains("(1, open spaces)") && text.contains("RELEASE"),
        "{text}"
    );
    // The same space again is idempotent: it is not a second interest.
    assert!(matches!(
        app.call(open(app.req(), &space())).await,
        Record::SpaceIs(_)
    ));
}

async fn watches() {
    let bed = Bed::with(limited(|l| {
        l.watches_per_connection = 1;
        l.watches_per_holder = 2;
    }))
    .await;
    for app in ["a", "b", "c"] {
        bed.rig.auth.set(app, &[(space(), Right::Read)]);
    }
    let (a, b, c) = (
        bed.rig.attach("a"),
        bed.rig.attach("b"),
        bed.rig.attach("c"),
    );
    a.app.send(watch_all(a.app.req(), &space())).await;
    let second = a.app.req();
    a.app.send(watch_all(second, &space())).await;
    let r = refused(a.app.answer_of(second).await.record);
    assert_eq!(r.reason, AttachReason::TooMany.number());
    assert!(text_of(&r).contains("watches"), "{}", text_of(&r));
    assert!(
        text_of(&r).contains("(1, watches per connection)"),
        "{}",
        text_of(&r)
    );
    let opened = b.app.req();
    b.app.send(watch_all(opened, &space())).await;
    assert!(matches!(
        b.app.answer_of(opened).await.record,
        Record::Notice(_)
    ));
    let third = c.app.req();
    c.app.send(watch_all(third, &space())).await;
    let r = refused(c.app.answer_of(third).await.record);
    assert_eq!(r.reason, AttachReason::TooMany.number());
    assert!(text_of(&r).contains("holder"), "{}", text_of(&r));
    assert!(
        text_of(&r).contains("(2, watches in the holder)"),
        "{}",
        text_of(&r)
    );
}

async fn serves() {
    let bed = Bed::with(limited(|l| l.serves_per_connection = 1)).await;
    bed.rig.auth.set("srv", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("srv");
    let app = &attached.app;
    done(app.call(serve(app.req(), &space(), "/p")).await);
    let r = refused(app.call(serve(app.req(), &space(), "/q")).await);
    assert_eq!(r.reason, 35, "ServeError::TooMany");
    assert!(text_of(&r).contains("(1)"), "{}", text_of(&r));
}

async fn put_rate() {
    let bed = Bed::with(limited(|l| {
        l.put_rate = Rate {
            per_second: 1,
            burst: 2,
        };
    }))
    .await;
    bed.rig.auth.set("fast", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("fast");
    let app = &attached.app;
    for i in 0..2 {
        done(
            app.call(put(app.req(), &space(), &format!("/a{i}"), b"x"))
                .await,
        );
    }
    let r = refused(app.call(put(app.req(), &space(), "/a2", b"x")).await);
    assert_eq!(r.reason, AttachReason::Busy.number());
    assert!(
        r.retry_ms.is_some_and(|ms| (1..=1000).contains(&ms)),
        "{:?}",
        r.retry_ms
    );
    assert!(text_of(&r).contains("puts a second"), "{}", text_of(&r));

    // The holder's own bucket is shared by every connection.
    let bed = Bed::with(limited(|l| {
        l.put_rate_holder = Rate {
            per_second: 1,
            burst: 2,
        };
        l.put_reserve = Rate {
            per_second: 0,
            burst: 0,
        };
    }))
    .await;
    for app in ["one", "two"] {
        bed.rig.auth.set(app, &[(space(), Right::Write)]);
    }
    let (one, two) = (bed.rig.attach("one"), bed.rig.attach("two"));
    done(one.app.call(put(one.app.req(), &space(), "/x", b"1")).await);
    done(two.app.call(put(two.app.req(), &space(), "/y", b"1")).await);
    let r = refused(two.app.call(put(two.app.req(), &space(), "/z", b"1")).await);
    assert_eq!(r.reason, AttachReason::Busy.number());
    assert!(text_of(&r).contains("holder"), "{}", text_of(&r));
}

async fn blob_octets() {
    let mut dev = solo().await;
    let held = Arc::new(Held::default());
    dev.store = Arc::clone(&held) as Arc<dyn ndn_sync::DataStore>;
    let bed = Bed::on(
        dev,
        limited(|l| {
            l.blob_octets_per_connection = 400 * 1024;
            l.blob_octets_per_holder = 500 * 1024;
        }),
    )
    .await;
    for app in ["one", "two"] {
        bed.rig.auth.set(app, &[(space(), Right::Write)]);
    }
    let (one, two) = (bed.rig.attach("one"), bed.rig.attach("two"));
    let size = 300 * 1024;
    {
        // The flush is held: the first put stays in flight and keeps its octets counted.
        let hold = held.hold();
        let first = one.app.req();
        one.app
            .send_with_blob(put_blob(first, &space(), "/a", size), octets(size, 1))
            .await;
        super::holder_kit::eventually("the first blob is counted", || {
            bed.rig.dispatcher.stats().blob_octets == size as u64
        })
        .await;
        let second = one.app.req();
        one.app
            .send_with_blob(put_blob(second, &space(), "/b", size), octets(size, 2))
            .await;
        let r = refused(one.app.answer_of(second).await.record);
        assert_eq!(r.reason, AttachReason::Busy.number());
        assert!(text_of(&r).contains("blob octets"), "{}", text_of(&r));
        assert!(text_of(&r).contains("this connection"), "{}", text_of(&r));
        // Another connection is under its own bound but over the holder's.
        let third = two.app.req();
        two.app
            .send_with_blob(put_blob(third, &space(), "/c", size), octets(size, 3))
            .await;
        let r = refused(two.app.answer_of(third).await.record);
        assert_eq!(r.reason, AttachReason::Busy.number());
        assert!(text_of(&r).contains("holder"), "{}", text_of(&r));
        drop(hold);
        done(one.app.answer_of(first).await.record);
    }
    super::holder_kit::eventually("the octets are free again", || {
        bed.rig.dispatcher.stats().blob_octets == 0
    })
    .await;
}

async fn malformed_in_a_row() {
    let bed = Bed::new().await;
    bed.rig.auth.set("sloppy", &[]);
    let mut attached = bed.rig.attach("sloppy");
    for i in 1..=7u64 {
        attached
            .app
            .link
            .send(raw_unknown(i as u8 as u64))
            .await
            .unwrap();
        let r = refused(attached.app.answer_of(i).await.record);
        assert_eq!(r.reason, AttachReason::Malformed.number());
    }
    // A good record ends the run.
    assert!(matches!(
        attached.app.call(Record::Spaces(Spaces { req: 100 })).await,
        Record::SpacesAre(_)
    ));
    for i in 1..=8u64 {
        let _ = attached.app.link.send(raw_unknown(i)).await;
    }
    let lost = attached.lost().await;
    assert!(
        matches!(&lost.why, LostWhy::Protocol(w) if w.contains("8")),
        "eight in a row close the link: {lost:?}"
    );
    assert_eq!(bed.rig.dispatcher.stats().records_malformed, 15);
}

async fn unknown_replies() {
    let bed = Bed::with(limited(|l| {
        l.unknown_replies = 4;
        l.unknown_replies_window = Duration::from_secs(10);
    }))
    .await;
    bed.rig.auth.set("liar", &[]);
    let mut attached = bed.rig.attach("liar");
    for i in 0..4 {
        let _ = attached
            .app
            .link
            .send(
                Record::Reply(Reply {
                    req: 500 + i,
                    ticket: 1,
                    answer: AppReply::Pass,
                })
                .encode()
                .unwrap(),
            )
            .await;
    }
    let lost = attached.lost().await;
    assert!(matches!(lost.why, LostWhy::Protocol(_)), "{lost:?}");
    assert_eq!(bed.rig.dispatcher.stats().unknown_req_replies, 4);
}

async fn urgent_queue() {
    let bed = Bed::with(limited(|l| l.urgent_queue = 2048)).await;
    bed.rig.auth.set("deaf", &[]);
    let mut attached = bed.rig.attach("deaf");
    attached.app.link.stall_recv(true);
    for _ in 0..400 {
        if attached
            .app
            .link
            .send(
                put(attached.app.req(), &space(), "/a", b"x")
                    .encode()
                    .unwrap(),
            )
            .await
            .is_err()
        {
            break;
        }
    }
    let lost = attached.lost().await;
    assert!(
        matches!(&lost.why, LostWhy::Protocol(w) if w.contains("urgent")),
        "an app that reads no answer overflows the urgent queue and is closed: {lost:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limits_of_5_2_each_refuse_and_say_which() {
    requests_in_flight().await;
    open_interests().await;
    watches().await;
    serves().await;
    put_rate().await;
    blob_octets().await;
    malformed_in_a_row().await;
    unknown_replies().await;
    urgent_queue().await;
}

#[tokio::test(start_paused = true)]
async fn a_record_flood_is_refused_busy_and_at_ten_times_the_rate_for_five_seconds_closes_the_link()
{
    let bed = Bed::with(limited(|l| {
        l.record_rate = Rate {
            per_second: 10,
            burst: 2,
        };
        l.flood_factor = 10;
        l.flood_for = Duration::from_secs(5);
    }))
    .await;
    bed.rig.auth.set("flood", &[]);
    let mut attached = bed.rig.attach("flood");
    let app = &attached.app;
    // Over the rate: the third record at once is refused Busy, with when to ask again.
    let reqs: Vec<u64> = (0..5).map(|_| app.req()).collect();
    for req in &reqs {
        app.send(Record::Spaces(Spaces { req: *req })).await;
    }
    let mut busy = 0;
    for req in &reqs {
        if let Record::Refused(r) = app.answer_of(*req).await.record {
            assert_eq!(r.reason, AttachReason::Busy.number());
            assert!(r.retry_ms.is_some());
            assert!(text_of(&r).contains("records a second"), "{}", text_of(&r));
            busy += 1;
        }
    }
    assert_eq!(busy, 3, "the burst of 2 passes, the rest is refused");
    // Over ten times the rate for five seconds: closed.
    let started = tokio::time::Instant::now();
    loop {
        if app
            .link
            .send(Record::Spaces(Spaces { req: app.req() }).encode().unwrap())
            .await
            .is_err()
            || attached.finished()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "the flood is closed"
        );
    }
    let lost = attached.lost().await;
    assert!(
        matches!(&lost.why, LostWhy::Protocol(w) if w.contains("flood") || w.contains("records")),
        "{lost:?}"
    );
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "not before five seconds"
    );
    let _ = (bed.rig.dispatcher.stats().refused_busy, Ordering::SeqCst);
}
