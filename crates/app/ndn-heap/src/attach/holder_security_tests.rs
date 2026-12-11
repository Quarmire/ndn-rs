//! The holder-side fixes of the security review (`SecAttach`): H-1, M-1 to M-5, M-7, L-1, L-2, L-3,
//! L-5, L-9. Each test fails before its fix (first failures are in
//! `/tmp/attach/AttachBuild.A2Holder.md`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;

use super::auth::{AuthError, InviteRole, OfferRequest, Right};
use super::error_map::AttachReason;
use super::holder_kit::{Bed, eventually, grant_of};
use super::holder_tests::{done, octets, other_space, put, put_blob, refused, serve, watch_all};
use super::limits::{ByteRate, DispatcherLimits, Rate};
use super::link::{AttachLink, LostWhy};
use super::wire::{self, Create, Invite, Join, Record, Unserve, Unwatch, Watch};
use crate::chan::verbs::Heads;
use crate::node::tests::space;
use crate::query::Ask;
use crate::space::PutOptions;
use crate::test_kit::n;

fn limited(f: impl FnOnce(&mut DispatcherLimits)) -> DispatcherLimits {
    let mut limits = DispatcherLimits::default();
    f(&mut limits);
    limits
}

fn text(r: &wire::Refused) -> String {
    r.text.clone().unwrap_or_default()
}

fn kept(req: u64, path: &str) -> Record {
    super::holder_tests::kept(req, &space(), path, false)
}

// -- H-1 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixty_four_kept_of_a_64_mib_value_never_hold_more_than_the_budget() {
    // Scaled: 3 MiB values, an 8 MiB budget a connection, 20 requests, a stopped reader.
    let budget = 8 * 1024 * 1024;
    let bed = Bed::with(limited(|l| {
        l.blob_octets_per_connection = budget;
        l.bulk_queue = 1024 * 1024;
    }))
    .await;
    bed.rig.auth.set("greedy", &[(space(), Right::Write)]);
    bed.heap
        .put(
            &n("/big"),
            octets(3 * 1024 * 1024, 7),
            PutOptions::default(),
        )
        .await
        .unwrap();
    let attached = bed.rig.attach("greedy");
    let app = &attached.app;
    app.link.stall_recv(true);
    let reqs: Vec<u64> = (0..20).map(|_| app.req()).collect();
    for req in &reqs {
        app.send(kept(*req, "/big")).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let high = bed.rig.dispatcher.stats().blob_high_water;
    assert!(
        high <= budget,
        "holder to app values are charged before they are read: {high} octets at most {budget}"
    );
    app.link.stall_recv(false);
    let mut busy = 0;
    for req in &reqs {
        match app.answer_of(*req).await.record {
            Record::KeptIs(_) => {}
            Record::Refused(r) => {
                assert_eq!(r.reason, AttachReason::Busy.number());
                assert!(r.retry_ms.is_some());
                assert!(text(&r).contains("blob octets"), "{}", text(&r));
                busy += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(busy >= 1, "what does not fit is refused Busy");
    eventually("the reservations are free again", || {
        bed.rig.dispatcher.stats().blob_octets == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_of_large_values_never_holds_more_than_the_budget_and_one_item() {
    let item = 3 * 1024 * 1024;
    let budget = 8 * 1024 * 1024;
    let bed = Bed::with(limited(|l| {
        l.blob_octets_per_connection = budget;
        l.bulk_queue = 1024 * 1024;
    }))
    .await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    for i in 0..8u8 {
        bed.heap
            .put(
                &n(&format!("/k{i}")),
                octets(item, i),
                PutOptions::default(),
            )
            .await
            .unwrap();
    }
    let attached = bed.rig.attach("viewer");
    attached.app.link.stall_recv(true);
    attached
        .app
        .send(watch_all(attached.app.req(), &space()))
        .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let high = bed.rig.dispatcher.stats().blob_high_water;
    assert!(
        high <= budget,
        "queued values are reserved against the budget: {high} octets at most {budget}"
    );
}

// -- M-1 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_unwatch_loop_leaves_the_task_table_empty() {
    let bed = Bed::with(limited(|l| {
        l.record_rate = Rate {
            per_second: 10_000_000,
            burst: 10_000_000,
        };
        l.requests_in_flight = 1_000_000;
    }))
    .await;
    bed.rig.auth.set("churn", &[(space(), Right::Read)]);
    let attached = bed.rig.attach("churn");
    let app = &attached.app;
    for _ in 0..10_000 {
        let req = app.req();
        app.send(watch_all(req, &space())).await;
        app.send(Record::Unwatch(Unwatch { req })).await;
    }
    // A request that is answered is behind every record above.
    let k = app.call(kept(app.req(), "/none")).await;
    assert!(matches!(k, Record::KeptIs(_)));
    eventually("the aborted streams are gone from the task table", || {
        bed.rig.dispatcher.stats().tasks <= 2
    })
    .await;
}

// -- M-2 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_over_the_cap_creates_nothing() {
    let bed = Bed::new().await;
    bed.rig.auth.set("maker", &[]);
    *bed.rig.auth.make_fails.lock() = Some(AuthError::TooMany { limit: 3 });
    let attached = bed.rig.attach("maker");
    let app = &attached.app;
    let r = refused(
        app.call(Record::Create(Create {
            req: app.req(),
            sharing: 3,
        }))
        .await,
    );
    assert_eq!(r.reason, AttachReason::TooMany.number());
    let r = refused(
        app.call(Record::Join(Join {
            req: app.req(),
            code: "x".into(),
        }))
        .await,
    );
    assert_eq!(r.reason, AttachReason::TooMany.number());
    assert_eq!(bed.rig.spaces.creates.load(Ordering::SeqCst), 0);
    assert_eq!(bed.rig.spaces.joins.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_flood_is_refused_busy() {
    let bed = Bed::with(limited(|l| {
        l.create_rate = Rate {
            per_second: 1,
            burst: 2,
        };
    }))
    .await;
    bed.rig.auth.set("maker", &[]);
    let attached = bed.rig.attach("maker");
    let app = &attached.app;
    for _ in 0..2 {
        let req = app.req();
        app.send(Record::Create(Create { req, sharing: 1 })).await;
        assert!(matches!(
            app.answer_of(req).await.record,
            Record::SpaceIs(_)
        ));
    }
    let r = refused(
        app.call(Record::Create(Create {
            req: app.req(),
            sharing: 1,
        }))
        .await,
    );
    assert_eq!(r.reason, AttachReason::Busy.number());
    assert!(r.retry_ms.is_some());
    assert!(text(&r).contains("creates"), "{}", text(&r));
    assert_eq!(bed.rig.spaces.creates.load(Ordering::SeqCst), 2);
}

// -- M-3 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_unserve_churn_is_refused_busy_over_the_bucket() {
    let bed = Bed::with(limited(|l| {
        l.serve_rate = Rate {
            per_second: 1,
            burst: 3,
        };
    }))
    .await;
    bed.rig.auth.set("srv", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("srv");
    let app = &attached.app;
    let (mut ok, mut busy) = (0, 0);
    for _ in 0..50 {
        let req = app.req();
        match app.call(serve(req, &space(), "/p")).await {
            Record::Done(_) => {
                ok += 1;
                app.send(Record::Unserve(Unserve { req })).await;
            }
            Record::Refused(r) => {
                assert_eq!(r.reason, AttachReason::Busy.number());
                assert!(r.retry_ms.is_some());
                busy += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(
        ok <= 5 && busy >= 40,
        "ten thousand cycles cost a few: {ok} served, {busy} refused"
    );
}

// -- M-4 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_app_cannot_take_more_than_its_share_of_ask_slots() {
    let bed = Bed::with(limited(|l| l.asks_in_flight = 2)).await;
    bed.rig.auth.set("reader", &[(space(), Right::Read)]);
    let attached = bed.rig.attach("reader");
    let app = &attached.app;
    let ask = |req| {
        Record::Watch(Watch {
            req,
            space: space(),
            path: n("/q"),
            below: false,
            heads: Heads::Winner,
            ask: Some(Ask::new(Bytes::from_static(b"q"))),
            no_kept: false,
        })
    };
    for _ in 0..2 {
        let req = app.req();
        app.send(ask(req)).await;
        app.answer_of(req).await;
    }
    let req = app.req();
    let r = refused(app.call(ask(req)).await);
    assert_eq!(r.reason, AttachReason::TooMany.number());
    assert!(text(&r).contains("(2, asks in flight)"), "{}", text(&r));
}

// -- M-5 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_the_wire_cannot_carry_cannot_be_put_in_the_first_place() {
    // The reachable face of "an answer the codec cannot carry": the heap itself refuses a path
    // over the wire's 255 octets, so a KEPT_IS that fails to encode cannot be made from a path;
    // the fallback in `reply_bulk` (a REFUSED that says what is too big) guards names the heap
    // does not bound, and is not reachable through the heap's own API.
    let bed = Bed::new().await;
    let long = format!("/{}", "p".repeat(300));
    let put = bed
        .heap
        .put(&n(&long), Bytes::from_static(b"v"), PutOptions::default())
        .await;
    assert!(put.is_err(), "the heap refuses a 300 octet path");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_with_1100_members_opens_attached() {
    let bed = Bed::new().await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    let writers: Vec<_> = (0..1100).map(|i| n(&format!("/w{i}"))).collect();
    bed.heap
        .change(crate::space::MembersChange {
            add_writers: writers,
            ..Default::default()
        })
        .await
        .unwrap();
    let attached = bed.rig.attach("viewer");
    let app = &attached.app;
    let req = app.req();
    app.send(super::holder_tests::open(req, &space())).await;
    let first = app.recv().await;
    let Record::SpaceState(state) = first else {
        panic!("OPEN says the state before SPACE_IS, even for a large space: {first:?}");
    };
    assert!(
        state.state.members.writers.len() <= 1024,
        "a stated rule: the first 1,024"
    );
    assert!(matches!(
        app.answer_of(req).await.record,
        Record::SpaceIs(_)
    ));
}

// -- M-7 -------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_parameters_are_clamped_before_the_spaces_trait_sees_them() {
    let bed = Bed::new().await;
    bed.rig.auth.set("owner", &[(space(), Right::Own)]);
    let attached = bed.rig.attach("owner");
    let app = &attached.app;
    for (for_s, tries) in [
        (Some(u32::MAX), Some(u32::MAX)),
        (Some(1), Some(0)),
        (None, None),
    ] {
        let req = app.req();
        let offer = OfferRequest {
            role: Some(InviteRole::Writer),
            for_s,
            tries,
        };
        let r = app
            .call(Record::Invite(Invite {
                req,
                space: space(),
                offer,
            }))
            .await;
        assert!(matches!(r, Record::CodeIs(_)), "{r:?}");
    }
    let seen = bed.rig.spaces.offers.lock().clone();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].for_s, Some(7 * 24 * 3600));
    assert_eq!(seen[0].tries, Some(10));
    assert_eq!(seen[1].for_s, Some(60));
    assert_eq!(seen[1].tries, Some(1));
    assert_eq!(
        seen[2],
        OfferRequest {
            role: Some(InviteRole::Writer),
            for_s: None,
            tries: None
        }
    );
    assert_eq!(seen[0].role, Some(InviteRole::Writer));
}

// -- L-1, L-2, L-3, L-5, L-9 -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_grant_read_cannot_replace_a_newer_one() {
    let bed = Bed::new().await;
    bed.rig.auth.set("app", &[(space(), Right::Own)]);
    let stale = bed.rig.auth.snapshot_of("app");
    let attached = bed.rig.attach("app");
    let app = &attached.app;
    done(app.call(put(app.req(), &space(), "/a", b"1")).await);
    bed.rig.auth.set("app", &[]);
    assert!(matches!(app.recv().await, Record::GrantChanged(_)));
    // The table now answers with the older snapshot (a read that raced).
    bed.rig.auth.freeze(Some(stale));
    let r = refused(app.call(put(app.req(), &space(), "/b", b"2")).await);
    assert_eq!(r.reason, 5, "the older grant does not give the right back");
    assert!(
        app.pending()
            .await
            .iter()
            .all(|o| !matches!(o.record, Record::GrantChanged(_))),
        "and is not told to the app"
    );
    assert_eq!(bed.heap.kept(&n("/b")).await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eight_misdirected_records_close_the_link() {
    let bed = Bed::new().await;
    bed.rig.auth.set("liar", &[]);
    let mut attached = bed.rig.attach("liar");
    for i in 1..=8u64 {
        let rec = Record::Done(wire::Done {
            req: i,
            entry: None,
            open: None,
        });
        let _ = attached.app.link.send(rec.encode().unwrap()).await;
    }
    let lost = attached.lost().await;
    assert!(matches!(lost.why, LostWhy::Protocol(_)), "{lost:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_error_with_a_key_path_never_reaches_the_app() {
    let bed = Bed::new().await;
    bed.rig.auth.set("maker", &[]);
    *bed.rig.spaces.local_text.lock() = Some("cannot read /home/u/.ndn/pib/alice/KEY/k1".into());
    let attached = bed.rig.attach("maker");
    let app = &attached.app;
    let r = refused(
        app.call(Record::Create(Create {
            req: app.req(),
            sharing: 1,
        }))
        .await,
    );
    assert_eq!(r.reason, 10, "still a Local failure");
    assert!(!text(&r).contains("/home/u"), "{}", text(&r));
    assert!(!text(&r).contains("pib"), "{}", text(&r));
    assert!(text(&r).contains("see the holder's log"), "{}", text(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_flood_of_large_values_is_refused_busy_by_bytes() {
    let bed = Bed::with(limited(|l| {
        l.put_bytes = ByteRate {
            per_second: 1024 * 1024,
            burst: 1024 * 1024,
        };
    }))
    .await;
    bed.rig.auth.set("fast", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("fast");
    let app = &attached.app;
    let size = 300 * 1024;
    let mut busy = None;
    for i in 0..6 {
        let req = app.req();
        app.send_with_blob(
            put_blob(req, &space(), &format!("/b{i}"), size),
            octets(size, i as u8),
        )
        .await;
        if let Record::Refused(r) = app.answer_of(req).await.record {
            busy = Some(r);
            break;
        }
    }
    let r = busy.expect("the bytes bucket refuses within six 300 KiB puts");
    assert_eq!(r.reason, AttachReason::Busy.number());
    assert!(r.retry_ms.is_some());
    assert!(text(&r).contains("octets a second"), "{}", text(&r));
    let _ = (grant_of, other_space, Arc::new(0));
}

// -- M-6, L-4 --------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_watches_of_a_large_space_stay_under_budget() {
    // Scaled: a budget of 50 listed paths and a space of 30.
    let bed = Bed::with(limited(|l| l.watch_listing_per_holder = 50)).await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    for i in 0..30 {
        bed.heap
            .put(
                &n(&format!("/p{i:02}")),
                Bytes::from_static(b"v"),
                PutOptions::default(),
            )
            .await
            .unwrap();
    }
    let attached = bed.rig.attach("viewer");
    let app = &attached.app;
    let first = app.req();
    app.send(watch_all(first, &space())).await;
    // Its listing is told, so it is open.
    loop {
        if matches!(app.answer_of(first).await.record, Record::Notice(_)) {
            break;
        }
    }
    let second = app.req();
    let r = refused(app.call(watch_all(second, &space())).await);
    assert_eq!(r.reason, AttachReason::TooMany.number());
    assert!(
        text(&r).contains("(50, listed paths in the holder)"),
        "{}",
        text(&r)
    );
    // Ending the first gives its listing back.
    app.send(Record::Unwatch(Unwatch { req: first })).await;
    eventually("the listing is given back", || {
        bed.rig.dispatcher.stats().watch_listing == 0
    })
    .await;
    let third = app.req();
    app.send(watch_all(third, &space())).await;
    assert!(matches!(
        app.answer_of(third).await.record,
        Record::Item(_) | Record::Notice(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_keeps_a_reserve_of_the_holder_put_bucket() {
    let bed = Bed::with(limited(|l| {
        l.put_rate_holder = Rate {
            per_second: 1,
            burst: 2,
        };
        l.put_reserve = Rate {
            per_second: 1,
            burst: 1,
        };
    }))
    .await;
    for app in ["one", "two"] {
        bed.rig.auth.set(app, &[(space(), Right::Write)]);
    }
    let (one, two) = (bed.rig.attach("one"), bed.rig.attach("two"));
    // `one` uses the holder bucket up and then its own reserve.
    for i in 0..3 {
        done(
            one.app
                .call(put(one.app.req(), &space(), &format!("/a{i}"), b"x"))
                .await,
        );
    }
    let r = refused(
        one.app
            .call(put(one.app.req(), &space(), "/a3", b"x"))
            .await,
    );
    assert_eq!(r.reason, AttachReason::Busy.number());
    // `two` is not starved: its own reserve carries its first put.
    done(
        two.app
            .call(put(two.app.req(), &space(), "/b0", b"x"))
            .await,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_thousand_serve_unserve_cycles_send_at_most_n_announces() {
    let bed = Bed::new().await;
    let node = bed.heap.held().node;
    let runs = || {
        node.query
            .announce_gate
            .lock()
            .get(&space())
            .map_or(0, |gate| gate.runs)
    };
    // One serve and its end announce at once.
    let serving = bed
        .heap
        .serve(n("/p"), |_q: crate::query::Query| async {
            crate::query::Reply::Pass
        })
        .await
        .unwrap();
    drop(serving);
    eventually("the first announce", || runs() >= 1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = runs();
    let started = std::time::Instant::now();
    // Then a loop of them: the peers are told once a second, not at every turn.
    for _ in 0..10_000 {
        let serving = bed
            .heap
            .serve(n("/p"), |_q: crate::query::Query| async {
                crate::query::Reply::Pass
            })
            .await
            .unwrap();
        drop(serving);
    }
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let announced = runs() - before;
    // At most one a second (the loop may take longer on a loaded machine), and a few at least.
    let allowed = started.elapsed().as_secs() + 2;
    assert!(
        (1..=allowed).contains(&announced),
        "ten thousand cycles sent {announced} announces in {allowed} seconds"
    );
}

// -- H-1 residual: the pull gate -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_stopped_watches_of_a_large_value_never_hold_more_than_the_gate_allows() {
    let value = 3 * 1024 * 1024;
    let budget = 8 * 1024 * 1024;
    let limits = limited(|l| {
        l.blob_octets_per_connection = budget;
        l.bulk_queue = 1024 * 1024;
        l.record_rate = Rate {
            per_second: 10_000_000,
            burst: 10_000_000,
        };
    });
    let gate = limits.pull_permits_per_connection as u64;
    let bed = Bed::with(limits).await;
    bed.rig.auth.set("viewer", &[(space(), Right::Read)]);
    bed.heap
        .put(&n("/big"), octets(value, 3), PutOptions::default())
        .await
        .unwrap();
    let attached = bed.rig.attach("viewer");
    let app = &attached.app;
    app.link.stall_recv(true);
    for _ in 0..256 {
        app.send(watch_all(app.req(), &space())).await;
    }
    tokio::time::sleep(Duration::from_millis(2000)).await;
    let stats = bed.rig.dispatcher.stats();
    assert!(
        stats.pulled_high_water <= gate,
        "items read and not yet reserved: {} at most {gate}",
        stats.pulled_high_water
    );
    assert!(
        stats.blob_high_water + stats.pulled_high_water * value as u64
            <= budget + gate * value as u64,
        "resident octets stay within the budget and what the gate lets in"
    );
    assert!(
        stats.items_sent >= 1,
        "the gate lets the streams through, one at a time"
    );
}

// -- ndn-heap review M3: FORGET is rated ------------------------------------------------------

/// A `FORGET` reads up to `FORGET_VISIT_MAX` entries and applies a batch: one connection's are
/// rated, and over the bucket refused `Busy` with a retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forget_churn_is_refused_busy_over_the_bucket() {
    let bed = Bed::with(limited(|l| {
        l.forget_rate = Rate {
            per_second: 1,
            burst: 3,
        };
    }))
    .await;
    bed.rig.auth.set("cleaner", &[(space(), Right::Write)]);
    let attached = bed.rig.attach("cleaner");
    let app = &attached.app;
    let (mut ok, mut busy) = (0, 0);
    for _ in 0..20 {
        let req = app.req();
        let forget = Record::Forget(wire::Forget {
            req,
            space: space(),
            which: crate::space::Forget::Below {
                path_prefix: ndn_foundation_types::Name::root(),
                keep_last: 0,
            },
            allow_last_copy: false,
        });
        match app.call(forget).await {
            Record::Forgotten(_) => ok += 1,
            Record::Refused(r) => {
                assert_eq!(r.reason, AttachReason::Busy.number());
                assert!(r.retry_ms.is_some());
                assert!(text(&r).contains("forgets a second"), "{}", text(&r));
                busy += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(
        ok <= 5 && busy >= 15,
        "twenty forgets cost a few: {ok} answered, {busy} refused"
    );
}

// -- ndn-heap review M2: KEPT_ENTRY reserves before it reads ----------------------------------

/// A `KEPT_ENTRY` of a superseded value larger than the connection's budget is refused `Busy`
/// before the value is read: the octets are reserved from the size the held entry declares.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kept_entry_reserves_the_value_before_it_reads_it() {
    use crate::test_kit::Metered;
    let mut dev = crate::node::tests::solo().await;
    let metered = Arc::new(Metered::new(Arc::clone(&dev.store)));
    dev.store = Arc::clone(&metered) as Arc<dyn ndn_sync::DataStore>;
    let budget = 1024 * 1024;
    let bed = Bed::on(
        dev,
        limited(|l| {
            l.blob_octets_per_connection = budget;
        }),
    )
    .await;
    bed.rig.auth.set("reader", &[(space(), Right::Read)]);
    let size = 3 * 1024 * 1024;
    let old = bed
        .heap
        .put(&n("/big"), octets(size, 7), PutOptions::default())
        .await
        .unwrap();
    bed.heap
        .put(
            &n("/big"),
            Bytes::from_static(b"small"),
            PutOptions::default(),
        )
        .await
        .unwrap();
    let attached = bed.rig.attach("reader");
    let app = &attached.app;

    metered.reset();
    let req = app.req();
    let answer = app
        .call(Record::KeptEntry(wire::KeptEntry {
            req,
            space: space(),
            path: n("/big"),
            id: old,
        }))
        .await;
    let Record::Refused(r) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(r.reason, AttachReason::Busy.number());
    assert!(text(&r).contains("blob octets"), "{}", text(&r));
    let read = metered.octets_read();
    assert!(
        read < 64 * 1024,
        "a value of {size} octets over the budget is refused before it is read ({read} read)"
    );
}
