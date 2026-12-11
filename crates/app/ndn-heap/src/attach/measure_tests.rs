//! What the attach link costs a call (`SHAPES-ATTACH.md` §4.9): held against attached over the
//! loopback link to a real dispatcher, for `put`, `kept`, a 10,000-path `get` listing and a
//! 64 KiB item; and R17's acceptance on a reopened fjall store.
//!
//! A measurement, not a gate: a timing assertion would test the machine. It prints the figures
//! (run it with `cargo test --release -p ndn-heap --features attach --lib attach::measure_tests
//! -- --ignored --nocapture`). The loopback has no socket, ring or memfd, so it costs what the
//! app side and the holder side cost (the codec, two tasks and two queues) and not what a real
//! link adds.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_sync::store::BackendStore;

use super::auth::Right;
use super::holder_kit::{Bed, Rig, peer_of};
use super::limits::{ByteRate, DispatcherLimits, Rate};
use super::link::AttachLink;
use super::node_kit::link_node;
use super::test_kit::pair_with;
use crate::chan::verbs::{GetOptions, Live, Select};
use crate::node::tests::{boot, cfg, public, solo, space};
use crate::space::{Heap, PutOptions};
use crate::test_kit::{Engine, n};

const ROUNDS: usize = 5;

fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn nosync() -> PutOptions {
    PutOptions {
        durable: Some(false),
        pieces: false,
    }
}

/// Microseconds per call of `calls` calls of `f`, median of [`ROUNDS`].
async fn per_call<F, Fut>(calls: usize, mut f: F) -> f64
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = ()>,
{
    let mut rounds = Vec::new();
    for _ in 0..ROUNDS {
        let start = Instant::now();
        for i in 0..calls {
            f(i).await;
        }
        rounds.push(start.elapsed().as_secs_f64() * 1e6 / calls as f64);
    }
    median(rounds)
}

/// Milliseconds to read the whole listing under `/l` through `get`, median of [`ROUNDS`].
async fn listing(heap: &Heap, expect: usize) -> f64 {
    let mut rounds = Vec::new();
    for _ in 0..ROUNDS {
        let start = Instant::now();
        let mut items = heap
            .get(
                Select::Prefix(n("/l")),
                GetOptions {
                    live: Live::Off,
                    ..GetOptions::default()
                },
            )
            .unwrap();
        for _ in 0..expect {
            tokio::time::timeout(Duration::from_secs(60), items.next())
                .await
                .expect("the listing arrives")
                .expect("an item")
                .expect("not a notice");
        }
        rounds.push(start.elapsed().as_secs_f64() * 1e3);
    }
    median(rounds)
}

/// The holder's limits with every rate lifted: an app's flood limits are first values, not what
/// is measured here (a 64 KiB put loop trips the default byte rate).
fn unlimited() -> DispatcherLimits {
    let calls = Rate {
        per_second: u32::MAX / 2,
        burst: u32::MAX / 2,
    };
    let octets = ByteRate {
        per_second: u64::MAX / 2,
        burst: u64::MAX / 2,
    };
    DispatcherLimits {
        put_rate: calls,
        put_rate_holder: calls,
        record_rate: calls,
        put_bytes: octets,
        put_bytes_holder: octets,
        ..DispatcherLimits::default()
    }
}

/// Microseconds of one bare 64-octet record sent over a loopback link and echoed back: the
/// link's own round trip, median of [`ROUNDS`].
async fn loopback_round_trip(calls: usize) -> f64 {
    let (near, far) = pair_with(peer_of("app"), peer_of("the-holder"));
    let echo = tokio::spawn(async move {
        while let Ok(got) = far.recv().await {
            if far.send(got.record).await.is_err() {
                break;
            }
        }
    });
    let record = Bytes::from_static(&[0u8; 64]);
    let near = &near;
    let us = per_call(calls, |_| {
        let record = record.clone();
        async move {
            near.send(record).await.unwrap();
            near.recv().await.unwrap();
        }
    })
    .await;
    echo.abort();
    us
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement: run it with --release --ignored --nocapture"]
async fn attached_calls_against_held_calls_over_the_loopback() {
    let bed = Bed::with(unlimited()).await;
    bed.rig.auth.set("app", &[(space(), Right::Write)]);
    let linked = link_node(&bed.rig, "app");
    let attached = linked.node.open(&space()).await.unwrap();
    let held = &bed.heap;

    // put (no flush) and kept of a small value.
    let value = Bytes::from_static(b"0123456789abcdef");
    let put_held = per_call(2_000, |i| {
        let value = value.clone();
        async move {
            held.put(&n(&format!("/p/{i}")), value, nosync())
                .await
                .unwrap();
        }
    })
    .await;
    let put_attached = per_call(2_000, |i| {
        let value = value.clone();
        let attached = attached.clone();
        async move {
            attached
                .put(&n(&format!("/q/{i}")), value, nosync())
                .await
                .unwrap();
        }
    })
    .await;
    let kept_held = per_call(2_000, |i| async move {
        held.kept(&n(&format!("/p/{i}"))).await.unwrap().unwrap();
    })
    .await;
    let kept_attached = per_call(2_000, |i| {
        let attached = attached.clone();
        async move {
            attached
                .kept(&n(&format!("/p/{i}")))
                .await
                .unwrap()
                .unwrap();
        }
    })
    .await;

    // A 64 KiB item: put, then kept.
    let big = Bytes::from(vec![5u8; 64 * 1024]);
    let big_put_held = per_call(200, |_| {
        let big = big.clone();
        async move {
            held.put(&n("/big/h"), big, nosync()).await.unwrap();
        }
    })
    .await;
    let big_put_attached = per_call(200, |_| {
        let big = big.clone();
        let attached = attached.clone();
        async move {
            attached.put(&n("/big/a"), big, nosync()).await.unwrap();
        }
    })
    .await;
    let big_kept_held = per_call(200, |_| async move {
        held.kept(&n("/big/h")).await.unwrap().unwrap();
    })
    .await;
    let big_kept_attached = per_call(200, |_| {
        let attached = attached.clone();
        async move {
            attached.kept(&n("/big/h")).await.unwrap().unwrap();
        }
    })
    .await;

    // A listing of 10,000 paths.
    for i in 0..10_000 {
        held.put(&n(&format!("/l/{i:05}")), value.clone(), nosync())
            .await
            .unwrap();
    }
    let list_held = listing(held, 10_000).await;
    let list_attached = listing(&attached, 10_000).await;

    println!("attach A3, loopback, release, median of {ROUNDS} rounds");
    println!(
        "  put 16 B (no flush)  held {put_held:8.1} us   attached {put_attached:8.1} us   x{:.1}",
        put_attached / put_held
    );
    println!(
        "  kept 16 B            held {kept_held:8.1} us   attached {kept_attached:8.1} us   x{:.1}",
        kept_attached / kept_held
    );
    println!(
        "  put 64 KiB (no sync) held {big_put_held:8.1} us   attached {big_put_attached:8.1} us   x{:.1}",
        big_put_attached / big_put_held
    );
    println!(
        "  kept 64 KiB          held {big_kept_held:8.1} us   attached {big_kept_attached:8.1} us   x{:.1}",
        big_kept_attached / big_kept_held
    );
    println!(
        "  get listing 10,000   held {list_held:8.1} ms   attached {list_attached:8.1} ms   x{:.1}",
        list_attached / list_held
    );
    if list_attached > 3.0 * list_held {
        println!(
            "  REPORT: the attached listing costs more than 3x the held one (no ITEMS record is invented)"
        );
    }
}

/// R17's acceptance, on one fjall store opened a second time (every real holder opens a store
/// that exists, and a reopened store syncs slower than a fresh one: heap.md §4.6):
/// - an attached `durable` put within 10% of a held one;
/// - an attached `kept` within 2 × the loopback round trip + the held `kept`.
///
/// Held and attached alternate round by round, so a drift of the disk falls on both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement: run it with --release --ignored --nocapture"]
async fn attached_durable_put_and_kept_against_held_on_a_reopened_store() {
    let dir = tempfile::tempdir().unwrap();
    let live = Engine::Fjall.live(dir.path());
    let mut dev = solo().await;
    dev.store = Arc::new(BackendStore::open_fjall(&live).unwrap());
    let (node, _) = boot(&dev, cfg()).await;
    node.create(&space(), public()).await.unwrap();
    node.close().await;
    // Let go of the first open (its lock) before the directory opens again.
    dev.store = Arc::new(ndn_sync::MemoryStore::default());
    dev.store = Arc::new(BackendStore::open_fjall(&live).unwrap());
    let (node, _) = boot(&dev, cfg()).await;
    let node = Arc::new(node);
    let held = node
        .space(&space())
        .expect("the reopened node holds the space");
    let rig = Rig::over(node.handle(), Some(Arc::clone(&node)), unlimited());
    rig.auth.set("app", &[(space(), Right::Write)]);
    let linked = link_node(&rig, "app");
    let attached = linked.node.open(&space()).await.unwrap();

    let durable = PutOptions {
        durable: Some(true),
        pieces: false,
    };
    let value = Bytes::from_static(&[7u8; 64]);
    let (mut put_held, mut put_attached) = (Vec::new(), Vec::new());
    for round in 0..ROUNDS {
        let start = Instant::now();
        for i in 0..200 {
            held.put(
                &n(&format!("/d/h/{round}/{i}")),
                value.clone(),
                durable.clone(),
            )
            .await
            .unwrap();
        }
        put_held.push(start.elapsed().as_secs_f64() * 1e6 / 200.0);
        let start = Instant::now();
        for i in 0..200 {
            attached
                .put(
                    &n(&format!("/d/a/{round}/{i}")),
                    value.clone(),
                    durable.clone(),
                )
                .await
                .unwrap();
        }
        put_attached.push(start.elapsed().as_secs_f64() * 1e6 / 200.0);
    }
    let (put_held, put_attached) = (median(put_held), median(put_attached));

    let held = &held;
    let kept_held = per_call(2_000, |i| async move {
        held.kept(&n(&format!("/d/h/0/{}", i % 200)))
            .await
            .unwrap()
            .unwrap();
    })
    .await;
    let before = rig.dispatcher.stats();
    let kept_attached = per_call(2_000, |i| {
        let attached = attached.clone();
        async move {
            attached
                .kept(&n(&format!("/d/h/0/{}", i % 200)))
                .await
                .unwrap()
                .unwrap();
        }
    })
    .await;
    let after = rig.dispatcher.stats();
    let round_trip = loopback_round_trip(2_000).await;
    let kept_bound = 2.0 * round_trip + kept_held;

    println!(
        "R17 acceptance, fjall opened a 2nd time, loopback, release, median of {ROUNDS} rounds"
    );
    println!(
        "  put 64 B durable  held {put_held:8.1} us   attached {put_attached:8.1} us   {:+.1}% (target within 10%)",
        (put_attached / put_held - 1.0) * 100.0
    );
    println!(
        "  kept 64 B         held {kept_held:8.1} us   attached {kept_attached:8.1} us   bound 2 x {round_trip:.1} (round trip) + held = {kept_bound:.1} us: {}",
        if kept_attached <= kept_bound {
            "within"
        } else {
            "OVER"
        }
    );
    println!(
        "  holder replies over the kept loop: direct {}, queued {}",
        after.records_sent_direct - before.records_sent_direct,
        after.records_sent_queued - before.records_sent_queued
    );
}
