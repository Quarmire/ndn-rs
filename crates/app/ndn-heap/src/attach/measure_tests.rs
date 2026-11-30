//! What the attach link costs a call (`SHAPES-ATTACH.md` §4.9): held against attached over the
//! loopback link to a real dispatcher, for `put`, `kept`, a 10,000-path `get` listing and a
//! 64 KiB item.
//!
//! A measurement, not a gate: a timing assertion would test the machine. It prints the figures
//! (run it with `cargo test --release -p ndn-heap --features attach --lib attach::measure_tests
//! -- --ignored --nocapture`). The loopback has no socket, ring or memfd, so it costs what the
//! app side and the holder side cost (the codec, two tasks and two queues) and not what a real
//! link adds.

use std::time::{Duration, Instant};

use bytes::Bytes;

use super::auth::Right;
use super::holder_kit::Bed;
use super::limits::{DispatcherLimits, Rate};
use super::node_kit::link_node;
use crate::chan::verbs::{GetOptions, Live, Select};
use crate::node::tests::space;
use crate::space::{Heap, PutOptions};
use crate::test_kit::n;

const ROUNDS: usize = 5;

fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn nosync() -> PutOptions {
    PutOptions {
        durable: Some(false),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement: run it with --release --ignored --nocapture"]
async fn attached_calls_against_held_calls_over_the_loopback() {
    // The holder's rates are first values for an app's flood, not what is measured here.
    let unlimited = Rate {
        per_second: u32::MAX / 2,
        burst: u32::MAX / 2,
    };
    let bed = Bed::with(DispatcherLimits {
        put_rate: unlimited,
        put_rate_holder: unlimited,
        record_rate: unlimited,
        ..DispatcherLimits::default()
    })
    .await;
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
