//! What the cell of a [`Heap`](super::Heap) costs a held call.
//!
//! A measurement, not a gate: a timing assertion would test the machine. It prints the figure
//! so the cost can be read against the noise of the call itself (run it with
//! `cargo test --release -p ndn-heap --lib the_cell_costs -- --ignored --nocapture`). The cell
//! adds, to a call on a held space, one `ArcSwap` load (a wait-free read of a pointer) and, for
//! an async method, one reference count taken and dropped on the `Arc<Backend>` that call owns
//! while it runs. The cases below time `HeldHeap` and `Heap` on the same space, alternately, so
//! what differs is the cell.

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use bytes::Bytes;

use super::{Backend, Heap, HeldHeap, PutOptions};
use crate::node::tests::{boot, cfg, public, solo, space};
use crate::test_kit::n;

const ROUNDS: usize = 11;

/// The median of `samples`, in nanoseconds per call.
fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

/// Per-call nanoseconds of the pointer reads alone: what a sync method of `Heap` adds
/// (`load`), what an async one adds (`load_full`), and the loop alone as the floor.
fn load_costs(held: &HeldHeap) -> (f64, f64, f64) {
    const N: u32 = 20_000_000;
    let cell: ArcSwap<Backend> = ArcSwap::from_pointee(Backend::Held(held.clone()));
    let plain: Arc<Backend> = Arc::new(Backend::Held(held.clone()));
    let time = |each: &dyn Fn()| {
        let start = Instant::now();
        for _ in 0..N {
            each();
        }
        start.elapsed().as_nanos() as f64 / f64::from(N)
    };
    let guard = median(
        (0..ROUNDS)
            .map(|_| time(&|| drop(black_box(cell.load()))))
            .collect(),
    );
    let full = median(
        (0..ROUNDS)
            .map(|_| time(&|| drop(black_box(cell.load_full()))))
            .collect(),
    );
    let floor = median(
        (0..ROUNDS)
            .map(|_| time(&|| _ = black_box(&plain)))
            .collect(),
    );
    (guard, full, floor)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement: it prints the figure and asserts none (see the module docs)"]
async fn the_cell_costs_a_held_call_no_more_than_the_measured_noise() {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap: Heap = node.create(&space(), public()).await.unwrap();
    let held = heap.held();
    let path = n("/p");
    let value = Bytes::from_static(b"the value the calls read and write");
    let opts = PutOptions {
        durable: Some(false),
        pieces: false,
    };
    held.put(&path, value.clone(), opts.clone()).await.unwrap();

    // `kept`: no I/O, the register read under the lock; the call is shorter than a put by far.
    const KEPT: u32 = 200_000;
    let (mut direct, mut through) = (Vec::new(), Vec::new());
    for _ in 0..ROUNDS {
        let start = Instant::now();
        for _ in 0..KEPT {
            black_box(held.kept(black_box(&path)).await.unwrap());
        }
        direct.push(start.elapsed().as_nanos() as f64 / f64::from(KEPT));
        let start = Instant::now();
        for _ in 0..KEPT {
            black_box(heap.kept(black_box(&path)).await.unwrap());
        }
        through.push(start.elapsed().as_nanos() as f64 / f64::from(KEPT));
    }
    let (kept_direct, kept_through) = (median(direct), median(through));

    // `put`: sign, store, apply; not durable, so no flush is waited for.
    const PUT: u32 = 3_000;
    let (mut direct, mut through) = (Vec::new(), Vec::new());
    for _ in 0..ROUNDS {
        let start = Instant::now();
        for _ in 0..PUT {
            held.put(&path, value.clone(), opts.clone()).await.unwrap();
        }
        direct.push(start.elapsed().as_nanos() as f64 / f64::from(PUT));
        let start = Instant::now();
        for _ in 0..PUT {
            heap.put(&path, value.clone(), opts.clone()).await.unwrap();
        }
        through.push(start.elapsed().as_nanos() as f64 / f64::from(PUT));
    }
    let (put_direct, put_through) = (median(direct), median(through));

    let (guard, full, floor) = load_costs(&held);
    println!(
        "cell cost (median of {ROUNDS} rounds, ns per call):\n  \
         kept: HeldHeap {kept_direct:.1}, Heap {kept_through:.1}, cell adds {:.1}\n  \
         put:  HeldHeap {put_direct:.1}, Heap {put_through:.1}, cell adds {:.1}\n  \
         pointer reads alone: load {guard:.2}, load_full {full:.2}, empty loop {floor:.2}",
        kept_through - kept_direct,
        put_through - put_direct,
    );
    node.close().await;
}
