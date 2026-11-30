//! The local feed (docs/specs/channel.md, The verbs: a node's `get` yields its own emissions): an
//! emission reaches the `Items` of the node that made it, in process, before any frame is sealed,
//! with no receiver, no carrier and no forwarder.
//!
//! Every case runs on one node over one space it created: it is the writer and the reader.

use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;
use ndn_foundation_types::Name;

use super::items::Items;
use super::verbs::{
    Congestion, EmitError, EmitOptions, GetNotice, GetOptions, Got, Kind, Select, Trust, Window,
};
use crate::node::Node;
use crate::node::tests::{Dev, boot, cfg, public, solo, space};
use crate::space::Heap;
use crate::test_kit::n;

fn everything() -> Select {
    Select::Prefix(Name::root())
}

/// Emissions only.
fn emitted_only() -> GetOptions {
    GetOptions {
        kept: false,
        ..GetOptions::default()
    }
}

async fn solo_heap() -> (Dev, Node, Heap) {
    let dev = solo().await;
    let (node, _) = boot(&dev, cfg()).await;
    let heap = node.create(&space(), public()).await.unwrap();
    (dev, node, heap)
}

/// Everything the stream holds now, without waiting.
fn drain(items: &mut Items) -> Vec<Result<Got, GetNotice>> {
    let mut out = Vec::new();
    while let Some(Some(next)) = items.next().now_or_never() {
        out.push(next);
    }
    out
}

fn text(got: &Got) -> (String, String) {
    (
        got.path.to_string(),
        String::from_utf8_lossy(&got.bytes).into_owned(),
    )
}

fn emitted(got: &Got) -> &super::verbs::Emitted {
    match &got.kind {
        Kind::Emitted(e) => e,
        other => panic!("an emission was expected, got {other:?}"),
    }
}

/// The handoff's reproduction (TO-NDN-WORKSPACE-1 §1.1), as it was written: one node, one space, a
/// `get` with `kept: false`, an `emit` on the same space, a read with a 2 s timeout. It failed with
/// `Elapsed` before the local feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emit_reaches_the_nodes_own_get() {
    let (dev, _node, heap) = solo_heap().await;
    let mut items = heap
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..GetOptions::default()
            },
        )
        .unwrap();
    heap.emit(&n("/pos"), Bytes::from_static(b"x"), EmitOptions::latest())
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), items.next()).await;
    let got = got
        .expect("the node's own get yields its own emission within 2 s")
        .expect("the stream is open")
        .expect("an item, not a notice");
    assert_eq!(text(&got), ("/pos".to_owned(), "x".to_owned()));
    // The author is this node's device (`Got.author`), and its person.
    assert_eq!(got.author.writer, dev.name);
}

/// A node's `get` is told what the node emitted in each mode, by the mode's own rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_reliable_window_modes_over_the_local_feed() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();

    // `Latest`: the newest message per path, never an older after a newer.
    for (path, value) in [("/a", "1"), ("/b", "1"), ("/a", "2"), ("/a", "3")] {
        heap.emit(
            &n(path),
            Bytes::copy_from_slice(value.as_bytes()),
            EmitOptions::latest(),
        )
        .await
        .unwrap();
    }
    let latest: Vec<_> = drain(&mut items)
        .into_iter()
        .map(|r| text(&r.expect("items only")))
        .collect();
    assert_eq!(
        latest,
        vec![
            ("/a".to_owned(), "3".to_owned()),
            ("/b".to_owned(), "1".to_owned())
        ],
        "Latest keeps the newest per path, a replaced pair in the place it had"
    );

    // `Reliable`: every message, in the order it was emitted.
    for i in 0..20 {
        heap.emit(
            &n("/r"),
            Bytes::from(format!("{i}")),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    }
    let reliable: Vec<_> = drain(&mut items)
        .into_iter()
        .map(|r| {
            let got = r.expect("items only");
            (emitted(&got).seq, text(&got).1)
        })
        .collect();
    assert_eq!(reliable.len(), 20, "{reliable:?}");
    for (at, (seq, value)) in reliable.iter().enumerate() {
        assert_eq!(*value, at.to_string(), "in order");
        if at > 0 {
            assert_eq!(*seq, reliable[at - 1].0 + 1, "the channel's own sequences");
        }
    }

    // `Window`: the same.
    for i in 0..5 {
        heap.emit(
            &n("/w"),
            Bytes::from(format!("{i}")),
            EmitOptions::window(Window::DEFAULT),
        )
        .await
        .unwrap();
    }
    let window: Vec<_> = drain(&mut items)
        .into_iter()
        .map(|r| text(&r.expect("items only")).1)
        .collect();
    assert_eq!(window, ["0", "1", "2", "3", "4"]);
}

/// A reader asks for the modes it joins: an emission of another mode is not given to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_of_other_modes_is_given_nothing() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap
        .get(
            everything(),
            GetOptions {
                modes: super::verbs::Modes::only(super::wire::ChannelMode::Reliable),
                ..emitted_only()
            },
        )
        .unwrap();
    heap.emit(&n("/a"), Bytes::from_static(b"x"), EmitOptions::latest())
        .await
        .unwrap();
    assert!(
        drain(&mut items).is_empty(),
        "a Latest emission is not for a Reliable-only reader"
    );
    heap.emit(&n("/b"), Bytes::from_static(b"y"), EmitOptions::reliable())
        .await
        .unwrap();
    let got: Vec<_> = drain(&mut items)
        .into_iter()
        .map(|r| text(&r.unwrap()))
        .collect();
    assert_eq!(got, [("/b".to_owned(), "y".to_owned())]);
}

/// A path filter is the reader's: a message outside the selector is not queued for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_selector_filters_the_local_feed() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut under = heap.get(Select::Prefix(n("/in")), emitted_only()).unwrap();
    let mut all = heap.get(everything(), emitted_only()).unwrap();
    for path in ["/in/a", "/out/b"] {
        heap.emit(&n(path), Bytes::from_static(b"x"), EmitOptions::latest())
            .await
            .unwrap();
    }
    let under: Vec<_> = drain(&mut under)
        .into_iter()
        .map(|r| text(&r.unwrap()).0)
        .collect();
    assert_eq!(under, ["/in/a"]);
    assert_eq!(drain(&mut all).len(), 2);
}

/// A payload that weighs an eighth of a `Block` reader's 1 MiB queue (its octets and an entry's
/// overhead): eight fit, a ninth waits.
fn eighth() -> Bytes {
    Bytes::from(vec![
        7u8;
        super::fifo::QUEUE_BYTES / 8
            - super::fifo::ENTRY_OVERHEAD
    ])
}

/// `Block`: a full queue of the reader holds the emission back until the reader reads (the
/// queue is 1 MiB); nothing is lost, and the order stands. `Drop`: the oldest are discarded and
/// the reader is told how many.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_waits_for_room_and_drop_tells_lagged() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut blocking = heap.get(everything(), emitted_only()).unwrap();
    let chunk = eighth();
    // Eight of them fill the 1 MiB queue exactly (each weighs its payload and an entry's overhead).
    for i in 0..8 {
        let path = n(&format!("/m{i}"));
        tokio::time::timeout(
            Duration::from_secs(2),
            heap.emit(&path, chunk.clone(), EmitOptions::reliable()),
        )
        .await
        .expect("room until the bound")
        .unwrap();
    }
    let late = n("/m8");
    let mut ninth = Box::pin(heap.emit(&late, chunk.clone(), EmitOptions::reliable()));
    assert!(
        ninth.as_mut().now_or_never().is_none(),
        "a full queue of a Block reader holds the emission back"
    );
    // Reading one frees room: the held emission is made, behind the eight.
    let first = blocking.next().await.unwrap().unwrap();
    assert_eq!(first.path, n("/m0"));
    tokio::time::timeout(Duration::from_secs(2), ninth)
        .await
        .expect("room again: the emission goes")
        .unwrap();
    let rest: Vec<_> = drain(&mut blocking)
        .into_iter()
        .map(|r| r.unwrap().path.to_string())
        .collect();
    assert_eq!(rest.len(), 8, "nothing lost");
    assert_eq!(rest[0], "/m1");
    assert_eq!(rest[7], "/m8");

    // A `Drop` reader discards the oldest and says so.
    drop(blocking);
    let mut dropping = heap
        .get(
            everything(),
            GetOptions {
                congestion: Congestion::Drop,
                ..emitted_only()
            },
        )
        .unwrap();
    for i in 0..12 {
        let path = n(&format!("/d{i}"));
        tokio::time::timeout(
            Duration::from_secs(2),
            heap.emit(&path, chunk.clone(), EmitOptions::reliable()),
        )
        .await
        .expect("a Drop reader never holds the emission")
        .unwrap();
    }
    let seen = drain(&mut dropping);
    let lagged: u64 = seen
        .iter()
        .filter_map(|r| match r {
            Err(GetNotice::Lagged { missed }) => Some(*missed),
            _ => None,
        })
        .sum();
    let items: Vec<_> = seen
        .iter()
        .filter_map(|r| r.as_ref().ok().map(|g| g.path.to_string()))
        .collect();
    assert_eq!(lagged as usize + items.len(), 12, "{seen:?}");
    assert!(lagged > 0, "the queue holds 1 MiB: {seen:?}");
    assert_eq!(items.last().unwrap(), "/d11", "the newest are kept");
    assert!(
        matches!(seen[0], Err(GetNotice::Lagged { .. })),
        "the notice stands where the messages went"
    );
}

/// An emitter that never waits (`Drop`) cannot be held by a reader that never loses (`Block`):
/// the emission is refused `Congested`, which says so and to retry, and reaches nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropping_emitter_is_refused_by_a_full_blocking_reader() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let chunk = eighth();
    for i in 0..8 {
        heap.emit(
            &n(&format!("/m{i}")),
            chunk.clone(),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    }
    let refused = heap
        .emit(
            &n("/late"),
            chunk.clone(),
            EmitOptions::reliable().on_congestion(Congestion::Drop),
        )
        .await;
    assert!(
        matches!(refused, Err(EmitError::Congested { .. })),
        "{refused:?}"
    );
    assert_eq!(
        drain(&mut items).len(),
        8,
        "the refused emission reached nobody"
    );
}

/// A reader that is dropped frees an emission that waited for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_reader_frees_a_waiting_emission() {
    let (_dev, _node, heap) = solo_heap().await;
    let items = heap.get(everything(), emitted_only()).unwrap();
    let chunk = eighth();
    for i in 0..8 {
        heap.emit(
            &n(&format!("/m{i}")),
            chunk.clone(),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    }
    let late = n("/m8");
    let mut waiting = Box::pin(heap.emit(&late, chunk, EmitOptions::reliable()));
    assert!(waiting.as_mut().now_or_never().is_none());
    drop(items);
    tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .expect("no reader: no wait")
        .unwrap();
}

/// A local item is the node's own: it is given as verified, a `Trust::Verified` reader takes it at
/// once (no checkpoint to wait for: the node signed it and it never left the process), and a
/// `Prompt` reader is told the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_item_is_verified_and_a_verified_items_takes_it_at_once() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut verified = heap
        .get(
            everything(),
            GetOptions {
                trust: Trust::Verified,
                ..emitted_only()
            },
        )
        .unwrap();
    let mut prompt = heap.get(everything(), emitted_only()).unwrap();
    heap.emit(&n("/v"), Bytes::from_static(b"x"), EmitOptions::latest())
        .await
        .unwrap();
    let got = drain(&mut verified);
    assert_eq!(got.len(), 1, "no checkpoint is waited for: {got:?}");
    assert!(emitted(got[0].as_ref().unwrap()).verified);
    let got = drain(&mut prompt);
    assert_eq!(got.len(), 1);
    assert!(emitted(got[0].as_ref().unwrap()).verified);
}

/// The sender with no receiver and no carrier sends nothing (no frame, counted unrouted), and the
/// node's own reader still has the message: the local feed is not a frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emission_with_no_receiver_and_no_carrier_reaches_the_local_reader() {
    let (_dev, node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    for mode in [
        EmitOptions::latest(),
        EmitOptions::reliable(),
        EmitOptions::window(Window::DEFAULT),
    ] {
        heap.emit(&n("/q"), Bytes::from_static(b"x"), mode)
            .await
            .unwrap();
    }
    assert_eq!(drain(&mut items).len(), 3);
    let stats = &node.inner.chan.tx.stats;
    assert_eq!(
        stats.datagram_frames.get() + stats.stream_frames.get(),
        0,
        "no frame was sealed or sent"
    );
    assert_eq!(stats.unrouted.get(), 3, "each emission had nowhere to go");
}

/// What was emitted before a `get` was opened is not given to it: the feed is live, not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_get_opened_after_the_emission_is_given_nothing_of_it() {
    let (_dev, _node, heap) = solo_heap().await;
    heap.emit(
        &n("/early"),
        Bytes::from_static(b"x"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    assert!(drain(&mut items).is_empty());
    heap.emit(
        &n("/late"),
        Bytes::from_static(b"y"),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    let got: Vec<_> = drain(&mut items)
        .into_iter()
        .map(|r| text(&r.unwrap()).0)
        .collect();
    assert_eq!(got, ["/late"], "only what was emitted after it was opened");
}

/// The node's own is slot 0; the feed of a channel in another slot (an attached app's) gives its
/// items that slot, with the channel's own sequences, and two slots' messages at one path are
/// two items, never one replacing the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_item_carries_its_slot() {
    let (dev, node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    heap.emit(&n("/own"), Bytes::from_static(b"x"), EmitOptions::latest())
        .await
        .unwrap();
    let own = drain(&mut items).remove(0).unwrap();
    assert_eq!(emitted(&own).slot, 0, "the device's own node is slot 0");

    let author = super::verbs::Author::shared(n("/alice"), dev.name.clone());
    let set = node.inner.chan.rx.sink_set();
    let feeds: Vec<_> = [1u16, 2]
        .into_iter()
        .map(|slot| {
            super::local::Local::new(
                set.clone(),
                space(),
                super::wire::ChannelMode::Latest,
                author.clone(),
                slot,
            )
        })
        .collect();
    for (at, feed) in feeds.iter().enumerate() {
        let channel = 0x100 + at as u64;
        feed.deliver(
            &feed.sinks(),
            channel,
            &n("/same"),
            &Bytes::from_static(b"y"),
            7,
        );
    }
    let got: Vec<_> = drain(&mut items)
        .into_iter()
        .map(|r| {
            let got = r.unwrap();
            (emitted(&got).slot, emitted(&got).seq)
        })
        .collect();
    assert_eq!(got, [(1, 7), (2, 7)], "per (slot, path): both deliver");
}

// ---- the review of the local feed ----------------------------------------------------------

/// A buffer that says when it is freed.
struct Pinned(Vec<u8>, std::sync::Arc<std::sync::atomic::AtomicBool>);

impl AsRef<[u8]> for Pinned {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        self.1.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

fn freed_flag() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
}

fn is_freed(flag: &std::sync::Arc<std::sync::atomic::AtomicBool>) -> bool {
    flag.load(std::sync::atomic::Ordering::SeqCst)
}

/// A remote sender picks its own session id (channel.md §3.3), and the receiver checks it against
/// the other sessions, never against this node's own channels. One that claims the id of this
/// node's own channel and a sequence far ahead must not make this node's own emissions `Stale` in
/// its own `get`: the local feed and the sessions are different key domains of one queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_session_with_the_nodes_own_channel_id_cannot_make_its_items_stale() {
    let (_dev, node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    heap.emit(&n("/warm"), Bytes::from_static(b"w"), EmitOptions::latest())
        .await
        .unwrap();
    assert_eq!(drain(&mut items).len(), 1);
    let own = node
        .inner
        .chan
        .tx
        .get(&space(), super::wire::ChannelMode::Latest, 0)
        .expect("the node's own channel exists after its first emission")
        .id();

    // The remote session: the victim's own channel id, name ids 0 to 8, sequence 2^62.
    let sinks: Vec<_> = node.inner.chan.rx.sink_set().lock().clone();
    let hostile = super::verbs::Author::shared(n("/mallory"), n("/mallory/dev"));
    for id in 0..=8u32 {
        let mut out = [super::items::Out {
            pair: super::latest::Pair::remote(own, id, 0),
            seq: 1 << 62,
            weight: 1,
            got: Some(Got {
                path: n(&format!("/theirs{id}")),
                bytes: Bytes::from_static(b"m"),
                author: hostile.clone(),
                kind: Kind::Emitted(super::verbs::Emitted {
                    seq: 1 << 62,
                    slot: 0,
                    stands: None,
                    verified: false,
                }),
            }),
        }];
        for sink in &sinks {
            sink.deliver(super::wire::ChannelMode::Latest, &mut out, true);
        }
    }
    assert_eq!(drain(&mut items).len(), 9, "the hostile items are theirs");

    heap.emit(&n("/a"), Bytes::from_static(b"1"), EmitOptions::latest())
        .await
        .unwrap();
    heap.emit(&n("/b"), Bytes::from_static(b"2"), EmitOptions::latest())
        .await
        .unwrap();
    let mine: Vec<_> = drain(&mut items)
        .into_iter()
        .map(|r| text(&r.expect("an item, not a notice")))
        .collect();
    assert_eq!(
        mine,
        [
            ("/a".to_owned(), "1".to_owned()),
            ("/b".to_owned(), "2".to_owned())
        ],
        "both of this node's own emissions reach its own get"
    );
}

/// The 255-octet bound on a name is the emission's, not the wire's: an emission with no receiver
/// is refused as one with a receiver is, and reaches no local reader.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_name_is_refused_with_no_receiver_and_reaches_no_local_reader() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let long = n(&format!("/{}", "a".repeat(300)));
    for (mode, opts) in [
        ("latest", EmitOptions::latest()),
        ("reliable", EmitOptions::reliable()),
        ("window", EmitOptions::window(Window::DEFAULT)),
    ] {
        let refused = heap.emit(&long, Bytes::from_static(b"x"), opts).await;
        assert!(
            matches!(
                refused,
                Err(EmitError::TooLarge {
                    what: "name",
                    max: 255,
                    ..
                })
            ),
            "{mode}: {refused:?}"
        );
    }
    assert!(
        drain(&mut items).is_empty(),
        "a refused emission reached nobody"
    );
}

/// A queued local item is charged what it pins: a small slice of a large buffer is copied, so the
/// buffer is freed when the emitter lets go of it, and the queue's 1 MiB is not a fiction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_small_slice_of_a_large_buffer_does_not_pin_the_buffer_in_the_queue() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    for (at, opts) in [EmitOptions::latest(), EmitOptions::reliable()]
        .into_iter()
        .enumerate()
    {
        let flag = freed_flag();
        let big = Bytes::from_owner(Pinned(vec![9u8; 4 << 20], flag.clone()));
        let small = big.slice(100..116);
        heap.emit(&n(&format!("/p{at}")), small, opts)
            .await
            .unwrap();
        drop(big);
        assert!(
            is_freed(&flag),
            "mode {at}: the queued item holds 4 MiB for 16 octets"
        );
        let got = items.next().await.unwrap().unwrap();
        assert_eq!(&got.bytes[..], &[9u8; 16][..]);
    }
}

/// A `Block` reader that is not full is not given a message that would take its queue far past
/// the bound: the emission waits until the queue is empty and is then queued alone, so the queue
/// holds at most one message over 1 MiB, and only when it holds nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_reader_is_not_given_an_oversized_message_on_top_of_a_queue() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    heap.emit(
        &n("/first"),
        Bytes::from(vec![1u8; 600 * 1024]),
        EmitOptions::reliable(),
    )
    .await
    .unwrap();
    let big = Bytes::from(vec![2u8; 3 << 20]);
    let big_path = n("/big");
    let mut held = Box::pin(heap.emit(&big_path, big, EmitOptions::reliable()));
    assert!(
        held.as_mut().now_or_never().is_none(),
        "the queue is not full, yet it has no room for 3 MiB: the emission waits"
    );
    let first = items.next().await.unwrap().unwrap();
    assert_eq!(first.path, n("/first"));
    tokio::time::timeout(Duration::from_secs(2), held)
        .await
        .expect("an empty queue takes one message over the bound")
        .unwrap();
    // The queue now holds that one message over its bound: nothing else joins it.
    let after_path = n("/after");
    let mut after = Box::pin(heap.emit(
        &after_path,
        Bytes::from_static(b"y"),
        EmitOptions::reliable(),
    ));
    assert!(
        after.as_mut().now_or_never().is_none(),
        "a queue over its bound takes nothing more"
    );
    let big = items.next().await.unwrap().unwrap();
    assert_eq!((big.path, big.bytes.len()), (n("/big"), 3 << 20));
    tokio::time::timeout(Duration::from_secs(2), after)
        .await
        .expect("room again")
        .unwrap();
}

/// What a reader queued is freed when the reader is dropped, though the sender's cache of readers
/// still names it, and the cache is dropped when the channel closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_reader_and_a_closed_channel_hold_nothing_of_the_local_feed() {
    let (_dev, node, heap) = solo_heap().await;
    let items = heap.get(everything(), emitted_only()).unwrap();
    let flag = freed_flag();
    let big = Bytes::from_owner(Pinned(vec![3u8; 300 * 1024], flag.clone()));
    heap.emit(&n("/q"), big, EmitOptions::reliable())
        .await
        .unwrap();
    assert!(
        !is_freed(&flag),
        "the reader holds the message it was given"
    );
    let sink = std::sync::Arc::downgrade(&node.inner.chan.rx.sink_set().lock()[0]);
    drop(items);
    assert!(
        is_freed(&flag),
        "a reader that is gone holds none of what was queued for it"
    );
    node.inner
        .chan_close_space(&space(), crate::chan::delegate::EndWhy::Closing);
    assert!(sink.upgrade().is_none(), "a closed channel names no reader");
}

// ---- the reader's wake (local.rs, `ReaderWaker`) -----------------------------------------------

/// A waker that counts its wakes.
#[derive(Default)]
struct Wakes(std::sync::atomic::AtomicUsize);

impl futures::task::ArcWake for Wakes {
    fn wake_by_ref(arc_self: &std::sync::Arc<Self>) {
        arc_self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Wakes {
    fn count(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Poll `items` with the counting waker `wakes` until it is pending (which registers the waker),
/// and return what it gave.
fn read_all(items: &mut Items, wakes: &std::sync::Arc<Wakes>) -> Vec<Got> {
    use futures::StreamExt;
    let waker = futures::task::waker(std::sync::Arc::clone(wakes));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut got = Vec::new();
    while let std::task::Poll::Ready(Some(next)) = items.poll_next_unpin(&mut cx) {
        got.push(next.expect("items only"));
    }
    got
}

/// An emission that finds the reader parked, with no traffic before it and none after it, wakes
/// the reader: a deferral never strands a message (only a message that follows another within the
/// gap is deferred, and then a flush armed at the deferral wakes the reader). In every mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_isolated_emission_wakes_a_parked_reader_with_no_second_emission() {
    let (_dev, _node, heap) = solo_heap().await;
    for (at, opts) in [
        EmitOptions::latest(),
        EmitOptions::reliable(),
        EmitOptions::window(Window::DEFAULT),
    ]
    .into_iter()
    .enumerate()
    {
        let mut items = heap.get(everything(), emitted_only()).unwrap();
        let reader = tokio::spawn(async move { items.next().await });
        // The reader parks on an empty queue.
        tokio::time::sleep(Duration::from_millis(50)).await;
        heap.emit(&n("/solo"), Bytes::from_static(b"1"), opts)
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .unwrap_or_else(|_| panic!("mode {at}: the parked reader was not woken"))
            .unwrap()
            .expect("the stream is open")
            .expect("an item");
        assert_eq!(text(&got), ("/solo".to_owned(), "1".to_owned()));
    }
}

/// A flood of emissions into a reader that parks after each drain wakes it far less than once per
/// message, and the last of the flood reaches the parked reader with no emission after it: the
/// flush armed when the wake was deferred delivers it. Virtual time: nothing but the flush moves
/// the clock, so the wake count is exact, not a timing. `Reliable` and `Latest`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_flood_wakes_the_reader_far_less_than_it_pushes_and_the_last_message_arrives() {
    const N: usize = 3000;
    let (_dev, _node, heap) = solo_heap().await;
    for (name, opts) in [
        ("reliable", EmitOptions::reliable()),
        ("latest", EmitOptions::latest()),
    ] {
        let mut items = heap.get(everything(), emitted_only()).unwrap();
        let wakes = std::sync::Arc::new(Wakes::default());
        assert!(read_all(&mut items, &wakes).is_empty());
        let mut seen = 0;
        let mut woken = 0;
        for i in 0..N {
            heap.emit(
                &n(&format!("/{name}/{i}")),
                Bytes::from(i.to_string()),
                opts,
            )
            .await
            .unwrap();
            if wakes.count() > woken {
                woken = wakes.count();
                seen += read_all(&mut items, &wakes).len();
            }
        }
        assert!(
            wakes.count() * 10 < N,
            "{name}: {} wakes for {N} messages",
            wakes.count()
        );
        // Nothing is emitted from here on: the reader, parked after its last drain, is woken by
        // the flush armed when its wake was deferred, and finds the rest.
        let before = wakes.count();
        // More than the gap and the timer's millisecond: the flush's sleep ends before this one.
        tokio::time::sleep(super::local::WAKE_GAP + Duration::from_millis(10)).await;
        assert!(
            wakes.count() > before,
            "{name}: the deferred wake was never delivered"
        );
        seen += read_all(&mut items, &wakes).len();
        assert_eq!(seen, N, "{name}: every message reached the reader");
    }
}

/// An emission after a quiet gap longer than the wake gap wakes the reader at once, before `emit`
/// returns (no flush, no added latency), exactly once.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_emission_after_a_quiet_gap_wakes_the_reader_before_emit_returns() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let wakes = std::sync::Arc::new(Wakes::default());
    for round in 0..3 {
        assert!(read_all(&mut items, &wakes).is_empty());
        tokio::time::sleep(super::local::WAKE_GAP * 2).await;
        let before = wakes.count();
        heap.emit(&n("/q"), Bytes::from_static(b"1"), EmitOptions::reliable())
            .await
            .unwrap();
        assert_eq!(
            wakes.count(),
            before + 1,
            "round {round}: woken at once, exactly once"
        );
        assert_eq!(read_all(&mut items, &wakes).len(), 1);
    }
}

/// A reader that is not parked (no waker registered: it is running) is not woken and nothing is
/// armed for it: when it looks it finds what was queued.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_running_reader_is_not_woken_and_finds_what_was_queued() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let wakes = std::sync::Arc::new(Wakes::default());
    for i in 0..10 {
        heap.emit(
            &n("/r"),
            Bytes::from(i.to_string()),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    }
    tokio::time::sleep(super::local::WAKE_GAP * 3).await;
    assert_eq!(wakes.count(), 0, "no waker was registered: nobody woken");
    assert_eq!(read_all(&mut items, &wakes).len(), 10);
}

/// An emitter that waits for the reader's room wakes the reader at once: a reader parked behind a
/// deferred wake does not hold a full queue, and the emitter with it, for the gap.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_emitter_that_waits_for_room_wakes_a_parked_reader_at_once() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let wakes = std::sync::Arc::new(Wakes::default());
    assert!(read_all(&mut items, &wakes).is_empty());
    let chunk = Bytes::from(vec![7u8; 300 * 1024]);
    // The first emission wakes the reader at once; it reads and parks again.
    heap.emit(&n("/f"), chunk.clone(), EmitOptions::reliable())
        .await
        .unwrap();
    assert_eq!(read_all(&mut items, &wakes).len(), 1);
    // Three more fit in the 1 MiB queue and their wakes are deferred (the clock is frozen).
    for _ in 0..3 {
        heap.emit(&n("/f"), chunk.clone(), EmitOptions::reliable())
            .await
            .unwrap();
    }
    assert_eq!(wakes.count(), 1, "the three pushes are deferred");
    // The fifth has no room: it waits, and the reader is woken by it, not by the flush.
    let path = n("/f");
    let mut held = Box::pin(heap.emit(&path, chunk.clone(), EmitOptions::reliable()));
    assert!(held.as_mut().now_or_never().is_none(), "the queue is full");
    assert_eq!(wakes.count(), 2, "the waiting emitter woke the reader");
    assert_eq!(read_all(&mut items, &wakes).len(), 3);
    tokio::time::timeout(Duration::from_secs(1), held)
        .await
        .expect("room again")
        .unwrap();
}

/// A clock reading older than the last wake (another thread woke the reader after this one read
/// the clock) is an age of nothing: the wake is deferred for the whole gap, and no subtraction
/// goes below zero (a panic here, with the flush armed and never spawned, would strand the reader).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_clock_reading_older_than_the_last_wake_defers_for_the_gap_and_wakes_the_reader() {
    use super::local::ReaderWaker;
    let waker = std::sync::Arc::new(ReaderWaker::new());
    let wakes = std::sync::Arc::new(Wakes::default());
    let w = futures::task::waker(std::sync::Arc::clone(&wakes));
    waker.register(&w);
    waker.coalesce_at(2_000_000);
    assert_eq!(wakes.count(), 1, "the first wake is at once");
    waker.register(&w);
    // Read before the wake just made: older than `last`.
    waker.coalesce_at(1_990_000);
    assert_eq!(wakes.count(), 1, "deferred");
    tokio::time::sleep(super::local::WAKE_GAP + Duration::from_millis(10)).await;
    assert_eq!(wakes.count(), 2, "the flush woke the reader");
}

/// A flush that cannot run to its end (its runtime is dropped with the sleep pending) disarms
/// itself and wakes the reader it was armed for, and a later push arms again: `armed` is never
/// left set with no flush behind it.
#[test]
fn a_flush_whose_runtime_is_dropped_wakes_the_reader_and_disarms() {
    use super::local::ReaderWaker;
    let build = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    };
    let waker = std::sync::Arc::new(ReaderWaker::new());
    let wakes = std::sync::Arc::new(Wakes::default());
    let w = futures::task::waker(std::sync::Arc::clone(&wakes));
    let first = build();
    first.block_on(async {
        waker.register(&w);
        waker.coalesce_at(1_000);
        waker.register(&w);
        waker.coalesce_at(1_010);
    });
    assert_eq!(wakes.count(), 1, "the second wake is deferred to a flush");
    drop(first);
    assert_eq!(
        wakes.count(),
        2,
        "the dropped flush woke the reader it held"
    );
    // A later push arms a new flush, which runs.
    let second = build();
    second.block_on(async {
        waker.register(&w);
        waker.coalesce_at(0);
        tokio::time::sleep(super::local::WAKE_GAP + Duration::from_millis(10)).await;
    });
    assert_eq!(
        wakes.count(),
        3,
        "a push after the drop armed a flush again"
    );
}

/// A push where no flush can be spawned (no runtime) leaves nothing armed: the next push, with a
/// runtime, arms and delivers.
#[test]
fn a_push_that_cannot_spawn_its_flush_leaves_nothing_armed() {
    use super::local::ReaderWaker;
    let waker = std::sync::Arc::new(ReaderWaker::new());
    let wakes = std::sync::Arc::new(Wakes::default());
    let w = futures::task::waker(std::sync::Arc::clone(&wakes));
    waker.register(&w);
    waker.coalesce_at(1_000);
    waker.register(&w);
    let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        waker.coalesce_at(1_010);
    }));
    assert!(
        spawned.is_err(),
        "there is no runtime to spawn the flush on"
    );
    let before = wakes.count();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        waker.register(&w);
        waker.coalesce_at(0);
        tokio::time::sleep(super::local::WAKE_GAP + Duration::from_millis(10)).await;
    });
    assert!(
        wakes.count() > before,
        "a push after the failed spawn armed a flush that woke the reader"
    );
}

// ---- what the feed does with the sender's payload -----------------------------------------------

/// The feed borrows the sender's payload: a payload it copies (at most 16 KiB, item 9) costs one
/// allocation, the copy, and no clone of the sender's `Bytes` (a clone of one that is a vector's
/// allocates the shared header, and the sender's buffer stays shared until the message is
/// written); a larger payload is shared with the reader (the same octets, a clone).
#[test]
fn the_feed_borrows_a_payload_it_copies_and_shares_one_it_does_not() {
    use std::sync::Arc;

    use super::alloc_probe::count_allocations;
    use super::items::Sink;
    use super::local::{Local, SinkSet};
    use super::verbs::{Author, Modes};
    use super::wire::ChannelMode;

    let set = Arc::new(SinkSet::default());
    let sink = Arc::new(Sink::new(
        space(),
        everything(),
        Modes::only(ChannelMode::Reliable),
        Congestion::Block,
        Trust::Prompt,
    ));
    set.add(Arc::clone(&sink));
    let feed = Local::new(
        set,
        space(),
        ChannelMode::Reliable,
        Author::shared(n("/person"), n("/device")),
        0,
    );
    let sinks = feed.sinks();
    let path = n("/a");
    // The queue's own growth, once.
    feed.deliver(&sinks, 1, &path, &Bytes::from(vec![0u8; 8]), 0);
    sink.queued();
    for (len, shared) in [
        (1usize, false),
        (8, false),
        (100, false),
        (16 * 1024, false),
        (16 * 1024 + 1, true),
        (64 * 1024, true),
    ] {
        let payload = Bytes::from(vec![5u8; len]);
        let ((), allocations) = count_allocations(|| feed.deliver(&sinks, 1, &path, &payload, 1));
        let got = sink.queued();
        assert_eq!(got.len(), 1, "{len} octets: one item");
        assert_eq!(&got[0].bytes[..], &payload[..], "{len} octets: the octets");
        assert_eq!(
            got[0].bytes.as_ptr() == payload.as_ptr(),
            shared,
            "{len} octets: shared exactly when it is over the copy limit"
        );
        // A copy is one allocation. A shared payload is a clone, which allocates at most the
        // shared header a vector's `Bytes` gets when it is first cloned.
        assert!(allocations <= 1, "{len} octets: {allocations} allocations");
        assert!(
            shared || allocations == 1,
            "{len} octets: a copy allocates once"
        );
    }
}

/// The channel keeps the readers it selected between emissions and selects again when the set of
/// readers changed: a reader opened between two emissions is given the second and not the first,
/// and a reader that was dropped is not given the third and is not kept alive by the channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_channels_kept_readers_follow_the_nodes_readers() {
    let (_dev, node, heap) = solo_heap().await;
    let mut first = heap.get(everything(), emitted_only()).unwrap();
    let path = n("/k");
    let emit =
        |value: &'static [u8]| heap.emit(&path, Bytes::from_static(value), EmitOptions::reliable());
    emit(b"1").await.unwrap();
    let mut second = heap.get(everything(), emitted_only()).unwrap();
    emit(b"2").await.unwrap();
    let sink = std::sync::Arc::downgrade(&node.inner.chan.rx.sink_set().lock()[0]);
    drop(first.next().now_or_never());
    let seen = |items: &mut Items| -> Vec<String> {
        drain(items)
            .into_iter()
            .map(|r| text(&r.expect("items only")).1)
            .collect()
    };
    // `first` read "1" above; what it holds now is "2".
    assert_eq!(seen(&mut first), ["2"], "the first reader had 1, then 2");
    assert_eq!(seen(&mut second), ["2"], "the second was opened after 1");
    drop(first);
    emit(b"3").await.unwrap();
    assert!(
        sink.upgrade().is_none(),
        "the channel selected again and let go of the reader that was dropped"
    );
    assert_eq!(seen(&mut second), ["3"]);
}

// ---- the emitting side of the feed: one pass for the check and the push -------------------------

/// A `Reliable` reader of `space()` with the given congestion, in `set`.
fn reader_in(
    set: &std::sync::Arc<super::local::SinkSet>,
    congestion: Congestion,
) -> std::sync::Arc<super::items::Sink> {
    use super::items::Sink;
    use super::verbs::Modes;
    use super::wire::ChannelMode;

    let sink = std::sync::Arc::new(Sink::new(
        space(),
        everything(),
        Modes::only(ChannelMode::Reliable),
        congestion,
        Trust::Prompt,
    ));
    set.add(std::sync::Arc::clone(&sink));
    sink
}

/// The feed of a `Reliable` channel of `space()` over `set`.
fn reliable_feed(set: &std::sync::Arc<super::local::SinkSet>) -> super::local::Local {
    use super::verbs::Author;
    use super::wire::ChannelMode;

    super::local::Local::new(
        std::sync::Arc::clone(set),
        space(),
        ChannelMode::Reliable,
        Author::shared(n("/person"), n("/device")),
        0,
    )
}

/// An emission that a `Block` reader holds back changes nothing for any other reader: the room is
/// asked of every reader before any is given anything, so the reader with room is given the
/// message once, when the full one has made room, and not before (and the emission takes no
/// sequence while it waits).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_with_no_room_holds_back_the_emission_for_every_reader() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut full = heap.get(everything(), emitted_only()).unwrap();
    let mut open = heap.get(everything(), emitted_only()).unwrap();
    let chunk = eighth();
    for i in 0..8 {
        heap.emit(
            &n(&format!("/m{i}")),
            chunk.clone(),
            EmitOptions::reliable(),
        )
        .await
        .unwrap();
    }
    // `open` reads everything: it has room, `full` does not.
    assert_eq!(drain(&mut open).len(), 8);
    let late = n("/m8");
    let mut ninth = Box::pin(heap.emit(&late, chunk.clone(), EmitOptions::reliable()));
    for _ in 0..3 {
        assert!(ninth.as_mut().now_or_never().is_none(), "held back");
        assert!(
            drain(&mut open).is_empty(),
            "the reader with room is given nothing while another has none"
        );
    }
    let first = full.next().await.unwrap().unwrap();
    assert_eq!(first.path, n("/m0"));
    tokio::time::timeout(Duration::from_secs(2), ninth)
        .await
        .expect("room again")
        .unwrap();
    let given: Vec<Got> = drain(&mut open).into_iter().map(Result::unwrap).collect();
    assert_eq!(given.len(), 1, "given once, after the wait");
    assert_eq!(given[0].path, n("/m8"));
    assert_eq!(
        emitted(&given[0]).seq,
        emitted(&first).seq + 8,
        "no sequence was taken while it waited"
    );
    let rest: Vec<Got> = drain(&mut full).into_iter().map(Result::unwrap).collect();
    assert_eq!(rest.len(), 8);
    assert_eq!(emitted(&rest[7]).seq, emitted(&first).seq + 8);
}

/// The same at the feed's own level, with two readers in one set: while one blocks, `deliver` is
/// not called and the other holds nothing; a reader that is closed, or dropping, never blocks.
#[test]
fn the_feed_asks_every_reader_before_it_gives_any_and_a_closed_reader_blocks_nothing() {
    use super::fifo::QUEUE_BYTES;
    use super::local::Local;

    let set = std::sync::Arc::new(super::local::SinkSet::default());
    let feed = reliable_feed(&set);
    let full = reader_in(&set, Congestion::Block);
    let open = reader_in(&set, Congestion::Block);
    let dropping = reader_in(&set, Congestion::Drop);
    let path = n("/a");
    let chunk = eighth();
    for seq in 0..8 {
        let sinks = feed.sinks();
        assert!(Local::blocked_by(&sinks, &path, chunk.len()).is_none());
        feed.deliver(&sinks, 1, &path, &chunk, seq);
        // Only `open` reads: `full` and `dropping` keep what they were given.
        assert_eq!(open.queued().len(), 1);
    }
    assert_eq!(full.charged(), QUEUE_BYTES, "eight fill the bound exactly");
    let sinks = feed.sinks();
    assert_eq!(sinks.len(), 3);
    let blocked = Local::blocked_by(&sinks, &path, chunk.len()).expect("`full` has no room");
    assert!(std::sync::Arc::ptr_eq(&blocked, &full));
    assert!(open.queued().is_empty(), "asking gave `open` nothing");
    // A small message does not fit either: the bound is the charged octets.
    assert!(Local::blocked_by(&sinks, &path, 1).is_some());
    // A reader that is closed never makes an emitter wait; one that is dropped neither.
    full.close();
    assert!(Local::blocked_by(&sinks, &path, chunk.len()).is_none());
    full.cancel();
    assert_eq!(full.charged(), 0);
    assert_eq!(
        dropping.queued().len(),
        8,
        "a dropping reader was given them"
    );
}

/// A reader added or removed between two emissions is seen by the second; `release` lets go of
/// every reader; a view taken earlier is the view it was.
#[test]
fn a_reader_added_or_removed_between_two_emissions_is_seen_by_the_next_and_release_drops_them() {
    use std::sync::Arc;

    let set = Arc::new(super::local::SinkSet::default());
    let feed = reliable_feed(&set);
    let path = n("/a");
    let x = Bytes::from_static(b"x");
    assert!(feed.sinks().is_empty());
    feed.deliver(&feed.sinks(), 1, &path, &x, 0);

    let a = reader_in(&set, Congestion::Block);
    let before = feed.sinks();
    assert_eq!(before.len(), 1);
    let b = reader_in(&set, Congestion::Block);
    assert_eq!(before.len(), 1, "a view taken earlier is the view it was");
    drop(before);
    feed.deliver(&feed.sinks(), 1, &path, &x, 1);
    assert_eq!((a.queued().len(), b.queued().len()), (1, 1), "both saw it");

    set.remove(&a);
    let after = feed.sinks();
    assert_eq!(after.len(), 1);
    assert!(Arc::ptr_eq(&after[0], &b));
    feed.deliver(&after, 1, &path, &x, 2);
    drop(after);
    assert_eq!(
        (a.queued().len(), b.queued().len()),
        (0, 1),
        "a was removed"
    );

    // The feed names `b` until it selects again or lets go.
    let weak = Arc::downgrade(&b);
    set.remove(&b);
    drop(b);
    assert!(weak.upgrade().is_some(), "the cached view names it");
    feed.release();
    assert!(weak.upgrade().is_none(), "release lets go of the readers");
    assert!(feed.sinks().is_empty());
}

/// The check and the push, with a reader that pops at any moment between them: an emitter that
/// asks the room and then gives the message (the order `enqueue` uses) loses no message and gives
/// none twice, however the reader's reads fall between the two, and the queue never passes its
/// bound (one emitter: what the check let through fits).
#[test]
fn a_reader_that_pops_between_the_check_and_the_push_loses_and_repeats_nothing() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::fifo::QUEUE_BYTES;
    use super::local::Local;

    const N: u64 = 30_000;
    let set = Arc::new(super::local::SinkSet::default());
    let feed = reliable_feed(&set);
    let sink = reader_in(&set, Congestion::Block);
    let done = Arc::new(AtomicBool::new(false));
    let popper = {
        let (sink, done) = (Arc::clone(&sink), Arc::clone(&done));
        std::thread::spawn(move || {
            let mut seqs = Vec::new();
            loop {
                let finished = done.load(Ordering::Acquire);
                let batch = sink.queued();
                let empty = batch.is_empty();
                seqs.extend(batch.iter().map(|got| emitted(got).seq));
                if finished && empty {
                    return seqs;
                }
                if empty {
                    std::thread::yield_now();
                }
            }
        })
    };
    let path = n("/a");
    // Over 16 KiB: shared, not copied, so the loop is the check and the push and not a memcpy.
    let payload = Bytes::from(vec![9u8; 40 * 1024]);
    for seq in 0..N {
        loop {
            let sinks = feed.sinks();
            if Local::blocked_by(&sinks, &path, payload.len()).is_none() {
                feed.deliver(&sinks, 1, &path, &payload, seq);
                break;
            }
            std::thread::yield_now();
        }
        assert!(sink.charged() <= QUEUE_BYTES, "the bound holds at {seq}");
    }
    done.store(true, Ordering::Release);
    let seqs = popper.join().unwrap();
    assert_eq!(seqs, (0..N).collect::<Vec<_>>(), "all, once, in order");
}

// ---- the reader's run (items.rs, `SinkState::take_run`) ---------------------------------------

/// A short payload.
fn word(text: &str) -> Bytes {
    Bytes::from(text.to_owned())
}

/// Emit `payload` at `path`, which must succeed.
async fn put(heap: &Heap, path: &str, payload: Bytes, opts: EmitOptions) {
    heap.emit(&n(path), payload, opts).await.unwrap();
}

/// The words of what `items` hands out, notices as `"<...>"`.
fn told(items: &mut Items) -> Vec<String> {
    drain(items)
        .into_iter()
        .map(|next| match next {
            Ok(got) => text(&got).1,
            Err(GetNotice::Lagged { missed }) => format!("<lagged {missed}>"),
            Err(GetNotice::Retracted { from, to, .. }) => format!("<retracted {from}-{to}>"),
            Err(other) => format!("<{other:?}>"),
        })
        .collect()
}

/// Messages are handed out in the order they were queued, notices in their place: a run is cut
/// before a `Lagged` entry and never carries a message past a notice that was queued before it,
/// and a notice that came after the run's messages is told after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_keeps_the_order_across_notices() {
    let (_dev, node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let sink = std::sync::Arc::clone(&node.inner.chan.rx.sink_set().lock()[0]);
    let emit = async |w: &str| put(&heap, "/w", word(w), EmitOptions::reliable()).await;
    for w in ["a0", "a1", "a2", "a3", "a4"] {
        emit(w).await;
    }
    sink.gap(3);
    for w in ["b0", "b1", "b2"] {
        emit(w).await;
    }
    sink.retract(&n("/dev"), 0, 1, 2);
    for w in ["c0", "c1"] {
        emit(w).await;
    }
    let mut seen = Vec::new();
    for _ in 0..12 {
        let next = items.next().await.expect("open");
        seen.push(match next {
            Ok(got) => text(&got).1,
            Err(GetNotice::Lagged { missed }) => format!("<lagged {missed}>"),
            Err(GetNotice::Retracted { from, to, .. }) => format!("<retracted {from}-{to}>"),
            Err(other) => format!("<{other:?}>"),
        });
    }
    assert_eq!(
        seen,
        [
            "a0",
            "a1",
            "a2",
            "a3",
            "a4",
            "<lagged 3>",
            "b0",
            "b1",
            "b2",
            "c0",
            "c1",
            "<retracted 1-2>"
        ]
    );
    assert!(told(&mut items).is_empty());
}

/// `next_batch` after a poll that left a run: the run first, then what the sink holds, in order,
/// and nothing twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_batch_hands_over_the_run_before_what_was_queued_after_it() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    for i in 0..10 {
        put(&heap, "/w", word(&i.to_string()), EmitOptions::reliable()).await;
    }
    let first = items.next().await.unwrap().unwrap();
    assert_eq!(text(&first).1, "0");
    for i in 10..15 {
        put(&heap, "/w", word(&i.to_string()), EmitOptions::reliable()).await;
    }
    let mut buf = Vec::new();
    assert_eq!(items.next_batch(&mut buf), 14);
    let words: Vec<String> = buf.iter().map(|g| text(g).1).collect();
    let want: Vec<String> = (1..15).map(|i| i.to_string()).collect();
    assert_eq!(words, want);
    assert!(told(&mut items).is_empty());
}

/// A run stays charged: with a run in hand the queue holds exactly what it held before there was
/// a run (a `Block` emitter blocks at the same charged total), only the message handed out is
/// uncharged, and the pop of a run message frees an emitter that waits, as a queue's pop does. A
/// reader that reads one and emits one is never stuck. Nothing is lost or reordered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_in_hand_stays_charged_and_its_pops_free_a_waiting_emitter() {
    use super::fifo::{ENTRY_OVERHEAD, QUEUE_BYTES};
    use super::items::RUN_BYTES;

    let (_dev, node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let sink = std::sync::Arc::clone(&node.inner.chan.rx.sink_set().lock()[0]);
    let weight = 16 * 1024;
    let chunk = Bytes::from(vec![1u8; weight - ENTRY_OVERHEAD]);
    let fit = QUEUE_BYTES / weight;
    let path_of = |i: usize| format!("/m{i:03}");
    let goes = async |i: usize| {
        tokio::time::timeout(
            Duration::from_millis(200),
            put(&heap, &path_of(i), chunk.clone(), EmitOptions::reliable()),
        )
        .await
        .is_ok()
    };
    for i in 0..fit {
        assert!(goes(i).await, "room for {i}");
    }
    assert_eq!(sink.charged(), QUEUE_BYTES);
    assert!(!goes(fit).await, "a full queue holds the emission back");
    // The reader takes the first message and, behind it, a run.
    let first = items.next().await.unwrap().unwrap();
    assert!(RUN_BYTES / weight >= 2, "the run holds several messages");
    assert_eq!(
        sink.charged(),
        QUEUE_BYTES - weight,
        "only the message handed out is uncharged, the run is not"
    );
    assert!(goes(fit).await, "one message fits, as in a queue");
    assert_eq!(sink.charged(), QUEUE_BYTES);
    assert!(
        !goes(fit + 1).await,
        "blocked at the same charged total with a run in hand"
    );
    // An emitter that waits is woken by the pop of a message of the run.
    let waits_at = path_of(fit + 1);
    let mut waiting = Box::pin(put(
        &heap,
        &waits_at,
        chunk.clone(),
        EmitOptions::reliable(),
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut waiting)
            .await
            .is_err(),
        "waits for room"
    );
    let second = items.next().await.unwrap().unwrap();
    assert_eq!(second.path, n(&path_of(1)), "from the run");
    tokio::time::timeout(Duration::from_secs(2), &mut waiting)
        .await
        .expect("the pop of a run message woke the emitter");
    assert_eq!(sink.charged(), QUEUE_BYTES);
    // Read one, emit one: never stuck.
    let mut all = vec![first, second];
    for k in 0..8 {
        all.push(items.next().await.unwrap().unwrap());
        assert!(goes(fit + 2 + k).await, "read one, emit one ({k})");
        assert!(sink.charged() <= QUEUE_BYTES);
    }
    all.extend(drain(&mut items).into_iter().map(Result::unwrap));
    assert_eq!(all.len(), fit + 10, "nothing lost");
    for (i, got) in all.iter().enumerate() {
        assert_eq!(got.path, n(&path_of(i)), "in order");
    }
    assert_eq!(sink.charged(), 0);
}

/// A reader dropped with a run in hand releases its charge: an emitter that waited for the room
/// the run held goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_dropped_with_a_run_in_hand_frees_the_emitter_that_waits() {
    use super::fifo::{ENTRY_OVERHEAD, QUEUE_BYTES};

    let (_dev, node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let sink = std::sync::Arc::clone(&node.inner.chan.rx.sink_set().lock()[0]);
    let weight = 16 * 1024;
    let chunk = Bytes::from(vec![1u8; weight - ENTRY_OVERHEAD]);
    for i in 0..QUEUE_BYTES / weight {
        put(
            &heap,
            &format!("/m{i:03}"),
            chunk.clone(),
            EmitOptions::reliable(),
        )
        .await;
    }
    let _first = items.next().await.unwrap().unwrap();
    put(&heap, "/last", chunk.clone(), EmitOptions::reliable()).await;
    assert_eq!(sink.charged(), QUEUE_BYTES, "full, a run in hand");
    let mut waiting = Box::pin(put(&heap, "/waits", chunk.clone(), EmitOptions::reliable()));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut waiting)
            .await
            .is_err()
    );
    drop(items);
    tokio::time::timeout(Duration::from_secs(2), &mut waiting)
        .await
        .expect("no reader: no wait");
    assert_eq!(sink.charged(), 0, "the run's charge went with the reader");
}

/// A reader that is dropped with a run in hand lets go of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_dropped_with_a_run_in_hand_releases_it() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let flags: Vec<_> = (0..4).map(|_| freed_flag()).collect();
    for (i, flag) in flags.iter().enumerate() {
        // Over 16 KiB: shared with the reader, not copied.
        let payload = Bytes::from_owner(Pinned(vec![i as u8; 20 * 1024], flag.clone()));
        heap.emit(&n(&format!("/p{i}")), payload, EmitOptions::reliable())
            .await
            .unwrap();
    }
    let first = items.next().await.unwrap().unwrap();
    drop(first);
    assert!(is_freed(&flags[0]), "what was handed out is the reader's");
    assert!(
        !is_freed(&flags[1]) && !is_freed(&flags[3]),
        "the run holds the rest"
    );
    drop(items);
    assert!(
        flags.iter().all(is_freed),
        "a dropped reader holds nothing of its run"
    );
}

/// `Latest` is never run ahead: a message the reader has not been handed is still replaced by a
/// newer one of its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_still_coalesces_what_the_reader_has_not_been_handed() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    for w in ["1", "2", "3"] {
        put(&heap, "/p", word(w), EmitOptions::latest()).await;
    }
    put(&heap, "/q", word("x"), EmitOptions::latest()).await;
    let first = items.next().await.unwrap().unwrap();
    // Whichever of the two names came first, the other is still the queue's: a newer message of
    // it replaces it, and the reader was handed nothing ahead.
    let (handed, rest) = if first.path == n("/p") {
        ("3", "/q")
    } else {
        ("x", "/p")
    };
    assert_eq!(text(&first).1, handed);
    put(&heap, rest, word("y"), EmitOptions::latest()).await;
    assert_eq!(told(&mut items), ["y"]);
}

/// A reader that took a run and parked is woken by the next message, and what it was given by
/// the run needs no wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_drained_a_run_and_parked_is_woken_by_the_next_message() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut items = heap.get(everything(), emitted_only()).unwrap();
    let wakes = std::sync::Arc::new(Wakes::default());
    for i in 0..10 {
        heap.emit(&n("/w"), word(&i.to_string()), EmitOptions::reliable())
            .await
            .unwrap();
    }
    assert_eq!(
        read_all(&mut items, &wakes).len(),
        10,
        "the run and the rest"
    );
    let before = wakes.count();
    tokio::time::sleep(Duration::from_millis(100)).await;
    heap.emit(&n("/w"), word("late"), EmitOptions::reliable())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(wakes.count() > before, "the parked reader was woken");
    assert_eq!(read_all(&mut items, &wakes).len(), 1);
}
