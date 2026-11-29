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

/// `Block`: a full queue of the reader holds the emission back until the reader reads (the
/// queue is 1 MiB); nothing is lost, and the order stands. `Drop`: the oldest are discarded and
/// the reader is told how many.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_waits_for_room_and_drop_tells_lagged() {
    let (_dev, _node, heap) = solo_heap().await;
    let mut blocking = heap.get(everything(), emitted_only()).unwrap();
    let chunk = Bytes::from(vec![7u8; 128 * 1024]);
    // Eight of 128 KiB fill the 1 MiB queue (each weighs its payload and an entry's overhead).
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
    let chunk = Bytes::from(vec![7u8; 128 * 1024]);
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
    let chunk = Bytes::from(vec![7u8; 128 * 1024]);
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
            Bytes::from_static(b"y"),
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
