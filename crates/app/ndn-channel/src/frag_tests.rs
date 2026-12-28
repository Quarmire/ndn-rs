//! Messages that fit no frame (docs/specs/channel.md, Large messages), from a real sender to a
//! real receiver. The clock is tokio's, paused: what a slow machine does decides nothing.

use std::sync::Arc;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_packet::Name;
use ndn_transport::{SideClass, SideKind};

use crate::api::Mode;
use crate::carrier_kit::LinkConfig;
use crate::kit::*;
use crate::message::OutMessage;
use crate::rx::{Delivery, Dropped, RxStats};
use crate::wire::ChannelMode;

const MIB: usize = 1 << 20;

/// `n` octets that differ from those of every other `salt`.
fn pattern(n: usize, salt: u8) -> Bytes {
    let of = |i: usize| (i as u8).wrapping_mul(31) ^ ((i >> 8) as u8) ^ salt;
    (0..n).map(of).collect::<Vec<u8>>().into()
}

fn path(i: usize) -> Name {
    Name::root().append(format!("n{i}"))
}

/// Nothing an honest sender sent was held, dropped, taken back or cut short.
fn assert_clean(rx: &RxStats) {
    let bad = [
        &rx.unverifiable,
        &rx.held_dropped,
        &rx.mismatches,
        &rx.unproven,
        &rx.frag_abandoned,
        &rx.frag_inconsistent,
        &rx.frag_orphans,
        &rx.frag_refused,
        &rx.gaps,
    ];
    assert_eq!(bad.map(|c| c.get()), [0; 9]);
}

#[tokio::test(start_paused = true)]
async fn a_64_mib_message_arrives_whole_and_in_its_place() {
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    let _carry = alice.carry(&bob);
    let sent = [pattern(1_000, 1), pattern(64 * MIB, 7), pattern(100, 3)];
    let emitting = async {
        for (i, bytes) in sent.iter().enumerate() {
            alice.emit(&path(i), bytes, Mode::Reliable).await;
        }
    };
    let reading = async {
        for (i, bytes) in sent.iter().enumerate() {
            let got = next_message(&mut items).await;
            assert_eq!(got.path, path(i));
            assert!(got.bytes == *bytes, "message {i}");
        }
    };
    futures::join!(emitting, reading);
    assert_clean(&bob.hub.stats.rx);
    assert_eq!(bob.hub.rx.large.used(), 0, "nothing stays charged");
}

/// Each fragment names its path, also when the stream knows the name by its id, and a message after
/// them still finds the id bound to it.
#[tokio::test(start_paused = true)]
async fn a_large_message_of_a_name_known_by_id_arrives_at_its_path() {
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    let _carry = alice.carry(&bob);
    for i in 0..7 {
        // Past the messages and the time in which a name is sent with each.
        after(300).await;
        let size = if i == 6 { 100 } else { MIB + 17 + i };
        let bytes = pattern(size, i as u8);
        let (at, read) = (path(0), next_message(&mut items));
        let ((), got) = futures::join!(alice.emit(&at, &bytes, Mode::Reliable), read);
        assert!(got.path == at && got.bytes == bytes, "message {i}");
    }
}

/// A reader that does not read holds the sender back; nothing is lost, and when it reads everything
/// comes in order.
#[tokio::test(start_paused = true)]
async fn a_reader_that_does_not_read_holds_the_sender_back() {
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    let _carry = alice.carry(&bob);
    let sent: Vec<_> = (0..4).map(|i| pattern(3 * MIB + 17 * i, i as u8)).collect();
    let tx = Arc::clone(&alice.tx);
    let emitting = tokio::spawn({
        let sent = sent.clone();
        async move {
            for (i, bytes) in sent.iter().enumerate() {
                let now = crate::rt::Instant::now();
                tx.emit(&path(i), bytes, Mode::Reliable, now).await.unwrap();
            }
        }
    });
    after(2_000).await;
    assert!(
        !emitting.is_finished(),
        "12 MiB were taken with nobody reading"
    );
    for (i, bytes) in sent.iter().enumerate() {
        let got = next_message(&mut items).await;
        assert!(got.path == path(i) && got.bytes == *bytes, "message {i}");
    }
    emitting.await.unwrap();
    assert_clean(&bob.hub.stats.rx);
}

/// A listener that joins a `Window` later is given what it keeps, whole and in order, each message
/// under the sequence it was first sent with.
#[tokio::test(start_paused = true)]
async fn a_window_is_replayed_whole_to_a_listener_that_joins_later() {
    let alice = Sending::new(ChannelMode::Window, LinkConfig::default()).await;
    let (bob, mut first, _) = alice.listener(&signer("/bob", "phone")).await;
    let carry = alice.carry(&bob);
    // Over one frame, with small ones about it, all within the MiB a window keeps.
    let sent: Vec<_> = (0..40)
        .map(|i| pattern(if i == 20 { 600 << 10 } else { 4 << 10 }, i as u8))
        .collect();
    let mut seqs = Vec::new();
    for bytes in &sent {
        alice.emit(&path(0), bytes, Mode::Window(64)).await;
        seqs.push(next_message(&mut first).await.seq);
    }
    alice.written().await;
    drop(carry);
    alice.link.take_stream();
    let (carol, mut late, _) = alice.listener(&signer("/bob", "tablet")).await;
    let _carry = alice.carry(&carol);
    for (bytes, seq) in sent.iter().zip(seqs) {
        let got = next_message(&mut late).await;
        assert!(got.bytes == *bytes && got.seq == seq, "message {seq}");
    }
    assert_eq!(carol.hub.stats.rx.unverifiable.get(), 0);
}

/// In `Latest` a run is dropped when a newer message of its path begins, and the newest of a flood
/// arrives: the checkpoints of the runs that were replaced go with them.
#[tokio::test(start_paused = true)]
async fn the_newest_of_a_flood_of_large_messages_arrives() {
    let small_frames = LinkConfig {
        stream_frame_max: 128 << 10,
        ..LinkConfig::default()
    };
    let alice = Sending::new(ChannelMode::Latest, small_frames).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    let mut newest = Bytes::new();
    for i in 0..200 {
        newest = pattern(MIB, i as u8);
        alice.put(&path(i % 4), &newest);
    }
    let queued = alice.tx.checkpoints_queued();
    assert!(queued <= 8, "{queued} checkpoints wait for 4 messages");
    let _carry = alice.carry(&bob);
    let mut last = next_message(&mut items).await;
    while last.path != path(3) || last.bytes != newest {
        last = next_message(&mut items).await;
    }
    alice.written().await;
    assert_eq!(bob.hub.stats.rx.unverifiable.get(), 0);
}

/// A small message emitted while a long run is being written goes after it: it would otherwise be
/// the oldest frame no checkpoint can cover for as long as the run lasts, which ends a session of
/// honest traffic. The stream here takes 20 ms for a fragment, 3.9 s for the run.
#[tokio::test(start_paused = true)]
async fn a_message_emitted_during_a_long_run_does_not_end_the_session() {
    let alice = Sending::new(ChannelMode::Latest, LinkConfig::default()).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    let (link, hub) = (Arc::clone(&alice.link), Arc::clone(&bob.hub));
    let slowly = tokio::spawn(async move {
        loop {
            let now = crate::rt::Instant::now();
            if let Some(frame) = link.pop_datagram() {
                hub.deliver(frame, 7, now).await;
            } else if let Some(frame) = link.pop_stream() {
                hub.deliver(frame, 7, now).await;
                after(20).await;
            } else {
                after(1).await;
            }
        }
    });
    let sent = [pattern(48 * MIB, 5), pattern(100, 6)];
    for (i, bytes) in sent.iter().enumerate() {
        alice.put(&path(i), bytes);
    }
    let mut came = [false; 2];
    while came != [true; 2] {
        let got = next_message(&mut items).await;
        let i = usize::from(got.path == path(1));
        assert!(got.bytes == sent[i]);
        came[i] = true;
    }
    slowly.abort();
    assert_clean(&bob.hub.stats.rx);
}

/// Datagrams, messages of one frame and large ones in turn, with the writer never run between: all
/// that was not replaced arrives, and one checkpoint goes about each MiB, not each frame.
#[tokio::test(start_paused = true)]
async fn messages_of_every_size_together_all_arrive() {
    let alice = Sending::new(ChannelMode::Latest, LinkConfig::default()).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    let _carry = alice.carry(&bob);
    let signed = || alice.tx_stats().checkpoints.get();
    let before = signed();
    for (at, large) in [6 * MIB, 14 * MIB].into_iter().enumerate() {
        for (i, size) in [100 << 10, large, 200].into_iter().enumerate() {
            alice.put(&path(3 * at + i), &pattern(size, i as u8));
        }
        alice.written().await;
        after(50).await;
        // The reader's queue of 1 MiB keeps the newest; what was received is counted.
        while items.next().now_or_never().is_some() {}
        assert_eq!(bob.hub.stats.rx.frag_completed.get(), at as u64 + 1);
    }
    let fragments = alice.tx_stats().fragments.get();
    assert_eq!(bob.hub.stats.rx.messages.get(), 4 + fragments);
    assert_clean(&bob.hub.stats.rx);
    let checkpoints = signed() - before;
    assert!(checkpoints <= 20 + 8, "{checkpoints} for 20 MiB");
}

/// What is queued is cut by checkpoints by what it holds, control frames too: 3,700 new names are
/// 7,400 frames, and one more name frees thousands of idle ids with a frame each. A receiver ends
/// the session past 8,192 frames without a checkpoint.
#[tokio::test(start_paused = true)]
async fn thousands_of_names_queued_on_a_stalled_stream_are_cut_by_checkpoints() {
    let stalled = LinkConfig {
        stream_window: 1,
        ..LinkConfig::default()
    };
    let alice = Sending::new(ChannelMode::Reliable, stalled).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    let x = Bytes::from_static(b"x");
    let emit = |at: Name| {
        let now = crate::rt::Instant::now();
        let emission = alice.tx.emit(&at, &x, Mode::Reliable, now).now_or_never();
        emission.expect("there is room").unwrap();
    };
    for i in 0..3_700 {
        emit(path(i));
    }
    // Every id has been idle for a minute.
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    emit(path(3_700));
    assert!(alice.tx_stats().unbinds.get() >= 3_600);
    alice.link.set_stream_window(MIB);
    let _carry = alice.carry(&bob);
    for i in 0..=3_700 {
        assert_eq!(next_message(&mut items).await.path, path(i));
    }
    alice.written().await;
    assert_clean(&bob.hub.stats.rx);
    assert_eq!(bob.hub.stats.rx.held.get(), 0);
}

/// The binds a new listener is given are cut by checkpoints as well, once each.
#[tokio::test(start_paused = true)]
async fn the_binds_of_a_welcome_are_cut_by_checkpoints_once() {
    let roomy = LinkConfig {
        stream_window: 64 * MIB,
        ..LinkConfig::default()
    };
    let alice = Sending::new(ChannelMode::Latest, roomy).await;
    let (_bob, _items, _) = alice.listener(&signer("/bob", "phone")).await;
    for i in 0..3_000 {
        alice.put(&path(i), &Bytes::from_static(b"x"));
        alice.link.take_datagrams();
    }
    alice.written().await;
    let _ = (alice.link.take_stream(), alice.link.take_datagrams());
    alice.admit(&signer("/bob", "tablet"), false, None);
    alice.written().await;
    let wire: Vec<_> = alice.link.take_stream().iter().map(is_checkpoint).collect();
    let checkpoints = wire.iter().filter(|c| **c).count();
    let others = wire.len() - checkpoints;
    assert!(others > 2_500, "{others} binds");
    assert!(wire.windows(2).all(|w| !(w[0] && w[1])), "two in a row");
    assert!(checkpoints <= others / 1_024 + 2, "{checkpoints}");
}

/// A fragment is a frame of the stream: a datagram that carries one is refused.
#[tokio::test(start_paused = true)]
async fn a_fragment_in_a_datagram_is_refused() {
    let fx = Fx::new(ChannelMode::Latest).await;
    let name = letter(b'a');
    let message = OutMessage {
        frag: Some((0, 4)),
        ..named(1, &name, b"xy")
    };
    let stream = fx.ch.data(SideClass::Stream, 1, &[message]);
    // The writer builds none, so the plaintext is moved into a datagram.
    let opened = crate::frame::open(&fx.ch.cipher(), stream, 1 << 20).unwrap();
    let plain = opened.plaintext().to_vec();
    let datagram = fx.ch.sealed(SideKind::Data, SideClass::Datagram, 1, &plain);
    let done = fx.deliver(&datagram).await;
    assert_eq!(done, Delivery::Dropped(Dropped::Malformed));
}

/// What a process puts together and has not read is bounded: past the bound a message is refused
/// and told, and one that fits after a read is taken.
#[tokio::test(start_paused = true)]
async fn a_large_message_over_what_a_process_may_hold_is_told_as_missed() {
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
    bob.hub.rx.large.set_limit(4 * MIB);
    let _carry = alice.carry(&bob);
    alice
        .emit(&path(0), &pattern(5 * MIB, 1), Mode::Reliable)
        .await;
    alice.written().await;
    after(100).await;
    let said = told(&mut items);
    assert!(!said.is_empty() && said.iter().all(|w| w.starts_with("lagged")));
    assert!(bob.hub.stats.rx.frag_refused.get() > 0);
    let fits = pattern(3 * MIB, 2);
    alice.emit(&path(1), &fits, Mode::Reliable).await;
    assert!(next_message(&mut items).await.bytes == fits);
}
