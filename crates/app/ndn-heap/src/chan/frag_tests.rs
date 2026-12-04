//! Large messages through real nodes (docs/specs/channel.md §19): a message up to the heap's value
//! cap (64 MiB) is sent as a run of fragments on the stream and delivered whole.
//!
//! Bob sends over an in-memory link; a pump hands the link's stream to Carol (and, for the replay
//! case, to Alice) as the host's reader would, so the receiver's back pressure reaches the sender
//! through the link's window.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::task::JoinHandle;

use super::carrier_kit::{Link, LinkConfig};
use super::checkpoint_flow_tests::{Ck, HONEST, ck, ck_with, latest, path, verified};
use super::items::Items;
use super::rx::RxStats;
use super::verbs::{EmitError, EmitOptions, GetNotice, GetOptions, Got, LiveEnd, Select, Window};
use super::wire::ChannelMode;
use crate::node::Node;
use crate::node::tests::space;
use crate::rt::Instant;
use futures::FutureExt;
use ndn_foundation_types::Name;

const MIB: usize = 1 << 20;

/// `n` octets that differ along their length and by `salt`.
fn pattern(n: usize, salt: u8) -> Bytes {
    Bytes::from(
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31) ^ ((i >> 8) as u8) ^ salt)
            .collect::<Vec<u8>>(),
    )
}

/// Hands every frame of the link's stream to `node` as the host's reader does, until dropped.
struct Pump {
    stop: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Pump {
    fn start(link: &Arc<Link>, node: &Node) -> Pump {
        let stop = Arc::new(AtomicBool::new(false));
        let (link, inner, flag) = (Arc::clone(link), Arc::clone(&node.inner), Arc::clone(&stop));
        let task = tokio::spawn(async move {
            while !flag.load(Ordering::Relaxed) {
                // What the sender wrote as datagrams is the host's reader's too: it reads them as
                // they come, ahead of the stream's long runs.
                match link.pop_datagram().or_else(|| link.pop_stream()) {
                    Some(frame) => {
                        inner.chan_deliver(frame, HONEST, Instant::now()).await;
                    }
                    None => tokio::time::sleep(Duration::from_millis(1)).await,
                }
            }
        });
        Pump { stop, task }
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

/// The next item or notice of `items`, within a minute.
async fn next(items: &mut Items) -> Result<Got, GetNotice> {
    tokio::time::timeout(Duration::from_secs(60), items.next())
        .await
        .expect("an item or a notice within a minute")
        .expect("the stream of the Items goes on")
}

/// The first message of `items`: the rig took what the ask queued on the stream (`HELLO`) off
/// the link, so the receiver is told those sequences never came before the first message. That
/// notice is the rig's; any later one is a failure.
async fn first(items: &mut Items) -> Result<Got, GetNotice> {
    let mut setup = 0;
    loop {
        match next(items).await {
            Err(GetNotice::Lagged { missed }) if setup + missed <= 4 => setup += missed,
            other => return other,
        }
    }
}
fn assert_whole(got: Result<Got, GetNotice>, at: &Name, want: &Bytes, what: &str) {
    match got {
        Ok(got) => {
            assert_eq!(&got.path, at, "{what}: the path");
            assert_eq!(got.bytes.len(), want.len(), "{what}: the length");
            assert!(got.bytes == *want, "{what}: the octets differ");
        }
        Err(notice) => panic!("{what}: a notice where the message was due: {notice:?}"),
    }
}

/// A message of 64 MiB, the heap's value cap, sent `Reliable` between two small ones arrives
/// whole, once, in the order it was sent, with nothing told as missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_64_mib_reliable_message_arrives_whole_and_in_order() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let (before, big, after) = (pattern(1_000, 1), pattern(64 * MIB, 7), pattern(100, 3));
    let sent = [
        (path(0), before.clone()),
        (path(1), big.clone()),
        (path(2), after.clone()),
    ];
    let emitter = tokio::spawn(async move {
        for (at, bytes) in sent {
            bob.emit(&at, bytes, EmitOptions::reliable())
                .await
                .expect("bob emits");
        }
    });
    assert_whole(first(&mut ck.items).await, &path(0), &before, "before");
    assert_whole(
        next(&mut ck.items).await,
        &path(1),
        &big,
        "the 64 MiB message",
    );
    assert_whole(next(&mut ck.items).await, &path(2), &after, "after");
    emitter.await.expect("the emitter ends");
    assert!(
        ck.stats().gaps.get() <= 1,
        "at most the setup gap the rig made: no sequence of the message went missing"
    );
}

/// A name's fourth message, past the three that carry it on the stream and the 200 ms after its
/// bind, is sent by bare id, and a message over a frame is still a run of fragments that each
/// carry the name (§19.2). Every message of a path arrives at that path, and a small message
/// after them resolves the id to the same path: no fragment may bind the id to an empty name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_message_of_a_name_the_stream_knows_by_id_arrives_at_its_path() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let mut sent: Vec<Bytes> = (0..6u8)
        .map(|i| pattern(MIB + 17 + usize::from(i), i))
        .collect();
    sent.push(pattern(100, 9));
    let want = sent.clone();
    let emitter = tokio::spawn(async move {
        for (n, bytes) in sent.into_iter().enumerate() {
            if n == 3 {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            bob.emit(&path(0), bytes, EmitOptions::reliable())
                .await
                .expect("bob emits");
        }
    });
    for (n, bytes) in want.iter().enumerate() {
        let got = if n == 0 {
            first(&mut ck.items).await
        } else {
            next(&mut ck.items).await
        };
        assert_whole(got, &path(0), bytes, &format!("message {n}"));
    }
    emitter.await.expect("the emitter ends");
}

/// A consumer that does not read gets back pressure: the sender's `emit` waits, nothing is lost,
/// and when the consumer reads, every message comes whole and in order with no `Lagged`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_consumer_of_a_reliable_channel_gets_back_pressure_not_loss() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let sent: Vec<(Name, Bytes)> = (0..4u8)
        .map(|i| (path(i), pattern(3 * MIB + 17 * usize::from(i), i)))
        .collect();
    let want = sent.clone();
    let emitter = tokio::spawn(async move {
        for (at, bytes) in sent {
            bob.emit(&at, bytes, EmitOptions::reliable())
                .await
                .expect("bob emits");
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !emitter.is_finished(),
        "four messages of 3 MiB were queued with nobody reading: the sender must be waiting"
    );
    for (n, (at, bytes)) in want.iter().enumerate() {
        let got = if n == 0 {
            first(&mut ck.items).await
        } else {
            next(&mut ck.items).await
        };
        if got.is_err() {
            let s = ck.stats();
            panic!(
                "message {n}: {:?}; started {} completed {} abandoned {} inconsistent {} orphans {} refused {} expired {} gaps {} held {}",
                got.as_ref().err(),
                s.frag_started.get(),
                s.frag_completed.get(),
                s.frag_abandoned.get(),
                s.frag_inconsistent.get(),
                s.frag_orphans.get(),
                s.frag_refused.get(),
                s.frag_expired.get(),
                s.gaps.get(),
                s.held.get(),
            );
        }
        assert_whole(got, at, bytes, "a message");
    }
    emitter
        .await
        .expect("the emitter ends once the consumer reads");
    assert!(
        ck.stats().gaps.get() <= 1,
        "at most the setup gap the rig made"
    );
}

/// A `Window` channel replays whole messages: a receiver that joins after two large messages were
/// sent is given each of them once, whole, in order, as a replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_replays_whole_messages_to_a_receiver_that_joins_later() {
    let mut ck = ck(ChannelMode::Window, latest(), LinkConfig::default()).await;
    let carol_pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let window = Window {
        messages: 16,
        bytes: 16 * MIB,
        age: Duration::from_secs(60),
    };
    let (one, two) = (pattern(3 * MIB, 11), pattern(2 * MIB + 5, 12));
    let sent = [(path(0), one.clone()), (path(1), two.clone())];
    let emitter = tokio::spawn({
        let bob = bob.clone();
        async move {
            for (at, bytes) in sent {
                bob.emit(&at, bytes, EmitOptions::window(window))
                    .await
                    .expect("bob emits");
            }
        }
    });
    assert_whole(first(&mut ck.items).await, &path(0), &one, "live one");
    assert_whole(next(&mut ck.items).await, &path(1), &two, "live two");
    emitter.await.expect("the emitter ends");
    drop(carol_pump);

    // Alice joins now. Her ask goes first and her `get` after: listening, she would answer an
    // announce of bob's channel with an ask of her own, concurrent with this one, and whichever
    // reached bob second would be a claim, refused `Busy` while the first one's replay waits (see
    // the 12 MiB case below).
    let alice = &ck.rig.nodes[0];
    ck.link.take_stream();
    alice
        .ask_channel_in(&space(), ck.bob().name(), ChannelMode::Window)
        .await
        .expect("bob answers alice");
    let mut items = alice
        .space(&space())
        .expect("alice holds the space")
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..latest()
            },
        )
        .expect("alice may read");
    let _alice_pump = Pump::start(&ck.link, alice);
    assert_whole(first(&mut items).await, &path(0), &one, "replayed one");
    assert_whole(next(&mut items).await, &path(1), &two, "replayed two");
}

/// A message over the heap's value cap is refused at `emit` and says the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_over_the_value_cap_is_refused_at_emit_and_says_so() {
    let ck: Ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let over = Bytes::from(vec![0u8; 64 * MIB + 1]);
    match bob.emit(&path(0), over, EmitOptions::reliable()).await {
        Err(EmitError::TooLarge { size, max, .. }) => {
            assert_eq!(size, 64 * MIB + 1);
            assert_eq!(max, 64 * MIB, "the cap is the heap's value cap");
        }
        other => panic!("a message of 64 MiB + 1 was not refused as too large: {other:?}"),
    }
}

// ---- fragments sealed by hand, as a key holder seals them -----------------------------------

use super::aead::FrameCipher;
use super::checkpoint_flow_tests::{HOLDER, name};
use super::frame::open;
use super::limits::{MESSAGE_DEFAULT, MESSAGE_MAX, STREAM_FRAME_MAX};
use super::message::{MessageWriter, OutMessage};
use super::rx::{Delivery, Dropped};
use ndn_transport::{SideClass, SideKind};

/// A frame of one fragment of the message `/<letter>` (offset `offset` of `total`), on `class`.
fn fragment_frame(
    ck: &Ck,
    class: SideClass,
    seq0: u64,
    letter: u8,
    offset: u64,
    total: u64,
    payload: &[u8],
) -> Bytes {
    let octets = name(letter);
    let mut w = MessageWriter::new(
        class,
        ck.info.channel,
        ck.send.key_epoch as u8,
        seq0,
        64 * 1024,
        64 * 1024,
        MESSAGE_DEFAULT,
    )
    .unwrap();
    w.push(&OutMessage {
        name_id: u64::from(letter) + 1,
        name: Some(&octets),
        stand_secs: None,
        origin: None,
        frag: Some((offset, total)),
        payload,
    })
    .unwrap();
    w.seal(&ck.cipher).unwrap()
}

/// In `Latest` a run that is begun is dropped when a newer message of its name begins, and that is
/// not told (it is the mode); a run of another name that is dropped is a message lost, and is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_drops_an_older_partial_when_a_newer_message_of_its_name_starts() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let f = |seq, letter, offset, total, byte: u8| {
        fragment_frame(
            &ck,
            SideClass::Stream,
            seq,
            letter,
            offset,
            total,
            &[byte; 10],
        )
    };
    // The first message of /a begins and stops; a newer one of /a begins and finishes.
    let same_name = [
        f(s, 0, 0, 30, b'A'),
        f(s + 1, 0, 10, 30, b'A'),
        f(s + 2, 0, 0, 20, b'B'),
        f(s + 3, 0, 10, 20, b'B'),
    ];
    // A message of /a begins and stops; a message of /b begins and finishes.
    let other_name = [
        f(s + 4, 0, 0, 30, b'C'),
        f(s + 5, 1, 0, 20, b'D'),
        f(s + 6, 1, 10, 20, b'D'),
    ];
    for (i, frame) in same_name.iter().enumerate() {
        ck.data_in(frame, HONEST, 1 + i as u64).await;
    }
    assert_eq!(
        ck.got(),
        vec![(path(0), vec![b'B'; 20])],
        "only the newer message"
    );
    assert_eq!(ck.stats().frag_replaced.get(), 1);
    assert_eq!(ck.stats().frag_abandoned.get(), 0);
    assert!(
        ck.notice().is_none(),
        "a replacement is the mode: nothing is told"
    );
    assert_eq!(
        ck.carol().inner.chan.rx.large.used(),
        0,
        "the reserved octets went back"
    );

    // Another name: the older message is lost, and the receiver is told.
    for (i, frame) in other_name.iter().enumerate() {
        ck.data_in(frame, HONEST, 10 + i as u64).await;
    }
    // Lost to a newer message of another name: told, in its place, before the message.
    assert_eq!(ck.notice(), Some(GetNotice::Lagged { missed: 1 }));
    assert_eq!(ck.got(), vec![(path(1), vec![b'D'; 20])]);
    assert_eq!(ck.stats().frag_abandoned.get(), 1);
}

/// A fragment is a frame of the stream: one in a datagram is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fragment_in_a_datagram_is_refused() {
    let ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let frame = fragment_frame(&ck, SideClass::Datagram, s, 0, 0, 30, &[1; 10]);
    assert_eq!(
        ck.deliver(&frame, HONEST, ck.at(1)).await,
        Delivery::Dropped(Dropped::Malformed)
    );
}

/// Fragments that disagree are counted, told, and hold no memory: an offset that is not the next,
/// an orphan, a start the node's bound cannot take. Each leaves the node's budget empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inconsistent_fragments_are_bounded_counted_and_told() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let large = &ck.carol().inner.chan.rx.large;
    let f = |seq, offset, total, len: usize| {
        fragment_frame(
            &ck,
            SideClass::Stream,
            seq,
            0,
            offset,
            total,
            &vec![7u8; len],
        )
    };
    // A run that skips an offset: the 10 octets it had and this fragment are told.
    ck.data_in(&f(s, 0, 30, 10), HONEST, 1).await;
    assert_eq!(
        large.used(),
        30,
        "reserved at the start, at the declared total"
    );
    ck.data_in(&f(s + 1, 20, 30, 10), HONEST, 2).await;
    assert_eq!(ck.stats().frag_inconsistent.get(), 1);
    assert_eq!(large.used(), 0);
    // An orphan: no run is begun.
    ck.data_in(&f(s + 2, 10, 30, 10), HONEST, 3).await;
    assert_eq!(ck.stats().frag_orphans.get(), 1);
    // A start the node's bound cannot take: refused, nothing reserved, the rest are orphans.
    large.set_limit(1 << 20);
    ck.data_in(&f(s + 3, 0, 2 << 20, 10), HONEST, 4).await;
    assert_eq!(ck.stats().frag_refused.get(), 1);
    assert_eq!(large.used(), 0);
    ck.data_in(&f(s + 4, 10, 2 << 20, 10), HONEST, 5).await;
    assert_eq!(ck.stats().frag_orphans.get(), 2);
    // Everything is told, in order, as sequences that could not be delivered: 2 (the run), 1 (the
    // orphan), 1 (the refused start), 1 (its orphan). Nothing was delivered.
    let told: u64 = ck
        .events()
        .into_iter()
        .map(|e| match e {
            Err(GetNotice::Lagged { missed }) => missed,
            other => panic!("only notices were due: {other:?}"),
        })
        .sum();
    assert_eq!(told, 2 + 1 + 1 + 1);
}

/// A forged fragment is delivered inside the window like any forged frame, and exposed by the
/// checkpoint that lists the genuine ones: evidence, a bar on its link, and a retraction that
/// covers the message it went into.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_fragment_is_exposed_and_the_message_it_went_into_is_retracted() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let frame = |seq, offset, byte: u8| {
        fragment_frame(&ck, SideClass::Stream, seq, 0, offset, 30, &[byte; 10])
    };
    let (g0, g1, g2) = (frame(s, 0, 1), frame(s + 1, 10, 2), frame(s + 2, 20, 3));
    let forged = frame(s + 1, 10, 9);
    ck.data_in(&g0, HONEST, 1).await;
    ck.data_in(&forged, HOLDER, 2).await;
    ck.data_in(&g2, HONEST, 3).await;
    let mut want = vec![1u8; 10];
    want.extend([9u8; 10]);
    want.extend([3u8; 10]);
    assert_eq!(
        ck.got(),
        vec![(path(0), want)],
        "inside the window the message is delivered as the sender's, forged middle and all"
    );
    let cp = ck.checkpoint(s + 3, s, s + 3, &[&g0, &g1, &g2]);
    ck.checkpoint_in(&cp, HONEST, 22).await;
    let evidence = ck.evidence();
    assert_eq!(evidence.len(), 1, "{evidence:?}");
    assert_eq!(evidence[0].frame, forged);
    assert_eq!(ck.bars(), vec![HOLDER]);
    match ck.notice() {
        Some(GetNotice::Retracted { from, to, .. }) => {
            assert_eq!(from, s + 1);
            assert!(
                to >= s + 2,
                "the message is the sequence of its last fragment: {to}"
            );
        }
        other => panic!("a retraction was due: {other:?}"),
    }
}

/// A key holder drops one genuine fragment of a message and seals a forged one in its place at
/// the **next** sequence the sender will use (above the message's last fragment), wherever in
/// the run the fragment is. Whatever the receiver delivers as that message must be inside the
/// range the checkpoint then retracts: the message takes the sequence of its last fragment, and
/// a retraction that began at the forged frame's sequence would miss it (security review M2).
/// Here the run does not accept a fragment whose sequence does not rise, so the message is not
/// delivered at all for a forgery in the first or the middle; one in the last place is the
/// message and is retracted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_fragment_at_a_fresh_sequence_cannot_make_a_delivered_message_escape_retraction() {
    for forged_at in [0usize, 1, 2, 3] {
        let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
        ck.pause_tick();
        let s = ck.start();
        let frame = |seq, k: usize, byte: u8| {
            fragment_frame(
                &ck,
                SideClass::Stream,
                seq,
                0,
                10 * k as u64,
                40,
                &[byte; 10],
            )
        };
        let genuine: Vec<Bytes> = (0..4)
            .map(|k| frame(s + k as u64, k, k as u8 + 1))
            .collect();
        // The frame the sender seals at the sequence the holder chose.
        let next = ck.data(s + 4, 1, b"next");
        let forged = frame(s + 4, forged_at, 9);
        let fed: Vec<&Bytes> = (0..4)
            .map(|k| if k == forged_at { &forged } else { &genuine[k] })
            .collect();
        for (i, f) in fed.iter().enumerate() {
            let ingress = if i == forged_at { HOLDER } else { HONEST };
            ck.data_in(f, ingress, 1 + i as u64).await;
        }
        // The sequence of the message, were it delivered: that of its last fragment.
        let message_seq = if forged_at == 3 { s + 4 } else { s + 3 };
        let cp = ck.checkpoint(
            s + 5,
            s,
            s + 5,
            &[&genuine[0], &genuine[1], &genuine[2], &genuine[3], &next],
        );
        let delivered = ck.events();
        let before = delivered.iter().filter(|e| e.is_ok()).count();
        ck.checkpoint_in(&cp, HONEST, 22).await;
        let after = ck.events();
        let retracted: Vec<(u64, u64)> = delivered
            .iter()
            .chain(after.iter())
            .filter_map(|e| match e {
                Err(GetNotice::Retracted { from, to, .. }) => Some((*from, *to)),
                _ => None,
            })
            .collect();
        let delivered_at_all = before + after.iter().filter(|e| e.is_ok()).count() > 0;
        assert!(
            !delivered_at_all
                || retracted
                    .iter()
                    .any(|(from, to)| *from <= message_seq && message_seq <= *to),
            "forged fragment {forged_at}: the message (sequence {message_seq}) was delivered and no \
             retraction covers it: {retracted:?}"
        );
        assert_eq!(
            ck.evidence().len(),
            1,
            "forged fragment {forged_at}: the forged frame is exposed"
        );
    }
}

/// A run is compared with its **first** fragment by name id *and binding*: a fragment of the same
/// id that names another path (a holder rebinds the id, as any `NAMED` message may) is not part of
/// the message. It is inconsistent, counted and told; the message is never delivered under a path
/// the first fragment did not name (security review, Info on fragment consistency).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fragment_of_the_same_id_that_names_another_path_is_inconsistent() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    // Id 1 with the name `/a`, as the run's first fragment binds it; the forger's fragment is of
    // id 1 too and carries `/b`; the genuine last fragment names `/a` again.
    let frame = |seq, letter: u8, offset: u64, byte: u8| {
        let octets = name(letter);
        let mut w = MessageWriter::new(
            SideClass::Stream,
            ck.info.channel,
            ck.send.key_epoch as u8,
            seq,
            64 * 1024,
            64 * 1024,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        w.push(&OutMessage {
            name_id: 1,
            name: Some(&octets),
            stand_secs: None,
            origin: None,
            frag: Some((offset, 30)),
            payload: &[byte; 10],
        })
        .unwrap();
        w.seal(&ck.cipher).unwrap()
    };
    ck.data_in(&frame(s, 0, 0, 1), HONEST, 1).await;
    ck.data_in(&frame(s + 1, 1, 10, 9), HOLDER, 2).await;
    ck.data_in(&frame(s + 2, 0, 20, 3), HONEST, 3).await;
    assert_eq!(
        ck.got(),
        Vec::<(Name, Vec<u8>)>::new(),
        "a message with a fragment of another path in it is not delivered"
    );
    assert_eq!(
        ck.stats().frag_inconsistent.get(),
        1,
        "the fragment that names another path is inconsistent"
    );
    assert_eq!(ck.carol().inner.chan.rx.large.used(), 0);
}

/// A message in fragments, read with `Trust::Verified`, is delivered whole and only once a
/// checkpoint has listed **every** fragment: not when the fragments are in, not when a checkpoint
/// has listed all but the last. The fragments are of 40 KiB, a size a receiver keeps as the frame
/// it arrived in (a handle) for the checkpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fragmented_message_is_delivered_by_a_verified_reader_once_every_fragment_is_listed() {
    const PART: usize = 40 * 1024;
    let mut ck = ck(ChannelMode::Reliable, verified(), LinkConfig::default()).await;
    ck.pause_tick();
    let s = ck.start();
    let message = pattern(4 * PART, 6);
    let frame = |seq, part: usize| {
        fragment_frame(
            &ck,
            SideClass::Stream,
            seq,
            0,
            (part * PART) as u64,
            message.len() as u64,
            &message[part * PART..(part + 1) * PART],
        )
    };
    // The checkpoint takes the sequence after the third fragment, so the last has the one after.
    let parts = [
        frame(s, 0),
        frame(s + 1, 1),
        frame(s + 2, 2),
        frame(s + 4, 3),
    ];
    for (at, part) in parts.iter().enumerate() {
        let taken = ck.deliver(part, HONEST, ck.at(at as u64)).await;
        assert!(
            matches!(taken, Delivery::Deferred),
            "fragment {at} is held for a checkpoint: {taken:?}"
        );
    }
    assert_eq!(
        ck.got(),
        vec![],
        "every fragment is in and no checkpoint lists one: the Verified reader has nothing"
    );

    let first = ck.checkpoint(s + 3, s, s + 3, &[&parts[0], &parts[1], &parts[2]]);
    ck.checkpoint_in(&first, HONEST, 20).await;
    assert_eq!(
        ck.got(),
        vec![],
        "three of four fragments are listed: the message is not delivered"
    );
    assert!(
        ck.notice().is_none(),
        "nothing is lost, only not yet judged"
    );

    let second = ck.checkpoint(s + 5, s + 3, s + 5, &[&parts[3]]);
    ck.checkpoint_in(&second, HONEST, 40).await;
    assert_eq!(
        ck.got(),
        vec![(path(0), message.to_vec())],
        "the last fragment is listed: the message is delivered, whole"
    );
    let stats = ck.stats();
    assert_eq!(
        stats.mismatches.get(),
        0,
        "an honest sender is never accused"
    );
    assert_eq!(stats.unchecked.get(), 0, "every fragment was judged");
}

/// The sender's fragments, as they are on the stream: one frame each, offsets in order, the name
/// in each, consecutive sequences, and a checkpoint after every 1 MiB except after the last
/// fragment. And a checkpoint covers each one: the receiver, given them all, finds none unchecked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_message_is_a_run_of_fragments_with_checkpoints_between_and_each_is_covered() {
    let mut ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let big = pattern(5 * MIB, 5);
    let sent = big.clone();
    let emitter = tokio::spawn(async move {
        bob.emit(&path(0), sent, EmitOptions::reliable())
            .await
            .expect("bob emits");
    });
    assert_whole(first(&mut ck.items).await, &path(0), &big, "the message");
    emitter.await.expect("the emitter ends");
    // 20 fragments; checkpoints after the 4th, 8th, 12th and 16th, and the period's after the last.
    let s = &ck.stats();
    let tx = &ck.bob().inner.chan.tx.stats;
    assert_eq!((tx.fragmented.get(), tx.fragments.get()), (1, 20));
    super::rx_tests::eventually("the checkpoints are verified", || {
        s.checkpoints_verified.get() >= 5
    })
    .await;
    assert_eq!(s.mismatches.get(), 0, "an honest sender is never accused");
    assert_eq!(s.bad_checkpoints.get(), 0);
    assert_eq!(
        s.unchecked.get(),
        0,
        "every fragment was judged by a checkpoint"
    );
    assert_eq!(s.frag_completed.get(), 1);
}

/// What the writer puts on the stream for a message of 2.5 MiB, decoded: ten fragments.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_writer_cuts_a_message_into_256_kib_fragments_with_the_name_in_each() {
    // The longest period (2 s): the frames the sender wrote before this message (the session's)
    // armed its period timer, and a 20 ms timer that fires before the message is emitted puts a
    // checkpoint ahead of the first fragment on a starved host. What is asserted is the
    // octet-cut checkpoints between the fragments, not the timer's.
    let ck = ck_with(
        ChannelMode::Reliable,
        latest(),
        LinkConfig::default(),
        super::config::CHECKPOINT_MAX,
    )
    .await;
    ck.pause_tick();
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let size = 2 * MIB + MIB / 2;
    let big = pattern(size, 9);
    let emitter = tokio::spawn({
        let big = big.clone();
        async move {
            bob.emit(&path(3), big, EmitOptions::reliable())
                .await
                .expect("bob emits");
        }
    });
    let mut frames = Vec::new();
    let started = std::time::Instant::now();
    while frames.iter().filter(|f: &&Bytes| is_data(f)).count() < 10 {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the fragments never came"
        );
        match ck.link.pop_stream() {
            Some(frame) => frames.push(frame),
            None => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    }
    emitter.await.expect("the emitter ends");
    let cipher: &FrameCipher = &ck.cipher;
    let mut offset = 0u64;
    let mut last_seq = None::<u64>;
    let mut checkpoints_after = Vec::new();
    let mut fragments = 0;
    for frame in &frames {
        let opened = open(cipher, frame.clone(), STREAM_FRAME_MAX).expect("a frame bob sealed");
        let header = opened.header();
        match header.kind {
            SideKind::Checkpoint => checkpoints_after.push(fragments),
            SideKind::Data => {
                let messages: Vec<_> = opened
                    .messages(MESSAGE_MAX)
                    .expect("messages")
                    .collect::<Result<_, _>>()
                    .expect("read");
                assert_eq!(messages.len(), 1, "a fragment is a frame of its own");
                let m = &messages[0];
                assert_eq!(m.frag, Some((offset as usize, size)));
                assert_eq!(
                    m.name.as_deref(),
                    Some(&name(3)[..]),
                    "the name is in every fragment"
                );
                assert_eq!(m.payload.len(), (256 << 10).min(size - offset as usize));
                assert_eq!(
                    m.payload[..],
                    big[offset as usize..offset as usize + m.payload.len()]
                );
                offset += m.payload.len() as u64;
                fragments += 1;
                if let Some(last) = last_seq {
                    assert!(m.seq > last);
                }
                last_seq = Some(m.seq);
            }
            SideKind::Control => {}
            other => panic!("a {other:?} frame"),
        }
    }
    assert_eq!((offset as usize, fragments), (size, 10));
    assert_eq!(
        checkpoints_after,
        vec![4, 8],
        "a checkpoint after every 1 MiB, none after the last"
    );
}

fn is_data(frame: &Bytes) -> bool {
    super::frame::Header::decode(frame).is_ok_and(|h| h.kind == SideKind::Data)
}

/// A node that holds as many large messages as it may refuses another at `emit`, and says so;
/// when they have gone it takes one again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_message_over_the_nodes_bound_is_refused_at_emit_never_dropped_silently() {
    let ck = ck(ChannelMode::Reliable, latest(), LinkConfig::default()).await;
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    ck.bob().inner.chan.tx.big.set_limit(4 * MIB);
    bob.emit(&path(0), pattern(3 * MIB, 1), EmitOptions::reliable())
        .await
        .expect("the first fits");
    match bob
        .emit(&path(1), pattern(3 * MIB, 2), EmitOptions::reliable())
        .await
    {
        Err(EmitError::Congested { .. }) => {}
        other => panic!("a second 3 MiB past a 4 MiB bound was not refused: {other:?}"),
    }
    // The first leaves; room again.
    let _pump = Pump::start(&ck.link, ck.carol());
    super::rx_tests::eventually("the node holds none", || {
        ck.bob().inner.chan.tx.big.used() == 0
    })
    .await;
    bob.emit(&path(1), pattern(3 * MIB, 2), EmitOptions::reliable())
        .await
        .expect("room again");
}

/// A `Window`'s octet limit counts whole messages: one over it is not kept, and said so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_over_the_windows_octet_limit_is_not_kept() {
    let mut ck = ck(ChannelMode::Window, latest(), LinkConfig::default()).await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let window = Window {
        messages: 16,
        bytes: 2 * MIB,
        age: Duration::from_secs(60),
    };
    let (a, b) = (pattern(3 * MIB, 1), pattern(MIB, 2));
    let sent = [(path(0), a.clone()), (path(1), b.clone())];
    let emitter = tokio::spawn(async move {
        for (at, bytes) in sent {
            bob.emit(&at, bytes, EmitOptions::window(window))
                .await
                .expect("sent");
        }
    });
    assert_whole(
        first(&mut ck.items).await,
        &path(0),
        &a,
        "the 3 MiB message",
    );
    assert_whole(next(&mut ck.items).await, &path(1), &b, "the 1 MiB message");
    emitter.await.expect("the emitter ends");
    let tx = &ck.bob().inner.chan.tx.stats;
    assert_eq!(
        tx.window_oversize.get(),
        1,
        "the 3 MiB message does not fit a 2 MiB window"
    );
}

/// A `Latest` message over a frame goes on the stream as fragments and arrives whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_latest_message_arrives_whole() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let big = pattern(3 * MIB + 5, 4);
    bob.emit(&path(0), big.clone(), EmitOptions::latest())
        .await
        .expect("a Latest emission never waits");
    assert_whole(
        next(&mut ck.items).await,
        &path(0),
        &big,
        "the Latest message",
    );
}

/// The checkpoints bob's node signed.
fn checkpoints_signed(ck: &Ck) -> u64 {
    ck.bob().inner.chan.tx.stats.checkpoints.get()
}

/// What a receiver counted, for the message of a failing case.
fn rx_report(rx: &RxStats) -> String {
    format!(
        "frames {}, accepted {}, duplicates {}, gaps {}, held {}, held_dropped {}, unchecked {}, \
         checkpoints {}, verified {}, over_rate {}, unverifiable {}, frag started {} completed {} \
         abandoned {} inconsistent {} orphans {} replaced {} refused {}, too_old {}, replayed {}, \
         unknown_name {}, name_held {}, hold_full {}, no_sink {}, messages {}",
        rx.frames.get(),
        rx.accepted.get(),
        rx.duplicates.get(),
        rx.gaps.get(),
        rx.held.get(),
        rx.held_dropped.get(),
        rx.unchecked.get(),
        rx.checkpoints.get(),
        rx.checkpoints_verified.get(),
        rx.checkpoints_over_rate.get(),
        rx.unverifiable.get(),
        rx.frag_started.get(),
        rx.frag_completed.get(),
        rx.frag_abandoned.get(),
        rx.frag_inconsistent.get(),
        rx.frag_orphans.get(),
        rx.frag_replaced.get(),
        rx.frag_refused.get(),
        rx.too_old.get(),
        rx.replayed.get(),
        rx.unknown_name.get(),
        rx.name_held.get(),
        rx.hold_full.get(),
        rx.no_sink.get(),
        rx.messages.get()
    )
}

/// The messages of `want` (path, bytes) arrive at `items` in some order, and the last delivered
/// for each path is the one wanted: `Latest` replaces an older message of a path, so only the
/// last emission of each is owed. A reader that is slower than the arrivals is told what its
/// queue of 1 MiB dropped (`lagged_ok`: that is not what the case guards). Panics, saying what
/// came and what `report` says, when they do not all arrive in 30 s.
async fn latest_values(
    items: &mut Items,
    want: &[(Name, Bytes)],
    what: &str,
    lagged_ok: bool,
    report: impl Fn() -> String,
) {
    let mut seen: Vec<(Name, Bytes)> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let have = |at: &Name, bytes: &Bytes| {
            seen.iter()
                .rev()
                .find(|(p, _)| p == at)
                .is_some_and(|(_, b)| b == bytes)
        };
        if want.iter().all(|(at, bytes)| have(at, bytes)) {
            return;
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, items.next()).await {
            Ok(Some(Ok(got))) => seen.push((got.path, got.bytes)),
            Ok(Some(Err(GetNotice::Lagged { missed }))) if lagged_ok || missed <= 4 => {}
            Ok(Some(Err(notice))) => panic!(
                "{what}: a notice where messages were due: {notice:?}: {}",
                report()
            ),
            Ok(None) => panic!("{what}: the stream of the Items ended: {}", report()),
            Err(_) => panic!(
                "{what}: not every message arrived in 30 s; arrived: {:?}: {}",
                seen.iter()
                    .map(|(p, b)| (p.clone(), b.len()))
                    .collect::<Vec<_>>(),
                report()
            ),
        }
    }
}

/// A `Latest` message over a datagram (one frame, on the stream) that was emitted before a
/// fragmented one is written before it, whatever the FIFO holds (security review 2, H1). A
/// checkpoint covers only what is below the lowest sequence still waiting: the frames of the long
/// run were written ahead of the older message, every checkpoint of the run stood at that
/// message's sequence and listed none of them, the counters stayed over their triggers (a
/// signature for each frame) and a receiver that counts what it accepted with no checkpoint held
/// and, at twice the bound, ended the session. The emissions are polled once each, so the
/// stream's writer does not run between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_latest_message_behind_a_fragmented_one_in_the_queues_does_not_pin_the_checkpoints() {
    for large in [6 * MIB, 14 * MIB] {
        // The longest period: the time rule is not what this case guards (see the next case).
        let ck = ck_with(
            ChannelMode::Latest,
            latest(),
            LinkConfig::default(),
            super::config::CHECKPOINT_MAX,
        )
        .await;
        let _pump = Pump::start(&ck.link, ck.carol());
        let bob = ck.bob().space(&space()).expect("bob holds the space");
        let before = checkpoints_signed(&ck);
        let sent = [
            (path(0), pattern(100 << 10, 1)),
            (path(1), pattern(large, 2)),
            (path(2), pattern(200, 3)),
        ];
        for (at, bytes) in &sent {
            bob.emit(at, bytes.clone(), EmitOptions::latest())
                .now_or_never()
                .expect("a Latest emission never waits")
                .expect("bob emits");
        }
        let carol = Arc::clone(&ck.carol().inner);
        let tx = ck
            .bob()
            .inner
            .chan
            .tx
            .get(&space(), ChannelMode::Latest, 0)
            .expect("bob's channel");
        let report = || rx_report(&carol.chan.stats.rx);
        // The run is completed whole and the sender writes everything it queued. (What the
        // receiver's `Items` of 1 MiB then holds of messages of this size is its reader's pace,
        // not what this case guards.)
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while carol.chan.stats.rx.frag_completed.get() < 1 || !tx.is_idle() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the run was not completed in 30 s: {}",
                report()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(carol.chan.stats.rx.held_dropped.get(), 0, "{}", report());
        // All three arrived: the 100 KiB message, the 200-octet one and every fragment of the run
        // were accepted and the run was assembled (what the receiver's `Items` of 1 MiB keeps of
        // them is its reader's pace).
        let fragments = ck.bob().inner.chan.tx.stats.fragments.get();
        assert_eq!(
            carol.chan.stats.rx.messages.get(),
            2 + fragments,
            "a, c and every fragment of b: {}",
            report()
        );
        let checkpoints = checkpoints_signed(&ck) - before;
        assert!(
            checkpoints <= (large / MIB) as u64 + 4,
            "{checkpoints} checkpoints for {} MiB: about one for each MiB of fragments, not one \
             for each frame",
            large / MIB
        );
        assert_eq!(
            ck.stats().unverifiable.get(),
            0,
            "the receiver ended the session for what it accepted with no checkpoint"
        );
    }
}

/// `Latest` datagrams, mid-size messages (one frame on the stream) and fragmented messages of the
/// same channel in turn, every one of its own path and emitted without the writer running between
/// them: every fragmented message that was not evicted before it began is completed whole, every
/// frame is accepted, nothing is held
/// or dropped, no session ends, and the checkpoints are about one for each MiB written. (The
/// receiver's `Items` of 1 MiB would tell a slow reader what it dropped of messages of 3 MiB;
/// what the receiver counted is what the case reads.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_datagrams_mid_size_and_fragmented_messages_mixed_all_arrive_and_the_session_stands()
{
    // The longest period: the time rule (100 ms for a 20 ms period) is not what these cases
    // guard, and a debug build writes a long run slowly; the cadence by what was written is.
    let ck = ck_with(
        ChannelMode::Latest,
        latest(),
        LinkConfig::default(),
        super::config::CHECKPOINT_MAX,
    )
    .await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let before = checkpoints_signed(&ck);
    let mut written = 0usize;
    const ROUNDS: u8 = 6;
    for round in 0..ROUNDS {
        let kinds = [
            (path(round), pattern(300, round)),
            (path(8 + round), pattern(80 << 10, round ^ 0x40)),
            (path(16 + round), pattern(3 * MIB + 17, round ^ 0x80)),
        ];
        for (at, bytes) in kinds {
            written += bytes.len();
            bob.emit(&at, bytes, EmitOptions::latest())
                .now_or_never()
                .expect("a Latest emission never waits")
                .expect("bob emits");
        }
    }
    let carol = Arc::clone(&ck.carol().inner);
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Latest, 0)
        .expect("bob's channel");
    let report = || {
        format!(
            "{}; sender: pending {}, datagram lane {:?}, checkpoints queued {}",
            rx_report(&carol.chan.stats.rx),
            tx.pending(),
            tx.datagram_lane(),
            tx.checkpoints_queued()
        )
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    // A run a newer message evicted before it began is dropped, counted, and never sent (the
    // mode): every other is completed.
    let evicted = || ck.bob().inner.chan.tx.stats.dropped.get();
    while carol.chan.stats.rx.frag_completed.get() + evicted() < u64::from(ROUNDS) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "not every fragmented message was completed in 30 s: {}",
            report()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // And the rest: the sender has written everything it queued (a datagram that waited for a
    // checkpoint included: it is pending until it is written).
    while !tx.is_idle() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the sender did not go idle in 30 s: {}",
            report()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let rx = &carol.chan.stats.rx;
    assert_eq!(
        (
            rx.unverifiable.get(),
            rx.held_dropped.get(),
            rx.frag_abandoned.get() + rx.frag_inconsistent.get() + rx.frag_orphans.get()
        ),
        (0, 0, 0),
        "{}",
        report()
    );
    let checkpoints = checkpoints_signed(&ck) - before;
    assert!(
        checkpoints <= (written / MIB) as u64 + 6,
        "{checkpoints} checkpoints for {} MiB written: {}",
        written / MIB,
        report()
    );
}

/// A receiver that joins a `Window` channel is replayed the window, up to 16 MiB, and a checkpoint
/// goes into the replay every `CHECKPOINT_OCTETS` of it, as one goes between a message's
/// fragments: a replay queued whole would be accepted with no checkpoint ahead of its first,
/// past the 4 MiB a receiver holds at and the 8 MiB it ends at (security review 2, M1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_replay_of_twelve_mib_to_a_joiner_is_cut_by_checkpoints_and_ends_nothing() {
    // The longest period: the count of what a receiver accepted with no checkpoint is what the
    // case guards, not the 100 ms of the time rule, which a debug build can pass on its own.
    let ck = ck_with(
        ChannelMode::Window,
        latest(),
        LinkConfig {
            stream_window: 64 * MIB,
            ..LinkConfig::default()
        },
        super::config::CHECKPOINT_MAX,
    )
    .await;
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let window = Window {
        messages: 4_096,
        bytes: 12 * MIB,
        age: Duration::from_secs(60),
    };
    let message = |i: u32| {
        let mut bytes = vec![(i % 251) as u8; 4_096];
        bytes[..4].copy_from_slice(&i.to_be_bytes());
        Bytes::from(bytes)
    };
    for i in 0..3_000u32 {
        bob.emit(&path(0), message(i), EmitOptions::window(window))
            .await
            .expect("bob emits");
    }
    // What was emitted is on the link once the sender's writer is idle (an emission returns when
    // the message is queued, not written).
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Window, 0)
        .expect("bob's channel");
    while !tx.is_idle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    ck.link.take_stream();

    // Alice joins now. Her ask goes first and her `get` after: a `get` makes her listen, and an
    // announce of bob's channel that reaches her then is answered with an ask of her own, made as
    // new while the test's is in flight. Whichever reaches bob second is a claim, which a window
    // over the queue's bound (12 MiB over 1 MiB) is refused `Busy` by design (only a fresh
    // receiver is replayed it). With the session held before she listens, an announce asks
    // nothing.
    let alice = &ck.rig.nodes[0];
    alice
        .ask_channel_in(&space(), ck.bob().name(), ChannelMode::Window)
        .await
        .expect("bob answers alice");
    let mut items = alice
        .space(&space())
        .expect("alice holds the space")
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..latest()
            },
        )
        .expect("alice may read");
    let _pump = Pump::start(&ck.link, alice);
    let report = || {
        let rx = &alice.inner.chan.stats.rx;
        format!(
            "frames {}, accepted {}, duplicates {}, gaps {}, held {}, held_dropped {}, unchecked {}, \
             checkpoints {}, verified {}, over_rate {}, unverifiable {}, replayed {}, too_old {}",
            rx.frames.get(),
            rx.accepted.get(),
            rx.duplicates.get(),
            rx.gaps.get(),
            rx.held.get(),
            rx.held_dropped.get(),
            rx.unchecked.get(),
            rx.checkpoints.get(),
            rx.checkpoints_verified.get(),
            rx.checkpoints_over_rate.get(),
            rx.unverifiable.get(),
            rx.replayed.get(),
            rx.too_old.get()
        )
    };
    let mut next_index = 0u32;
    while next_index < 3_000 {
        match next(&mut items).await {
            Ok(got) => {
                let index = u32::from_be_bytes(got.bytes[..4].try_into().expect("four octets"));
                assert_eq!(index, next_index, "the replay is in order: {}", report());
                next_index += 1;
            }
            Err(GetNotice::Lagged { missed }) if missed <= 4 && next_index == 0 => {}
            Err(notice) => panic!(
                "after {next_index} of 3,000 replayed messages a notice came: {notice:?}: {}",
                report()
            ),
        }
    }
    assert_eq!(
        alice.inner.chan.stats.rx.unverifiable.get(),
        0,
        "{}",
        report()
    );
}

/// A `Latest` datagram emitted while a long fragmented run is being written goes after the run
/// (security review 3, M-1). It took its sequence after every fragment and went out at once on the
/// datagram lane, and no checkpoint of the run could cover it (a checkpoint covers what is below
/// the lowest sequence still waiting, and that is the run's next fragment): it stayed the oldest
/// frame accepted with no verified checkpoint, the receiver held the run after 100 ms (the default
/// period's `unchecked_max`) and ended the session `Unverifiable` after 3 s, on honest traffic.
/// The stream carries one fragment in 20 ms on a clock the test controls (tokio's, paused: both
/// ends read it): 48 MiB in about 3.9 s, past the 3 s, and a checkpoint every 1 MiB, four
/// fragments, 80 ms: under the receiver's 100 ms at the default period, so the run alone never
/// trips the time rule (a stream slower than that does, whatever the datagram: §13.12 item 56).
#[tokio::test(flavor = "current_thread")]
async fn a_latest_datagram_emitted_during_a_run_that_takes_seconds_does_not_end_the_session() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    let carol = Arc::clone(&ck.carol().inner);
    let link = Arc::clone(&ck.link);
    let pump = tokio::spawn({
        let carol = Arc::clone(&carol);
        async move {
            loop {
                // The datagrams first, as they come; the stream one fragment in 20 ms.
                if let Some(frame) = link.pop_datagram() {
                    carol.chan_deliver(frame, HONEST, Instant::now()).await;
                } else if let Some(frame) = link.pop_stream() {
                    carol.chan_deliver(frame, HONEST, Instant::now()).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }
    });
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let sent = [(path(0), pattern(48 * MIB, 5)), (path(1), pattern(100, 6))];
    for (at, bytes) in &sent {
        bob.emit(at, bytes.clone(), EmitOptions::latest())
            .now_or_never()
            .expect("a Latest emission never waits")
            .expect("bob emits");
    }
    let report = || rx_report(&carol.chan.stats.rx);
    latest_values(
        &mut ck.items,
        &sent,
        "the run and the datagram",
        true,
        report,
    )
    .await;
    pump.abort();
    let rx = &carol.chan.stats.rx;
    assert_eq!(
        (rx.unverifiable.get(), rx.held_dropped.get()),
        (0, 0),
        "{}",
        report()
    );
}

/// A flood of 1 MiB `Latest` messages over a stream whose frames are the ring's (128 KiB: nine
/// fragments a message, and one checkpoint between the eighth and the ninth, channel.md §19.4):
/// a newer message replaces the older runs that have not begun (of its name, and of the others to
/// make room in the queue), **and the checkpoint queued between a replaced run's fragments goes
/// with it**. Left in the FIFO, every replaced run's checkpoint stayed: the writer signed and wrote
/// one orphan checkpoint after another, the runs queued behind them were replaced before it
/// reached them, and nothing of the flood arrived (R33: 1 MiB `Latest` over the origin ring
/// delivered nothing in 3 of 3 runs). Bob emits without the writer running between emissions.
#[tokio::test(flavor = "current_thread")]
async fn a_replaced_run_takes_its_checkpoint_with_it_and_the_newest_of_a_flood_arrives() {
    let ring_frames = LinkConfig {
        stream_frame_max: 128 * 1024,
        ..LinkConfig::default()
    };
    let mut ck = ck(ChannelMode::Latest, latest(), ring_frames).await;
    ck.pause_tick();
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Latest, 0)
        .expect("bob's channel");
    let (names, count) = (4u32, 200u32);
    let mut newest = None;
    for i in 0..count {
        let at = path((i % names) as u8);
        let bytes = pattern(MIB, (i % 251) as u8);
        bob.emit(&at, bytes.clone(), EmitOptions::latest())
            .now_or_never()
            .expect("a Latest emission never waits")
            .expect("bob emits");
        newest = Some((at, bytes));
    }
    let queued = tx.checkpoints_queued();
    assert!(
        queued <= 2 * names,
        "{count} emissions over {names} names left {queued} checkpoints queued: the replaced \
         runs' checkpoints stayed behind"
    );
    let carol = Arc::clone(&ck.carol().inner);
    let _pump = Pump::start(&ck.link, ck.carol());
    latest_values(
        &mut ck.items,
        &[newest.expect("emitted")],
        "the newest emission",
        true,
        || rx_report(&carol.chan.stats.rx),
    )
    .await;
}

/// The frames a channel queues are cut by checkpoints by what is queued, control frames included
/// (security review 3, M-2). Each fresh name queues a `BIND` and then its message, two frames, and
/// a megabyte-weighted FIFO bound (64 octets a message) does not limit frames that weigh nothing:
/// 3,000 names are 6,000 frames queued on a stalled stream, and the checkpoint the written-frames
/// trigger queues sits at the tail behind about 5,000 of them, so a receiver finds more than the
/// 4,096 frames it holds at uncovered. Opened, the stream is read by the receiver: nothing is
/// forgotten, held or told.
#[tokio::test(flavor = "current_thread")]
async fn three_thousand_names_queued_on_a_stalled_stream_are_cut_by_checkpoints() {
    let ck = ck_with(
        ChannelMode::Reliable,
        latest(),
        LinkConfig {
            stream_window: 1,
            ..LinkConfig::default()
        },
        super::config::CHECKPOINT_MAX,
    )
    .await;
    ck.pause_tick();
    tokio::time::pause();
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    for i in 0..3_000u32 {
        let at = Name::root().append(format!("n{i}"));
        bob.emit(&at, Bytes::from_static(b"x"), EmitOptions::reliable())
            .now_or_never()
            .expect("a Reliable emission with room does not wait")
            .expect("bob emits");
    }
    let carol = Arc::clone(&ck.carol().inner);
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Reliable, 0)
        .expect("bob's channel");
    let _pump = Pump::start(&ck.link, ck.carol());
    // The clock is tokio's, paused, and moves a millisecond for each round of the tasks: the
    // receiver's silence rule (3 s with no verified checkpoint) is a clock, and a machine that
    // is slow ends the session of a receiver that is only starved (seen: eight in ten runs of
    // this case with three copies of the suite on the machine). What is asked is that the
    // checkpoints come by what was queued, not by the time.
    let report = || rx_report(&carol.chan.stats.rx);
    for _ in 0..30_000 {
        let rx = &carol.chan.stats.rx;
        if (rx.messages.get() >= 3_000 && tx.is_idle()) || rx.unverifiable.get() > 0 {
            break;
        }
        super::checkpoint_flow_tests::settle().await;
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    let rx = &carol.chan.stats.rx;
    assert!(
        rx.messages.get() >= 3_000 && tx.is_idle(),
        "the receiver did not read the 3,000 messages: {}",
        report()
    );
    assert_eq!(
        (
            rx.unverifiable.get(),
            rx.unchecked.get(),
            rx.held.get(),
            rx.held_dropped.get()
        ),
        (0, 0, 0, 0),
        "{}",
        report()
    );
    assert!(rx.gaps.get() <= 1, "at most the setup's gap: {}", report());
}

/// A burst of `UNBIND`s (the idle ids a new name frees at 3,687 live, up to 4,096 frames) is cut
/// too: queued in one emission behind the frames of the names before it on a stalled stream, it
/// would be about 11,000 frames with no checkpoint, past the 8,192 at which a receiver ends the
/// session (security review 3, M-2). The clock is tokio's, paused: the names idle for a minute in
/// an instant.
#[tokio::test(flavor = "current_thread")]
async fn a_burst_of_unbinds_freeing_idle_ids_is_cut_by_checkpoints_and_ends_nothing() {
    let ck = ck_with(
        ChannelMode::Reliable,
        latest(),
        LinkConfig {
            stream_window: 1,
            ..LinkConfig::default()
        },
        super::config::CHECKPOINT_MAX,
    )
    .await;
    ck.pause_tick();
    tokio::time::pause();
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let carol = Arc::clone(&ck.carol().inner);
    let emit = |name: Name| {
        bob.emit(&name, Bytes::from_static(b"x"), EmitOptions::reliable())
            .now_or_never()
            .expect("a Reliable emission with room does not wait")
            .expect("bob emits")
    };
    for i in 0..3_700u32 {
        emit(Name::root().append(format!("n{i}")));
    }
    // Every id has idled for more than the minute after which a table this full frees them.
    tokio::time::advance(Duration::from_secs(61)).await;
    emit(Name::root().append("fresh"));
    let unbinds = ck.bob().inner.chan.tx.stats.unbinds.get();
    assert!(unbinds >= 3_600, "the new name freed {unbinds} idle ids");
    // The stream opens.
    let _pump = Pump::start(&ck.link, ck.carol());
    for _ in 0..30_000 {
        let rx = &carol.chan.stats.rx;
        if rx.messages.get() >= 3_701 || rx.unverifiable.get() > 0 {
            break;
        }
        super::checkpoint_flow_tests::settle().await;
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    let rx = &carol.chan.stats.rx;
    let report = || rx_report(rx);
    assert_eq!(
        (
            rx.unverifiable.get(),
            rx.unchecked.get(),
            rx.held.get(),
            rx.held_dropped.get()
        ),
        (0, 0, 0, 0),
        "{}",
        report()
    );
    assert!(
        rx.messages.get() >= 3_700,
        "the receiver read what was queued: {}",
        report()
    );
}

/// A `Latest` sender that closes with a message waiting for the carrier ends its receivers with
/// `Closed`, and the message is written before the `END` (security review 3, L-1). The waiting
/// message held the watermark at its sequence, below the `END`'s, so the checkpoint queued after
/// the `END` listed nothing of it, the receiver held the `END` as a claim and ended the session
/// `Unverifiable` after 3 s (and the message was counted lost though it was emitted before the
/// close). The clock is tokio's, paused, at the default period.
#[tokio::test(flavor = "current_thread")]
async fn a_latest_sender_that_closes_with_a_message_waiting_ends_its_receivers_closed() {
    let mut ck = ck(ChannelMode::Latest, latest(), LinkConfig::default()).await;
    // The receiver's maintenance pass runs: it tells the reader how the live part ended.
    tokio::time::pause();
    let carol = Arc::clone(&ck.carol().inner);
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    // The carrier takes no datagram: the message waits in the datagram lane.
    ck.link.set_full(true);
    let sent = [(path(0), pattern(300, 9))];
    bob.emit(&sent[0].0, sent[0].1.clone(), EmitOptions::latest())
        .await
        .expect("bob emits");
    assert!(ck.bob().inner.chan_close(&space(), ChannelMode::Latest, 0));
    let rx = &carol.chan.stats.rx;
    let report = || rx_report(rx);
    // What the reader is told, in order: the message, then how the live part ended.
    let mut told: Vec<String> = Vec::new();
    'told: for _ in 0..200 {
        ck.advance(50).await;
        while let Some(Some(item)) = ck.items.next().now_or_never() {
            match item {
                Ok(got) => told.push(format!("{} octets", got.bytes.len())),
                Err(GetNotice::LiveEnded(LiveEnd::Ended { reason, .. })) => {
                    told.push(format!("ended {reason:?}"));
                    break 'told;
                }
                Err(_) => {}
            }
        }
    }
    assert_eq!(
        (told.len(), told.first().map(String::as_str)),
        (2, Some("300 octets")),
        "the message that waited, then the end: {told:?}: {}",
        report()
    );
    assert_eq!(told[1], "ended Closed", "{}", report());
    assert_eq!(rx.unverifiable.get(), 0, "{}", report());
}

// ---- a fragmented message read by a lane that holds (security review 4, H-1, M-1) ----------

/// A `Trust::Verified` reader holds every fragment until a checkpoint lists it, and the receiver
/// keeps the same frame for the checkpoint. Charged to the channel's 2 MiB share once for the
/// kept frame and again for the held one, four fragments of a group (1 MiB, then the checkpoint)
/// were 8 frames over the share: the oldest held fragment was dropped and told `Lagged`, on any
/// link, and the message was lost. A frame that is both kept and held is the same octets and is
/// charged once: a 3 MiB message arrives whole at the period's default and at the longest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verified_reader_gets_a_3_mib_message_whole_and_nothing_held_is_dropped() {
    for period in [
        super::config::ChannelConfig::default().checkpoint,
        super::config::CHECKPOINT_MAX,
    ] {
        let mut ck = ck_with(
            ChannelMode::Reliable,
            verified(),
            LinkConfig::default(),
            period,
        )
        .await;
        let _pump = Pump::start(&ck.link, ck.carol());
        let bob = ck.bob().space(&space()).expect("bob holds the space");
        let sent = pattern(3 * MIB, 4);
        let want = sent.clone();
        let emitter = tokio::spawn(async move {
            bob.emit(&path(0), sent, EmitOptions::reliable())
                .await
                .expect("bob emits");
        });
        assert_whole(
            first(&mut ck.items).await,
            &path(0),
            &want,
            &format!("period {period:?}: {}", rx_report(ck.stats())),
        );
        emitter.await.expect("the emitter ends");
        assert_eq!(
            ck.stats().held_dropped.get(),
            0,
            "period {period:?}: {}",
            rx_report(ck.stats())
        );
    }
}

/// A message in fragments over a **slow** stream arrives whole at a `Prompt` and at a `Verified`
/// reader, and nothing is dropped from the hold (security review 4, M-1; §13.12 item 58). One
/// frame in 300 ms is about 7 Mbit/s: a group of four fragments (one checkpoint's worth, 1 MiB)
/// takes 1.2 s, so the receiver holds `Prompt` delivery past `unchecked_max` (100 ms at the
/// default period) but not past the 3 s that ends the session; what it holds fits the share
/// (charged once, above), so the checkpoint that follows the group releases it. The clock is
/// tokio's, paused, so the pace is exact.
#[tokio::test(flavor = "current_thread")]
async fn a_run_at_300_ms_a_fragment_arrives_whole_at_a_prompt_and_a_verified_reader() {
    let mut ck = ck(ChannelMode::Reliable, verified(), LinkConfig::default()).await;
    ck.pause_tick();
    tokio::time::pause();
    let mut prompt = ck
        .carol()
        .space(&space())
        .expect("carol is a member")
        .get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                ..latest()
            },
        )
        .expect("carol may read");
    let carol = Arc::clone(&ck.carol().inner);
    let link = Arc::clone(&ck.link);
    let pump = tokio::spawn(async move {
        loop {
            if let Some(frame) = link.pop_stream() {
                carol.chan_deliver(frame, HONEST, Instant::now()).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
            } else {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let sent = pattern(3 * MIB, 8);
    bob.emit(&path(0), sent.clone(), EmitOptions::reliable())
        .now_or_never()
        .expect("a Reliable emission with room does not wait")
        .expect("bob emits");
    let what = format!("a run at 300 ms a fragment: {}", rx_report(ck.stats()));
    assert_whole(first(&mut prompt).await, &path(0), &sent, &what);
    assert_whole(first(&mut ck.items).await, &path(0), &sent, &what);
    pump.abort();
    assert_eq!(
        (
            ck.stats().held_dropped.get(),
            ck.stats().unverifiable.get(),
            // The rig's own setup gap, once for each of the two lanes.
            ck.stats().gaps.get() <= 2
        ),
        (0, 0, true),
        "{}",
        rx_report(ck.stats())
    );
    // Charged once and given back once: the node's budget for kept and held frames is empty.
    assert_eq!(
        ck.carol().inner.chan.rx.budget.used(),
        0,
        "{}",
        rx_report(ck.stats())
    );
}

/// The `BIND` frames of a fresh receiver's welcome are cut once every `CHECKPOINT_FRAMES`, by the
/// FIFO's own count (`State::control`), not twice: an explicit cut in the welcome's loop queued a
/// second checkpoint right after the first (security review 4, Info). 3,000 names, a fresh device
/// joining: no two checkpoints are adjacent on the stream and there are no more than one for each
/// 1,024 frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_binds_of_a_welcome_are_cut_once_not_twice() {
    use super::checkpoint_flow_tests::is_checkpoint;
    let ck = ck_with(
        ChannelMode::Latest,
        latest(),
        LinkConfig {
            stream_window: 64 * MIB,
            ..LinkConfig::default()
        },
        super::config::CHECKPOINT_MAX,
    )
    .await;
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    // The datagrams are read and dropped as they come (the link's datagram side takes a few and
    // asks to be read), so the lane is not what this case waits on.
    let drain = tokio::spawn({
        let link = Arc::clone(&ck.link);
        async move {
            loop {
                while link.pop_datagram().is_some() {}
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    });
    for i in 0..3_000u32 {
        let at = Name::root().append(format!("n{i}"));
        bob.emit(&at, Bytes::from_static(b"x"), EmitOptions::latest())
            .await
            .expect("bob emits");
    }
    let tx = ck
        .bob()
        .inner
        .chan
        .tx
        .get(&space(), ChannelMode::Latest, 0)
        .expect("bob's channel");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !tx.is_idle() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the emissions were not written in 20 s: pending {}, lane {:?}, queued {}",
            tx.pending(),
            tx.datagram_lane(),
            tx.checkpoints_queued()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drain.abort();
    ck.link.take_stream();
    ck.link.take_datagrams();
    // A device that was not a receiver before joins: HELLO, then a BIND for each name past the
    // session's table.
    tx.welcome(true, false, None, true, Instant::now())
        .expect("a fresh device is welcomed");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !tx.is_idle() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the welcome was not written in 20 s: pending {}, lane {:?}, queued {}",
            tx.pending(),
            tx.datagram_lane(),
            tx.checkpoints_queued()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let frames = ck.link.take_stream();
    let wire: Vec<bool> = frames.iter().map(is_checkpoint).collect();
    let checkpoints = wire.iter().filter(|c| **c).count();
    let others = wire.len() - checkpoints;
    assert!(
        others > 2_500,
        "the welcome queued the binds: {others} frames besides checkpoints"
    );
    assert!(
        wire.windows(2).all(|w| !(w[0] && w[1])),
        "two checkpoints were written one after the other: {checkpoints} of {} frames",
        wire.len()
    );
    assert!(
        checkpoints <= others / 1_024 + 1,
        "{checkpoints} checkpoints for {others} frames: one for each 1,024 at most"
    );
}

// ---- the smallest fragment (security review 5, L-1) -------------------------------------------

/// A receiver charges a frame it keeps for a checkpoint and holds for a lane once only from 32 KiB
/// (below that the frame is copied for the slot): a group of small fragments held by a `Verified`
/// reader would be charged twice and overflow the share. The writer therefore makes no fragment
/// under 32 KiB: a stream that takes frames of 20 KiB is refused a message over a frame, and the
/// refusal says what to do (send less).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_of_small_frames_is_refused_a_large_message_and_the_refusal_says_what_to_do() {
    let ck = ck(
        ChannelMode::Reliable,
        verified(),
        LinkConfig {
            stream_frame_max: 20 * 1024,
            ..LinkConfig::default()
        },
    )
    .await;
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let err = bob
        .emit(&path(0), pattern(3 * MIB, 2), EmitOptions::reliable())
        .await
        .expect_err("a message that fits no frame and no 32 KiB fragment is refused");
    match &err {
        EmitError::TooLarge { what, max, .. } => {
            assert_eq!(*what, "message that fits no frame of the stream");
            assert_eq!(*max, 20 * 1024);
        }
        other => panic!("a TooLarge was due: {other:?}"),
    }
    assert!(err.to_string().contains("send less"), "{err}");
}

/// A stream that takes frames just over 32 KiB carries the message in fragments of 31 KiB or more
/// that the receiver keeps as handles: a `Verified` reader gets 3 MiB whole, nothing dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_of_33_kib_frames_carries_a_3_mib_message_to_a_verified_reader() {
    let mut ck = ck(
        ChannelMode::Reliable,
        verified(),
        LinkConfig {
            stream_frame_max: 33 * 1024,
            ..LinkConfig::default()
        },
    )
    .await;
    let _pump = Pump::start(&ck.link, ck.carol());
    let bob = ck.bob().space(&space()).expect("bob holds the space");
    let sent = pattern(3 * MIB, 6);
    let want = sent.clone();
    let emitter = tokio::spawn(async move {
        bob.emit(&path(0), sent, EmitOptions::reliable())
            .await
            .expect("bob emits");
    });
    assert_whole(
        first(&mut ck.items).await,
        &path(0),
        &want,
        &format!("33 KiB frames: {}", rx_report(ck.stats())),
    );
    emitter.await.expect("the emitter ends");
    assert_eq!(
        ck.stats().held_dropped.get(),
        0,
        "{}",
        rx_report(ck.stats())
    );
}
