//! A process as a whole, from what a program calls: who may send, what waits, what a removal does,
//! and how a channel ends.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_packet::Name;
use ndn_refusal::NextStep;

use crate::api::{Channels, Mode, Select};
use crate::carrier_kit::LinkConfig;
use crate::core::table::Table;
use crate::frame::{Header, open};
use crate::kit::*;
use crate::rt::Instant;
use crate::rx::Delivery;
use crate::wire::ChannelMode;

fn path(i: usize) -> Name {
    Name::root().append(format!("n{i}"))
}

fn x() -> Bytes {
    Bytes::from_static(b"x")
}

/// The channels of Alice's laptop with their tasks, over a connection that records.
async fn open_channels(core: &Arc<Table>, conn: &Arc<FakeConn>) -> Arc<Channels> {
    let me = alice();
    core.i_am(&me);
    let signer = Arc::new(NeverSigns(me.key.clone()));
    let opened = Channels::open(core.clone(), signer, conn.clone(), me.device, clock).await;
    opened.unwrap()
}

/// The frames of `sent` that open under `key`, and those that do not.
fn opened_by(key: &Forge, sent: Vec<Bytes>) -> (usize, usize) {
    let cipher = key.cipher();
    let (yes, no): (Vec<_>, Vec<_>) = sent
        .into_iter()
        .partition(|frame| open(&cipher, frame.clone(), 1 << 21).is_ok());
    (yes.len(), no.len())
}

/// Carol is removed, and nothing else is called. Messages wait in both lanes, another is emitted,
/// the carrier takes everything again, and the task has not run: no frame leaves, and once it has
/// run none ever opens under the key Carol holds. The same when the collection moves without
/// anybody losing a right, with the same key.
#[tokio::test(start_paused = true)]
async fn no_frame_opens_under_the_key_of_somebody_whose_removal_is_stored() {
    for removed in [true, false] {
        let me = alice();
        let (bob, carol) = (signer("/bob", "phone"), signer("/carol", "tablet"));
        let still = LinkConfig {
            stream_window: 1,
            ..LinkConfig::default()
        };
        let alice = Sending::new(ChannelMode::Latest, still).await;
        let core = Arc::clone(&alice.world.core);
        core.key(&carol, Some(FOREVER));
        core.set(&policy(), Some(parties(&[&me], &[&bob, &carol])));
        alice.world.pass().await;
        let old = alice.admit(&carol, false, None);
        alice.admit(&bob, false, None);
        alice.put(&path(9), &x());
        after(50).await;
        assert!(alice.link.queued_stream_bytes() > 0, "the stream is full");
        let _ = alice.link.take_datagrams();
        // A datagram and a frame of the stream wait.
        alice.link.set_full(true);
        alice.put(&path(0), &x());
        alice.put(&path(1), &Bytes::from(vec![7; 20_000]));
        after(1).await;
        assert!(alice.tx.pending() >= 1);

        let readers: &[_] = if removed { &[&bob] } else { &[&bob, &carol] };
        core.set(&policy(), Some(parties(&[&me], readers)));
        let tx = Arc::clone(&alice.tx);
        let later = tokio::spawn(async move {
            let now = Instant::now();
            tx.emit(&path(2), &x(), Mode::Latest, now).await.unwrap();
        });
        alice.link.set_full(false);
        let mut left = Vec::new();
        for _ in 0..20 {
            tokio::task::yield_now().await;
            left.extend(alice.link.take_datagrams());
        }
        assert!(left.is_empty(), "sealed before anybody judged");
        // One frame of the stream may have been sealed before, and waited for the link.
        assert!(alice.link.take_stream().len() <= 1);
        after(1).await;
        assert!(alice.link.take_stream().len() <= 1);
        after(1).await;
        assert!(alice.link.take_stream().is_empty());
        assert!(!later.is_finished(), "it is taken before anybody judged");

        alice.world.pass().await;
        later.await.unwrap();
        let mut sent = Vec::new();
        for _ in 0..20 {
            after(5).await;
            sent.extend(alice.link.take_datagrams());
            sent.extend(alice.link.take_stream());
        }
        assert_eq!(alice.tx.pending(), 0);
        let (hers, not_hers) = opened_by(&old, sent);
        assert_eq!(alice.world.hub.stats.rekeys.get(), u64::from(removed));
        if removed {
            assert_eq!(hers, 0, "Carol reads on");
            assert!(not_hers >= 2);
            let new = alice.admit(&bob, false, None);
            assert_eq!(new.epoch, old.epoch + 1);
        } else {
            assert_eq!(not_hers, 0, "the key changed for nothing");
            assert!(hers >= 2);
        }
    }
}

/// `Reliable` in the same case: what is emitted waits for the task, and goes on by itself.
#[tokio::test(start_paused = true)]
async fn an_emission_that_finds_the_collection_moved_waits_for_the_task() {
    let me = alice();
    let bob = signer("/bob", "phone");
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let old = alice.admit(&bob, false, None);
    after(50).await;
    let _ = alice.link.take_stream();
    alice.world.core.set(&policy(), Some(parties(&[&me], &[])));
    let tx = Arc::clone(&alice.tx);
    let emitting = tokio::spawn(async move {
        for i in 0..3 {
            let now = Instant::now();
            tx.emit(&path(i), &x(), Mode::Reliable, now).await.unwrap();
        }
    });
    after(1_000).await;
    assert!(!emitting.is_finished() && alice.link.take_stream().is_empty());
    alice.world.pass().await;
    emitting.await.unwrap();
    after(50).await;
    assert_eq!(opened_by(&old, alice.link.take_stream()).0, 0);
}

/// A device that may not write is refused before a channel is made. One that loses the right has
/// what it queued discarded, its listeners are told the end, and its next emission is refused.
#[tokio::test(start_paused = true)]
async fn a_device_that_may_not_write_is_refused_and_its_channel_ends() {
    let core = World::core(&[], &[&alice()]);
    core.set(&policy(), Some(parties(&[], &[&alice()])));
    let conn = Arc::new(FakeConn::default());
    let channels = open_channels(&core, &conn).await;
    let live = channels.at(&policy());
    let refused = live.emit(&path(0), x(), Mode::Latest).await.unwrap_err();
    assert_eq!(
        (refused.next(), refused.reason.n()),
        (NextStep::AskOwner, 128)
    );
    channels.close().await;

    let me = alice();
    let bob = signer("/bob", "phone");
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let (hears, mut items, _) = alice.listener(&bob).await;
    let _carry = alice.carry(&hears);
    alice.emit(&path(0), &x(), Mode::Reliable).await;
    after(50).await;
    assert_eq!(told(&mut items).len(), 1);
    alice
        .world
        .core
        .set(&policy(), Some(parties(&[&bob], &[&me])));
    let waits = Bytes::from_static(b"not to be sent");
    let at = path(0);
    let emission = alice.tx.emit(&at, &waits, Mode::Reliable, Instant::now());
    let mut emission = Box::pin(emission);
    assert!(emission.as_mut().now_or_never().is_none());
    alice.world.pass().await;
    assert!(emission.await.is_err(), "its channel is gone");
    after(50).await;
    assert_eq!(told(&mut items), ["ended 133"]);
    let refused = alice
        .world
        .hub
        .sender(&policy(), ChannelMode::Reliable)
        .await;
    let refused = refused.map(|_| ()).unwrap_err();
    assert_eq!(refused.next(), NextStep::AskOwner);
    assert!(refused.why.contains("no writer"), "{}", refused.why);
}

/// While nobody's right is known an emission says so; it is judged again every 2 s though nothing
/// moves, and then goes on.
#[tokio::test(start_paused = true)]
async fn while_nobodys_right_is_known_an_emission_is_told_to_try_again() {
    let me = alice();
    let alice = Sending::new(ChannelMode::Latest, LinkConfig::default()).await;
    alice.admit(&signer("/bob", "phone"), false, None);
    alice.world.core.set(&policy(), None);
    let next = alice.world.pass().await.unwrap();
    assert_eq!(next - Instant::now(), Duration::from_secs(2));
    let refused = alice
        .tx
        .emit(&path(0), &x(), Mode::Latest, Instant::now())
        .await;
    let Err(crate::tx::Refused::Error(why)) = refused else {
        panic!("{refused:?}")
    };
    assert_eq!((why.next(), why.reason.n()), (NextStep::RetryLater, 128));
    alice.world.core.set(&policy(), Some(parties(&[&me], &[])));
    alice.world.pass().await;
    alice.put(&path(0), &x());
}

/// A connection without channel frames, or without an ordered stream of them, is refused when the
/// channels are opened, with what to do: live data nothing can prove is given to nobody.
#[tokio::test]
async fn a_connection_without_channel_frames_or_a_stream_is_refused_at_open() {
    let me = alice();
    let core = World::core(&[&me], &[]);
    for (frame_max, stream) in [(0, true), (9_000, false)] {
        let conn = FakeConn::default();
        conn.frame_max.store(frame_max, Ordering::SeqCst);
        conn.stream.store(stream, Ordering::SeqCst);
        let signer = Arc::new(NeverSigns(me.key.clone()));
        let device = me.device.clone();
        let opened = Channels::open(core.clone(), signer, Arc::new(conn), device, clock).await;
        let Err(refused) = opened else {
            panic!("it opened")
        };
        assert_eq!(
            (refused.next(), refused.reason.n()),
            (NextStep::FixLocal, 128)
        );
        assert!(
            refused.why.contains("connect to a forwarder"),
            "{}",
            refused.why
        );
    }
}

/// `Latest` never waits, `Reliable` waits for a full stream and goes on. Past what a process may
/// queue of large messages both are told to try again, and are taken when some have left.
#[tokio::test(start_paused = true)]
async fn latest_never_waits_and_reliable_waits_and_goes_on() {
    let still = LinkConfig {
        stream_window: 1,
        ..LinkConfig::default()
    };
    let big = Bytes::from(vec![7; 400 << 10]);
    let latest = Sending::new(ChannelMode::Latest, still.clone()).await;
    latest.admit(&signer("/bob", "phone"), false, None);
    for i in 0..100 {
        latest.put(&path(i % 3), &big);
    }

    let reliable = Sending::new(ChannelMode::Reliable, still).await;
    reliable.admit(&signer("/bob", "phone"), false, None);
    let mut taken = 0;
    let at = path(0);
    let mut waits = loop {
        let now = Instant::now();
        let mut next = Box::pin(reliable.tx.emit(&at, &big, Mode::Reliable, now));
        match next.as_mut().now_or_never() {
            Some(done) => done.unwrap(),
            None => break next,
        }
        taken += 1;
        assert!(taken < 10, "a full queue takes more");
    };
    for _ in 0..50 {
        reliable.link.take_stream();
        after(1).await;
        if waits.as_mut().now_or_never().is_some() {
            break;
        }
        assert!(taken > 0);
    }

    // The bound of large messages is the process's.
    for mode in [Mode::Latest, Mode::Reliable] {
        let alice = Sending::new(
            mode.channel(),
            LinkConfig {
                stream_window: 1,
                ..LinkConfig::default()
            },
        )
        .await;
        alice.admit(&signer("/bob", "phone"), false, None);
        alice.world.hub.tx.big.set_limit(5 << 20);
        let large = Bytes::from(vec![7; 3 << 20]);
        let at = path(1);
        alice
            .tx
            .emit(&path(0), &large, mode, Instant::now())
            .await
            .unwrap();
        let second = alice
            .tx
            .emit(&at, &large, mode, Instant::now())
            .now_or_never();
        let Some(Err(crate::tx::Refused::Error(why))) = second else {
            panic!("{mode:?}: {second:?}")
        };
        assert_eq!((why.next(), why.reason.n()), (NextStep::RetryLater, 129));
        assert_eq!(why.retry_after_ms, Some(100));
        while !alice.tx.is_idle() {
            alice.link.take_stream();
            after(1).await;
        }
        alice.emit(&at, &large, mode).await;
    }
}

/// `close` sends what was emitted before it, then the end with the checkpoint that lists it: also
/// when a message still waits for the carrier. After it nothing is sent or opened.
#[tokio::test(start_paused = true)]
async fn close_ends_every_channel_after_what_was_emitted() {
    for mode in [Mode::Latest, Mode::Reliable, Mode::Window(8)] {
        let alice = Sending::new(mode.channel(), LinkConfig::default()).await;
        let (bob, mut items, held) = alice.listener(&signer("/bob", "phone")).await;
        let mut own = alice.world.listen();
        alice.link.set_full(true);
        let last = Bytes::from_static(b"last");
        alice.emit(&path(0), &last, mode).await;
        let hub = Arc::clone(&alice.world.hub);
        let closing = tokio::spawn(async move { hub.close().await });
        after(10).await;
        alice.link.set_full(false);
        let _carry = alice.carry(&bob);
        closing.await.unwrap();
        after(50).await;
        let said = told(&mut items);
        assert_eq!(said.len(), 2, "{mode:?}: {said:?}");
        assert!(said[0].starts_with("/n0=last"));
        assert_eq!(said[1], "ended 133");
        assert!(bob.hub.sessions.get(held.id).is_none());
        assert_eq!(
            told(&mut own).last().unwrap(),
            "over",
            "its own readers end"
        );
        let refused = alice.world.hub.sender(&policy(), mode.channel()).await;
        assert_eq!(refused.map(|_| ()).unwrap_err().next(), NextStep::FixLocal);
    }
}

/// The whole process with its tasks: what the forwarder routes here is given, a `Keep` goes out for
/// the session at once and every 10 s, and dropping the last `Items` sends one `Unsub` and no more.
#[tokio::test(start_paused = true)]
async fn an_open_process_reads_its_connection_keeps_its_routes_and_lets_them_go() {
    use ndn_transport::side_header::{UpOp, UpRecord};
    let (me, bob) = (alice(), signer("/bob", "phone"));
    let core = World::core(&[&me, &bob], &[]);
    let conn = Arc::new(FakeConn::default());
    let channels = open_channels(&core, &conn).await;
    let live = channels.at(&policy());
    let mut items = live.get(Select::Prefix(Name::root())).await.unwrap();
    let ch = Forge::new(ChannelMode::Reliable, &bob);
    let asked = World::of(&World::core(&[&me, &bob], &[]), &me);
    let answer = ch.answer(&asked, ch.record(1, 3_600));
    let now = Instant::now();
    channels.hub.install(answer, true, now).await.unwrap();
    let ups = |conn: &FakeConn| {
        let sent = conn.take();
        let read = sent.iter().map(|(f, _)| UpRecord::parse(f).unwrap());
        read.map(|up| (up.id, up.op)).collect::<Vec<_>>()
    };
    assert_eq!(ups(&conn), [(ch.id, UpOp::Keep)]);
    let hello = ch.control(1, crate::control::Control::Hello { seq: 2 });
    let first = ch.data(
        ndn_transport::SideClass::Stream,
        2,
        &[named(1, &letter(b'a'), b"1")],
    );
    conn.route(hello.clone(), 5);
    conn.route(first.clone(), 5);
    assert_eq!(next_message(&mut items).await.seq, 2);
    let mut seq = 3;
    let mut unproven = vec![hello, first];
    for _ in 0..25 {
        let of: Vec<_> = unproven.iter().collect();
        let lo = Header::decode(of[0]).map_or(seq, |h| h.seq0);
        conn.route(ch.checkpoint(seq, lo, seq, &of), 5);
        unproven = vec![conn_message(&ch, seq + 1)];
        conn.route(unproven[0].clone(), 5);
        assert_eq!(next_message(&mut items).await.seq, seq + 1);
        seq += 2;
        after(1_000).await;
    }
    assert_eq!(ups(&conn), [(ch.id, UpOp::Keep); 2], "every 10 s");
    drop(items);
    after(60_000).await;
    assert_eq!(ups(&conn), [(ch.id, UpOp::Unsub)]);
    channels.close().await;
    assert!(live.get(Select::Path(path(0))).await.is_err());
}

fn conn_message(ch: &Forge, seq: u64) -> Bytes {
    ch.data(ndn_transport::SideClass::Stream, seq, &[bare(1, b"x")])
}

/// A session whose first frames never come ends after 2 s with what to do.
#[tokio::test(start_paused = true)]
async fn a_session_over_a_path_without_channel_frames_ends_after_2_s() {
    let mut fx = Fx::new(ChannelMode::Latest).await;
    after(1_999).await;
    fx.world.pass().await;
    assert!(fx.told().is_empty());
    after(1).await;
    fx.world.pass().await;
    assert_eq!(fx.told(), ["ended 131"]);
}

/// The greeting was lost and what the sender says comes: there is a way, and the session stays.
#[tokio::test(start_paused = true)]
async fn a_session_that_hears_its_sender_needs_no_greeting() {
    for mode in [
        ChannelMode::Latest,
        ChannelMode::Reliable,
        ChannelMode::Window,
    ] {
        let mut fx = Fx::new(mode).await;
        let one = fx.ch.data(
            ndn_transport::SideClass::Stream,
            5,
            &[named(1, &letter(b'a'), b"x")],
        );
        fx.take(&[&one, &fx.ch.checkpoint(6, 1, 6, &[&one])]).await;
        let asks = |fx: &Fx| -> Vec<_> {
            let asks = fx.world.hub.take_asks();
            asks.iter().map(|a| a.since).collect()
        };
        // The greeting of a window brings what was kept: all of it is asked for, once.
        let window = mode == ChannelMode::Window;
        assert_eq!(asks(&fx), if window { vec![Some(0)] } else { vec![] });
        after(2_500).await;
        fx.world.pass().await;
        let told = fx.told();
        assert!(!told.iter().any(|w| w.starts_with("ended")), "{told:?}");
        if window {
            let stream = ndn_transport::SideClass::Stream;
            fx.take(&[&fx.ch.data(stream, 9, &[bare(1, b"y")])]).await;
            assert_eq!(asks(&fx), [Some(7)]);
        }
    }
}

/// A forged frame's link is barred at the forwarder.
#[tokio::test(start_paused = true)]
async fn the_bar_asks_the_forwarder() {
    use crate::bar::IngressBar;
    let conn = Arc::new(FakeConn::default());
    let bar = crate::route::ConnectionBar { conn: conn.clone() };
    bar.bar(9);
    after(1).await;
    assert_eq!(*conn.barred.lock(), [9]);
}

/// A listener that has a session gets nothing from a program that says it is another device.
#[tokio::test(start_paused = true)]
async fn a_channel_id_somebody_holds_is_refused_to_another_sender() {
    let mut fx = Fx::new(ChannelMode::Latest).await;
    let mut bobs = Forge::new(ChannelMode::Latest, &fx.world.me.clone());
    bobs.id = fx.ch.id;
    let refused = bobs.join(&fx.world, 1).await.unwrap_err();
    assert!(refused.why.contains("holds"), "{}", refused.why);
    let genuine = fx.ch.data(
        ndn_transport::SideClass::Datagram,
        1,
        &[named(1, &letter(b'a'), b"x")],
    );
    assert_eq!(
        fx.deliver(&genuine).await,
        Delivery::Delivered { messages: 1 }
    );
    assert_eq!(fx.told().len(), 1);
    assert!(fx.items.next().now_or_never().is_none());
}
