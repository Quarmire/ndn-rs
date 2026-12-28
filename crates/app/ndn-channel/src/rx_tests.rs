//! What a receiver does with each frame: what is dropped before any cryptography, the replay window,
//! names, gaps, what waits for what, and what a frame costs. The clock is tokio's, paused: a case
//! moves it.

use std::sync::Arc;

use futures::{FutureExt, StreamExt};
use ndn_transport::side_header::{self, STREAM_FRAME_GRANT};

use crate::alloc_probe::{count_allocations, count_large_allocations, live_bytes};
use crate::api::Select;
use crate::control::Control;
use crate::frame::{Header, seal};
use crate::kit::*;
use crate::limits::STREAM_FRAME_MAX;
use crate::limits::{FRAME_OVERHEAD, MESSAGE_DEFAULT, MIN_FRAME_LEN, STREAM_FRAME_DEFAULT};
use crate::message::{MessageWriter, OutMessage, PAD};
use crate::replay::SEQ_JUMP_MAX;
use crate::rt::Instant;
use crate::rx::{Delivery, Dropped, REASK_EVERY};
use crate::sessions::RecvSession;
use crate::wire::ChannelMode;
use bytes::Bytes;
use ndn_transport::{FramePool, SideClass, SideKind};

const D: SideClass = SideClass::Datagram;
const S: SideClass = SideClass::Stream;
const ONE: Delivery = Delivery::Delivered { messages: 1 };

fn dropped(why: Dropped) -> Delivery {
    Delivery::Dropped(why)
}

async fn latest() -> Fx {
    Fx::new(ChannelMode::Latest).await
}

async fn reliable() -> Fx {
    Fx::new(ChannelMode::Reliable).await
}

// -- Before any cryptography -------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_forged_copy_of_a_frame_burns_no_sequence() {
    let mut fx = latest().await;
    let genuine = fx.ch.data(D, 10, &[named(1, &letter(b'a'), b"x")]);
    let mut forged = genuine.to_vec();
    forged[24] ^= 1;
    let forged = Bytes::from(forged);
    assert_eq!(fx.deliver(&forged).await, dropped(Dropped::Unauthentic));
    assert_eq!(fx.deliver(&genuine).await, ONE);
    assert_eq!(fx.told(), ["/a=x@10"]);
    // The sequence is taken now: neither costs an attempt.
    assert_eq!(fx.deliver(&genuine).await, dropped(Dropped::Replayed));
    assert_eq!(fx.deliver(&forged).await, dropped(Dropped::Replayed));
    assert_eq!(fx.stats().aead_attempts.get(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_sequence_below_the_window_is_dropped_before_the_aead() {
    let fx = latest().await;
    let top = 100_000;
    fx.take(&[&fx.ch.data(D, top, &[named(1, &letter(b'a'), b"x")])])
        .await;
    let old = fx.ch.data(D, top - 4_096, &[bare(1, b"old")]);
    assert_eq!(fx.deliver(&old).await, dropped(Dropped::TooOld));
    assert_eq!(fx.stats().aead_attempts.get(), 1);
    let edge = fx.ch.data(D, top - 4_095, &[bare(1, b"edge")]);
    assert_eq!(fx.deliver(&edge).await, ONE);
}

/// `genuine` with the octet at `at` changed.
fn patched(genuine: &Bytes, at: usize, value: u8) -> Bytes {
    let mut v = genuine.to_vec();
    v[at] = value;
    v.into()
}

/// A frame of a channel nobody holds, padded to `len`: it is never opened.
fn early(fx: &Fx, class: SideClass, id: u64, len: usize) -> Bytes {
    let mut v = fx.ch.data(class, 1, &[bare(1, b"x")]).to_vec();
    v[2..10].copy_from_slice(&id.to_be_bytes());
    v.resize(len.max(v.len()), 0);
    v.into()
}

#[tokio::test(start_paused = true)]
async fn junk_is_dropped_before_any_cryptography() {
    let fx = latest().await;
    let genuine = fx.ch.data(D, 1, &[named(1, &letter(b'a'), b"x")]);
    let long = |len: usize| {
        let mut v = genuine.to_vec();
        v.resize(len, 0);
        Bytes::from(v)
    };
    for (what, frame, why) in [
        ("under 46 octets", vec![0; 45].into(), Dropped::Short),
        (
            "an NDN packet",
            patched(&genuine, 0, 6),
            Dropped::NotASideFrame,
        ),
        ("version 3", patched(&genuine, 1, 0x60), Dropped::Version),
        ("no such kind", patched(&genuine, 1, 0x27), Dropped::Kind),
        (
            "a CHECKPOINT datagram",
            patched(&genuine, 1, 0x21),
            Dropped::Kind,
        ),
        ("an UP", patched(&genuine, 1, 0x24), Dropped::Kind),
        (
            "a QUERY",
            patched(&genuine, 1, side_header::QUERY),
            Dropped::Kind,
        ),
        (
            "an ANSWER",
            patched(&genuine, 1, side_header::ANSWER_STREAM),
            Dropped::Kind,
        ),
        ("no messages", patched(&genuine, 19, 0), Dropped::Count),
        (
            "a sequence at 2^63",
            patched(&genuine, 11, 0x80),
            Dropped::Sequence,
        ),
        (
            "over every limit",
            vec![0; STREAM_FRAME_MAX + 1].into(),
            Dropped::Oversize,
        ),
        ("over the session's limit", long(9_001), Dropped::Oversize),
        (
            "a datagram of a channel nobody holds",
            early(&fx, D, 5, 0),
            Dropped::UnknownChannel,
        ),
    ] {
        assert_eq!(fx.deliver(&frame).await, dropped(why), "{what}");
    }
    assert_eq!(fx.stats().aead_attempts.get(), 0);
    // None of them took the sequence.
    assert_eq!(fx.deliver(&genuine).await, ONE);

    let fx = reliable().await;
    let datagram = fx.ch.data(D, 1, &[named(1, &letter(b'a'), b"x")]);
    assert_eq!(fx.deliver(&datagram).await, dropped(Dropped::WrongClass));
    assert_eq!(fx.stats().aead_attempts.get(), 0);
}

/// A frame far above anything heard is refused and marks nothing, or one frame of a key holder
/// would make every genuine one after it too old. The sender is asked where it stands, and its
/// answer lets a receiver that was cut off go on.
#[tokio::test(start_paused = true)]
async fn a_frame_far_ahead_marks_nothing_and_asks_the_sender_where_it_stands() {
    let mut fx = latest().await;
    fx.take(&[&fx.ch.data(D, 1, &[named(1, &letter(b'a'), b"1")])])
        .await;
    for far in [1 << 62, (1 << 63) - 10, 1 + SEQ_JUMP_MAX + 1] {
        let forged = fx.ch.data(D, far, &[bare(1, b"forged")]);
        assert_eq!(fx.deliver(&forged).await, dropped(Dropped::TooFar));
    }
    let asks = fx.world.hub.take_asks();
    assert_eq!((asks.len(), asks[0].anew), (1, false));
    assert_eq!(fx.deliver(&fx.ch.data(D, 2, &[bare(1, b"2")])).await, ONE);
    let edge = 2 + SEQ_JUMP_MAX;
    assert_eq!(
        fx.deliver(&fx.ch.data(D, edge, &[bare(1, b"3")])).await,
        ONE
    );
    assert_eq!(fx.told(), [format!("/a=3@{edge}")]);
    // Cut off for longer than the bound: the answer says where the sender is.
    let gone = 5 * SEQ_JUMP_MAX;
    let back = fx.ch.data(D, gone, &[bare(1, b"back")]);
    assert_eq!(fx.deliver(&back).await, dropped(Dropped::TooFar));
    fx.ch.join(&fx.world, gone).await.unwrap();
    assert_eq!(fx.deliver(&back).await, ONE);
}

// -- Names ---------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_message_waits_50_ms_for_its_name() {
    let mut fx = latest().await;
    let ch = &fx.ch;
    // The datagram overtook its bind.
    fx.take(&[&ch.data(D, 1, &[bare(7, b"early")])]).await;
    after(49).await;
    assert_eq!(fx.rx().held(), 1);
    fx.take(&[&ch.bind(2, 7, &letter(b'a'))]).await;
    assert_eq!(told(&mut fx.items), ["/a=early@1"]);
    // At 50 ms it is dropped, with no frame to notice it: the task looks.
    fx.take(&[&ch.data(D, 3, &[bare(8, b"late")])]).await;
    after(50).await;
    fx.world.pass().await;
    assert_eq!((fx.rx().held(), fx.stats().unknown_name.get()), (0, 1));
    fx.take(&[&ch.bind(4, 8, &letter(b'b'))]).await;
    assert!(told(&mut fx.items).is_empty());
}

#[tokio::test(start_paused = true)]
async fn at_most_64_messages_of_a_channel_wait_for_their_names() {
    let fx = latest().await;
    for i in 0..70 {
        fx.take(&[&fx.ch.data(D, 1 + i, &[bare(100 + i, b"?")])])
            .await;
    }
    assert_eq!((fx.rx().held(), fx.stats().hold_full.get()), (64, 6));
}

/// `Reliable` promises every message: one dropped for want of its name is told.
#[tokio::test(start_paused = true)]
async fn a_message_dropped_for_its_name_is_told_in_reliable() {
    let mut fx = reliable().await;
    fx.take(&[&fx.ch.data(S, 1, &[bare(7, b"?")])]).await;
    after(50).await;
    fx.world.pass().await;
    assert_eq!(fx.told(), ["lagged 1"]);
}

#[tokio::test(start_paused = true)]
async fn an_id_bound_again_after_an_unbind_is_another_name() {
    let mut fx = latest().await;
    let ch = &fx.ch;
    fx.take(&[
        &ch.data(D, 1, &[named(1, &letter(b'a'), b"a")]),
        &ch.control(2, Control::Unbind { id: 1 }),
        &ch.data(D, 3, &[named(1, &letter(b'b'), b"b")]),
        &ch.data(D, 4, &[bare(1, b"b2")]),
    ])
    .await;
    assert_eq!(fx.told(), ["/a=a@1", "/b=b2@4"]);
}

// -- The modes ------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn latest_gives_the_newest_of_each_name_and_never_an_older_one_after_it() {
    let mut fx = latest().await;
    let ch = &fx.ch;
    let (a, b) = (letter(b'a'), letter(b'b'));
    fx.take(&[&ch.data(
        D,
        1,
        &[named(1, &a, b"a1"), named(2, &b, b"b1"), bare(1, b"a2")],
    )])
    .await;
    assert_eq!(told(&mut fx.items), ["/a=a2@3", "/b=b1@2"]);
    // 20 overtook 10: a gap is expected, the older one stays out, also after the newer was read.
    fx.take(&[
        &ch.data(D, 20, &[bare(1, b"new")]),
        &ch.data(D, 10, &[bare(1, b"old")]),
    ])
    .await;
    assert_eq!(told(&mut fx.items), ["/a=new@20"]);
    fx.take(&[&ch.data(D, 11, &[bare(1, b"older")])]).await;
    assert!(told(&mut fx.items).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_gap_in_reliable_is_told_in_its_place() {
    let mut fx = reliable().await;
    let ch = &fx.ch;
    fx.take(&[
        &ch.control(1, Control::Hello { seq: 2 }),
        &ch.data(S, 2, &[named(1, &letter(b'a'), b"two"), bare(1, b"three")]),
        &ch.data(S, 6, &[bare(1, b"six")]),
        &ch.data(S, 7, &[bare(1, b"seven")]),
    ])
    .await;
    let want = [
        "/a=two@2",
        "/a=three@3",
        "lagged 2",
        "/a=six@6",
        "/a=seven@7",
    ];
    assert_eq!(told(&mut fx.items), want);
    assert_eq!(fx.stats().reasks.get(), 0, "only Window asks again");
    assert!(fx.world.hub.rx.path_seen(fx.ch.id));
}

#[tokio::test(start_paused = true)]
async fn window_asks_again_from_the_first_missing_sequence_once_a_second() {
    let mut fx = Fx::new(ChannelMode::Window).await;
    let ch = &fx.ch;
    fx.take(&[
        &ch.control(1, Control::Hello { seq: 2 }),
        &ch.data(S, 2, &[named(1, &letter(b'a'), b"2")]),
        &ch.data(S, 5, &[bare(1, b"5")]),
    ])
    .await;
    let since = |fx: &Fx| {
        let asks = fx.world.hub.take_asks();
        asks.iter().map(|a| a.since).collect::<Vec<_>>()
    };
    assert_eq!(since(&fx), [Some(3)]);
    fx.take(&[&ch.data(S, 8, &[bare(1, b"8")])]).await;
    assert!(since(&fx).is_empty(), "a second has not passed");
    after(REASK_EVERY.as_millis() as u64).await;
    let next = ch.data(S, 9, &[bare(1, b"9")]);
    assert_eq!(fx.deliver(&next).await, Delivery::Deferred);
    assert_eq!(since(&fx), [Some(6)]);
    let want = ["/a=2@2", "lagged 2", "/a=5@5", "lagged 2", "/a=8@8"];
    assert_eq!(told(&mut fx.items), want);
}

#[tokio::test(start_paused = true)]
async fn a_replayed_message_is_given_once_under_its_first_sequence() {
    let mut fx = Fx::new(ChannelMode::Window).await;
    let ch = &fx.ch;
    let a = letter(b'a');
    let replay = |seq: u64, payload: &'static [u8]| OutMessage {
        origin: Some(seq),
        ..named(1, &a, payload)
    };
    let hello = ch.control(10, Control::Hello { seq: 11 });
    let live = ch.data(S, 11, &[named(1, &a, b"live")]);
    let again = ch.data(S, 12, &[replay(11, b"live"), replay(7, b"older")]);
    fx.take(&[&hello, &live, &again]).await;
    let mut got = told(&mut fx.items);
    got.retain(|s| !s.starts_with("lagged"));
    assert_eq!(got, ["/a=live@11", "/a=older@7"]);
    assert_eq!(fx.stats().duplicates.get(), 1);
}

/// A replayed message names a sequence of the past: one above its own frame would mute the name
/// for every genuine message until the sender gets there.
#[tokio::test(start_paused = true)]
async fn a_first_sequence_in_the_future_is_refused_with_its_frame() {
    let mut fx = latest().await;
    let mut plain = vec![0x01 | 0x08];
    crate::varint::write(&mut plain, 1 << 60).unwrap();
    plain.extend_from_slice(&[1, 3, 8, 1, b'a', 1, b'x']);
    let forged = fx.ch.sealed(SideKind::Data, D, 1, &plain);
    assert!(matches!(fx.deliver(&forged).await, Delivery::Ended(_)));
    assert_eq!(fx.told(), ["ended 132"]);
}

/// A full queue stops the stream, and a read or the end of the `Items` lets it go on.
#[tokio::test(start_paused = true)]
async fn a_full_reliable_queue_stalls_the_stream_until_it_is_read_or_dropped() {
    let big = vec![7u8; 400 * 1024];
    let frame = |fx: &Fx, seq: u64| {
        let a = letter(b'a');
        fx.ch.data(S, seq, &[named(1, &a, &big)])
    };
    for read in [true, false] {
        let mut fx = reliable().await;
        for seq in 1..=3 {
            assert_eq!(fx.deliver(&frame(&fx, seq)).await, ONE);
        }
        let hub = std::sync::Arc::clone(&fx.world.hub);
        let fourth = frame(&fx, 4);
        let now = crate::rt::Instant::now();
        let mut fourth = Box::pin(async move { hub.deliver(fourth, 7, now).await });
        assert!((&mut fourth).now_or_never().is_none(), "it waits for room");
        assert_eq!(fx.stats().accepted.get(), 3);
        if read {
            fx.items.next().await.unwrap().unwrap();
            assert_eq!(fourth.await, ONE);
        } else {
            drop(fx.items);
            // Nobody listens any more: the session ended with them.
            assert_eq!(fourth.await, dropped(Dropped::UnknownChannel));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_items_gets_what_its_selection_matches() {
    let fx = latest().await;
    let path = |p: &str| -> ndn_packet::Name { p.parse().unwrap() };
    let mut only = fx.world.listen_to(Select::Path(path("/a")));
    let mut below = fx.world.listen_to(Select::Prefix(path("/a")));
    let ab = [8, 1, b'a', 8, 1, b'b'];
    fx.take(&[&fx.ch.data(
        D,
        1,
        &[
            named(1, &letter(b'a'), b"a"),
            named(2, &letter(b'b'), b"b"),
            named(3, &ab, b"ab"),
        ],
    )])
    .await;
    assert_eq!(told(&mut only), ["/a=a@1"]);
    assert_eq!(told(&mut below), ["/a=a@1", "/a/b=ab@3"]);
}

// -- A sender that lost its right -----------------------------------------------------------

/// The frame that finds that something moved is taken and wakes the task, which judges: the
/// session of a removed sender ends, and of one that may still send it goes on.
#[tokio::test(start_paused = true)]
async fn a_removed_senders_session_ends_at_the_next_judgement_and_the_items_say_so() {
    let mut fx = latest().await;
    let alice = fx.ch.who.clone();
    let bob = fx.world.me.clone();
    fx.take(&[&fx.ch.data(D, 1, &[named(1, &letter(b'a'), b"fine")])])
        .await;
    fx.world.pass().await;
    fx.world
        .core
        .set(&policy(), Some(parties(&[&alice, &bob], &[&alice])));
    fx.take(&[&fx.ch.data(D, 2, &[bare(1, b"still")])]).await;
    // A wake is left for the task.
    let woken = std::sync::Arc::clone(&fx.world.hub.wake);
    assert!(woken.notified().now_or_never().is_some());
    fx.world.pass().await;
    assert!(fx.session.is_current());
    fx.world.core.set(&policy(), Some(parties(&[&bob], &[])));
    fx.world.pass().await;
    let told = fx.told();
    assert_eq!(told.last().unwrap(), "ended 130");
    let late = fx.ch.data(D, 3, &[bare(1, b"after")]);
    assert_eq!(fx.deliver(&late).await, dropped(Dropped::UnknownChannel));
}

/// While nobody's right is known nothing is given; what is said of names is read all the same, and
/// `Reliable` is told what it missed.
#[tokio::test(start_paused = true)]
async fn while_nobodys_right_is_known_nothing_is_given_and_names_are_learned() {
    let mut fx = reliable().await;
    let (alice, bob) = (fx.ch.who.clone(), fx.world.me.clone());
    fx.world.core.set(&policy(), None);
    fx.world.pass().await;
    fx.take(&[&fx.ch.data(S, 1, &[named(1, &letter(b'a'), b"1")])])
        .await;
    assert_eq!(fx.told(), ["lagged 1"]);
    fx.world
        .core
        .set(&policy(), Some(parties(&[&alice, &bob], &[])));
    fx.world.pass().await;
    fx.take(&[&fx.ch.data(S, 2, &[bare(1, b"2")])]).await;
    assert_eq!(fx.told(), ["/a=2@2"]);
}

// -- Frames that come before what opens them --------------------------------------------------

/// Stream frames of a channel that is not known yet are kept 2 s, given in order when its session
/// comes, and no longer.
#[tokio::test(start_paused = true)]
async fn stream_frames_that_overtake_the_session_are_given_when_it_comes() {
    let fx = latest().await;
    let ch = Forge::new(ChannelMode::Reliable, &signer("/bob", "phone"));
    let mut items = fx.world.listen();
    for seq in 1..=3 {
        let frame = ch.data(S, seq, &[named(1, &letter(b'a'), b"x")]);
        assert_eq!(fx.deliver(&frame).await, Delivery::Held);
    }
    assert_eq!(
        fx.stats().aead_attempts.get(),
        0,
        "a held frame is not opened"
    );
    ch.join(&fx.world, 1).await.unwrap();
    assert_eq!(told(&mut items), ["/a=x@1", "/a=x@2", "/a=x@3"]);
    assert_eq!(fx.world.hub.rx.early_held(), (0, 0));

    assert_eq!(fx.deliver(&early(&fx, S, 5, 0)).await, Delivery::Held);
    after(2_000).await;
    fx.world.pass().await;
    assert_eq!(fx.stats().early_expired.get(), 1);
    assert_eq!(fx.world.hub.rx.early_held(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_frame_that_comes_while_held_ones_are_taken_in_queues_behind_them() {
    let mut fx = latest().await;
    let replay = fx.world.hub.rx.begin_replay(fx.ch.id);
    let behind = fx.ch.data(S, 1, &[named(1, &letter(b'a'), b"behind")]);
    assert_eq!(fx.deliver(&behind).await, Delivery::Held);
    let overtaking = fx.ch.data(D, 2, &[named(1, &letter(b'a'), b"2")]);
    let lost = dropped(Dropped::UnknownChannel);
    assert_eq!(fx.deliver(&overtaking).await, lost);
    fx.world.hub.replay_held(fx.ch.id, replay).await;
    assert_eq!(fx.told(), ["/a=behind@1"]);
    assert_eq!(fx.deliver(&fx.ch.data(D, 3, &[bare(1, b"3")])).await, ONE);
}

/// One face cannot take the room another face's early frames need: a full hold makes room for a
/// face that holds less, out of the one that holds most.
#[tokio::test(start_paused = true)]
async fn a_flood_from_one_face_leaves_room_for_another() {
    let fx = latest().await;
    let len = STREAM_FRAME_GRANT / 2;
    for id in 0..12u64 {
        for face in [1, 2, 3] {
            fx.deliver_from(&early(&fx, S, 100 + 3 * id + face, len), face)
                .await;
        }
    }
    let held = |face| fx.world.hub.rx.early_held_by(face).0;
    assert!(held(1) + held(2) + held(3) >= 7, "the hold is full");
    for seq in 0..2 {
        let frame = early(&fx, S, 5, len + seq);
        assert_eq!(fx.deliver_from(&frame, 9).await, Delivery::Held);
    }
    assert_eq!(held(9), 2);
    assert!(fx.stats().early_evicted.get() > 0);
}

// -- The steady state ------------------------------------------------------------------------

/// A known channel's frames cost no lookup of the session, and what was kept does not outlive it.
#[tokio::test(start_paused = true)]
async fn a_steady_stream_of_frames_looks_no_session_up() {
    let fx = latest().await;
    let sessions = &fx.world.hub.sessions;
    fx.take(&[&fx.ch.data(D, 1, &[named(1, &letter(b'a'), b"x")])])
        .await;
    let before = sessions.lookups();
    for seq in 2..42 {
        fx.take(&[&fx.ch.data(D, seq, &[bare(1, b"y")])]).await;
    }
    assert_eq!(sessions.lookups(), before);
    // Another session is installed: looked up once more.
    let other = Forge::new(ChannelMode::Reliable, &fx.ch.who);
    other.join(&fx.world, 1).await.unwrap();
    let before = sessions.lookups();
    fx.take(&[&fx.ch.data(D, 42, &[bare(1, b"y")])]).await;
    assert_eq!(sessions.lookups(), before + 1);
    // Its own is installed again: the next frame goes to that one.
    let held = sessions.get(fx.ch.id).unwrap();
    sessions.remove(&held);
    let (record, now) = (fx.ch.record(43, 3_600), Instant::now());
    let session = Arc::new(RecvSession::new(fx.ch.answer(&fx.world, record), now).unwrap());
    sessions.insert(session, &fx.ch.who.device).unwrap();
    let before = sessions.lookups();
    fx.take(&[&fx.ch.data(D, 43, &[named(1, &letter(b'a'), b"y")])])
        .await;
    assert_eq!(sessions.lookups(), before + 1);
    assert_eq!(fx.rx().uncovered().0, 1, "the one held now heard it alone");
    // The session is gone: a stream frame waits for another, a datagram is lost.
    sessions.remove(&sessions.get(fx.ch.id).unwrap());
    let (stream, datagram) = (
        fx.ch.data(S, 44, &[bare(1, b"z")]),
        fx.ch.data(D, 45, &[bare(1, b"z")]),
    );
    assert_eq!(fx.deliver(&stream).await, Delivery::Held);
    let lost = dropped(Dropped::UnknownChannel);
    assert_eq!(fx.deliver(&datagram).await, lost);
}

// -- Cost -------------------------------------------------------------------------------------

/// `deliver` driven by hand: it waits for nothing.
fn deliver_now(fx: &Fx, frame: Bytes) -> Delivery {
    let now = crate::rt::Instant::now();
    fx.world
        .hub
        .deliver(frame, 7, now)
        .now_or_never()
        .expect("nothing to wait for")
}

/// A small frame costs one allocation: the shared header its buffer takes when messages are cut
/// from it. A message costs none, nor does a read of the `Items`.
#[tokio::test(start_paused = true)]
async fn a_frame_costs_one_allocation_and_a_message_none() {
    let mut fx = latest().await;
    let payload = [0x5a; 64];
    let names: Vec<Bytes> = (0..14).map(|i| letter(b'a' + i)).collect();
    let mut seq = 1;
    let warm: Vec<_> = (0..14)
        .map(|i| named(i + 1, &names[i as usize], &payload))
        .collect();
    fx.take(&[&fx.ch.data(D, seq, &warm)]).await;
    seq += 14;
    let mut cost = |fx: &mut Fx, count: u64| {
        let messages: Vec<_> = (1..=count).map(|id| bare(id, &payload)).collect();
        let frame = fx.ch.data(D, seq, &messages);
        seq += count;
        let (done, allocations) = count_allocations(|| deliver_now(fx, frame));
        let messages = count as usize;
        assert_eq!(done, Delivery::Delivered { messages });
        let (read, reading) = count_allocations(|| {
            let mut read = 0;
            while let Some(Some(Ok(_))) = fx.items.next().now_or_never() {
                read += 1;
            }
            read
        });
        assert_eq!((read, reading), (messages, 0));
        allocations
    };
    // The list of frames no checkpoint judged yet has grown to its working size.
    for _ in 0..8 {
        cost(&mut fx, 14);
    }
    assert_eq!([2, 14, 1, 14].map(|n| cost(&mut fx, n)), [1; 4]);
}

/// A large frame is opened in a buffer of the pool that the frame before it freed.
#[tokio::test(start_paused = true)]
async fn a_large_frame_is_opened_in_the_pool_and_allocates_no_large_buffer() {
    const FRAMES: u64 = 12;
    let fx = latest().await;
    let payload = vec![0x5a; 8 << 10];
    fx.take(&[&fx.ch.data(D, 1, &[named(1, &letter(b'a'), b"x")])])
        .await;
    let senders = FramePool::new(8 << 20);
    let cipher = fx.ch.cipher();
    let mut frames = (0..=FRAMES).map(|i| {
        let seq0 = 2 + i * 32;
        let size = FRAME_OVERHEAD + 32 * (payload.len() + 16);
        let mut w = MessageWriter::new_in(
            &senders,
            S,
            fx.ch.id,
            0,
            seq0,
            STREAM_FRAME_DEFAULT,
            size,
            MESSAGE_DEFAULT,
        )
        .unwrap();
        for _ in 0..32 {
            w.push(&bare(1, &payload)).unwrap();
        }
        w.seal(&cipher).unwrap()
    });
    let taken = Delivery::Delivered { messages: 32 };
    // The first finds no buffer to be opened in.
    assert_eq!(deliver_now(&fx, frames.next().unwrap()), taken);
    let frames: Vec<Bytes> = frames.collect();
    let ((), large) = count_large_allocations(32 << 10, || {
        for frame in frames {
            assert_eq!(deliver_now(&fx, frame), taken);
        }
    });
    assert_eq!(large, 0);
    let pool = fx.world.hub.pool.stats();
    assert_eq!((pool.taken, pool.reused), (FRAMES + 1, FRAMES));
}

/// A frame of 1 MiB whose one message is one octet: what is queued must not keep the frame.
#[tokio::test(start_paused = true)]
async fn a_tiny_message_does_not_keep_its_large_frame() {
    for mode in [ChannelMode::Latest, ChannelMode::Reliable] {
        let mut fx = Fx::new(mode).await;
        let ((), live) = live_bytes(|| {
            for i in 0..3u8 {
                let name = letter(b'a' + i);
                let mut plain = vec![1, i + 1, 3];
                plain.extend_from_slice(&name);
                plain.extend_from_slice(&[1, b'x', PAD]);
                plain.resize((1 << 20) - FRAME_OVERHEAD, 0);
                let frame = fx.ch.sealed(SideKind::Data, S, 1 + u64::from(i), &plain);
                assert_eq!(deliver_now(&fx, frame), ONE);
            }
        });
        assert_eq!(fx.told().len(), 3);
        // The pool keeps the buffer they were opened in, one after the other.
        let live = live - fx.world.hub.pool.stats().idle_bytes as i64;
        assert!(live < 256 << 10, "{live} octets are kept for 3 messages");
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_whose_plaintext_is_no_message_is_refused_whole() {
    let mut fx = latest().await;
    let header = Header::new(D, SideKind::Data, fx.ch.id, 0, 1, 2).unwrap();
    // It says two messages and carries one.
    let one = seal(&fx.ch.cipher(), &header, &[1, 1, 3, 8, 1, b'a', 1, b'x']).unwrap();
    assert!(matches!(fx.deliver(&one).await, Delivery::Ended(_)));
    assert!(one.len() >= MIN_FRAME_LEN);
    assert_eq!(fx.told(), ["ended 132"]);
}
