//! What one sender, one reader or one link may cost the others, and what is let go when it is over.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_packet::Name;
use ndn_transport::{FaceId, SideClass, SideKind};

use crate::api::{Got, Mode, Select};
use crate::channels::IDLE_MAX;
use crate::control::Control;
use crate::fifo::QUEUE_BYTES;
use crate::kit::*;
use crate::message::OutMessage;
use crate::rt::Instant;
use crate::rx::Delivery;
use crate::sessions::EndReason;
use crate::wire::{Bind, ChannelMode};

const D: SideClass = SideClass::Datagram;
const S: SideClass = SideClass::Stream;
const HOLDER: u64 = 9;

fn n(path: &str) -> Name {
    path.parse().unwrap()
}

fn a_is_1() -> Vec<Bind> {
    vec![Bind {
        id: 1,
        name: n("/a"),
    }]
}

/// Bob listens to Alice's laptop, whose session binds the id 1 to `/a`.
async fn listener(mode: ChannelMode) -> Fx {
    let mut fx = Fx::new(mode).await;
    fx.ch.table = a_is_1();
    fx.ch.join(&fx.world, 1).await.unwrap();
    fx
}

/// The reader's queue has no room after the messages `seq` and the next.
async fn fill(fx: &Fx, seq: u64) {
    let half = vec![b'x'; QUEUE_BYTES / 2];
    for seq in seq..seq + 2 {
        fx.take(&[&fx.ch.data(S, seq, &[bare(1, &half)])]).await;
    }
}

/// Another sender's channel, which Bob holds a session of.
async fn another(fx: &Fx, mode: ChannelMode, device: &str) -> Forge {
    let mut ch = Forge::new(mode, &signer("/alice", device));
    ch.table = a_is_1();
    ch.join(&fx.world, 1).await.unwrap();
    ch
}

fn asks(fx: &Fx) -> Vec<bool> {
    let asks = fx.world.hub.take_asks();
    asks.iter().map(|a| a.anew).collect()
}

// -- The task ---------------------------------------------------------------------------------------

/// The collection is on hold when a certificate it was judged by ends: the task looks again every
/// 2 s, not at once for ever.
#[tokio::test(start_paused = true)]
async fn a_right_that_ends_in_a_pause_does_not_keep_the_task_busy() {
    let fx = listener(ChannelMode::Latest).await;
    let hub = &fx.world.hub;
    let (alice, bob) = (fx.ch.who.clone(), fx.world.me.clone());
    for who in [&alice, &bob] {
        fx.world.core.key(who, Some(clock() + 5_000));
    }
    hub.sender(&policy(), ChannelMode::Latest).await.unwrap();
    // The path is known to work.
    let hello = fx.ch.control(1, Control::Hello { seq: 2 });
    fx.take(&[&hello, &fx.ch.checkpoint(2, 1, 2, &[&hello])])
        .await;
    fx.world.pass().await;
    fx.world.core.set(&policy(), None);
    fx.world.pass().await;
    after(6_000).await;
    fx.world.pass().await;
    let next = fx.world.pass().await.unwrap();
    let wait = next.saturating_duration_since(Instant::now());
    assert!(wait >= Duration::from_millis(500), "again in {wait:?}");
}

// -- What a reader is told, and when -------------------------------------------------------------------

/// A retraction stands in its place in the queue of an ordered stream, so a reader with a steady
/// backlog reads it right after what it is about; the end of a sender too.
#[tokio::test(start_paused = true)]
async fn a_reader_with_a_backlog_is_told_in_its_place() {
    let mut fx = listener(ChannelMode::Reliable).await;
    let other = another(&fx, ChannelMode::Reliable, "tablet").await;
    let msg = |seq, says: &[u8]| fx.ch.data(S, seq, &[bare(1, says)]);
    let (f1, f3) = (msg(1, b"1"), msg(3, b"3"));
    fx.take(&[&f1]).await;
    fx.deliver_from(&msg(2, b"false"), HOLDER).await;
    fx.take(&[&fx.ch.checkpoint(3, 1, 3, &[&f1])]).await;
    let end = fx.ch.control(4, Control::End);
    let _ = f3;
    fx.take(&[&end]).await;
    fx.deliver(&fx.ch.checkpoint(5, 4, 5, &[&end])).await;
    // The other sender never stops, and the reader takes one for each that comes.
    let mut told_of = Vec::new();
    for seq in 1..=20 {
        for more in 0..2 {
            let frame = other.data(S, 2 * seq + more, &[bare(1, b"x")]);
            fx.take(&[&frame]).await;
        }
        let next = fx.items.next().await.unwrap();
        told_of.push(match next {
            Ok(Got::Live(m)) => String::from_utf8_lossy(&m.bytes).into_owned(),
            Ok(Got::Kept(kept)) => panic!("{kept:?}"),
            Err(e) => format!("{e:?}").split(' ').next().unwrap().to_string(),
        });
    }
    assert_eq!(told_of[..4], ["1", "false", "Retracted", "SenderEnded"]);
}

/// In `Latest` what was taken back is told before what waits, and the end of a sender after what
/// waited of it, whatever goes on coming from others.
#[tokio::test(start_paused = true)]
async fn a_reader_of_the_newest_is_told_before_what_waits() {
    let mut fx = listener(ChannelMode::Latest).await;
    let other = another(&fx, ChannelMode::Latest, "tablet").await;
    let msg = |seq, says: &[u8]| fx.ch.data(D, seq, &[bare(1, says)]);
    fx.deliver_from(&msg(1, b"false"), HOLDER).await;
    assert_eq!(fx.told(), ["/a=false@1"]);
    let more = |seq: u64| {
        let name = letter(b'b' + (seq % 20) as u8);
        other.data(D, seq, &[named(2 + seq % 20, &name, b"x")])
    };
    for seq in 1..=10 {
        fx.take(&[&more(seq)]).await;
    }
    let end = fx.ch.control(2, Control::End);
    fx.take(&[&end]).await;
    fx.deliver(&fx.ch.checkpoint(3, 1, 3, &[&end])).await;
    let mut ended = None;
    for at in 0..30 {
        fx.take(&[&more(11 + 2 * at), &more(12 + 2 * at)]).await;
        let next = format!("{:?}", fx.items.next().await.unwrap());
        assert_eq!(next.contains("Retracted"), at == 0, "{at}: {next}");
        if next.contains("SenderEnded") {
            ended = Some(at);
            break;
        }
    }
    assert!(ended.is_some_and(|at| at <= 12), "{ended:?}");
}

/// Somebody who can seal frames cannot fill a slow reader's memory with what was taken back.
#[tokio::test(start_paused = true)]
async fn what_a_slow_reader_was_told_is_bounded() {
    let mut fx = listener(ChannelMode::Latest).await;
    let mut seq = 1;
    for _ in 0..300 {
        let forged = fx.ch.data(D, seq, &[bare(1, b"false")]);
        fx.deliver_from(&forged, HOLDER).await;
        after(50).await;
        fx.take(&[&fx.ch.checkpoint(seq + 2, seq, seq + 1, &[])])
            .await;
        seq += 4;
    }
    let told = fx.told();
    assert!(told.len() <= 70, "{} notices", told.len());
    // Every one of them is told all the same.
    let covers = |at: u64| {
        told.iter().any(|w| {
            let range = w.strip_prefix("retracted ").and_then(|r| r.split_once('-'));
            range.is_some_and(|(a, b)| {
                (a.parse::<u64>().unwrap()..=b.parse().unwrap()).contains(&at)
            })
        })
    };
    assert!((0..300).all(|i| covers(1 + 4 * i)));
}

// -- One reader and the other senders --------------------------------------------------------------------

/// A reader that is behind stops the one task that reads every channel: the others' checkpoints
/// could not be read, so their silence is not theirs.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_of_one_sender_ends_no_other() {
    let mut fx = listener(ChannelMode::Reliable).await;
    let bobs = another(&fx, ChannelMode::Latest, "tablet").await;
    let given = bobs.data(D, 1, &[bare(1, b"given")]);
    fill(&fx, 1).await;
    fx.take(&[&given]).await;
    let frame = fx.ch.data(S, 3, &[bare(1, b"waits")]);
    let hub = Arc::clone(&fx.world.hub);
    let node = Arc::clone(&hub);
    let mut waits = pin!(hub.deliver(frame, 7, Instant::now()));
    assert!(waits.as_mut().now_or_never().is_none());
    after(3_500).await;
    let look = || node.rx.look(&node.rx_node(), Instant::now());
    look();
    assert!(node.sessions.get(bobs.id).is_some(), "ended while it waits");
    assert!(matches!(fx.items.next().await, Some(Ok(Got::Live(_)))));
    waits.await;
    look();
    assert!(node.sessions.get(bobs.id).is_some(), "ended after the wait");
    // What proves it is read now.
    fx.take(&[&bobs.checkpoint(2, 1, 2, &[&given])]).await;
    after(3_500).await;
    look();
    assert!(node.sessions.get(bobs.id).is_some());
    assert!(!fx.told().iter().any(|w| w == "retracted 1-1"));
}

/// While the reader of one collection is full the clocks of the others stop, and go on from there: a
/// false message nobody proves stands 3 s of the time in which frames were read, however often that
/// reader stops them.
#[tokio::test(start_paused = true)]
async fn a_reader_that_is_always_full_keeps_no_false_message_standing_elsewhere() {
    let mut fx = listener(ChannelMode::Reliable).await;
    let bobs = another(&fx, ChannelMode::Latest, "tablet").await;
    fill(&fx, 1).await;
    fx.take(&[&bobs.data(D, 1, &[bare(1, b"false")])]).await;
    let hub = Arc::clone(&fx.world.hub);
    let half = vec![b'x'; QUEUE_BYTES / 2];
    let mut ended = None;
    let mut seq = 3;
    for round in 0..30u64 {
        let frame = fx.ch.data(S, seq, &[bare(1, &half)]);
        let waits = hub.deliver(frame.clone(), 7, Instant::now());
        let read = async {
            after(900).await;
            while fx.items.next().await.is_some() {}
        };
        futures::future::select(pin!(waits), pin!(read)).await;
        // It is full again.
        let more = fx.ch.data(S, seq + 1, &[bare(1, &half)]);
        fx.take(&[&more]).await;
        let proof = fx.ch.checkpoint(seq + 2, seq, seq + 2, &[&frame, &more]);
        fx.take(&[&proof]).await;
        seq += 3;
        after(200).await;
        hub.rx.look(&hub.rx_node(), Instant::now());
        if hub.sessions.get(bobs.id).is_none() {
            ended = Some(round);
            break;
        }
    }
    let ended = ended.expect("the false message stands for ever");
    assert!((13..=16).contains(&ended), "after {ended} rounds");
}

/// A session came while a full reader held everything up, and the greeting that says its path works
/// waits behind: that time does not count against the path.
#[tokio::test(start_paused = true)]
async fn a_full_reader_ends_no_session_that_was_not_greeted_yet() {
    let mut fx = listener(ChannelMode::Reliable).await;
    fill(&fx, 1).await;
    let hub = Arc::clone(&fx.world.hub);
    let frame = fx.ch.data(S, 3, &[bare(1, b"waits")]);
    let mut waits = pin!(hub.deliver(frame, 7, Instant::now()));
    assert!(waits.as_mut().now_or_never().is_none());
    let bobs = another(&fx, ChannelMode::Latest, "tablet").await;
    hub.route_tick(Instant::now());
    after(2_500).await;
    hub.route_tick(Instant::now());
    assert!(hub.sessions.get(bobs.id).is_some(), "ended while it waits");
    assert!(fx.items.next().await.is_some());
    waits.await;
    after(1_500).await;
    hub.route_tick(Instant::now());
    assert!(hub.sessions.get(bobs.id).is_some());
    after(600).await;
    hub.route_tick(Instant::now());
    assert!(hub.sessions.get(bobs.id).is_none(), "no greeting in 2 s");
}

/// Frames that waited for a key are taken in by a task of their own, and wait for room there: the
/// task that reads all frames waits with it. Else frames would go on being read, more of them would
/// queue behind, and a false message elsewhere would stand for as long as that lasts.
#[tokio::test(start_paused = true)]
async fn no_frame_is_read_while_those_that_waited_for_a_key_wait_for_room() {
    let mut fx = listener(ChannelMode::Reliable).await;
    let bobs = another(&fx, ChannelMode::Latest, "tablet").await;
    fill(&fx, 1).await;
    fx.ch.rekey();
    let msg = |ch: &Forge, seq: u64| ch.data(S, seq, &[bare(1, &seq.to_string().into_bytes())]);
    assert_eq!(fx.deliver(&msg(&fx.ch, 3)).await, Delivery::Held);
    fx.take(&[&bobs.data(D, 1, &[bare(1, b"false")])]).await;
    let answer = fx.ch.answer(&fx.world, fx.ch.record(1, 3_600));
    let hub = Arc::clone(&fx.world.hub);
    let look = || hub.rx.look(&hub.rx_node(), Instant::now());
    let mut taking = pin!(hub.install(answer, false, Instant::now()));
    assert!(taking.as_mut().now_or_never().is_none(), "3 waits for room");
    let mut reading = pin!(hub.side_frame(msg(&fx.ch, 4), FaceId(7)));
    assert!(reading.as_mut().now_or_never().is_none(), "4 is read");
    after(3_500).await;
    look();
    assert!(hub.sessions.get(bobs.id).is_some(), "ended while it waits");
    assert!(reading.as_mut().now_or_never().is_none(), "4 is read");
    assert!(matches!(fx.items.next().await, Some(Ok(Got::Live(_)))));
    taking.await.unwrap();
    reading.await;
    let told = fx.told();
    assert!(
        told.ends_with(&["/a=3@3".into(), "/a=4@4".into()]),
        "{told:?}"
    );
    // From here on frames are read again, and nothing proves the message.
    after(3_100).await;
    look();
    assert!(hub.sessions.get(bobs.id).is_none(), "it stands for ever");
}

/// However a frame's wait for room ends, the task looks at once at what was due meanwhile.
#[tokio::test(start_paused = true)]
async fn the_task_looks_again_when_a_wait_for_room_is_over() {
    let mut fx = listener(ChannelMode::Reliable).await;
    fill(&fx, 1).await;
    let hub = Arc::clone(&fx.world.hub);
    let frame = fx.ch.data(S, 3, &[bare(1, b"waits")]);
    let mut waits = pin!(hub.deliver(frame, 7, Instant::now()));
    assert!(waits.as_mut().now_or_never().is_none());
    fx.world.pass().await;
    let session = hub.sessions.get(fx.ch.id).unwrap();
    hub.rx_node().end_session(&session, &EndReason::Left);
    assert!(fx.items.next().await.is_some());
    assert!(matches!(waits.await, Delivery::Dropped(_)));
    let look = *hub.look.lock();
    assert!(look.is_some_and(|at| at <= Instant::now()), "{look:?}");
}

// -- What a false frame takes with it -------------------------------------------------------------------

/// The sequences told as taken back.
fn taken_back(told: &[String]) -> Vec<(u64, u64)> {
    (told.iter())
        .filter_map(|w| w.strip_prefix("retracted ")?.split_once('-'))
        .map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap()))
        .collect()
}

/// Somebody replays, in one frame, a sequence from long ago and a recent one, which were a
/// checkpoint's: what lies between them was proven and is not taken back.
#[tokio::test(start_paused = true)]
async fn a_false_replay_takes_back_nothing_that_was_proven() {
    let mut fx = listener(ChannelMode::Window).await;
    let mut said = Vec::new();
    let mut lo = 1;
    for seq in (1..=17).step_by(4) {
        let frames: Vec<Bytes> = (seq..seq + 3)
            .map(|s| fx.ch.data(S, s, &[bare(1, b"true")]))
            .collect();
        fx.take(&frames.iter().collect::<Vec<_>>()).await;
        let proof = fx
            .ch
            .checkpoint(seq + 3, lo, seq + 3, &frames.iter().collect::<Vec<_>>());
        fx.take(&[&proof]).await;
        lo = seq + 3;
        said.extend(fx.told());
    }
    assert_eq!(said.len(), 15);
    let old = |origin| OutMessage {
        origin: Some(origin),
        ..bare(1, b"false")
    };
    let forged = fx.ch.data(S, 21, &[old(4), old(20)]);
    fx.deliver_from(&forged, HOLDER).await;
    let honest = fx.ch.data(S, 21, &[bare(1, b"t"), bare(1, b"t")]);
    let proof = fx.ch.checkpoint(23, lo, 23, &[&honest]);
    fx.take(&[&proof]).await;
    let back = taken_back(&fx.told());
    for given in [4, 20] {
        assert!(back.iter().any(|(a, b)| (*a..=*b).contains(&given)));
    }
    let kept = |seq: &u64| !back.iter().any(|(a, b)| (*a..=*b).contains(seq));
    assert!((5..=19).all(|seq| kept(&seq)), "{back:?}");
}

/// Only a `Window` sender replays: elsewhere such a message is nobody's, and its link is barred.
#[tokio::test(start_paused = true)]
async fn a_replay_in_another_mode_is_not_the_senders() {
    for mode in [ChannelMode::Latest, ChannelMode::Reliable] {
        let mut fx = listener(mode).await;
        let class = if mode == ChannelMode::Latest { D } else { S };
        let old = OutMessage {
            origin: Some(1),
            ..bare(1, b"false")
        };
        let done = fx.deliver_from(&fx.ch.data(class, 5, &[old]), HOLDER).await;
        assert!(matches!(done, Delivery::Ended(_)), "{mode:?}: {done:?}");
        assert_eq!(fx.world.bars.list(), [HOLDER]);
        assert!(!fx.told().iter().any(|w| w.contains("false")));
    }
}

/// A false message hid true ones, or a false greeting hid that the first frames were lost: when it is
/// taken back the reader is told that something is missing.
#[tokio::test(start_paused = true)]
async fn what_a_false_frame_hid_is_told_as_missing() {
    let mut fx = listener(ChannelMode::Latest).await;
    fx.deliver_from(&fx.ch.data(D, 9, &[bare(1, b"false")]), HOLDER)
        .await;
    let hidden = fx.ch.data(D, 5, &[bare(1, b"true")]);
    fx.take(&[&hidden]).await;
    assert_eq!(fx.told(), ["/a=false@9"]);
    let honest = fx.ch.data(D, 9, &[bare(2, b"other")]);
    fx.take(&[&fx.ch.checkpoint(10, 1, 10, &[&hidden, &honest])])
        .await;
    assert_eq!(fx.told(), ["lagged 1", "retracted 9-9"]);

    // The same where the sender sent nothing in the false one's place.
    let mut fx = listener(ChannelMode::Latest).await;
    fx.deliver_from(&fx.ch.data(D, 2, &[bare(1, b"false")]), HOLDER)
        .await;
    let hidden = fx.ch.data(D, 1, &[bare(1, b"true")]);
    fx.take(&[&hidden]).await;
    assert_eq!(fx.told(), ["/a=false@2"]);
    fx.take(&[&fx.ch.checkpoint(3, 1, 3, &[&hidden])]).await;
    assert_eq!(fx.told(), ["lagged 1", "retracted 2-2"]);

    let mut fx = listener(ChannelMode::Reliable).await;
    let truly = |ch: &Forge, seq| ch.data(S, seq, &[bare(1, b"true")]);
    let hello = Control::Hello { seq: 4 };
    fx.deliver_from(&fx.ch.control(4, hello), HOLDER).await;
    let fifth = truly(&fx.ch, 5);
    fx.take(&[&fifth]).await;
    assert_eq!(fx.told(), ["/a=true@5"]);
    let first: Vec<Bytes> = (1..=4).map(|s| truly(&fx.ch, s)).collect();
    let listed: Vec<&Bytes> = first.iter().chain([&fifth]).collect();
    fx.deliver(&fx.ch.checkpoint(6, 1, 6, &listed)).await;
    let lagged: u64 = (fx.told().iter())
        .filter_map(|w| w.strip_prefix("lagged ")?.parse::<u64>().ok())
        .sum();
    assert!(lagged >= 4, "{lagged}");
}

/// A false greeting, and then a frame from before this receiver's stream begins: nothing is missing
/// before it, and the count of what is stays one of messages.
#[tokio::test(start_paused = true)]
async fn a_false_greeting_before_an_older_frame_miscounts_nothing() {
    let mut fx = Fx::new(ChannelMode::Reliable).await;
    fx.ch.table = a_is_1();
    fx.ch.join(&fx.world, 5).await.unwrap();
    let hello = fx.ch.control(9, Control::Hello { seq: 9 });
    fx.deliver_from(&hello, HOLDER).await;
    let older = fx.ch.data(S, 4, &[bare(1, b"true")]);
    fx.take(&[&older]).await;
    fx.take(&[&fx.ch.checkpoint(10, 4, 10, &[&older])]).await;
    let missed = |w: &String| w.strip_prefix("lagged ")?.parse::<u64>().ok();
    let lagged: u64 = fx.told().iter().filter_map(missed).sum();
    assert!(lagged < 10, "{lagged}");
}

// -- Frames that wait for a key --------------------------------------------------------------------------

/// The key changes twice, and frames under the second come while those that waited for the first are
/// taken in: all are given in the order in which they came.
#[tokio::test(start_paused = true)]
async fn frames_that_wait_through_two_changes_of_the_key_keep_their_order() {
    let mut fx = listener(ChannelMode::Reliable).await;
    fill(&fx, 1).await;
    fx.ch.rekey();
    let msg = |ch: &Forge, seq| ch.data(S, seq, &[bare(1, &seq.to_string().into_bytes())]);
    for seq in 3..5 {
        assert_eq!(fx.deliver(&msg(&fx.ch, seq)).await, Delivery::Held);
    }
    let answer = fx.ch.answer(&fx.world, fx.ch.record(1, 3_600));
    fx.ch.rekey();
    for seq in 5..7 {
        assert_eq!(fx.deliver(&msg(&fx.ch, seq)).await, Delivery::Held);
    }
    let hub = Arc::clone(&fx.world.hub);
    let mut taking = pin!(hub.install(answer, false, Instant::now()));
    assert!(taking.as_mut().now_or_never().is_none(), "3 waits for room");
    for seq in 7..9 {
        assert_eq!(fx.deliver(&msg(&fx.ch, seq)).await, Delivery::Held);
    }
    assert!(matches!(fx.items.next().await, Some(Ok(Got::Live(_)))));
    taking.await.unwrap();
    fx.ch.join(&fx.world, 1).await.unwrap();
    let want: Vec<String> = (3..9).map(|i| format!("/a={i}@{i}")).collect();
    assert_eq!(fx.told().split_off(1), want);
}

// -- A name that is lost -----------------------------------------------------------------------------------

/// The `BIND` of an id never came: when its messages were dropped for it the sender is asked anew,
/// once a second at most, and none of these asks is lost.
#[tokio::test(start_paused = true)]
async fn a_name_that_never_came_is_asked_for() {
    for mode in [ChannelMode::Latest, ChannelMode::Reliable] {
        let mut fx = listener(mode).await;
        let class = if mode == ChannelMode::Latest { D } else { S };
        let msg = |ch: &Forge, seq| ch.data(class, seq, &[bare(7, b"x")]);
        let look = || {
            let hub = &fx.world.hub;
            hub.rx.look(&hub.rx_node(), Instant::now());
        };
        fx.deliver(&msg(&fx.ch, 1)).await;
        after(50).await;
        look();
        assert_eq!(asks(&fx), [true], "{mode:?}");
        fx.deliver(&msg(&fx.ch, 2)).await;
        after(50).await;
        look();
        assert!(asks(&fx).is_empty(), "within the second");
        after(1_000).await;
        assert_eq!(asks(&fx), [true]);
        fx.ch.table = vec![Bind {
            id: 7,
            name: n("/g"),
        }];
        fx.ch.join(&fx.world, 3).await.unwrap();
        let read = [msg(&fx.ch, 1), msg(&fx.ch, 2)];
        let proof = fx.ch.checkpoint(3, 1, 3, &[&read[0], &read[1]]);
        fx.take(&[&proof, &msg(&fx.ch, 4)]).await;
        assert_eq!(fx.told().last().unwrap(), "/g=x@4");
    }
}

/// After the names were forgotten an old answer is not believed again: its ids may name something
/// else by now.
#[tokio::test(start_paused = true)]
async fn forgotten_names_come_from_the_next_answer_alone() {
    let mut fx = listener(ChannelMode::Latest).await;
    let bind = fx.ch.bind(1, 1, &letter(b'b'));
    fx.deliver_from(&bind, HOLDER).await;
    fx.take(&[&fx.ch.checkpoint(2, 1, 2, &[])]).await;
    fx.take(&[&fx.ch.data(D, 3, &[bare(1, b"3")])]).await;
    assert!(fx.told().is_empty());
}

// -- Checkpoints cost -----------------------------------------------------------------------------------

/// Datagrams overtake the stream that carries the checkpoints: one that comes far behind them proves
/// what it lists all the same.
#[tokio::test(start_paused = true)]
async fn a_checkpoint_that_was_overtaken_proves_what_it_lists() {
    let mut fx = listener(ChannelMode::Latest).await;
    let (first, later) = (
        fx.ch.data(D, 1, &[bare(1, b"first")]),
        fx.ch.data(D, 20_000, &[bare(1, b"later")]),
    );
    fx.take(&[&first, &later]).await;
    assert_eq!(fx.told().last().unwrap(), "/a=later@20000");
    fx.take(&[&fx.ch.checkpoint(2, 1, 2, &[&first])]).await;
    fx.take(&[&fx.ch.checkpoint(20_001, 2, 20_001, &[&later])])
        .await;
    assert_eq!(fx.told(), Vec::<String>::new());
}

/// A false message beside true ones is taken back by the checkpoint that covers it, however far
/// datagrams overtook that one, and only it.
#[tokio::test(start_paused = true)]
async fn an_overtaken_checkpoint_takes_back_the_false_message_alone() {
    let mut fx = listener(ChannelMode::Latest).await;
    let first = fx.ch.data(D, 1, &[bare(1, b"first")]);
    fx.take(&[&first]).await;
    assert_eq!(fx.told(), ["/a=first@1"]);
    fx.deliver_from(&fx.ch.data(D, 2, &[bare(1, b"false")]), HOLDER)
        .await;
    assert_eq!(fx.told(), ["/a=false@2"]);
    let later = fx.ch.data(D, 20_000, &[bare(1, b"later")]);
    fx.take(&[&later]).await;
    assert_eq!(fx.told(), ["/a=later@20000"]);
    fx.take(&[&fx.ch.checkpoint(4, 1, 4, &[&first])]).await;
    let told = fx.told();
    assert_eq!(taken_back(&told), [(2, 2)], "{told:?}");
    assert_eq!(fx.world.bars.list(), [HOLDER]);
    fx.take(&[&fx.ch.checkpoint(20_001, 4, 20_001, &[&later])])
        .await;
    assert_eq!(fx.told(), Vec::<String>::new());
}

/// Whoever relays puts a copy of an old checkpoint in the place of a frame: the next checkpoint lists
/// that frame, and the reader is told that it is missing. A checkpoint of the sender's own is no gap.
#[tokio::test(start_paused = true)]
async fn a_frame_a_copied_checkpoint_stood_for_is_told_as_missing() {
    for mode in [ChannelMode::Reliable, ChannelMode::Window] {
        let mut fx = listener(mode).await;
        let msg = |seq: u64| {
            fx.ch
                .data(S, seq, &[bare(1, &seq.to_string().into_bytes())])
        };
        let hello = fx.ch.control(1, Control::Hello { seq: 2 });
        let (two, four, five, seven) = (msg(2), msg(4), msg(5), msg(7));
        let first = [&hello, &two];
        fx.take(&[&hello, &two, &fx.ch.checkpoint(3, 1, 3, &first)])
            .await;
        assert_eq!(fx.told(), ["/a=2@2"]);
        fx.deliver_from(&fx.ch.checkpoint(4, 1, 3, &first), HOLDER)
            .await;
        // The frame itself is not passed on.
        fx.take(&[&five, &fx.ch.checkpoint(6, 3, 6, &[&four, &five])])
            .await;
        assert_eq!(fx.told(), ["/a=5@5", "lagged 1"], "{mode:?}");
        // One that comes behind the copy is given and not missing.
        fx.deliver_from(&fx.ch.checkpoint(7, 1, 3, &first), HOLDER)
            .await;
        fx.take(&[&seven, &fx.ch.checkpoint(8, 6, 8, &[&seven])])
            .await;
        assert_eq!(fx.told(), ["/a=7@7"], "{mode:?}");
        let again: Vec<_> = fx.world.hub.take_asks().iter().map(|a| a.since).collect();
        let window = mode == ChannelMode::Window;
        assert_eq!(again, if window { vec![Some(4)] } else { vec![] });
    }
}

/// A listener that loses most of a fast sender's messages gets its checkpoints all the same, one for
/// each 1,024 frames sent: what it was given is proven by them and not taken back.
#[tokio::test(start_paused = true)]
async fn a_listener_that_loses_most_keeps_what_was_proven() {
    let mut fx = listener(ChannelMode::Latest).await;
    let mut lo = 1;
    let mut told = Vec::new();
    for _ in 0..1_000 {
        for _ in 0..2 {
            let one = fx.ch.data(D, lo, &[bare(1, b"x")]);
            let hi = lo + 1_024;
            fx.take(&[&one, &fx.ch.checkpoint(hi, lo, hi, &[&one])])
                .await;
            lo = hi + 1;
        }
        told.extend(fx.told());
        after(1).await;
    }
    let back = taken_back(&told);
    assert!(back.is_empty(), "{} of 2,000 taken back", back.len());
}

// -- What is let go ---------------------------------------------------------------------------------------

/// A session that ended is taken out, and not another that took its place under the same id.
#[tokio::test(start_paused = true)]
async fn ending_an_old_session_leaves_the_one_in_its_place() {
    let mut fx = listener(ChannelMode::Latest).await;
    let hub = Arc::clone(&fx.world.hub);
    let old = hub.sessions.get(fx.ch.id).unwrap();
    hub.sessions.remove(&old);
    fx.ch.join(&fx.world, 1).await.unwrap();
    let new = hub.sessions.get(fx.ch.id).unwrap();
    assert!(!Arc::ptr_eq(&old, &new));
    fx.take(&[&fx.ch.data(D, 1, &[bare(1, b"1")])]).await;
    hub.rx_node().end_session(&old, &EndReason::Left);
    assert!(hub.sessions.get(fx.ch.id).is_some());
    fx.take(&[&fx.ch.data(D, 2, &[bare(1, b"2")])]).await;
    assert_eq!(fx.told(), ["/a=2@2"]);
}

/// What the routes know of a channel goes with it, however many a process had.
#[tokio::test(start_paused = true)]
async fn the_routes_forget_a_channel_that_ended() {
    let me = alice();
    let bob = signer("/bob", "phone");
    let all = crate::core::table::Signatures::default();
    let peer = Peer::open(&me, &[&me, &bob], &[], &all).await;
    let peer2 = Peer::open(&bob, &[&me, &bob], &[], &all).await;
    let _switch = switch(vec![Arc::clone(&peer.conn), Arc::clone(&peer2.conn)]);
    let _items = peer2.live.get(Select::Prefix(Name::root())).await.unwrap();
    peer.live
        .emit(&n("/a"), Bytes::from_static(b"x"), Mode::Reliable)
        .await
        .unwrap();
    after(1_000).await;
    let hub = &peer.channels.hub;
    assert_eq!(hub.route.known(), 1);
    // A `Keep` of a channel this process does not have is nobody's.
    hub.route.note_keep(99);
    assert_eq!(hub.route.known(), 1);
    hub.channels.close(&policy(), ChannelMode::Reliable);
    hub.wake.notify_one();
    after(1_000).await;
    assert_eq!(hub.route.known(), 0);
}

/// The key a channel signs with goes when the channel ends for having no listener, though the
/// program keeps what it sent with.
#[tokio::test(start_paused = true)]
async fn a_channel_that_ran_out_keeps_no_key() {
    let me = alice();
    let world = World::of(&World::core(&[&me], &[]), &me);
    let live = crate::api::Channels {
        hub: Arc::clone(&world.hub),
    };
    let live = Arc::new(live).at(&policy());
    live.emit(&n("/a"), Bytes::from_static(b"x"), Mode::Latest)
        .await
        .unwrap();
    let hub = &world.hub;
    let current = hub.channels.current(&policy(), ChannelMode::Latest);
    let key = Arc::downgrade(&current.unwrap().ckpt);
    assert!(key.upgrade().is_some());
    after(IDLE_MAX.as_millis() as u64 + 1).await;
    world.pass().await;
    assert!(key.upgrade().is_none());
    // The next emission begins another channel.
    live.emit(&n("/a"), Bytes::from_static(b"x"), Mode::Latest)
        .await
        .unwrap();
}

/// A frame of a kind nobody seals is not a reason to end anything.
#[tokio::test(start_paused = true)]
async fn an_unopened_frame_ends_nothing() {
    let fx = listener(ChannelMode::Latest).await;
    let mut junk = fx.ch.sealed(SideKind::Data, D, 5, b"junk").to_vec();
    *junk.last_mut().unwrap() ^= 1;
    fx.deliver_from(&junk.into(), HOLDER).await;
    assert!(fx.world.hub.sessions.get(fx.ch.id).is_some());
    assert!(fx.world.bars.list().is_empty());
}
