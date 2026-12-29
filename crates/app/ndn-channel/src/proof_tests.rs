//! What was given is proven by a checkpoint or taken back, and which key opens what while a channel
//! changes it. The frames are made by hand: `HONEST` is the link the sender's own come over,
//! `HOLDER` that of a member who holds the channel's key and stands on the way.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt, join};
use ndn_transport::{SideClass, SideKind};

use crate::api::{Got, Notice};
use crate::checkpoint::{self, CheckpointKey};
use crate::control::Control;
use crate::kit::*;
use crate::message::OutMessage;
use crate::refusal;
use crate::ring::frame_hash;
use crate::rt::Instant;
use crate::rx::{Delivery, Dropped};
use crate::sessions::EndReason;
use crate::verify::{UNCOVERED_FRAMES, UNCOVERED_OCTETS, UNVERIFIED_MAX};
use crate::wire::{Bind, ChannelMode};

const D: SideClass = SideClass::Datagram;
const S: SideClass = SideClass::Stream;
const HONEST: u64 = 7;
const HOLDER: u64 = 9;
const ONE: Delivery = Delivery::Delivered { messages: 1 };
const MODES: [ChannelMode; 3] = [
    ChannelMode::Latest,
    ChannelMode::Reliable,
    ChannelMode::Window,
];

/// While the forwarder waits for a reader that takes nothing the sender's proofs wait too: it gives
/// that reader up, and the next checkpoint leaves, before the other listeners give the sender up.
#[test]
fn a_slow_reader_is_given_up_before_its_sender_is() {
    use ndn_engine::side::{LINK_HOLD_MAX, LOCAL_HOLD_MAX, room_backoff};
    let longest = LINK_HOLD_MAX.max(LOCAL_HOLD_MAX);
    let silent = longest + room_backoff(u32::MAX) + checkpoint::CHECKPOINT_DEFAULT;
    assert!(silent * 5 / 4 < UNVERIFIED_MAX, "{silent:?}");
}

/// The lane a mode's messages take.
fn lane(mode: ChannelMode) -> SideClass {
    match mode {
        ChannelMode::Latest => D,
        ChannelMode::Reliable | ChannelMode::Window => S,
    }
}

impl Fx {
    /// A message of the channel's lane at `seq` under the id 1, which the session binds to `/a`.
    fn msg(&self, seq: u64, payload: &[u8]) -> Bytes {
        self.ch.data(lane(self.ch.mode), seq, &[bare(1, payload)])
    }

    fn in_order(&self) -> bool {
        self.ch.mode != ChannelMode::Latest
    }

    /// `notices`, and `Lagged` after them in the modes that promise every message.
    fn and_lagged(&self, mut notices: Vec<String>, missed: u64) -> Vec<String> {
        if self.in_order() {
            notices.push(format!("lagged {missed}"));
        }
        notices
    }

    /// The task looks at what waits for time alone.
    fn look(&self) {
        let hub = &self.world.hub;
        hub.rx.look(&hub.rx_node(), Instant::now());
    }

    fn holds_session(&self) -> bool {
        self.world.hub.sessions.get(self.ch.id).is_some()
    }

    /// How often the sender was to be asked again, and whether from the beginning.
    fn asks(&self) -> Vec<bool> {
        let asks = self.world.hub.take_asks();
        asks.iter().map(|a| a.anew).collect()
    }
}

/// A listener whose session binds the id 1 to `/a`.
async fn listener(mode: ChannelMode) -> Fx {
    let mut fx = Fx::new(mode).await;
    fx.ch.table = vec![Bind {
        id: 1,
        name: "/a".parse().unwrap(),
    }];
    fx.ch.join(&fx.world, 1).await.unwrap();
    fx
}

fn s(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_string()).collect()
}

// -- The checkpoint and its key ---------------------------------------------------------------

/// A checkpoint verifies under the key the session names, and under no other: the sender's device
/// key signs none, and what the channel's key signed for another channel, key epoch or range proves
/// nothing here. One that opens and does not verify ends the session and bars its link.
#[tokio::test(start_paused = true)]
async fn a_checkpoint_verifies_under_the_sessions_key_alone() {
    let mut fx = listener(ChannelMode::Latest).await;
    let one = fx.msg(1, b"one");
    fx.take(&[&one, &fx.ch.checkpoint(2, 1, 2, &[&one])]).await;
    assert_eq!(fx.stats().checkpoints_verified.get(), 1);
    assert_eq!(fx.told(), ["/a=one@1"]);

    for what in [
        "the device's key",
        "another channel",
        "another key epoch",
        "another range",
        "another signature",
    ] {
        let mut fx = listener(ChannelMode::Latest).await;
        let one = fx.msg(1, b"one");
        fx.take(&[&one]).await;
        assert_eq!(fx.told(), ["/a=one@1"]);
        let sign = |key: &CheckpointKey, channel, epoch, hi| {
            let entries = [(1, frame_hash(&one))];
            checkpoint::sign(key, channel, epoch, 1, hi, &entries).unwrap()
        };
        let (id, own) = (fx.ch.id, &fx.ch.ckpt);
        let mut genuine = sign(own, id, 0, 2).to_vec();
        let record: Vec<u8> = match what {
            "the device's key" => sign(&CheckpointKey::random(), id, 0, 2).to_vec(),
            "another channel" => sign(own, id ^ 1, 0, 2).to_vec(),
            "another key epoch" => sign(own, id, 1, 2).to_vec(),
            "another range" => {
                // The signature is the last 64 octets.
                let mut wide = sign(own, id, 0, 3).to_vec();
                let at = wide.len() - 64;
                wide[at..].copy_from_slice(&genuine[genuine.len() - 64..]);
                wide
            }
            _ => {
                *genuine.last_mut().unwrap() ^= 1;
                genuine
            }
        };
        let forged = fx.ch.sealed(SideKind::Checkpoint, S, 2, &record);
        let done = fx.deliver_from(&forged, HOLDER).await;
        assert!(matches!(done, Delivery::Ended(_)), "{what}: {done:?}");
        assert_eq!(fx.world.bars.list(), [HOLDER], "{what}");
        assert!(!fx.holds_session(), "{what}");
        assert_eq!(fx.told(), ["retracted 1-1", "ended 132"], "{what}");
    }
}

/// A renewal carries the same checkpoint key; one with another is refused, and the session held
/// goes on as it was.
#[tokio::test(start_paused = true)]
async fn a_renewal_with_another_checkpoint_key_is_refused() {
    let mut fx = listener(ChannelMode::Latest).await;
    let key = std::mem::replace(&mut fx.ch.ckpt, CheckpointKey::random());
    let refused = fx.ch.join(&fx.world, 5).await.unwrap_err();
    assert!(refused.why.contains("checkpoint key"), "{}", refused.why);
    fx.ch.ckpt = key;
    let one = fx.msg(1, b"one");
    fx.take(&[&one, &fx.ch.checkpoint(2, 1, 2, &[&one])]).await;
    assert!(fx.holds_session());
}

/// Verifying costs, and a holder of the key can seal a genuine checkpoint again for ever: it is
/// verified once. A copy is no forgery.
#[tokio::test(start_paused = true)]
async fn a_checkpoint_sealed_again_and_again_is_not_verified_each_time() {
    let fx = listener(ChannelMode::Latest).await;
    let one = fx.msg(1, b"one");
    fx.take(&[&one]).await;
    for i in 0..400 {
        fx.take(&[&fx.ch.checkpoint(2 + i, 1, 2, &[&one])]).await;
    }
    assert_eq!(fx.stats().checkpoints_verified.get(), 1);
    assert_eq!(fx.stats().checkpoints_over_rate.get(), 0);
    assert!(fx.world.bars.list().is_empty() && fx.holds_session());
}

// -- Silence, mismatch, the end ----------------------------------------------------------------

/// Frames that nothing proves are held after 100 ms and end the session at 3 s. A checkpoint in
/// between lets go those it lists, in order, and the false one never reaches the reader.
#[tokio::test(start_paused = true)]
async fn silence_holds_at_100_ms_and_ends_at_3_s() {
    let mut fx = listener(ChannelMode::Reliable).await;
    let f1 = fx.msg(1, b"1");
    fx.take(&[&f1]).await;
    after(100).await;
    let f2 = fx.msg(2, b"2");
    assert_eq!(fx.deliver(&f2).await, ONE, "100 ms is not past it");
    after(1).await;
    let (f3, false4, true4, f5) = (
        fx.msg(3, b"3"),
        fx.msg(4, b"false"),
        fx.msg(4, b"4"),
        fx.msg(5, b"5"),
    );
    assert_eq!(fx.deliver(&f3).await, Delivery::Deferred);
    assert_eq!(fx.deliver_from(&false4, HOLDER).await, Delivery::Deferred);
    after(2_898).await;
    assert_eq!(fx.deliver(&f5).await, Delivery::Deferred);
    fx.look();
    assert!(fx.holds_session() && fx.rx().holding());
    assert_eq!(fx.told(), ["/a=1@1", "/a=2@2"]);
    fx.take(&[&fx.ch.checkpoint(6, 1, 6, &[&f1, &f2, &f3, &true4, &f5])])
        .await;
    assert_eq!(fx.told(), ["/a=3@3", "lagged 1", "/a=5@5"]);
    assert_eq!(fx.world.bars.list(), [HOLDER]);
    assert_eq!((fx.rx().deferred(), fx.rx().uncovered()), ((0, 0), (0, 0)));

    // The next silence, with no frame to notice it: the task looks at 3 s.
    fx.take(&[&fx.msg(7, b"7")]).await;
    after(2_999).await;
    fx.look();
    assert!(fx.holds_session());
    after(1).await;
    fx.look();
    assert!(!fx.holds_session());
    let want = ["/a=7@7", "retracted 7-7", "lagged 1", "ended 132"];
    assert_eq!(fx.told(), want);
}

/// A frame that comes when 3 s are over ends the session and is not given.
#[tokio::test(start_paused = true)]
async fn a_frame_after_3_silent_seconds_ends_the_session_and_is_not_given() {
    let mut fx = listener(ChannelMode::Latest).await;
    fx.take(&[&fx.msg(1, b"1")]).await;
    assert_eq!(fx.told(), ["/a=1@1"]);
    after(3_000).await;
    let late = fx.msg(2, b"2");
    let Delivery::Ended(EndReason::Told(why)) = fx.deliver(&late).await else {
        panic!("the session goes on")
    };
    assert!(why.why.contains("3 s"), "{}", why.why);
    assert_eq!(fx.told(), ["retracted 1-1", "ended 132"]);
}

/// A checkpoint that was read already changes nothing when it comes again, as it was or sealed again
/// at another sequence: it bars nobody, takes nothing back, and is not the one a listener waits for.
/// The one that covers the new frames is.
#[tokio::test(start_paused = true)]
async fn a_replayed_checkpoint_changes_nothing() {
    let mut fx = listener(ChannelMode::Latest).await;
    let f1 = fx.msg(1, b"1");
    let cp = fx.ch.checkpoint(2, 1, 2, &[&f1]);
    let (f3, f4) = (fx.msg(3, b"3"), fx.msg(4, b"4"));
    fx.take(&[&f1, &cp, &f3]).await;
    assert_eq!(fx.told(), ["/a=3@3"]);
    let uncovered = fx.rx().uncovered();
    assert_eq!(fx.deliver_from(&cp, HOLDER).await, Delivery::Checkpoint);
    assert_eq!(fx.rx().uncovered(), uncovered);
    after(200).await;
    assert_eq!(fx.deliver(&f4).await, Delivery::Deferred);
    let again = fx.ch.checkpoint(5, 1, 2, &[&f1]);
    assert_eq!(fx.deliver_from(&again, HOLDER).await, Delivery::Checkpoint);
    assert!(fx.rx().holding());
    assert!(fx.told().is_empty() && fx.world.bars.list().is_empty());
    fx.take(&[&fx.ch.checkpoint(5, 2, 5, &[&f3, &f4])]).await;
    assert!(!fx.rx().holding());
    assert_eq!(fx.told(), ["/a=4@4"]);
}

/// Counts the warnings of the log.
#[derive(Clone, Default)]
struct Warnings(Arc<std::sync::atomic::AtomicUsize>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, of: &tracing::Metadata<'_>) -> bool {
        *of.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A frame of the channel's own key that no checkpoint lists is taken back, its link barred once
/// with one line in the log, and those listed stay: also when it took the place of a true one.
#[tokio::test(start_paused = true)]
async fn frames_a_checkpoint_does_not_list_are_taken_back_and_their_link_is_barred_once() {
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());
    // With one subscriber alone the log asks the thread that reaches a line first, which may be
    // another test's; with two it asks them.
    let _second = tracing::Dispatch::new(Warnings::default());
    let mut fx = listener(ChannelMode::Latest).await;
    let (f1, true2) = (fx.msg(1, b"1"), fx.msg(2, b"2"));
    fx.take(&[&f1]).await;
    for (seq, payload) in [(2, b"false 2"), (3, b"false 3")] {
        let frame = fx.msg(seq, payload);
        assert_eq!(fx.deliver_from(&frame, HOLDER).await, ONE);
        assert_eq!(fx.told().last().unwrap(), &format!("/a=false {seq}@{seq}"));
    }
    fx.take(&[&fx.ch.checkpoint(4, 1, 4, &[&f1, &true2])]).await;
    assert_eq!(fx.told(), ["retracted 2-3"]);
    assert_eq!(fx.world.bars.list(), [HOLDER]);
    assert_eq!(fx.stats().mismatches.get(), 2);
    assert_eq!(warnings.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(fx.holds_session() && fx.asks().is_empty());
}

/// Frames that never came are no forgery: a gap in `Reliable`, nothing in `Latest`.
#[tokio::test(start_paused = true)]
async fn a_lost_frame_is_no_forgery() {
    for mode in [ChannelMode::Latest, ChannelMode::Reliable] {
        let mut fx = listener(mode).await;
        let f: Vec<_> = (1..=4).map(|i| fx.msg(i, b"x")).collect();
        fx.take(&[&f[0], &f[2]]).await;
        let of: Vec<&Bytes> = f.iter().collect();
        fx.take(&[&fx.ch.checkpoint(5, 1, 5, &of)]).await;
        let want = match mode {
            ChannelMode::Latest => s(&["/a=x@3"]),
            _ => s(&["/a=x@1", "lagged 1", "/a=x@3", "lagged 1"]),
        };
        assert_eq!(fx.told(), want);
        assert!(fx.world.bars.list().is_empty() && fx.asks().is_empty());
        // One ahead of the range is not judged by it.
        fx.take(&[&fx.msg(9, b"9"), &fx.ch.checkpoint(6, 5, 6, &[])])
            .await;
        assert_eq!(fx.rx().uncovered().0, 1);
    }
}

/// Anybody with the key can say `END`: it ends nothing until the sender's checkpoint lists it.
#[tokio::test(start_paused = true)]
async fn an_end_ends_the_session_when_a_checkpoint_lists_it_and_not_before() {
    let mut fx = listener(ChannelMode::Reliable).await;
    let f1 = fx.msg(1, b"1");
    let false_end = fx.ch.control(2, Control::End);
    let f3 = fx.msg(3, b"3");
    fx.take(&[&f1]).await;
    assert_eq!(fx.deliver_from(&false_end, HOLDER).await, Delivery::Control);
    fx.take(&[&f3]).await;
    assert_eq!(fx.told(), ["/a=1@1", "/a=3@3"]);
    fx.take(&[&fx.ch.checkpoint(4, 1, 4, &[&f1, &f3])]).await;
    assert!(fx.holds_session());
    assert_eq!(fx.world.bars.list(), [HOLDER]);
    assert_eq!(
        fx.told()[0],
        "retracted 3-3",
        "it could change what followed"
    );
    fx.ch.join(&fx.world, 5).await.unwrap();

    let end = fx.ch.control(5, Control::End);
    fx.take(&[&end]).await;
    assert!(fx.holds_session());
    let done = fx.deliver(&fx.ch.checkpoint(6, 4, 6, &[&end])).await;
    assert_eq!(
        done,
        Delivery::Ended(EndReason::Told(refusal::sender_closed(&fx.ch.who.device)))
    );
    assert_eq!(fx.told(), ["ended 133"]);
}

// -- The key changes ----------------------------------------------------------------------------

/// Bob is removed when the channel is at 100; the change, and the answer to Carol's ask, come
/// later. Frame 116 of the old key never came. Once a frame of the new key opened, one at 116 under
/// the old key is refused, whoever made it.
#[tokio::test(start_paused = true)]
async fn once_a_frame_opened_under_the_new_key_the_old_one_opens_nothing_of_its_lane() {
    for mode in MODES {
        let mut fx = listener(mode).await;
        fx.take(&[
            &fx.msg(100, b"100"),
            &fx.msg(115, b"115"),
            &fx.msg(117, b"117"),
        ])
        .await;
        let _ = fx.told();
        let gap = fx.msg(116, b"false");
        fx.ch.rekey();
        fx.ch.join(&fx.world, 130).await.unwrap();
        fx.take(&[&fx.msg(118, b"118")]).await;
        let attempts = fx.stats().aead_attempts.get();
        assert_eq!(
            fx.deliver_from(&gap, HOLDER).await,
            Delivery::Dropped(Dropped::OldKey)
        );
        assert_eq!(fx.stats().aead_attempts.get(), attempts);
        assert_eq!(fx.told(), ["/a=118@118"], "{mode:?}");
    }
}

/// A datagram under the new key that overtakes the stream leaves the old key's last checkpoint
/// readable: what it proves stays. 5 s after the answer the old key is over in any case.
#[tokio::test(start_paused = true)]
async fn the_old_keys_last_checkpoint_is_read_after_a_datagram_of_the_new_key() {
    for late in [false, true] {
        let mut fx = listener(ChannelMode::Latest).await;
        let old = fx.msg(1, b"old");
        fx.take(&[&old]).await;
        let last = fx.ch.checkpoint(2, 1, 2, &[&old]);
        fx.ch.rekey();
        fx.ch.join(&fx.world, 3).await.unwrap();
        if late {
            // Everything of the new key is proven meanwhile, but the old frame is not.
            after(2_000).await;
            after(3_000).await;
            let done = fx.deliver(&last).await;
            assert_eq!(done, Delivery::Dropped(Dropped::OldKey));
            continue;
        }
        let new = fx.msg(3, b"new");
        fx.take(&[&new, &last]).await;
        fx.take(&[&fx.ch.checkpoint(4, 2, 4, &[&new])]).await;
        assert_eq!(fx.told(), ["/a=new@3"], "nothing is taken back");
        assert_eq!(fx.rx().uncovered(), (0, 0));
    }
}

/// The frames of three senders behind one link wait for the new keys, and each is given all of its
/// own, in order. The sender is asked once a second for as long as its frames come.
#[tokio::test(start_paused = true)]
async fn frames_under_a_new_key_wait_for_it_and_are_given_in_order() {
    let fx = Fx::new(ChannelMode::Reliable).await;
    let mut items = fx.world.listen();
    let mut senders = Vec::new();
    for device in ["d1", "d2", "d3"] {
        let mut ch = Forge::new(ChannelMode::Reliable, &signer("/alice", device));
        ch.join(&fx.world, 1).await.unwrap();
        ch.rekey();
        senders.push(ch);
    }
    let a = letter(b'a');
    for seq in 1..=1_000 {
        for ch in &senders {
            let frame = ch.data(S, seq, &[named(1, &a, b"x")]);
            assert_eq!(fx.deliver(&frame).await, Delivery::Held, "frame {seq}");
        }
    }
    assert_eq!(fx.stats().aead_attempts.get(), 0);
    assert_eq!(fx.stats().asks.get(), 3, "one ask for each sender");
    for ch in &senders {
        ch.join(&fx.world, 1).await.unwrap();
        // 1,000 a sender; the bound of the frames left unproven is not passed.
        let mut next = 1;
        for said in told(&mut items) {
            assert_eq!(said, format!("/a=x@{next}"));
            next += 1;
        }
        assert_eq!(next, 1_001);
    }
}

/// What does not fit 2 MiB of a face, or waits longer than 2 s, is told as one gap in its place.
#[tokio::test(start_paused = true)]
async fn past_2_mib_or_2_s_the_gap_is_told_once() {
    let mut fx = listener(ChannelMode::Reliable).await;
    fx.ch.rekey();
    // 256 KiB each, and 256 octets of charge: seven fit.
    let big = vec![b'x'; 256 << 10];
    for seq in 1..=10 {
        let done = fx.deliver(&fx.msg(seq, &big)).await;
        assert_eq!(done == Delivery::Held, seq <= 7, "frame {seq}: {done:?}");
    }
    let read = async {
        for seq in 1..=7 {
            let Some(Ok(Got::Live(m))) = fx.items.next().await else {
                panic!("what was held is given")
            };
            assert_eq!(m.seq, seq);
        }
    };
    let (joined, ()) = join!(fx.ch.join(&fx.world, 1), read);
    joined.unwrap();
    fx.take(&[&fx.msg(11, b"11")]).await;
    assert_eq!(fx.told(), ["lagged 3", "/a=11@11"]);

    let mut fx = listener(ChannelMode::Reliable).await;
    fx.ch.rekey();
    for seq in 1..=5 {
        fx.deliver(&fx.msg(seq, b"old")).await;
    }
    after(1_000).await;
    fx.deliver(&fx.msg(6, b"6")).await;
    assert_eq!(fx.stats().asks.get(), 2, "one ask a second");
    after(1_000).await;
    fx.ch.join(&fx.world, 1).await.unwrap();
    assert_eq!(fx.told(), ["lagged 5", "/a=6@6"]);
}

/// The hold does the same work for a frame whatever it holds already.
#[tokio::test(start_paused = true)]
async fn holding_a_frame_costs_the_same_however_many_are_held() {
    let mut fx = listener(ChannelMode::Reliable).await;
    fx.ch.rekey();
    let frames: Vec<_> = (1..=6_000).map(|seq| fx.msg(seq, b"x")).collect();
    let mut took = Vec::new();
    for hundred in frames.chunks(100) {
        let began = std::time::Instant::now();
        for frame in hundred {
            assert_eq!(fx.deliver(frame).await, Delivery::Held);
        }
        took.push(began.elapsed());
    }
    // The fastest hundred of ten, so a machine that is busy decides nothing. Counting anew what is
    // held would cost ten times as much at the end.
    let (first, last) = (took[..10].iter().min(), took[50..].iter().min());
    let (first, last) = (*first.unwrap(), *last.unwrap());
    assert!(last < first * 5, "{first:?} at first, {last:?} at the end");
}

/// A session ends with the certificate that signed it, and not if the sender's key is known to
/// stand longer by then.
#[tokio::test(start_paused = true)]
async fn a_session_ends_with_the_senders_certificate_unless_it_was_renewed() {
    for renewed in [false, true] {
        let mut fx = listener(ChannelMode::Latest).await;
        let alice = fx.ch.who.clone();
        fx.world.core.key(&alice, Some(clock() + 10_000));
        let next = fx.world.pass().await.unwrap();
        assert!(next <= Instant::now() + Duration::from_secs(10));
        // The path is known to work.
        let hello = fx.ch.control(1, Control::Hello { seq: 2 });
        fx.take(&[&hello, &fx.ch.checkpoint(2, 1, 2, &[&hello])])
            .await;
        after(9_999).await;
        fx.world.pass().await;
        assert!(fx.holds_session());
        if renewed {
            fx.world.core.key(&alice, Some(clock() + 1_000_000));
        } else {
            fx.world.core.ran_out(&alice);
        }
        after(1).await;
        fx.world.pass().await;
        assert_eq!(fx.holds_session(), renewed);
        let want: &[&str] = if renewed { &[] } else { &["ended 130"] };
        assert_eq!(fx.told(), want);
    }
}

// -- A message that is not proven -----------------------------------------------------------------

/// The checkpoints come through: a false message is taken back by the next one, and `Lagged`
/// follows in the modes that promise every message, unless the checkpoint shows that the sender
/// sent nothing there.
#[tokio::test(start_paused = true)]
async fn a_false_message_is_taken_back_by_the_next_checkpoint() {
    for mode in MODES {
        for empty in [false, true] {
            let mut fx = listener(mode).await;
            let (f1, true2) = (fx.msg(1, b"1"), fx.msg(2, b"2"));
            fx.take(&[&f1]).await;
            assert_eq!(fx.told(), ["/a=1@1"]);
            let false2 = fx.msg(2, b"false");
            assert_eq!(fx.deliver_from(&false2, HOLDER).await, ONE);
            assert_eq!(fx.told(), ["/a=false@2"]);
            let checkpoint = if empty {
                fx.ch.checkpoint(3, 1, 3, &[&f1])
            } else {
                fx.ch.checkpoint(3, 1, 3, &[&f1, &true2])
            };
            fx.take(&[&checkpoint]).await;
            let retracted = s(&["retracted 2-2"]);
            let want = if empty {
                retracted
            } else {
                fx.and_lagged(retracted, 1)
            };
            assert_eq!(fx.told(), want, "{mode:?}, empty: {empty}");
            assert_eq!(fx.world.bars.list(), [HOLDER]);
            // Told once.
            fx.take(&[&fx.ch.checkpoint(4, 3, 4, &[])]).await;
            assert!(fx.told().is_empty());
        }
    }
}

/// The checkpoint that covers a false message is held back and the next one comes: it begins above
/// the message, which nothing can prove any more. No link is barred for that.
#[tokio::test(start_paused = true)]
async fn a_message_whose_checkpoint_was_held_back_is_taken_back_by_the_one_after() {
    for mode in MODES {
        let mut fx = listener(mode).await;
        fx.take(&[&fx.msg(40, b"40")]).await;
        let _ = fx.told();
        let false50 = fx.msg(50, b"false");
        assert_eq!(fx.deliver_from(&false50, HOLDER).await, ONE);
        let _ = fx.told();
        // The checkpoint for 40 to 60 does not come; the next begins at 61.
        let f61 = fx.msg(61, b"61");
        fx.take(&[&f61, &fx.ch.checkpoint(62, 61, 62, &[&f61])])
            .await;
        let mut told = fx.told();
        told.retain(|w| !w.starts_with("/a"));
        let want = match mode {
            ChannelMode::Latest => s(&["retracted 40-40", "retracted 50-50"]),
            _ => s(&[
                "lagged 10",
                "retracted 40-40",
                "lagged 1",
                "retracted 50-50",
                "lagged 1",
            ]),
        };
        assert_eq!(told, want, "{mode:?}");
        assert!(fx.world.bars.list().is_empty());
        assert_eq!(fx.stats().unproven.get(), 2);
    }
}

/// A frame below what a checkpoint reached cannot be proven: it is refused unopened.
#[tokio::test(start_paused = true)]
async fn a_frame_below_what_a_checkpoint_reached_is_refused_unopened() {
    for mode in MODES {
        let mut fx = listener(mode).await;
        let f3 = fx.msg(3, b"3");
        fx.take(&[&f3, &fx.ch.checkpoint(6, 1, 6, &[&f3])]).await;
        let _ = fx.told();
        let attempts = fx.stats().aead_attempts.get();
        let late = fx.msg(5, b"false");
        let done = fx.deliver_from(&late, HOLDER).await;
        assert_eq!(done, Delivery::Dropped(Dropped::Passed), "{mode:?}");
        assert_eq!(fx.stats().aead_attempts.get(), attempts);
        assert!(fx.told().is_empty());
    }
}

/// No checkpoint covers a sequence far ahead, or comes at all from an idle sender: nothing more of
/// the sender is shown after 100 ms, and at 3 s the session ends and the message is taken back.
#[tokio::test(start_paused = true)]
async fn a_false_message_no_checkpoint_covers_is_taken_back_at_3_s() {
    for mode in MODES {
        for seq in [2, 1_000, 5_000] {
            let mut fx = listener(mode).await;
            let f1 = fx.msg(1, b"1");
            fx.take(&[&f1, &fx.ch.checkpoint(2, 1, 2, &[&f1])]).await;
            let _ = fx.told();
            let at = seq + 1;
            let ahead = fx.msg(at, b"false");
            assert_eq!(fx.deliver_from(&ahead, HOLDER).await, ONE);
            // The sender goes on proving its own, below the far one, as far as the window
            // still takes them.
            if seq == 1_000 {
                fx.take(&[&fx.ch.checkpoint(3, 2, 3, &[])]).await;
            }
            after(150).await;
            let next = fx.msg(at + 1, b"next");
            assert_eq!(fx.deliver(&next).await, Delivery::Deferred);
            after(2_850).await;
            fx.look();
            let mut told = fx.told();
            assert_eq!(told.pop().unwrap(), "ended 132", "{mode:?}");
            told.retain(|w| !w.starts_with("/a") && !w.starts_with("lagged"));
            assert_eq!(told, [format!("retracted {at}-{at}")], "{mode:?}");
        }
    }
}

/// However the session ends, what it gave and could not prove is taken back first.
#[tokio::test(start_paused = true)]
async fn the_end_of_a_session_takes_back_what_was_not_proven() {
    #[derive(Debug, Clone, Copy)]
    enum End {
        Removed,
        Lapsed,
        Ninth,
    }
    for mode in MODES {
        for end in [End::Removed, End::Lapsed, End::Ninth] {
            let mut fx = Fx::new(mode).await;
            fx.ch.table = vec![Bind {
                id: 1,
                name: "/a".parse().unwrap(),
            }];
            // A lease of 1 s, and 5 s of grace.
            let answer = fx.ch.answer(&fx.world, fx.ch.record(1, 1));
            let hub = Arc::clone(&fx.world.hub);
            hub.install(answer, false, Instant::now()).await.unwrap();
            let hello = fx.ch.control(1, Control::Hello { seq: 2 });
            fx.take(&[&hello, &fx.ch.checkpoint(2, 1, 2, &[&hello])])
                .await;
            if let End::Lapsed = end {
                after(5_990).await;
            }
            fx.take(&[&fx.msg(3, b"3")]).await;
            assert_eq!(fx.told(), ["/a=3@3"]);
            let why = match end {
                End::Removed => {
                    let bob = fx.world.me.clone();
                    fx.world.core.set(&policy(), Some(parties(&[&bob], &[])));
                    fx.world.pass().await;
                    130
                }
                End::Lapsed => {
                    after(10).await;
                    fx.world.pass().await;
                    130
                }
                End::Ninth => {
                    const OTHERS: [&str; 8] = ["n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8"];
                    after(1).await;
                    for inst in OTHERS {
                        let mut ch = Forge::new(mode, &fx.ch.who);
                        ch.inst = inst;
                        ch.join(&fx.world, 1).await.unwrap();
                    }
                    133
                }
            };
            let mut want = fx.and_lagged(s(&["retracted 3-3"]), 1);
            want.push(format!("ended {why}"));
            assert_eq!(fx.told(), want, "{mode:?} {end:?}");
        }
    }
}

/// A false `BIND` says that 1 means `/b`, and its checkpoint is held back: the sender's own
/// messages, each proven, came out at the wrong path. All that followed is taken back, the names
/// are forgotten, the sender is asked anew, and after its answer they are right.
#[tokio::test(start_paused = true)]
async fn a_false_bind_takes_back_all_that_followed_and_the_names_come_right() {
    for mode in MODES {
        for held_back in [false, true] {
            let mut fx = listener(mode).await;
            let f1 = fx.msg(1, b"1");
            fx.take(&[&f1]).await;
            let bind = fx.ch.bind(2, 1, &letter(b'b'));
            assert_eq!(fx.deliver_from(&bind, HOLDER).await, Delivery::Control);
            let (f3, f4) = (fx.msg(3, b"3"), fx.msg(4, b"4"));
            fx.take(&[&f3, &f4]).await;
            let given = fx.told();
            assert_eq!(given.last().unwrap(), "/b=4@4");
            let checkpoint = if held_back {
                fx.ch.checkpoint(5, 3, 5, &[&f3, &f4])
            } else {
                fx.ch.checkpoint(5, 1, 5, &[&f1, &f3, &f4])
            };
            fx.take(&[&checkpoint]).await;
            let mut want = Vec::new();
            if held_back {
                if fx.in_order() {
                    want.push("lagged 1".into());
                }
                // The checkpoint that was held back covered the first message as well.
                want.extend(fx.and_lagged(s(&["retracted 1-1"]), 1));
            }
            want.extend(fx.and_lagged(s(&["retracted 3-4"]), 2));
            if !fx.in_order() {
                // The fourth took the place of the third.
                want.insert(0, "lagged 1".into());
            }
            assert_eq!(fx.told(), want, "{mode:?} {held_back}");
            assert_eq!(fx.asks(), [true], "asked from the beginning");
            let barred = if held_back { vec![] } else { vec![HOLDER] };
            assert_eq!(fx.world.bars.list(), barred);
            fx.ch.join(&fx.world, 5).await.unwrap();
            fx.take(&[&fx.msg(6, b"6")]).await;
            assert_eq!(fx.told().last().unwrap(), "/a=6@6");
        }
    }
}

/// A false `BIND` far ahead: the sender's own messages below it came out at the wrong path, though
/// their sequences are lower. They are taken back when it is judged, and when the session ends
/// first.
#[tokio::test(start_paused = true)]
async fn a_false_bind_ahead_of_the_sender_takes_back_what_was_given_after_it() {
    for mode in MODES {
        for ended in [false, true] {
            let mut fx = listener(mode).await;
            let f1 = fx.msg(1, b"1");
            fx.take(&[&f1, &fx.ch.checkpoint(2, 1, 2, &[&f1])]).await;
            let bind = fx.ch.bind(40, 1, &letter(b'b'));
            assert_eq!(fx.deliver_from(&bind, HOLDER).await, Delivery::Control);
            let (f3, f4) = (fx.msg(3, b"3"), fx.msg(4, b"4"));
            fx.take(&[&f3, &f4]).await;
            assert!(fx.told().contains(&"/b=4@4".to_string()));
            fx.take(&[&fx.ch.checkpoint(5, 2, 5, &[&f3, &f4])]).await;
            assert!(fx.told().is_empty(), "they are the sender's");
            if ended {
                after(3_000).await;
                fx.look();
            } else {
                fx.take(&[&fx.ch.checkpoint(41, 5, 41, &[])]).await;
            }
            let told = fx.told();
            assert!(told.contains(&"retracted 3-4".to_string()), "{told:?}");
        }
    }
}

/// What was taken back is not given again, whatever comes under its sequences.
#[tokio::test(start_paused = true)]
async fn a_false_message_among_what_was_taken_back_is_not_given() {
    let mut fx = listener(ChannelMode::Latest).await;
    let name = fx.ch.data(D, 102, &[named(1, &letter(b'b'), b"false")]);
    fx.take(&[&fx.msg(101, b"101")]).await;
    fx.deliver_from(&name, HOLDER).await;
    let f120 = fx.msg(120, b"120");
    fx.take(&[&f120]).await;
    fx.take(&[&fx.ch.checkpoint(103, 103, 103, &[])]).await;
    assert_eq!(fx.told().last().unwrap(), "retracted 101-120");
    let again = fx.ch.data(D, 119, &[named(1, &letter(b'c'), b"false")]);
    assert_eq!(fx.deliver_from(&again, HOLDER).await, ONE);
    assert!(fx.told().is_empty());
    let above = fx.ch.data(D, 122, &[named(1, &letter(b'c'), b"false")]);
    assert_eq!(fx.deliver_from(&above, HOLDER).await, ONE);
    assert_eq!(fx.told(), ["/c=false@122"]);
    fx.take(&[&fx.ch.checkpoint(123, 103, 123, &[&f120])]).await;
    assert_eq!(fx.told(), ["retracted 122-122"]);
}

/// A message that waits for its name when it is shown to be false is never given, and one that is
/// given when the name comes is taken back under the sequence it was given with.
#[tokio::test(start_paused = true)]
async fn a_message_that_waits_for_its_name_is_not_given_once_it_was_judged() {
    let mut fx = listener(ChannelMode::Latest).await;
    let waits = fx.ch.data(D, 5, &[bare(7, b"false")]);
    assert_eq!(fx.deliver_from(&waits, HOLDER).await, ONE);
    fx.take(&[&fx.ch.checkpoint(6, 1, 6, &[])]).await;
    assert!(fx.told().is_empty(), "nothing was given");
    fx.take(&[&fx.ch.bind(7, 7, &letter(b'g'))]).await;
    assert!(fx.told().is_empty());

    let mut fx = listener(ChannelMode::Window).await;
    let replay = OutMessage {
        origin: Some(55),
        ..bare(7, b"false")
    };
    let waits = fx.ch.data(S, 200, &[replay]);
    fx.deliver_from(&waits, HOLDER).await;
    let bind = fx.ch.bind(100, 7, &letter(b'g'));
    fx.take(&[&bind]).await;
    assert_eq!(fx.told(), ["lagged 199", "/g=false@55"]);
    fx.take(&[&fx.ch.checkpoint(101, 100, 101, &[&bind])]).await;
    assert!(fx.told().is_empty());
    fx.take(&[&fx.ch.checkpoint(201, 101, 201, &[])]).await;
    let told = fx.told();
    assert!(told.contains(&"retracted 55-55".to_string()), "{told:?}");
}

/// An authentic frame that says nothing readable is nobody's but a holder's of the key: it ends the
/// session like a checkpoint that is not the sender's, wherever it is. One of the sender's
/// checkpoints sealed again far ahead moves nothing.
#[tokio::test(start_paused = true)]
async fn no_frame_silences_the_sender_without_a_word() {
    for what in ["data", "control", "checkpoint"] {
        let mut fx = listener(ChannelMode::Latest).await;
        let f1 = fx.msg(1, b"1");
        fx.take(&[&f1, &fx.ch.checkpoint(2, 1, 2, &[&f1])]).await;
        let kind = match what {
            "data" => SideKind::Data,
            "control" => SideKind::Control,
            _ => SideKind::Checkpoint,
        };
        let class = if what == "data" { D } else { S };
        let junk = fx.ch.sealed(kind, class, 1 << 24, &[0xff; 8]);
        let done = fx.deliver_from(&junk, HOLDER).await;
        assert!(matches!(done, Delivery::Ended(_)), "{what}: {done:?}");
        assert_eq!(fx.world.bars.list(), [HOLDER]);
        assert_eq!(fx.told(), ["/a=1@1", "ended 132"], "{what}");
    }
    for mode in MODES {
        let mut fx = listener(mode).await;
        let f1 = fx.msg(1, b"1");
        fx.take(&[&f1, &fx.ch.checkpoint(2, 1, 2, &[&f1])]).await;
        let again = fx.ch.checkpoint(1 << 24, 1, 2, &[&f1]);
        fx.deliver_from(&again, HOLDER).await;
        let f3 = fx.msg(3, b"3");
        fx.take(&[&f3, &fx.ch.checkpoint(4, 3, 4, &[&f3])]).await;
        let told = fx.told();
        assert_eq!(told.last().unwrap(), "/a=3@3", "{mode:?}");
        assert!(!told.iter().any(|w| w.starts_with("lagged")), "{told:?}");
        // A gap is still seen.
        fx.take(&[&fx.msg(6, b"6")]).await;
        let want: &[&str] = match mode {
            ChannelMode::Latest => &["/a=6@6"],
            _ => &["lagged 1", "/a=6@6"],
        };
        assert_eq!(fx.told(), want);
    }
}

/// The fragments of one message of `/a`, a frame each from `seq` on.
fn fragments(ch: &Forge, seq: u64, pieces: &[&[u8]]) -> Vec<Bytes> {
    let total: usize = pieces.iter().map(|p| p.len()).sum();
    let (name, mut offset, mut out) = (letter(b'a'), 0, Vec::new());
    for (at, piece) in pieces.iter().enumerate() {
        let message = OutMessage {
            frag: Some((offset as u64, total as u64)),
            ..named(1, &name, piece)
        };
        out.push(ch.data(S, seq + at as u64, &[message]));
        offset += piece.len();
    }
    out
}

/// A false fragment 2 of 10 whose checkpoint is held back: the message never completes if it was
/// still being put together, and is taken back if it had.
#[tokio::test(start_paused = true)]
async fn a_false_fragment_never_makes_a_message_that_stays() {
    let piece = vec![b'x'; 64 << 10];
    let false_piece = vec![b'y'; 64 << 10];
    for mode in MODES {
        for completed in [false, true] {
            let mut fx = listener(mode).await;
            let true_ones: [&[u8]; 10] = [&piece; 10];
            let mut frames = fragments(&fx.ch, 1, &true_ones);
            let mut forged: [&[u8]; 10] = [&piece; 10];
            forged[1] = &false_piece;
            let false2 = fragments(&fx.ch, 1, &forged).swap_remove(1);
            fx.take(&[&frames[0]]).await;
            let done = fx.deliver_from(&false2, HOLDER).await;
            assert_eq!(done, ONE);
            let upto = if completed { 10 } else { 5 };
            let rest = frames.split_off(2);
            let (before, behind) = rest.split_at(upto - 2);
            fx.take(&before.iter().collect::<Vec<_>>()).await;
            let given = fx.told();
            assert_eq!(given.len(), usize::from(completed), "{mode:?}: {given:?}");
            // The next checkpoint begins above the false one.
            let hi = upto as u64 + 1;
            let listed: Vec<_> = before.iter().collect();
            let checkpoint = fx.ch.checkpoint(hi, 3, hi, &listed);
            fx.take(&[&checkpoint]).await;
            let told = fx.told();
            if completed {
                assert_eq!(told[0], "retracted 10-10", "{mode:?}: {told:?}");
            } else {
                assert!(!told.iter().any(|w| w.starts_with("retracted")));
                assert!(told.iter().any(|w| w.starts_with("lagged")), "{told:?}");
            }
            assert_eq!(fx.asks(), [true]);
            // What is left of it completes nothing.
            for frame in behind {
                fx.deliver(frame).await;
            }
            assert!(!fx.told().iter().any(|w| w.starts_with("/a")), "{mode:?}");
        }
    }
}

/// A reader slower than the sender starts the clocks again with each frame that waited for room:
/// only the count ends the session, and what was given is taken back then.
#[tokio::test(start_paused = true)]
async fn a_slow_reader_is_protected_by_the_count() {
    for mode in [ChannelMode::Reliable, ChannelMode::Window] {
        let mut fx = listener(mode).await;
        let big = vec![b'x'; 700 << 10];
        let most = 2 * UNCOVERED_OCTETS / big.len();
        let mut given = Vec::new();
        let mut ended = None;
        for seq in 1..=(most as u64 + 5) {
            let frame = fx.ch.data(S, seq, &[bare(1, &big)]);
            let hub = Arc::clone(&fx.world.hub);
            let mut deliver = pin!(hub.deliver(frame, HONEST, Instant::now()));
            let done = loop {
                if let Some(done) = deliver.as_mut().now_or_never() {
                    break done;
                }
                // The queue is full: the reader takes one every 2 s.
                after(2_000).await;
                let Some(Some(Ok(Got::Live(m)))) = fx.items.next().now_or_never() else {
                    panic!("a full queue has a message")
                };
                given.push(m.seq);
            };
            if let Delivery::Ended(EndReason::Told(why)) = done {
                ended = Some((seq, why));
                break;
            }
        }
        let (at, why) = ended.expect("it ends by the count");
        assert!(why.why.contains("no checkpoint that proves"), "{}", why.why);
        assert!(at as usize <= most + 1, "ended at {at}");
        assert!(given.len() >= 4, "{given:?}");
        // Taken back from the first on: the reader learns of it when it reads on.
        let mut retracted = None;
        while let Some(Some(next)) = fx.items.next().now_or_never() {
            if let Err(Notice::Retracted { from, to, .. }) = next {
                assert!(retracted.replace((from, to)).is_none(), "told once");
            }
        }
        let (from, to) = retracted.expect("what was given is taken back");
        assert!(from == 1 && to >= *given.last().unwrap(), "{from}-{to}");
    }
}

/// Small frames end it by their number.
#[tokio::test(start_paused = true)]
async fn a_flood_no_checkpoint_covers_is_held_and_then_ended_by_its_number() {
    let mut fx = listener(ChannelMode::Latest).await;
    let mut held_at = 0;
    for seq in 1.. {
        match fx.deliver(&fx.msg(seq, b"x")).await {
            Delivery::Deferred if held_at == 0 => held_at = seq,
            Delivery::Ended(_) => {
                assert_eq!(seq as usize, 2 * UNCOVERED_FRAMES + 1);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(held_at as usize, UNCOVERED_FRAMES + 1);
    let given = UNCOVERED_FRAMES;
    let told = fx.told();
    assert!(told.contains(&format!("retracted 1-{given}")), "{told:?}");
}

/// A sender that crashed after a true message: it is not proven, so it is taken back.
#[tokio::test(start_paused = true)]
async fn a_true_message_before_a_crash_is_taken_back() {
    for mode in MODES {
        let mut fx = listener(mode).await;
        let f1 = fx.msg(1, b"1");
        fx.take(&[&f1, &fx.ch.checkpoint(2, 1, 2, &[&f1]), &fx.msg(3, b"3")])
            .await;
        let _ = fx.told();
        after(3_000).await;
        fx.look();
        let mut want = fx.and_lagged(s(&["retracted 3-3"]), 1);
        if !fx.in_order() {
            // It took the place of the first.
            want.insert(0, "lagged 1".into());
        }
        want.push("ended 132".into());
        assert_eq!(fx.told(), want, "{mode:?}");
    }
}
