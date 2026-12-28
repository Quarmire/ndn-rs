//! The checkpoints a real sender writes: often enough for a receiver, no oftener than the rate it
//! promises, and never one that accuses the sender itself. A receiver takes back a frame a checkpoint
//! covers and does not list, so a checkpoint must list **every** frame the sender sent in its range,
//! also one that was on its way out while the checkpoint was written.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;
use ndn_packet::Name;
use ndn_transport::SideClass;
use parking_lot::Mutex;

use crate::api::Mode;
use crate::carrier_kit::LinkConfig;
use crate::checkpoint::{CHECKPOINT_DEFAULT, Record};
use crate::frame::{Header, open};
use crate::kit::*;
use crate::rt::Instant;
use crate::rx::Delivery;
use crate::verify::{UNCOVERED_FRAMES, UNCOVERED_OCTETS};
use crate::wire::ChannelMode;

const PERIOD: u64 = CHECKPOINT_DEFAULT.as_millis() as u64;

fn path(i: usize) -> Name {
    Name::root().append(format!("n{i}"))
}

/// The tasks have their turn, and no time passes.
async fn turns() {
    for _ in 0..30 {
        tokio::task::yield_now().await;
    }
}

/// A false message is taken back within a period and the way of the checkpoint, here 1 ms.
#[tokio::test(start_paused = true)]
async fn a_false_message_stands_for_a_period_and_the_way() {
    let alice = Sending::new(ChannelMode::Latest, LinkConfig::default()).await;
    let (bob, mut items, held) = alice.listener(&signer("/bob", "phone")).await;
    let pump = |frames: Vec<Bytes>| async {
        for frame in frames {
            bob.hub.deliver(frame, 7, Instant::now()).await;
        }
    };
    alice.put(&path(0), &Bytes::from_static(b"first"));
    alice.written().await;
    after(2 * PERIOD).await;
    pump(alice.link.take_stream()).await;
    pump(alice.link.take_datagrams()).await;
    let _ = told(&mut items);
    // Her second is withheld, and another takes its place.
    alice.put(&path(0), &Bytes::from_static(b"second"));
    let withheld = alice.link.take_datagrams();
    let header = Header::decode(&withheld[0]).unwrap();
    let forged = held.data(SideClass::Datagram, header.seq0, &[bare(1, b"forged")]);
    bob.hub.deliver(forged, 9, Instant::now()).await;
    assert_eq!(told(&mut items), [format!("/n0=forged@{}", header.seq0)]);
    let mut waited = 0;
    let mut on_the_way: VecDeque<Vec<Bytes>> = VecDeque::from([Vec::new()]);
    while bob.bars.list().is_empty() {
        assert!(waited <= PERIOD + 2, "it stands after {waited} ms");
        after(1).await;
        waited += 1;
        on_the_way.push_back(alice.link.take_stream());
        pump(on_the_way.pop_front().unwrap()).await;
    }
    let seq = header.seq0;
    assert_eq!(told(&mut items), [format!("retracted {seq}-{seq}")]);
    assert_eq!(bob.bars.list(), [9]);
}

/// However many frames are sent, a period costs one signature; a silent channel says every 5 s that
/// it is there, and nothing else.
#[tokio::test(start_paused = true)]
async fn a_period_costs_one_signature_and_a_silent_channel_one_in_5_s() {
    let alice = Sending::new(ChannelMode::Latest, LinkConfig::default()).await;
    let _held = alice.admit(&signer("/bob", "phone"), false, None);
    let signed = || alice.tx_stats().checkpoints.get();
    let before = signed();
    let mut frames = 0;
    for ms in 0..600usize {
        for i in 0..2 {
            alice.put(
                &path((ms + i) % 5),
                &Bytes::copy_from_slice(&ms.to_le_bytes()),
            );
        }
        after(1).await;
        frames += alice.link.take_datagrams().len();
        alice.link.take_stream();
    }
    let cost = signed() - before;
    assert!(
        frames > 500 && (28..=31).contains(&cost),
        "{cost} for {frames}"
    );

    after(2 * PERIOD).await;
    let _ = (alice.link.take_datagrams(), alice.link.take_stream());
    let began = Instant::now();
    let mut at = Vec::new();
    let mut next = alice.world.pass().await.expect("it is to be looked at");
    while at.len() < 3 {
        tokio::time::sleep_until(next).await;
        next = alice.world.pass().await.unwrap();
        turns().await;
        for frame in alice.link.take_stream() {
            assert!(is_checkpoint(&frame));
            at.push(began.elapsed().as_secs_f32());
        }
        assert!(alice.link.take_datagrams().is_empty());
    }
    let gaps: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps.iter().all(|g| (4.99..5.1).contains(g)), "{at:?}");
}

/// Whoever asks for a checkpoint (the timer, what was written) is told to wait while one waits: never
/// two are queued, and never two are written one after the other.
#[tokio::test(start_paused = true)]
async fn two_checkpoints_are_never_queued_at_once() {
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let _held = alice.admit(&signer("/bob", "phone"), false, None);
    after(5 * PERIOD).await;
    let _ = alice.link.take_stream();
    let message = Bytes::from(vec![7; 64 << 10]);
    let mut wire: Vec<bool> = Vec::new();
    let to = path(0);
    for round in 0..40 {
        for _ in 0..7 {
            let now = Instant::now();
            let emission = alice.tx.emit(&to, &message, Mode::Reliable, now);
            emission.now_or_never().expect("there is room").unwrap();
            alice.tx.checkpoint_due(Instant::now());
            assert!(alice.tx.checkpoints_queued() <= 1);
        }
        after(round % 4 * 10).await;
        turns().await;
        assert!(alice.tx.checkpoints_queued() <= 1);
        wire.extend(alice.link.take_stream().iter().map(is_checkpoint));
    }
    alice.written().await;
    wire.extend(alice.link.take_stream().iter().map(is_checkpoint));
    assert!(wire.iter().filter(|c| **c).count() >= 10, "{wire:?}");
    assert!(wire.windows(2).all(|w| !(w[0] && w[1])), "{wire:?}");
}

/// A burst that goes on, and a timer that fires every third millisecond: never three checkpoints
/// within one period, for a receiver verifies two.
#[tokio::test(start_paused = true)]
async fn a_burst_never_has_three_checkpoints_in_a_period() {
    let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
    let _held = alice.admit(&signer("/bob", "phone"), false, None);
    after(5 * PERIOD).await;
    let _ = alice.link.take_stream();
    let message = Bytes::from(vec![7; 1 << 10]);
    let mut written = Vec::new();
    for ms in 0..400u64 {
        for _ in 0..10 {
            alice.emit(&path(0), &message, Mode::Reliable).await;
        }
        if ms % 3 == 0 {
            alice.tx.checkpoint_due(Instant::now());
        }
        turns().await;
        let frames = alice.link.take_stream();
        written.extend(frames.iter().filter(|f| is_checkpoint(f)).map(|_| ms));
        after(1).await;
    }
    assert!(written.len() >= 19, "{written:?}");
    for three in written.windows(3) {
        assert!(three[2] - three[0] >= PERIOD, "{three:?} of {written:?}");
    }
}

/// A sender at the full rate of its link leaves less without a checkpoint than a receiver accepts,
/// whatever the clock does: no time passes here.
#[tokio::test(start_paused = true)]
async fn a_sender_at_full_rate_leaves_no_more_unproven_than_a_receiver_accepts() {
    for (size, count) in [(64 << 10, 480), (16, 6_000), (400 << 10, 40), (8 << 20, 3)] {
        let alice = Sending::new(ChannelMode::Reliable, LinkConfig::default()).await;
        let _held = alice.admit(&signer("/bob", "phone"), false, None);
        let (mut checkpoints, mut octets, mut frames) = (0, 0, 0);
        let mut account = || {
            for frame in alice.link.take_stream() {
                if is_checkpoint(&frame) {
                    (checkpoints, octets, frames) = (checkpoints + 1, 0, 0);
                } else {
                    (octets, frames) = (octets + frame.len(), frames + 1);
                }
                assert!(
                    octets <= UNCOVERED_OCTETS && frames <= UNCOVERED_FRAMES,
                    "{size}: {octets} octets in {frames} frames"
                );
            }
        };
        let message = Bytes::from(vec![7; size]);
        for i in 0..count {
            let at = path(i % 3);
            let now = Instant::now();
            let mut emission = Box::pin(alice.tx.emit(&at, &message, Mode::Reliable, now));
            while emission.as_mut().now_or_never().is_none() {
                turns().await;
                account();
            }
            turns().await;
            account();
        }
        assert!(checkpoints > 0, "{size}");
    }
}

/// Datagrams do not outrun the checkpoints of a stream that stands still: the lane waits, and when
/// the stream moves nothing is lost.
#[tokio::test(start_paused = true)]
async fn datagrams_wait_for_the_checkpoints_of_a_stalled_stream() {
    let stalled = LinkConfig {
        stream_window: 1,
        ..LinkConfig::default()
    };
    let alice = Sending::new(ChannelMode::Latest, stalled).await;
    let _held = alice.admit(&signer("/bob", "phone"), false, None);
    after(2 * PERIOD).await;
    let payload = Bytes::from(vec![7; 1_200]);
    let mut octets = 0;
    for i in 0..8_000 {
        alice.put(&path(i % 26), &payload);
        turns().await;
        octets += alice
            .link
            .take_datagrams()
            .iter()
            .map(Bytes::len)
            .sum::<usize>();
    }
    assert!(octets <= UNCOVERED_OCTETS, "{octets} octets went out");
    assert!(alice.tx.pending() > 0, "nothing waits");
    for _ in 0..50 {
        alice.link.take_stream();
        turns().await;
        alice.link.take_datagrams();
    }
    assert_eq!(alice.tx.pending(), 0);
    assert_eq!(alice.tx_stats().lost_closed.get(), 0);
}

/// Numbers that are the same on every machine.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        // xorshift64*.
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// The clock as the timer of a period reads it, moved on by a period each time one is to end.
struct Periods(Mutex<Instant>);

impl Periods {
    /// The period ends now, at `alice`.
    fn end(&self, tx: &Arc<crate::tx::TxChannel>) {
        let mut at = self.0.lock();
        *at += CHECKPOINT_DEFAULT;
        tx.checkpoint_due(*at);
    }
}

/// While a frame is on its way out its message is replaced and the period ends, so the stream's
/// task writes a checkpoint before the frame is out: the checkpoint's range must stop below it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_written_while_a_frame_is_on_its_way_out_does_not_cover_it() {
    let alice = Sending::new(ChannelMode::Latest, LinkConfig::default()).await;
    let held = alice.admit(&signer("/bob", "phone"), false, None);
    alice.put(&path(1), &Bytes::from_static(b"warm"));
    alice.written().await;
    let _ = (alice.link.take_datagrams(), alice.link.take_stream());
    let periods = Periods(Mutex::new(Instant::now()));
    let (link, tx) = (Arc::clone(&alice.link), Arc::clone(&alice.tx));
    let fired = AtomicBool::new(false);
    let before = link.stats().checkpoint_frames;
    alice.link.on_datagram(Some(Arc::new(move |_: &Bytes| {
        if fired.swap(true, Ordering::SeqCst) {
            return;
        }
        let second = Bytes::from_static(b"second");
        let at = path(0);
        let again = tx.emit(&at, &second, Mode::Latest, Instant::now());
        again.now_or_never().unwrap().unwrap();
        periods.end(&tx);
        let began = std::time::Instant::now();
        while link.stats().checkpoint_frames == before {
            assert!(began.elapsed() < Duration::from_secs(10), "none is written");
            std::thread::sleep(Duration::from_millis(1));
        }
    })));
    alice.put(&path(0), &Bytes::from_static(b"first"));
    alice.link.on_datagram(None);
    alice.written().await;
    let sent: Vec<_> = alice.link.take_datagrams();
    let first = Header::decode(&sent[0]).unwrap().seq0;
    let stream = alice.link.take_stream();
    let checkpoint = stream.into_iter().find(is_checkpoint).unwrap();
    let opened = open(&held.cipher(), checkpoint, 1 << 20).unwrap();
    let record = Record::decode(opened.plaintext()).unwrap();
    assert!(
        record.hi <= first,
        "{}..{} covers {first}",
        record.lo,
        record.hi
    );
}

/// Loss, duplicates and reordering of datagrams, a carrier that says it is full, a slow receiver,
/// and messages replaced and checkpoints written while a frame is on its way out: nothing an honest
/// sender sent is taken for a false one, and nothing is taken back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_sender_is_never_accused() {
    for (seed, loss, duplicate, reorder) in [
        (0x5eed_0001, 0, 0, 0),
        (0x5eed_0002, 200, 0, 0),
        (0x5eed_0003, 0, 150, 300),
        (0x5eed_0004, 200, 100, 300),
        (0x5eed_0005, 50, 50, 100),
    ] {
        let cfg = LinkConfig {
            seed,
            loss,
            duplicate,
            reorder,
            ..LinkConfig::default()
        };
        let mut rng = Rng(seed);
        let alice = Sending::new(ChannelMode::Latest, cfg).await;
        let (bob, mut items, held) = alice.listener(&signer("/bob", "phone")).await;
        let periods = Arc::new(Periods(Mutex::new(Instant::now())));
        let mut waiting: VecDeque<Bytes> = VecDeque::new();
        let mut said = Vec::new();
        for round in 0..40u64 {
            alice.link.set_full(rng.chance(15));
            let before = alice.link.stats().checkpoint_frames;
            let (replace, write) = (rng.chance(50), rng.chance(50));
            let names: Vec<_> = (0..=rng.below(4)).map(|_| rng.below(5) as usize).collect();
            let fired = AtomicBool::new(false);
            let (tx, link, ends) = (
                Arc::clone(&alice.tx),
                Arc::clone(&alice.link),
                Arc::clone(&periods),
            );
            alice.link.on_datagram(Some(Arc::new(move |_: &Bytes| {
                if fired.swap(true, Ordering::SeqCst) {
                    return;
                }
                if replace {
                    for &i in &names {
                        let (at, again) = (path(i), Bytes::from_static(b"again"));
                        let _ = tx
                            .emit(&at, &again, Mode::Latest, Instant::now())
                            .now_or_never();
                    }
                }
                if write {
                    ends.end(&tx);
                    // Another thread writes it, or not in time: the case holds either way.
                    let began = std::time::Instant::now();
                    while link.stats().checkpoint_frames == before
                        && began.elapsed() < Duration::from_millis(20)
                    {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                }
            })));
            for i in 0..1 + rng.below(12) {
                let at = path(rng.below(5) as usize);
                alice.put(
                    &at,
                    &Bytes::copy_from_slice(&(round * 100 + i).to_le_bytes()),
                );
                if rng.chance(30) {
                    tokio::task::yield_now().await;
                }
                if rng.chance(10) {
                    periods.end(&alice.tx);
                }
            }
            alice.link.on_datagram(None);
            alice.link.set_full(false);
            turns().await;
            waiting.extend(alice.link.take_datagrams());
            let mut stream: VecDeque<_> = alice.link.take_stream().into();
            // A slow receiver leaves some for a later round.
            let take = match rng.chance(30) {
                true => rng.below(waiting.len() as u64 + 1) as usize,
                false => waiting.len(),
            };
            let mut datagrams: VecDeque<_> = waiting.drain(..take).collect();
            while !datagrams.is_empty() || !stream.is_empty() {
                let first = datagrams.is_empty() || (!stream.is_empty() && rng.chance(40));
                let lane = if first { &mut stream } else { &mut datagrams };
                let frame = lane.pop_front().unwrap();
                let done = bob.hub.deliver(frame, 7, Instant::now()).await;
                assert!(!matches!(done, Delivery::Ended(_)), "{seed:x}: {done:?}");
            }
            said.extend(told(&mut items));
        }
        let rx = &bob.hub.stats.rx;
        assert!(bob.hub.sessions.get(held.id).is_some());
        assert!(rx.checkpoints_verified.get() > 0 && !said.is_empty());
        assert_eq!((rx.mismatches.get(), rx.bad_checkpoints.get()), (0, 0));
        assert_eq!(rx.unproven.get(), 0, "{seed:x}");
        assert!(bob.bars.list().is_empty());
        assert!(!said.iter().any(|w| w.starts_with("retracted")), "{said:?}");
    }
}
