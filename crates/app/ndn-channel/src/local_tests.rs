//! A process's own emissions in its own `Items`: with no listener and no connection, in the queues a
//! frame's messages take, and how often a reader is woken for them.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_packet::Name;

use crate::alloc_probe::count_allocations;
use crate::api::{Message, Mode, Select};
use crate::carrier_kit::LinkConfig;
use crate::fifo::QUEUE_BYTES;
use crate::items::{Items, Out, Sink};
use crate::kit::*;
use crate::latest::Pair;
use crate::local::{Author, Local, ReaderWaker, SinkSet, WAKE_GAP};
use crate::rt::Instant;
use crate::tx::TxChannel;
use crate::wire::ChannelMode;

const MODES: [Mode; 3] = [Mode::Latest, Mode::Reliable, Mode::Window(8)];

fn n(path: &str) -> Name {
    path.parse().unwrap()
}

/// Alice's laptop with nobody listening and nothing to send on.
struct Solo {
    world: World,
}

impl Solo {
    fn new() -> Solo {
        let me = alice();
        Solo {
            world: World::of(&World::core(&[&me], &[]), &me),
        }
    }

    async fn tx(&self, mode: Mode) -> Arc<TxChannel> {
        let sender = self.world.hub.sender(&policy(), mode.channel()).await;
        sender.unwrap().1
    }

    async fn emit(&self, path: &str, bytes: impl Into<Bytes>, mode: Mode) {
        let (tx, bytes) = (self.tx(mode).await, bytes.into());
        let taken = tx.emit(&n(path), &bytes, mode, Instant::now()).await;
        taken.unwrap();
    }
}

/// An eighth of a queue with its charge.
fn eighth() -> Bytes {
    Bytes::from(vec![7; QUEUE_BYTES / 8 - 64])
}

/// What waited for room, with `items` read once in between.
async fn waits_for(solo: &Solo, path: &str, bytes: &Bytes, items: &mut Items) -> Message {
    let (tx, path) = (solo.tx(Mode::Reliable).await, n(path));
    let mut held = Box::pin(tx.emit(&path, bytes, Mode::Reliable, Instant::now()));
    assert!(held.as_mut().now_or_never().is_none(), "it was taken");
    let read = next_message(items).await;
    held.await.unwrap();
    read
}

/// An emission reaches the process's own stream in every mode, with nobody else listening, and one
/// opened after it is given nothing of it.
#[tokio::test(start_paused = true)]
async fn an_emission_reaches_the_processs_own_items_in_every_mode() {
    let solo = Solo::new();
    for mode in MODES {
        let mut all = solo.world.listen();
        let mut only = solo.world.listen_to(Select::Path(n("/b")));
        solo.emit("/a", &b"1"[..], mode).await;
        solo.emit("/b", &b"2"[..], mode).await;
        let got = next_message(&mut all).await;
        let me = alice();
        assert_eq!((got.by, got.device), (me.person, me.device));
        assert_eq!((got.path, &got.bytes[..]), (n("/a"), &b"1"[..]));
        assert_eq!(next_message(&mut all).await.path, n("/b"));
        assert_eq!(next_message(&mut only).await.path, n("/b"));
        let mut late = solo.world.listen();
        assert!(told(&mut only).is_empty() && told(&mut late).is_empty());
    }
}

/// Octets that say when they are freed.
struct Flagged(Vec<u8>, Arc<AtomicBool>);

impl AsRef<[u8]> for Flagged {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Flagged {
    fn drop(&mut self) {
        self.1.store(true, Ordering::SeqCst);
    }
}

/// What a reader queued is freed when it is dropped, and a channel that closed names no reader.
#[tokio::test(start_paused = true)]
async fn a_dropped_reader_and_a_closed_channel_hold_nothing() {
    let solo = Solo::new();
    let items = solo.world.listen();
    let freed = Arc::new(AtomicBool::new(false));
    let big = Bytes::from_owner(Flagged(vec![3; 300 << 10], Arc::clone(&freed)));
    solo.emit("/q", big, Mode::Reliable).await;
    assert!(!freed.load(Ordering::SeqCst), "the reader has it");
    let sink = Arc::downgrade(&solo.world.hub.rx.sink_set().lock()[0]);
    drop(items);
    assert!(freed.load(Ordering::SeqCst));
    solo.world
        .hub
        .channels
        .close(&policy(), ChannelMode::Reliable);
    solo.world.pass().await;
    assert!(sink.upgrade().is_none(), "a closed channel names a reader");
}

/// A path that is too long is refused with nobody listening as well, and reaches no reader.
#[tokio::test(start_paused = true)]
async fn a_path_that_is_too_long_reaches_no_reader() {
    let solo = Solo::new();
    let mut items = solo.world.listen();
    let long = n(&format!("/{}", "a".repeat(300)));
    for mode in MODES {
        let tx = solo.tx(mode).await;
        let bytes = Bytes::from_static(b"x");
        let refused = tx.emit(&long, &bytes, mode, Instant::now()).await;
        assert!(refused.is_err(), "{mode:?}");
    }
    assert!(told(&mut items).is_empty());
}

/// The sender's own copy and a listener's are one message: the same channel and sequence.
#[tokio::test(start_paused = true)]
async fn the_senders_own_copy_has_the_identity_the_listeners_has() {
    for mode in MODES {
        let alice = Sending::new(mode.channel(), LinkConfig::default()).await;
        let mut own = alice.world.listen();
        let (bob, mut items, _) = alice.listener(&signer("/bob", "phone")).await;
        let _carry = alice.carry(&bob);
        for i in 0..5 {
            alice
                .emit(&n("/n"), &Bytes::from(i.to_string()), mode)
                .await;
            let (mine, his) = (next_message(&mut own).await, next_message(&mut items).await);
            assert_eq!(mine, his, "{mode:?}");
        }
    }
}

/// A remote sender picks its channel id. One that picks this process's own and a sequence far ahead
/// makes nothing of this process's stale in its own stream.
#[tokio::test(start_paused = true)]
async fn a_remote_channel_with_this_processs_own_id_makes_nothing_stale() {
    let solo = Solo::new();
    let mut items = solo.world.listen();
    let own = solo.tx(Mode::Latest).await.id();
    let sinks: Vec<_> = solo.world.hub.rx.sink_set().lock().clone();
    for id in 0..=8 {
        let hostile = Message {
            path: n(&format!("/theirs{id}")),
            bytes: Bytes::new(),
            by: n("/mallory"),
            device: n("/mallory/dev"),
            channel: own,
            seq: 1 << 62,
        };
        let mut out = [Out {
            pair: Pair::remote(own, id, 0),
            weight: 1,
            got: Some(hostile),
        }];
        sinks[0].deliver(ChannelMode::Latest, &mut out, true);
    }
    assert_eq!(told(&mut items).len(), 9);
    solo.emit("/a", &b"1"[..], Mode::Latest).await;
    solo.emit("/b", &b"2"[..], Mode::Latest).await;
    assert_eq!(told(&mut items), ["/a=1@1", "/b=2@2"]);
}

/// A stream with no room holds the emission back for every stream: none is given anything until all
/// have room, then each once, and it takes no sequence while it waits.
#[tokio::test(start_paused = true)]
async fn a_full_stream_holds_the_emission_back_for_every_stream() {
    let solo = Solo::new();
    let (mut full, mut open) = (solo.world.listen(), solo.world.listen());
    for i in 0..8 {
        solo.emit(&format!("/m{i}"), eighth(), Mode::Reliable).await;
    }
    assert_eq!(told(&mut open).len(), 8);
    let first = waits_for(&solo, "/m8", &eighth(), &mut full).await;
    let given = next_message(&mut open).await;
    assert_eq!((given.path, given.seq), (n("/m8"), first.seq + 8));
    assert!(told(&mut open).is_empty());
    assert_eq!(told(&mut full).len(), 8);
}

/// One message over a queue's bound is taken when the queue is empty and only then.
#[tokio::test(start_paused = true)]
async fn a_message_over_the_bound_waits_for_an_empty_queue() {
    let solo = Solo::new();
    let mut items = solo.world.listen();
    solo.emit("/first", vec![1; 600 << 10], Mode::Reliable)
        .await;
    let big = Bytes::from(vec![2; 3 << 20]);
    let read = waits_for(&solo, "/big", &big, &mut items).await;
    assert_eq!(read.path, n("/first"));
    let read = waits_for(&solo, "/after", &Bytes::from_static(b"y"), &mut items).await;
    assert_eq!(read.path, n("/big"));
}

/// Dropping the stream that has no room lets the emission go on.
#[tokio::test(start_paused = true)]
async fn dropping_a_full_stream_frees_the_emission() {
    let solo = Solo::new();
    let items = solo.world.listen();
    for _ in 0..8 {
        solo.emit("/m", eighth(), Mode::Reliable).await;
    }
    let (tx, path, bytes) = (solo.tx(Mode::Reliable).await, n("/m"), eighth());
    let mut held = Box::pin(tx.emit(&path, &bytes, Mode::Reliable, Instant::now()));
    assert!(held.as_mut().now_or_never().is_none());
    drop(items);
    held.await.unwrap();
}

struct Pinned(Vec<u8>, Arc<AtomicBool>);

impl AsRef<[u8]> for Pinned {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        self.1.store(true, Ordering::SeqCst);
    }
}

fn pinned(len: usize) -> (Bytes, impl Fn() -> bool) {
    let flag = Arc::new(AtomicBool::new(false));
    let bytes = Bytes::from_owner(Pinned(vec![9; len], Arc::clone(&flag)));
    (bytes, move || flag.load(Ordering::SeqCst))
}

/// What waits in a stream keeps no more than it is charged for: a small piece of a large buffer is
/// copied. What a dropped stream held is freed, though the sender remembers the stream.
#[tokio::test(start_paused = true)]
async fn what_waits_in_a_stream_keeps_no_large_buffer_and_goes_with_it() {
    let solo = Solo::new();
    let items = solo.world.listen();
    for mode in [Mode::Latest, Mode::Reliable] {
        let (big, freed) = pinned(4 << 20);
        solo.emit("/p", big.slice(100..116), mode).await;
        drop(big);
        assert!(freed(), "{mode:?}: 16 octets keep 4 MiB");
    }
    let (big, freed) = pinned(300 << 10);
    solo.emit("/q", big, Mode::Reliable).await;
    assert!(!freed());
    drop(items);
    assert!(freed());
}

/// A notice stands in its place: `Lagged` where the messages are missing, `Retracted` after what
/// was queued before it.
#[tokio::test(start_paused = true)]
async fn notices_are_told_in_their_place() {
    let solo = Solo::new();
    let mut items = solo.world.listen();
    let sink = Arc::clone(&solo.world.hub.rx.sink_set().lock()[0]);
    solo.emit("/w", &b"a"[..], Mode::Reliable).await;
    sink.lost(ChannelMode::Reliable, 3);
    solo.emit("/w", &b"b"[..], Mode::Reliable).await;
    sink.retract(ChannelMode::Reliable, &n("/dev"), 0, (1, 2), true);
    solo.emit("/w", &b"c"[..], Mode::Reliable).await;
    let want = [
        "/w=a@1",
        "lagged 3",
        "/w=b@2",
        "retracted 1-2",
        "lagged 2",
        "/w=c@3",
    ];
    assert_eq!(told(&mut items), want);
}

/// `Latest` replaces what the reader was not given yet.
#[tokio::test(start_paused = true)]
async fn latest_replaces_what_was_not_read() {
    let solo = Solo::new();
    let mut items = solo.world.listen();
    for w in ["1", "2", "3"] {
        solo.emit("/p", w, Mode::Latest).await;
    }
    solo.emit("/q", "x", Mode::Latest).await;
    assert_eq!(&next_message(&mut items).await.bytes[..], b"3");
    solo.emit("/q", "y", Mode::Latest).await;
    assert_eq!(told(&mut items), ["/q=y@5"]);
}

// ---- the reader's wake ---------------------------------------------------------------------------

#[derive(Default)]
struct Wakes(AtomicUsize);

impl futures::task::ArcWake for Wakes {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Wakes {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Read until nothing is left, which leaves the waker; how many there were.
fn read_all(items: &mut Items, wakes: &Arc<Wakes>) -> usize {
    let waker = futures::task::waker(Arc::clone(wakes));
    let mut cx = Context::from_waker(&waker);
    let mut read = 0;
    while let Poll::Ready(Some(next)) = items.poll_next_unpin(&mut cx) {
        next.expect("a message");
        read += 1;
    }
    read
}

/// The first message after a pause wakes a reader that waits, before `emit` returns; a reader that
/// is running is not woken. The same for a message that came over a link.
#[tokio::test(start_paused = true)]
async fn a_message_after_a_pause_wakes_the_reader_at_once() {
    let solo = Solo::new();
    for mode in MODES {
        let mut items = solo.world.listen();
        let wakes = Arc::new(Wakes::default());
        solo.emit("/q", &b"1"[..], mode).await;
        assert_eq!(wakes.count(), 0);
        assert_eq!(read_all(&mut items, &wakes), 1);
        for woken in 1..4 {
            tokio::time::sleep(WAKE_GAP * 2).await;
            solo.emit("/q", &b"1"[..], mode).await;
            assert_eq!(wakes.count(), woken, "{mode:?}");
            assert_eq!(read_all(&mut items, &wakes), 1);
        }
    }
    let mut fx = Fx::new(ChannelMode::Latest).await;
    let wakes = Arc::new(Wakes::default());
    assert_eq!(read_all(&mut fx.items, &wakes), 0);
    let class = ndn_transport::SideClass::Datagram;
    fx.take(&[&fx.ch.data(class, 1, &[named(1, &letter(b'a'), b"x")])])
        .await;
    assert_eq!((wakes.count(), read_all(&mut fx.items, &wakes)), (1, 1));
}

/// A flood wakes the reader far less often than it pushes, and its last message arrives with none
/// after it.
#[tokio::test(start_paused = true)]
async fn a_flood_wakes_the_reader_rarely_and_its_last_message_arrives() {
    const N: usize = 3_000;
    let solo = Solo::new();
    for mode in [Mode::Reliable, Mode::Latest] {
        let mut items = solo.world.listen();
        let wakes = Arc::new(Wakes::default());
        assert_eq!(read_all(&mut items, &wakes), 0);
        let (mut seen, mut woken) = (0, 0);
        for i in 0..N {
            solo.emit(&format!("/{i}"), i.to_string(), mode).await;
            if wakes.count() > woken {
                woken = wakes.count();
                seen += read_all(&mut items, &wakes);
            }
        }
        assert!(wakes.count() * 10 < N, "{} wakes", wakes.count());
        let before = wakes.count();
        after(10).await;
        assert!(wakes.count() > before, "the last wake never came");
        assert_eq!(seen + read_all(&mut items, &wakes), N);
    }
}

/// An emission that waits for room wakes the reader at once, whatever wake was put off.
#[tokio::test(start_paused = true)]
async fn an_emission_that_waits_for_room_wakes_the_reader_at_once() {
    let solo = Solo::new();
    let mut items = solo.world.listen();
    let wakes = Arc::new(Wakes::default());
    let chunk = Bytes::from(vec![7; 300 << 10]);
    assert_eq!(read_all(&mut items, &wakes), 0);
    solo.emit("/f", chunk.clone(), Mode::Reliable).await;
    assert_eq!(read_all(&mut items, &wakes), 1);
    for _ in 0..3 {
        solo.emit("/f", chunk.clone(), Mode::Reliable).await;
    }
    assert_eq!(wakes.count(), 1, "the three are put off");
    let (tx, path) = (solo.tx(Mode::Reliable).await, n("/f"));
    let mut held = Box::pin(tx.emit(&path, &chunk, Mode::Reliable, Instant::now()));
    assert!(held.as_mut().now_or_never().is_none());
    assert_eq!(wakes.count(), 2);
    assert_eq!(read_all(&mut items, &wakes), 3);
    held.await.unwrap();
}

fn runtime() -> tokio::runtime::Runtime {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_time().start_paused(true).build().unwrap()
}

/// A wake that was put off is never lost: a runtime that ends wakes the reader, a wake no task could
/// be made for leaves nothing armed, and a clock read before the last wake is no age below zero.
#[test]
fn a_wake_that_was_put_off_is_never_lost() {
    let waker = Arc::new(ReaderWaker::new());
    let wakes = Arc::new(Wakes::default());
    let w = futures::task::waker(Arc::clone(&wakes));
    let push = |at: u64| {
        waker.register(&w);
        waker.coalesce_at(at);
    };
    let first = runtime();
    first.block_on(async {
        push(2_000_000);
        // Read before the wake above, by another thread.
        push(1_990_000);
    });
    assert_eq!(wakes.count(), 1, "the second is put off");
    drop(first);
    assert_eq!(wakes.count(), 2, "its task was dropped and woke the reader");
    let pushed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| push(0)));
    assert!(pushed.is_err(), "there is no runtime for the task");
    let before = wakes.count();
    runtime().block_on(async {
        push(0);
        tokio::time::sleep(WAKE_GAP + Duration::from_millis(10)).await;
    });
    assert!(wakes.count() > before, "nothing stays armed");
}

// ---- the feed itself ----------------------------------------------------------------------------

fn reader(set: &Arc<SinkSet>) -> Arc<Sink> {
    let sink = Arc::new(Sink::new(policy(), Select::Prefix(Name::root())));
    set.add(Arc::clone(&sink));
    sink
}

fn reliable_feed(set: &Arc<SinkSet>) -> Local {
    let author = Author {
        by: n("/person"),
        device: n("/device"),
    };
    Local::new(Arc::clone(set), policy(), ChannelMode::Reliable, author)
}

/// A payload up to 16 KiB costs one allocation, its copy; a larger one is shared.
#[test]
fn the_feed_copies_a_small_payload_once_and_shares_a_large_one() {
    let set = Arc::new(SinkSet::default());
    let (sink, feed) = (reader(&set), reliable_feed(&set));
    let (sinks, path) = (feed.sinks(), n("/a"));
    feed.deliver(&sinks, 1, &path, &Bytes::from(vec![0; 8]), 0);
    sink.queued();
    for len in [1, 100, 16 << 10, (16 << 10) + 1, 64 << 10] {
        let shared = len > 16 << 10;
        let payload = Bytes::from(vec![5; len]);
        let ((), allocations) = count_allocations(|| feed.deliver(&sinks, 1, &path, &payload, 1));
        let got = sink.queued();
        let got = &got[0].as_ref().unwrap().bytes;
        assert_eq!(*got, payload);
        assert_eq!(got.as_ptr() == payload.as_ptr(), shared, "{len}");
        assert!(allocations <= 1 && (shared || allocations == 1), "{len}");
    }
}

/// Every reader is asked for room before any is given anything; one that is closed keeps nobody
/// waiting. A reader added or removed is seen by the next emission, and `release` lets go of all.
#[test]
fn the_feed_asks_every_reader_first_and_follows_the_set_of_readers() {
    let set = Arc::new(SinkSet::default());
    let feed = reliable_feed(&set);
    assert!(feed.sinks().is_empty());
    let (full, open) = (reader(&set), reader(&set));
    let (path, chunk) = (n("/a"), eighth());
    for seq in 0..8 {
        let sinks = feed.sinks();
        assert!(Local::blocked_by(&sinks, &path, chunk.len()).is_none());
        feed.deliver(&sinks, 1, &path, &chunk, seq);
        assert_eq!(open.queued().len(), 1);
    }
    assert_eq!(full.charged(), QUEUE_BYTES);
    let sinks = feed.sinks();
    let blocks = Local::blocked_by(&sinks, &path, 1).expect("it is full");
    assert!(Arc::ptr_eq(&blocks, &full));
    full.close();
    assert!(Local::blocked_by(&sinks, &path, 1).is_none());
    drop((sinks, blocks));

    set.remove(&full);
    let gone: Weak<Sink> = Arc::downgrade(&full);
    drop(full);
    assert_eq!(feed.sinks().len(), 1);
    assert!(gone.upgrade().is_none(), "the next emission let it go");
    let gone = Arc::downgrade(&open);
    set.remove(&open);
    drop(open);
    feed.release();
    assert!(gone.upgrade().is_none());
}

/// A reader that reads at any moment between the question for room and the message loses none and
/// gets none twice, and the queue keeps its bound.
#[test]
fn a_reader_that_reads_between_the_question_and_the_message_misses_nothing() {
    const N: u64 = 30_000;
    let set = Arc::new(SinkSet::default());
    let (sink, feed) = (reader(&set), reliable_feed(&set));
    let done = Arc::new(AtomicBool::new(false));
    let reads = std::thread::spawn({
        let (sink, done) = (Arc::clone(&sink), Arc::clone(&done));
        move || {
            let mut seqs = Vec::new();
            loop {
                let finished = done.load(Ordering::Acquire);
                let batch = sink.queued();
                if finished && batch.is_empty() {
                    return seqs;
                }
                seqs.extend(batch.iter().map(|m| m.as_ref().unwrap().seq));
                std::thread::yield_now();
            }
        }
    });
    let (path, payload) = (n("/a"), Bytes::from(vec![9; 40 << 10]));
    for seq in 0..N {
        while Local::blocked_by(&feed.sinks(), &path, payload.len()).is_some() {
            std::thread::yield_now();
        }
        feed.deliver(&feed.sinks(), 1, &path, &payload, seq);
        assert!(sink.charged() <= QUEUE_BYTES);
    }
    done.store(true, Ordering::Release);
    assert!(reads.join().unwrap().into_iter().eq(0..N));
}
