//! The sender's frame layer without a hub: a [`TxChannel`] over an in-memory [`Link`], its frames
//! opened with the channel's own key (docs/specs/channel.md, Batching, The name-id table, Modes).

use std::collections::{BTreeMap, HashMap};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt;
use ndn_packet::Name;
use ndn_refusal::NextStep;
use ndn_transport::{FramePool, PoolStats, SideClass, SideKind};
use tokio::sync::Notify;

use super::aead::{Aead, FrameCipher};
use super::alloc_probe::count_allocations;
use super::api::Mode;
use super::carrier::{Carrier, CarrierFuture, CarrierRefused, CarrierSlot};
use super::carrier_kit::{Link, LinkConfig};
use super::channels::{Channels, LiveState, Opening, SendKey};
use super::checkpoint::Record;
use super::control::Control;
use super::frag::{LargeBudget, VALUE_MAX};
use super::frame;
use super::key::ChannelKey;
use super::kit::policy;
use super::limits::{MESSAGE_DEFAULT, MESSAGE_MAX, STREAM_FRAME_MAX};
use super::local::{Author, Local, SinkSet};
use super::message::ReadMessage;
use super::queues::MIN_WEIGHT;
use super::table::name_octets;
use super::tx::{
    Attempt, BURST_GAP, KeySource, QUEUE_BYTES, Refused, SEQ_END, SEQ_HEADROOM, SINCE_REPLAY_EVERY,
    SenderCache, Stamp, Tx, TxChannel, TxStats,
};
use super::wire::ChannelMode;
use crate::rt::{Instant, Tasks};

/// A period no test lives to see: a checkpoint is cut by what is written, or asked for.
pub(crate) const NEVER: Duration = Duration::from_secs(3_600);

/// A channel of `mode` in a table of its own, judged at an epoch the test moves.
pub(crate) struct Keys {
    pub(crate) channels: Channels,
    pub(crate) epoch: Arc<AtomicU64>,
    pub(crate) task: Arc<Notify>,
    pub(crate) exhausted: AtomicBool,
    pub(crate) key: SendKey,
    mode: ChannelMode,
    local: Local,
}

impl Keys {
    pub(crate) fn new(mode: ChannelMode, sinks: Arc<SinkSet>) -> Arc<Keys> {
        let (channels, epoch, task) = (
            Channels::default(),
            Arc::new(AtomicU64::new(0)),
            Arc::default(),
        );
        let now = Instant::now();
        let moves = Arc::clone(&epoch);
        let opening = Opening {
            epoch: Arc::new(move || moves.load(Ordering::SeqCst)),
            task: Arc::clone(&task),
            judged: 0,
            until: now + Duration::from_secs(1 << 30),
            sender: "/alice/laptop/32=chan/i1".parse().unwrap(),
        };
        let key = channels.open(&policy(), mode, opening, now).unwrap();
        key.live.receivers.store(1, Ordering::SeqCst);
        let author = Author {
            by: "/alice".parse().unwrap(),
            device: "/alice/laptop".parse().unwrap(),
        };
        Arc::new(Keys {
            channels,
            epoch,
            task,
            exhausted: AtomicBool::new(false),
            key,
            mode,
            local: Local::new(sinks, policy(), mode, author),
        })
    }

    /// The channel was judged at the epoch now, and nobody lost a right.
    pub(crate) fn judged(&self) {
        let now = Instant::now();
        self.channels.judged(
            &policy(),
            self.epoch.load(Ordering::SeqCst),
            now + NEVER,
            now,
            |_| Some(now + NEVER),
        );
    }
}

impl KeySource for Keys {
    fn current(&self) -> Option<SendKey> {
        self.channels.current(&policy(), self.mode)
    }
    fn exhausted(&self) {
        self.exhausted.store(true, Ordering::SeqCst);
        self.channels.close(&policy(), self.mode);
    }
    fn local(&self) -> &Local {
        &self.local
    }
}

/// A sender over `carrier` that checkpoints every `period`.
pub(crate) fn sender(
    mode: ChannelMode,
    keys: &Arc<Keys>,
    carrier: Arc<dyn Carrier>,
    period: Duration,
    stats: &Arc<TxStats>,
    pool: FramePool,
) -> Arc<TxChannel> {
    let slot = Arc::new(CarrierSlot::default());
    slot.set(carrier);
    TxChannel::new(
        mode,
        &keys.key,
        period,
        keys.clone(),
        Tasks::new(),
        slot,
        Arc::clone(stats),
        pool,
        Arc::<LargeBudget>::default(),
    )
}

struct Rig {
    tx: Arc<TxChannel>,
    link: Arc<Link>,
    live: Arc<LiveState>,
    keys: Arc<Keys>,
    stats: Arc<TxStats>,
    pool: FramePool,
    dec: Decoder,
    t0: Instant,
}

/// Opens frames with the channel's key and remembers the names the frames bind.
struct Decoder {
    cipher: FrameCipher,
    names: HashMap<u64, Bytes>,
}

#[derive(Debug)]
enum Seen {
    Data {
        class: SideClass,
        count: u8,
        messages: Vec<ReadMessage>,
    },
    Control {
        seq: u64,
        control: Control,
    },
    Checkpoint {
        seq: u64,
        record: Record,
    },
}

impl Decoder {
    fn read(&mut self, frame: Bytes) -> Seen {
        let opened =
            frame::open(&self.cipher, frame, STREAM_FRAME_MAX).expect("a frame that opens");
        let header = *opened.header();
        match header.kind {
            SideKind::Data => {
                let messages: Vec<ReadMessage> = opened
                    .messages(MESSAGE_MAX)
                    .expect("data")
                    .collect::<Result<_, _>>()
                    .expect("messages that parse");
                for m in &messages {
                    if let Some(name) = &m.name {
                        self.names.insert(m.name_id, name.clone());
                    }
                }
                Seen::Data {
                    class: header.class,
                    count: header.count,
                    messages,
                }
            }
            SideKind::Control => {
                let control = Control::decode(opened.plaintext()).expect("a control record");
                match &control {
                    Control::Bind { id, name } => {
                        self.names.insert(*id, name.clone());
                    }
                    Control::Unbind { id } => {
                        self.names.remove(id);
                    }
                    _ => {}
                }
                Seen::Control {
                    seq: header.seq0,
                    control,
                }
            }
            SideKind::Checkpoint => Seen::Checkpoint {
                seq: header.seq0,
                record: Record::decode(opened.plaintext()).expect("a checkpoint record"),
            },
            other => panic!("a {other:?} frame"),
        }
    }

    fn all(&mut self, frames: Vec<Bytes>) -> Vec<Seen> {
        frames.into_iter().map(|f| self.read(f)).collect()
    }
}

fn rig(mode: ChannelMode, cfg: LinkConfig) -> Rig {
    rig_in(mode, cfg, FramePool::new(1 << 20), NEVER)
}

/// A rig whose sender builds its frames in `pool` (which the rig keeps, to read its counters).
fn rig_in(mode: ChannelMode, cfg: LinkConfig, pool: FramePool, period: Duration) -> Rig {
    let keys = Keys::new(mode, Arc::default());
    let link = Link::new(cfg);
    let stats = Arc::new(TxStats::default());
    let tx = sender(mode, &keys, link.clone(), period, &stats, pool.clone());
    Rig {
        tx,
        link,
        live: Arc::clone(&keys.key.live),
        stats,
        pool,
        dec: Decoder {
            cipher: FrameCipher::new(&keys.key.frame_key, Aead::preferred()),
            names: HashMap::new(),
        },
        keys,
        t0: Instant::now(),
    }
}

fn name(i: usize) -> Name {
    Name::root().append(format!("n{i}"))
}

fn at(rig: &Rig, secs: u64) -> Instant {
    rig.t0 + Duration::from_secs(secs)
}

/// Let the writer run until nothing waits. It may run on another thread, which a busy machine
/// starts late.
pub(crate) async fn settle(tx: &Arc<TxChannel>) {
    let began = std::time::Instant::now();
    while began.elapsed() < Duration::from_secs(20) {
        if tx.is_idle() {
            return;
        }
        tx.call_back();
        tokio::task::yield_now().await;
    }
    panic!("the channel did not go idle: {}", tx.lane_report());
}

async fn send(rig: &Rig, path: &Name, payload: &[u8], mode: Mode, now: Instant) {
    rig.tx
        .emit(path, &Bytes::copy_from_slice(payload), mode, now)
        .await
        .expect("the emission is taken");
}

/// Use each name four times, so the next message under it is bare and the binds are written.
async fn prebind(rig: &mut Rig, names: std::ops::Range<usize>) {
    for i in names {
        for k in 0..4 {
            send(rig, &name(i), b"", Mode::Latest, at(rig, k)).await;
            let _ = rig.link.take_datagrams();
        }
    }
    settle(&rig.tx).await;
    let _ = (rig.link.take_stream(), rig.link.take_datagrams());
}

fn error_of(r: Result<(), Refused>) -> ndn_refusal::Refused {
    match r {
        Err(Refused::Error(e)) => e,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// `refused` is "too large", and says what was how large and what the limit is.
fn assert_too_large(refused: &ndn_refusal::Refused, what: &str, size: usize, limit: usize) {
    let n = if what == "path" { 128 } else { 130 };
    assert_eq!(
        (refused.next(), refused.reason.n()),
        (NextStep::FixRequest, n)
    );
    assert!(refused.why.starts_with("too large"), "{}", refused.why);
    for word in [what, &size.to_string(), &limit.to_string()] {
        assert!(refused.why.contains(word), "{word}: {}", refused.why);
    }
}

fn datagrams(rig: &mut Rig) -> Vec<Seen> {
    let frames = rig.link.take_datagrams();
    rig.dec.all(frames)
}

fn stream(rig: &mut Rig) -> Vec<Seen> {
    let frames = rig.link.take_stream();
    rig.dec.all(frames)
}

fn data_counts(seen: &[Seen]) -> Vec<u8> {
    seen.iter()
        .filter_map(|s| match s {
            Seen::Data { count, .. } => Some(*count),
            _ => None,
        })
        .collect()
}

fn messages(seen: &[Seen]) -> Vec<&ReadMessage> {
    seen.iter()
        .flat_map(|s| match s {
            Seen::Data { messages, .. } => messages.iter().collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect()
}

fn controls(seen: &[Seen]) -> Vec<(u64, &Control)> {
    seen.iter()
        .filter_map(|s| match s {
            Seen::Control { seq, control } => Some((*seq, control)),
            _ => None,
        })
        .collect()
}

fn origins(seen: &[Seen]) -> Vec<u64> {
    messages(seen)
        .iter()
        .map(|m| m.origin.expect("a replay"))
        .collect()
}

fn roomy() -> LinkConfig {
    LinkConfig {
        datagram_capacity: 1_000_000,
        ..LinkConfig::default()
    }
}

// ---- batching ------------------------------------------------------------------------------

#[tokio::test]
async fn one_message_leaves_alone_when_idle_and_messages_pack_when_busy() {
    let mut rig = rig(ChannelMode::Latest, roomy());
    // Idle: every message leaves alone, as a frame of one, inline (the call returned with the
    // frame already on the link).
    for i in 0..10 {
        send(&rig, &name(i), b"hello", Mode::Latest, rig.t0).await;
        assert_eq!(rig.link.queued_datagrams(), 1, "left inline");
        assert_eq!(data_counts(&datagrams(&mut rig)), [1]);
    }
    settle(&rig.tx).await;
    let frames = rig.stats.datagram_frames.get() + rig.stats.stream_frames.get();
    assert_eq!(
        rig.tx.sent_frames() as u64,
        frames,
        "every frame is in the ring"
    );

    // Busy: 600 names that were used four times already (so their messages are bare, 4 octets
    // with an empty payload) wait while the carrier is full, and leave packed.
    prebind(&mut rig, 100..700).await;
    rig.link.set_full(true);
    for i in 0..600 {
        send(&rig, &name(100 + i), b"", Mode::Latest, at(&rig, 10)).await;
    }
    assert_eq!(rig.link.queued_datagrams(), 0, "nothing left");
    rig.link.set_full(false);
    let seen = datagrams(&mut rig);
    assert_eq!(
        data_counts(&seen),
        [255, 255, 90],
        "up to 255 messages a frame, in the order of the sequences"
    );
    assert!(rig.link.stats().by_count.contains_key(&255));
    // Busy with a payload: frames fill the carrier's room.
    prebind(&mut rig, 1000..1300).await;
    rig.link.set_full(true);
    for i in 0..300 {
        send(
            &rig,
            &name(1000 + i),
            &[0u8; 64],
            Mode::Latest,
            at(&rig, 20),
        )
        .await;
    }
    rig.link.set_full(false);
    let counts = data_counts(&datagrams(&mut rig));
    assert_eq!(counts.iter().map(|c| *c as usize).sum::<usize>(), 300);
    assert!(
        counts[..counts.len() - 1].iter().all(|c| *c > 1),
        "a busy writer packs: {counts:?}"
    );
}

/// An emitter that does not stop between two emissions (a loop) must not make a frame of one for
/// each: the first leaves at once, the second (it follows within `BURST_GAP`) leaves too and asks
/// the carrier to call back, and the rest wait for that call and leave together.
#[tokio::test]
async fn emissions_made_back_to_back_leave_in_one_frame_behind_the_first_two() {
    let mut rig = rig(ChannelMode::Latest, roomy());
    prebind(&mut rig, 0..14).await;
    for i in 0..14 {
        send(&rig, &name(i), &[7u8; 64], Mode::Latest, at(&rig, 10)).await;
    }
    assert_eq!(rig.link.queued_datagrams(), 2, "the other 12 wait");
    assert_eq!(rig.link.waiting_drains(), 1, "one call back is asked for");
    assert_eq!(data_counts(&datagrams(&mut rig)), [1, 1, 12]);
    assert_eq!(rig.link.waiting_drains(), 0);
    // And after the carrier called back, the next emission is a first again: inline.
    send(&rig, &name(0), &[7u8; 64], Mode::Latest, at(&rig, 11)).await;
    assert_eq!(data_counts(&datagrams(&mut rig)), [1]);
}

/// The path is hashed once by the name table, not once to find the id and again to use it.
#[tokio::test]
async fn an_emission_hashes_its_path_once() {
    let mut rig = rig(ChannelMode::Latest, roomy());
    prebind(&mut rig, 0..1).await;
    let before = rig.tx.table_lookups();
    for k in 0..10 {
        send(&rig, &name(0), &[7u8; 64], Mode::Latest, at(&rig, 10 + k)).await;
        settle(&rig.tx).await;
    }
    assert_eq!(rig.tx.table_lookups() - before, 10);
}

/// Which emissions may be stamped with the coarse clock (`TxChannel::stamps_coarsely`): only a
/// whole `Reliable` message. Every other use of the stamp reads a bound that a
/// tick would blur: the window's age, the datagram lane's 50 us
/// `BURST_GAP`, the checkpoint spacing of a run of fragments.
#[tokio::test]
async fn only_a_whole_reliable_message_is_stamped_with_the_coarse_clock() {
    for (mode, len, coarse) in [
        (ChannelMode::Reliable, 8, true),
        (ChannelMode::Reliable, MESSAGE_DEFAULT, true),
        (ChannelMode::Reliable, MESSAGE_DEFAULT + 1, false),
        (ChannelMode::Latest, 8, false),
        (ChannelMode::Window, 8, false),
    ] {
        let rig = rig(mode, LinkConfig::default());
        assert_eq!(rig.tx.stamps_coarsely(len), coarse, "{mode:?} {len}");
    }
}

/// A bind is stamped with the precise clock when the emission's stamp is coarse, so the window of
/// 200 ms in which every message names its path is measured from the true time of the bind. The
/// stamps here are a second behind (far more than `COARSE_LAG`): were the bind stamped with them, a
/// message 100 ms later would see a bind a second old.
#[tokio::test]
async fn a_bind_made_by_an_emission_with_a_coarse_stamp_is_stamped_with_the_precise_clock() {
    async fn send_with(rig: &Rig, path: &Name, stamp: Stamp) {
        let mut payload = Bytes::from_static(b"v");
        let done = rig.tx.attempt(path, &mut payload, Mode::Reliable, stamp);
        match done.unwrap() {
            Attempt::Done { kick, carrier } => rig.tx.run(kick, carrier.as_ref(), stamp.now),
            _ => panic!("the message is queued"),
        }
        settle(&rig.tx).await;
    }
    let mut rig = rig(ChannelMode::Reliable, LinkConfig::default());
    let path = name(3);
    let t = Instant::now();
    for _ in 0..3 {
        send_with(&rig, &path, Stamp::coarse(t - Duration::from_secs(1))).await;
    }
    let _ = stream(&mut rig);
    for (ms, named) in [(100, true), (300, false)] {
        send_with(&rig, &path, Stamp::precise(t + Duration::from_millis(ms))).await;
        let seen = stream(&mut rig);
        assert!(
            messages(&seen).iter().all(|m| m.name.is_some() == named),
            "{ms} ms after the bind"
        );
    }
}

/// The sender a handle keeps is read on a snapshot (no lock, so a call that keeps another
/// sender while it runs does not deadlock), by
/// mode, and it is stale as soon as the table gave another sender to any place.
#[tokio::test]
async fn the_sender_cache_gives_its_sender_until_the_table_replaces_one() {
    let first = rig(ChannelMode::Reliable, LinkConfig::default()).tx;
    let second = rig(ChannelMode::Reliable, LinkConfig::default()).tx;
    let (tx, cache) = (Tx::default(), SenderCache::default());
    let reliable = ChannelMode::Reliable;
    let given = |mode| cache.with(&tx, mode, Arc::clone);
    assert!(given(reliable).is_none(), "nothing kept");
    let before = tx.epoch();
    let held = tx.get_or_make(&policy(), reliable, 1, || Arc::clone(&first));
    cache.keep(before, reliable, &held);
    assert!(given(reliable).is_none(), "stale at birth, never wrong");
    cache.keep(tx.epoch(), reliable, &held);
    assert!(Arc::ptr_eq(&given(reliable).unwrap(), &first));
    assert!(given(ChannelMode::Latest).is_none(), "kept by mode");
    // A call keeps a sender while it runs on the one it holds.
    let seen = cache.with(&tx, reliable, |held| {
        cache.keep(tx.epoch(), reliable, held);
        held.id()
    });
    assert_eq!(seen, Some(first.id()));
    // The table gives the place another sender (another channel id): what was kept is not given.
    let replaced = tx.get_or_make(&policy(), reliable, 2, || Arc::clone(&second));
    assert!(Arc::ptr_eq(&replaced, &second));
    assert!(given(reliable).is_none());
}

#[tokio::test]
async fn latest_never_waits_and_keeps_one_message_a_name() {
    let mut rig = rig(ChannelMode::Latest, LinkConfig::default());
    rig.link.set_full(true);
    let path = name(1);
    for i in 0..10_000u32 {
        let payload = Bytes::from(i.to_string());
        let mut call = pin!(rig.tx.emit(&path, &payload, Mode::Latest, rig.t0));
        assert!(
            matches!(futures::poll!(call.as_mut()), Poll::Ready(Ok(()))),
            "a Latest emission is done at its first poll, whatever the carrier does ({i})"
        );
    }
    assert_eq!(rig.stats.replaced.get(), 9_999, "one slot per name");
    rig.link.set_full(false);
    settle(&rig.tx).await;
    let seen = datagrams(&mut rig);
    let sent = messages(&seen);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload, Bytes::from_static(b"9999"), "the newest");
}

#[tokio::test]
async fn reliable_waits_when_the_stream_is_full_and_goes_on_when_it_moves() {
    let mut rig = rig(
        ChannelMode::Reliable,
        LinkConfig {
            stream_window: 64 * 1024,
            ..LinkConfig::default()
        },
    );
    let big = |i: u8| Bytes::from(vec![i; 100 * 1024]);
    let path = name(1);
    // 10 messages of 100 KiB fit the queue of 1 MiB.
    for i in 0..10u8 {
        rig.tx
            .emit(&path, &big(i), Mode::Reliable, rig.t0)
            .await
            .unwrap();
    }
    let payload = big(10);
    let mut eleventh = Box::pin(rig.tx.emit(&path, &payload, Mode::Reliable, rig.t0));
    // The stream window is 64 KiB and holds the bind: the writer waits, so the sender does.
    for _ in 0..20 {
        assert!(futures::poll!(eleventh.as_mut()).is_pending(), "it waits");
        tokio::task::yield_now().await;
    }
    assert!(rig.link.queued_stream_bytes() < 64 * 1024);
    // The receiver reads the stream; the writer goes on; the sender is released.
    let mut got = Vec::new();
    let mut released = false;
    for _ in 0..200 {
        got.extend(rig.link.take_stream());
        tokio::task::yield_now().await;
        released = released || futures::poll!(eleventh.as_mut()).is_ready();
        if released && rig.tx.is_idle() {
            break;
        }
    }
    assert!(released, "it completed once the stream moved");
    settle(&rig.tx).await;
    got.extend(rig.link.take_stream());
    let seen = rig.dec.all(got);
    let all = messages(&seen);
    assert_eq!(all.len(), 11, "every message, none dropped");
    for (i, m) in all.iter().enumerate() {
        assert_eq!(m.payload[0], i as u8, "in order");
    }
    // Every sequence went out: the bind, the messages and the checkpoints cut among them.
    let mut seqs: Vec<u64> = all.iter().map(|m| m.seq).collect();
    seqs.extend(controls(&seen).iter().map(|(seq, _)| *seq));
    seqs.extend(seen.iter().filter_map(|s| match s {
        Seen::Checkpoint { seq, .. } => Some(*seq),
        _ => None,
    }));
    seqs.sort_unstable();
    assert_eq!(seqs, (1..rig.tx.next_seq()).collect::<Vec<_>>());
    assert_eq!(rig.stats.dropped.get(), 0);
}

#[tokio::test]
async fn an_oversize_latest_message_goes_on_the_stream_and_still_replaces_an_unsent_older_one() {
    let mut rig = rig(ChannelMode::Latest, LinkConfig::default());
    let big = vec![9u8; 3_000];
    let (a, b) = (name(1), name(2));
    // A small one waits (the carrier is full); an oversize one of its name replaces it.
    rig.link.set_full(true);
    send(&rig, &a, b"small", Mode::Latest, rig.t0).await;
    send(&rig, &b, b"other", Mode::Latest, rig.t0).await;
    send(&rig, &a, &big, Mode::Latest, rig.t0).await;
    rig.link.set_full(false);
    settle(&rig.tx).await;
    let dgrams = datagrams(&mut rig);
    let payloads: Vec<&[u8]> = messages(&dgrams).iter().map(|m| &m.payload[..]).collect();
    assert_eq!(payloads, [&b"other"[..]], "the small A never left");
    let streamed = stream(&mut rig);
    assert_eq!(messages(&streamed).len(), 1);
    assert_eq!(messages(&streamed)[0].payload.len(), 3_000);
    assert!(matches!(
        streamed.last(),
        Some(Seen::Data {
            class: SideClass::Stream,
            ..
        })
    ));
    // The other way: an oversize one that is not sent yet is replaced by a small one of its name,
    // which follows it on the stream, not ahead of it as a
    // datagram: a message that waits on the stream is not overtaken, so a checkpoint can cover what
    // follows it. The emissions are polled once each so the writer has not run.
    for payload in [&big[..], b"newer"] {
        rig.tx
            .emit(
                &a,
                &Bytes::copy_from_slice(payload),
                Mode::Latest,
                at(&rig, 1),
            )
            .now_or_never()
            .expect("a Latest emission never waits")
            .expect("the emission is taken");
    }
    settle(&rig.tx).await;
    assert!(messages(&datagrams(&mut rig)).is_empty());
    let streamed = stream(&mut rig);
    let payloads: Vec<&[u8]> = messages(&streamed).iter().map(|m| &m.payload[..]).collect();
    assert_eq!(payloads, [&b"newer"[..]]);
    assert!(rig.stats.replaced.get() >= 2);
    // With nothing waiting on the stream a small message is a datagram again.
    send(&rig, &a, b"later", Mode::Latest, at(&rig, 2)).await;
    settle(&rig.tx).await;
    assert_eq!(messages(&datagrams(&mut rig)).len(), 1);
    assert!(messages(&stream(&mut rig)).is_empty());
}

#[tokio::test]
async fn emissions_do_not_ask_the_carrier_for_the_paths_size_message_by_message() {
    let rig = rig(ChannelMode::Latest, LinkConfig::default());
    // The carrier is full: the emissions queue, so only emissions ask anything.
    rig.link.set_full(true);
    for i in 0..200 {
        send(&rig, &name(i), b"payload", Mode::Latest, at(&rig, 1)).await;
    }
    let reads = rig.link.stats().datagram_max_reads;
    assert!(reads <= 3, "read {reads} times for 200 emissions");
}

#[tokio::test]
async fn a_path_that_grew_takes_the_message_the_kept_size_refused_as_a_datagram() {
    let mut rig = rig(
        ChannelMode::Latest,
        LinkConfig {
            datagram_max: 400,
            ..LinkConfig::default()
        },
    );
    let big = vec![5u8; 800];
    send(&rig, &name(1), &big, Mode::Latest, at(&rig, 1)).await;
    settle(&rig.tx).await;
    assert_eq!(messages(&stream(&mut rig)).len(), 1);
    // The path grows with nothing refused: the next one asks again and is a datagram.
    rig.link.set_datagram_max(1_400);
    send(&rig, &name(1), &big, Mode::Latest, at(&rig, 2)).await;
    settle(&rig.tx).await;
    assert_eq!(messages(&datagrams(&mut rig)).len(), 1);
    assert!(messages(&stream(&mut rig)).is_empty());
}

#[tokio::test]
async fn a_frame_the_paths_size_fell_under_is_repacked_once_under_new_sequences_then_goes_on_the_stream()
 {
    let mut rig = rig(ChannelMode::Latest, LinkConfig::default());
    // Ten messages of about 100 octets wait, then the path shrinks to 600 under the first frame.
    prebind(&mut rig, 0..10).await;
    let used = rig.tx.next_seq();
    rig.link.set_full(true);
    for i in 0..10 {
        send(&rig, &name(i), &[i as u8; 100], Mode::Latest, at(&rig, 10)).await;
    }
    rig.link.shrink_on_next_send(600);
    rig.link.set_full(false);
    let seen = datagrams(&mut rig);
    let mut seqs: Vec<u64> = messages(&seen).iter().map(|m| m.seq).collect();
    assert_eq!(seqs.len(), 10, "nothing was lost");
    assert!(rig.stats.resized.get() >= 10);
    // The sequences of a frame that was handed over are not used again.
    assert!(seqs.iter().all(|s| *s >= used + 10), "re-packed: {seqs:?}");
    seqs.sort_unstable();
    seqs.dedup();
    assert_eq!(seqs.len(), 10);
    // Twice in a row: the messages go to the stream.
    let mut rig = self::rig(ChannelMode::Latest, LinkConfig::default());
    prebind(&mut rig, 0..5).await;
    rig.link.set_full(true);
    for i in 0..5 {
        send(&rig, &name(i), &[i as u8; 100], Mode::Latest, at(&rig, 10)).await;
    }
    rig.link.shrink_on_next_send(600);
    rig.link.shrink_on_next_send(400);
    rig.link.set_full(false);
    settle(&rig.tx).await;
    assert!(datagrams(&mut rig).is_empty(), "the frame fell twice");
    assert_eq!(messages(&stream(&mut rig)).len(), 5);
}

// ---- names ---------------------------------------------------------------------------------

#[tokio::test]
async fn a_datagram_that_overtakes_its_bind_carries_its_name() {
    let mut rig = rig(ChannelMode::Latest, LinkConfig::default());
    let path = name(7);
    // The first three messages under a new id are named, whenever they are sent; within 200 ms of
    // the bind every message is; after that they are bare.
    let mut sent = Vec::new();
    for ms in [0u64, 1_000, 2_000, 3_000, 3_100] {
        let now = rig.t0 + Duration::from_millis(ms);
        send(&rig, &path, b"v", Mode::Latest, now).await;
        sent.extend(datagrams(&mut rig));
    }
    let named: Vec<bool> = messages(&sent).iter().map(|m| m.name.is_some()).collect();
    assert_eq!(named, [true, true, true, false, false]);
    assert_eq!(
        messages(&sent)[0].name.as_deref(),
        Some(&name_octets(&path)[..])
    );
    settle(&rig.tx).await;
    let control = stream(&mut rig);
    let binds = controls(&control);
    assert_eq!(binds.len(), 1, "one bind, on the stream");
    assert!(matches!(binds[0].1, Control::Bind { id: 1, name } if *name == name_octets(&path)));
    // A burst within 200 ms of a bind is all named.
    for ms in [0u64, 10, 50, 150, 199] {
        let now = at(&rig, 10) + Duration::from_millis(ms);
        send(&rig, &name(8), b"v", Mode::Latest, now).await;
    }
    let burst = datagrams(&mut rig);
    assert!(messages(&burst).iter().all(|m| m.name.is_some()));
}

#[tokio::test]
async fn the_table_holds_4096_names_refuses_the_next_and_frees_the_idle_at_90_percent() {
    let mut rig = rig(
        ChannelMode::Latest,
        LinkConfig {
            stream_window: 64 << 20,
            ..roomy()
        },
    );
    for i in 0..4096 {
        let now = rig.t0 + Duration::from_micros(i as u64);
        send(&rig, &name(i), b"x", Mode::Latest, now).await;
    }
    assert_eq!(rig.tx.names(), 4096);
    let one = Bytes::from_static(b"x");
    let next = name(5000);
    let refused = error_of(rig.tx.emit(&next, &one, Mode::Latest, at(&rig, 1)).await);
    assert_too_large(&refused, "paths", 4097, 4096);
    assert_eq!(rig.tx.names(), 4096, "a refusal changes nothing");
    settle(&rig.tx).await;
    let _ = datagrams(&mut rig);
    assert_eq!(controls(&stream(&mut rig)).len(), 4096, "a bind each");
    // A minute and a second later nothing was used: the new name frees the idle ids first.
    send(&rig, &next, b"x", Mode::Latest, at(&rig, 61)).await;
    settle(&rig.tx).await;
    let after = stream(&mut rig);
    let ops = controls(&after);
    let unbinds = ops
        .iter()
        .filter(|(_, c)| matches!(c, Control::Unbind { .. }))
        .count();
    assert_eq!(unbinds, 4096, "every idle id was freed");
    assert!(matches!(ops.last().unwrap().1, Control::Bind { .. }));
    assert_eq!(rig.tx.names(), 1);
    assert_eq!(rig.stats.unbinds.get(), 4096);
}

// ---- modes ---------------------------------------------------------------------------------

/// A `Window` channel that sent `messages` messages of `size` octets under one name in a window of
/// `n`, its stream taking `stream_window` octets before it stalls, drained so far.
async fn window_rig(messages: usize, size: usize, n: u32, stream_window: usize) -> Rig {
    let rig = rig(
        ChannelMode::Window,
        LinkConfig {
            stream_window: 64 << 20,
            ..LinkConfig::default()
        },
    );
    for i in 0..messages {
        send(
            &rig,
            &name(1),
            &vec![i as u8; size],
            Mode::Window(n),
            rig.t0,
        )
        .await;
        settle(&rig.tx).await;
        let _ = rig.link.take_stream();
    }
    assert_eq!(rig.tx.queued_bytes(), 0, "the FIFO starts empty");
    rig.link.set_stream_window(stream_window);
    rig
}

#[tokio::test]
async fn window_keeps_at_most_its_limits_and_replays_them_to_a_joiner() {
    // Messages: a window of 256 keeps 256 of 300.
    let mut rig = window_rig(300, 4, 256, 1 << 20).await;
    let terms = rig.tx.welcome(true, false, None, rig.t0).unwrap();
    assert_eq!(terms.window.unwrap().messages, 256);
    assert_eq!(terms.ckpt_key, rig.keys.key.ckpt.public());
    settle(&rig.tx).await;
    let seen = stream(&mut rig);
    assert_eq!(
        origins(&seen),
        (46..=301).collect::<Vec<u64>>(),
        "the last 256, by the sequences they were first sent with"
    );
    assert!(messages(&seen).iter().all(|m| m.name.is_some()));
    let ops = controls(&seen);
    assert!(matches!(ops[0].1, Control::Hello { .. }), "HELLO is first");
    assert!(messages(&seen)[0].seq > ops[0].0);
    // `since` names the start: a re-ask by a receiver that is not new gets only the replay.
    rig.tx.welcome(false, false, Some(300), rig.t0).unwrap();
    settle(&rig.tx).await;
    let seen = stream(&mut rig);
    assert!(controls(&seen).is_empty(), "no HELLO for a known receiver");
    assert_eq!(origins(&seen), [300, 301]);
    // Age: eleven seconds later none is left.
    rig.tx.welcome(true, false, None, at(&rig, 11)).unwrap();
    settle(&rig.tx).await;
    assert!(messages(&stream(&mut rig)).is_empty());
    // Octets: 1 MiB, however many messages are asked for.
    let mut rig = window_rig(12, 100 * 1024, 4_096, 64 << 20).await;
    rig.tx.welcome(true, false, None, rig.t0).unwrap();
    settle(&rig.tx).await;
    assert_eq!(messages(&stream(&mut rig)).len(), 10);
    // A window over its maximum is the maximum, one of none is one message.
    for (n, messages) in [(1 << 30, 4_096), (0, 1)] {
        send(&rig, &name(1), b"x", Mode::Window(n), at(&rig, 12)).await;
        let window = rig.tx.welcome(false, false, None, at(&rig, 12)).unwrap();
        let window = window.window.unwrap();
        assert_eq!(
            (window.messages, window.bytes, window.ms),
            (messages, 1 << 20, 10_000)
        );
    }
}

/// A receiver that asks again and again with `ASK_SINCE` must not grow the sender's FIFO past
/// `queue_bytes`, whatever the pace of its asks and however long the stream is stalled.
#[tokio::test]
async fn repeated_since_asks_do_not_grow_the_fifo_past_queue_bytes() {
    let rig = window_rig(256, 4_000, 256, 16 * 1024).await;
    rig.tx.welcome(true, false, None, rig.t0).unwrap();
    for ms in 1..=100u64 {
        let now = rig.t0 + Duration::from_millis(80 * ms);
        rig.tx.welcome(false, false, Some(0), now).unwrap();
        tokio::task::yield_now().await;
    }
    assert!(rig.tx.queued_bytes() <= QUEUE_BYTES);
    assert!(rig.stats.replay_refused.get() > 0, "and they are counted");
}

/// At most one `since` replay a second per channel: the second ask within the second is given
/// the session and no replay, counted, and the next second's is replayed again.
#[tokio::test]
async fn a_since_replay_is_given_once_a_second_per_channel() {
    let mut rig = window_rig(20, 10, 256, 1 << 20).await;
    let t = rig.t0 + Duration::from_secs(5);
    for (after, fresh, replayed) in [
        (Duration::ZERO, false, 20),
        (SINCE_REPLAY_EVERY / 2, false, 0),
        (SINCE_REPLAY_EVERY, false, 20),
        // One that was not a receiver before is given its replay whenever it comes.
        (SINCE_REPLAY_EVERY, true, 20),
    ] {
        let since = (!fresh).then_some(0);
        rig.tx.welcome(fresh, false, since, t + after).unwrap();
        settle(&rig.tx).await;
        assert_eq!(messages(&stream(&mut rig)).len(), replayed, "{after:?}");
    }
    assert_eq!(rig.stats.replay_refused.get(), 1);
}

fn hellos(seen: &[Seen]) -> usize {
    controls(seen)
        .iter()
        .filter(|(_, c)| matches!(c, Control::Hello { .. }))
        .count()
}

/// `ASK_NEW` from a device the sender lists is a claim ("I let the channel go"): the sender
/// cannot check it, and its welcome goes to every receiver on the route. In a burst of eight, one
/// is welcomed (one `HELLO`, one replay of the window, one arming of the stream's gate) and the
/// others are refused with the time to wait, queue nothing and arm nothing.
#[tokio::test]
async fn a_burst_of_claims_is_welcomed_once_a_second_and_arms_the_gate_once() {
    let mut rig = window_rig(20, 10, 256, 1 << 20).await;
    rig.tx.welcome(true, false, None, rig.t0).unwrap();
    settle(&rig.tx).await;
    let _ = stream(&mut rig);
    let armed = rig.link.stats().receivers_added;
    let t = at(&rig, 5);
    let mut told = Vec::new();
    for k in 0..8u64 {
        let now = t + Duration::from_millis(k * 10);
        told.extend(rig.tx.welcome(false, true, None, now).err());
        settle(&rig.tx).await;
    }
    let seen = stream(&mut rig);
    assert_eq!((hellos(&seen), messages(&seen).len()), (1, 20));
    assert_eq!(told.len(), 7, "the other seven are refused");
    for refused in &told {
        assert!(refused.soon && (1..=1_000).contains(&refused.retry_ms));
    }
    assert_eq!(rig.stats.replay_refused.get(), 7);
    assert_eq!(rig.link.stats().receivers_added - armed, 1);
    // A second after the one that was welcomed the next claim is; a device that was never a
    // receiver is welcomed whenever it comes.
    for (fresh, claim) in [(false, true), (true, false)] {
        rig.tx
            .welcome(fresh, claim, None, t + SINCE_REPLAY_EVERY)
            .expect("a second on");
        settle(&rig.tx).await;
        let seen = stream(&mut rig);
        assert_eq!((hellos(&seen), messages(&seen).len()), (1, 20));
    }
}

/// Claims against a stalled stream: the FIFO holds the welcome of the first receiver, so a claim
/// that would not fit under `queue_bytes` is refused (with a second to wait), however many come.
#[tokio::test]
async fn claims_do_not_grow_the_fifo_past_queue_bytes() {
    let rig = window_rig(256, 4_000, 256, 16 * 1024).await;
    rig.tx.welcome(true, false, None, rig.t0).unwrap();
    let armed = rig.link.stats().receivers_added;
    for second in 1..=4u64 {
        let refused = rig
            .tx
            .welcome(false, true, None, at(&rig, 2 * second))
            .expect_err("the queue has no room for the replay");
        assert!(!refused.soon, "{refused:?}");
        tokio::task::yield_now().await;
    }
    assert!(rig.tx.queued_bytes() <= QUEUE_BYTES);
    assert_eq!(rig.stats.replay_refused.get(), 4);
    assert_eq!(rig.link.stats().receivers_added, armed);
}

/// A window whose payload is exactly 1 MiB is replayed when the FIFO is empty (what each message
/// weighs beside its payload does not count), and so is a window of one message.
#[tokio::test]
async fn a_full_window_is_replayed_to_a_since_ask_of_an_empty_fifo() {
    for (messages, size) in [(256, 4_096), (1, 1 << 20)] {
        let rig = window_rig(messages, size, 256, 64 << 20).await;
        rig.tx.welcome(false, false, Some(0), at(&rig, 2)).unwrap();
        assert_eq!(rig.stats.replay_refused.get(), 0, "{messages} of {size}");
        assert_eq!(rig.stats.replayed.get(), messages as u64);
    }
}

/// How many messages of `size` octets a `Reliable` sender queues before an emission would wait,
/// asked up to `limit`. The stream takes one frame and no more, and the emissions are polled once
/// each so the writer does not run.
fn messages_queued(size: usize, limit: usize) -> usize {
    let rig = rig(
        ChannelMode::Reliable,
        LinkConfig {
            stream_window: 1,
            ..LinkConfig::default()
        },
    );
    let payload = Bytes::from(vec![7u8; size]);
    (0..limit)
        .take_while(|_| {
            rig.tx
                .emit(&name(1), &payload, Mode::Reliable, rig.t0)
                .now_or_never()
                .map(|done| done.expect("the emission is taken"))
                .is_some()
        })
        .count()
}

/// The FIFO weighs a message at least `MIN_WEIGHT`, so a queue of empty or one-octet messages is
/// bounded in number; the bound does not touch an ordinary small one: messages of 8 octets fill the
/// megabyte before the producer waits.
#[tokio::test]
async fn a_queue_of_tiny_messages_is_bounded_in_number_and_one_of_eight_octets_by_its_bytes() {
    let most = QUEUE_BYTES / MIN_WEIGHT;
    for size in [0usize, 1] {
        assert!(messages_queued(size, 2 * most) <= most, "{size} octets");
    }
    assert_eq!(messages_queued(8, QUEUE_BYTES / 8 + 1), QUEUE_BYTES / 8);
}

#[tokio::test]
async fn a_sender_with_no_receiver_sends_nothing_and_keeps_what_a_joiner_needs() {
    let mut win = rig(ChannelMode::Window, LinkConfig::default());
    win.live.receivers.store(0, Ordering::SeqCst);
    for i in 0..3u8 {
        send(&win, &name(1), &[i], Mode::Window(256), win.t0).await;
    }
    assert!(win.link.take_stream().is_empty());
    assert_eq!(win.tx.sent_frames(), 0);
    assert_eq!(win.stats.unrouted.get(), 3);
    // A receiver joins: the window is replayed.
    win.live.receivers.store(1, Ordering::SeqCst);
    win.tx.welcome(true, false, None, win.t0).unwrap();
    settle(&win.tx).await;
    let seen = stream(&mut win);
    let payloads: Vec<u8> = messages(&seen).iter().map(|m| m.payload[0]).collect();
    assert_eq!(payloads, [0, 1, 2]);

    let mut lat = rig(ChannelMode::Latest, LinkConfig::default());
    lat.live.receivers.store(0, Ordering::SeqCst);
    send(&lat, &name(1), b"x", Mode::Latest, lat.t0).await;
    assert_eq!(lat.tx.next_seq(), 1, "nothing took a sequence");
    assert!(datagrams(&mut lat).is_empty() && lat.link.take_stream().is_empty());
}

#[tokio::test]
async fn the_last_sequence_ends_the_channel_cleanly() {
    let mut rig = rig(ChannelMode::Latest, LinkConfig::default());
    rig.tx.set_next_seq(SEQ_END - SEQ_HEADROOM - 8);
    let one = Bytes::from_static(b"x");
    let mut taken = 0;
    let last = loop {
        match rig.tx.emit(&name(1), &one, Mode::Latest, rig.t0).await {
            Ok(()) => taken += 1,
            Err(refused) => break refused,
        }
        assert!(taken < 10);
    };
    assert!(matches!(last, Refused::Gone), "the caller makes another");
    assert!(taken >= 2, "it sent up to its limit: {taken}");
    assert!(rig.keys.exhausted.load(Ordering::SeqCst));
    // The channel said so on the stream: after what it bound, one END, in the sequences kept
    // for it.
    settle(&rig.tx).await;
    let seen = stream(&mut rig);
    let ops = controls(&seen);
    let ends: Vec<u64> = ops
        .iter()
        .filter_map(|(seq, c)| matches!(c, Control::End).then_some(*seq))
        .collect();
    assert_eq!(ends.len(), 1, "exactly one END: {seen:?}");
    assert!(ends[0] < SEQ_END);
    assert!(matches!(ops.last(), Some((_, Control::End))));
}

/// The `END` of a channel is sealed under the key in force when it ended, whatever key the sender
/// had last refreshed to. It is sent once, a checkpoint that lists it follows, and what checkpoints
/// were signed with is gone.
#[tokio::test]
async fn the_end_is_sealed_under_the_key_given_and_a_checkpoint_follows_it() {
    let rig = rig(ChannelMode::Reliable, LinkConfig::default());
    let newer = ChannelKey::random().frame_key(rig.keys.key.id, 1);
    let key = SendKey {
        key_epoch: 1,
        frame_key: newer.clone(),
        ..rig.keys.key.clone()
    };
    rig.tx.end(&key, false);
    settle(&rig.tx).await;
    let frames = rig.link.take_stream();
    let mut dec = Decoder {
        cipher: FrameCipher::new(&newer, Aead::preferred()),
        names: HashMap::new(),
    };
    let seen = dec.all(frames);
    let [
        Seen::Control {
            seq,
            control: Control::End,
        },
        Seen::Checkpoint { record, .. },
    ] = &seen[..]
    else {
        panic!("{seen:?}");
    };
    assert_eq!(record.entries.last().map(|(s, _)| *s), Some(*seq));
    assert!(!rig.tx.holds_checkpoint_key());
    rig.tx.end(&key, false);
    settle(&rig.tx).await;
    assert!(rig.link.take_stream().is_empty(), "END is sent once");
    let again = rig
        .tx
        .emit(&name(1), &Bytes::new(), Mode::Reliable, rig.t0)
        .await;
    assert!(matches!(again, Err(Refused::Gone)));
}

/// Nobody to tell, or a key of another channel: no `END` goes, and the
/// channel is over all the same.
#[tokio::test]
async fn no_end_is_sent_with_no_receiver_or_a_foreign_key() {
    let quiet = rig(ChannelMode::Latest, LinkConfig::default());
    quiet.live.receivers.store(0, Ordering::SeqCst);
    quiet.tx.end(&quiet.keys.key, false);
    let foreign = rig(ChannelMode::Latest, LinkConfig::default());
    let other = SendKey {
        id: foreign.keys.key.id.wrapping_add(1),
        ..foreign.keys.key.clone()
    };
    foreign.tx.end(&other, false);
    for r in [&quiet, &foreign] {
        settle(&r.tx).await;
        assert!(r.link.take_stream().is_empty());
        assert!(!r.tx.holds_checkpoint_key());
        let refused = r.tx.emit(&name(1), &Bytes::new(), Mode::Latest, r.t0).await;
        assert!(matches!(refused, Err(Refused::Gone)));
    }
}

// ---- the judgement ---------------------------------------------------------------------------

/// A channel whose collection moved seals no message until it was judged again: what is queued in
/// either lane stays queued, an emission waits, and the task was told. Judged, everything goes, in
/// order and none twice.
#[tokio::test]
async fn nothing_is_sealed_between_a_change_and_its_judgement() {
    for mode in [Mode::Latest, Mode::Reliable] {
        let mut rig = rig(mode.channel(), LinkConfig::default());
        rig.link.set_full(true);
        send(&rig, &name(1), b"one", mode, rig.t0).await;
        rig.keys.epoch.fetch_add(1, Ordering::SeqCst);
        rig.link.set_full(false);
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        let two = Bytes::from_static(b"two");
        let path = name(2);
        let (tx, now) = (Arc::clone(&rig.tx), rig.t0);
        let mut second = Box::pin(tx.emit(&path, &two, mode, now));
        assert!(futures::poll!(second.as_mut()).is_pending(), "{mode:?}");
        assert!(datagrams(&mut rig).is_empty() && stream(&mut rig).is_empty());
        let told = rig.keys.task.notified().now_or_never();
        assert!(told.is_some(), "the task is told");
        rig.keys.judged();
        rig.tx.resume();
        second.await.unwrap();
        settle(&rig.tx).await;
        let mut seen = datagrams(&mut rig);
        seen.extend(stream(&mut rig));
        let payloads: Vec<&[u8]> = messages(&seen).iter().map(|m| &m.payload[..]).collect();
        assert_eq!(payloads, [&b"one"[..], b"two"], "{mode:?}");
    }
}

// ---- the invariant ---------------------------------------------------------------------------

/// Every message that was emitted is sent, replaced by a newer one of its name, or counted
/// dropped; the newest of each name always arrives; an older one never follows a newer. The
/// collection moves and is judged again all the while.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_pending_is_always_eventually_written_or_counted_dropped() {
    let mut rig = rig(
        ChannelMode::Latest,
        LinkConfig {
            datagram_capacity: 8,
            stream_window: 64 << 20,
            ..LinkConfig::default()
        },
    );
    let handle = tokio::runtime::Handle::current();
    let (tx, link, keys, t0) = (&rig.tx, &rig.link, &rig.keys, rig.t0);
    let done = AtomicBool::new(false);
    let emitted = AtomicU64::new(0);
    let finals = parking_lot::Mutex::new(BTreeMap::new());
    let received = parking_lot::Mutex::new(Vec::new());
    let step = |rng: &mut u64| {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        *rng
    };
    std::thread::scope(|scope| {
        for thread in 0..4usize {
            let (enter, emitted, finals) = (handle.clone(), &emitted, &finals);
            scope.spawn(move || {
                let _enter = enter.enter();
                let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ (thread as u64 + 1);
                for n in 0..5_000u64 {
                    // Each thread has its own names, so the newest of each is known.
                    let slot = thread * 10 + (step(&mut rng) % 6) as usize;
                    let payload = Bytes::copy_from_slice(&n.to_be_bytes());
                    let path = name(slot);
                    futures::executor::block_on(tx.emit(&path, &payload, Mode::Latest, t0))
                        .expect("taken");
                    emitted.fetch_add(1, Ordering::SeqCst);
                    finals.lock().insert(slot, n);
                }
            });
        }
        let (enter, done2, received) = (handle.clone(), &done, &received);
        scope.spawn(move || {
            let _enter = enter.enter();
            let mut rng = 0xD1B5_4A32_D192_ED03u64;
            while !done2.load(Ordering::SeqCst) {
                let n = step(&mut rng);
                link.set_full(n.is_multiple_of(3));
                if n.is_multiple_of(5) {
                    received.lock().extend(link.take_datagrams());
                }
                if n.is_multiple_of(7) {
                    keys.epoch.fetch_add(1, Ordering::SeqCst);
                    keys.judged();
                    tx.resume();
                }
                std::thread::yield_now();
            }
        });
        while emitted.load(Ordering::SeqCst) < 20_000 {
            std::thread::yield_now();
        }
        done.store(true, Ordering::SeqCst);
    });
    link.set_full(false);
    for _ in 0..2 {
        received.lock().extend(link.take_datagrams());
    }
    settle(tx).await;
    received.lock().extend(link.take_datagrams());
    assert_eq!(link.waiting_drains(), 0, "no drain left registered");
    // Account for every message.
    let seen = rig.dec.all(received.into_inner());
    let (replaced, dropped) = (rig.stats.replaced.get(), rig.stats.dropped.get());
    assert_eq!(messages(&seen).len() as u64 + replaced + dropped, 20_000);
    // The newest message of every name arrived, and per name the sequences only rise.
    let mut newest: HashMap<u64, (u64, Bytes)> = HashMap::new();
    for m in messages(&seen) {
        if let Some((seq, _)) = newest.get(&m.name_id) {
            assert!(m.seq > *seq, "an older message followed a newer one");
        }
        newest.insert(m.name_id, (m.seq, m.payload.clone()));
    }
    for (slot, last) in finals.lock().iter() {
        let octets = name_octets(&name(*slot));
        let (id, _) = rig.dec.names.iter().find(|(_, n)| **n == octets).unwrap();
        assert_eq!(newest[id].1, Bytes::copy_from_slice(&last.to_be_bytes()));
    }
}

// ---- cost ----------------------------------------------------------------------------------

/// A carrier that takes a datagram and forgets it, so the test counts only what the sender
/// allocates.
#[derive(Default)]
struct Void {
    full: AtomicBool,
    ready: parking_lot::Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl Void {
    /// The carrier is ready: call the drains it was given.
    fn fire(&self) {
        // Those waiting now: a drain that asks again (the carrier is full again) waits for the
        // next call, and the lock is not held while a drain runs.
        let waiting = self.ready.lock().len();
        for _ in 0..waiting {
            let next = self.ready.lock().pop();
            let Some(drain) = next else { break };
            drain();
        }
    }
}

impl Carrier for Void {
    fn datagram_max(&self) -> usize {
        1_400
    }
    fn stream_frame_max(&self) -> usize {
        super::limits::STREAM_FRAME_DEFAULT
    }
    fn try_send_datagram(&self, _frame: Bytes) -> Result<(), CarrierRefused> {
        if self.full.load(Ordering::SeqCst) {
            Err(CarrierRefused::Full)
        } else {
            Ok(())
        }
    }
    fn send_stream(&self, _frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>> {
        Box::pin(async { Ok(()) })
    }
    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>) {
        self.ready.lock().push(drain);
    }
}

fn poll_once<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the emission waited"),
    }
}

/// An idle 64-octet message allocates exactly its frame (its buffer, and the shared header `Bytes`
/// that freezing it adds); one that is queued allocates nothing; 14 queued ones leave in one frame.
#[tokio::test]
async fn the_64_byte_latest_path_allocates_nothing_per_message_beyond_the_frame() {
    let keys = Keys::new(ChannelMode::Latest, Arc::default());
    let void = Arc::new(Void::default());
    let stats = Arc::new(TxStats::default());
    let pool = FramePool::new(1 << 20);
    let tx = sender(
        ChannelMode::Latest,
        &keys,
        void.clone(),
        NEVER,
        &stats,
        pool,
    );
    let t0 = Instant::now();
    let (path, payload) = (name(1), Bytes::from(vec![7u8; 64]));
    let emit = |path: &Name, secs: u64| {
        poll_once(tx.emit(path, &payload, Mode::Latest, t0 + Duration::from_secs(secs))).unwrap();
    };
    // Warm up: the name is bound, the slots and queues have their room, the bind is written.
    for i in 0..20 {
        emit(&path, i);
        void.fire();
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let (_, one) = count_allocations(|| emit(&path, 100));
    assert_eq!(one, 2, "an idle message allocates exactly its frame");
    void.fire();
    // A busy writer: 14 distinct names wait while the carrier is full, then leave in one frame.
    let names: Vec<Name> = (10..24).map(name).collect();
    for n in &names {
        for i in 0..4 {
            emit(n, 200 + i);
        }
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    // A first busy spell gives the queue its room (the queue grows once, like the slots did).
    void.full.store(true, Ordering::SeqCst);
    for n in &names {
        emit(n, 250);
    }
    void.full.store(false, Ordering::SeqCst);
    void.fire();
    void.full.store(true, Ordering::SeqCst);
    // The first call hits Full once (it is the writer and gives up); the rest only queue.
    emit(&names[0], 300);
    let (_, queued) = count_allocations(|| {
        for n in &names {
            emit(n, 300);
        }
    });
    assert_eq!(queued, 0, "queueing 14 messages allocates nothing");
    void.full.store(false, Ordering::SeqCst);
    let (_, drained) = count_allocations(|| void.fire());
    assert_eq!(drained, 2, "14 messages in one frame");
}

/// A message of 64 MiB and a path of 255 octets are taken, one octet more of either is too large;
/// what is refused changes nothing and stays the caller's.
#[tokio::test]
async fn a_message_over_64_mib_or_a_path_over_255_octets_is_refused_before_anything_changes() {
    let rig = rig(ChannelMode::Reliable, LinkConfig::default());
    let path_of = |octets: usize| {
        // Two components, each with an octet of type and one of length.
        Name::root().append("x").append(vec![b'x'; octets - 5])
    };
    assert_eq!(name_octets(&path_of(255)).len(), 255);
    let largest = Bytes::from(vec![7u8; VALUE_MAX + 1]);
    for mode in [Mode::Latest, Mode::Reliable, Mode::Window(1)] {
        let mut over = largest.clone();
        let refused = rig.tx.emit_taking(&name(1), &mut over, mode, rig.t0).await;
        assert_too_large(&error_of(refused), "message", VALUE_MAX + 1, VALUE_MAX);
        assert_eq!(over.len(), VALUE_MAX + 1, "a refusal leaves the payload");
        let long = path_of(256);
        let refused = rig.tx.emit(&long, &Bytes::new(), mode, rig.t0).await;
        assert_too_large(&error_of(refused), "path", 256, 255);
    }
    assert_eq!((rig.tx.next_seq(), rig.tx.names()), (1, 0));
    let mut most = largest.slice(1..);
    rig.tx
        .emit_taking(&path_of(255), &mut most, Mode::Reliable, rig.t0)
        .await
        .expect("both at their limits");
    assert!(most.is_empty(), "what is queued is taken");
}

/// A stream that takes less than the channel's default frame: the writer packs to what the
/// carrier says it takes.
#[tokio::test]
async fn a_stream_frame_is_never_built_over_what_the_carrier_takes() {
    const NAMES: usize = 256;
    const TAKES: usize = 1 << 19;
    let mut rig = rig(
        ChannelMode::Latest,
        LinkConfig {
            datagram_max: 1_414,
            stream_window: 300_000,
            stream_frame_max: TAKES,
            ..LinkConfig::default()
        },
    );
    prebind(&mut rig, 0..NAMES).await;
    let big = Bytes::from(vec![0xA5u8; 8_192]);
    let mut delivered = 0usize;
    for _ in 0..40 {
        for i in 0..NAMES {
            rig.tx
                .emit(&name(i), &big, Mode::Latest, at(&rig, 10))
                .await
                .expect("the emission is taken");
        }
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        for frame in rig.link.take_stream() {
            assert!(frame.len() <= TAKES, "a frame of {} octets", frame.len());
            delivered += messages(&[rig.dec.read(frame)]).len();
        }
    }
    // A frame takes 63 of them, and some passes write a checkpoint instead.
    assert!(delivered >= 40 * 40, "the stream wrote {delivered}");
    assert_eq!(rig.stats.lost_closed.get(), 0, "nothing was refused");
}

/// Frames built from a flood of 8 KiB messages (the `big` lane): the pool's counters after
/// 200 passes in which every frame is read and dropped, and the messages read.
async fn flood_the_big_lane(pool_budget: usize) -> (PoolStats, usize) {
    const NAMES: usize = 256;
    let mut rig = rig_in(
        ChannelMode::Latest,
        LinkConfig {
            datagram_max: 1_414,
            stream_window: 300_000,
            stream_frame_max: 128 * 1024,
            ..LinkConfig::default()
        },
        FramePool::new(pool_budget),
        NEVER,
    );
    prebind(&mut rig, 0..NAMES).await;
    let big = Bytes::from(vec![0xA5u8; 8_192]);
    let mut delivered = 0usize;
    for pass in 0..700 {
        if pass < 200 {
            for i in 0..NAMES {
                rig.tx
                    .emit(&name(i), &big, Mode::Latest, at(&rig, 10))
                    .await
                    .expect("the emission is taken");
            }
        } else if rig.tx.is_idle() {
            break;
        } else {
            rig.tx.call_back();
        }
        tokio::task::yield_now().await;
        for frame in rig.link.take_stream() {
            delivered += messages(&[rig.dec.read(frame)]).len();
        }
    }
    assert!(rig.tx.is_idle(), "{} waiting", rig.tx.pending());
    (rig.pool.stats(), delivered)
}

/// A stream frame is built in a buffer of the pool and the buffer comes back when the
/// frame is dropped: in steady state the sender takes few new large buffers, however many frames
/// it builds. With a pool that keeps nothing, every frame is a new buffer.
#[tokio::test]
async fn the_big_lane_builds_its_frames_in_buffers_the_pool_gives_back() {
    let (pooled, delivered) = flood_the_big_lane(8 << 20).await;
    assert!(delivered >= 1_000, "{delivered} messages: {pooled:?}");
    assert!(pooled.taken >= 200, "{pooled:?}");
    let fresh = pooled.taken - pooled.reused;
    assert!(fresh * 4 <= pooled.taken, "{fresh} were new: {pooled:?}");
    let (control, _) = flood_the_big_lane(0).await;
    assert_eq!(control.reused, 0);
}

/// A message over one frame is cut into fragments to fit what the stream takes; where the stream
/// takes too little for a fragment to be worth a frame, it is refused at `emit`, saying what the
/// stream takes; no sequence is taken.
#[tokio::test]
async fn a_message_that_fits_no_frame_the_stream_takes_is_refused_before_anything_changes() {
    let rig = rig(
        ChannelMode::Latest,
        LinkConfig {
            stream_frame_max: 4_000,
            ..LinkConfig::default()
        },
    );
    let payload = Bytes::from(vec![0u8; 100_000]);
    let refused = rig.tx.emit(&name(1), &payload, Mode::Latest, rig.t0).await;
    assert_too_large(&error_of(refused), "stream", 100_000, 4_000);
    assert_eq!(rig.tx.next_seq(), 1, "no sequence was taken");
}

/// The channel's default message limit is what the face's stream grant carries: a message of
/// exactly the default maximum leaves in one frame within what the stream takes.
#[tokio::test]
async fn a_message_of_the_default_limit_fits_a_frame_the_face_grants() {
    const FACE_GRANT: usize = 1_048_576;
    let mut rig = rig(
        ChannelMode::Latest,
        LinkConfig {
            stream_window: 4 << 20,
            stream_frame_max: FACE_GRANT,
            ..LinkConfig::default()
        },
    );
    send(
        &rig,
        &name(1),
        &vec![0x5Au8; MESSAGE_DEFAULT],
        Mode::Latest,
        rig.t0,
    )
    .await;
    settle(&rig.tx).await;
    let frames = rig.link.take_stream();
    assert!(frames.iter().all(|f| f.len() <= FACE_GRANT));
    let seen = rig.dec.all(frames);
    assert_eq!(messages(&seen).len(), 1);
    assert_eq!(messages(&seen)[0].payload.len(), MESSAGE_DEFAULT);
}

/// An isolated message leaves inline, is done when `emit` returns, and asks the carrier for nothing
/// (a call back is a wake of the carrier's writer task); a message that follows
/// another inline one within [`BURST_GAP`] is a loop of emissions, and asks, so that the ones
/// after it queue and leave together.
#[tokio::test]
async fn an_isolated_message_asks_no_call_back_and_a_burst_does() {
    let mut rig = rig(ChannelMode::Latest, roomy());
    prebind(&mut rig, 0..4).await;
    for i in 0..3u64 {
        send(&rig, &name(0), b"hello", Mode::Latest, at(&rig, 10 + i)).await;
        assert!(rig.tx.is_idle(), "the lane was released by the writer");
        assert_eq!(rig.link.waiting_drains(), 0);
        assert_eq!(datagrams(&mut rig).len(), 1, "left inline");
    }
    let t = at(&rig, 20);
    send(&rig, &name(1), b"hello", Mode::Latest, t).await;
    send(&rig, &name(2), b"hello", Mode::Latest, t + BURST_GAP / 2).await;
    assert_eq!(rig.link.queued_datagrams(), 2, "both left inline");
    assert_eq!(rig.link.waiting_drains(), 1, "the second asks");
    send(&rig, &name(3), b"hello", Mode::Latest, t + BURST_GAP / 2).await;
    assert_eq!(rig.link.queued_datagrams(), 2, "the third waits");
    assert_eq!(datagrams(&mut rig).len(), 3);
    settle(&rig.tx).await;
    let later = at(&rig, 40);
    send(&rig, &name(3), b"hello", Mode::Latest, later).await;
    assert_eq!(rig.link.queued_datagrams(), 1, "inline by its caller again");
}

/// An inline writer whose frame left nothing waiting lets the lane go under the lock that took the
/// frame out of the queue: when `emit` returns the channel is idle, whatever the path, also in a loop
/// of emissions, and the next one is written by its own caller again.
#[tokio::test]
async fn an_inline_writer_that_left_nothing_waiting_is_idle_when_emit_returns() {
    let mut rig = rig(ChannelMode::Latest, roomy());
    prebind(&mut rig, 0..13).await;
    for i in 0..5u64 {
        send(
            &rig,
            &name(i as usize),
            b"x",
            Mode::Latest,
            at(&rig, 10 + i),
        )
        .await;
        assert!(rig.tx.is_idle(), "the lane was released by the writer");
        assert_eq!(rig.link.waiting_drains(), 0);
        assert_eq!(datagrams(&mut rig).len(), 1, "left inline");
    }
    let t = at(&rig, 100);
    send(&rig, &name(10), b"x", Mode::Latest, t).await;
    send(&rig, &name(11), b"x", Mode::Latest, t + BURST_GAP / 2).await;
    assert!(rig.tx.is_idle(), "idle, with one call back asked for");
    assert_eq!(rig.link.waiting_drains(), 1);
    assert_eq!(datagrams(&mut rig).len(), 2);
    settle(&rig.tx).await;
    send(&rig, &name(12), b"x", Mode::Latest, at(&rig, 200)).await;
    assert_eq!(rig.link.queued_datagrams(), 1, "inline by its caller again");
}

/// A panic between the pack and the finish of a datagram frame (here in the carrier) must not
/// pin the watermark below the frame or the lane's flag: the lane writes again.
#[tokio::test]
async fn a_panic_while_a_frame_is_in_flight_does_not_wedge_the_datagram_lane() {
    let mut rig = rig(ChannelMode::Latest, roomy());
    let armed = AtomicBool::new(true);
    rig.link.on_datagram(Some(Arc::new(move |_| {
        if armed.swap(false, Ordering::SeqCst) {
            panic!("the carrier panicked with a frame in flight");
        }
    })));
    let one = Bytes::from_static(b"one");
    let (path, t0) = (name(0), rig.t0);
    let emitted = std::panic::AssertUnwindSafe(rig.tx.emit(&path, &one, Mode::Latest, t0))
        .catch_unwind()
        .await;
    assert!(emitted.is_err(), "the panic reached the emitter");
    assert_eq!(rig.tx.datagram_lane(), (false, None));
    // The frame the carrier panicked on may have gone out, and a sequence is never sealed twice
    // under a key: it is in the ring (a checkpoint lists it) and its message is not packed again.
    assert_eq!(rig.tx.sent_frames(), 1);
    send(&rig, &name(1), b"two", Mode::Latest, at(&rig, 1)).await;
    settle(&rig.tx).await;
    let seen = datagrams(&mut rig);
    let payloads: Vec<&[u8]> = messages(&seen).iter().map(|m| &m.payload[..]).collect();
    assert_eq!(payloads, [&b"two"[..]]);
}

/// Another carrier set in the slot gets the next emission's frame, and the first no more.
#[tokio::test]
async fn a_carrier_set_in_place_of_another_gets_the_next_emissions_frames() {
    let keys = Keys::new(ChannelMode::Latest, Arc::default());
    let (first, second) = (
        Link::new(LinkConfig::default()),
        Link::new(LinkConfig::default()),
    );
    let slot = Arc::new(CarrierSlot::default());
    slot.set(first.clone());
    let tx = TxChannel::new(
        ChannelMode::Latest,
        &keys.key,
        NEVER,
        keys.clone(),
        Tasks::new(),
        Arc::clone(&slot),
        Arc::default(),
        FramePool::new(1 << 20),
        Arc::default(),
    );
    let t0 = Instant::now();
    for (secs, counts) in [(0, (1, 0)), (1, (2, 0)), (2, (2, 1))] {
        if secs == 2 {
            slot.set(second.clone());
        }
        let now = t0 + Duration::from_secs(secs);
        tx.emit(&name(1), &Bytes::from_static(b"x"), Mode::Latest, now)
            .await
            .unwrap();
        settle(&tx).await;
        assert_eq!(
            (first.queued_datagrams(), second.queued_datagrams()),
            counts
        );
    }
}

/// A receiver welcomed while `Latest` messages wait for the datagram lane and no writer holds it
/// must not take the lane's flag: the welcome is no writer, so the flag would be set with nobody to
/// clear it, the call back would find the lane held and leave, and the messages would wait for
/// an emission that may never come.
#[tokio::test]
async fn a_welcome_among_waiting_datagrams_leaves_the_lane_to_its_writers() {
    let mut rig = rig(ChannelMode::Latest, LinkConfig::default());
    rig.link.set_full(true);
    send(&rig, &name(1), b"waiting", Mode::Latest, rig.t0).await;
    rig.tx.clear_drain_request();
    rig.tx.welcome(true, false, None, rig.t0).unwrap();
    assert!(!rig.tx.datagram_lane().0);
    rig.link.set_full(false);
    rig.tx.call_back();
    assert_eq!(data_counts(&datagrams(&mut rig)), [1]);
}
