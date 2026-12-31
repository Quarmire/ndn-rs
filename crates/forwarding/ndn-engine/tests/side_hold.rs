//! A reader that does not take its stream frames, or takes one now and then, holds up the other
//! listeners for 2 s in all and no longer, a link for 2.25 s: its time is counted across frames. One
//! that takes just enough for that holds them up for 30 s, a link for 40 s.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::side::{ROOM_YIELDS, SideId, SideStats};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_transport::side_header::SideKind;
use ndn_transport::{FaceId, FaceKind, SideClass};

use crate::side_support::{Handle, Warp, WarpRuntime, face, frame, lane_face};

/// The engine's sleeps are a thousandth as long and its clock is the test's.
struct World {
    rt: Arc<WarpRuntime>,
    engine: ForwarderEngine,
    _shutdown: ShutdownHandle,
    sources: Vec<Handle>,
    sinks: Vec<Handle>,
}

/// Sources 1, 2, …, each with a stream lane and a route of the same number to every sink. The sinks
/// are 11, 12, …, of these kinds.
async fn world(sources: u64, sinks: &[FaceKind]) -> World {
    let rt = WarpRuntime::still(1_000_000_000_000_000_000, Warp::NoSweep);
    let mut builder = EngineBuilder::new(EngineConfig::default()).runtime(rt.clone());
    let (mut from, mut to) = (Vec::new(), Vec::new());
    for id in 1..=sources {
        let (f, h) = lane_face(id, FaceKind::App);
        builder = builder.face(f);
        from.push(h);
    }
    for (id, kind) in (11..).zip(sinks) {
        let (f, h) = face(id, *kind);
        h.log.event_ready.store(true, Ordering::Relaxed);
        builder = builder.face(f);
        to.push(h);
    }
    let (engine, _shutdown) = builder.build().await.expect("engine build");
    let faces = engine.faces();
    for source in &from {
        for sink in &to {
            let ttl = Duration::from_secs(300);
            engine
                .side()
                .install_live(SideId(source.id.0), source.id, sink.id, ttl, &faces)
                .expect("the route is installed");
        }
    }
    World {
        rt,
        engine,
        _shutdown,
        sources: from,
        sinks: to,
    }
}

fn stream(id: FaceId) -> Bytes {
    frame(SideClass::Stream, SideKind::Data, id.0, 64)
}

impl World {
    fn stats(&self) -> SideStats {
        self.engine.side().stats()
    }

    /// `by` passes, and what the test itself takes, in steps of 50 ms; whoever waits looks in each.
    /// It ends early when a sink is given up.
    async fn pass(&self, by: Duration) {
        let step = Duration::from_millis(50);
        let given_up = self.stats().stream_demoted;
        for _ in 0..by.as_millis() / step.as_millis() {
            self.rt.advance(step);
            self.looked().await;
            if self.stats().stream_demoted > given_up {
                return;
            }
        }
    }

    /// Whoever waits for a sink looked again, all of a look after this was called, or nobody waits.
    async fn looked(&self) {
        let given_up = self.stats().stream_demoted;
        let looks = || -> u32 {
            let each = self
                .sinks
                .iter()
                .map(|s| s.log.looks.load(Ordering::Relaxed));
            each.sum()
        };
        let before = looks();
        for _ in 0..2_000 {
            // Some may belong to a look that had begun.
            let s = self.stats();
            let waits = s.stream_held > s.frames_in;
            if looks() >= before + 4 || s.stream_demoted > given_up || !waits {
                return;
            }
            tokio::time::sleep(Duration::from_micros(25)).await;
        }
        panic!("nobody looks");
    }

    async fn until(&self, what: &str, done: impl Fn(&SideStats) -> bool) {
        for _ in 0..2_000 {
            if done(&self.stats()) {
                return;
            }
            tokio::time::sleep(Duration::from_micros(25)).await;
        }
        panic!("never: {what}: {:?}", self.stats());
    }
}

#[tokio::test(start_paused = true)]
async fn a_stopped_program_is_waited_for_two_seconds_and_a_link_goes_on_being() {
    let w = world(1, &[FaceKind::Shm, FaceKind::Udp]).await;
    let [app, link] = &w.sinks[..] else {
        unreachable!()
    };
    app.log.full.store(true, Ordering::Relaxed);
    link.log.full.store(true, Ordering::Relaxed);
    w.sources[0].inject_stream(stream(FaceId(1)));
    w.until("the frame is held", |s| s.stream_held == 1).await;
    w.looked().await;

    w.pass(Duration::from_millis(1_400)).await;
    assert_eq!(w.stats().stream_demoted, 0, "{:?}", w.stats());
    w.pass(Duration::from_millis(700)).await;
    let s = w.stats();
    assert_eq!((s.stream_demoted, s.stream_stalled), (1, 0), "{s:?}");
    assert_eq!(s.frames_in, 0, "the frame waits for the link: {s:?}");

    // The link has room: it is given the frame, and the program loses it.
    link.log.full.store(false, Ordering::Relaxed);
    assert_eq!(link.wait_side(1).await.len(), 1);
    // The next frame waits for nobody.
    w.sources[0].inject_stream(stream(FaceId(1)));
    assert_eq!(link.wait_side(2).await.len(), 2);
    let s = w.stats();
    assert_eq!((s.stream_held, s.sink_full), (1, 2), "{s:?}");
    assert!(app.side().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_program_that_takes_a_frame_now_and_then_is_not_waited_for_again_and_again() {
    let w = world(1, &[FaceKind::Shm, FaceKind::Shm]).await;
    let [slow, other] = &w.sinks[..] else {
        unreachable!()
    };
    slow.log.meters.store(true, Ordering::Relaxed);
    for _ in 0..40 {
        w.sources[0].inject_stream(stream(FaceId(1)));
    }
    // It takes a frame each 1.5 s.
    for taken in 0..2 {
        w.until("the next frame is held", |s| s.stream_held == taken + 1)
            .await;
        w.looked().await;
        if w.stats().stream_demoted == 0 {
            w.pass(Duration::from_millis(1_500)).await;
        }
        slow.log.frames_left.store(1, Ordering::Relaxed);
        if w.stats().stream_demoted > 0 {
            break;
        }
    }
    assert_eq!(w.stats().stream_demoted, 1, "{:?}", w.stats());
    assert_eq!(other.wait_side(40).await.len(), 40, "all, and at once");
    assert!(slow.side().len() <= 2, "what it had room for");
}

#[tokio::test(start_paused = true)]
async fn a_program_that_keeps_taking_frames_is_waited_for() {
    let w = world(1, &[FaceKind::Shm]).await;
    let slow = &w.sinks[0];
    slow.log.meters.store(true, Ordering::Relaxed);
    for _ in 0..200 {
        w.sources[0].inject_stream(stream(FaceId(1)));
    }
    // One each 25 ms, for 5 s: behind all the time.
    for taken in 0..200 {
        w.until("the next frame is held", |s| s.stream_held == taken + 1)
            .await;
        w.looked().await;
        w.rt.advance(Duration::from_millis(25));
        w.looked().await;
        slow.log.frames_left.store(1, Ordering::Relaxed);
        w.until("it is given the frame", |s| s.frames_in == taken + 1)
            .await;
    }
    let s = w.stats();
    assert_eq!((s.stream_demoted, s.sink_full), (0, 0), "{s:?}");
    assert_eq!(slow.side().len(), 200, "it has every frame");
}

#[tokio::test(start_paused = true)]
async fn two_senders_that_wait_for_one_program_count_its_time_once() {
    let w = world(2, &[FaceKind::Shm]).await;
    let app = &w.sinks[0];
    app.log.full.store(true, Ordering::Relaxed);
    for source in &w.sources {
        source.inject_stream(stream(source.id));
    }
    w.until("both frames are held", |s| s.stream_held == 2)
        .await;
    w.looked().await;
    w.looked().await;
    w.pass(Duration::from_millis(1_400)).await;
    assert_eq!(w.stats().stream_demoted, 0, "{:?}", w.stats());
    w.pass(Duration::from_millis(700)).await;
    w.until("both frames go on", |s| s.frames_in == 2).await;
    assert_eq!(w.stats().stream_demoted, 1, "{:?}", w.stats());
}

/// A program that goes on taking the frames of one sender has still no room for the other's.
#[tokio::test(start_paused = true)]
async fn what_a_program_takes_from_one_sender_does_not_excuse_it_to_another() {
    let w = world(2, &[FaceKind::Shm]).await;
    let app = &w.sinks[0];
    app.log.full.store(true, Ordering::Relaxed);
    app.log.only.store(1, Ordering::Relaxed);
    w.sources[1].inject_stream(stream(FaceId(2)));
    w.until("the other's frame is held", |s| s.stream_held == 1)
        .await;
    let mut taken = 0;
    // A frame of the first each 120 ms, which it has room for when it waited half of that.
    while w.stats().stream_demoted == 0 && taken < 24 {
        app.log.full.store(true, Ordering::Relaxed);
        w.sources[0].inject_stream(stream(FaceId(1)));
        w.until("its next frame is held", |s| s.stream_held == taken + 2)
            .await;
        w.looked().await;
        w.rt.advance(Duration::from_millis(60));
        w.looked().await;
        app.log.full.store(false, Ordering::Relaxed);
        taken += 1;
        w.until("it is given that", |s| {
            s.frames_in >= taken || s.stream_demoted > 0
        })
        .await;
        w.rt.advance(Duration::from_millis(60));
        w.looked().await;
    }
    let s = w.stats();
    assert_eq!((s.stream_stalled, s.stream_demoted), (0, 1), "{s:?}");
    assert!(taken > 10, "not before its time: {taken}");
}

impl World {
    /// Sink 0 takes a frame of `len` octets each `each`, for `long` at most: how long until it was
    /// given up, if it was.
    async fn drips(&self, len: usize, each: Duration, long: Duration) -> Option<Duration> {
        let slow = &self.sinks[0];
        slow.log.meters.store(true, Ordering::Relaxed);
        let step = (each / 4).max(Duration::from_millis(5));
        let begun = self.engine.side().now();
        let gone = || Duration::from_nanos(self.engine.side().now() - begun);
        while gone() < long {
            let taken = self.stats().stream_held;
            let one = frame(SideClass::Stream, SideKind::Data, 1, len);
            self.sources[0].inject_stream(one);
            self.until("the frame is held", |s| s.stream_held == taken + 1)
                .await;
            self.looked().await;
            let mut waited = Duration::ZERO;
            while waited < each {
                self.rt.advance(step);
                waited += step;
                self.looked().await;
                if self.stats().stream_demoted > 0 {
                    return Some(gone());
                }
            }
            let frames = self.stats().frames_in;
            slow.log.frames_left.store(1, Ordering::Relaxed);
            self.until("it is given the frame", |s| s.frames_in == frames + 1)
                .await;
        }
        None
    }
}

/// One that takes just enough not to hang holds the others up for 30 s, and a link for 40 s; alone it
/// holds up nobody, and is waited for.
#[tokio::test(start_paused = true)]
async fn one_that_drips_holds_the_others_up_for_so_long_and_no_longer() {
    let each = Duration::from_millis(30);
    let long = Duration::from_secs(60);
    for (kind, from, to) in [(FaceKind::Shm, 30, 38), (FaceKind::Udp, 40, 50)] {
        let w = world(1, &[kind, FaceKind::Shm]).await;
        let held = w.drips(64, each, long).await.expect("it is given up");
        let bounds = Duration::from_secs(from)..Duration::from_secs(to);
        assert!(bounds.contains(&held), "{kind:?}: {held:?}");
        assert_eq!(w.stats().stream_stalled, 0);

        let alone = world(1, &[kind]).await;
        assert_eq!(alone.drips(64, each, long).await, None, "{kind:?}");
    }
}

/// Whoever takes a mebibyte a second is waited for, however fast the others are.
#[tokio::test(start_paused = true)]
async fn one_that_takes_a_mebibyte_a_second_is_waited_for() {
    let w = world(1, &[FaceKind::Udp, FaceKind::Shm]).await;
    let (len, each) = (64 << 10, Duration::from_millis(40));
    assert_eq!(w.drips(len, each, Duration::from_secs(60)).await, None);
    let s = w.stats();
    assert_eq!((s.sink_full, s.stream_demoted), (0, 0), "{s:?}");
}

/// Of the time in which nobody waits a tenth is given back: one that drips again and again is given
/// up too.
#[tokio::test(start_paused = true)]
async fn one_that_drips_now_and_then_is_given_up_too() {
    let w = world(1, &[FaceKind::Shm, FaceKind::Shm]).await;
    let each = Duration::from_millis(30);
    assert_eq!(w.drips(64, each, Duration::from_secs(20)).await, None);
    w.rt.advance(Duration::from_secs(20));
    let held = w.drips(64, each, Duration::from_secs(29)).await;
    let held = held.expect("it is given up").as_secs();
    assert!((12..=20).contains(&held), "{held} s");
}

/// A link that takes nothing holds the others up for less than the 3 s after which they give the
/// sender up; alone it is waited for 10 s a frame.
#[tokio::test(start_paused = true)]
async fn a_link_that_takes_nothing_does_not_cost_the_others_the_sender() {
    for (sinks, stalled) in [
        (&[FaceKind::Udp, FaceKind::Shm][..], 0),
        (&[FaceKind::Udp], 1),
    ] {
        let w = world(1, sinks).await;
        w.sinks[0].log.full.store(true, Ordering::Relaxed);
        w.sources[0].inject_stream(stream(FaceId(1)));
        w.until("the frame is held", |s| s.stream_held == 1).await;
        // Its first looks are quick ones, by which no time is counted.
        let looks = || w.sinks[0].log.looks.load(Ordering::Relaxed);
        w.until("it sleeps between looks", |_| looks() > ROOM_YIELDS + 20)
            .await;
        // The most one look counts.
        let step = Duration::from_millis(250);
        for (steps, given_up) in [(8, 0), (2, 1 - stalled)] {
            for _ in 0..steps {
                w.rt.advance(step);
                w.looked().await;
            }
            assert_eq!(w.stats().stream_demoted, given_up, "{:?}", w.stats());
        }
        w.until("it is given up", |s| s.stream_demoted == 1).await;
        let s = w.stats();
        assert_eq!((s.stream_demoted, s.stream_stalled), (1, stalled), "{s:?}");
    }
}

/// Two programs that have no room by turns hold up the frame as one that never has: each is counted
/// its time, and once one is given up the frame goes on when the other has room.
#[tokio::test(start_paused = true)]
async fn programs_that_have_no_room_by_turns_do_not_excuse_each_other() {
    let w = world(1, &[FaceKind::Shm, FaceKind::Shm]).await;
    w.sinks[0].log.full.store(true, Ordering::Relaxed);
    w.sources[0].inject_stream(stream(FaceId(1)));
    w.until("the frame is held", |s| s.stream_held == 1).await;
    w.looked().await;
    for turn in 0..90 {
        w.rt.advance(Duration::from_millis(50));
        w.looked().await;
        // The next is full before the other has room, so the frame finds no gap.
        let [first, next] = [turn % 2, (turn + 1) % 2];
        w.sinks[next].log.full.store(true, Ordering::Relaxed);
        w.sinks[first].log.full.store(false, Ordering::Relaxed);
        if w.stats().frames_in > 0 {
            break;
        }
    }
    let s = w.stats();
    let told = (s.frames_in, s.stream_stalled, s.stream_demoted);
    assert_eq!(told, (1, 0, 1), "{s:?}");
}

#[tokio::test(start_paused = true)]
async fn a_forwarder_that_was_not_run_blames_nobody_for_it() {
    let w = world(1, &[FaceKind::Shm]).await;
    let app = &w.sinks[0];
    app.log.full.store(true, Ordering::Relaxed);
    w.sources[0].inject_stream(stream(FaceId(1)));
    w.until("the frame is held", |s| s.stream_held == 1).await;
    w.looked().await;
    // 5 s pass in one look: it counts as a quarter of a second.
    w.rt.advance(Duration::from_secs(5));
    w.looked().await;
    w.pass(Duration::from_millis(1_000)).await;
    assert_eq!(w.stats().stream_demoted, 0, "{:?}", w.stats());
    app.log.full.store(false, Ordering::Relaxed);
    assert_eq!(app.wait_side(1).await.len(), 1, "it loses nothing");
}

#[tokio::test(start_paused = true)]
async fn time_in_which_nobody_waited_is_given_back() {
    let w = world(1, &[FaceKind::Shm]).await;
    let app = &w.sinks[0];
    for round in 0..3 {
        app.log.full.store(true, Ordering::Relaxed);
        w.sources[0].inject_stream(stream(FaceId(1)));
        w.until("the frame is held", |s| s.stream_held == round + 1)
            .await;
        w.looked().await;
        w.pass(Duration::from_millis(1_200)).await;
        app.log.full.store(false, Ordering::Relaxed);
        w.until("it takes the frame", |s| s.frames_in == round + 1)
            .await;
        w.rt.advance(Duration::from_secs(2));
    }
    let s = w.stats();
    assert_eq!((s.stream_demoted, s.sink_full), (0, 0), "{s:?}");
}
