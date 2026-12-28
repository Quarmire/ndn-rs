//! A program of this device that does not take its stream frames, or takes one now and then, holds
//! up the other listeners for 2 s in all and no longer: its time is counted across frames. A link
//! is waited for 10 s a frame, as before.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::side::{SideId, SideStats};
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
    let rt = WarpRuntime::new(1_000_000_000_000_000_000, Warp::All);
    let mut builder = EngineBuilder::new(EngineConfig::default()).runtime(rt.clone());
    let (mut from, mut to) = (Vec::new(), Vec::new());
    for id in 1..=sources {
        let (f, h) = lane_face(id, FaceKind::App);
        builder = builder.face(f);
        from.push(h);
    }
    for (id, kind) in (11..).zip(sinks) {
        let (f, h) = face(id, *kind);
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
            if looks() >= before + 8 || s.stream_demoted > given_up || !waits {
                return;
            }
            tokio::time::sleep(Duration::from_micros(500)).await;
        }
        panic!("nobody looks");
    }

    async fn until(&self, what: &str, done: impl Fn(&SideStats) -> bool) {
        for _ in 0..2_000 {
            if done(&self.stats()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("never: {what}: {:?}", self.stats());
    }
}

#[tokio::test]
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

#[tokio::test]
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

#[tokio::test]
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

#[tokio::test]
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
#[tokio::test]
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

/// Two programs that have no room by turns hold up the frame as one that never has: each is counted
/// its time, and once one is given up the frame goes on when the other has room.
#[tokio::test]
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

#[tokio::test]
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

#[tokio::test]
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
