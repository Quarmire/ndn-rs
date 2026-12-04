//! A forwarder as a ring reader (SHAPES-RING §5): a **binding** makes the ring's reader face
//! the source of the route a session Data labelled with the bound id installs, when that Data
//! comes from the registrant. Table-level tests (a logical clock) for the binding, its limits,
//! the feedback the table gives the ring face, the pinned sink and the teardown; whole-engine
//! tests for the two lanes of a ring (the datagram frames and the stream lane) reaching the
//! rules a link's frames meet, unchanged.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::side::{
    RingBinding, SideConfig, SideDrop, SideId, SideLimits, SideOutcome, SideRate, SideRefusal,
    SideTable,
};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::{LpHeaders, SideRoute, encode_lp_with_headers, is_lp_packet};
use ndn_transport::side_header::{SideKind, UpOp};
use ndn_transport::{FaceId, FaceKind, FaceTable, SideClass, SideFeedback};

use crate::side_support::{
    Handle, TestFace, Warp, WarpRuntime, data_frame, face, frame, ring_face, up,
};

const ID: u64 = 0x5E55_10C0_FFEE;
const OTHER: u64 = 0x0DD_BA11;
const T0: u64 = 1_000_000_000_000;
const SEC: u64 = 1_000_000_000;

fn ttl() -> Duration {
    Duration::from_secs(30)
}

fn stream_frame(id: u64, tag: u8) -> Bytes {
    let mut v = frame(SideClass::Stream, SideKind::Data, id, 64).to_vec();
    *v.last_mut().unwrap() = tag;
    Bytes::from(v)
}

fn datagram(id: u64, tag: u8) -> Bytes {
    let mut v = data_frame(id, 64).to_vec();
    *v.last_mut().unwrap() = tag;
    Bytes::from(v)
}

// ---- table level ----

struct Fx {
    faces: Arc<FaceTable>,
    table: SideTable,
    clock: Arc<AtomicU64>,
}

impl Fx {
    fn new() -> Self {
        Self::with(SideConfig::default())
    }

    fn limits(limits: SideLimits) -> Self {
        Self::with(SideConfig {
            limits,
            ..SideConfig::default()
        })
    }

    fn with(config: SideConfig) -> Self {
        let clock = Arc::new(AtomicU64::new(T0));
        let c = Arc::clone(&clock);
        Self {
            faces: Arc::new(FaceTable::new()),
            table: SideTable::with_clock(config, Arc::new(move || c.load(Ordering::Relaxed))),
            clock,
        }
    }

    fn app(&self, id: u64) -> Handle {
        let (f, h) = face(id, FaceKind::App);
        self.faces.insert(f);
        self.table.configure_face(FaceId(id), FaceKind::App);
        h
    }

    fn ring(&self, id: u64) -> Handle {
        let (f, h) = ring_face(id);
        self.faces.insert(f);
        self.table.configure_face(FaceId(id), FaceKind::Shm);
        h
    }

    fn advance(&self, secs: u64) {
        self.clock.fetch_add(secs * SEC, Ordering::Relaxed);
    }

    fn bind(
        &self,
        id: u64,
        registrant: u64,
        ring: u64,
        name: &[u8],
    ) -> Result<RingBinding, SideRefusal> {
        self.table
            .bind_ring(SideId(id), FaceId(registrant), FaceId(ring), name, None)
    }

    /// The Data labelled `id` arrives from `from`, for a receiver at `sink`.
    fn install(&self, id: u64, from: u64, sink: u64) -> Result<(), SideRefusal> {
        self.table
            .install_live(SideId(id), FaceId(from), FaceId(sink), ttl(), &self.faces)
    }

    fn on_frame(&self, from: u64, frame: Bytes) -> SideOutcome {
        self.table.on_frame(FaceId(from), frame, &self.faces)
    }

    fn sources(&self) -> Vec<(u64, FaceId)> {
        self.table
            .list()
            .into_iter()
            .map(|r| (r.id, r.source))
            .collect()
    }
}

#[test]
fn a_binding_makes_the_ring_the_source_of_the_route_the_registrants_data_installs() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let _ring = fx.ring(3);
    let binding = fx.bind(ID, 1, 3, b"ring-a").expect("bound");
    assert_eq!(
        binding,
        RingBinding {
            id: SideId(ID),
            registrant: FaceId(1),
            ring: FaceId(3),
            rate: None
        }
    );
    assert_eq!(fx.table.ring_binding(SideId(ID)), Some(binding));
    assert_eq!(fx.table.stats().rings, 1);

    fx.install(ID, 1, 2)
        .expect("the registrant's Data installs");
    assert_eq!(
        fx.sources(),
        vec![(ID, FaceId(3))],
        "the ring is the source, not the registrant"
    );
    assert_eq!(fx.table.sinks(SideId(ID)), 1);

    // The ring's frame of the id is routed; the registrant's own frame of it is not.
    assert!(matches!(
        fx.on_frame(3, datagram(ID, 1)),
        SideOutcome::Routed { delivered: 1, .. }
    ));
    assert_eq!(
        fx.on_frame(1, datagram(ID, 2)),
        SideOutcome::Dropped(SideDrop::WrongSource)
    );
}

#[test]
fn a_ring_frame_of_another_id_is_wrong_source() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let _ring = fx.ring(3);
    let _other_source = fx.app(4);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    fx.install(ID, 1, 2).unwrap();
    // Another route, with another source, that the ring is not.
    fx.install(OTHER, 4, 2).unwrap();

    assert_eq!(
        fx.on_frame(3, datagram(OTHER, 1)),
        SideOutcome::Dropped(SideDrop::WrongSource),
        "a route of another source"
    );
    assert_eq!(
        fx.on_frame(3, datagram(OTHER + 1, 1)),
        SideOutcome::Dropped(SideDrop::WrongSource),
        "an id nobody holds, from a ring bound to another: not merely unrouted"
    );
    let stats = fx.table.stats();
    assert_eq!(
        (stats.wrong_source, stats.unrouted, stats.frames_out),
        (2, 0, 0),
        "{stats:?}"
    );
    assert!(matches!(
        fx.on_frame(3, datagram(ID, 1)),
        SideOutcome::Routed { delivered: 1, .. }
    ));
    // A stream frame of another id is the same.
    assert_eq!(
        fx.on_frame(3, stream_frame(OTHER, 1)),
        SideOutcome::Dropped(SideDrop::WrongSource)
    );
}

#[test]
fn a_binding_by_a_face_that_does_not_serve_the_data_installs_nothing() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let _ring = fx.ring(3);
    let _stranger = fx.app(4);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();

    // A Data labelled with the bound id from any face but the registrant: no route.
    assert_eq!(fx.install(ID, 4, 2), Err(SideRefusal::NotAsked));
    assert!(fx.table.list().is_empty(), "nothing was installed");
    let stats = fx.table.stats();
    assert_eq!((stats.refused_not_asked, stats.routes), (1, 0), "{stats:?}");

    // One ring face serves one binding, whoever asks.
    let late = fx
        .table
        .bind_ring(SideId(ID + 1), FaceId(9), FaceId(3), b"ring-b", None);
    assert_eq!(
        late,
        Err(SideRefusal::BindingRefused),
        "one ring face serves one binding"
    );
    fx.install(ID, 1, 2).expect("the registrant's Data does");
}

#[test]
fn the_ring_face_must_carry_an_up_record_and_the_datagram_class() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let narrow = fx.ring(3);
    narrow.set_side_max(40);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    assert_eq!(
        fx.install(ID, 1, 2),
        Err(SideRefusal::NotCarried),
        "a ring face that cannot take the 46 octets of an UP record cannot be a source"
    );
    assert!(fx.table.list().is_empty());

    // A ring face that is not on the forwarder, and a registrant that is not.
    let _ok = fx.ring(4);
    fx.table
        .bind_ring(SideId(OTHER), FaceId(1), FaceId(5), b"ring-b", None)
        .unwrap();
    assert_eq!(fx.install(OTHER, 1, 2), Err(SideRefusal::FaceGone));
    fx.table
        .bind_ring(SideId(OTHER + 1), FaceId(8), FaceId(4), b"ring-c", None)
        .unwrap();
    assert_eq!(fx.install(OTHER + 1, 8, 2), Err(SideRefusal::FaceGone));
}

#[test]
fn rings_are_bounded_in_all_and_for_each_registrant() {
    let fx = Fx::limits(SideLimits {
        rings: 3,
        rings_per_registrant: 2,
        ..SideLimits::default()
    });
    for id in 1..=6 {
        let _ = fx.ring(10 + id);
    }
    fx.bind(1, 1, 11, b"a").unwrap();
    fx.bind(2, 1, 12, b"b").unwrap();
    assert_eq!(
        fx.bind(3, 1, 13, b"c"),
        Err(SideRefusal::RingFull),
        "two for one registrant"
    );
    fx.bind(3, 2, 13, b"c").unwrap();
    assert_eq!(
        fx.bind(4, 3, 14, b"d"),
        Err(SideRefusal::RingFull),
        "three in all"
    );
    let stats = fx.table.stats();
    assert_eq!((stats.rings, stats.refused_ring_full), (3, 2), "{stats:?}");

    // Ending one makes room, for the same registrant too.
    fx.table.unbind_ring(SideId(1)).unwrap();
    fx.bind(4, 1, 14, b"d").unwrap();

    // A name the verb could not have carried is refused as a binding.
    let long = vec![7u8; 256];
    assert_eq!(fx.bind(5, 5, 15, &long), Err(SideRefusal::BindingRefused));
    assert_eq!(fx.bind(5, 5, 15, b""), Err(SideRefusal::BindingRefused));
}

#[test]
fn a_binding_is_the_registrants_only_and_one_to_a_ring() {
    let fx = Fx::new();
    for id in 1..=4 {
        let _ = fx.ring(id);
    }
    let _ = fx.app(10);
    fx.bind(ID, 10, 1, b"ring-a").unwrap();

    // The id is bound: to another registrant, or again by its own.
    assert_eq!(
        fx.bind(ID, 11, 2, b"ring-b"),
        Err(SideRefusal::BindingRefused)
    );
    assert_eq!(
        fx.bind(ID, 10, 2, b"ring-b"),
        Err(SideRefusal::BindingRefused)
    );
    // The ring is bound: under another id, and its face too.
    assert_eq!(
        fx.bind(OTHER, 10, 2, b"ring-a"),
        Err(SideRefusal::BindingRefused)
    );
    assert_eq!(
        fx.bind(OTHER, 10, 1, b"ring-c"),
        Err(SideRefusal::BindingRefused)
    );
    assert_eq!(fx.table.stats().refused_binding_refused, 4);
    assert_eq!(fx.table.stats().rings, 1);

    // Another registrant cannot end it; its own can; it is then no binding.
    assert_eq!(
        fx.table.unbind_ring_for(SideId(ID), FaceId(11)),
        Err(SideRefusal::BindingRefused)
    );
    assert!(fx.table.ring_binding(SideId(ID)).is_some());
    let gone = fx.table.unbind_ring_for(SideId(ID), FaceId(10)).unwrap();
    assert_eq!((gone.ring, gone.registrant), (FaceId(1), FaceId(10)));
    assert_eq!(fx.table.unbind_ring(SideId(ID)), Err(SideRefusal::Unbound));
    assert_eq!(
        fx.table.unbind_ring_for(SideId(ID), FaceId(10)),
        Err(SideRefusal::Unbound)
    );
    assert_eq!(fx.table.stats().refused_unbound, 2);
}

#[test]
fn unbinding_takes_the_route_with_it_and_the_id_behaves_as_before() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let _ring = fx.ring(3);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    fx.install(ID, 1, 2).unwrap();
    assert_eq!(fx.sources(), vec![(ID, FaceId(3))]);

    fx.table.unbind_ring(SideId(ID)).unwrap();
    assert!(
        fx.table.list().is_empty(),
        "the ring's route went with the binding"
    );
    assert_eq!(fx.table.stats().rings, 0);
    // The ring face is a face again: its frames of the id find no route.
    assert_eq!(
        fx.on_frame(3, datagram(ID, 1)),
        SideOutcome::Dropped(SideDrop::Unrouted)
    );
    // And the id is an ordinary one: the arrival face is the source.
    fx.install(ID, 1, 2).unwrap();
    assert_eq!(fx.sources(), vec![(ID, FaceId(1))]);
}

#[test]
fn the_ring_face_leaving_removes_its_binding_route_and_up() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let ring = fx.ring(3);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    fx.install(ID, 1, 2).unwrap();
    // A Keep of the sink goes up to the ring face.
    assert!(matches!(
        fx.on_frame(2, up(ID, UpOp::Keep)),
        SideOutcome::Kept { forwarded: true }
    ));
    let sent = ring.side();
    assert_eq!(sent.len(), 1, "the UP record reaches the ring face");
    assert_eq!(sent[0].class, SideClass::Datagram);
    assert_eq!(sent[0].ingress, Some(FaceId(2)));
    assert_eq!(sent[0].frame, up(ID, UpOp::Keep));

    fx.faces.remove(FaceId(3));
    fx.table.remove_face(FaceId(3));
    assert!(fx.table.ring_binding(SideId(ID)).is_none());
    assert!(fx.table.list().is_empty());
    let stats = fx.table.stats();
    assert_eq!(
        (stats.rings, stats.routes, stats.sinks),
        (0, 0, 0),
        "{stats:?}"
    );
    // The id and the ring name can be bound again.
    let _again = fx.ring(4);
    fx.bind(ID, 1, 4, b"ring-a").unwrap();
}

#[test]
fn the_ring_face_is_told_the_datagram_limit_after_an_install_and_each_keep() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let receiver = fx.app(2);
    let ring = fx.ring(3);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    assert!(ring.feedback().is_empty(), "nothing before a route");

    receiver.set_side_max(1_400);
    fx.install(ID, 1, 2).unwrap();
    assert_eq!(
        ring.feedback(),
        vec![SideFeedback {
            hold: false,
            sink_limit: 1_400,
            stream_wait: false
        }],
        "after the install"
    );
    // The sink's path shrinks; its next Keep tells the ring face.
    receiver.set_side_max(1_200);
    fx.on_frame(2, up(ID, UpOp::Keep));
    assert_eq!(
        ring.feedback().last(),
        Some(&SideFeedback {
            hold: false,
            sink_limit: 1_200,
            stream_wait: false
        })
    );
    assert_eq!(ring.feedback().len(), 2);
    // A Keep the table does not pass on (within its burst it does; from a face that is no sink
    // it never does) tells nothing.
    fx.on_frame(9, up(ID, UpOp::Keep));
    assert_eq!(ring.feedback().len(), 2);
}

#[test]
fn a_ring_datagram_no_sink_has_room_for_is_held_with_the_ring_told_and_offered_again() {
    // The engine's half: a datagram from the ring that no sink has room for is **held**, not
    // dropped (the reader keeps it and reads nothing more of the ring until room returns), and the
    // ring face is told `hold`, so the writer stops and its `Latest` queue coalesces (the heap and
    // the host's tests). Offered again with room, it is routed, counted in once.
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let receiver = fx.app(2);
    let ring = fx.ring(3);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    fx.install(ID, 1, 2).unwrap();
    let told = ring.feedback().len();

    receiver.log.full.store(true, Ordering::Relaxed);
    assert_eq!(fx.on_frame(3, datagram(ID, 1)), SideOutcome::Held);
    let stats = fx.table.stats();
    assert_eq!(
        (
            stats.held_back,
            stats.sink_full,
            stats.frames_in,
            stats.frames_out
        ),
        (1, 0, 1, 0),
        "{stats:?}"
    );
    let fb = ring.feedback();
    assert!(
        fb.len() > told && fb[told..].iter().all(|f| f.hold),
        "{fb:?}"
    );
    // Still no room: held again, the hold told again (it stays fresh for the writer).
    let notes = ring.feedback().len();
    assert_eq!(
        fx.table.offer_held(FaceId(3), datagram(ID, 1), &fx.faces),
        SideOutcome::Held
    );
    assert_eq!(ring.feedback().len(), notes + 1);
    assert_eq!(ring.feedback().last().map(|f| f.hold), Some(true));
    assert_eq!(
        fx.table.stats().held_back,
        1,
        "one frame held once, however often it is offered again"
    );

    // The hold waker's look clears the hold when room is back; the frame offered again is
    // routed and not counted in a second time.
    assert_eq!(fx.table.release_holds(&fx.faces), (0, 1), "still no room");
    receiver.log.full.store(false, Ordering::Relaxed);
    assert_eq!(fx.table.release_holds(&fx.faces), (1, 0));
    assert_eq!(ring.feedback().last().map(|f| f.hold), Some(false));
    assert!(matches!(
        fx.table.offer_held(FaceId(3), datagram(ID, 1), &fx.faces),
        SideOutcome::Routed { delivered: 1, .. }
    ));
    assert_eq!(
        receiver.side().last().map(|r| r.frame.clone()),
        Some(datagram(ID, 1))
    );
    let stats = fx.table.stats();
    assert_eq!(
        (stats.frames_in, stats.frames_out, stats.sink_full),
        (1, 1, 0),
        "{stats:?}"
    );
    let cleared = ring.feedback().len();
    fx.on_frame(3, datagram(ID, 2));
    assert_eq!(
        ring.feedback().len(),
        cleared,
        "no note while nothing changes"
    );

    // A frame held past the bound is given up, counted `sink_full` as a drop at a full sink.
    assert_eq!(
        fx.table.give_up_held(FaceId(3)),
        SideOutcome::Dropped(SideDrop::SinkFull)
    );
    assert_eq!(fx.table.stats().sink_full, 1);
}

#[test]
fn the_waker_judges_a_held_frames_room_as_the_reader_does() {
    // The class hint says room, the frame's own answer does not (a local face's `queued < cap`
    // against `queued + len <= cap`, a link's quota): the waker must not clear the hold the
    // reader would set again at once, a flap every look.
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let receiver = fx.app(2);
    let ring = fx.ring(3);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    fx.install(ID, 1, 2).unwrap();
    receiver
        .log
        .no_room_for_frames
        .store(true, Ordering::Relaxed);
    assert_eq!(fx.on_frame(3, datagram(ID, 1)), SideOutcome::Held);
    let notes = ring.feedback().len();
    assert_eq!(
        fx.table.release_holds(&fx.faces),
        (0, 1),
        "the held frame has no room yet"
    );
    assert_eq!(ring.feedback().len(), notes, "no hold:false told");
    receiver
        .log
        .no_room_for_frames
        .store(false, Ordering::Relaxed);
    assert_eq!(fx.table.release_holds(&fx.faces), (1, 0));
}

#[test]
fn a_held_frame_offered_again_is_charged_to_the_source_rate_once() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let receiver = fx.app(2);
    let _ring = fx.ring(3);
    fx.table
        .bind_ring(
            SideId(ID),
            FaceId(1),
            FaceId(3),
            b"ring-a",
            Some(SideRate { bytes_per_sec: 100 }),
        )
        .unwrap();
    fx.install(ID, 1, 2).unwrap();
    receiver.log.full.store(true, Ordering::Relaxed);
    assert_eq!(fx.on_frame(3, datagram(ID, 1)), SideOutcome::Held);
    for _ in 0..3 {
        assert_eq!(
            fx.table.offer_held(FaceId(3), datagram(ID, 1), &fx.faces),
            SideOutcome::Held
        );
    }
    receiver.log.full.store(false, Ordering::Relaxed);
    assert!(matches!(
        fx.table.offer_held(FaceId(3), datagram(ID, 1), &fx.faces),
        SideOutcome::Routed { delivered: 1, .. }
    ));
    // The bucket held two frames: the held one took one, once.
    assert!(matches!(
        fx.on_frame(3, datagram(ID, 2)),
        SideOutcome::Routed { delivered: 1, .. }
    ));
}

/// A held frame whose sink's hint says room but whose own answer never does is given up at
/// `RING_HOLD_WAIT` from when it was first held, without the hold flapping meanwhile. Every
/// sleep is a thousand times shorter here, so the waker looks at every turn.
#[tokio::test]
async fn a_held_frame_the_sink_never_takes_is_given_up_once_without_flapping() {
    let rt = WarpRuntime::new(1_000_000_000_000_000_000, Warp::All);
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = EngineBuilder::new(EngineConfig::default())
        .runtime(rt.clone())
        .face(s)
        .face(r)
        .face(ring)
        .build()
        .await
        .expect("engine build");
    e.fib().add_nexthop(&"/chan".parse().unwrap(), FaceId(1), 0);
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    session(&hr, &hs, "one", ID).await;
    eventually("the sink is installed", || e.side().sinks(SideId(ID)) == 1).await;
    let before = hring.feedback().len();
    hr.log.no_room_for_frames.store(true, Ordering::Relaxed);
    hring.inject(datagram(ID, 1));
    eventually("the held frame is given up", || {
        e.side().stats().sink_full == 1
    })
    .await;
    let stats = e.side().stats();
    let notes = hring.feedback().len() - before;
    assert_eq!(stats.held_back, 1, "{stats:?}");
    assert!(
        notes <= 4,
        "the hold flapped: {notes} notes {:?}",
        hring.feedback()
    );
}

#[test]
fn one_full_sink_does_not_hold_a_ring_datagram_a_second_sink_has_room_for() {
    // Only a datagram that **no** sink has room for is held: one full sink costs only its own
    // copy (`sink_full`), and the others, a local reader or another link, go on being given it.
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let slow = fx.app(2);
    let fast = fx.app(4);
    let ring = fx.ring(3);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    fx.install(ID, 1, 2).unwrap();
    fx.install(ID, 1, 4).unwrap();
    slow.log.full.store(true, Ordering::Relaxed);
    for tag in 0..3 {
        assert_eq!(
            fx.on_frame(3, datagram(ID, tag)),
            SideOutcome::Routed {
                sinks: 2,
                delivered: 1,
                dropped: 1
            }
        );
    }
    let got: Vec<u8> = fast
        .side()
        .iter()
        .map(|r| *r.frame.last().unwrap())
        .collect();
    assert_eq!(got, [0, 1, 2], "the sink with room got every frame");
    let stats = fx.table.stats();
    assert_eq!((stats.sink_full, stats.held_back), (3, 0), "{stats:?}");
    assert!(
        ring.feedback().iter().all(|f| !f.hold),
        "no hold while a sink has room: {:?}",
        ring.feedback()
    );
}

#[test]
fn a_ring_over_its_source_rate_drops_a_datagram_and_makes_a_stream_frame_wait() {
    let fx = Fx::new();
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let _ring = fx.ring(3);
    fx.table
        .bind_ring(
            SideId(ID),
            FaceId(1),
            FaceId(3),
            b"ring-a",
            Some(SideRate { bytes_per_sec: 100 }),
        )
        .unwrap();
    fx.install(ID, 1, 2).unwrap();

    assert!(matches!(
        fx.on_frame(3, datagram(ID, 1)),
        SideOutcome::Routed { delivered: 1, .. }
    ));
    assert!(matches!(
        fx.on_frame(3, datagram(ID, 2)),
        SideOutcome::Routed { delivered: 1, .. }
    ));
    // The bucket is spent: the datagram is dropped and counted against the source.
    assert_eq!(
        fx.on_frame(3, datagram(ID, 3)),
        SideOutcome::Dropped(SideDrop::SrcQuota)
    );
    let stats = fx.table.stats();
    assert_eq!(
        (stats.src_quota, stats.quota, stats.sink_full),
        (1, 0, 0),
        "{stats:?}"
    );

    // A stream frame waits for the source's tokens as it waits for a sink's room.
    let frame = stream_frame(ID, 1);
    assert!(!fx.table.stream_room(FaceId(3), &frame, &fx.faces));
    fx.advance(1);
    assert!(fx.table.stream_room(FaceId(3), &frame, &fx.faces));
}

#[test]
fn a_pinned_relay_writer_sink_lapses_with_its_face_and_never_by_ttl() {
    let fx = Fx::new();
    let _source = fx.app(1);
    let writer = fx.app(4);
    fx.table
        .install_pinned(SideId(ID), FaceId(1), FaceId(4))
        .unwrap();
    assert_eq!(fx.table.sinks(SideId(ID)), 1);

    // No TTL: an hour on, past every clamp, and the sweep takes nothing.
    fx.advance(3_600);
    assert_eq!(fx.table.sweep(fx.table.now()), 0);
    assert_eq!(fx.table.sinks(SideId(ID)), 1);
    assert_eq!(fx.table.stats().sinks_lapsed, 0);
    assert!(matches!(
        fx.on_frame(1, datagram(ID, 1)),
        SideOutcome::Routed { delivered: 1, .. }
    ));
    assert_eq!(writer.side().len(), 1);

    // Nobody sends it `Keep`s, and its own `UP` records are not a sink's management: a
    // writer face that sent an `Unsub` cannot remove its pin.
    assert_eq!(
        fx.on_frame(4, up(ID, UpOp::Unsub)),
        SideOutcome::Dropped(SideDrop::WrongSource)
    );
    assert_eq!(fx.table.sinks(SideId(ID)), 1);

    // The stream lane waits for room on it as for a link.
    let frame = stream_frame(ID, 1);
    assert!(fx.table.stream_room(FaceId(1), &frame, &fx.faces));
    writer.log.full.store(true, Ordering::Relaxed);
    assert!(!fx.table.stream_room(FaceId(1), &frame, &fx.faces));
    writer.log.full.store(false, Ordering::Relaxed);

    // It goes with its face, and the route with its last sink.
    fx.faces.remove(FaceId(4));
    fx.table.remove_face(FaceId(4));
    assert!(fx.table.list().is_empty());
    assert_eq!(fx.table.stats().sinks, 0);
}

#[test]
fn a_pinned_sink_counts_in_every_cap() {
    let fx = Fx::limits(SideLimits {
        routes: 3,
        per_source_face: 2,
        sinks_per_route: 1,
        per_sink_face: 1,
        ..SideLimits::default()
    });
    for id in 1..=5 {
        let _ = fx.app(id);
    }
    fx.table
        .install_pinned(SideId(1), FaceId(1), FaceId(2))
        .unwrap();
    assert_eq!(
        fx.table.install_pinned(SideId(1), FaceId(1), FaceId(3)),
        Err(SideRefusal::SinkCap)
    );
    assert_eq!(
        fx.table.install_pinned(SideId(2), FaceId(1), FaceId(2)),
        Err(SideRefusal::SinkFaceFull)
    );
    fx.table
        .install_pinned(SideId(2), FaceId(1), FaceId(3))
        .unwrap();
    assert_eq!(
        fx.table.install_pinned(SideId(3), FaceId(1), FaceId(4)),
        Err(SideRefusal::SourceFull)
    );
    fx.table
        .install_pinned(SideId(3), FaceId(5), FaceId(4))
        .unwrap();
    assert_eq!(
        fx.table.install_pinned(SideId(4), FaceId(5), FaceId(4)),
        Err(SideRefusal::TableFull)
    );
    // A face that is both source and sink of a route is a loop, pinned or not.
    assert_eq!(
        fx.table.install_pinned(SideId(9), FaceId(5), FaceId(5)),
        Err(SideRefusal::SinkIsSource)
    );
}

// ---- engine level ----

fn name(tail: &str) -> Name {
    format!("/chan/{tail}").parse().unwrap()
}

fn labelled_data(tail: &str, id: u64, ttl_secs: u16) -> Bytes {
    encode_lp_with_headers(
        &DataBuilder::new(name(tail), b"session").sign_digest_sha256(),
        &LpHeaders {
            side_route: Some(SideRoute { id, ttl_secs }),
            ..LpHeaders::default()
        },
    )
}

async fn engine(faces: Vec<TestFace>) -> (ForwarderEngine, ShutdownHandle) {
    let mut b = EngineBuilder::new(EngineConfig::default());
    for f in faces {
        b = b.face(f);
    }
    let (engine, shutdown) = b.build().await.expect("engine build");
    engine
        .fib()
        .add_nexthop(&"/chan".parse().unwrap(), FaceId(1), 0);
    (engine, shutdown)
}

async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..600 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never: {what}");
}

/// A receiver asks for `/chan/<tail>`, the registrant (the face the Interest goes out of)
/// answers with the session Data labelled `id`; returns what the receiver was sent.
async fn session(receiver: &Handle, registrant: &Handle, tail: &str, id: u64) -> Bytes {
    let before = receiver.sent().len();
    let asked = registrant.sent().len();
    receiver.inject(
        InterestBuilder::new(name(tail))
            .lifetime(Duration::from_secs(4))
            .build(),
    );
    for _ in 0..400 {
        if registrant.sent().len() > asked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    registrant.inject(labelled_data(tail, id, 300));
    receiver.wait_sent(before + 1).await.pop().unwrap()
}

fn source_of(engine: &ForwarderEngine, id: u64) -> Option<FaceId> {
    engine
        .side()
        .list()
        .into_iter()
        .find(|r| r.id == id)
        .map(|r| r.source)
}

#[tokio::test]
async fn a_session_data_from_the_registrant_installs_a_route_sourced_by_the_ring() {
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = engine(vec![s, r, ring]).await;
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();

    let data = session(&hr, &hs, "one", ID).await;
    assert!(
        is_lp_packet(&data),
        "the receiver is told the route (the header goes on)"
    );
    eventually("the route is installed", || source_of(&e, ID).is_some()).await;
    assert_eq!(
        source_of(&e, ID),
        Some(FaceId(3)),
        "the ring, not the face the Data came on"
    );

    // A frame the ring carries reaches the receiver, the registrant's own is wrong_source.
    hring.inject(datagram(ID, 1));
    assert_eq!(hr.wait_side(1).await[0].frame, datagram(ID, 1));
    hs.inject(datagram(ID, 2));
    eventually("the registrant's frame was dropped", || {
        e.side().stats().wrong_source == 1
    })
    .await;
    assert_eq!(hr.side().len(), 1);
}

#[tokio::test]
async fn a_stream_frame_from_the_ring_is_held_at_a_full_sink_and_not_dropped() {
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = engine(vec![s, r, ring]).await;
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    session(&hr, &hs, "one", ID).await;
    eventually("the sink is installed", || e.side().sinks(SideId(ID)) == 1).await;

    hr.log.full.store(true, Ordering::Relaxed);
    for i in 0..5 {
        hring.inject_stream(stream_frame(ID, i));
    }
    eventually("the first stream frame is held", || {
        e.side().stats().stream_held == 1
    })
    .await;
    let held = e.side().stats();
    assert_eq!(
        (held.frames_in, held.sink_full, held.stream_stalled),
        (0, 0, 0),
        "the lane took no more while it held one, and nothing was lost: {held:?}"
    );

    hr.log.full.store(false, Ordering::Relaxed);
    let got = hr.wait_side(5).await;
    let order: Vec<u8> = got.iter().map(|r| *r.frame.last().unwrap()).collect();
    assert_eq!(order, [0, 1, 2, 3, 4]);
    let stats = e.side().stats();
    assert_eq!((stats.sink_full, stats.stream_stalled), (0, 0), "{stats:?}");
}

/// The wait for a sink is bounded, and what is demoted is the sink, never the ring that
/// feeds it: the ring's other sink goes on being given every frame, and the penalty of the
/// sink doubles as a link's does.
#[tokio::test]
async fn the_sink_that_does_not_drain_is_demoted_after_the_hold_bound_and_the_ring_reader_is_not() {
    let rt = WarpRuntime::new(1_000_000_000_000_000_000, Warp::All);
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ok, hok) = face(5, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = EngineBuilder::new(EngineConfig::default())
        .runtime(rt.clone())
        .face(s)
        .face(r)
        .face(ok)
        .face(ring)
        .build()
        .await
        .expect("engine build");
    e.fib().add_nexthop(&"/chan".parse().unwrap(), FaceId(1), 0);
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    session(&hr, &hs, "one", ID).await;
    eventually("the sink is installed", || e.side().sinks(SideId(ID)) == 1).await;
    // A second receiver of the same route, which drains.
    e.side()
        .install(SideId(ID), FaceId(1), FaceId(5), Duration::from_secs(300))
        .unwrap();

    hr.log.full.store(true, Ordering::Relaxed);
    for i in 0..5 {
        hring.inject_stream(stream_frame(ID, i));
    }
    eventually("the five frames were routed", || {
        e.side().stats().frames_in == 5
    })
    .await;
    let stats = e.side().stats();
    assert_eq!(
        (
            stats.stream_held,
            stats.stream_stalled,
            stats.stream_demoted,
            stats.sink_full
        ),
        (1, 1, 1, 5),
        "one wait of the bound, then the full sink loses frames without a wait: {stats:?}"
    );
    let order: Vec<u8> = hok
        .wait_side(5)
        .await
        .iter()
        .map(|r| *r.frame.last().unwrap())
        .collect();
    assert_eq!(order, [0, 1, 2, 3, 4], "the sink with room lost nothing");

    // The ring is read as before: the next penalty is the sink's, twice as long.
    rt.advance(Duration::from_secs(61));
    hring.inject_stream(stream_frame(ID, 5));
    eventually("the sixth frame was routed", || {
        e.side().stats().frames_in == 6
    })
    .await;
    let stats = e.side().stats();
    assert_eq!(
        (
            stats.stream_held,
            stats.stream_stalled,
            stats.stream_demoted
        ),
        (2, 2, 2),
        "{stats:?}"
    );
    rt.advance(Duration::from_secs(61));
    hring.inject_stream(stream_frame(ID, 6));
    eventually("the seventh frame was routed", || {
        e.side().stats().frames_in == 7
    })
    .await;
    let stats = e.side().stats();
    assert_eq!(
        (stats.stream_held, stats.stream_demoted),
        (2, 2),
        "{stats:?}"
    );
    assert_eq!(hok.wait_side(7).await.len(), 7);
}

#[tokio::test]
async fn head_of_line_is_per_channel_not_per_link() {
    let (s, hs) = face(1, FaceKind::App);
    let (ra, hra) = face(2, FaceKind::App);
    let (rb, hrb) = face(5, FaceKind::App);
    let (ring_a, hring_a) = ring_face(3);
    let (ring_b, hring_b) = ring_face(4);
    let (e, _sd) = engine(vec![s, ra, rb, ring_a, ring_b]).await;
    let (a, b) = (ID, OTHER);
    e.side()
        .bind_ring(SideId(a), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    e.side()
        .bind_ring(SideId(b), FaceId(1), FaceId(4), b"ring-b", None)
        .unwrap();
    session(&hra, &hs, "a", a).await;
    session(&hrb, &hs, "b", b).await;
    eventually("both routes", || {
        e.side().sinks(SideId(a)) == 1 && e.side().sinks(SideId(b)) == 1
    })
    .await;

    // Channel A's sink does not drain: A's lane holds its frames. B's lane flows.
    hra.log.full.store(true, Ordering::Relaxed);
    for i in 0..3 {
        hring_a.inject_stream(stream_frame(a, i));
    }
    eventually("channel A is held", || e.side().stats().stream_held == 1).await;
    for i in 0..3 {
        hring_b.inject_stream(stream_frame(b, i));
    }
    let got = hrb.wait_side(3).await;
    let order: Vec<u8> = got.iter().map(|r| *r.frame.last().unwrap()).collect();
    assert_eq!(order, [0, 1, 2], "the other channel's stream frames flowed");
    assert!(hra.side().is_empty(), "A's are still held");
    assert_eq!(e.side().stats().stream_held, 1, "B's never waited");

    hra.log.full.store(false, Ordering::Relaxed);
    assert_eq!(hra.wait_side(3).await.len(), 3);
}

/// What a pass hands a sink is ended with one `forward_side_flush`, after the frames and
/// once the ring's reader has nothing more to take: both lanes.
#[tokio::test]
async fn a_pass_of_frames_from_the_ring_is_flushed_at_its_sinks_after_the_last_frame() {
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = engine(vec![s, r, ring]).await;
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    session(&hr, &hs, "one", ID).await;
    eventually("the sink is installed", || e.side().sinks(SideId(ID)) == 1).await;

    for i in 0..20 {
        hring.inject(datagram(ID, i));
    }
    hr.wait_side(20).await;
    eventually("the datagram pass was flushed", || {
        hr.flushes().last() == Some(&20)
    })
    .await;
    let flushes = hr.flushes();
    assert!(
        flushes.windows(2).all(|w| w[0] <= w[1]) && flushes.iter().all(|n| *n > 0),
        "a flush follows frames it ends: {flushes:?}"
    );

    for i in 20..30 {
        hring.inject_stream(stream_frame(ID, i));
    }
    hr.wait_side(30).await;
    eventually("the stream pass was flushed", || {
        hr.flushes().last() == Some(&30)
    })
    .await;
    // A face that is no ring is never flushed: the app sender's frames went nowhere to flush.
    assert!(hs.flushes().is_empty());
}

/// While the stream lane holds a frame for room at a sink, the ring face is told so (the
/// relay's declared hold, SHAPES-RING §3.5: the forwarder's wait is not a stall of its reader),
/// told again at least once a second, and told when the wait ends. Every note carries the
/// route's whole state.
#[tokio::test]
async fn the_stream_lane_declares_its_wait_to_the_ring_refreshes_it_and_clears_it() {
    let rt = WarpRuntime::new(1_000_000_000_000_000_000, Warp::Frozen);
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = EngineBuilder::new(EngineConfig::default())
        .runtime(rt.clone())
        .face(s)
        .face(r)
        .face(ring)
        .build()
        .await
        .expect("engine build");
    e.fib().add_nexthop(&"/chan".parse().unwrap(), FaceId(1), 0);
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    hr.set_side_max(1_300);
    session(&hr, &hs, "one", ID).await;
    eventually("the sink is installed", || e.side().sinks(SideId(ID)) == 1).await;
    let waiting = |h: &Handle| h.feedback().iter().filter(|f| f.stream_wait).count();
    assert_eq!(waiting(&hring), 0, "nothing is waited for yet");

    hr.log.full.store(true, Ordering::Relaxed);
    hring.inject_stream(stream_frame(ID, 1));
    eventually("the wait is declared", || waiting(&hring) == 1).await;
    let first = hring
        .feedback()
        .into_iter()
        .rfind(|f| f.stream_wait)
        .unwrap();
    assert_eq!(
        first,
        SideFeedback {
            hold: false,
            sink_limit: 1_300,
            stream_wait: true
        },
        "the note carries the route's state"
    );

    // Less than a second on: no refresh. A second on: one more, and again.
    rt.advance(Duration::from_millis(500));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(waiting(&hring), 1, "no note before the second is up");
    rt.advance(Duration::from_millis(600));
    eventually("the wait is refreshed", || waiting(&hring) == 2).await;
    rt.advance(Duration::from_millis(1_100));
    eventually("and refreshed again", || waiting(&hring) == 3).await;

    // Room: the frame goes and the wait is cleared.
    hr.log.full.store(false, Ordering::Relaxed);
    hr.wait_side(1).await;
    eventually("the wait is cleared", || {
        hring.feedback().last().is_some_and(|f| !f.stream_wait)
    })
    .await;
    assert_eq!(waiting(&hring), 3, "no note while nothing waits");
    assert_eq!(hring.feedback().last().unwrap().sink_limit, 1_300);
}

/// A datagram from the ring that no sink has room for is held by the ring's reader (which reads
/// nothing more of the ring meanwhile) and sets the hold, and the ring's author then sends nothing
/// (the carrier refuses its datagrams `Full` while the hold is set): so the hold must be cleared,
/// and the reader resumed, **when room returns**, by the table's hold waker, with no further
/// frame from the ring and not by the 1 s sweep (frozen here: its sleep never ends within the
/// test). The held frame is the next one the sink gets, then what the ring holds behind it.
#[tokio::test]
async fn the_hold_clears_within_milliseconds_of_room_returning_with_no_further_frame() {
    let rt = WarpRuntime::new(1_000_000_000_000_000_000, Warp::Frozen);
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = EngineBuilder::new(EngineConfig::default())
        .runtime(rt.clone())
        .face(s)
        .face(r)
        .face(ring)
        .build()
        .await
        .expect("engine build");
    e.fib().add_nexthop(&"/chan".parse().unwrap(), FaceId(1), 0);
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    session(&hr, &hs, "one", ID).await;
    eventually("the sink is installed", || e.side().sinks(SideId(ID)) == 1).await;
    let held = |h: &Handle| h.feedback().last().is_some_and(|f| f.hold);

    hr.log.full.store(true, Ordering::Relaxed);
    hring.inject(datagram(ID, 1));
    eventually("the datagram is held and the hold set", || {
        e.side().stats().held_back == 1 && held(&hring)
    })
    .await;
    // A writer that ignored the hold: its frame stays in the ring, unread, behind the held one.
    hring.inject(datagram(ID, 2));
    // Still no room: still held, the waker does not tell the face again and again, and the
    // reader takes nothing more from the ring.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(held(&hring), "no room yet: still held");
    let notes = hring.feedback().len();
    let stats = e.side().stats();
    assert_eq!(
        (stats.frames_in, stats.sink_full, hr.side().len()),
        (1, 0, 0),
        "the reader holds the first frame and reads no other: {stats:?}"
    );

    hr.log.full.store(false, Ordering::Relaxed);
    let back = std::time::Instant::now();
    while held(&hring) {
        assert!(
            back.elapsed() < Duration::from_millis(100),
            "the hold was not cleared within 100 ms of room returning: {:?}",
            hring.feedback()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let fb = hring.feedback();
    assert_eq!(fb.len(), notes + 1, "one note clears it: {fb:?}");
    let got: Vec<u8> = hr
        .wait_side(2)
        .await
        .iter()
        .map(|r| *r.frame.last().unwrap())
        .collect();
    assert_eq!(got, [1, 2], "the held frame first, then the ring's next");
    let stats = e.side().stats();
    assert_eq!(
        (stats.frames_in, stats.sink_full),
        (2, 0),
        "the held frame counted in once, nothing lost: {stats:?}"
    );
}

/// The reader that holds a ring datagram looks for room itself first, yielding between looks
/// (the schedule of a local sender told `Full`, `ROOM_YIELDS`), and only then parks on the hold
/// waker: a link's datagram buffer drains in well under the waker's first sleep (1 ms), and a
/// reader that waited for it left the link idle most of each round (R33: 1 KiB `Latest` over the
/// ring at 23 % of a node with no ring host). Here no sleep of the engine ever ends, so the waker
/// never looks: the sink has room again at the look after the one that held the frame, and the
/// frame goes on the reader's own looks.
#[tokio::test]
async fn a_held_ring_datagram_goes_on_the_readers_own_looks_before_the_wakers_first_sleep() {
    let rt = WarpRuntime::new(1_000_000_000_000_000_000, Warp::Stopped);
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, hring) = ring_face(3);
    let (e, _sd) = EngineBuilder::new(EngineConfig::default())
        .runtime(rt.clone())
        .face(s)
        .face(r)
        .face(ring)
        .build()
        .await
        .expect("engine build");
    e.fib().add_nexthop(&"/chan".parse().unwrap(), FaceId(1), 0);
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    session(&hr, &hs, "one", ID).await;
    eventually("the sink is installed", || e.side().sinks(SideId(ID)) == 1).await;

    hr.log.no_room_looks.store(1, Ordering::Relaxed);
    hring.inject(datagram(ID, 1));
    let got = hr.wait_side(1).await;
    assert_eq!(got[0].frame, datagram(ID, 1));
    let stats = e.side().stats();
    assert_eq!(
        (stats.held_back, stats.frames_in, stats.sink_full),
        (1, 1, 0),
        "held once, then sent on the reader's next look: {stats:?}"
    );
}

// ---- review fixes ----

/// A ring's reader face that is never empty and never waits: a hostile writer that out-produces
/// the reader (a real ring's `recv_bytes` returns `Ready` while its lane has frames, with no
/// tokio resource in between to spend the task's budget). Every frame is the same one.
struct Flood {
    id: FaceId,
    lane: bool,
    frame: Bytes,
    armed: std::sync::atomic::AtomicBool,
    start: tokio::sync::Notify,
    remaining: Arc<AtomicU64>,
}

impl Flood {
    async fn next(&self) -> Result<Bytes, ndn_transport::FaceError> {
        while !self.armed.load(Ordering::Relaxed) {
            self.start.notified().await;
        }
        let took = self
            .remaining
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        if took.is_ok() {
            Ok(self.frame.clone())
        } else {
            std::future::pending().await
        }
    }
}

struct Shared(Arc<Flood>);

impl ndn_transport::Transport for Shared {
    fn id(&self) -> FaceId {
        self.0.id
    }
    fn kind(&self) -> FaceKind {
        FaceKind::Shm
    }
    fn side_frame_max(&self) -> usize {
        46
    }
    fn side_carries(&self, class: SideClass) -> bool {
        class == SideClass::Datagram
    }
    fn side_stream_lane(&self) -> bool {
        self.0.lane
    }
    async fn send_bytes(&self, _w: Bytes) -> Result<(), ndn_transport::FaceError> {
        Ok(())
    }
    async fn recv_bytes(&self) -> Result<Bytes, ndn_transport::FaceError> {
        if self.0.lane {
            std::future::pending().await
        } else {
            self.0.next().await
        }
    }
    async fn recv_side_stream(&self) -> Result<Bytes, ndn_transport::FaceError> {
        self.0.next().await
    }
}

/// A flood of frames that deliver nothing (here: another channel's id, `wrong_source`) does not
/// pin the runtime's thread: the reader yields after each batch it took, whether or not a
/// frame was delivered, so another task runs while the flood is on; and removing the face (what
/// `ring-detach` does) stops the reader under the flood.
async fn a_flood_that_delivers_nothing_does_not_starve_the_runtime(lane: bool) {
    let remaining = Arc::new(AtomicU64::new(5_000_000));
    let wrong = if lane {
        stream_frame(OTHER, 1)
    } else {
        datagram(OTHER, 1)
    };
    let flood = Arc::new(Flood {
        id: FaceId(3),
        lane,
        frame: wrong,
        armed: std::sync::atomic::AtomicBool::new(false),
        start: tokio::sync::Notify::new(),
        remaining: Arc::clone(&remaining),
    });
    let (s, _hs) = face(1, FaceKind::App);
    let (e, _sd) = EngineBuilder::new(EngineConfig::default())
        .face(s)
        .face(Shared(Arc::clone(&flood)))
        .build()
        .await
        .expect("engine build");
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    // Another task of this (current-thread) runtime, which says how much of the flood was left
    // the second time it ran.
    let ticks = Arc::new(AtomicU64::new(0));
    let left_at_second_tick = Arc::new(AtomicU64::new(u64::MAX));
    let canary = {
        let (ticks, left, remaining) = (
            Arc::clone(&ticks),
            Arc::clone(&left_at_second_tick),
            Arc::clone(&remaining),
        );
        tokio::spawn(async move {
            loop {
                tokio::task::yield_now().await;
                if ticks.fetch_add(1, Ordering::Relaxed) == 1 {
                    left.store(remaining.load(Ordering::Relaxed), Ordering::Relaxed);
                }
            }
        })
    };
    tokio::task::yield_now().await;
    flood.armed.store(true, Ordering::Relaxed);
    flood.start.notify_waiters();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        ticks.load(Ordering::Relaxed) >= 2,
        "another task never ran: the reader held the thread (lane: {lane})"
    );
    let left = left_at_second_tick.load(Ordering::Relaxed);
    assert!(
        left > 4_000_000,
        "another task first ran when only {left} of 5,000,000 frames were left: the reader \
         took the flood in one go (lane: {lane})"
    );
    // Removing the face stops the reader, flood or not.
    e.remove_face(FaceId(3));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let a = remaining.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let b = remaining.load(Ordering::Relaxed);
    assert_eq!(
        a, b,
        "the reader took frames after its face was removed (lane: {lane})"
    );
    assert!(e.side().stats().wrong_source > 0);
    canary.abort();
}

#[tokio::test]
async fn a_flood_of_wrong_id_datagrams_does_not_starve_the_runtime_and_a_removed_face_stops_it() {
    a_flood_that_delivers_nothing_does_not_starve_the_runtime(false).await;
}

#[tokio::test]
async fn a_flood_of_wrong_id_stream_frames_does_not_starve_the_runtime_and_a_removed_face_stops_it()
{
    a_flood_that_delivers_nothing_does_not_starve_the_runtime(true).await;
}

/// The registrant dying takes its rings with it: the bindings, the routes they feed, the count
/// the registrant held, and (through `take_orphan_rings`, which the engine drains) their faces.
#[test]
fn a_registrant_leaving_unbinds_its_rings_and_names_their_faces() {
    let fx = Fx::limits(SideLimits {
        rings_per_registrant: 1,
        ..SideLimits::default()
    });
    let _registrant = fx.app(1);
    let _receiver = fx.app(2);
    let _ring = fx.ring(3);
    let _other = fx.app(4);
    let _ring2 = fx.ring(5);
    let _ring3 = fx.ring(6);
    fx.bind(ID, 1, 3, b"ring-a").unwrap();
    fx.install(ID, 1, 2).unwrap();
    fx.bind(OTHER, 4, 5, b"ring-b").unwrap();
    assert_eq!(
        fx.bind(OTHER + 1, 1, 6, b"ring-c"),
        Err(SideRefusal::RingFull)
    );

    fx.faces.remove(FaceId(1));
    fx.table.remove_face(FaceId(1));
    assert!(
        fx.table.ring_binding(SideId(ID)).is_none(),
        "the registrant's binding went"
    );
    assert!(fx.sources().is_empty(), "and the route the ring fed");
    assert_eq!(
        fx.table.take_orphan_rings(),
        vec![FaceId(3)],
        "its ring's face is named"
    );
    assert!(fx.table.take_orphan_rings().is_empty(), "once");
    assert!(
        fx.table.ring_binding(SideId(OTHER)).is_some(),
        "another registrant's ring stays"
    );
    assert_eq!(fx.table.stats().rings, 1);
}

#[tokio::test]
async fn an_engine_removing_a_registrant_removes_the_faces_of_its_rings() {
    let (s, hs) = face(1, FaceKind::App);
    let (r, hr) = face(2, FaceKind::App);
    let (ring, _hring) = ring_face(3);
    let (e, _sd) = engine(vec![s, r, ring]).await;
    e.side()
        .bind_ring(SideId(ID), FaceId(1), FaceId(3), b"ring-a", None)
        .unwrap();
    session(&hr, &hs, "one", ID).await;
    eventually("the route", || source_of(&e, ID).is_some()).await;

    e.remove_face(FaceId(1));
    assert!(e.side().ring_binding(SideId(ID)).is_none());
    assert!(
        e.faces().get(FaceId(3)).is_none(),
        "the ring's face left the engine with its registrant"
    );
    assert_eq!(e.side().stats().rings, 0);
}
