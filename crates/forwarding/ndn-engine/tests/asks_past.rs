//! `ForwarderEngine::set_asks_past`: a consumer that looks for what others have gets no answer of
//! this node's own producer or Content Store, and nobody else notices: at the same name and time
//! the producer and the Content Store answer them as ever.

use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::{LpPacket, encode_lp_nack};
use ndn_packet::{Data, Interest, NackReason, Name};
use ndn_security::SecurityProfile;
use ndn_transport::{FaceId, FaceKind};
use tokio_util::sync::CancellationToken;

const LOOK: FaceId = FaceId(1);
const LOCAL: FaceId = FaceId(2);
const REMOTE: FaceId = FaceId(3);
const OWN: FaceId = FaceId(4);
const UP: FaceId = FaceId(5);
const FARTHER: FaceId = FaceId(6);

struct Rig {
    look: InProcHandle,
    local: InProcHandle,
    remote: InProcHandle,
    own: InProcHandle,
    up: InProcHandle,
    farther: InProcHandle,
    up_face: CancellationToken,
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
}

/// The own producer is the only next hop of `/ns/kept`; `/ns` leads upstream.
async fn rig() -> Rig {
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(SecurityProfile::Disabled)
        .build()
        .await
        .expect("engine builds");
    let up_face = CancellationToken::new();
    let add = |id, kind| {
        let (face, handle) = InProcFace::new_kind(id, 16, kind);
        let life = match id {
            UP => up_face.clone(),
            _ => CancellationToken::new(),
        };
        engine.add_face(face, life);
        handle
    };
    let rig = Rig {
        look: add(LOOK, FaceKind::App),
        local: add(LOCAL, FaceKind::App),
        remote: add(REMOTE, FaceKind::Udp),
        own: add(OWN, FaceKind::App),
        up: add(UP, FaceKind::Udp),
        farther: add(FARTHER, FaceKind::Udp),
        up_face,
        engine: engine.clone(),
        shutdown,
    };
    engine.set_asks_past(LOOK, Some(OWN));
    engine.fib().add_nexthop(&n("/ns/kept"), OWN, 0);
    engine.fib().add_nexthop(&n("/ns"), UP, 0);
    rig
}

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// An Interest, and Data that answers it.
struct Ask {
    name: Name,
    prefix: bool,
    data: Name,
}

impl Ask {
    fn wire(&self) -> Bytes {
        let mut b = InterestBuilder::new(self.name.clone())
            .must_be_fresh()
            .lifetime(Duration::from_secs(10));
        if self.prefix {
            b = b.can_be_prefix();
        }
        b.build()
    }

    fn answer(&self, content: &[u8]) -> Bytes {
        DataBuilder::new(self.data.clone(), content)
            .freshness(Duration::from_secs(60))
            .build()
    }
}

fn exact(name: &str) -> Ask {
    let (name, data) = (n(name), n(name));
    let prefix = false;
    Ask { name, prefix, data }
}

fn asks() -> [Ask; 2] {
    let newest = Ask {
        name: n("/ns/kept/newest"),
        prefix: true,
        data: n("/ns/kept/newest/v=3"),
    };
    [exact("/ns/kept/v=3"), newest]
}

fn bare(wire: Bytes) -> Bytes {
    match LpPacket::decode(wire.clone()) {
        Ok(lp) => lp.fragment.unwrap_or(wire),
        Err(_) => wire,
    }
}

async fn within(ms: u64, from: &InProcHandle) -> Option<Bytes> {
    let got = tokio::time::timeout(Duration::from_millis(ms), from.recv());
    got.await.ok()?
}

/// The Interest that comes to `at` soon.
async fn asked(at: &InProcHandle) -> Interest {
    let wire = within(2_000, at).await.expect("an Interest");
    Interest::decode(bare(wire)).expect("an Interest")
}

async fn answered(at: &InProcHandle) -> Bytes {
    let wire = within(2_000, at).await.expect("an answer");
    let data = Data::decode(bare(wire)).expect("a Data");
    data.content().cloned().unwrap_or_default()
}

async fn nothing(at: &InProcHandle) {
    let got = within(200, at).await;
    assert!(got.is_none(), "{got:?}");
}

/// While it looks upstream, local and remote askers of the same name are answered at once by the
/// own producer, then by the Content Store; it gets what upstream has, whatever was cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn others_are_answered_while_it_looks() {
    let rig = rig().await;
    for ask in asks() {
        rig.look.send(ask.wire()).await.unwrap();
        asked(&rig.up).await;
        for other in [&rig.local, &rig.remote] {
            other.send(ask.wire()).await.unwrap();
        }
        // The own producer answers each time it is asked: the second of the two may come when the
        // first is answered and the Data is not in the Content Store yet.
        let producer = async {
            while rig.own.recv().await.is_some() {
                rig.own.send(ask.answer(b"held")).await.unwrap();
            }
        };
        let others = async {
            for other in [&rig.local, &rig.remote] {
                assert_eq!(answered(other).await, "held");
            }
        };
        tokio::select! {
            () = producer => panic!("the own producer's face closed"),
            () = others => {}
        }
        rig.local.send(ask.wire()).await.unwrap();
        assert_eq!(answered(&rig.local).await, "held", "cached");
        nothing(&rig.look).await;
        rig.up.send(ask.answer(b"new")).await.unwrap();
        assert_eq!(answered(&rig.look).await, "new");
        while within(100, &rig.own).await.is_some() {}

        // Neither of the two copies now in the Content Store answers it.
        rig.look.send(ask.wire()).await.unwrap();
        asked(&rig.up).await;
        nothing(&rig.look).await;
        rig.up.send(ask.answer(b"newer")).await.unwrap();
        assert_eq!(answered(&rig.look).await, "newer");
        nothing(&rig.own).await;
    }
    rig.shutdown.shutdown().await;
}

/// Another's Interest that waits already at the own producer isn't joined either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_does_not_join_one_asked_of_the_own_producer() {
    let rig = rig().await;
    for ask in asks() {
        rig.remote.send(ask.wire()).await.unwrap();
        asked(&rig.own).await;
        rig.look.send(ask.wire()).await.unwrap();
        asked(&rig.up).await;
        rig.own.send(ask.answer(b"held")).await.unwrap();
        assert_eq!(answered(&rig.remote).await, "held");
        nothing(&rig.look).await;
        rig.up.send(ask.answer(b"new")).await.unwrap();
        assert_eq!(answered(&rig.look).await, "new");
        nothing(&rig.remote).await;
    }
    rig.shutdown.shutdown().await;
}

/// One Data asked for by its full name comes from upstream alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_name_is_answered_from_upstream() {
    let rig = rig().await;
    let data = exact("/ns/kept/packet").answer(b"new");
    let digest = Data::decode(data.clone()).unwrap().implicit_digest();
    let ask = Ask {
        name: n("/ns/kept/packet").append_implicit_digest(digest),
        prefix: false,
        data: Name::root(),
    };
    rig.look.send(ask.wire()).await.unwrap();
    asked(&rig.up).await;
    rig.up.send(data).await.unwrap();
    assert_eq!(answered(&rig.look).await, "new");
    nothing(&rig.own).await;
    rig.shutdown.shutdown().await;
}

/// A Nack of its upstream goes to the next one, never to the own producer, then ends it alone:
/// who waits for the own producer goes on waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nack_ends_it_alone() {
    let rig = rig().await;
    rig.engine.fib().add_nexthop(&n("/ns"), FARTHER, 10);
    rig.engine.fib().add_nexthop(&n("/ns"), OWN, 20);
    let ask = exact("/ns/kept/v=3");
    rig.remote.send(ask.wire()).await.unwrap();
    asked(&rig.own).await;
    rig.look.send(ask.wire()).await.unwrap();
    for upstream in [&rig.up, &rig.farther] {
        let wire = bare(within(2_000, upstream).await.expect("asked next"));
        let nack = encode_lp_nack(NackReason::NoRoute, &wire);
        upstream.send(nack).await.unwrap();
    }
    let told = within(2_000, &rig.look).await.expect("told of it");
    assert!(LpPacket::decode(told).unwrap().nack.is_some());
    nothing(&rig.own).await;
    rig.own.send(ask.answer(b"held")).await.unwrap();
    assert_eq!(answered(&rig.remote).await, "held");
    rig.shutdown.shutdown().await;
}

/// Its Interest come back by a loop is dropped: the own producer would answer it by a detour.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_that_comes_back_is_a_loop() {
    let rig = rig().await;
    rig.look.send(exact("/ns/kept/v=3").wire()).await.unwrap();
    let wire = within(2_000, &rig.up).await.expect("asked upstream");
    rig.remote.send(bare(wire)).await.unwrap();
    nothing(&rig.own).await;
    rig.shutdown.shutdown().await;
}

/// Its upstream gone, it is asked of the next one, never of the own producer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asked_again_it_is_still_past_the_own_producer() {
    let rig = rig().await;
    rig.engine.fib().add_nexthop(&n("/ns"), OWN, 5);
    rig.engine.fib().add_nexthop(&n("/ns"), FARTHER, 10);
    let ask = exact("/ns/kept/v=3");
    rig.look.send(ask.wire()).await.unwrap();
    asked(&rig.up).await;
    rig.up_face.cancel();
    asked(&rig.farther).await;
    rig.farther.send(ask.answer(b"new")).await.unwrap();
    assert_eq!(answered(&rig.look).await, "new");
    nothing(&rig.own).await;
    rig.shutdown.shutdown().await;
}

/// Nobody upstream: it is told at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_nobody_else_to_ask_it_is_told() {
    let rig = rig().await;
    rig.engine.fib().remove_nexthop(&n("/ns"), UP);
    rig.look.send(exact("/ns/kept/v=3").wire()).await.unwrap();
    let told = within(2_000, &rig.look).await.expect("told of it");
    assert!(LpPacket::decode(told).unwrap().nack.is_some());
    nothing(&rig.own).await;
    rig.shutdown.shutdown().await;
}
