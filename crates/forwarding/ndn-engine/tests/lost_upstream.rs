//! An Interest went to one upstream, and that face is gone: nobody is left to answer it. The
//! forwarder asks whoever else the name is routed to, by itself; with nobody to ask it says
//! nothing, and the Interest asked again goes out as soon as there is somebody (two devices that
//! dial each other at once close one of their two links: what was said and asked over that one
//! goes over the other).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_packet::encode::{InterestBuilder, encode_data_unsigned};
use ndn_packet::lp::LpPacket;
use ndn_packet::{Interest, Name};
use ndn_strategy::{
    BestRouteStrategy, ErasedStrategy, MulticastStrategy, Strategy, StrategyContext,
};
use ndn_transport::{FaceError, FaceId, FaceKind, FacePersistency, ForwardingAction, Transport};
use smallvec::{SmallVec, smallvec};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const APP: FaceId = FaceId(1);
const LOST: FaceId = FaceId(2);
const KEPT: FaceId = FaceId(3);
const SOON: Duration = Duration::from_secs(1);
/// Past the window within which a repeat is held back, far within the Interest's lifetime.
const A_WHILE: Duration = Duration::from_millis(100);

fn strategies() -> [Arc<dyn ErasedStrategy>; 2] {
    [
        Arc::new(MulticastStrategy::new()),
        Arc::new(BestRouteStrategy::new()),
    ]
}

/// An in-process pipe standing for a link.
struct Link(InProcFace);

impl Transport for Link {
    fn id(&self) -> FaceId {
        self.0.id()
    }
    fn kind(&self) -> FaceKind {
        FaceKind::Udp
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        self.0.recv_bytes().await
    }
    async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError> {
        self.0.send_bytes(wire).await
    }
}

struct Rig {
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
    prefix: Name,
    app: InProcHandle,
}

impl Rig {
    async fn new(strategy: Arc<dyn ErasedStrategy>, room: usize) -> Rig {
        let (app, app_end) = InProcFace::new(APP, room);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(app)
            .build()
            .await
            .unwrap();
        let prefix: Name = "/group".parse().unwrap();
        engine.strategy_table().insert(&prefix, strategy);
        Rig {
            engine,
            shutdown,
            prefix,
            app: app_end,
        }
    }

    /// A link the prefix is routed to.
    fn upstream(&self, id: FaceId, cost: u32, room: usize) -> InProcHandle {
        let (face, end) = InProcFace::new(id, room);
        self.add(Link(face), cost);
        end
    }

    fn add(&self, face: impl Transport, cost: u32) {
        let (id, cancel) = (face.id(), CancellationToken::new());
        self.engine
            .add_face_with_persistency(face, cancel, FacePersistency::Persistent);
        self.engine.fib().add_nexthop(&self.prefix, id, cost);
    }

    fn ask(&self, name: &str) -> InterestBuilder {
        InterestBuilder::new(self.prefix.clone().append(name)).lifetime(Duration::from_secs(4))
    }
}

async fn asked(at: &InProcHandle) -> Option<Interest> {
    let wire = timeout(SOON, at.recv()).await.ok()??;
    let bare = LpPacket::decode(wire.clone()).ok().and_then(|p| p.fragment);
    Some(Interest::decode(bare.unwrap_or(wire)).unwrap())
}

async fn silent(at: &InProcHandle) -> bool {
    timeout(A_WHILE, at.recv()).await.is_err()
}

/// Its connection ends, and its routes stay as a persistent face's do; or it is removed, routes
/// and all.
#[tokio::test]
async fn what_waits_on_a_face_that_is_gone_is_asked_of_another() {
    for strategy in strategies() {
        for removed in [true, false] {
            let what = format!("{}, removed: {removed}", strategy.name());
            let rig = Rig::new(Arc::clone(&strategy), 16).await;
            let lost = rig.upstream(LOST, 0, 16);
            rig.app.send(rig.ask("state").build()).await.unwrap();
            let first = asked(&lost).await.expect("asked at first");
            let kept = rig.upstream(KEPT, 10, 16);

            if removed {
                rig.engine.remove_face(LOST);
            }
            drop(lost);
            let again = asked(&kept).await;
            let again = again.unwrap_or_else(|| panic!("{what}: nobody else was asked"));
            assert_eq!(again.name, first.name, "{what}");
            // Who is at the other end may still know the first from the face that is gone, and
            // would take the same nonce for a loop.
            assert_ne!(again.nonce(), first.nonce(), "{what}");
            assert!(silent(&kept).await, "{what}: asked more than once");

            let data = encode_data_unsigned(&again.name, b"here");
            kept.send(data.clone()).await.unwrap();
            let got = timeout(SOON, rig.app.recv()).await.unwrap();
            assert_eq!(got, Some(data), "{what}: who asked has the answer");
            rig.shutdown.shutdown().await;
        }
    }
}

/// The connection of a persistent face has ended, and nobody else is there until just before it is
/// removed: what waited on it is asked of another then, and what was sent to it in between, as its
/// routes still led there.
#[tokio::test]
async fn what_waits_on_a_face_that_ended_is_asked_of_another_as_it_is_removed() {
    for strategy in strategies() {
        let what = strategy.name().to_string();
        let rig = Rig::new(strategy, 16).await;
        let lost = rig.upstream(LOST, 0, 16);
        rig.app.send(rig.ask("before").build()).await.unwrap();
        assert!(asked(&lost).await.is_some(), "{what}: asked at first");
        drop(lost);
        while rig.engine.faces().get(LOST).is_some() {
            tokio::task::yield_now().await;
        }
        rig.app.send(rig.ask("after").build()).await.unwrap();
        assert!(silent(&rig.app).await, "{what}: told that there is nothing");
        let kept = rig.upstream(KEPT, 10, 16);
        rig.engine.remove_face(LOST);
        let mut names = HashSet::new();
        while let Some(i) = asked(&kept).await {
            assert!(names.insert(i.name.to_string()), "{what}: {} twice", i.name);
        }
        let both = ["before", "after"].map(|n| rig.prefix.clone().append(n).to_string());
        assert_eq!(names, HashSet::from(both), "{what}");
        rig.shutdown.shutdown().await;
    }
}

/// A program that answers each asker on its own, and is started again: it is asked for each who
/// waits, by the nonce it knows them by.
#[tokio::test]
async fn a_program_started_again_is_asked_for_each_who_waits() {
    for strategy in strategies() {
        let what = strategy.name().to_string();
        let rig = Rig::new(strategy, 16).await;
        let (other, other_end) = InProcFace::new(FaceId(9), 16);
        rig.engine.add_face(other, CancellationToken::new());
        let (gone, gone_end) = InProcFace::new(LOST, 16);
        rig.add(gone, 0);
        let mut nonces = HashSet::new();
        for asker in [&rig.app, &other_end] {
            asker.send(rig.ask("state").build()).await.unwrap();
            nonces.insert(asked(&gone_end).await.unwrap().nonce());
        }
        assert_eq!(nonces.len(), 2, "{what}: each asked at first");

        let (new, new_end) = InProcFace::new(KEPT, 16);
        rig.add(new, 10);
        rig.engine.remove_face(LOST);
        let mut again = HashSet::new();
        for _ in 0..2 {
            let i = asked(&new_end).await;
            again.insert(i.unwrap_or_else(|| panic!("{what}: not asked")).nonce());
        }
        assert_eq!(again, nonces, "{what}");
        assert!(silent(&new_end).await, "{what}: asked more than once");
        rig.shutdown.shutdown().await;
    }
}

/// Nobody is left to ask. Who asked is not told that there is nothing: a program takes that for
/// an answer, and a timeout for none.
#[tokio::test]
async fn with_nobody_else_it_waits_and_asked_again_leaves_as_soon_as_there_is_somebody() {
    for strategy in strategies() {
        let what = strategy.name().to_string();
        let rig = Rig::new(Arc::clone(&strategy), 16).await;
        let lost = rig.upstream(LOST, 0, 16);
        rig.app.send(rig.ask("state").build()).await.unwrap();
        assert!(asked(&lost).await.is_some(), "{what}: asked at first");
        rig.engine.remove_face(LOST);
        assert!(silent(&rig.app).await, "{what}: told that there is nothing");

        let kept = rig.upstream(KEPT, 0, 16);
        rig.app.send(rig.ask("state").build()).await.unwrap();
        assert!(
            asked(&kept).await.is_some(),
            "{what}: the Interest asked again waits on the face that is gone"
        );
        rig.shutdown.shutdown().await;
    }
}

/// An Interest for one face alone (`NextHopFaceId`) is not for another.
#[tokio::test]
async fn what_was_asked_of_one_face_alone_is_asked_of_no_other() {
    let rig = Rig::new(Arc::new(BestRouteStrategy::new()), 16).await;
    rig.engine.set_local_fields(APP, true);
    let lost = rig.upstream(LOST, 0, 16);
    let kept = rig.upstream(KEPT, 10, 16);
    let pinned = rig.ask("state").pin_face(LOST.0).build();
    rig.app.send(pinned).await.unwrap();
    assert!(asked(&lost).await.is_some(), "asked at first");
    rig.engine.remove_face(LOST);
    assert!(silent(&kept).await, "another face was asked");
    rig.shutdown.shutdown().await;
}

/// What the Interest said of its way it says again: where it goes (its hint, not its name, which
/// is routed elsewhere here), how far it may go, and the way back for its producer.
#[tokio::test]
async fn it_is_asked_again_with_its_hint_and_no_farther_than_it_might_go() {
    for strategy in strategies() {
        for hops in [8, 1] {
            let what = format!("{}, {hops} hops", strategy.name());
            let rig = Rig::new(Arc::clone(&strategy), 16).await;
            let lost = rig.upstream(LOST, 0, 16);
            let far: Name = "/far".parse().unwrap();
            rig.engine
                .strategy_table()
                .insert(&far, Arc::clone(&strategy));
            let (elsewhere, elsewhere_end) = InProcFace::new(FaceId(9), 16);
            rig.engine
                .add_face(Link(elsewhere), CancellationToken::new());
            rig.engine.fib().add_nexthop(&far, FaceId(9), 0);

            let back: Name = "/rfx/12345678".parse().unwrap();
            let wire = InterestBuilder::new(far.append("x"))
                .forwarding_hint(vec![rig.prefix.clone()])
                .reflexive_name(back)
                .hop_limit(hops)
                .app_parameters(b"p".to_vec())
                .build();
            rig.app.send(wire).await.unwrap();
            let first = asked(&lost).await.expect("asked at first");
            assert_eq!(first.hop_limit(), Some(hops - 1));
            let kept = rig.upstream(KEPT, 10, 16);
            rig.engine.remove_face(LOST);
            let again = asked(&kept).await;
            let again = again.unwrap_or_else(|| panic!("{what}: nobody else was asked"));
            assert_eq!(again.name, first.name, "{what}");
            assert_eq!(again.hop_limit(), first.hop_limit(), "{what}");
            assert!(first.forwarding_hint().is_some() && first.reflexive_name().is_some());
            assert_eq!(again.forwarding_hint(), first.forwarding_hint(), "{what}");
            assert_eq!(again.reflexive_name(), first.reflexive_name(), "{what}");
            assert_eq!(again.app_parameters(), first.app_parameters(), "{what}");
            assert!(silent(&elsewhere_end).await, "{what}: asked by its name");
            rig.shutdown.shutdown().await;
        }
    }
}

/// A command may have been carried out before its face went, and only the answer lost. The same
/// signature a second time is refused as a replay: who asked would hear that it failed.
#[tokio::test]
async fn a_signed_interest_is_left_to_who_signed_it() {
    let rig = Rig::new(Arc::new(BestRouteStrategy::new()), 16).await;
    let lost = rig.upstream(LOST, 0, 16);
    let kept = rig.upstream(KEPT, 10, 16);
    let command = rig.ask("command").app_parameters(b"do".to_vec());
    rig.app.send(command.sign_digest_sha256()).await.unwrap();
    assert!(asked(&lost).await.is_some(), "asked at first");
    rig.engine.remove_face(LOST);
    assert!(silent(&kept).await, "the same signature was sent again");
    assert!(silent(&rig.app).await, "told that there is nothing");
    rig.shutdown.shutdown().await;
}

/// Thousands waited on the face: each is asked of the other once, and another's packets do not
/// wait for all of them.
#[tokio::test]
async fn thousands_are_asked_again_once_each_beside_what_others_send() {
    const MANY: usize = 4000;
    let rig = Rig::new(Arc::new(BestRouteStrategy::new()), 2 * MANY).await;
    let lost = rig.upstream(LOST, 0, 2 * MANY);
    for i in 0..MANY {
        rig.app
            .send(rig.ask(&format!("n{i}")).build())
            .await
            .unwrap();
        assert!(asked(&lost).await.is_some());
    }
    let kept = rig.upstream(KEPT, 10, 2 * MANY);
    rig.engine.remove_face(LOST);
    let first = asked(&kept).await.expect("the first of them");
    rig.app.send(rig.ask("other").build()).await.unwrap();

    let mut names = HashSet::from([first.name.to_string()]);
    let mut before_other = None;
    while names.len() <= MANY {
        let Some(i) = asked(&kept).await else { break };
        let name = i.name.to_string();
        if name.ends_with("/other") {
            before_other = Some(names.len());
        }
        assert!(names.insert(name), "{} twice", i.name);
    }
    assert_eq!(names.len(), MANY + 1, "each of them, and the other's");
    let before_other = before_other.unwrap();
    assert!(before_other < MANY / 2, "it waited for {before_other}");
    rig.shutdown.shutdown().await;
}

/// Sends to every face it is routed to, a moment later.
struct Later(Name);

const DELAY: Duration = Duration::from_millis(200);

impl Strategy for Later {
    fn name(&self) -> &Name {
        &self.0
    }

    fn after_receive_interest(&self, ctx: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        let faces = ctx.fib_entry.map_or_else(SmallVec::new, |f| {
            f.nexthops.iter().map(|n| n.face_id).collect()
        });
        smallvec![ForwardingAction::ForwardAfter {
            faces,
            delay: DELAY
        }]
    }

    fn after_receive_data(&self, _: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        SmallVec::new()
    }
}

/// A strategy that sends later has its one send: what is asked again until then joins it.
#[tokio::test]
async fn a_strategy_that_waits_before_it_sends_sends_once() {
    let rig = Rig::new(Arc::new(Later("/later".parse().unwrap())), 16).await;
    let lost = rig.upstream(LOST, 0, 16);
    let send = async |wire: Bytes| rig.app.send(wire).await.unwrap();
    send(rig.ask("state").build()).await;
    assert!(asked(&lost).await.is_some(), "asked at first");
    let kept = rig.upstream(KEPT, 10, 16);
    rig.engine.remove_face(LOST);
    for _ in 0..3 {
        tokio::time::sleep(DELAY / 10).await;
        send(rig.ask("state").build()).await;
    }
    assert!(asked(&kept).await.is_some(), "nobody else was asked");
    tokio::time::sleep(DELAY).await;
    assert!(silent(&kept).await, "each repeat was sent on its own");
    rig.shutdown.shutdown().await;
}
