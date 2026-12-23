//! `ForwarderEngine::set_consumer_validates`: a consumer that judges Data
//! itself gets what answers its Interest at once and never from the Content
//! Store, while the other downstreams of the same Data, and the store, still
//! get only what this forwarder validated.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::LpPacket;
use ndn_packet::{Data, Name};
use ndn_security::{Ed25519Signer, SecurityProfile, SignWith, TrustSchema, Validator};
use ndn_transport::{FaceError, FaceId, FaceKind, Transport};

const JUDGE: FaceId = FaceId(1);
const OTHER: FaceId = FaceId(2);
const PRODUCER: FaceId = FaceId(3);

struct Rig {
    judge: InProcHandle,
    other: InProcHandle,
    producer: InProcHandle,
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
}

/// A validating forwarder, whose producer face it validates like a network
/// face, holding no certificate and fetching none.
async fn rig() -> Rig {
    let validator = Validator::new(TrustSchema::hierarchical());
    let profile = SecurityProfile::Custom(Arc::new(validator));
    let rig = rig_with(profile, EngineConfig::default()).await;
    rig.engine.set_require_data_validation(PRODUCER, true);
    rig
}

async fn rig_with(profile: SecurityProfile, config: EngineConfig) -> Rig {
    let (judge_face, judge) = InProcFace::new(JUDGE, 16);
    let (other_face, other) = InProcFace::new(OTHER, 16);
    let (producer_face, producer) = InProcFace::new(PRODUCER, 16);
    let (engine, shutdown) = EngineBuilder::new(config)
        .security_profile(profile)
        .face(judge_face)
        .face(other_face)
        .face(producer_face)
        .build()
        .await
        .expect("engine builds");
    engine.set_consumer_validates(JUDGE, true);
    engine.fib().add_nexthop(&name(), PRODUCER, 0);
    Rig {
        judge,
        other,
        producer,
        engine,
        shutdown,
    }
}

fn name() -> Name {
    "/net/x".parse().unwrap()
}

fn interest() -> Bytes {
    InterestBuilder::new(name())
        .lifetime(Duration::from_secs(4))
        .build()
}

/// The Data that comes to `from`, if any does.
async fn data(from: &InProcHandle) -> Option<Bytes> {
    let wire = tokio::time::timeout(Duration::from_millis(500), from.recv())
        .await
        .ok()??;
    let wire = match LpPacket::decode(wire.clone()) {
        Ok(lp) if lp.nack.is_none() => lp.fragment?,
        Ok(_) => return None,
        Err(_) => wire,
    };
    Data::decode(wire).ok()?.content().cloned()
}

/// Data whose certificate is nowhere to be had: the judging consumer has it
/// at once, the other waits for a validation that never comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unvalidated_data_reaches_the_judging_consumer_alone() {
    let rig = rig().await;
    let signer = Ed25519Signer::from_seed(&[7; 32], "/net/KEY/k".parse().unwrap());
    rig.judge.send(interest()).await.unwrap();
    rig.producer.recv().await.expect("the Interest");
    rig.other.send(interest()).await.unwrap();
    // Both wait on the entry once this later Interest has gone through.
    let after: Name = "/net/x/after".parse().unwrap();
    let later = InterestBuilder::new(after).build();
    rig.other.send(later).await.unwrap();
    rig.producer.recv().await.expect("the later Interest");

    let wire = DataBuilder::new(name(), b"unproven")
        .freshness(Duration::from_secs(60))
        .sign_with_sync(&signer)
        .unwrap();
    rig.producer.send(wire).await.unwrap();
    assert_eq!(data(&rig.judge).await.as_deref(), Some(&b"unproven"[..]));
    assert_eq!(data(&rig.other).await, None);
    assert!(rig.engine.cs().is_empty(), "nor is it cached");
    rig.shutdown.shutdown().await;
}

/// Nor is it cached by a forwarder that validates nothing and caches what it
/// has not validated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn judged_data_is_not_cached_without_a_validator_either() {
    let rig = rig_with(
        SecurityProfile::Disabled,
        EngineConfig {
            cs_admit_unverified: true,
            ..EngineConfig::default()
        },
    )
    .await;
    // The producer is then a network peer like any other.
    let made = || {
        DataBuilder::new(name(), b"x")
            .freshness(Duration::from_secs(60))
            .sign_digest_sha256()
    };
    let (face, peer) = InProcFace::new(FaceId(4), 16);
    let peer_face = Networked(face);
    rig.engine.add_face(peer_face, Default::default());
    rig.engine.fib().remove_nexthop(&name(), PRODUCER);
    rig.engine.fib().add_nexthop(&name(), FaceId(4), 0);
    rig.judge.send(interest()).await.unwrap();
    peer.recv().await.expect("the Interest");
    peer.send(made()).await.unwrap();
    assert_eq!(data(&rig.judge).await.as_deref(), Some(&b"x"[..]));
    assert!(rig.engine.cs().is_empty());

    // As it caches for the others.
    rig.other.send(interest()).await.unwrap();
    peer.recv().await.expect("the Interest");
    peer.send(made()).await.unwrap();
    assert_eq!(data(&rig.other).await.as_deref(), Some(&b"x"[..]));
    assert!(!rig.engine.cs().is_empty());
    rig.shutdown.shutdown().await;
}

/// An in-process pipe standing for a network link.
struct Networked(InProcFace);

impl Transport for Networked {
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

/// A face of a remote peer: what is sent out of it comes to `sent`.
struct Remote {
    sent: tokio::sync::mpsc::UnboundedSender<Bytes>,
}

impl Transport for Remote {
    fn id(&self) -> FaceId {
        FaceId(9)
    }
    fn kind(&self) -> FaceKind {
        FaceKind::Udp
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        std::future::pending().await
    }
    async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError> {
        self.sent.send(wire).map_err(|_| FaceError::Closed)
    }
}

/// Judging its Data takes the consumer's Interests past no scope rule: one
/// for a name of this host leaves it by no route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_judging_consumers_interests_keep_to_their_scope() {
    let (face, judge) = InProcFace::new(JUDGE, 16);
    let (sent, mut left) = tokio::sync::mpsc::unbounded_channel();
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(face)
        .face(Remote { sent })
        .build()
        .await
        .expect("engine builds");
    engine.set_consumer_validates(JUDGE, true);
    engine.fib().add_nexthop(&Name::root(), FaceId(9), 0);
    for asked in ["/localhost/x", "/net/x"] {
        let interest = InterestBuilder::new(asked.parse::<Name>().unwrap()).build();
        judge.send(interest).await.unwrap();
    }
    let first = tokio::time::timeout(Duration::from_secs(5), left.recv()).await;
    let wire = first.expect("the second Interest").unwrap();
    let wire = match LpPacket::decode(wire.clone()) {
        Ok(lp) => lp.fragment.unwrap(),
        Err(_) => wire,
    };
    let interest = ndn_packet::Interest::decode(wire).unwrap();
    assert_eq!(*interest.name, "/net/x".parse::<Name>().unwrap());
    shutdown.shutdown().await;
}

/// What this forwarder took for valid and cached answers the others, not the
/// judging consumer, whose Interest goes to the producer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_judging_consumer_is_not_answered_from_the_content_store() {
    let rig = rig().await;
    let made = |content: &[u8]| {
        DataBuilder::new(name(), content)
            .freshness(Duration::from_secs(60))
            .sign_digest_sha256()
    };
    rig.other.send(interest()).await.unwrap();
    rig.producer.recv().await.expect("the Interest");
    rig.producer.send(made(b"cached")).await.unwrap();
    assert_eq!(data(&rig.other).await.as_deref(), Some(&b"cached"[..]));

    rig.judge.send(interest()).await.unwrap();
    let asked = tokio::time::timeout(Duration::from_secs(5), rig.producer.recv()).await;
    assert!(asked.expect("the producer is asked").is_some());
    rig.producer.send(made(b"genuine")).await.unwrap();
    assert_eq!(data(&rig.judge).await.as_deref(), Some(&b"genuine"[..]));

    rig.other.send(interest()).await.unwrap();
    assert_eq!(data(&rig.other).await.as_deref(), Some(&b"cached"[..]));
    rig.shutdown.shutdown().await;
}
