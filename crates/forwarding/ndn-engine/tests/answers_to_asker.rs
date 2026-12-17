//! Answers to the asker (`docs/specs/answers-to-asker.md`): the forwarder
//! issues every Interest it sends to a face that answers its own Interests a
//! per-Interest answer token, and a Data from that face that echoes the token
//! together with the `PrivateAnswer` marker goes to that one Interest only —
//! never to a standing CanBePrefix subscriber under the same prefix, never to
//! another face that asked the same name, never into the content store.
//!
//! Faces: `ASKER` and `OTHER` ask, `SUB` holds a persistent CanBePrefix
//! subscription at `/p`, `PRODUCER` is an in-process app face the FIB routes
//! `/p` to. `UNIX` is a Unix socket face of this user (a program face) for
//! the stream-face cases.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::{IpcListener, ipc_face_connect};
use ndn_face_local::{InProcFace, InProcHandle, TaggedBytes};
use ndn_packet::encode::{InterestBuilder, encode_data_unsigned};
use ndn_packet::lp::{LpHeaders, LpPacket, encode_lp_nack, encode_lp_with_headers};
use ndn_packet::{Data, Interest, NackReason, Name, SubscriptionRequest};
use ndn_transport::{AnswerToken, Face, FaceId, FaceKind, FaceOption};
use smallvec::smallvec;
use tokio_util::sync::CancellationToken;

const ASKER: u64 = 1;
const OTHER: u64 = 2;
const SUB: u64 = 3;
const PRODUCER: u64 = 10;
const BACKUP: u64 = 11;
const UNIX: u64 = 20;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

async fn recv(h: &InProcHandle, ms: u64) -> Option<Bytes> {
    tokio::time::timeout(Duration::from_millis(ms), h.recv())
        .await
        .ok()
        .flatten()
}

async fn recv_tagged(h: &InProcHandle, ms: u64) -> Option<TaggedBytes> {
    tokio::time::timeout(Duration::from_millis(ms), h.recv_tagged())
        .await
        .ok()
        .flatten()
}

fn payload(wire: &Bytes) -> Bytes {
    match LpPacket::decode(wire.clone()) {
        Ok(lp) => lp.fragment.expect("an LP packet with a fragment"),
        Err(_) => wire.clone(),
    }
}

/// The content of the Data `wire` carries, `None` if it is no Data.
fn content(wire: &Bytes) -> Option<Bytes> {
    Data::decode(payload(wire)).ok()?.content().cloned()
}

fn interest(name: &str) -> Bytes {
    InterestBuilder::new(n(name))
        .lifetime(Duration::from_secs(4))
        .build()
}

fn subscription(prefix: &str) -> Bytes {
    let sr = SubscriptionRequest {
        version: 1,
        max_data_count: 8,
        max_lifetime_secs: 60,
        subscription_id: None,
    };
    InterestBuilder::new(n(prefix))
        .can_be_prefix()
        .app_parameters(sr.encode().to_vec())
        .sign_digest_sha256()
}

struct Rig {
    engine: ForwarderEngine,
    asker: InProcHandle,
    other: InProcHandle,
    sub: InProcHandle,
    producer: InProcHandle,
    backup: InProcHandle,
    shutdown: ShutdownHandle,
}

/// The engine with `SUB` subscribed at `/p` (its subscription drained at the
/// producer). `strategy` replaces best-route when given.
async fn rig_with<S: ndn_strategy::Strategy>(strategy: Option<S>) -> Rig {
    let (asker_face, asker) = InProcFace::new(FaceId(ASKER), 64);
    let (other_face, other) = InProcFace::new(FaceId(OTHER), 64);
    let (sub_face, sub) = InProcFace::new(FaceId(SUB), 64);
    let (producer_face, producer) = InProcFace::new(FaceId(PRODUCER), 64);
    let (backup_face, backup) = InProcFace::new(FaceId(BACKUP), 64);
    let mut builder = EngineBuilder::new(EngineConfig::default())
        .face(asker_face)
        .face(other_face)
        .face(sub_face)
        .face(producer_face)
        .face(backup_face);
    if let Some(s) = strategy {
        builder = builder.strategy(s);
    }
    let (engine, shutdown) = builder.build().await.expect("engine build");
    engine.fib().add_nexthop(&n("/p"), FaceId(PRODUCER), 0);
    sub.send(subscription("/p")).await.unwrap();
    let got = recv_tagged(&producer, 1000)
        .await
        .expect("the subscription reaches the producer");
    assert!(
        got.pit_token.is_some(),
        "an in-process face gets a token on every Interest"
    );
    Rig {
        engine,
        asker,
        other,
        sub,
        producer,
        backup,
        shutdown,
    }
}

async fn rig() -> Rig {
    rig_with(None::<ForwardAfterStrategy>).await
}

/// `ASKER` asks `name`; the producer's view of the Interest.
async fn ask(rig: &Rig, from: &InProcHandle, name: &str) -> TaggedBytes {
    from.send(interest(name)).await.unwrap();
    recv_tagged(&rig.producer, 1000)
        .await
        .expect("the Interest reaches the producer")
}

/// A token answer reaches the asker and not the subscriber.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_answer_goes_to_the_asker_and_not_to_a_subscriber() {
    let rig = rig().await;
    let got = ask(&rig, &rig.asker, "/p/q").await;
    let token = got.pit_token.expect("the producer gets an answer token");
    rig.producer
        .answer(encode_data_unsigned(&n("/p/q"), b"secret"), token)
        .await
        .unwrap();
    let at_asker = recv(&rig.asker, 1000).await.expect("the asker gets it");
    assert_eq!(content(&at_asker).as_deref(), Some(&b"secret"[..]));
    assert!(
        recv(&rig.sub, 300).await.is_none(),
        "the subscriber under /p got the private answer"
    );
    rig.shutdown.shutdown().await;
}

/// Data without a token is matched as ever: the subscriber gets it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_without_a_token_still_reaches_the_subscriber() {
    let rig = rig().await;
    ask(&rig, &rig.asker, "/p/pub").await;
    rig.producer
        .send(encode_data_unsigned(&n("/p/pub"), b"public"))
        .await
        .unwrap();
    assert!(recv(&rig.asker, 1000).await.is_some(), "the asker gets it");
    let at_sub = recv(&rig.sub, 1000)
        .await
        .expect("the subscriber gets a Data with no token");
    assert_eq!(content(&at_sub).as_deref(), Some(&b"public"[..]));
    rig.shutdown.shutdown().await;
}

/// A token echoed without the marker (a chained forwarder echoing its
/// downstream's token) narrows nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_without_the_marker_narrows_nothing() {
    let rig = rig().await;
    let got = ask(&rig, &rig.asker, "/p/chain").await;
    let token = got.pit_token.unwrap();
    let echoed = encode_lp_with_headers(
        &encode_data_unsigned(&n("/p/chain"), b"echo"),
        &LpHeaders {
            pit_token: Some(Bytes::copy_from_slice(token.as_bytes())),
            ..LpHeaders::default()
        },
    );
    rig.producer.send(echoed).await.unwrap();
    assert!(recv(&rig.asker, 1000).await.is_some(), "the asker gets it");
    assert!(
        recv(&rig.sub, 1000).await.is_some(),
        "a token without the marker narrowed the delivery"
    );
    rig.shutdown.shutdown().await;
}

/// Two faces ask the same name at once: neither joins the other's pending
/// Interest, each is asked of the producer with its own token, and each gets
/// only the answer to its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_askers_of_one_name_each_get_only_their_own_answer() {
    let rig = rig().await;
    let a = ask(&rig, &rig.asker, "/p/agg").await;
    let b = ask(&rig, &rig.other, "/p/agg").await;
    let ta = a.pit_token.unwrap();
    let tb = b.pit_token.unwrap();
    assert_ne!(ta, tb, "each Interest has its own token");
    rig.producer
        .answer(encode_data_unsigned(&n("/p/agg"), b"for-a"), ta)
        .await
        .unwrap();
    let at_a = recv(&rig.asker, 1000).await.expect("A gets its answer");
    assert_eq!(content(&at_a).as_deref(), Some(&b"for-a"[..]));
    assert!(recv(&rig.other, 300).await.is_none(), "B got A's answer");
    rig.producer
        .answer(encode_data_unsigned(&n("/p/agg"), b"for-b"), tb)
        .await
        .unwrap();
    let at_b = recv(&rig.other, 1000).await.expect("B gets its answer");
    assert_eq!(content(&at_b).as_deref(), Some(&b"for-b"[..]));
    assert!(recv(&rig.asker, 300).await.is_none(), "A got B's answer");
    assert!(
        recv(&rig.sub, 300).await.is_none(),
        "the subscriber got one"
    );
    rig.shutdown.shutdown().await;
}

/// A new local asker past the entry's retransmission-suppression window is
/// asked of the producer with its own token and is also the entry's
/// retransmission: the upstream that issues no tokens, already asked, is
/// asked again (not skipped as if the own ask were a first Interest).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_ask_past_the_window_is_also_the_entrys_retransmission() {
    let rig = rig_with(Some(ndn_strategy::MulticastStrategy::new())).await;
    let client = add_unix_face(&rig, "retx").await;
    rig.engine.fib().add_nexthop(&n("/p"), FaceId(UNIX), 0);
    let a = ask(&rig, &rig.asker, "/p/retx").await;
    recv_wire(&client, 1000)
        .await
        .expect("the first Interest reaches the other upstream");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b = ask(&rig, &rig.other, "/p/retx").await;
    assert_ne!(
        a.pit_token.unwrap(),
        b.pit_token.expect("the own ask carries a token"),
        "the new asker was not asked with its own token"
    );
    assert!(
        recv_wire(&client, 1000).await.is_some(),
        "the entry was not retransmitted to the upstream that issues no tokens"
    );
    rig.shutdown.shutdown().await;
}

/// A's Interest is answered and gone; B asks the same name; a second answer
/// with A's token is stale and reaches nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_to_a_past_asker_reaches_nobody() {
    let rig = rig().await;
    let a = ask(&rig, &rig.asker, "/p/again").await;
    let ta = a.pit_token.unwrap();
    rig.producer
        .answer(encode_data_unsigned(&n("/p/again"), b"one"), ta)
        .await
        .unwrap();
    assert!(recv(&rig.asker, 1000).await.is_some());
    let b = ask(&rig, &rig.other, "/p/again").await;
    assert_ne!(b.pit_token.unwrap(), ta);
    rig.producer
        .answer(encode_data_unsigned(&n("/p/again"), b"two"), ta)
        .await
        .unwrap();
    assert!(
        recv(&rig.other, 300).await.is_none(),
        "B got the answer to A's past Interest"
    );
    assert!(recv(&rig.sub, 300).await.is_none());
    rig.shutdown.shutdown().await;
}

/// A token answer is never cached, even without NoCache under the default
/// admit-all policy: the next Interest for the name reaches the producer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_answer_is_never_cached() {
    let rig = rig().await;
    let got = ask(&rig, &rig.asker, "/p/cs").await;
    let token = got.pit_token.unwrap();
    let marked_without_no_cache = encode_lp_with_headers(
        &encode_data_unsigned(&n("/p/cs"), b"once"),
        &LpHeaders {
            pit_token: Some(Bytes::copy_from_slice(token.as_bytes())),
            private_answer: true,
            ..LpHeaders::default()
        },
    );
    rig.producer.send(marked_without_no_cache).await.unwrap();
    assert!(recv(&rig.asker, 1000).await.is_some());
    assert_eq!(rig.engine.cs().len(), 0, "the CS holds the private answer");
    rig.other.send(interest("/p/cs")).await.unwrap();
    assert!(
        recv_tagged(&rig.producer, 1000).await.is_some(),
        "the second Interest was answered from the CS"
    );
    assert!(recv(&rig.other, 300).await.is_none());
    rig.shutdown.shutdown().await;
}

/// The Nack-failover resend carries a token too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nack_failover_resend_carries_a_token() {
    let rig = rig().await;
    rig.engine.fib().add_nexthop(&n("/f"), FaceId(PRODUCER), 0);
    rig.engine.fib().add_nexthop(&n("/f"), FaceId(BACKUP), 10);
    rig.asker.send(interest("/f/x")).await.unwrap();
    let first = recv_tagged(&rig.producer, 1000)
        .await
        .expect("the Interest reaches the first upstream");
    assert!(first.pit_token.is_some());
    tokio::time::sleep(Duration::from_millis(50)).await;
    let i = Interest::decode(first.wire.clone()).unwrap();
    rig.producer
        .send(encode_lp_nack(NackReason::NoRoute, i.raw()))
        .await
        .unwrap();
    let resent = recv_tagged(&rig.backup, 1000)
        .await
        .expect("the failover reaches the second upstream");
    let token = resent
        .pit_token
        .expect("the failover resend carried no answer token");
    assert_eq!(token.nonce(), i.nonce().unwrap());
    rig.shutdown.shutdown().await;
}

/// Two downstreams aggregated behind an upstream that issues no tokens (a
/// network stand-in); it Nacks and the failover goes to a producer that
/// answers its own Interests: it is asked once per waiting downstream, each
/// with its own token and from that downstream's face, and both get their
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nack_failover_to_a_producer_asks_for_every_waiting_downstream() {
    let rig = rig().await;
    let (net_face, net) = InProcFace::new_kind(FaceId(12), 64, FaceKind::Udp);
    rig.engine.add_face(net_face, CancellationToken::new());
    rig.engine.fib().add_nexthop(&n("/x"), FaceId(12), 1);
    rig.engine.fib().add_nexthop(&n("/x"), FaceId(PRODUCER), 2);
    rig.asker.send(interest("/x/1")).await.unwrap();
    let first = recv_tagged(&net, 1000)
        .await
        .expect("the Interest reaches the network upstream");
    assert!(first.pit_token.is_none());
    rig.other.send(interest("/x/1")).await.unwrap();
    assert!(
        recv_tagged(&net, 300).await.is_none(),
        "the second Interest did not aggregate behind the first"
    );
    let i = Interest::decode(payload(&first.wire)).unwrap();
    net.send(encode_lp_nack(NackReason::NoRoute, i.raw()))
        .await
        .unwrap();
    let mut asked = Vec::new();
    while let Some(got) = recv_tagged(&rig.producer, 500).await {
        asked.push(got);
    }
    assert_eq!(
        asked.len(),
        2,
        "the failover asked the producer once per waiting downstream"
    );
    for got in &asked {
        assert_ne!(
            got.source_face,
            Some(FaceId::INVALID),
            "the failover resend has no source face"
        );
        let token = got.pit_token.expect("a token on each failover resend");
        assert_eq!(
            token.nonce(),
            Interest::decode(got.wire.clone()).unwrap().nonce().unwrap(),
            "a resend's token names another Interest than the one sent"
        );
        rig.producer
            .answer(encode_data_unsigned(&n("/x/1"), b"private"), token)
            .await
            .unwrap();
    }
    assert!(
        recv(&rig.asker, 1000).await.is_some(),
        "the asker got nothing"
    );
    assert!(
        recv(&rig.other, 1000).await.is_some(),
        "the aggregated downstream got nothing"
    );
    rig.shutdown.shutdown().await;
}

/// The producer Nacks the Interest it was asked with nonce `of`.
async fn nack_ask(rig: &Rig, of: &TaggedBytes) {
    let i = Interest::decode(payload(&of.wire)).unwrap();
    rig.producer
        .send(encode_lp_nack(NackReason::NoRoute, i.raw()))
        .await
        .unwrap();
}

fn is_nack(wire: &Bytes) -> bool {
    LpPacket::decode(wire.clone()).is_ok_and(|lp| lp.nack.is_some())
}

/// The producer, the only nexthop, refuses B's ask: only B is Nacked, and V,
/// asked of it first, still gets its private answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_producers_nack_to_one_asker_leaves_the_other_waiting() {
    let rig = rig().await;
    let v = ask(&rig, &rig.asker, "/p/one").await;
    let b = ask(&rig, &rig.other, "/p/one").await;
    nack_ask(&rig, &b).await;
    let at_b = recv(&rig.other, 1000).await.expect("B gets the Nack");
    assert!(is_nack(&at_b), "B got something other than a Nack");
    assert!(
        recv(&rig.asker, 300).await.is_none(),
        "V was told of B's Nack"
    );
    rig.producer
        .answer(
            encode_data_unsigned(&n("/p/one"), b"for-v"),
            v.pit_token.unwrap(),
        )
        .await
        .unwrap();
    let at_v = recv(&rig.asker, 1000)
        .await
        .expect("V's answer was dropped");
    assert_eq!(content(&at_v).as_deref(), Some(&b"for-v"[..]));
    rig.shutdown.shutdown().await;
}

/// The producer's Nack to V, asked of it before B, reaches V.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_producers_nack_to_an_earlier_asker_reaches_it() {
    let rig = rig().await;
    let v = ask(&rig, &rig.asker, "/p/two").await;
    let b = ask(&rig, &rig.other, "/p/two").await;
    nack_ask(&rig, &v).await;
    let at_v = recv(&rig.asker, 1000).await.expect("V's Nack was dropped");
    assert!(is_nack(&at_v), "V got something other than a Nack");
    assert!(recv(&rig.other, 300).await.is_none(), "B was told V's Nack");
    rig.producer
        .answer(
            encode_data_unsigned(&n("/p/two"), b"for-b"),
            b.pit_token.unwrap(),
        )
        .await
        .unwrap();
    let at_b = recv(&rig.other, 1000)
        .await
        .expect("B's answer was dropped");
    assert_eq!(content(&at_b).as_deref(), Some(&b"for-b"[..]));
    rig.shutdown.shutdown().await;
}

/// Two producers are asked for V and for B (multicast). One Nacks V's ask
/// while the other still serves it: V is not Nacked, and gets the other's
/// private answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nack_from_one_producer_leaves_an_ask_another_still_serves() {
    let rig = rig_with(Some(ndn_strategy::MulticastStrategy::new())).await;
    rig.engine.fib().add_nexthop(&n("/p"), FaceId(BACKUP), 0);
    rig.asker.send(interest("/p/both")).await.unwrap();
    let v = recv_tagged(&rig.producer, 1000)
        .await
        .expect("V reaches the producer");
    let v_at_backup = recv_tagged(&rig.backup, 1000)
        .await
        .expect("V reaches the backup");
    rig.other.send(interest("/p/both")).await.unwrap();
    recv_tagged(&rig.producer, 1000)
        .await
        .expect("B reaches the producer");
    recv_tagged(&rig.backup, 1000)
        .await
        .expect("B reaches the backup");
    let i = Interest::decode(payload(&v_at_backup.wire)).unwrap();
    rig.backup
        .send(encode_lp_nack(NackReason::NoRoute, i.raw()))
        .await
        .unwrap();
    assert!(
        recv(&rig.asker, 300).await.is_none(),
        "V was Nacked while the producer still served it"
    );
    rig.producer
        .answer(
            encode_data_unsigned(&n("/p/both"), b"for-v"),
            v.pit_token.unwrap(),
        )
        .await
        .unwrap();
    let at_v = recv(&rig.asker, 1000)
        .await
        .expect("V's answer was dropped");
    assert_eq!(content(&at_v).as_deref(), Some(&b"for-v"[..]));
    rig.shutdown.shutdown().await;
}

/// A strategy that forwards every Interest to `PRODUCER` after a delay.
struct ForwardAfterStrategy {
    name: Name,
}

impl ndn_strategy::Strategy for ForwardAfterStrategy {
    fn name(&self) -> &Name {
        &self.name
    }

    fn after_receive_interest(
        &self,
        _ctx: &ndn_strategy::StrategyContext,
    ) -> smallvec::SmallVec<[ndn_transport::ForwardingAction; 2]> {
        smallvec![ndn_transport::ForwardingAction::ForwardAfter {
            faces: smallvec![FaceId(PRODUCER)],
            delay: Duration::from_millis(10),
        }]
    }

    fn after_receive_data(
        &self,
        _ctx: &ndn_strategy::StrategyContext,
    ) -> smallvec::SmallVec<[ndn_transport::ForwardingAction; 2]> {
        smallvec![]
    }
}

/// The scheduled send of `ForwardAfter` carries a token too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_after_send_carries_a_token() {
    let rig = rig_with(Some(ForwardAfterStrategy {
        name: n("/localhost/nfd/strategy/test-forward-after/v=1"),
    }))
    .await;
    let got = ask(&rig, &rig.asker, "/p/later").await;
    let token = got
        .pit_token
        .expect("the ForwardAfter send carried no answer token");
    rig.producer
        .answer(encode_data_unsigned(&n("/p/later"), b"later"), token)
        .await
        .unwrap();
    assert!(recv(&rig.asker, 1000).await.is_some());
    assert!(recv(&rig.sub, 300).await.is_none());
    rig.shutdown.shutdown().await;
}

fn unique_socket_path(tag: &str) -> std::path::PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "ndn-answers-{tag}-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A Unix socket face of this user (a program face) at `UNIX`, routed `/u`;
/// returns the client end.
async fn add_unix_face(rig: &Rig, tag: &str) -> Face {
    let path = unique_socket_path(tag);
    let listener = IpcListener::bind(path.to_str().unwrap()).unwrap();
    let (client, accepted) = tokio::join!(
        ipc_face_connect(FaceId(0), path.to_str().unwrap()),
        listener.accept_as(FaceId(UNIX), FaceKind::App)
    );
    rig.engine
        .add_face(accepted.unwrap(), CancellationToken::new());
    listener.cleanup();
    rig.engine.fib().add_nexthop(&n("/u"), FaceId(UNIX), 0);
    Face::from_transport(client.unwrap())
}

async fn recv_wire(face: &Face, ms: u64) -> Option<Bytes> {
    tokio::time::timeout(Duration::from_millis(ms), face.transport.recv_bytes())
        .await
        .ok()
        .and_then(|r| r.ok())
}

/// Privacy holds across a chain: a downstream forwarder E1 issues its own
/// tokens on its face toward E2 (`ANSWER_TOKENS`); E2's producer answers
/// privately; E2 passes the marker on with E1's token, so E1 narrows the
/// answer to its asker and its subscriber under `/c` gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_answer_stays_private_across_a_chained_forwarder() {
    let e2 = rig().await;
    let (a1_face, a1) = InProcFace::new(FaceId(ASKER), 64);
    let (s1_face, s1) = InProcFace::new(FaceId(SUB), 64);
    let (e1, e1_shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(a1_face)
        .face(s1_face)
        .build()
        .await
        .expect("engine build");
    let path = unique_socket_path("chain");
    let listener = IpcListener::bind(path.to_str().unwrap()).unwrap();
    let (client, accepted) = tokio::join!(
        ipc_face_connect(FaceId(UNIX), path.to_str().unwrap()),
        listener.accept_as(FaceId(UNIX), FaceKind::App)
    );
    e2.engine
        .add_face(accepted.unwrap(), CancellationToken::new());
    e1.add_face(client.unwrap(), CancellationToken::new());
    listener.cleanup();
    e1.faces()
        .get(FaceId(UNIX))
        .unwrap()
        .link_service
        .apply(FaceOption::AnswerTokens(true))
        .unwrap();
    e1.fib().add_nexthop(&n("/c"), FaceId(UNIX), 0);
    e2.engine.fib().add_nexthop(&n("/c"), FaceId(PRODUCER), 0);

    s1.send(subscription("/c")).await.unwrap();
    recv_tagged(&e2.producer, 1000)
        .await
        .expect("E1's subscription reaches E2's producer");
    a1.send(interest("/c/q")).await.unwrap();
    let got = recv_tagged(&e2.producer, 1000)
        .await
        .expect("E1's Interest reaches E2's producer");
    e2.producer
        .answer(
            encode_data_unsigned(&n("/c/q"), b"secret"),
            got.pit_token.unwrap(),
        )
        .await
        .unwrap();
    let at_a1 = recv(&a1, 1000).await.expect("E1's asker gets its answer");
    assert_eq!(content(&at_a1).as_deref(), Some(&b"secret"[..]));
    assert!(
        recv(&s1, 500).await.is_none(),
        "E1's subscriber under /c got E2's private answer"
    );
    e1_shutdown.shutdown().await;
    e2.shutdown.shutdown().await;
}

/// Without `ANSWER_TOKENS` a Unix face gets the Interest's bytes unchanged;
/// with it, the Interest LP-framed with its token as `PitToken`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unix_face_gets_tokens_only_with_answer_tokens() {
    let rig = rig().await;
    let client = add_unix_face(&rig, "opt").await;

    let plain = interest("/u/plain");
    rig.asker.send(plain.clone()).await.unwrap();
    let got = recv_wire(&client, 1000)
        .await
        .expect("the Interest arrives");
    assert_eq!(got, plain, "a face without ANSWER_TOKENS got other bytes");

    let face = rig.engine.faces().get(FaceId(UNIX)).unwrap();
    face.link_service
        .apply(FaceOption::AnswerTokens(true))
        .expect("a Unix face takes ANSWER_TOKENS");
    let asked = interest("/u/token");
    rig.asker.send(asked.clone()).await.unwrap();
    let got = recv_wire(&client, 1000)
        .await
        .expect("the Interest arrives");
    let lp = LpPacket::decode(got).expect("LP-framed with ANSWER_TOKENS");
    let token =
        AnswerToken::parse(lp.pit_token.as_deref().expect("a PitToken")).expect("an answer token");
    assert_eq!(lp.fragment.as_ref(), Some(&asked));
    assert_eq!(
        token.nonce(),
        Interest::decode(asked).unwrap().nonce().unwrap()
    );
    assert!(
        lp.incoming_face_id.is_none(),
        "ANSWER_TOKENS granted IncomingFaceId"
    );

    // The answer, echoed with the marker, goes to the asker only.
    client
        .transport
        .send_bytes(token.frame_answer(&encode_data_unsigned(&n("/u/token"), b"u")))
        .await
        .unwrap();
    assert!(recv(&rig.asker, 1000).await.is_some());
    rig.shutdown.shutdown().await;
}

/// `ANSWER_TOKENS` does not let a face pin the next hop: its NextHopFaceId
/// is ignored as without LocalFields.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_tokens_do_not_enable_next_hop_face_id() {
    let rig = rig().await;
    let client = add_unix_face(&rig, "nh").await;
    rig.engine
        .faces()
        .get(FaceId(UNIX))
        .unwrap()
        .link_service
        .apply(FaceOption::AnswerTokens(true))
        .unwrap();
    let pinned = InterestBuilder::new(n("/p/pinned"))
        .lifetime(Duration::from_secs(2))
        .pin_face(BACKUP)
        .build();
    client.transport.send_bytes(pinned).await.unwrap();
    assert!(
        recv_tagged(&rig.producer, 1000).await.is_some(),
        "the Interest follows the FIB"
    );
    assert!(
        recv(&rig.backup, 300).await.is_none(),
        "ANSWER_TOKENS let the face pin the next hop"
    );
    rig.shutdown.shutdown().await;
}

/// A token and marker on Data from a face that is issued no tokens (a Unix
/// face without `ANSWER_TOKENS`) drop the Data: a marked frame is never
/// matched as ordinary Data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_answer_from_a_face_issued_none_is_dropped() {
    let rig = rig().await;
    let client = add_unix_face(&rig, "none").await;
    rig.sub.send(subscription("/u")).await.unwrap();
    let _ = recv_wire(&client, 1000)
        .await
        .expect("the subscription arrives");
    let asked = interest("/u/x");
    rig.asker.send(asked.clone()).await.unwrap();
    let got = recv_wire(&client, 1000)
        .await
        .expect("the Interest arrives");
    assert_eq!(got, asked);
    // A token as if issued: the key of /u/x, the asker's nonce.
    let i = Interest::decode(asked).unwrap();
    let key = ndn_store::PitToken::from_interest(&i.name).0;
    let forged = AnswerToken::new(key, i.nonce().unwrap());
    client
        .transport
        .send_bytes(forged.frame_answer(&encode_data_unsigned(&n("/u/x"), b"x")))
        .await
        .unwrap();
    assert!(
        recv(&rig.sub, 1000).await.is_none(),
        "a private answer from a face issued no tokens reached the subscriber"
    );
    assert!(
        recv(&rig.asker, 300).await.is_none(),
        "a private answer from a face issued no tokens was matched"
    );
    rig.shutdown.shutdown().await;
}

/// `ANSWER_TOKENS` turned off between the token's issue and the answer: the
/// answer is dropped, not fanned out to a subscriber.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_answer_after_answer_tokens_turned_off_is_dropped() {
    let rig = rig().await;
    let client = add_unix_face(&rig, "off").await;
    let face = rig.engine.faces().get(FaceId(UNIX)).unwrap();
    face.link_service
        .apply(FaceOption::AnswerTokens(true))
        .unwrap();
    rig.sub.send(subscription("/u")).await.unwrap();
    let _ = recv_wire(&client, 1000)
        .await
        .expect("the subscription arrives");
    rig.asker.send(interest("/u/q")).await.unwrap();
    let got = recv_wire(&client, 1000)
        .await
        .expect("the Interest arrives");
    let lp = LpPacket::decode(got).unwrap();
    let token = AnswerToken::parse(lp.pit_token.as_deref().unwrap()).unwrap();
    face.link_service
        .apply(FaceOption::AnswerTokens(false))
        .unwrap();
    client
        .transport
        .send_bytes(token.frame_answer(&encode_data_unsigned(&n("/u/q"), b"secret")))
        .await
        .unwrap();
    assert!(
        recv(&rig.sub, 1000).await.is_none(),
        "the private answer reached the subscriber"
    );
    assert!(recv(&rig.asker, 300).await.is_none());
    rig.shutdown.shutdown().await;
}

/// The marker with a `PitToken` that is no kind-0x01 answer token drops the
/// Data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_marker_without_an_answer_token_is_dropped() {
    let rig = rig().await;
    ask(&rig, &rig.asker, "/p/bad").await;
    let marked = encode_lp_with_headers(
        &encode_data_unsigned(&n("/p/bad"), b"secret"),
        &LpHeaders {
            pit_token: Some(Bytes::from_static(&[0x02, 1, 2, 3])),
            private_answer: true,
            ..LpHeaders::default()
        },
    );
    rig.producer.send(marked).await.unwrap();
    assert!(
        recv(&rig.sub, 1000).await.is_none(),
        "a marked Data without an answer token reached the subscriber"
    );
    assert!(recv(&rig.asker, 300).await.is_none());
    rig.shutdown.shutdown().await;
}
