//! Answers to the asker (`docs/specs/answers-to-asker.md`) from the app side:
//! a serve reads the answer token the forwarder issued for each Interest —
//! beside the bytes on an in-process face, as the LP PitToken on a stream face
//! with `ANSWER_TOKENS` — and [`Responder::answer`] echoes it with the
//! `PrivateAnswer` marker, so the Data reaches the asker and not a standing
//! CanBePrefix subscriber under the same prefix.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_face::local::{InProcFace, InProcHandle};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::lp::{LpHeaders, LpPacket, encode_lp_with_headers};
use ndn_packet::{Data, Interest, Name, SubscriptionRequest};
use ndn_transport::{AnswerToken, FaceId, Transport};
use tokio::sync::mpsc;

use ndn_app::{
    Connection, Consumer, DemuxConnection, EngineBuilder, InProcConnection, Producer, Responder,
};
use ndn_engine::EngineConfig;

const ASKER: u64 = 1;
const SUB: u64 = 2;
const PRODUCER: u64 = 10;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// What a serve handler saw: the Interest name, its answer token, the face it arrived on.
type Seen = (Name, Option<AnswerToken>, Option<FaceId>);

/// A demux serve gets an LP-framed Interest unwrapped, with its PitToken as the answer
/// token, and `answer` sends the Data back LP-framed with that token and the marker.
#[tokio::test]
async fn demux_unwraps_an_lp_framed_interest_and_answer_echoes_its_token() {
    let (face, handle) = InProcFace::new(FaceId(1), 8);
    let conn = DemuxConnection::new(Arc::new(InProcConnection::new(handle)));
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel::<Seen>();
    let _guard = conn.serve_scoped(n("/s"), move |i: Interest, r: Responder| {
        let seen_tx = seen_tx.clone();
        async move {
            seen_tx
                .send(((*i.name).clone(), r.answer_token(), r.incoming_face()))
                .unwrap();
            r.answer((*i.name).clone(), "private").await.unwrap();
        }
    });
    let token = AnswerToken::new(0xAB, 0xCD);
    let framed = encode_lp_with_headers(
        &InterestBuilder::new(n("/s/q")).build(),
        &LpHeaders {
            pit_token: Some(Bytes::copy_from_slice(token.as_bytes())),
            incoming_face_id: Some(5),
            ..LpHeaders::default()
        },
    );
    face.send_bytes(framed).await.unwrap();
    let seen = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .expect("the LP-framed Interest reaches the serve")
        .unwrap();
    assert_eq!(seen, (n("/s/q"), Some(token), Some(FaceId(5))));
    let sent = tokio::time::timeout(Duration::from_secs(2), face.recv_bytes())
        .await
        .expect("the serve answers")
        .unwrap();
    let lp = LpPacket::decode(sent).expect("the answer is LP-framed");
    assert_eq!(lp.pit_token.as_deref(), Some(token.as_bytes()));
    assert!(
        lp.private_answer,
        "the answer carries the PrivateAnswer marker"
    );
    let data = Data::decode(lp.fragment.unwrap()).unwrap();
    assert_eq!(*data.name, n("/s/q"));
}

/// An LP-framed Nack is no Interest to serve, even under a served prefix.
#[tokio::test]
async fn demux_does_not_serve_a_nack() {
    let (face, handle) = InProcFace::new(FaceId(1), 8);
    let conn = DemuxConnection::new(Arc::new(InProcConnection::new(handle)));
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel::<Name>();
    let _guard = conn.serve_scoped(n("/s"), move |i: Interest, _r: Responder| {
        let seen_tx = seen_tx.clone();
        async move {
            seen_tx.send((*i.name).clone()).unwrap();
        }
    });
    let nack = ndn_packet::lp::encode_lp_nack(
        ndn_packet::NackReason::NoRoute,
        &InterestBuilder::new(n("/s/q")).build(),
    );
    face.send_bytes(nack).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), seen_rx.recv())
            .await
            .is_err(),
        "a Nack reached the serve as an Interest"
    );
}

struct Rig {
    asker: Arc<dyn Connection>,
    sub: InProcHandle,
    producer: Option<InProcHandle>,
    _engine: ndn_engine::ForwarderEngine,
    shutdown: ndn_engine::ShutdownHandle,
}

/// An engine routing `/p` to the in-process `PRODUCER` face, with an `ASKER` app face and
/// a `SUB` face that will hold a persistent CanBePrefix subscription at `/p`.
async fn rig() -> Rig {
    let (asker_face, asker) = InProcFace::new(FaceId(ASKER), 64);
    let (sub_face, sub) = InProcFace::new(FaceId(SUB), 64);
    let (producer_face, producer) = InProcFace::new(FaceId(PRODUCER), 64);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(asker_face)
        .face(sub_face)
        .face(producer_face)
        .build()
        .await
        .expect("engine build");
    engine.fib().add_nexthop(&n("/p"), FaceId(PRODUCER), 0);
    Rig {
        asker: Arc::new(InProcConnection::new(asker)),
        sub,
        producer: Some(producer),
        _engine: engine,
        shutdown,
    }
}

/// The producer's handler: `answer`s `/p/secret`, `respond`s `/p/public`, and reports
/// every Interest it sees (the subscription included, which it leaves unanswered).
fn handler(
    seen_tx: mpsc::UnboundedSender<Name>,
) -> impl Fn(Interest, Responder) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
+ Send
+ Sync
+ Clone
+ 'static {
    move |i: Interest, r: Responder| {
        let seen_tx = seen_tx.clone();
        Box::pin(async move {
            let name = (*i.name).clone();
            seen_tx.send(name.clone()).unwrap();
            if name == n("/p/secret") {
                r.answer(name, "secret").await.unwrap();
            } else if name == n("/p/public") {
                r.respond(name, "public").await.unwrap();
            }
        })
    }
}

/// `SUB` subscribes at `/p`; the asker fetches `/p/secret` (answered) and then
/// `/p/public` (responded). The subscriber gets the public Data only.
async fn subscriber_sees_only_the_public_reply(
    rig: Rig,
    mut seen_rx: mpsc::UnboundedReceiver<Name>,
) {
    let sr = SubscriptionRequest {
        version: 1,
        max_data_count: 8,
        max_lifetime_secs: 60,
        subscription_id: None,
    };
    rig.sub
        .send(
            InterestBuilder::new(n("/p"))
                .can_be_prefix()
                .app_parameters(sr.encode().to_vec())
                .sign_digest_sha256(),
        )
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .expect("the subscription reaches the producer")
        .unwrap();
    assert!(first.has_prefix(&n("/p")));

    let mut asker = Consumer::new(Arc::clone(&rig.asker));
    let secret = asker
        .fetch(n("/p/secret"))
        .await
        .expect("the asker gets the answer");
    assert_eq!(
        secret.content().map(|c| c.to_vec()),
        Some(b"secret".to_vec())
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), rig.sub.recv())
            .await
            .is_err(),
        "the subscriber under /p got the answered Data"
    );

    let public = asker
        .fetch(n("/p/public"))
        .await
        .expect("the asker gets the reply");
    assert_eq!(
        public.content().map(|c| c.to_vec()),
        Some(b"public".to_vec())
    );
    let at_sub = tokio::time::timeout(Duration::from_secs(2), rig.sub.recv())
        .await
        .expect("the subscriber gets the responded Data")
        .unwrap();
    let at_sub = match LpPacket::decode(at_sub.clone()) {
        Ok(lp) => lp.fragment.unwrap(),
        Err(_) => at_sub,
    };
    assert_eq!(*Data::decode(at_sub).unwrap().name, n("/p/public"));
    rig.shutdown.shutdown().await;
}

/// `Producer::serve` on an in-process face answers privately.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_producer_answer_reaches_the_asker_and_not_a_subscriber() {
    let mut rig = rig().await;
    let (seen_tx, seen_rx) = mpsc::unbounded_channel();
    let producer = Producer::from_handle(rig.producer.take().unwrap(), n("/p"));
    let h = handler(seen_tx);
    tokio::spawn(async move { producer.serve(h).await });
    subscriber_sees_only_the_public_reply(rig, seen_rx).await;
}

/// A `DemuxConnection` serve on an in-process face answers privately.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_demux_answer_reaches_the_asker_and_not_a_subscriber() {
    let mut rig = rig().await;
    let (seen_tx, seen_rx) = mpsc::unbounded_channel();
    let conn = DemuxConnection::new(Arc::new(InProcConnection::new(
        rig.producer.take().unwrap(),
    )));
    let h = handler(seen_tx);
    let guard = conn.serve_scoped(n("/p"), h);
    subscriber_sees_only_the_public_reply(rig, seen_rx).await;
    drop(guard);
}
