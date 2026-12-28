//! Integration test: embedded forwarding engine with Consumer and Producer.
//!
//! Demonstrates the pattern for running NDN on Android or any environment
//! where the app IS the forwarder — no external router, no Unix sockets,
//! no SHM.  Everything runs in-process via `AppFace` channel pairs.

use std::sync::Arc;

use bytes::Bytes;

use ndn_face::local::InProcFace;
use ndn_packet::Name;
use ndn_packet::encode::DataBuilder;
use ndn_transport::FaceId;

use ndn_app::{Consumer, DemuxConnection, EngineAppExt, EngineBuilder, Producer};
use ndn_engine::EngineConfig;
use tokio_util::sync::CancellationToken;

/// A fetch over a named face goes there and nowhere else, whatever the routes say.
#[tokio::test]
async fn a_fetch_over_a_named_face_ignores_the_routes() {
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .expect("engine build");
    let cancel = CancellationToken::new();
    let prefix: Name = "/test".parse().unwrap();
    let mut faces = Vec::new();
    for (says, routed) in [(&b"routed"[..], true), (b"named", false)] {
        let app = engine.app_face(cancel.child_token());
        if routed {
            engine.fib().add_nexthop(&prefix, app.id, 0);
        }
        faces.push(app.id);
        let producer = Producer::new(app.connection, prefix.clone());
        tokio::spawn(async move {
            producer
                .serve(move |interest, responder| async move {
                    let wire = DataBuilder::new((*interest.name).clone(), says).build();
                    responder.respond_bytes(wire).await.ok();
                })
                .await
        });
    }
    // A node's fetches go over a connection that sorts the replies.
    let node = DemuxConnection::new(engine.app_face(cancel.child_token()).connection);
    for mut consumer in [
        engine.app_consumer(cancel.child_token()),
        Consumer::new(node),
    ] {
        let said = async |d: Result<ndn_packet::Data, ndn_app::AppError>| {
            d.unwrap().content().unwrap().clone()
        };
        let name = |x: &str| prefix.clone().append(x);
        assert_eq!(said(consumer.fetch(name("a")).await).await, "routed");
        assert_eq!(
            said(consumer.fetch_on(faces[1], name("b")).await).await,
            "named"
        );
    }
    cancel.cancel();
    shutdown.shutdown().await;
}

/// Full end-to-end test: Consumer sends Interest, Producer replies with Data.
#[tokio::test]
async fn embedded_consumer_producer() {
    // 1. Create two AppFace pairs: one for the consumer, one for the producer.
    let (consumer_face, consumer_handle) = InProcFace::new(FaceId(1), 64);
    let (producer_face, producer_handle) = InProcFace::new(FaceId(2), 64);

    // 2. Build the forwarding engine with both faces.
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(consumer_face)
        .face(producer_face)
        .build()
        .await
        .expect("engine build");

    // 3. Add a FIB route: Interests for /test → producer face.
    let prefix: Name = "/test".parse().unwrap();
    engine.fib().add_nexthop(&prefix, FaceId(2), 0);

    // 4. Create Consumer and Producer from their handles.
    let mut consumer = Consumer::from_handle(consumer_handle);
    let producer = Producer::from_handle(producer_handle, prefix.clone());

    // 5. Run producer in a background task.
    let producer_task = tokio::spawn(async move {
        producer
            .serve(|interest, responder| {
                let name = (*interest.name).clone();
                async move {
                    let wire = DataBuilder::new(name, b"hello from producer").build();
                    responder.respond_bytes(wire).await.ok();
                }
            })
            .await
    });

    // 6. Consumer fetches data. This is a forwarding test, not a trust test
    //    (the producer's Data is unsigned), so the lack of verification is made
    //    explicit via `trust_unchecked` rather than relying on the bare `fetch`.
    //    A real app would use `fetch_verified` — see `secure_fetch.rs`.
    let data = consumer
        .fetch_unverified(prefix.clone())
        .await
        .expect("fetch")
        .trust_unchecked();
    assert_eq!(*data.name, prefix);
    assert_eq!(
        data.content().map(|c| c.to_vec()),
        Some(b"hello from producer".to_vec()),
    );

    // 7. Clean up: drop the engine so AppFace senders close, then producer
    //    loop sees `None` from recv and exits.
    drop(consumer);
    drop(engine);
    shutdown.shutdown().await;
    let _ = producer_task.await;
}

/// Test fetching multiple packets sequentially.
#[tokio::test]
async fn embedded_multiple_fetches() {
    let (consumer_face, consumer_handle) = InProcFace::new(FaceId(1), 64);
    let (producer_face, producer_handle) = InProcFace::new(FaceId(2), 64);

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(consumer_face)
        .face(producer_face)
        .build()
        .await
        .expect("engine build");

    let prefix: Name = "/counter".parse().unwrap();
    engine.fib().add_nexthop(&prefix, FaceId(2), 0);

    let mut consumer = Consumer::from_handle(consumer_handle);
    let producer = Producer::from_handle(producer_handle, prefix.clone());

    let counter = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counter_clone = counter.clone();

    let producer_task = tokio::spawn(async move {
        producer
            .serve(move |interest, responder| {
                let name = (*interest.name).clone();
                let n = counter_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                async move {
                    let payload = n.to_be_bytes();
                    let wire = DataBuilder::new(name, &payload).build();
                    responder.respond_bytes(wire).await.ok();
                }
            })
            .await
    });

    // Fetch 5 times.
    for i in 0u32..5 {
        let name: Name = format!("/counter/{i}").parse().unwrap();
        // Unsigned producer (forwarding test): unverified-by-design, made explicit.
        let data = consumer
            .fetch_unverified(name)
            .await
            .expect("fetch")
            .trust_unchecked();
        let content = data.content().unwrap();
        let val = u32::from_be_bytes(content[..4].try_into().unwrap());
        assert_eq!(val, i);
    }

    drop(consumer);
    drop(engine);
    shutdown.shutdown().await;
    let _ = producer_task.await;
}

/// Test the raw `get()` convenience method.
#[tokio::test]
async fn embedded_consumer_get() {
    let (consumer_face, consumer_handle) = InProcFace::new(FaceId(1), 64);
    let (producer_face, producer_handle) = InProcFace::new(FaceId(2), 64);

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(consumer_face)
        .face(producer_face)
        .build()
        .await
        .expect("engine build");

    let prefix: Name = "/data".parse().unwrap();
    engine.fib().add_nexthop(&prefix, FaceId(2), 0);

    let mut consumer = Consumer::from_handle(consumer_handle);
    let producer = Producer::from_handle(producer_handle, prefix.clone());

    tokio::spawn(async move {
        producer
            .serve(|interest, responder| {
                let name = (*interest.name).clone();
                async move {
                    let wire = DataBuilder::new(name, b"raw bytes").build();
                    responder.respond_bytes(wire).await.ok();
                }
            })
            .await
    });

    let content: Bytes = consumer
        .get(ndn_packet::name!("/data/item"))
        .await
        .expect("get");
    assert_eq!(&content[..], b"raw bytes");

    shutdown.shutdown().await;
}
