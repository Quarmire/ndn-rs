//! An Interest went to one upstream, and that face is gone: nobody is left to answer it. The same
//! Interest asked again goes to whoever the name is routed to now, and does not wait for an answer
//! that cannot come (two devices that dial each other at once close one of their two links, and
//! what a device said over that one it says again as the other's routes come up).

use std::sync::Arc;
use std::time::Duration;

use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_local::InProcFace;
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_strategy::{BestRouteStrategy, ErasedStrategy, MulticastStrategy};
use ndn_transport::{FaceId, FacePersistency};
use tokio_util::sync::CancellationToken;

const APP: FaceId = FaceId(1);
const LOST: FaceId = FaceId(2);
const KEPT: FaceId = FaceId(3);
const SOON: Duration = Duration::from_secs(1);

#[tokio::test]
async fn an_interest_asked_again_leaves_on_the_face_that_took_a_lost_ones_place() {
    let strategies: [Arc<dyn ErasedStrategy>; 2] = [
        Arc::new(MulticastStrategy::new()),
        Arc::new(BestRouteStrategy::new()),
    ];
    for strategy in strategies {
        let what = strategy.name().to_string();
        let (app, app_end) = InProcFace::new(APP, 16);
        let (lost, lost_end) = InProcFace::new(LOST, 16);
        let (kept, kept_end) = InProcFace::new(KEPT, 16);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .face(app)
            .build()
            .await
            .unwrap();
        let prefix: Name = "/group".parse().unwrap();
        engine.strategy_table().insert(&prefix, strategy);
        let add = |face| {
            let cancel = CancellationToken::new();
            engine.add_face_with_persistency(face, cancel, FacePersistency::Persistent);
        };
        let name = prefix.clone().append("state");
        let ask = || {
            InterestBuilder::new(name.clone())
                .lifetime(Duration::from_secs(4))
                .build()
        };

        add(lost);
        engine.fib().add_nexthop(&prefix, LOST, 0);
        app_end.send(ask()).await.unwrap();
        let first = tokio::time::timeout(SOON, lost_end.recv()).await;
        assert!(first.is_ok_and(|w| w.is_some()), "{what}: asked at first");

        add(kept);
        engine.fib().add_nexthop(&prefix, KEPT, 0);
        engine.remove_face(LOST);
        // Past the window within which a repeat is held back, far within the Interest's lifetime.
        tokio::time::sleep(Duration::from_millis(100)).await;
        app_end.send(ask()).await.unwrap();
        let again = tokio::time::timeout(SOON, kept_end.recv()).await;
        assert!(
            again.is_ok_and(|w| w.is_some()),
            "{what}: the Interest asked again waits on the face that is gone"
        );
        shutdown.shutdown().await;
    }
}
