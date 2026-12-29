//! A packet that makes the forwarding code panic is lost alone: the pipeline goes on, and an operator
//! reads which packet it was.

use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_local::InProcFace;
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_strategy::StrategyContext;
use ndn_transport::{FaceId, ForwardingAction};
use smallvec::{SmallVec, smallvec};

use crate::fib_shadow_diagnostic::capture_trace;

/// Panics over what is below `/broken`; for all else it has nowhere to send, which is a Nack.
struct Breaks(Name);

impl ndn_strategy::Strategy for Breaks {
    fn name(&self) -> &Name {
        &self.0
    }

    fn after_receive_interest(&self, ctx: &StrategyContext) -> SmallVec<[ForwardingAction; 2]> {
        assert!(!ctx.name.to_string().starts_with("/broken"), "broken");
        smallvec![]
    }

    fn after_receive_data(&self, _: &StrategyContext) -> SmallVec<[ForwardingAction; 2]> {
        smallvec![]
    }
}

fn interest(name: &str) -> Bytes {
    InterestBuilder::new(name.parse::<Name>().unwrap()).build()
}

async fn goes_on_with(pipeline_threads: usize) {
    let (logged, _guard) = capture_trace("fwd.pipeline=error");
    let (face, asks) = InProcFace::new(FaceId(1), 64);
    let config = EngineConfig {
        pipeline_threads,
        ..EngineConfig::default()
    };
    let strategy = Breaks("/localhost/nfd/strategy/breaks/v=1".parse().unwrap());
    let builder = EngineBuilder::new(config).strategy(strategy).face(face);
    let (_engine, _shutdown) = builder.build().await.expect("an engine");

    // More than there are workers, and the last ones are in one batch with the packet after them.
    for i in 0..3 * pipeline_threads {
        asks.send(interest(&format!("/broken/{i}"))).await.unwrap();
    }
    asks.send(interest("/whole")).await.unwrap();
    let nack = tokio::time::timeout(Duration::from_secs(2), asks.recv()).await;
    assert!(nack.expect("the next packet is forwarded").is_some());

    let logged = logged.text();
    for i in 0..3 * pipeline_threads {
        assert!(logged.contains(&format!("/broken/{i}")), "{logged}");
    }
}

#[tokio::test]
async fn one_worker_goes_on_after_a_panic() {
    goes_on_with(1).await;
}

#[tokio::test]
async fn several_workers_go_on_after_as_many_panics() {
    goes_on_with(3).await;
}
