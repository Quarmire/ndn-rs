//! A face that does not take its packets loses them, and the pipeline goes on for everybody else: with
//! one pipeline thread (a phone, ndn-agent) one that waited for it would stop them all.

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_local::InProcFace;
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_transport::FaceId;

/// What the queue of a face holds.
const QUEUE: usize = 2_048;

const MUTE: FaceId = FaceId(1);
const READS: FaceId = FaceId(2);

/// An Interest nobody answers: a Nack comes back.
fn nobodys(i: usize) -> Bytes {
    let name: Name = format!("/nobody/{i}").parse().unwrap();
    InterestBuilder::new(name).build()
}

fn one_thread() -> EngineConfig {
    EngineConfig {
        pipeline_threads: 1,
        ..EngineConfig::default()
    }
}

#[tokio::test]
async fn nobody_waits_for_a_program_that_does_not_read() {
    let (mute, sends) = InProcFace::new(MUTE, 16);
    let (reads, asks) = InProcFace::new(READS, 16);
    let builder = EngineBuilder::new(one_thread()).face(mute).face(reads);
    let (engine, _shutdown) = builder.build().await.expect("an engine");

    // What its face and its queue hold, and 300 more, which would be waited for 100 ms each.
    for i in 0..QUEUE + 400 {
        sends.send(nobodys(i)).await.unwrap();
    }
    asks.send(nobodys(0)).await.unwrap();
    let nack = tokio::time::timeout(Duration::from_secs(5), asks.recv()).await;
    assert!(nack.expect("the other is answered").is_some());

    let states = engine.face_states();
    let drops = |face| {
        let state = states.get(&face).expect("it is there");
        state.counters.out_drops.load(Ordering::Relaxed)
    };
    assert!(drops(MUTE) > 200, "{} are lost to it", drops(MUTE));
    assert_eq!(drops(READS), 0);
}

/// The senders have their turn while packets wait to be forwarded: a program that reads is given
/// more than its queue holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_longer_than_the_queue_reaches_a_program_that_reads() {
    const BURST: usize = QUEUE * 3;
    let (face, program) = InProcFace::new(READS, BURST);
    let builder = EngineBuilder::new(one_thread()).face(face);
    let (engine, _shutdown) = builder.build().await.expect("an engine");
    for i in 0..BURST {
        program.send(nobodys(i)).await.unwrap();
    }
    let mut got = 0;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(500), program.recv()).await {
        got += 1;
    }
    let states = engine.face_states();
    let counters = &states.get(&READS).expect("it is there").counters;
    let [late, lost] = [&counters.in_drops, &counters.out_drops].map(|n| n.load(Ordering::Relaxed));
    assert!(
        lost < 300,
        "its queue was full before its sender ran: {lost} are lost"
    );
    assert_eq!(got as u64 + late + lost, BURST as u64);
}
