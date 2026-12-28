//! The carrier over a connection to a forwarder: when a stream frame may go, how large a datagram
//! may be, and who is called when there is room.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_transport::side_header::{SideHeader, SideKind};
use ndn_transport::{SideClass, SideRefused};

use crate::carrier::{Carrier, CarrierRefused};
use crate::kit::{FakeConn, after};
use crate::route::{ConnectionCarrier, DATAGRAM_FRAME_MAX, ROUTE_WAIT, Routes, SINK_LIMIT_FLOOR};

fn frame_of(id: u64) -> Bytes {
    let header = SideHeader::new(SideClass::Stream, SideKind::Data, id).unwrap();
    let mut v = header.encode().to_vec();
    v.resize(64, 0);
    v.into()
}

fn rig() -> (Arc<FakeConn>, Arc<Routes>, Arc<ConnectionCarrier>) {
    let (conn, routes) = (Arc::new(FakeConn::default()), Arc::new(Routes::default()));
    let carrier = ConnectionCarrier::new(conn.clone(), Arc::clone(&routes));
    (conn, routes, Arc::new(carrier))
}

/// The first stream frame waits until a listener's `Keep` came back over the whole way, 1 s at
/// most; a channel that got none sends none, and one that comes later opens it.
#[tokio::test(start_paused = true)]
async fn a_stream_frame_waits_for_the_first_keep() {
    let (conn, routes, carrier) = rig();
    routes.opened(7);
    routes.opened(8);
    let waiting = tokio::spawn({
        let carrier = Arc::clone(&carrier);
        async move { carrier.send_stream(frame_of(7)).await }
    });
    after(500).await;
    assert!(conn.take().is_empty());
    routes.note_keep(7);
    waiting.await.unwrap().unwrap();
    carrier.send_stream(frame_of(7)).await.unwrap();
    assert_eq!((conn.take().len(), routes.kept(7)), (2, 1));

    let began = tokio::time::Instant::now();
    carrier.send_stream(frame_of(8)).await.unwrap();
    assert!(began.elapsed() >= ROUTE_WAIT);
    carrier.send_stream(frame_of(8)).await.unwrap();
    assert!(began.elapsed() < ROUTE_WAIT + Duration::from_millis(10));
    assert_eq!((conn.take().len(), routes.unrouted.get()), (0, 2));
    routes.note_keep(8);
    carrier.send_stream(frame_of(8)).await.unwrap();
    assert_eq!(conn.take().len(), 1);
}

/// A listener judged in later is waited for as well, but no longer than 1 s: the others need the
/// frame.
#[tokio::test(start_paused = true)]
async fn a_later_listeners_keep_is_waited_for_and_does_not_stop_the_others() {
    let (conn, routes, carrier) = rig();
    routes.opened(7);
    routes.note_keep(7);
    carrier.receiver_added(7);
    let began = tokio::time::Instant::now();
    carrier.send_stream(frame_of(7)).await.unwrap();
    assert!(began.elapsed() >= ROUTE_WAIT);
    assert_eq!(conn.take().len(), 1);
    carrier.send_stream(frame_of(7)).await.unwrap();
    assert!(began.elapsed() < ROUTE_WAIT + Duration::from_millis(10));
}

/// Two listeners judged in at once are each waited for: the first one's `Keep` says nothing of the
/// other's way, and what greets the other would be lost on it.
#[tokio::test(start_paused = true)]
async fn each_listener_judged_in_at_once_is_waited_for() {
    let (conn, routes, carrier) = rig();
    routes.opened(7);
    carrier.receiver_added(7);
    carrier.receiver_added(7);
    routes.note_keep(7);
    let greets = tokio::spawn({
        let carrier = Arc::clone(&carrier);
        async move { carrier.send_stream(frame_of(7)).await }
    });
    after(100).await;
    assert!(conn.take().is_empty(), "sent before the second has a way");
    routes.note_keep(7);
    after(1).await;
    assert_eq!(conn.take().len(), 1);
    greets.await.unwrap().unwrap();
}

/// A datagram is as large as the smallest link of the route takes now, no larger than this
/// process's own connection, and a link that says it takes next to nothing makes nobody else's
/// frames small.
#[test]
fn a_datagram_is_as_large_as_the_links_of_the_route_take() {
    let (conn, _, carrier) = rig();
    let own = 100_000;
    conn.frame_max.store(own, Ordering::SeqCst);
    for (says, takes) in [
        (None, DATAGRAM_FRAME_MAX),
        (Some(8_962), 8_962),
        (Some(1_300), 1_300),
        (Some(1_151), 1_151),
        (Some(100), SINK_LIMIT_FLOOR),
        (Some(1_000_000), own),
    ] {
        *conn.sink_limit.lock() = says;
        assert_eq!(carrier.datagram_max_for(7), takes, "{says:?}");
    }
    assert_eq!(carrier.stream_frame_max(), own);
}

/// What a connection refuses is told as what the writer does about it.
#[test]
fn a_refusal_says_whether_to_wait_to_cut_or_to_stop() {
    let (conn, _, carrier) = rig();
    for (says, means) in [
        (SideRefused::Full, CarrierRefused::Full),
        (
            SideRefused::TooLarge {
                size: 9_000,
                max: 1_300,
            },
            CarrierRefused::TooLarge { max: 1_300 },
        ),
        (SideRefused::Closed, CarrierRefused::Closed),
    ] {
        *conn.refuse.lock() = Some(says);
        assert_eq!(carrier.try_send_datagram(frame_of(7)), Err(means));
    }
}

/// Everyone who waits for room is called when there is some, and one whose call panics takes
/// neither those behind it nor those that come later with it.
#[tokio::test]
async fn a_drain_that_panics_does_not_freeze_the_others() {
    let (conn, _, carrier) = rig();
    let flag = || {
        let called = Arc::new(AtomicBool::new(false));
        let set = Arc::clone(&called);
        (called, Box::new(move || set.store(true, Ordering::SeqCst)))
    };
    let (behind, drain) = flag();
    carrier.on_ready(Box::new(|| panic!("a channel's drain broke")));
    carrier.on_ready(drain);
    after(5).await;
    assert!(!behind.load(Ordering::SeqCst), "there is no room yet");
    for _ in 0..2 {
        conn.room.notify_one();
        after(5).await;
    }
    assert!(behind.load(Ordering::SeqCst));
    let (later, drain) = flag();
    carrier.on_ready(drain);
    conn.room.notify_one();
    after(5).await;
    assert!(later.load(Ordering::SeqCst));
}
