//! Shared conformance contract for real [`Transport`] implementations run
//! **through [`Face::from_transport`]**, so `Transport`, `ErasedTransport`, and
//! `LinkService` are always verified together rather than through isolated mocks.
//!
//! Gated behind `#[cfg(any(test, feature = "test-support"))]` so production
//! builds pay zero dependency or code cost.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::side_header::{HEADER_LEN, SideHeader, SideKind};
use crate::{Face, FaceId, SIDE_MARKER, SideClass, SideRefused};

pub type BoxOptFuture = Pin<Box<dyn Future<Output = Option<Bytes>> + Send>>;

/// One live `(engine-side Face, far-end peer hooks)` pair for the transport
/// contract suite.
pub struct ContractPair {
    /// Engine-side face, constructed via `Face::from_transport(...)`.
    pub face: Arc<Face>,
    /// Receive the next NDN packet arriving at the far end (already decoded out
    /// of any transport framing).
    pub recv_peer: Box<dyn FnMut() -> BoxOptFuture + Send>,
    /// Receive one side frame of `class` at the far end, if this transport
    /// carries side frames.
    pub recv_side_peer: Option<Box<dyn FnMut(SideClass) -> BoxOptFuture + Send>>,
    /// Drop / close the far end to exercise peer-death wakeups.
    pub close_peer: Box<dyn FnOnce() + Send>,
}

/// Build a valid bare NDN Interest TLV tagged with `seq` (unique bytes per index).
pub fn sample_ndn_packet(seq: u8) -> Bytes {
    // Minimal well-formed NDN Interest TLV: Type 0x05, Len 6, Name(0x07, 4, Generic(0x08, 2, [0xAA, seq]))
    Bytes::from(vec![0x05, 0x06, 0x07, 0x04, 0x08, 0x02, 0xAA, seq])
}

/// Build a valid side frame of `class` and total byte length `len` (>= `HEADER_LEN`).
pub fn sample_side_frame(class: SideClass, route_id: u64, len: usize) -> Bytes {
    let hdr = SideHeader::new(class, SideKind::Data, route_id).expect("valid side header");
    let mut v = Vec::with_capacity(len.max(HEADER_LEN));
    v.extend_from_slice(&hdr.encode());
    v.resize(len.max(HEADER_LEN), 0x5A);
    debug_assert_eq!(v[0], SIDE_MARKER);
    Bytes::from(v)
}

/// Verify that `Face::send_batch` delivers a multi-packet burst in exact order
/// through `LinkService::send_batch` + `ErasedTransport::send_batch[_with_source]`.
pub async fn assert_send_batch_order(pair: &mut ContractPair, count: u8) {
    let uses_lp = pair.face.kind().uses_lp_framing();
    let raw_pkts: Vec<Bytes> = (0..count).map(sample_ndn_packet).collect();
    let wires: Vec<Bytes> = if uses_lp {
        raw_pkts
            .iter()
            .map(|p| ndn_packet::lp::encode_lp_packet(p))
            .collect()
    } else {
        raw_pkts.clone()
    };

    let face = Arc::clone(&pair.face);
    let send_task = tokio::spawn(async move {
        face.send_batch(&wires, Some(FaceId(9)))
            .await
            .expect("Face::send_batch must succeed");
    });

    for (i, expected_raw) in raw_pkts.iter().enumerate() {
        let got = tokio::time::timeout(Duration::from_secs(2), (pair.recv_peer)())
            .await
            .unwrap_or_else(|_| panic!("timed out receiving packet {i}/{count}"))
            .unwrap_or_else(|| panic!("peer closed early at packet {i}/{count}"));
        let actual = if uses_lp && ndn_packet::lp::is_lp_packet(&got) {
            ndn_packet::lp::LpPacket::decode(got)
                .expect("valid LpPacket")
                .fragment
                .expect("LpPacket fragment")
        } else {
            got
        };
        assert_eq!(
            &actual, expected_raw,
            "packet {i} corrupted or reordered across Face::send_batch"
        );
    }
    send_task.await.expect("send task joined");
}

/// Verify the side-frame refusal contract on `pair.face`:
/// - Non-marker frames (`0x05...`) are always refused (`Malformed` if carried, `NotCarried`/`Unsupported` if not).
/// - Oversize frames (`side_frame_max() + 1`) are refused `TooLarge` on carried datagram paths.
/// - Refused frames never corrupt subsequent NDN packets on the same face.
pub async fn assert_side_refusal_contract(pair: &mut ContractPair) {
    let max = pair.face.side_frame_max();
    let ndn = sample_ndn_packet(0xFE);

    if max == 0 {
        let frame = sample_side_frame(SideClass::Datagram, 1, 32);
        assert_eq!(
            pair.face
                .send_side(frame.clone(), SideClass::Datagram)
                .await,
            Err(SideRefused::NotCarried),
            "transport with side_frame_max()==0 must refuse send_side NotCarried"
        );
        assert!(
            matches!(
                pair.face.forward_side(frame, SideClass::Datagram),
                Err(SideRefused::Unsupported | SideRefused::NotCarried)
            ),
            "transport with side_frame_max()==0 must refuse forward_side"
        );
    } else {
        if pair.face.side_carries(SideClass::Datagram) {
            assert_eq!(
                pair.face.send_side(ndn.clone(), SideClass::Datagram).await,
                Err(SideRefused::Malformed),
                "non-marker NDN packet must be refused Malformed on send_side"
            );
            assert_eq!(
                pair.face
                    .forward_side_from(ndn.clone(), SideClass::Datagram, FaceId(7)),
                Err(SideRefused::Malformed),
                "non-marker NDN packet must be refused Malformed on forward_side_from"
            );
            let oversize = sample_side_frame(SideClass::Datagram, 1, max + 1);
            assert!(
                matches!(
                    pair.face
                        .send_side(oversize.clone(), SideClass::Datagram)
                        .await,
                    Err(SideRefused::TooLarge { .. })
                ),
                "oversize datagram side frame must be refused TooLarge on send_side"
            );
            assert!(
                matches!(
                    pair.face
                        .forward_side_from(oversize, SideClass::Datagram, FaceId(7)),
                    Err(SideRefused::TooLarge { .. })
                ),
                "oversize datagram side frame must be refused TooLarge on forward_side_from"
            );
        }
        if !pair.face.side_carries(SideClass::Stream) {
            let stream = sample_side_frame(SideClass::Stream, 1, 32);
            assert_eq!(
                pair.face.send_side(stream.clone(), SideClass::Stream).await,
                Err(SideRefused::NotCarried),
                "datagram-only transport must refuse Stream class NotCarried on send_side"
            );
            assert_eq!(
                pair.face
                    .forward_side_from(stream, SideClass::Stream, FaceId(7)),
                Err(SideRefused::NotCarried),
                "datagram-only transport must refuse Stream class NotCarried on forward_side_from"
            );
        }
    }

    // Subsequent NDN packet must still cross cleanly after refused side frames.
    let wire = if pair.face.kind().uses_lp_framing() {
        ndn_packet::lp::encode_lp_packet(&ndn)
    } else {
        ndn.clone()
    };
    pair.face
        .send_bytes(wire)
        .await
        .expect("NDN send after side refusals");
    let got = tokio::time::timeout(Duration::from_secs(2), (pair.recv_peer)())
        .await
        .expect("NDN recv after side refusals timed out")
        .expect("peer closed after side refusals");
    let actual = if pair.face.kind().uses_lp_framing() && ndn_packet::lp::is_lp_packet(&got) {
        ndn_packet::lp::LpPacket::decode(got)
            .expect("valid LpPacket")
            .fragment
            .expect("fragment")
    } else {
        got
    };
    assert_eq!(
        actual, ndn,
        "refused side frames must not corrupt NDN stream"
    );
}

/// Verify event-driven backpressure (`side_room_ready`) and peer-death wakeup
/// on a transport with a bounded side queue of `class`:
/// 1. Fill via `forward_side_from` until `SideRefused::Full`.
/// 2. Assert `!side_room_for`.
/// 3. Spawn `side_room_ready(class, frame.len())`, drain 1 frame at the peer,
///    and assert `side_room_ready` wakes promptly with `Some(())`.
/// 4. Re-fill until `Full`, close the peer, and assert `side_room_ready` wakes
///    with `Some(())` and `side_room_for` reports `true` (so callers hit `Closed`
///    rather than stalling).
pub async fn assert_side_backpressure_and_peer_death(
    mut pair: ContractPair,
    class: SideClass,
    frame_len: usize,
    fill_cap: usize,
) {
    let frame = sample_side_frame(class, 42, frame_len);
    let mut pushed = 0usize;
    loop {
        match pair.face.forward_side_from(frame.clone(), class, FaceId(7)) {
            Ok(()) => {
                pushed += 1;
                assert!(
                    pushed <= fill_cap,
                    "side queue did not reach Full within {fill_cap} frames"
                );
            }
            Err(SideRefused::Full) => break,
            Err(other) => panic!("unexpected refusal while filling side queue: {other:?}"),
        }
    }
    assert!(
        !pair.face.side_room_for(&frame, class),
        "full side queue must report !side_room_for"
    );

    // Waiter must wake promptly when peer drains a single frame.
    let face = Arc::clone(&pair.face);
    let len = frame.len();
    let waiter = tokio::spawn(async move { face.side_room_ready(class, len).await });
    tokio::time::sleep(Duration::from_millis(2)).await;

    let recv_side = pair
        .recv_side_peer
        .as_mut()
        .expect("backpressure contract requires recv_side_peer");
    let got = tokio::time::timeout(Duration::from_secs(2), recv_side(class))
        .await
        .expect("peer side recv timed out")
        .expect("peer side closed early");
    assert_eq!(got, frame);

    let woke = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("side_room_ready must wake promptly after peer drain")
        .expect("waiter joined");
    assert_eq!(woke, Some(()));
    assert!(pair.face.side_room_for(&frame, class));

    // Re-fill until Full, then drop/close peer: side_room_ready must wake and
    // side_room_for must flip true so callers surface Closed instead of stalling.
    while pair
        .face
        .forward_side_from(frame.clone(), class, FaceId(7))
        .is_ok()
    {}
    assert!(!pair.face.side_room_for(&frame, class));

    let face = Arc::clone(&pair.face);
    let waiter = tokio::spawn(async move { face.side_room_ready(class, len).await });
    tokio::time::sleep(Duration::from_millis(2)).await;

    drop(pair.recv_side_peer);
    drop(pair.recv_peer);
    (pair.close_peer)();

    let woke = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("side_room_ready must wake on peer death")
        .expect("waiter joined");
    assert_eq!(woke, Some(()));
    assert!(
        pair.face.side_room_for(&frame, class),
        "closed transport must report side_room_for == true so callers hit Closed"
    );
    assert_eq!(
        pair.face.forward_side_from(frame, class, FaceId(7)),
        Err(SideRefused::Closed),
        "closed transport must return Closed (never Full) on forward_side_from"
    );
}
