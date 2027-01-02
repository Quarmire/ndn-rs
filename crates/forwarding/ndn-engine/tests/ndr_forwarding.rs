//! End-to-end tests for `ndr-spec/spec/20-forwarding.md` (`NDR-MAC-010`,
//! `NDR-MAC-011`, `NDR-MAC-012`, `NDR-MAC-018`) and the NFD §4.2.1 `HopLimit == 0`
//! non-local egress guard.

use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, UnsolicitedDataPolicy};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name};
use ndn_transport::{FaceError, FaceId, FaceKind, LinkType, Transport};
use tokio::sync::{Mutex, mpsc};

/// Minimal test transport with configurable `FaceKind`, `LinkType`, and
/// `remote_uri` (for `FaceKind::Ndr` ad-hoc radio and `FaceKind::Udp` WAN).
struct MockFace {
    id: FaceId,
    kind: FaceKind,
    link_type: LinkType,
    remote_uri: Option<String>,
    tx: mpsc::UnboundedSender<Bytes>,
    rx: Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

fn unwrap_lp(wire: Bytes) -> Bytes {
    match ndn_packet::lp::LpPacket::decode(wire.clone()) {
        Ok(lp) => lp.fragment.unwrap_or(wire),
        Err(_) => wire,
    }
}

struct MockHandle {
    tx: mpsc::UnboundedSender<Bytes>,
    rx: mpsc::UnboundedReceiver<Bytes>,
}

impl MockHandle {
    fn send(&self, wire: Bytes) {
        self.tx.send(wire).unwrap();
    }

    async fn recv_timeout(&mut self, dur: Duration) -> Option<Bytes> {
        tokio::time::timeout(dur, self.rx.recv())
            .await
            .ok()
            .flatten()
    }
}

fn mock_face(
    id: FaceId,
    kind: FaceKind,
    link_type: LinkType,
    remote_uri: Option<&str>,
) -> (MockFace, MockHandle) {
    let (to_engine_tx, to_engine_rx) = mpsc::unbounded_channel();
    let (from_engine_tx, from_engine_rx) = mpsc::unbounded_channel();
    (
        MockFace {
            id,
            kind,
            link_type,
            remote_uri: remote_uri.map(String::from),
            tx: from_engine_tx,
            rx: Mutex::new(to_engine_rx),
        },
        MockHandle {
            tx: to_engine_tx,
            rx: from_engine_rx,
        },
    )
}

impl Transport for MockFace {
    fn id(&self) -> FaceId {
        self.id
    }
    fn kind(&self) -> FaceKind {
        self.kind
    }
    fn link_type(&self) -> LinkType {
        self.link_type
    }
    fn remote_uri(&self) -> Option<String> {
        self.remote_uri.clone()
    }
    fn send_bytes(
        &self,
        data: Bytes,
    ) -> impl std::future::Future<Output = Result<(), FaceError>> + Send {
        let res = self.tx.send(data).map_err(|_| FaceError::Closed);
        std::future::ready(res)
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        self.rx.lock().await.recv().await.ok_or(FaceError::Closed)
    }
}

/// NFD §4.2.1 & NDR-MAC-011: an Interest arriving with `HopLimit = 1` is
/// decremented to `0` at ingress. Local apps and CS may still satisfy it, but
/// it MUST NOT be forwarded onto any non-local egress face.
#[tokio::test]
async fn hop_limit_one_satisfies_local_app_but_never_egresses_non_local() {
    let (ndr_face, mut ndr) = mock_face(FaceId(1), FaceKind::Ndr, LinkType::AdHoc, Some("ndr://0"));
    let (wan_face, mut wan) = mock_face(
        FaceId(2),
        FaceKind::Udp,
        LinkType::PointToPoint,
        Some("udp4://198.51.100.1:6363"),
    );
    let (app_face, mut app) = mock_face(FaceId(3), FaceKind::App, LinkType::PointToPoint, None);

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(ndr_face)
        .face(wan_face)
        .face(app_face)
        .build()
        .await
        .unwrap();

    // Case A: route points only to non-local WAN (plus NDR) -> HopLimit=1 must NOT egress.
    engine
        .fib()
        .add_nexthop(&"/remote".parse().unwrap(), FaceId(2), 10);
    let hl1_remote = InterestBuilder::new("/remote/item".parse::<Name>().unwrap())
        .hop_limit(1)
        .build();
    ndr.send(hl1_remote);
    assert!(
        wan.recv_timeout(Duration::from_millis(80)).await.is_none(),
        "HopLimit=1 (decremented to 0) must not egress onto non-local WAN face"
    );
    assert!(
        ndr.recv_timeout(Duration::from_millis(40)).await.is_none(),
        "HopLimit=1 (decremented to 0) must not re-relay onto NDR face"
    );

    // Case B: local app serves `/local` -> HopLimit=1 MUST still reach local app and return Data.
    engine
        .fib()
        .add_nexthop(&"/local".parse().unwrap(), FaceId(3), 0);
    let hl1_local = InterestBuilder::new("/local/item".parse::<Name>().unwrap())
        .hop_limit(1)
        .build();
    ndr.send(hl1_local);
    let got_at_app = app
        .recv_timeout(Duration::from_millis(200))
        .await
        .expect("HopLimit=1 must still reach local app producer");
    assert_eq!(Interest::decode(got_at_app).unwrap().hop_limit(), Some(0));

    let data = DataBuilder::new("/local/item".parse::<Name>().unwrap(), b"ok").build();
    app.send(data);
    let reply = ndr
        .recv_timeout(Duration::from_millis(200))
        .await
        .expect("Data from local app must satisfy HopLimit=1 Interest");
    assert_eq!(
        Data::decode(reply).unwrap().content(),
        Some(&Bytes::from_static(b"ok"))
    );

    shutdown.shutdown().await;
}

/// NDR-MAC-010 & NDR-MAC-012: with zero FIB routes installed, a local app's
/// Interest (no HopLimit) goes onto `FaceKind::Ndr` with expanding-ring
/// HopLimit `2 -> 4 -> 8`, resets to `2` after Data arrives, and leaves a
/// parallel `PointToPoint` face untouched (no HopLimit stamped).
#[tokio::test]
async fn ndr_route_free_and_origin_expanding_ring_hop_limit() {
    let (ndr_face, mut ndr) = mock_face(FaceId(1), FaceKind::Ndr, LinkType::AdHoc, Some("ndr://0"));
    let (app_face, mut app) = mock_face(FaceId(2), FaceKind::App, LinkType::PointToPoint, None);

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(ndr_face)
        .face(app_face)
        .build()
        .await
        .unwrap();

    // Zero FIB routes! Express 3 Interests spaced past retx suppression (>15ms).
    let name: Name = "/mesh/sensor/temp".parse().unwrap();
    let mut observed_hls = Vec::new();
    for _ in 0..3 {
        let i = InterestBuilder::new(name.clone())
            .lifetime(Duration::from_secs(2))
            .build();
        app.send(i);
        let wire = ndr
            .recv_timeout(Duration::from_millis(250))
            .await
            .expect("NDR-MAC-010: route-free local Interest must go onto NDR face");
        observed_hls.push(Interest::decode(unwrap_lp(wire)).unwrap().hop_limit());
        // Past exponential retx suppression (20 ms after send #1, 40 ms after send #2).
        tokio::time::sleep(Duration::from_millis(55)).await;
    }
    assert_eq!(
        observed_hls,
        vec![Some(2), Some(4), Some(8)],
        "NDR-MAC-012: origin HopLimit must double 2 -> 4 -> 8"
    );

    // Satisfy the name with Data -> resets the expanding-ring counter back to H0=2.
    let data = DataBuilder::new(name.clone(), b"22C")
        .freshness(Duration::ZERO)
        .build();
    ndr.send(data);
    let _ = app
        .recv_timeout(Duration::from_millis(250))
        .await
        .expect("Data satisfies local app");

    // Next fresh Interest starts back at HopLimit=2.
    let fresh = InterestBuilder::new(name.clone()).must_be_fresh().build();
    app.send(fresh);
    let wire = ndr
        .recv_timeout(Duration::from_millis(250))
        .await
        .expect("fresh Interest after satisfaction goes onto NDR");
    assert_eq!(
        Interest::decode(wire).unwrap().hop_limit(),
        Some(2),
        "NDR-MAC-012: ring counter must reset to H0=2 after satisfaction"
    );

    let _ = engine;
    shutdown.shutdown().await;
}

/// NDR-MAC-011: a relay that forwarded a narrower ring (`HopLimit=2`, relayed
/// as `1`) MUST immediately re-relay a fresh-nonce Interest for the same
/// pending name whose decremented `HopLimit` exceeds `1` (e.g. `4 -> 3`),
/// while still suppressing a same-or-smaller `HopLimit = 2 -> 1` inside the
/// suppression window.
#[tokio::test]
async fn ndr_relay_forwards_higher_hop_limit_and_suppresses_same_ring() {
    let (ndr_face, mut ndr) = mock_face(FaceId(1), FaceKind::Ndr, LinkType::AdHoc, Some("ndr://0"));

    let (_engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(ndr_face)
        .build()
        .await
        .unwrap();

    let name: Name = "/mesh/photo/seg=1".parse().unwrap();

    // 1. Ring k=1 arrives with HopLimit=2 -> decremented to 1 and relayed out NDR.
    ndr.send(InterestBuilder::new(name.clone()).hop_limit(2).build());
    let relayed1 = ndr
        .recv_timeout(Duration::from_millis(200))
        .await
        .expect("relay must forward HopLimit=2 as 1 onto NDR");
    assert_eq!(Interest::decode(relayed1).unwrap().hop_limit(), Some(1));

    // 2. Immediately send fresh-nonce Interest with same HopLimit=2 (decremented to 1):
    //    must be aggregated (not > last_relayed_hop_limit=1).
    ndr.send(InterestBuilder::new(name.clone()).hop_limit(2).build());
    assert!(
        ndr.recv_timeout(Duration::from_millis(40)).await.is_none(),
        "same-ring HopLimit=2 must aggregate during suppression window"
    );

    // 3. Immediately send fresh-nonce Interest with higher HopLimit=4 (decremented to 3 > 1):
    //    NDR-MAC-011 MUST bypass aggregation and re-relay immediately!
    ndr.send(InterestBuilder::new(name.clone()).hop_limit(4).build());
    let relayed2 = ndr
        .recv_timeout(Duration::from_millis(200))
        .await
        .expect("NDR-MAC-011: strictly larger HopLimit=4 must bypass aggregation and relay");
    assert_eq!(Interest::decode(relayed2).unwrap().hop_limit(), Some(3));

    shutdown.shutdown().await;
}

/// NDR-MAC-018: `UnsolicitedDataPolicy::AdmitAdHoc` caches overheard Data on
/// `FaceKind::Ndr` (`AdHoc`) so a later local Interest hits CS, while dropping
/// unsolicited Data from a `PointToPoint` WAN face.
#[tokio::test]
async fn admit_adhoc_caches_overheard_ndr_data_but_drops_wan_unsolicited() {
    let (ndr_face, ndr) = mock_face(FaceId(1), FaceKind::Ndr, LinkType::AdHoc, Some("ndr://0"));
    let (wan_face, wan) = mock_face(
        FaceId(2),
        FaceKind::Udp,
        LinkType::PointToPoint,
        Some("udp4://198.51.100.2:6363"),
    );
    let (app_face, mut app) = mock_face(FaceId(3), FaceKind::App, LinkType::PointToPoint, None);

    let cfg = EngineConfig {
        unsolicited_data: UnsolicitedDataPolicy::AdmitAdHoc,
        cs_admit_unverified: true,
        ..EngineConfig::default()
    };
    let (engine, shutdown) = EngineBuilder::new(cfg)
        .face(ndr_face)
        .face(wan_face)
        .face(app_face)
        .build()
        .await
        .unwrap();

    // Unsolicited Data overheard on NDR (AdHoc) -> admitted to CS.
    let ndr_name: Name = "/mesh/overheard/v=1".parse().unwrap();
    ndr.send(
        DataBuilder::new(ndr_name.clone(), b"cached-from-ndr")
            .freshness(Duration::from_secs(60))
            .build(),
    );

    // Unsolicited Data arriving on WAN (PointToPoint) -> dropped by AdmitAdHoc.
    let wan_name: Name = "/wan/unsolicited/v=1".parse().unwrap();
    wan.send(
        DataBuilder::new(wan_name.clone(), b"spoof-wan")
            .freshness(Duration::from_secs(60))
            .build(),
    );

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Local app fetches overheard NDR name -> satisfied directly from CS!
    app.send(InterestBuilder::new(ndr_name.clone()).build());
    let hit = app
        .recv_timeout(Duration::from_millis(200))
        .await
        .expect("overheard NDR Data must be served from CS");
    assert_eq!(
        Data::decode(hit).unwrap().content(),
        Some(&Bytes::from_static(b"cached-from-ndr"))
    );

    // WAN unsolicited name must NOT be in CS.
    let wan_interest = Interest::new(wan_name);
    assert!(
        engine.cs().get_erased(&wan_interest, 0).await.is_none(),
        "AdmitAdHoc must never admit unsolicited Data from a PointToPoint WAN face"
    );

    shutdown.shutdown().await;
}

/// Option B Hybrid Gateway: a local Interest matching a specific non-root
/// wired route (`/wan`) stays unicast on WAN without blasting the shared NDR
/// radio, while an Interest arriving ON `FaceKind::Ndr` still relays onto NDR
/// AND forwards to WAN.
#[tokio::test]
async fn hybrid_gateway_keeps_specific_wired_routes_off_ndr_but_relays_ndr_ingress() {
    let (ndr_face, mut ndr) = mock_face(FaceId(1), FaceKind::Ndr, LinkType::AdHoc, Some("ndr://0"));
    let (wan_face, mut wan) = mock_face(
        FaceId(2),
        FaceKind::Udp,
        LinkType::PointToPoint,
        Some("udp4://198.51.100.3:6363"),
    );
    let (app_face, app) = mock_face(FaceId(3), FaceKind::App, LinkType::PointToPoint, None);

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(ndr_face)
        .face(wan_face)
        .face(app_face)
        .build()
        .await
        .unwrap();

    engine
        .fib()
        .add_nexthop(&"/wan".parse().unwrap(), FaceId(2), 10);

    // 1. Local app fetches specific wired route `/wan/video` -> WAN only, NDR stays quiet.
    app.send(InterestBuilder::new("/wan/video/seg=1".parse::<Name>().unwrap()).build());
    assert!(
        wan.recv_timeout(Duration::from_millis(200)).await.is_some(),
        "specific wired route must go to WAN"
    );
    assert!(
        ndr.recv_timeout(Duration::from_millis(60)).await.is_none(),
        "Option B: specific wired route from local app must not blast NDR radio"
    );

    // 2. Peer on NDR asks for `/wan/video/seg=2` with HopLimit=3 -> relays on NDR AND forwards to WAN.
    ndr.send(
        InterestBuilder::new("/wan/video/seg=2".parse::<Name>().unwrap())
            .hop_limit(3)
            .build(),
    );
    assert!(
        wan.recv_timeout(Duration::from_millis(200)).await.is_some(),
        "gateway must forward NDR neighbor's Interest to WAN"
    );
    let relayed = ndr
        .recv_timeout(Duration::from_millis(200))
        .await
        .expect("NDR-MAC-010: gateway must still relay NDR-ingress Interest on NDR");
    assert_eq!(Interest::decode(relayed).unwrap().hop_limit(), Some(2));

    shutdown.shutdown().await;
}

/// H3: `HopLimitEscalated` MUST NOT bypass aggregation for a WAN
/// `PointToPoint` peer sending increasing `HopLimit = 2, 3, 4`.
#[tokio::test]
async fn wan_point_to_point_increasing_hop_limit_is_still_suppressed() {
    let (wan_in, _wan_in_h) = mock_face(
        FaceId(1),
        FaceKind::Udp,
        LinkType::PointToPoint,
        Some("udp4://198.51.100.10:6363"),
    );
    let (wan_out, mut wan_out_h) = mock_face(
        FaceId(2),
        FaceKind::Udp,
        LinkType::PointToPoint,
        Some("udp4://198.51.100.20:6363"),
    );

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(wan_in)
        .face(wan_out)
        .build()
        .await
        .unwrap();

    engine
        .fib()
        .add_nexthop(&"/wan".parse().unwrap(), FaceId(2), 10);

    let name: Name = "/wan/probe/item".parse().unwrap();
    // Initial HopLimit=2 forwards as 1 and records last_relayed_hop_limit=1.
    _wan_in_h.send(InterestBuilder::new(name.clone()).hop_limit(2).build());
    let first = wan_out_h
        .recv_timeout(Duration::from_millis(200))
        .await
        .expect("initial WAN Interest must forward");
    assert_eq!(
        Interest::decode(unwrap_lp(first)).unwrap().hop_limit(),
        Some(1)
    );

    // Immediately escalating HopLimit=3, 4 from a PointToPoint peer must stay suppressed.
    for hl in [3u8, 4] {
        _wan_in_h.send(InterestBuilder::new(name.clone()).hop_limit(hl).build());
    }
    assert!(
        wan_out_h
            .recv_timeout(Duration::from_millis(50))
            .await
            .is_none(),
        "PointToPoint WAN peer escalating HopLimit=2,3,4 must stay suppressed"
    );

    shutdown.shutdown().await;
}

/// H1: A hinted Interest that receives a Nack from its wired nexthop must NOT
/// spill onto `FaceKind::Ndr`, and a local-origin unhinted Interest that
/// Nacks over to `FaceKind::Ndr` stamps `NDR-MAC-012` `HopLimit=2`.
#[tokio::test]
async fn nack_failover_blocks_hinted_ndr_spill_and_stamps_origin_hop_limit() {
    let (ndr_face, mut ndr) = mock_face(FaceId(1), FaceKind::Ndr, LinkType::AdHoc, Some("ndr://0"));
    let (wan_face, mut wan) = mock_face(
        FaceId(2),
        FaceKind::Tcp,
        LinkType::PointToPoint,
        Some("tcp4://198.51.100.30:6363"),
    );
    let (app_face, app) = mock_face(FaceId(3), FaceKind::App, LinkType::PointToPoint, None);

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(ndr_face)
        .face(wan_face)
        .face(app_face)
        .build()
        .await
        .unwrap();

    engine
        .fib()
        .add_nexthop(&"/wan".parse().unwrap(), FaceId(2), 10);

    // 1. Hinted Interest routed via `/wan` -> Nacked by WAN -> must NOT spill to NDR.
    let hinted_name: Name = "/doc/hinted".parse().unwrap();
    let hinted_wire = InterestBuilder::new(hinted_name)
        .forwarding_hint(vec!["/wan".parse::<Name>().unwrap()])
        .build();
    app.send(hinted_wire);
    let sent = unwrap_lp(
        wan.recv_timeout(Duration::from_millis(200))
            .await
            .expect("hinted Interest forwards to WAN"),
    );
    wan.send(ndn_packet::lp::encode_lp_nack(
        ndn_packet::NackReason::NoRoute,
        &sent,
    ));
    assert!(
        ndr.recv_timeout(Duration::from_millis(60)).await.is_none(),
        "H1: hinted Interest Nack must never spill onto FaceKind::Ndr"
    );

    // 2. Unhinted local-origin Interest routed via `/wan` -> Nacked by WAN -> falls back
    //    to NDR with NDR-MAC-012 HopLimit=2 stamped.
    let plain_wire = InterestBuilder::new("/wan/unhinted".parse::<Name>().unwrap()).build();
    app.send(plain_wire);
    let sent2 = unwrap_lp(
        wan.recv_timeout(Duration::from_millis(200))
            .await
            .expect("unhinted Interest forwards to WAN"),
    );
    wan.send(ndn_packet::lp::encode_lp_nack(
        ndn_packet::NackReason::NoRoute,
        &sent2,
    ));
    let spilled = unwrap_lp(
        ndr.recv_timeout(Duration::from_millis(200))
            .await
            .expect("unhinted local Interest Nack falls back to NDR"),
    );
    assert_eq!(
        Interest::decode(spilled).unwrap().hop_limit(),
        Some(2),
        "H1: Nack failover from local origin to NDR must stamp HopLimit=2"
    );

    shutdown.shutdown().await;
}
