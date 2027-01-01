//! Self-learning strategy: discovery-broadcast on no route, and route-learning
//! from a PrefixAnnouncement carried on Data.
//!
//! Three gates protect route installation: (1) the active strategy for the
//! announced prefix must be self-learning, (2) the prefix is not one of this
//! host's own scope, and (3) the announcement must be authenticated: signed by
//! a key the engine's `Validator` walks to a trust anchor (under
//! `accept-signed`, any signer's; a digest, which anyone can compute,
//! announces nothing). This file pins the gates, broadcast
//! behavior, live use of the learned route, and fail-closed handling for
//! tampered/untrusted announcements.

use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Name, NameComponent};
use ndn_tlv::TlvWriter;
use ndn_transport::FaceId;

const CONSUMER: u64 = 1;
const NEIGHBOR: u64 = 2;
const OTHER: u64 = 3;

async fn recv_timeout(h: &InProcHandle) -> Option<bytes::Bytes> {
    tokio::time::timeout(Duration::from_millis(300), h.recv())
        .await
        .ok()
        .flatten()
}

fn is_interest(wire: &bytes::Bytes) -> bool {
    use ndn_packet::lp::LpPacket;
    wire.first() == Some(&0x05)
        || LpPacket::decode(wire.clone())
            .ok()
            .and_then(|lp| lp.fragment)
            .is_some_and(|f| f.first() == Some(&0x05))
}

/// `[LP [PrefixAnnouncement <pa>] [Fragment <data>]]`.
fn data_with_prefix_announcement(data_wire: &[u8], pa_wire: &[u8]) -> Bytes {
    let mut w = TlvWriter::new();
    w.write_nested(ndn_packet::tlv_type::LP_PACKET, |w| {
        w.write_tlv(ndn_packet::tlv_type::LP_PREFIX_ANNOUNCEMENT, pa_wire);
        w.write_tlv(ndn_packet::tlv_type::LP_FRAGMENT, data_wire);
    });
    w.finish()
}

/// The key of the namespace `prefix` is in (its first component), which the
/// engine under test trusts as an anchor.
fn announcer(prefix: &Name) -> ndn_security::Ed25519Signer {
    let key = Name::from_components(prefix.components().first().cloned())
        .append("KEY")
        .append("announcer");
    ndn_security::Ed25519Signer::from_seed(&[5; 32], key)
}

fn pa_builder(prefix: &str) -> DataBuilder {
    let name: Name = prefix.parse().unwrap();
    let pa_name = name
        .append_component(NameComponent::keyword(Bytes::from_static(b"PA")))
        .append_version(1);
    DataBuilder::new(pa_name, b"")
}

/// An announcement of `prefix` signed by its trusted [`announcer`].
fn pa_for(prefix: &str) -> Bytes {
    use ndn_security::Signer;
    let signer = announcer(&prefix.parse().unwrap());
    pa_builder(prefix).sign_sync(
        ndn_packet::SignatureType::SignatureEd25519,
        Some(signer.key_name()),
        |region| signer.sign_sync(region).unwrap(),
    )
}

/// Hold the [`announcer`] of each namespace announced here as a trust anchor.
fn trust_announcers(engine: &ndn_engine::ForwarderEngine) {
    use ndn_security::Signer;
    let validator = engine.validator().expect("the engine validates");
    for ns in ["/learned", "/localhost", "/localhop"] {
        let signer = announcer(&ns.parse().unwrap());
        assert!(validator.add_trust_anchor(ndn_security::Certificate {
            name: std::sync::Arc::new(signer.key_name().clone()),
            public_key: Bytes::copy_from_slice(&signer.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        }));
    }
}

fn use_self_learning(engine: &ndn_engine::ForwarderEngine) {
    let sl = ndn_strategy::registry::create_by_name(b"self-learning")
        .expect("self-learning strategy registered");
    engine
        .strategy_table()
        .insert(&"/".parse::<Name>().unwrap(), sl);
}

/// Drive a consumer Interest for `/carrier/d` that the neighbor answers with a
/// Data carrying a PrefixAnnouncement for `/learned`. Returns the engine so the
/// caller can inspect the FIB. `self_learning` chooses the gate.
async fn run_announcement_flow(
    self_learning: bool,
    pa: Bytes,
) -> (
    ndn_engine::ForwarderEngine,
    ndn_engine::ShutdownHandle,
    InProcHandle,
    InProcHandle,
) {
    let (fc, hc) = InProcFace::new(FaceId(CONSUMER), 128);
    let (fnb, hnb) = InProcFace::new(FaceId(NEIGHBOR), 128);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(fc)
        .face(fnb)
        .build()
        .await
        .expect("engine build");
    trust_announcers(&engine);
    if self_learning {
        use_self_learning(&engine);
    } else {
        let br: std::sync::Arc<dyn ndn_strategy::ErasedStrategy> =
            std::sync::Arc::new(ndn_strategy::BestRouteStrategy::new());
        engine
            .strategy_table()
            .insert(&"/".parse::<Name>().unwrap(), br);
    }
    engine
        .fib()
        .add_nexthop(&"/carrier".parse().unwrap(), FaceId(NEIGHBOR), 0);

    let interest = InterestBuilder::new(ndn_packet::name!("/carrier/d"))
        .lifetime(Duration::from_secs(2))
        .build();
    hc.send(interest).await.unwrap();
    let _ = recv_timeout(&hnb).await;

    let data = DataBuilder::new(ndn_packet::name!("/carrier/d"), b"x").sign_digest_sha256();
    let wire = data_with_prefix_announcement(&data, &pa);
    hnb.send(wire).await.unwrap();
    let _ = recv_timeout(&hc).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    (engine, shutdown, hc, hnb)
}

fn learned_route_present(engine: &ndn_engine::ForwarderEngine) -> bool {
    engine
        .fib()
        .lpm(&"/learned".parse().unwrap())
        .is_some_and(|e| e.nexthops.iter().any(|h| h.face_id == FaceId(NEIGHBOR)))
}

/// A PrefixAnnouncement signed by an Ed25519 key with no trust anchor — the
/// engine validator cannot establish trust, so it must not install a route.
async fn untrusted_ed25519_pa(prefix: &str) -> Bytes {
    use ndn_security::Signer;
    let name: Name = prefix.parse().unwrap();
    let pa_name = name
        .append_component(NameComponent::keyword(Bytes::from_static(b"PA")))
        .append_version(1);
    let key_name: Name = "/untrusted/KEY/k1".parse().unwrap();
    let signer = ndn_security::Ed25519Signer::from_seed(&[7u8; 32], key_name.clone());
    DataBuilder::new(pa_name, b"")
        .sign(
            ndn_packet::SignatureType::SignatureEd25519,
            Some(&key_name),
            move |region: &[u8]| {
                let owned = region.to_vec();
                async move { signer.sign(&owned).await.unwrap() }
            },
        )
        .await
}

/// Self-learning + a validated PrefixAnnouncement → a route is installed toward
/// the announcing (neighbor) face, under NFD's prefix-announcement route origin
/// (`ROUTE_ORIGIN_PREFIXANN` = 129), so `rib/list` reports it and an
/// origin-scoped `rib/unregister` removes it as NFD does.
#[tokio::test]
async fn validated_announcement_installs_route() {
    let (engine, shutdown, _consumer, _neighbor) =
        run_announcement_flow(true, pa_for("/learned")).await;
    assert!(
        learned_route_present(&engine),
        "self-learning must install a /learned route toward the neighbor face"
    );
    let learned: Name = "/learned".parse().unwrap();
    let origins: Vec<u64> = engine
        .rib()
        .dump()
        .into_iter()
        .filter(|(name, _)| *name == learned)
        .flat_map(|(_, routes)| routes.into_iter().map(|r| r.origin))
        .collect();
    assert_eq!(
        origins,
        vec![ndn_mgmt_wire::control_parameters::origin::PREFIX_ANN],
        "a learned route carries the prefix-announcement origin"
    );
    shutdown.shutdown().await;
}

/// The learned route is not just visible in the FIB: a later Interest under the
/// announced prefix must actually traverse the forwarding path to the
/// announcing neighbor.
#[tokio::test]
async fn learned_route_forwards_followup_interest() {
    let (engine, shutdown, consumer, neighbor) =
        run_announcement_flow(true, pa_for("/learned")).await;
    assert!(
        learned_route_present(&engine),
        "fixture must install the learned route before probing it"
    );

    let followup = InterestBuilder::new(ndn_packet::name!("/learned/item"))
        .lifetime(Duration::from_secs(2))
        .build();
    consumer.send(followup).await.unwrap();
    let forwarded = recv_timeout(&neighbor)
        .await
        .expect("follow-up Interest must reach the announcing neighbor");
    let interest = ndn_packet::Interest::decode(forwarded).expect("forwarded Interest decodes");
    assert_eq!(interest.name.to_string(), "/learned/item");
    shutdown.shutdown().await;
}

/// Strategy gate: an explicit non-learning strategy (`best-route`) ignores
/// PrefixAnnouncements — no route is installed.
#[tokio::test]
async fn non_self_learning_strategy_ignores_announcement() {
    let (engine, shutdown, _consumer, _neighbor) =
        run_announcement_flow(false, pa_for("/learned")).await;
    assert!(
        !learned_route_present(&engine),
        "with best-route, a PrefixAnnouncement installs no route"
    );
    shutdown.shutdown().await;
}

/// Default `AutoStrategy` learns from validated PrefixAnnouncements without
/// blind-flooding unknown prefixes across PointToPoint faces.
#[tokio::test]
async fn auto_strategy_learns_validated_announcement_without_flooding() {
    let (fc, hc) = InProcFace::new(FaceId(CONSUMER), 128);
    let (fnb, hnb) = InProcFace::new(FaceId(NEIGHBOR), 128);
    let (fo, ho) = InProcFace::new(FaceId(OTHER), 128);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(fc)
        .face(fnb)
        .face(fo)
        .build()
        .await
        .expect("engine build");
    trust_announcers(&engine);
    engine
        .fib()
        .add_nexthop(&"/carrier".parse().unwrap(), FaceId(NEIGHBOR), 0);

    // 1. Unknown prefix with no route is NOT flooded across PointToPoint faces.
    let unknown = InterestBuilder::new(ndn_packet::name!("/unknown/probe"))
        .lifetime(Duration::from_secs(2))
        .build();
    hc.send(unknown).await.unwrap();
    assert!(
        recv_timeout(&hnb).await.is_none() && recv_timeout(&ho).await.is_none(),
        "AutoStrategy must never blind-flood unknown prefixes on PointToPoint faces"
    );

    // 2. Validated PrefixAnnouncement carried back on Data installs a RIB route.
    let interest = InterestBuilder::new(ndn_packet::name!("/carrier/d"))
        .lifetime(Duration::from_secs(2))
        .build();
    hc.send(interest).await.unwrap();
    let _ = recv_timeout(&hnb)
        .await
        .expect("carrier Interest reaches neighbor");

    let data = DataBuilder::new(ndn_packet::name!("/carrier/d"), b"x").sign_digest_sha256();
    let wire = data_with_prefix_announcement(&data, &pa_for("/learned"));
    hnb.send(wire).await.unwrap();
    let _ = recv_timeout(&hc).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        learned_route_present(&engine),
        "default AutoStrategy must install a validated PrefixAnnouncement route"
    );
    shutdown.shutdown().await;
}

/// Security: a PrefixAnnouncement with a corrupted signature fails validation,
/// so no route is installed (the validation gate is enforced, not bypassed).
#[tokio::test]
async fn tampered_announcement_installs_no_route() {
    let mut pa = pa_for("/learned").to_vec();
    let n = pa.len();
    pa[n - 1] ^= 0xFF; // corrupt the trailing SignatureValue byte
    let (engine, shutdown, _consumer, _neighbor) =
        run_announcement_flow(true, Bytes::from(pa)).await;
    assert!(
        !learned_route_present(&engine),
        "a PrefixAnnouncement that fails validation must install no route"
    );
    shutdown.shutdown().await;
}

/// Security: a PrefixAnnouncement signed by an untrusted key (no trust anchor)
/// does not validate, so no route is installed.
#[tokio::test]
async fn untrusted_announcement_installs_no_route() {
    let pa = untrusted_ed25519_pa("/learned").await;
    let (engine, shutdown, _consumer, _neighbor) = run_announcement_flow(true, pa).await;
    assert!(
        !learned_route_present(&engine),
        "a PrefixAnnouncement signed by an untrusted key must install no route"
    );
    shutdown.shutdown().await;
}

/// Security: a digest proves who signed nothing: anyone can compute it, so an
/// announcement carrying one installs no route.
#[tokio::test]
async fn a_digest_announcement_installs_no_route() {
    let pa = pa_builder("/learned").sign_digest_sha256();
    let (engine, shutdown, _consumer, _neighbor) = run_announcement_flow(true, pa).await;
    assert!(!learned_route_present(&engine));
    shutdown.shutdown().await;
}

/// Security: no announcement, whoever signed it, routes a name of this host's
/// own scope: it would take the host's commands from its management.
#[tokio::test]
async fn an_announcement_under_localhost_installs_no_route() {
    for prefix in ["/localhost/nfd/rib", "/localhop/nfd"] {
        let (engine, shutdown, _consumer, _neighbor) =
            run_announcement_flow(true, pa_for(prefix)).await;
        assert!(
            engine.fib().lpm(&prefix.parse().unwrap()).is_none(),
            "{prefix} was routed to the announcing neighbor"
        );
        shutdown.shutdown().await;
    }
}

/// Self-learning floods an Interest with no route to all other faces.
#[tokio::test]
async fn no_route_interest_is_broadcast() {
    let (fc, hc) = InProcFace::new(FaceId(CONSUMER), 128);
    let (fnb, hnb) = InProcFace::new(FaceId(NEIGHBOR), 128);
    let (fo, ho) = InProcFace::new(FaceId(OTHER), 128);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(fc)
        .face(fnb)
        .face(fo)
        .build()
        .await
        .expect("engine build");
    use_self_learning(&engine);

    let interest = InterestBuilder::new(ndn_packet::name!("/undiscovered/d"))
        .lifetime(Duration::from_secs(2))
        .build();
    hc.send(interest).await.unwrap();

    // Both other faces receive the discovery flood.
    assert!(
        recv_timeout(&hnb).await.as_ref().is_some_and(is_interest),
        "neighbor must receive the discovery broadcast"
    );
    assert!(
        recv_timeout(&ho).await.as_ref().is_some_and(is_interest),
        "other face must receive the discovery broadcast"
    );
    shutdown.shutdown().await;
}
