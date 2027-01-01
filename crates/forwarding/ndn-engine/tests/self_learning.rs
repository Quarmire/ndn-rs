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
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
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
    ndn_packet::PrefixAnnouncement::data_builder(&name, 1, Duration::from_secs(600))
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

/// Drive a consumer Interest for `data_name` (routed via `route_prefix`) that
/// the neighbor answers with a Data carrying `pa`. Returns the engine so the
/// caller can inspect the RIB/FIB.
async fn run_announcement_flow_for(
    self_learning: bool,
    route_prefix: &str,
    data_name: &str,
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
        .add_nexthop(&route_prefix.parse().unwrap(), FaceId(NEIGHBOR), 0);

    let dname: Name = data_name.parse().unwrap();
    let interest = InterestBuilder::new(dname.clone())
        .lifetime(Duration::from_secs(2))
        .build();
    hc.send(interest).await.unwrap();
    let _ = recv_timeout(&hnb).await;

    let data = DataBuilder::new(dname, b"x").sign_digest_sha256();
    let wire = data_with_prefix_announcement(&data, &pa);
    hnb.send(wire).await.unwrap();
    let _ = recv_timeout(&hc).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    (engine, shutdown, hc, hnb)
}

/// Drive a consumer Interest for `/learned/d` (bootstrapped via `/`) that the
/// neighbor answers with a Data carrying `pa`.
async fn run_announcement_flow(
    self_learning: bool,
    pa: Bytes,
) -> (
    ndn_engine::ForwarderEngine,
    ndn_engine::ShutdownHandle,
    InProcHandle,
    InProcHandle,
) {
    let (engine, shutdown, hc, hnb) =
        run_announcement_flow_for(self_learning, "/", "/learned/d", pa).await;
    // Drop the bootstrap `/` route so follow-up checks prove `/learned` itself was installed.
    engine.fib().remove_nexthop(&Name::root(), FaceId(NEIGHBOR));
    (engine, shutdown, hc, hnb)
}

fn learned_route_present(engine: &ndn_engine::ForwarderEngine) -> bool {
    engine
        .fib()
        .get(&"/learned".parse().unwrap())
        .is_some_and(|e| e.nexthops.iter().any(|h| h.face_id == FaceId(NEIGHBOR)))
}

/// A PrefixAnnouncement signed by an Ed25519 key with no trust anchor — the
/// engine validator cannot establish trust, so it must not install a route.
async fn untrusted_ed25519_pa(prefix: &str) -> Bytes {
    use ndn_security::Signer;
    let name: Name = prefix.parse().unwrap();
    let key_name: Name = "/untrusted/KEY/k1".parse().unwrap();
    let signer = ndn_security::Ed25519Signer::from_seed(&[7u8; 32], key_name.clone());
    ndn_packet::PrefixAnnouncement::data_builder(&name, 1, Duration::from_secs(600))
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
    engine.fib().add_nexthop(&Name::root(), FaceId(NEIGHBOR), 0);
    let interest = InterestBuilder::new(ndn_packet::name!("/learned/d"))
        .lifetime(Duration::from_secs(2))
        .build();
    hc.send(interest).await.unwrap();
    let _ = recv_timeout(&hnb).await.expect("Interest reaches neighbor");

    let data = DataBuilder::new(ndn_packet::name!("/learned/d"), b"x").sign_digest_sha256();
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

/// Security (NFD self-learning invariant): a validly signed PrefixAnnouncement
/// for `/learned` carried on an unrelated Data `/carrier/d` must NOT install a
/// route (prevents a responder from replaying an unrelated PA to hijack traffic).
#[tokio::test]
async fn unrelated_prefix_announcement_installs_no_route() {
    let (engine, shutdown, _hc, _hnb) =
        run_announcement_flow_for(true, "/carrier", "/carrier/d", pa_for("/learned")).await;
    assert!(
        !learned_route_present(&engine),
        "PA whose announced_prefix is not a prefix of Data name must be refused"
    );
    shutdown.shutdown().await;
}

/// Edge case: a PrefixAnnouncement with ExpirationPeriod == 0 installs no route.
#[tokio::test]
async fn zero_expiration_announcement_installs_no_route() {
    use ndn_security::SignWith;
    let learned: Name = "/learned".parse().unwrap();
    let pa = ndn_packet::PrefixAnnouncement::data_builder(&learned, 1, Duration::ZERO)
        .sign_with_sync(&announcer(&learned))
        .unwrap();
    let (engine, shutdown, _hc, _hnb) = run_announcement_flow(true, pa).await;
    assert!(
        !learned_route_present(&engine),
        "zero-expiration PA must install no route"
    );
    shutdown.shutdown().await;
}

/// Origin local PA attachment & multi-hop propagation:
/// - `engine.set_prefix_announcement` automatically attaches the signed PA onto
///   outbound Data leaving for a `NonLocal` face (and suppresses duplicate
///   attachment during the 1s per-face cooldown).
/// - A downstream relay receiving that validated PA installs the route AND
///   propagates the validated PA onward to its own NonLocal downstream.
#[tokio::test]
async fn local_pa_attaches_and_propagates_across_hops() {
    use ndn_packet::lp::LpPacket;
    use ndn_security::SignWith;
    use ndn_transport::FaceKind;

    let learned: Name = "/learned".parse().unwrap();
    let signer = announcer(&learned);
    let pa_wire =
        ndn_packet::PrefixAnnouncement::data_builder(&learned, 1, Duration::from_secs(600))
            .sign_with_sync(&signer)
            .unwrap();

    // Node 1 (origin): NonLocal downlink face 10 + local producer face 11.
    let (f_down, h_down) = InProcFace::new_kind(FaceId(10), 128, FaceKind::Udp);
    let (f_app, h_app) = InProcFace::new(FaceId(11), 128);
    let (origin, origin_shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(f_down)
        .face(f_app)
        .build()
        .await
        .unwrap();
    origin
        .fib()
        .add_nexthop(&"/learned".parse().unwrap(), FaceId(11), 0);
    assert_eq!(
        origin.set_prefix_announcement(pa_wire.clone()).unwrap(),
        "/learned".parse::<Name>().unwrap()
    );

    // First Data carries the local PA; immediate second Data hits the 1s cooldown.
    let i1 = InterestBuilder::new(ndn_packet::name!("/learned/item1")).build();
    h_down.send(i1).await.unwrap();
    let _ = recv_timeout(&h_app).await.expect("producer gets item1");
    let d1 = DataBuilder::new(ndn_packet::name!("/learned/item1"), b"one")
        .sign_with_sync(&signer)
        .unwrap();
    h_app.send(d1).await.unwrap();
    let wire1 = recv_timeout(&h_down).await.expect("downlink gets item1");
    let lp1 = LpPacket::decode(wire1.clone()).expect("LP frame with PA");
    assert_eq!(
        lp1.prefix_announcement.as_ref(),
        Some(&pa_wire),
        "first NonLocal Data must carry local PA"
    );

    let i2 = InterestBuilder::new(ndn_packet::name!("/learned/item2")).build();
    h_down.send(i2).await.unwrap();
    let _ = recv_timeout(&h_app).await.expect("producer gets item2");
    let d2 = DataBuilder::new(ndn_packet::name!("/learned/item2"), b"two")
        .sign_with_sync(&signer)
        .unwrap();
    h_app.send(d2).await.unwrap();
    let wire2 = recv_timeout(&h_down).await.expect("downlink gets item2");
    let lp2 = LpPacket::decode(wire2).expect("LP frame");
    assert!(
        lp2.prefix_announcement.is_none(),
        "second immediate Data on same face/prefix must respect PA attach cooldown"
    );

    // Node 2 (relay): receives wire1 from upstream face 20 (NonLocal), validates
    // the PA, installs `/learned` in its RIB, and forwards wire1 to NonLocal
    // downstream face 21 WITH the validated PA still attached.
    let (f_up, h_up) = InProcFace::new_kind(FaceId(20), 128, FaceKind::Udp);
    let (f_client, h_client) = InProcFace::new_kind(FaceId(21), 128, FaceKind::Udp);
    let (relay, relay_shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(f_up)
        .face(f_client)
        .build()
        .await
        .unwrap();
    trust_announcers(&relay);
    relay.fib().add_nexthop(&Name::root(), FaceId(20), 0);

    let ic = InterestBuilder::new(ndn_packet::name!("/learned/item1")).build();
    h_client.send(ic).await.unwrap();
    let _ = recv_timeout(&h_up).await.expect("relay forwards Interest");
    h_up.send(wire1).await.unwrap();
    let forwarded = recv_timeout(&h_client)
        .await
        .expect("client receives Data from relay");
    let forwarded_lp = LpPacket::decode(forwarded).expect("relay LP frame");
    assert_eq!(
        forwarded_lp.prefix_announcement.as_ref(),
        Some(&pa_wire),
        "relay must propagate validated PA hop-by-hop to NonLocal downstream"
    );
    let entry = relay
        .fib()
        .get(&learned)
        .expect("relay must install validated PA route in FIB");
    assert!(
        entry
            .nexthops
            .iter()
            .any(|h| h.face_id == FaceId(20) && h.cost == 2048),
        "learned PA route must use NFD cost 2048 (not 0), got {:?}",
        entry.nexthops
    );

    // Second immediate Data carrying the same PA through the relay is throttled
    // by the per-face egress cooldown (finding #4).
    let ic2 = InterestBuilder::new(ndn_packet::name!("/learned/item2")).build();
    h_client.send(ic2).await.unwrap();
    let _ = recv_timeout(&h_up).await.expect("relay forwards item2");
    let d2_relayed = DataBuilder::new(ndn_packet::name!("/learned/item2"), b"two")
        .sign_with_sync(&signer)
        .unwrap();
    h_up.send(data_with_prefix_announcement(&d2_relayed, &pa_wire))
        .await
        .unwrap();
    let forwarded2 = recv_timeout(&h_client)
        .await
        .expect("client receives item2 from relay");
    let forwarded2_lp = LpPacket::decode(forwarded2).expect("relay LP frame");
    assert!(
        forwarded2_lp.prefix_announcement.is_none(),
        "relay must throttle repeated validated_pa propagation within cooldown"
    );

    relay_shutdown.shutdown().await;
    origin_shutdown.shutdown().await;
}

/// Security (#1a): a PrefixAnnouncement whose absolute ValidityPeriod has
/// expired must never install a route even if its signer cert is still valid.
#[tokio::test]
async fn expired_validity_period_pa_installs_no_route() {
    use ndn_security::SignWith;
    let learned: Name = "/learned".parse().unwrap();
    let pa = ndn_packet::PrefixAnnouncement::data_builder_with_validity(
        &learned,
        1,
        Duration::from_secs(3600),
        1_500_000_000, // 2017
        1_500_003_600,
    )
    .sign_with_sync(&announcer(&learned))
    .unwrap();
    let (engine, shutdown, _hc, _hnb) = run_announcement_flow(true, pa).await;
    assert!(
        !learned_route_present(&engine),
        "expired ValidityPeriod PA must install no route"
    );
    shutdown.shutdown().await;
}

/// Security (#1b): Data arriving from an UNASKED face (never sent the Interest)
/// carrying a validly signed PA must NOT install a route.
#[tokio::test]
async fn unasked_face_pa_installs_no_route() {
    let (fc, hc) = InProcFace::new(FaceId(CONSUMER), 128);
    let (fnb, hnb) = InProcFace::new(FaceId(NEIGHBOR), 128);
    let (fevil, hevil) = InProcFace::new(FaceId(OTHER), 128);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(fc)
        .face(fnb)
        .face(fevil)
        .build()
        .await
        .expect("engine build");
    trust_announcers(&engine);
    engine.fib().add_nexthop(&Name::root(), FaceId(NEIGHBOR), 0);

    let interest = InterestBuilder::new(ndn_packet::name!("/learned/d"))
        .lifetime(Duration::from_secs(2))
        .build();
    hc.send(interest).await.unwrap();
    let _ = recv_timeout(&hnb).await.expect("neighbor asked");

    // Unasked face OTHER injects Data + valid PA while PIT entry is pending.
    let data = DataBuilder::new(ndn_packet::name!("/learned/d"), b"x").sign_digest_sha256();
    hevil
        .send(data_with_prefix_announcement(&data, &pa_for("/learned")))
        .await
        .unwrap();
    let _ = recv_timeout(&hc).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        engine.fib().get(&"/learned".parse().unwrap()).is_none(),
        "PA from unasked face must NEVER install a route"
    );
    shutdown.shutdown().await;
}

/// Security (#5): a suspect-marked signer's previously-seen PA must be rejected
/// immediately by command-gated validation (`validate_command_data_cached`),
/// even if the same PA was validated before the key was marked suspected.
#[tokio::test]
async fn suspect_marked_key_pa_is_rejected_immediately() {
    use ndn_security::{MemorySuspectStore, SignWith, Signer, SuspectMarks};
    use std::sync::Arc;

    let learned: Name = "/learned".parse().unwrap();
    let signer = announcer(&learned);
    let pa_wire =
        ndn_packet::PrefixAnnouncement::data_builder(&learned, 1, Duration::from_secs(600))
            .sign_with_sync(&signer)
            .unwrap();
    let pa_data = ndn_packet::Data::decode(pa_wire).unwrap();

    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .unwrap();
    trust_announcers(&engine);
    let validator = engine.validator().unwrap();
    let marks = SuspectMarks::open(
        Arc::new(MemorySuspectStore::default()),
        vec![learned.clone()],
        || 1_000_000,
    )
    .unwrap();
    validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();

    // Validate once before marking suspected (must NOT poison SuspectMarks data pool).
    let (res1, _) = validator.validate_command_data_cached(&pa_data).await;
    assert!(matches!(res1, ndn_security::ValidationResult::Valid(_)));

    // Mark the signer suspected: a command-gated PA MUST be refused immediately
    // even though it was validated before the mark.
    let digest = ndn_security::public_key_digest(&signer.public_key_bytes());
    marks
        .suspect(signer.key_name(), 1_000_000, vec![digest])
        .unwrap();

    let (res2, _) = validator.validate_command_data_cached(&pa_data).await;
    assert!(
        matches!(res2, ndn_security::ValidationResult::Invalid(_)),
        "suspect-marked signer's previously-seen PA must be refused as a command"
    );
    shutdown.shutdown().await;
}

/// Wire parity (#9): a bare-TLV `NonLocal` face (`FaceKind::Ndr`,
/// `uses_lp_framing() == false`) must NEVER receive an `0x64` LP frame when a
/// local PA is installed.
#[tokio::test]
async fn bare_tlv_non_local_face_does_not_receive_forced_lp_pa() {
    use ndn_security::SignWith;
    use ndn_transport::FaceKind;

    let learned: Name = "/learned".parse().unwrap();
    let signer = announcer(&learned);
    let pa_wire =
        ndn_packet::PrefixAnnouncement::data_builder(&learned, 1, Duration::from_secs(600))
            .sign_with_sync(&signer)
            .unwrap();

    let (f_ndr, h_ndr) = InProcFace::new_kind(FaceId(10), 128, FaceKind::Ndr);
    let (f_app, h_app) = InProcFace::new(FaceId(11), 128);
    let (origin, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(f_ndr)
        .face(f_app)
        .build()
        .await
        .unwrap();
    origin.fib().add_nexthop(&learned, FaceId(11), 0);
    origin.set_prefix_announcement(pa_wire).unwrap();

    h_ndr
        .send(
            InterestBuilder::new(ndn_packet::name!("/learned/item1"))
                .hop_limit(1)
                .build(),
        )
        .await
        .unwrap();
    let _ = recv_timeout(&h_app)
        .await
        .expect("producer receives Interest");
    let d = DataBuilder::new(ndn_packet::name!("/learned/item1"), b"bare")
        .sign_with_sync(&signer)
        .unwrap();
    h_app.send(d).await.unwrap();
    let out = recv_timeout(&h_ndr).await.expect("NDR face receives Data");
    assert_eq!(
        out.first(),
        Some(&0x06),
        "bare-TLV FaceKind::Ndr must receive bare Data (0x06), never forced LP (0x64)"
    );
    shutdown.shutdown().await;
}

/// Security (re-check Regression #1): an oversized (>2048 B) padded PA is
/// rejected before validation so attackers cannot bypass `validation_cache`.
#[tokio::test]
async fn oversized_padded_pa_is_rejected() {
    use ndn_packet::meta_info::ContentType;
    use ndn_security::SignWith;

    let learned: Name = "/learned".parse().unwrap();
    let mut padded =
        ndn_packet::PrefixAnnouncement::encode_content(Duration::from_secs(600)).to_vec();
    let mut extra = TlvWriter::new();
    extra.write_tlv(0x0200, &vec![0xAA; 2100]); // non-critical TLV padding > 2048B
    padded.extend_from_slice(&extra.finish());
    let pa = DataBuilder::new(
        ndn_packet::PrefixAnnouncement::name_for(&learned, 1),
        &padded,
    )
    .content_type(ContentType::PrefixAnn)
    .sign_with_sync(&announcer(&learned))
    .unwrap();
    assert!(pa.len() > 2048);
    let (engine, shutdown, _hc, _hnb) = run_announcement_flow(true, pa).await;
    assert!(
        !learned_route_present(&engine),
        "oversized >2048B padded PA must be rejected before validation"
    );
    shutdown.shutdown().await;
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
