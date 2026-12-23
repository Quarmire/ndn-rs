//! The certificate fetcher is no deputy for management. A Data's KeyLocator is
//! whatever its sender wrote, and a missing certificate is fetched over the
//! forwarder's own in-process face; so on a forwarder that takes unsigned
//! commands (`require_signed_commands = false`) a neighbour answering with a
//! KeyLocator under `/localhost/nfd` would have the fetcher send the command.
//! Two layers stop it, each tested alone here: the fetcher expresses only
//! names certificates are fetched by, never one under `/localhost` or
//! `/localhop` (`ndn_security::check_fetchable`), and the face it sends from
//! holds no right to manage, register or read
//! (`ndn_transport::FaceRights::none`). Management's own pull of a
//! `/localhop` registrant's certificate follows a name the registrant wrote
//! too (its ReflexiveName), and only in the reserved form `/rfx/<nonce>`; and
//! what it brings back is the registrant's own word, so it vouches for no
//! command until its chain has been verified up to a localhop anchor.

#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::Consumer;
use ndn_config::{ControlParameters, ControlResponse};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_mgmt::{MgmtHandles, mount_management};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_packet::{Interest, Name, SignatureType};
use ndn_security::{Certificate, Ed25519Signer, SecurityManager, Signer, TrustSchema, Validator};
use ndn_transport::{FaceId, FaceKind, FaceScope, FaceTrust};
use tokio_util::sync::CancellationToken;

const CONSUMER: FaceId = FaceId(8100);
const NEIGHBOUR: FaceId = FaceId(8101);

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

struct Rig {
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
    cancel: CancellationToken,
    /// A program of this host, asking the neighbour for Data.
    consumer: Consumer,
    /// The far end of a non-local link.
    neighbour: InProcHandle,
    /// What judges `/localhop` commands; it has no certificate fetcher.
    localhop: Arc<Validator>,
}

/// The key of the home namespace's root.
fn home_root() -> Ed25519Signer {
    Ed25519Signer::from_seed(&[7; 32], n("/home/KEY/root"))
}

/// `signer`'s key held as an anchor.
fn anchor(signer: &Ed25519Signer) -> Certificate {
    Certificate {
        name: Arc::new(signer.key_name().clone()),
        public_key: Bytes::copy_from_slice(&signer.public_key_bytes()),
        valid_from: 0,
        valid_until: u64::MAX,
        issuer: None,
        signed_region: None,
        sig_value: None,
        sig_type: SignatureType::SignatureEd25519,
    }
}

/// [`rig_judging`] with a localhop validator that holds no anchor.
async fn rig() -> Rig {
    rig_judging(Validator::new(TrustSchema::accept_all())).await
}

/// A forwarder that validates (it trusts the home root), takes unsigned
/// commands, judges `/localhop` ones by `localhop`, routes `/home` to a
/// neighbour, and has the engine's certificate fetcher installed.
async fn rig_judging(localhop: Validator) -> Rig {
    let localhop = Arc::new(localhop);
    let mgr = SecurityManager::new();
    assert!(mgr.add_trust_anchor(anchor(&home_root())));
    let (consumer, consumer_h) = InProcFace::new(CONSUMER, 64);
    let (neighbour, neighbour_h) = InProcFace::new_kind(NEIGHBOUR, 64, FaceKind::Udp);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security(Arc::new(mgr))
        .face(consumer)
        .face(neighbour)
        .build()
        .await
        .expect("engine build");
    let face = engine.faces().get(NEIGHBOUR).expect("the neighbour's face");
    assert_eq!(
        (face.scope(), face.trust()),
        (FaceScope::NonLocal, FaceTrust::Validated),
        "the neighbour is remote and its Data validated"
    );
    drop(face);
    engine.fib().add_nexthop(&n("/home"), NEIGHBOUR, 0);
    let cancel = CancellationToken::new();
    tokio::spawn(mount_management(
        &engine,
        cancel.child_token(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        MgmtHandles {
            require_signed_commands: false,
            localhop_command_validator: Some(Arc::clone(&localhop)),
            ..crate::face_rights::handles()
        },
    ));
    assert!(ndn_app::install_engine_cert_fetcher(
        &engine,
        cancel.child_token()
    ));
    Rig {
        engine,
        shutdown,
        cancel,
        consumer: Consumer::from_handle(consumer_h),
        neighbour: neighbour_h,
        localhop,
    }
}

impl Rig {
    /// The consumer asks for `/home/photo`; the neighbour answers with a Data
    /// whose KeyLocator is `locator`. What the consumer was told.
    async fn neighbour_answers_naming(
        &mut self,
        locator: Name,
    ) -> Result<ndn_packet::Data, ndn_app::AppError> {
        let answers = async {
            let mut wire = self.neighbour.recv().await.expect("the Interest");
            if is_lp_packet(&wire) {
                wire = LpPacket::decode(wire).unwrap().fragment.unwrap();
            }
            let asked = Interest::decode(wire).unwrap();
            let signer = Ed25519Signer::from_seed(&[66; 32], locator);
            let data = DataBuilder::new((*asked.name).clone(), b"photo").sign_sync(
                SignatureType::SignatureEd25519,
                Some(signer.key_name()),
                |region| signer.sign_sync(region).unwrap(),
            );
            self.neighbour.send(data).await.unwrap();
        };
        let asks = self.consumer.fetch_with(
            InterestBuilder::new(n("/home/photo")).lifetime(Duration::from_millis(1500)),
        );
        let (told, ()) = tokio::join!(asks, answers);
        // Whatever the KeyLocator set off has been handled by now.
        tokio::time::sleep(Duration::from_millis(300)).await;
        told
    }

    async fn management_answers(&mut self) -> bool {
        self.consumer
            .fetch_with(
                InterestBuilder::new(n("/localhost/nfd/status/general"))
                    .can_be_prefix()
                    .must_be_fresh()
                    .lifetime(Duration::from_secs(1)),
            )
            .await
            .is_ok()
    }

    /// The next packet the neighbour is sent, out of its LpPacket.
    async fn neighbour_hears(&self) -> Bytes {
        let wire = tokio::time::timeout(Duration::from_secs(5), self.neighbour.recv())
            .await
            .expect("a packet for the neighbour within 5 s")
            .expect("the link is up");
        if is_lp_packet(&wire) {
            LpPacket::decode(wire).unwrap().fragment.unwrap()
        } else {
            wire
        }
    }

    /// The neighbour registers `prefix` over `/localhop`, signing as `signer`,
    /// and serves `cert` when management pulls its certificate. The answer.
    async fn neighbour_registers(
        &self,
        prefix: &str,
        signer: &Ed25519Signer,
        cert: &Bytes,
    ) -> ControlResponse {
        let params = ControlParameters {
            name: Some(n(prefix)),
            ..Default::default()
        };
        let command = InterestBuilder::new(n("/localhop/nfd/rib/register"))
            .lifetime(Duration::from_secs(4))
            .reflexive_name(n("/rfx/12345678"))
            .app_parameters(params.encode().to_vec())
            .sign_sync(
                SignatureType::SignatureEd25519,
                Some(signer.key_name()),
                |region| signer.sign_sync(region).unwrap(),
            );
        self.neighbour.send(command).await.unwrap();
        let pull = Interest::decode(self.neighbour_hears().await).expect("management's pull");
        assert_eq!(*pull.name, n("/rfx/12345678/cert"));
        let served = DataBuilder::new((*pull.name).clone(), cert).sign_digest_sha256();
        self.neighbour.send(served).await.unwrap();
        let answer = ndn_packet::Data::decode(self.neighbour_hears().await).expect("the answer");
        ControlResponse::decode(answer.content().cloned().unwrap_or_default()).unwrap()
    }

    fn routed(&self, name: &str) -> bool {
        let name = n(name);
        self.engine.rib().dump().into_iter().any(|(p, _)| p == name)
            || self.engine.fib().lpm(&name).is_some()
    }

    async fn stop(self) {
        self.cancel.cancel();
        self.shutdown.shutdown().await;
    }
}

const PHONE_CERT: &str = "/home/member/phone/KEY/k1/CA/v=1";

/// The key a neighbour signs its commands with, named as the home's phone.
fn phone_key(seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[seed; 32], n("/home/member/phone/KEY/k1"))
}

/// A certificate of `key` under [`PHONE_CERT`], issued by `issuer`.
async fn phone_cert(key: &Ed25519Signer, issuer: &Ed25519Signer) -> Bytes {
    ndn_security::encode_cert_data(&n(PHONE_CERT), &key.public_key_bytes(), issuer, 0, u64::MAX)
        .await
        .unwrap()
}

/// A localhop validator that trusts the home root, and fetches nothing.
fn trusting_home() -> Validator {
    let validator = Validator::new(TrustSchema::accept_all());
    assert!(validator.add_trust_anchor(anchor(&home_root())));
    validator
}

/// A certificate the registrant serves of itself is its own word: one whose
/// chain does not end at a localhop anchor vouches for nothing, and the
/// command signed under it is refused.
#[tokio::test]
async fn a_pulled_certificate_that_reaches_no_anchor_vouches_for_no_command() {
    let phone = phone_key(66);
    let stranger = Ed25519Signer::from_seed(&[67; 32], n("/elsewhere/KEY/ca"));
    let forger = Ed25519Signer::from_seed(&[68; 32], n("/home/KEY/root"));
    for (what, issuer) in [
        ("issued by a key nobody here knows", &stranger),
        ("naming the anchor and not signed by it", &forger),
        ("signed by itself", &phone),
    ] {
        let rig = rig_judging(trusting_home()).await;
        let cert = phone_cert(&phone, issuer).await;
        let answer = rig.neighbour_registers("/y", &phone, &cert).await;
        assert!(
            !rig.localhop.cert_cache().holds_vouched(&n(PHONE_CERT)),
            "a pulled certificate {what} is held as vouched for"
        );
        assert_eq!(
            answer.status_code, 403,
            "a command under a pulled certificate {what} ran: {:?}",
            answer.status_text
        );
        assert!(!rig.routed("/y"), "a certificate {what} registered /y");
        rig.stop().await;
    }
}

/// Nor does a pulled certificate take the place of the genuine one held under
/// its name.
#[tokio::test]
async fn a_pulled_certificate_never_displaces_the_one_held() {
    let genuine = phone_key(65);
    let localhop = trusting_home();
    let held = ndn_packet::Data::decode(phone_cert(&genuine, &home_root()).await).unwrap();
    localhop
        .cert_cache()
        .insert(Certificate::decode(&held).unwrap());
    let rig = rig_judging(localhop).await;
    let thief = phone_key(66);
    let forged = phone_cert(&thief, &thief).await;
    let answer = rig.neighbour_registers("/y", &thief, &forged).await;
    assert_eq!(answer.status_code, 403, "{:?}", answer.status_text);
    assert!(!rig.routed("/y"));
    let kept = rig.localhop.cert_cache().get_vouched(&n(PHONE_CERT));
    assert_eq!(
        kept.expect("the genuine certificate").public_key.as_ref(),
        genuine.public_key_bytes()
    );
    rig.stop().await;
}

/// Only the certificate of the key that signed the command is held: any other
/// a neighbour serves would stay in the cache, and it could serve without end.
#[tokio::test]
async fn a_pulled_certificate_of_another_key_than_the_commands_is_not_held() {
    let rig = rig_judging(trusting_home()).await;
    let phone = phone_key(66);
    let other = n("/home/member/tv/KEY/k2/CA/v=1");
    let cert = ndn_security::encode_cert_data(
        &other,
        &phone.public_key_bytes(),
        &home_root(),
        0,
        u64::MAX,
    )
    .await
    .unwrap();
    let answer = rig.neighbour_registers("/y", &phone, &cert).await;
    assert_eq!(answer.status_code, 403, "{:?}", answer.status_text);
    assert!(rig.localhop.cert_cache().all(&other).is_empty());
    rig.stop().await;
}

/// What the pull is for: a registrant whose certificate a localhop anchor
/// issued registers, before any route to it exists and with nothing to fetch
/// its certificate by; the walk that verified it vouches for it.
#[tokio::test]
async fn a_pulled_certificate_a_localhop_anchor_issued_registers() {
    let rig = rig_judging(trusting_home()).await;
    let phone = phone_key(66);
    let cert = phone_cert(&phone, &home_root()).await;
    let answer = rig.neighbour_registers("/y", &phone, &cert).await;
    assert_eq!(answer.status_code, 200, "{:?}", answer.status_text);
    assert!(rig.routed("/y"));
    assert!(rig.localhop.cert_cache().holds_vouched(&n(PHONE_CERT)));
    rig.stop().await;
}

/// A neighbour's `/localhop/nfd/rib/register` carries a ReflexiveName, under
/// which management pulls its certificate before it checks the signature. A
/// name under `/localhost/nfd` there is not pulled.
#[tokio::test]
async fn a_reflexive_name_naming_rib_register_registers_nothing() {
    let rig = rig().await;
    let mut command = n("/localhop/nfd/rib/register");
    command = command.append(
        ControlParameters {
            name: Some(n("/y")),
            ..Default::default()
        }
        .encode()
        .as_ref(),
    );
    rig.neighbour
        .send(
            InterestBuilder::new(command)
                .reflexive_name(register("/x"))
                .lifetime(Duration::from_secs(4))
                .build(),
        )
        .await
        .unwrap();
    // Management handles the pull's Interest once it has given up on it.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(
        !rig.routed("/x"),
        "the neighbour's ReflexiveName registered /x on this forwarder"
    );
    assert!(!rig.routed("/y"), "the unsigned command itself is refused");
    rig.stop().await;
}

fn register(name: &str) -> Name {
    let params = ControlParameters {
        name: Some(n(name)),
        ..Default::default()
    };
    n("/localhost/nfd/rib/register").append(params.encode().as_ref())
}

fn assert_unverifiable(told: Result<ndn_packet::Data, ndn_app::AppError>, locator: &Name) {
    assert!(
        matches!(
            told,
            Err(ndn_app::AppError::Refused {
                reason: ndn_packet::Refusal::Unverifiable
            })
        ),
        "Data signed under {locator} is refused unverifiable, at once: {told:?}"
    );
}

#[tokio::test]
async fn a_key_locator_naming_rib_register_registers_nothing() {
    let mut rig = rig().await;
    let locator = register("/x");
    let told = rig.neighbour_answers_naming(locator.clone()).await;
    assert!(
        !rig.routed("/x"),
        "the neighbour's KeyLocator registered /x on this forwarder"
    );
    assert_unverifiable(told, &locator);
    rig.stop().await;
}

/// `status/shutdown` takes no parameters and ignores what follows it, so the
/// shape of the rest of the name (a key's, a certificate's, a full name's)
/// excuses nothing: the scope is what counts.
#[tokio::test]
async fn a_key_locator_naming_status_shutdown_leaves_management_running() {
    for locator in [
        n("/localhost/nfd/status/shutdown"),
        n("/localhost/nfd/status/shutdown/KEY/k1"),
        n("/localhost/nfd/status/shutdown/KEY/k1/self/v=1"),
        n("/localhost/nfd/status/shutdown").append_implicit_digest([9; 32]),
    ] {
        let mut rig = rig().await;
        assert!(rig.management_answers().await, "management runs");
        let told = rig.neighbour_answers_naming(locator.clone()).await;
        assert!(
            rig.management_answers().await,
            "the neighbour's KeyLocator {locator} shut management down"
        );
        assert_unverifiable(told, &locator);
        rig.stop().await;
    }
}

/// The second layer alone: were a command to pass the fetcher's name rule,
/// the face it is sent from may command nothing and read nothing.
#[tokio::test]
async fn the_fetchers_face_holds_no_right_over_management() {
    let mut rig = rig().await;
    let fetch = ndn_app::engine_fetch_fn(&rig.engine, rig.cancel.child_token());
    for name in [
        register("/x"),
        n("/localhost/nfd/status/shutdown"),
        n("/localhost/nfd/faces/list"),
    ] {
        let answer = fetch(name.clone()).await.expect("management's refusal");
        let refusal = ControlResponse::decode(answer.content().cloned().unwrap_or_default())
            .unwrap_or_else(|e| panic!("{name} is refused, not served: {e:?}"));
        assert_eq!(refusal.status_code, 403, "{name}: {}", refusal.status_text);
        assert!(
            refusal.status_text.contains("face-not-allowed"),
            "{name}: {}",
            refusal.status_text
        );
    }
    assert!(!rig.routed("/x"));
    assert!(rig.management_answers().await, "management still runs");
    rig.stop().await;
}
