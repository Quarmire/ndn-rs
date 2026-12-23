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
//! too (its ReflexiveName), and only in the reserved form `/rfx/<nonce>`.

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
}

/// A forwarder that validates (it trusts the home root), takes unsigned
/// commands, routes `/home` to a neighbour, and has the engine's certificate
/// fetcher installed.
async fn rig() -> Rig {
    let root = Ed25519Signer::from_seed(&[7; 32], n("/home/KEY/root"));
    let mgr = SecurityManager::new();
    assert!(mgr.add_trust_anchor(Certificate {
        name: Arc::new(root.key_name().clone()),
        public_key: Bytes::copy_from_slice(&root.public_key_bytes()),
        valid_from: 0,
        valid_until: u64::MAX,
        issuer: None,
        signed_region: None,
        sig_value: None,
        sig_type: SignatureType::SignatureEd25519,
    }));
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
            localhop_command_validator: Some(Arc::new(Validator::new(TrustSchema::accept_all()))),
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
