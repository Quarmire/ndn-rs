//! The joiner side of pairing against a running namespace CA (SHAPES-R2R3 S5): a phone with an
//! empty PIB pairs by code, the person comparing six digits on both screens and approving on the
//! CA's device; the relay is redialled by the key the context lists; a forged record adopts
//! nothing; a code redeems once (c50).

use std::net::SocketAddr;
use std::sync::Mutex as StdMutex;

use bytes::Bytes;
use ndn_app::EngineAppExt as _;
use ndn_cert::{ApprovalPolicy, NamespacePolicies, RequestStore};
use ndn_packet::Data;
use ndn_security::{AdvertisedRelay, Keyring, PibError};

use super::*;
use crate::pair::ca::{MadeCode, PairRequest, SystemResolver};
use crate::pair::join::{Dialing, FirstDialing, JoinRequest, Joined, PairLinks, RelayDial, join};
use crate::pair::wire::{PairRecord, PairRole};
use crate::{Activation, KeyVault, Participant, ParticipantParts};
use ndn_security::KeyUnavailable;

const CONTACT: &str = "192.0.2.7:6363";
const RELAY_KEY: [u8; 32] = [0x52; 32];
/// The key whoever answers at the first contact proves: not the relay's.
const FIRST_KEY: [u8; 32] = [0xF1; 32];

fn contact() -> SocketAddr {
    CONTACT.parse().unwrap()
}

/// `/home/bob` in `dir`, confirming every member (§7 Q1), advertising its relay with its key.
async fn bob(dir: &Path) {
    let pib = FilePib::create(dir, None, ndn_security::keeper::KeyStore::File).unwrap();
    ndn_cert::init_namespace_in_pib_with(
        &pib,
        &n("/home/bob"),
        "desk",
        false,
        &ndn_cert::NewRootStore::File,
        &NamespacePolicies {
            approval: ApprovalPolicy {
                roles: vec![Role::Admin, Role::Node, Role::Member],
                invite_also: true,
            },
            relays: vec![AdvertisedRelay {
                device: n("/home/bob/node/vps"),
                key: Some(RELAY_KEY),
                endpoints: vec![CONTACT.into()],
                preference: 0,
            }],
            ..Default::default()
        },
    )
    .await
    .expect("namespace init");
}

/// A device's keys in a PIB of its own (`<dir>/pib/`), as a host keeps them.
pub(crate) struct TestVault {
    pub(crate) root: PathBuf,
}

impl TestVault {
    fn pib(&self) -> Result<FilePib, String> {
        FilePib::create(&self.root, None, ndn_security::keeper::KeyStore::File)
            .map_err(|e| e.to_string())
    }
}

impl KeyVault for TestVault {
    fn location(&self) -> String {
        self.root.display().to_string()
    }
    fn default_identity(&self) -> Result<Option<Name>, String> {
        Ok(self.pib()?.get_default_identity().ok().flatten())
    }
    fn request_store(&self) -> Result<RequestStore, String> {
        RequestStore::open(self.root.join("requests")).map_err(|e| e.to_string())
    }
    fn generate(&self, key: &Name) -> Result<Arc<dyn Signer>, String> {
        Ok(Arc::new(
            self.pib()?
                .generate_ed25519(key)
                .map_err(|e| e.to_string())?,
        ))
    }
    fn keep_pending(&self, _: &Name) -> Result<(), String> {
        Ok(())
    }
    fn signer(&self, key: &Name) -> Result<Arc<dyn Signer>, KeyUnavailable> {
        self.pib()
            .map_err(KeyUnavailable::Unreadable)?
            .get_signer(key)
            .map_err(|e| KeyUnavailable::Gone(e.to_string()))
    }
    fn discard(&self, key: &Name) -> Result<(), String> {
        self.pib()?.delete_key(key).map_err(|e| e.to_string())
    }
    fn store_certificate(&self, key: &Name, cert: &Data) -> Result<(), String> {
        self.pib()?
            .store_issued_cert(key, cert.raw())
            .map(drop)
            .map_err(|e| e.to_string())
    }
    fn make_default(&self, identity: &Name) -> Result<(), String> {
        self.pib()?
            .set_default_identity(identity)
            .map_err(|e| e.to_string())
    }
    fn keep_issuers(&self, issuers: &[Data]) -> Result<(), String> {
        ndn_cert::issuers::keep_issuer_certs(&self.root, issuers)
            .map(drop)
            .map_err(|e| e.to_string())
    }
    fn issuers(&self) -> Vec<Bytes> {
        ndn_cert::issuers::stored_issuer_certs(&self.root)
    }
    fn keys(&self) -> Result<Vec<Name>, String> {
        match FilePib::open(&self.root, None) {
            Ok(pib) => pib.list_keys().map_err(|e| e.to_string()),
            Err(PibError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.to_string()),
        }
    }
    fn certificate(&self, key: &Name) -> Option<Certificate> {
        FilePib::open(&self.root, None).ok()?.get_cert(key).ok()
    }
    fn issued_certificate(&self, key: &Name) -> Result<Option<Bytes>, String> {
        self.pib()?.get_issued_cert(key).map_err(|e| e.to_string())
    }
    fn activate(&self, _: &Name, _: &Name, _: Arc<dyn Signer>, first: bool) -> Activation {
        Activation {
            signing_now: true,
            node_identity: first,
            at_next_start: Vec::new(),
        }
    }
}

/// What the joiner asked of its links, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    First(Name, SocketAddr),
    UndialFirst([u8; 32]),
    Enrollment(RelayDial),
    Relink(RelayDial),
    UndialEnrollment(RelayDial),
}

/// The phone's links, as two forwarders joined by one face: a dial makes the routes a link
/// would (a first contact the introduction prefixes of the CA, an enrollment link the
/// namespace), and nothing is routed before it.
pub(crate) struct Bridge {
    engine: ForwarderEngine,
    face: FaceId,
    pub(crate) calls: StdMutex<Vec<Call>>,
    /// Whether the phone held the relay's namespace when the relay was dialled.
    held_at_enrollment: StdMutex<Option<bool>>,
}

impl Bridge {
    /// Join `phone` to `far` by a face on each, routing nothing yet.
    pub(crate) fn new(phone: &ForwarderEngine, far: &ForwarderEngine) -> Arc<Self> {
        let cancel = CancellationToken::new();
        let near_id = phone.faces().alloc_id();
        let (near, near_handle) = InProcFace::new(near_id, 256);
        phone.add_face(near, cancel.clone());
        let far_id = far.faces().alloc_id();
        let (far_face, far_handle) = InProcFace::new(far_id, 256);
        far.add_face(far_face, cancel.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(pkt) = near_handle.recv() => { let _ = far_handle.send(pkt).await; }
                    Some(pkt) = far_handle.recv() => { let _ = near_handle.send(pkt).await; }
                    else => return,
                }
            }
        });
        Arc::new(Self {
            engine: phone.clone(),
            face: near_id,
            calls: StdMutex::new(Vec::new()),
            held_at_enrollment: StdMutex::new(None),
        })
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }
}

impl PairLinks for Bridge {
    fn dial_first<'a>(
        &'a self,
        ca_prefix: &'a Name,
        addr: SocketAddr,
        _: Duration,
    ) -> FirstDialing<'a> {
        Box::pin(async move {
            self.record(Call::First(ca_prefix.clone(), addr));
            for prefix in ndn_invite::introduction_prefixes(ca_prefix) {
                self.engine.fib().add_nexthop(&prefix, self.face, 0);
            }
            Ok(FIRST_KEY)
        })
    }

    fn undial_first(&self, ca_prefix: &Name, key: [u8; 32]) {
        self.record(Call::UndialFirst(key));
        for prefix in ndn_invite::introduction_prefixes(ca_prefix) {
            self.engine.fib().remove_nexthop(&prefix, self.face);
        }
    }

    fn dial_enrollment<'a>(&'a self, relay: &'a RelayDial, _: Duration) -> Dialing<'a> {
        Box::pin(async move {
            self.record(Call::Enrollment(relay.clone()));
            let held = self.engine.security().is_some_and(|m| {
                m.keyring()
                    .contexts()
                    .iter()
                    .any(|c| *c.namespace() == relay.namespace)
            });
            *self.held_at_enrollment.lock().unwrap() = Some(held);
            self.engine
                .fib()
                .add_nexthop(&relay.namespace, self.face, 0);
            Ok(())
        })
    }

    fn relink(&self, relay: &RelayDial) {
        self.record(Call::Relink(relay.clone()));
    }

    fn undial_enrollment(&self, relay: &RelayDial) {
        self.record(Call::UndialEnrollment(relay.clone()));
        self.engine
            .fib()
            .remove_nexthop(&relay.namespace, self.face);
    }
}

/// A phone: its own engine, an empty PIB at `<dir>/pib/` and nothing held.
pub(crate) struct Phone {
    pub(crate) p: Participant,
    pub(crate) vault: TestVault,
    pub(crate) shutdown: ShutdownHandle,
}

pub(crate) async fn phone(dir: &Path) -> Phone {
    let mgr = Arc::new(SecurityManager::new());
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(ndn_security::SecurityProfile::Disabled)
        .security(Arc::clone(&mgr))
        .build()
        .await
        .expect("engine builds");
    engine.cs().set_admit(false);
    engine.cs().set_serve(false);
    let root = dir.join("pib");
    let p = Participant::new(ParticipantParts {
        engine,
        keyring: Arc::clone(mgr.keyring()),
        store: Arc::new(PibContextStore::new(&root)),
        publisher: None,
        own_certs: None,
        sync: None,
        cas: Vec::new(),
        words: Default::default(),
    });
    Phone {
        p,
        vault: TestVault { root },
        shutdown,
    }
}

/// Bob's laptop: the namespace's root and CA, serving on its own engine.
struct Laptop {
    host: CaHost,
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
    p: Participant,
}

async fn laptop(dir: &Path) -> Laptop {
    bob(dir).await;
    let prepared = prepare_at(&namespace_cfg(dir, vec![]), dir)
        .await
        .expect("CA prepares");
    let (engine, shutdown, _) = super::engine(0).await;
    let host = prepared
        .start(&engine, CancellationToken::new())
        .expect("CA starts");
    let p = Participant::new(ParticipantParts {
        engine: engine.clone(),
        keyring: Arc::new(Keyring::new()),
        store: Arc::new(PibContextStore::new(dir)),
        publisher: None,
        own_certs: None,
        sync: None,
        cas: Vec::new(),
        words: Default::default(),
    });
    Laptop {
        host,
        engine,
        shutdown,
        p,
    }
}

impl Laptop {
    async fn make(&self) -> MadeCode {
        self.host
            .pairing()
            .make(
                &PairRequest {
                    role: Some(Role::Member),
                    device: Some("phone".into()),
                    created_by: "uid 1000 (bob)".into(),
                    ..Default::default()
                },
                &SystemResolver,
            )
            .await
            .expect("a code is made")
    }

    async fn stop(self) {
        self.host.stop().await;
        drop(self.p);
        drop(self.engine);
        self.shutdown.shutdown().await;
    }
}

/// What one pairing showed and ended with.
struct Paired {
    joined: Result<Joined, TrustRefusal>,
    shown_on_phone: Option<String>,
    shown_on_laptop: Option<String>,
    calls: Vec<Call>,
    held_at_enrollment: Option<bool>,
}

/// Pair a phone with an empty PIB by `bob`'s code, the person approving on the laptop the
/// request whose six digits the phone shows (through `approver::decide`, as the local operator).
async fn pair_by_code(laptop: &Laptop, phone: &Phone, code: &str) -> Paired {
    pair_by_code_with(laptop, phone, code, false).await
}

/// [`pair_by_code`]; with `second_wait`, another wait on the request (as the daemon's status
/// watch keeps one beside the join's) runs from the moment the phone shows the digits.
async fn pair_by_code_with(
    laptop: &Laptop,
    phone: &Phone,
    code: &str,
    second_wait: bool,
) -> Paired {
    let bridge = Bridge::new(phone.p.engine(), &laptop.engine);
    let (shown_tx, mut shown_rx) = tokio::sync::mpsc::unbounded_channel();
    let on_code = move |pending: &crate::PendingEnrollInfo| {
        let _ = shown_tx.send(pending.clone());
    };
    let request = JoinRequest {
        code: code.to_owned(),
        device: None,
    };
    let cancel = CancellationToken::new();
    let joining = join(
        &phone.p,
        &phone.vault,
        bridge.as_ref(),
        &SystemResolver,
        &request,
        &on_code,
        &cancel,
    );
    let store = laptop.host.approvals().expect("approvals").clone();
    let approving = async {
        let shown = tokio::time::timeout(Duration::from_secs(30), shown_rx.recv())
            .await
            .ok()
            .flatten()?;
        let pending = store.pending();
        let on_laptop = pending.first().map(|r| r.code.clone());
        let waiting = async {
            if second_wait {
                crate::approval_wait::wait_for_decision(
                    &phone.p,
                    &phone.vault,
                    &shown.key,
                    None,
                    &CancellationToken::new(),
                )
                .await;
            }
        };
        let deciding = async {
            crate::approver::decide(
                &laptop.p,
                std::slice::from_ref(&store),
                || Ok(Vec::new()),
                &shown.code,
                Decision::Approve,
                "uid 1000 (bob)",
            )
            .await
            .expect("the person approves on the laptop");
        };
        tokio::join!(waiting, deciding);
        Some((shown.code, on_laptop))
    };
    let (joined, shown) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(joining, approving)
    })
    .await
    .expect("the pairing ends");
    let (shown_on_phone, shown_on_laptop) = match shown {
        Some((phone, laptop)) => (Some(phone), laptop),
        None => (None, None),
    };
    Paired {
        joined,
        shown_on_phone,
        shown_on_laptop,
        calls: bridge.calls(),
        held_at_enrollment: *bridge.held_at_enrollment.lock().unwrap(),
    }
}

/// The phone ends with `/home/bob/member/phone/KEY/…` installed, the context adopted, after the
/// same six digits were shown on both screens and approved on the laptop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_then_approval_end_to_end() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;

    let paired = pair_by_code(&laptop, &phone, &made.code).await;
    let joined = paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    let Joined::Enrolled {
        namespace,
        identity,
        key,
        certificate,
        ..
    } = joined
    else {
        panic!("enrolled, not {joined:?}")
    };
    let digits = paired.shown_on_phone.expect("the phone showed a code");
    let six: String = digits.chars().filter(|c| *c != ' ').collect();
    assert_eq!(six.len(), 6, "{digits}");
    assert!(six.chars().all(|c| c.is_ascii_digit()), "{digits}");
    assert_eq!(
        paired.shown_on_laptop.as_deref(),
        Some(digits.as_str()),
        "the same six digits on both screens"
    );
    assert_eq!(namespace, n("/home/bob"));
    assert_eq!(identity, n("/home/bob/member/phone"));
    assert!(key.has_prefix(&n("/home/bob/member/phone/KEY")), "{key}");
    assert!(certificate.has_prefix(&key), "{certificate}");
    assert!(
        phone.vault.certificate(&key).is_some(),
        "the certificate is installed beside the key"
    );
    assert!(phone.p.held_context(&n("/home/bob")).is_some(), "adopted");
    assert!(
        !phone
            .p
            .store()
            .stored_contexts()
            .unwrap_or_default()
            .is_empty(),
        "and kept"
    );
    // One use: the record now answers a gone mark.
    let mut consumer = laptop.engine.app_consumer(CancellationToken::new());
    let gone = consumer.fetch(made.hint_name.clone()).await.unwrap();
    assert!(matches!(
        PairRecord::decode(gone.content().cloned().unwrap_or_default()).unwrap(),
        PairRecord::Gone(_)
    ));
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// ndn-agent's requirement: a join into an empty PIB — no identity, no held context — with the
/// caller's engine and a vault over a fresh `<dir>/pib/`; the paired identity becomes its first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_join_into_an_empty_pib() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;
    assert!(!phone_dir.path().join("pib").exists(), "nothing there yet");
    assert!(phone.p.keyring().contexts().is_empty());
    assert_eq!(phone.vault.default_identity().unwrap(), None);

    let paired = pair_by_code(&laptop, &phone, &made.code).await;
    let Joined::Enrolled { identity, .. } = paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason))
    else {
        panic!("enrolled")
    };
    assert_eq!(phone.vault.default_identity().unwrap(), Some(identity));
    assert_eq!(phone.vault.keys().unwrap().len(), 1);
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// Step 6: once the record is verified the first contact is taken down and the relay is dialled
/// by the key the context lists for it (never the key whoever answered at the address proved:
/// no trust on first use); the namespace is routed only by that link; after enrolling it is
/// linked again with the new certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_redial_is_by_expected_key() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;

    let paired = pair_by_code(&laptop, &phone, &made.code).await;
    paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    let relay = RelayDial {
        namespace: n("/home/bob"),
        device: Some(n("/home/bob/node/vps")),
        key: RELAY_KEY,
        addrs: vec![contact()],
    };
    assert_eq!(
        paired.calls,
        vec![
            Call::First(n("/home/bob/CA"), contact()),
            Call::UndialFirst(FIRST_KEY),
            Call::Enrollment(relay.clone()),
            Call::Relink(relay),
        ]
    );
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// The verified context is adopted before the relay is dialled, so the link is made holding
/// its namespace: the relay is identified on it at once, and the link is not made again (taking
/// the route down) while NDNCERT runs over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relay_is_dialled_holding_the_namespace() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;

    let paired = pair_by_code(&laptop, &phone, &made.code).await;
    paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    assert_eq!(paired.held_at_enrollment, Some(true));
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// Whoever answers at the first contact with a record of another root (a CA of its own for the
/// same namespace name) is refused at the expected fingerprint: nothing is adopted, kept,
/// generated or dialled, and the first contact is taken down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_hint_adopts_nothing() {
    let (bob_dir, impostor_dir, phone_dir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    // The genuine laptop makes the code; the impostor (its own /home/bob) answers the address,
    // serving a code of its own under the same token's name.
    let genuine = laptop(bob_dir.path()).await;
    let made = genuine.make().await;
    let impostor = laptop(impostor_dir.path()).await;
    let theirs = impostor.make().await;
    let forged = impostor
        .host
        .pairing()
        .answer(&theirs.hint_name)
        .await
        .expect("the impostor's own record");
    let forged = Data::decode(forged).unwrap();
    let forged = crate::pair::wire::sign_record(
        made.hint_name.clone(),
        &PairRecord::decode(forged.content().cloned().unwrap_or_default()).unwrap(),
        impostor_ca_signer(impostor_dir.path()).as_ref(),
    )
    .await
    .unwrap();
    let phone = phone(phone_dir.path()).await;
    let bridge = Bridge::new(phone.p.engine(), &impostor.engine);
    serve_once(&impostor.engine, made.hint_name.clone(), forged);

    let refused = join(
        &phone.p,
        &phone.vault,
        bridge.as_ref(),
        &SystemResolver,
        &JoinRequest {
            code: made.code.clone(),
            device: None,
        },
        &|_: &crate::PendingEnrollInfo| panic!("no code is shown"),
        &CancellationToken::new(),
    )
    .await
    .expect_err("a forged record is refused");
    assert_eq!(refused.code, code::PAIR_ANCHOR_MISMATCH.code, "{refused:?}");
    assert!(phone.p.keyring().contexts().is_empty(), "nothing adopted");
    assert!(
        phone
            .p
            .store()
            .stored_contexts()
            .unwrap_or_default()
            .is_empty(),
        "nothing kept"
    );
    assert!(phone.vault.keys().unwrap().is_empty(), "no key generated");
    assert_eq!(
        bridge.calls(),
        vec![
            Call::First(n("/home/bob/CA"), contact()),
            Call::UndialFirst(FIRST_KEY),
        ],
        "nothing dialled after the first contact"
    );
    phone.shutdown.shutdown().await;
    impostor.stop().await;
    genuine.stop().await;
}

/// The CA key of the namespace in the PIB at `dir`.
fn impostor_ca_signer(dir: &Path) -> Arc<dyn Signer> {
    let pib = FilePib::open(dir, None).unwrap();
    let key = pib
        .list_keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&n("/home/bob/CA/KEY")))
        .expect("the CA key");
    pib.get_signer(&key).unwrap()
}

/// Answer Interests for `name` on `engine` with `wire`, from a face whose route is longer than
/// the CA's.
fn serve_once(engine: &ForwarderEngine, name: Name, wire: Bytes) {
    let id = engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(id, 64);
    engine.add_face(face, CancellationToken::new());
    engine.fib().add_nexthop(&name, id, 0);
    tokio::spawn(async move {
        while let Some(pkt) = handle.recv().await {
            if ndn_packet::Interest::decode(pkt).is_ok() {
                let _ = handle.send(wire.clone()).await;
            }
        }
    });
}

/// The record prefix a first-contact admission carries is open exactly while a code is: none
/// before one is made, open once made, none once it is withdrawn (ndn-link §8.6's union).
#[tokio::test]
async fn the_hint_prefix_is_open_while_a_code_is() {
    let dir = tempfile::tempdir().unwrap();
    let laptop = laptop(dir.path()).await;
    let pairing = laptop.host.pairing().clone();
    assert_eq!(pairing.open_hint_prefix(), None);
    let made = laptop.make().await;
    assert_eq!(pairing.open_hint_prefix(), Some(n("/home/bob/CA/32=hint")));
    laptop.host.invites().withdraw(&made.id).unwrap();
    assert_eq!(pairing.open_hint_prefix(), None);
    laptop.stop().await;
}

/// c50: two CHALLENGEs presenting one code's token: the first is issued (on the person's
/// approval), the second refused `invite-redeemed`, whatever key asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c50_a_code_redeems_once() {
    let dir = tempfile::tempdir().unwrap();
    bob(dir.path()).await;
    let ca = run_ca(&namespace_cfg(dir.path(), vec![]), dir.path()).await;
    let made = ca
        .host
        .pairing()
        .make(
            &PairRequest {
                role: Some(Role::Member),
                device: Some("phone".into()),
                created_by: "uid 1000 (bob)".into(),
                ..Default::default()
            },
            &SystemResolver,
        )
        .await
        .unwrap();
    let secret = ndn_invite::ShortCode::parse(&made.code, true)
        .unwrap()
        .secret;
    let k = crate::pair::enrolment_token(&secret, PairRole::Member, made.until);
    let mut client = ca.client;
    let approver = decide_locally(ca.host.approvals().unwrap().clone(), "member");
    let first = enroll_with(
        &mut client,
        Arc::new(Ed25519Signer::from_seed(
            &[1; 32],
            n("/home/bob/member/phone/KEY/k1"),
        )),
        DEVICE_APPROVAL,
        token(&k),
    )
    .await
    .expect("the first request is issued once approved");
    approver.await.unwrap();
    assert!(first.name.has_prefix(&n("/home/bob/member/phone/KEY/k1")));
    let second = enroll_with(
        &mut client,
        Arc::new(Ed25519Signer::from_seed(
            &[2; 32],
            n("/home/bob/member/tablet/KEY/k2"),
        )),
        DEVICE_APPROVAL,
        token(&k),
    )
    .await
    .expect_err("the token is spent");
    assert!(second.to_string().contains("invite-redeemed"), "{second}");
    ca.host.stop().await;
    drop(client);
    drop(ca.engine);
    ca.shutdown.shutdown().await;
}

/// Two waits on one approved request (the join's and the daemon's status watch) end it once:
/// the CA issues one certificate and the phone installs it, never a second for the same key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_waits_on_one_approved_request_issue_one_certificate() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;

    let paired = pair_by_code_with(&laptop, &phone, &made.code, true).await;
    let Joined::Enrolled { key, .. } = paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason))
    else {
        panic!("enrolled")
    };
    let issued = ndn_cert::FileCaStore::open(ndn_cert::ca_dir(bob_dir.path(), &n("/home/bob")))
        .unwrap()
        .load()
        .unwrap()
        .issued;
    let for_key: Vec<_> = issued
        .iter()
        .filter(|(cert, _)| cert.starts_with(&key.to_string()))
        .collect();
    assert_eq!(for_key.len(), 1, "{for_key:?}");
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}
