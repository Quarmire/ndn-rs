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
use crate::pair::ca::{CodePoll, CodeRequest, MadeCode, PairRequest, SystemResolver};
use crate::pair::join::{Dialing, FirstDialing, JoinRequest, Joined, PairLinks, RelayDial, join};
use crate::pair::wire::{PairRecord, PairRole};
use crate::{Activation, KeyVault, Participant, ParticipantParts};
use ndn_security::KeyUnavailable;

const CONTACT: &str = "192.0.2.7:6363";
const RELAY_KEY: [u8; 32] = [0x52; 32];
/// The key whoever answers at the first contact proves: not the relay's.
const FIRST_KEY: [u8; 32] = [0xF1; 32];
/// The key the phone's enrolment link proves: not the key it asks to have certified.
const JOINER_LINK: [u8; 32] = [0x4A; 32];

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
    /// Where this device's links take links ([`PairLinks::endpoints`]).
    pub(crate) endpoints: StdMutex<Vec<SocketAddr>>,
    /// How often each kind of dial is refused at once, and how long after a dial the far side
    /// has a route: it is a relay just started. Set before the join.
    refuses: StdMutex<[u32; 2]>,
    late: StdMutex<Duration>,
}

impl Bridge {
    /// Route `prefix` over the bridge once the far side has a route too.
    fn route(&self, prefix: Name) {
        let (engine, face, late) = (self.engine.clone(), self.face, *self.late.lock().unwrap());
        if late.is_zero() {
            engine.fib().add_nexthop(&prefix, face, 0);
            return;
        }
        tokio::spawn(async move {
            tokio::time::sleep(late).await;
            engine.fib().add_nexthop(&prefix, face, 0);
        });
    }

    fn refuses(&self, kind: usize) -> Result<(), String> {
        match &mut self.refuses.lock().unwrap()[kind] {
            0 => Ok(()),
            left => {
                *left -= 1;
                Err("the device there takes no more links for now".into())
            }
        }
    }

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
            endpoints: StdMutex::new(Vec::new()),
            refuses: StdMutex::default(),
            late: StdMutex::default(),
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
            self.refuses(0)?;
            self.record(Call::First(ca_prefix.clone(), addr));
            for prefix in ndn_pair_code::introduction_prefixes(ca_prefix) {
                self.route(prefix);
            }
            Ok(FIRST_KEY)
        })
    }

    fn undial_first(&self, ca_prefix: &Name, key: [u8; 32]) {
        self.record(Call::UndialFirst(key));
        for prefix in ndn_pair_code::introduction_prefixes(ca_prefix) {
            self.engine.fib().remove_nexthop(&prefix, self.face);
        }
    }

    fn dial_enrollment<'a>(&'a self, relay: &'a RelayDial, _: Duration) -> Dialing<'a> {
        Box::pin(async move {
            self.refuses(1)?;
            self.record(Call::Enrollment(relay.clone()));
            let held = self.engine.security().is_some_and(|m| {
                m.keyring()
                    .contexts()
                    .iter()
                    .any(|c| *c.namespace() == relay.namespace)
            });
            *self.held_at_enrollment.lock().unwrap() = Some(held);
            self.route(relay.namespace.clone());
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

    fn link_fingerprint(&self) -> Option<[u8; 32]> {
        Some(JOINER_LINK)
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        self.endpoints.lock().unwrap().clone()
    }
}

/// A phone: its own engine, an empty PIB at `<dir>/pib/` and nothing held.
pub(crate) struct Phone {
    pub(crate) p: Participant,
    pub(crate) vault: TestVault,
    pub(crate) shutdown: ShutdownHandle,
}

pub(crate) async fn phone(dir: &Path) -> Phone {
    phone_with(dir, ndn_security::SecurityProfile::Disabled).await
}

/// [`phone`], its engine validating by `profile` (ndn-agent's first-contact node runs
/// `SecurityProfile::Default`).
async fn phone_with(dir: &Path, profile: ndn_security::SecurityProfile) -> Phone {
    let mgr = Arc::new(SecurityManager::new());
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(profile)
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
    start_laptop(dir, &namespace_cfg(dir, vec![])).await
}

/// The CA `cfg` names, its keys and contexts in the PIB at `dir`, serving on an engine of its
/// own (a new process object each time: what a restart or a move to another process makes).
async fn start_laptop(dir: &Path, cfg: &CaHostConfig) -> Laptop {
    let prepared = prepare_at(cfg, dir).await.expect("CA prepares");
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
        self.make_with(PairRequest::default()).await
    }

    /// A member code for `phone`, with what `request` sets beside (its life, its own link).
    async fn make_with(&self, request: PairRequest) -> MadeCode {
        self.host
            .pairing()
            .make(
                &PairRequest {
                    role: Some(Role::Member),
                    device: Some("phone".into()),
                    created_by: "uid 1000 (bob)".into(),
                    ..request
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
    pair_by_code_with(laptop, phone, code, false, &[]).await
}

/// [`pair_by_code`], the phone's links taking links at `endpoints`.
async fn pair_by_code_listening(
    laptop: &Laptop,
    phone: &Phone,
    code: &str,
    endpoints: &[SocketAddr],
) -> Paired {
    pair_by_code_with(laptop, phone, code, false, endpoints).await
}

/// Where a joining device's links take links, in these tests.
fn hub_endpoint() -> SocketAddr {
    "192.168.1.20:6363".parse().unwrap()
}

/// [`pair_by_code`]; with `second_wait`, another wait on the request (as the daemon's status
/// watch keeps one beside the join's) runs from the moment the phone shows the digits.
async fn pair_by_code_with(
    laptop: &Laptop,
    phone: &Phone,
    code: &str,
    second_wait: bool,
    endpoints: &[SocketAddr],
) -> Paired {
    let bridge = Bridge::new(phone.p.engine(), &laptop.engine);
    pair_over(laptop, phone, code, second_wait, endpoints, bridge).await
}

/// [`pair_by_code_with`], over `bridge`.
async fn pair_over(
    laptop: &Laptop,
    phone: &Phone,
    code: &str,
    second_wait: bool,
    endpoints: &[SocketAddr],
    bridge: Arc<Bridge>,
) -> Paired {
    *bridge.endpoints.lock().unwrap() = endpoints.to_vec();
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

    let paired = pair_by_code_listening(&laptop, &phone, &made.code, &[hub_endpoint()]).await;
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
    let record = laptop.host.approvals().expect("approvals").records();
    let record = record
        .iter()
        .find(|r| r.key_name == key.to_string())
        .expect("the approved request is on record");
    assert!(
        record.endpoints.is_empty(),
        "a member's join advertises no endpoints, whatever its links listen on"
    );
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

/// R32: a node code enrols the person's relay box as `/home/bob/node/<device>`, the request the
/// person approves says node, and the issued certificate is a node's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_code_enrols_a_node() {
    let (bob_dir, box_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop
        .host
        .pairing()
        .make(
            &PairRequest {
                role: Some(Role::Node),
                device: Some("phone".into()),
                created_by: "uid 1000 (bob)".into(),
                ..Default::default()
            },
            &SystemResolver,
        )
        .await
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    assert_eq!(made.role, Role::Node);
    let relay_box = phone(box_dir.path()).await;

    let paired = pair_by_code_listening(&laptop, &relay_box, &made.code, &[hub_endpoint()]).await;
    let joined = paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    let Joined::Enrolled {
        identity,
        key,
        certificate,
        ..
    } = joined
    else {
        panic!("enrolled, not {joined:?}")
    };
    assert_eq!(identity, n("/home/bob/node/phone"));
    assert!(key.has_prefix(&n("/home/bob/node/phone/KEY")), "{key}");
    assert!(certificate.has_prefix(&key), "{certificate}");
    let decided = laptop.host.approvals().expect("approvals").records();
    let record = decided
        .iter()
        .find(|r| r.key_name == key.to_string())
        .expect("the approved request is on record");
    assert_eq!(
        record.role.as_deref(),
        Some("node"),
        "the approver saw node"
    );
    let device = ndn_cert::roles::parse_device_key(&n("/home/bob"), &key).expect("a device key");
    assert_eq!(device.role, Role::Node);
    assert_eq!(
        record.endpoints,
        vec![hub_endpoint()],
        "the node's signed endpoints are on record"
    );
    relay_box.shutdown.shutdown().await;
    laptop.stop().await;
}

/// R42: a node's links that leave a wildcard unresolved are refused before anything is asked:
/// `0.0.0.0:P` is never advertised.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_join_never_advertises_a_wildcard() {
    let (bob_dir, box_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop
        .host
        .pairing()
        .make(
            &PairRequest {
                role: Some(Role::Node),
                device: Some("hub".into()),
                created_by: "uid 1000 (bob)".into(),
                ..Default::default()
            },
            &SystemResolver,
        )
        .await
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    let relay_box = phone(box_dir.path()).await;
    let wildcard: SocketAddr = "0.0.0.0:6363".parse().unwrap();
    let paired = pair_by_code_listening(&laptop, &relay_box, &made.code, &[wildcard]).await;
    let refused = paired.joined.expect_err("a wildcard is refused");
    assert_eq!(
        refused.code,
        code::PAIR_ENDPOINT_INVALID.code,
        "{}",
        refused.reason
    );
    assert!(
        refused.reason.contains("0.0.0.0:6363"),
        "{}",
        refused.reason
    );
    assert!(
        laptop
            .host
            .approvals()
            .expect("approvals")
            .records()
            .is_empty(),
        "nothing was requested"
    );
    relay_box.shutdown.shutdown().await;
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
    let secret = ndn_pair_code::ShortCode::parse(&made.code, true)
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

/// R32 review F3: a node code's token opens nothing but a node request on approval: for an
/// admin or member key it is `invite-out-of-scope`, by the token challenge alone it is
/// `invite-needs-approval`, and neither spends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_code_opens_only_a_node_request_on_approval() {
    let dir = tempfile::tempdir().unwrap();
    bob(dir.path()).await;
    let ca = run_ca(&namespace_cfg(dir.path(), vec![]), dir.path()).await;
    let made = ca
        .host
        .pairing()
        .make(
            &PairRequest {
                role: Some(Role::Node),
                device: Some("box".into()),
                created_by: "uid 1000 (bob)".into(),
                ..Default::default()
            },
            &SystemResolver,
        )
        .await
        .unwrap();
    let secret = ndn_pair_code::ShortCode::parse(&made.code, true)
        .unwrap()
        .secret;
    let k = crate::pair::enrolment_token(&secret, PairRole::Node, made.until);
    let mut client = ca.client;
    for (seed, key) in [
        (3u8, "/home/bob/admin/box/KEY/k3"),
        (4, "/home/bob/member/box/KEY/k4"),
    ] {
        let refused = enroll_with(
            &mut client,
            Arc::new(Ed25519Signer::from_seed(&[seed; 32], n(key))),
            DEVICE_APPROVAL,
            token(&k),
        )
        .await
        .expect_err("a node code opens no other role's request");
        assert!(
            refused.to_string().contains("invite-out-of-scope"),
            "{key}: {refused}"
        );
    }
    let alone = enroll_with(
        &mut client,
        Arc::new(Ed25519Signer::from_seed(
            &[5; 32],
            n("/home/bob/node/box/KEY/k5"),
        )),
        "token",
        token(&k),
    )
    .await
    .expect_err("a node code never enrols by its token alone");
    assert!(
        alone.to_string().contains("invite-needs-approval"),
        "{alone}"
    );
    let info = ca.host.invites().list();
    assert_eq!(
        info[0].info.state,
        ndn_cert::InviteState::Outstanding,
        "nothing spent"
    );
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

    let paired = pair_by_code_with(&laptop, &phone, &made.code, true, &[]).await;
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

/// The root device, off.
struct NotRunning;

#[async_trait::async_trait]
impl crate::root::RunningDevice for NotRunning {
    fn address(&self) -> String {
        "nowhere".into()
    }

    async fn reach(&self) -> Result<crate::root::device::Reach, crate::root::RootError> {
        Ok(crate::root::device::Reach::NotRunning {
            error: "it is off".into(),
        })
    }

    async fn collections(
        &self,
        _: &[crate::root::collections::LostKey],
        _: Option<&Certificate>,
    ) -> Result<Vec<crate::root::collections::KeptOfKey>, crate::root::RootError> {
        Ok(Vec::new())
    }

    fn collections_done(&self, _: bool) {}
}

/// Asks no secret: the roots these tests make are `file` stores.
struct NoSecrets;

#[async_trait::async_trait]
impl crate::root::SecretSource for NoSecrets {
    async fn secret(
        &self,
        _: &crate::root::SecretRequest,
    ) -> Result<ndn_cert::RootSecret, crate::root::RootError> {
        Err(crate::root::RootError::new(
            code::SECRET_UNAVAILABLE,
            "no secret in this test",
        ))
    }
}

/// A person's namespace `/user/<hash>` made by `root::init` in `dir` (self-certifying, its root
/// in a `file` store), confirming every member and advertising its relay with its key; then
/// `versions - 1` more versions, kept beside the PIB. Its CA serves. With `rotating`, each
/// version adds a new root and the next is signed by it (an authority change every version:
/// the shortest lineage keeps every version but the presented one); otherwise every version
/// is signed by the genesis root (the shortest lineage is version 1 alone).
async fn person_laptop(dir: &Path, versions: u64, rotating: bool) -> (Laptop, Name) {
    use crate::root::init::{InitNamespace, InitRequest, RootStoreChoice, init};
    let namespace = InitNamespace::self_certifying(None).unwrap();
    let InitNamespace::SelfCertifying { key, .. } = &namespace else {
        unreachable!()
    };
    let ns = key.namespace();
    let made = init(
        InitRequest {
            pib_dir: dir.to_path_buf(),
            namespace,
            device: "desk".into(),
            force: false,
            stated: PolicyInput {
                approval_roles: Some(vec!["admin".into(), "node".into(), "member".into()]),
                approval_requires_invite: Some(true),
                relays: Some(vec![AdvertisedRelay {
                    device: ns.clone().append("node").append("vps"),
                    key: Some(RELAY_KEY),
                    endpoints: vec![CONTACT.into()],
                    preference: 0,
                }]),
                ..Default::default()
            },
            root: RootStoreChoice::File,
            keeper: None,
            key_store: Some(ndn_security::KeyStore::File),
        },
        &NoSecrets,
    )
    .await
    .expect("root::init makes the person's namespace");
    assert!(made.self_certifying);
    let store = PibContextStore::new(dir);
    let roots = crate::root::key::open(dir, None).unwrap();
    let root = roots
        .store(Some(&ns), "a test publishes versions")
        .unwrap()
        .signer(None)
        .await
        .unwrap();
    let mut signer = root;
    for version in 2..=versions {
        let (_, last) = store.newest_stored(&ns).unwrap().unwrap().read.unwrap();
        let ctx =
            ndn_security::SignedTrustContext::decode_content(last.content().unwrap(), version)
                .unwrap();
        let next: Option<Arc<dyn Signer>> = rotating.then(|| {
            Arc::new(Ed25519Signer::from_seed(
                &[version as u8; 32],
                ns.clone().append("KEY").append(format!("r{version}")),
            )) as Arc<dyn Signer>
        });
        if let Some(next) = &next {
            let anchor = ndn_cert::recovery::recovery_anchor(Arc::clone(next))
                .await
                .unwrap();
            assert!(ctx.add_anchor(anchor));
        }
        let data = ctx.sign_into_data_async(signer.as_ref()).await.unwrap();
        let (ctx, _) = ndn_cert::open_signed_context(&data).unwrap();
        store.persist(&ctx, &data).unwrap();
        if let Some(next) = next {
            signer = next;
        }
    }
    let cfg = CaHostConfig {
        identity: ns.clone().append("CA"),
        prefix: ns.clone(),
        ..namespace_cfg(dir, vec![])
    };
    (start_laptop(dir, &cfg).await, ns)
}

/// R24: every person is `/user/<hash>`. A phone with an empty PIB pairs into a namespace made by
/// `root::init`: the record carries what checks the context against the name offline, so step
/// 6 adopts with nothing routed to the namespace, and the join ends enrolled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_self_certifying_namespace_pairs() {
    let (user_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, ns) = person_laptop(user_dir.path(), 1, false).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;

    let paired = pair_by_code(&laptop, &phone, &made.code).await;
    let Joined::Enrolled {
        namespace,
        identity,
        ..
    } = paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason))
    else {
        panic!("enrolled")
    };
    assert_eq!(namespace, ns);
    assert_eq!(identity, ns.clone().append("member").append("phone"));
    assert!(phone.p.held_context(&ns).is_some(), "adopted");
    // The CA's gate and its pairing limit wrap the challenge: the yes is marked issued all the same.
    let approvals = laptop.host.approvals().unwrap();
    let yes = &approvals.records()[0].request_id;
    let refused = approvals.withdraw(yes, "uid 1000 (bob)", "doubts");
    assert_eq!(refused.unwrap_err().code, "approval-issued");
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// The code names a relay that has just started: it refuses the first dials, and says "no route"
/// at once until the CA's device has linked to it, 3 s after each dial. The phone goes on asking
/// and is paired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_outlasts_a_relay_that_has_just_started() {
    let (user_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, _) = person_laptop(user_dir.path(), 1, false).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;
    let bridge = Bridge::new(phone.p.engine(), &laptop.engine);
    *bridge.refuses.lock().unwrap() = [2, 2];
    *bridge.late.lock().unwrap() = Duration::from_secs(3);
    let paired = pair_over(&laptop, &phone, &made.code, false, &[], bridge).await;
    let joined = paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    assert!(matches!(joined, Joined::Enrolled { .. }), "{joined:?}");
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// Nobody ever answers: the pairing ends, after one time of asking for all its steps together.
#[tokio::test]
async fn a_pairing_nobody_answers_ends_after_one_time_of_asking() {
    let (user_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, _) = person_laptop(user_dir.path(), 1, false).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;
    let bridge = Bridge::new(phone.p.engine(), &laptop.engine);
    // The dials that are refused use some of it, the fetch of the record the rest.
    *bridge.refuses.lock().unwrap() = [6, 0];
    *bridge.late.lock().unwrap() = Duration::from_secs(600);
    let began = std::time::Instant::now();
    let request = JoinRequest {
        code: made.code.clone(),
        device: None,
    };
    let (on_code, cancel) = (|_: &crate::PendingEnrollInfo| {}, CancellationToken::new());
    let (p, vault) = (&phone.p, &phone.vault);
    let refused = join(
        p,
        vault,
        bridge.as_ref(),
        &SystemResolver,
        &request,
        &on_code,
        &cancel,
    );
    // A host runs it on a task of its own.
    fn spawnable<F: Future + Send>(join: F) -> F {
        join
    }
    let refused = spawnable(refused).await.expect_err("nobody answers");
    assert_eq!(refused.code, code::PAIR_UNREACHABLE.code, "{refused:?}");
    let took = began.elapsed();
    let (least, most) = (Duration::from_secs(15), Duration::from_secs(26));
    assert!(took > least && took < most, "{took:?}");
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// The bound applies to what a record carries, the shortest lineage (the versions before the
/// presented one that its signers need), never to how many versions the namespace has: 17
/// versions all signed by the genesis root carry version 1 alone and pair (below); 18
/// versions changing authority at every version carry 17, over the 16 a joiner reads offline,
/// and `make` refuses with `lineage-too-long` (adopt by link first), recording no code.
#[tokio::test]
async fn make_refuses_a_lineage_over_its_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let (laptop, ns) = person_laptop(dir.path(), 18, true).await;
    let refused = laptop
        .host
        .pairing()
        .make(
            &PairRequest {
                role: Some(Role::Member),
                created_by: "uid 1000 (bob)".into(),
                ..Default::default()
            },
            &SystemResolver,
        )
        .await
        .expect_err("a code whose record could not be checked against the name");
    assert_eq!(refused.code, code::LINEAGE_TOO_LONG.code, "{refused:?}");
    assert_eq!(refused.next, ndn_cert::report::NextStep::Adopt);
    assert_eq!(refused.param("namespace"), Some(ns.to_string().as_str()));
    assert!(laptop.host.invites().list().is_empty(), "no code recorded");
    laptop.stop().await;
}

/// R24 with a long history: a person at version 17, every version signed by the genesis root.
/// The record carries the shortest lineage (version 1 alone); the phone adopts version 17
/// offline, its offline mark taking {1, 17} for the first fetch by name to confirm, and enrols.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_with_seventeen_versions_pairs() {
    let (user_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, ns) = person_laptop(user_dir.path(), 17, false).await;
    let made = laptop.make().await;
    let PairRecord::Hint(hint) = PairRecord::decode(
        Data::decode(laptop.host.pairing().answer(&made.hint_name).await.unwrap())
            .unwrap()
            .content()
            .cloned()
            .unwrap(),
    )
    .unwrap() else {
        panic!("open")
    };
    assert_eq!(hint.lineage.len(), 1, "version 1 alone");
    let phone = phone(phone_dir.path()).await;

    let paired = pair_by_code(&laptop, &phone, &made.code).await;
    paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    assert_eq!(phone.p.keyring().version_of(&ns), Some(17));
    let marks = phone.p.store().offline_marks().unwrap();
    let taken: Vec<u64> = marks[0].taken.iter().map(|(v, _)| *v).collect();
    assert_eq!(taken, [1, 17], "the offline adoption is marked durably");
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// R25 (ndn-rs side): a code that ended is still listed — its exact record name is what a CA's
/// device keeps admitting first contacts for — and a joiner reaching it is refused with the
/// reason the CA signed and what to do, never "did not answer".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_code_is_refused_with_its_reason() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    laptop.host.invites().withdraw(&made.id).unwrap();
    let pairing = laptop.host.pairing();
    assert_eq!(pairing.open_hint_prefix(), None, "no code open");
    assert!(pairing.any_listed());
    assert!(pairing.lists_hint(&made.hint_name));
    let phone = phone(phone_dir.path()).await;
    let bridge = Bridge::new(phone.p.engine(), &laptop.engine);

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
    .expect_err("an ended code is refused");
    assert_eq!(refused.code, code::PAIR_WITHDRAWN.code, "{refused:?}");
    assert!(
        refused.reason.contains("make a new code"),
        "{}",
        refused.reason
    );
    assert!(phone.vault.keys().unwrap().is_empty(), "no key generated");
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// R26: a home-network code (no relay advertised: its first contact is the CA device's own
/// address) made before the CA stops is answered with its link after the CA is prepared and
/// started again from the same PIB, a new process object, and the phone pairs by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_code_survives_a_ca_restart() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let pib = FilePib::create(bob_dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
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
            ..Default::default()
        },
    )
    .await
    .expect("namespace init");
    let cfg = namespace_cfg(bob_dir.path(), vec![]);
    let own = ndn_pair_code::LinkHint {
        key: RELAY_KEY,
        candidates: vec![ndn_pair_code::HintCandidate {
            kind: ndn_pair_code::HintKind::Host,
            addr: contact(),
        }],
    };
    let before = start_laptop(bob_dir.path(), &cfg).await;
    let made = before
        .make_with(PairRequest {
            own: Some(own.clone()),
            ..Default::default()
        })
        .await;
    assert_eq!(made.contact, contact());
    before.stop().await;

    let after = start_laptop(bob_dir.path(), &cfg).await;
    let PairRecord::Hint(hint) = PairRecord::decode(
        Data::decode(after.host.pairing().answer(&made.hint_name).await.unwrap())
            .unwrap()
            .content()
            .cloned()
            .unwrap(),
    )
    .unwrap() else {
        panic!("open")
    };
    assert_eq!(hint.link, Some(own), "the code's link is kept with it");
    let phone = phone(phone_dir.path()).await;
    let paired = pair_by_code(&after, &phone, &made.code).await;
    paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    phone.shutdown.shutdown().await;
    after.stop().await;
}

/// Join `laptop`'s code `made` from `phone` until the request is pending, then stop the joiner
/// (as a Ctrl-C would): the pending request it showed.
async fn pend(laptop: &Laptop, phone: &Phone, made: &MadeCode) -> crate::PendingEnrollInfo {
    let bridge = Bridge::new(phone.p.engine(), &laptop.engine);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let shown = StdMutex::new(None);
    let joined = join(
        &phone.p,
        &phone.vault,
        bridge.as_ref(),
        &SystemResolver,
        &JoinRequest {
            code: made.code.clone(),
            device: None,
        },
        &|pending: &crate::PendingEnrollInfo| {
            *shown.lock().unwrap() = Some(pending.clone());
            stop.cancel();
        },
        &cancel,
    )
    .await
    .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason));
    assert!(matches!(joined, Joined::Pending(_)), "{joined:?}");
    shown
        .lock()
        .unwrap()
        .clone()
        .expect("the phone showed a code")
}

/// R27: a request made with a 60-second code ends with the code. The joiner stops before the
/// decision; the request records the code's expiry as its deadline; past it (the CA's clock
/// moved, no sleep) it is no longer pending, `approve <digits>` is refused with what to do, and
/// the joiner's link key no longer has a request from a code (ndn-link's enrolment admission).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_request_ends_with_its_code() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop
        .make_with(PairRequest {
            ttl: Some(Duration::from_secs(60)),
            ..Default::default()
        })
        .await;
    let phone = phone(phone_dir.path()).await;
    let shown = pend(&laptop, &phone, &made).await;

    let store = laptop.host.approvals().unwrap().clone();
    let [record] = store.pending().try_into().expect("one pending request");
    assert_eq!(
        record.expires_secs, made.until,
        "the code's expiry, recorded"
    );
    assert_eq!(record.code_until, Some(made.until));
    let ns = n("/home/bob");
    let pairing = laptop.host.pairing();
    assert_eq!(pairing.code_requests_for(&ns, &JOINER_LINK).len(), 1);

    let until = made.until;
    store.set_clock(Arc::new(move || until + 1));
    assert!(
        store.pending().is_empty(),
        "past the code's life, not pending"
    );
    assert_eq!(pairing.code_requests_for(&ns, &JOINER_LINK), Vec::new());
    let refused = crate::approver::decide(
        &laptop.p,
        std::slice::from_ref(&store),
        || Ok(Vec::new()),
        &shown.code,
        Decision::Approve,
        "uid 1000 (bob)",
    )
    .await
    .expect_err("an ended request is not approved");
    assert_eq!(refused.code, "pair-request-expired", "{refused:?}");
    assert_eq!(
        refused.next,
        ndn_cert::report::NextStep::GetInvite,
        "make a new code: they pair again"
    );
    assert!(refused.reason.contains("pair again"), "{}", refused.reason);
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// R28, H1 and H2: the request a code made is bound to the key the joiner's enrolment link
/// proves — the fingerprint the joiner sent in its CHALLENGE and the CA recorded — never
/// to the request's own key (a different key). It names exactly its status name and its key,
/// only for the CA's own namespace, and holds once decided, for `DECIDED_LINK_SECS`, so the
/// joiner learns its outcome and fetches its certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_request_is_bound_to_the_link_key_and_outlives_its_decision() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    let ns = n("/home/bob");
    let pairing = laptop.host.pairing();
    assert!(pairing.code_open_for(&ns));
    assert!(
        !pairing.code_open_for(&n("/home")),
        "equality, not a prefix"
    );
    let phone = phone(phone_dir.path()).await;
    let shown = pend(&laptop, &phone, &made).await;
    assert!(!pairing.code_open_for(&ns), "the request spent the code");

    let store = laptop.host.approvals().unwrap().clone();
    let [record] = store.pending().try_into().expect("one pending request");
    assert_eq!(
        record.link_fingerprint.as_deref(),
        Some(&*crate::hex(&JOINER_LINK))
    );
    let ns = n("/home/bob");
    let pairing = laptop.host.pairing();
    let key: Name = shown.key.parse().unwrap();
    let wanted = CodeRequest {
        status: ndn_cert::approval::status_name(&ns, &record.request_id),
        poll: Some(CodePoll {
            new: n("/home/bob/CA/NEW"),
            challenge: n("/home/bob/CA/CHALLENGE"),
            key: key.clone(),
        }),
    };
    assert_eq!(
        pairing.code_requests_for(&ns, &JOINER_LINK),
        vec![wanted.clone()]
    );
    let public = phone.vault.signer(&key).unwrap().public_key().unwrap();
    let request_key: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&public).into();
    assert_eq!(
        pairing.code_requests_for(&ns, &request_key),
        Vec::new(),
        "the request key is not the link key"
    );
    assert_eq!(
        pairing.code_requests_for(&n("/home"), &JOINER_LINK),
        Vec::new()
    );

    let decided = crate::approver::decide(
        &laptop.p,
        std::slice::from_ref(&store),
        || Ok(Vec::new()),
        &shown.code,
        Decision::Approve,
        "uid 1000 (bob)",
    )
    .await
    .unwrap();
    assert_eq!(
        pairing.code_requests_for(&ns, &JOINER_LINK),
        vec![wanted],
        "decided, still kept: the joiner learns it"
    );
    let kept = decided.expires_secs;
    store.set_clock(Arc::new(move || kept + 1));
    assert_eq!(pairing.code_requests_for(&ns, &JOINER_LINK), Vec::new());
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// M2: a decided request keeps its joiner's link only for a short time after the decision
/// (`DECIDED_LINK_SECS`), recorded with the decision — long enough to learn the outcome and
/// fetch the certificate, not the 7 days the decision is kept — and a denied one reaches only
/// its status.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decided_request_keeps_its_link_briefly() {
    let (bob_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let laptop = laptop(bob_dir.path()).await;
    let made = laptop.make().await;
    let phone = phone(phone_dir.path()).await;
    let shown = pend(&laptop, &phone, &made).await;
    let store = laptop.host.approvals().unwrap().clone();
    let ns = n("/home/bob");
    let pairing = laptop.host.pairing();
    let denied = crate::approver::decide(
        &laptop.p,
        std::slice::from_ref(&store),
        || Ok(Vec::new()),
        &shown.code,
        Decision::Deny {
            reason: "not mine".into(),
        },
        "uid 1000 (bob)",
    )
    .await
    .unwrap();
    let ndn_cert::approval::ApprovalState::Denied { at_secs, .. } = denied.state.clone() else {
        panic!("denied: {denied:?}")
    };
    assert_eq!(
        pairing.code_requests_for(&ns, &JOINER_LINK),
        vec![CodeRequest {
            status: ndn_cert::approval::status_name(&ns, &denied.request_id),
            poll: None,
        }],
        "just denied: the joiner learns it from its status alone"
    );
    let last = at_secs + ndn_cert::approval::DECIDED_LINK_SECS;
    store.set_clock(Arc::new(move || last));
    assert_eq!(pairing.code_requests_for(&ns, &JOINER_LINK).len(), 1);
    store.set_clock(Arc::new(move || last + 1));
    assert_eq!(
        pairing.code_requests_for(&ns, &JOINER_LINK),
        Vec::new(),
        "past the decided link's time the link is not kept"
    );
    phone.shutdown.shutdown().await;
    laptop.stop().await;
}

/// L1: an ended code's record name stays listed only while the invite store keeps the ended
/// invite (30 days), judged at every ask, not only at a start.
#[tokio::test]
async fn an_ended_code_is_listed_only_within_retention() {
    let dir = tempfile::tempdir().unwrap();
    let laptop = laptop(dir.path()).await;
    let made = laptop.make().await;
    laptop.host.invites().withdraw(&made.id).unwrap();
    let pairing = laptop.host.pairing();
    let now = crate::now_secs();
    assert!(pairing.any_listed_at(now));
    assert!(pairing.lists_hint_at(&made.hint_name, now));
    assert!(!pairing.lists_hint_at(&made.hint_name.clone().append("x"), now));
    let later = now + ndn_cert::invites::ENDED_INVITE_RETENTION_SECS + 60;
    assert!(!pairing.lists_hint_at(&made.hint_name, later));
    assert!(!pairing.any_listed_at(later));
    laptop.stop().await;
}

/// L1b: an ended code's signed Gone record is answered only within the same retention its
/// name is listed for, judged at every ask.
#[tokio::test]
async fn an_ended_code_is_answered_only_within_retention() {
    let dir = tempfile::tempdir().unwrap();
    let laptop = laptop(dir.path()).await;
    let made = laptop.make().await;
    laptop.host.invites().withdraw(&made.id).unwrap();
    let pairing = laptop.host.pairing();
    let now = crate::now_secs();
    assert!(pairing.answer_at(&made.hint_name, now).await.is_some());
    let later = now + ndn_cert::invites::ENDED_INVITE_RETENTION_SECS + 60;
    assert!(
        pairing.answer_at(&made.hint_name, later).await.is_none(),
        "past retention, no record is answered"
    );
    laptop.stop().await;
}

/// A code whose stored link hint does not read is refused at the CA with its code and what to
/// do (`ca-store-unreadable`), never answered as a record without its link.
#[tokio::test]
async fn an_unreadable_stored_link_is_refused_at_the_ca() {
    let dir = tempfile::tempdir().unwrap();
    let laptop = laptop(dir.path()).await;
    let t = [7u8; 16];
    laptop
        .host
        .invites()
        .create_pairing(
            "member-x",
            Role::Member,
            crate::now_secs() + 300,
            None,
            "test",
            ndn_cert::InvitePairing {
                hint: crate::hex(&t),
                mode: "token-then-approval".into(),
                link: Some("zz".into()),
            },
        )
        .unwrap();
    laptop.stop().await;
    let restarted = start_laptop(dir.path(), &namespace_cfg(dir.path(), vec![])).await;
    let name = ndn_pair_code::hint_name(&n("/home/bob/CA"), &t);
    let refused = restarted
        .host
        .pairing()
        .record_at(&name, crate::now_secs())
        .expect_err("refused");
    assert_eq!(refused.code, code::CA_STORE_UNREADABLE.code, "{refused:?}");
    assert_eq!(restarted.host.pairing().answer(&name).await, None);
    restarted.stop().await;
}

/// FROM-FILE-NG-14: a member device that holds its encryption keys before it pairs (as ndn-agent's
/// pairing does) holds the namespace's current person key when the join returns, and agrees with
/// it: the grant SUCCESS carried is opened before the certificate is installed (§13.1d, D2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_member_holds_the_current_person_key_when_the_join_returns() {
    pair_holding_keys(false).await;
}

/// Review F5 (R52): the grant SUCCESS carried, signed by an admin key this device's engine
/// suspects, is not applied: the encryption validator judges by the engine's suspect marks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_signed_by_a_suspected_key_is_not_applied() {
    pair_holding_keys(true).await;
}

/// What the running root device does, while this is kept.
struct Duties {
    _enc: crate::root::enc::RootEnc,
    _own: Arc<crate::publish::OwnCertificates>,
    cancel: CancellationToken,
}

/// Run `laptop` as the root device of the PIB `dir`, its encryption duties and own certificates
/// served, until the token is cancelled.
async fn root_duties(laptop: &Laptop, dir: &Path) -> Duties {
    let cancel = CancellationToken::new();
    let tasks = tokio_util::task::TaskTracker::new();
    let store = PibContextStore::new(dir);
    let face_id = laptop.engine.faces().alloc_id();
    let (face, publisher) = crate::publish::prepare(&store, face_id);
    laptop.engine.add_face(face, cancel.child_token());
    let published = publisher.spawn(&laptop.engine, cancel.child_token(), &tasks);
    let pib = FilePib::open(dir, None).unwrap();
    let own: Vec<Bytes> = pib
        .list_keys()
        .unwrap()
        .iter()
        .filter_map(|k| pib.get_issued_cert(k).ok().flatten())
        .collect();
    let keyring = laptop.engine.security().unwrap().keyring().clone();
    let _ = ndn_cert::load_persisted_contexts(dir, &keyring);
    let own = crate::publish::OwnCertificates::spawn(
        &laptop.engine,
        own,
        &[],
        &keyring,
        cancel.child_token(),
        &tasks,
    );
    let enc = laptop.host.run_enc(published);
    enc.started().await;
    Duties {
        _enc: enc,
        _own: own,
        cancel,
    }
}

/// The whole of it: the person removed a device, then pairs another by a code, approving it by the
/// digits. What was sealed to them before the removal opens there, also when the new device is
/// restarted while it waits for the approval, and the root device after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_device_holds_the_earlier_person_keys() {
    let (dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, ns) = person_laptop(dir.path(), 1, false).await;
    let current = || {
        let (ctx, _) = ndn_cert::read_stored_context(dir.path(), &ns)
            .unwrap()
            .unwrap();
        let mut keys = ctx.keys_with_role(ndn_security::KeyRole::PERSON_ENCRYPTION);
        keys.next().unwrap().clone()
    };
    let old = current();
    let cfg = CaHostConfig {
        identity: ns.clone().append("CA"),
        prefix: ns.clone(),
        ..namespace_cfg(dir.path(), vec![])
    };
    // The person removes a device while the laptop is off.
    laptop.stop().await;
    let gone = ns
        .clone()
        .append("member")
        .append("gone")
        .append("KEY")
        .append("1");
    use crate::root::revoke::{plan, revoke};
    let ending = crate::root::end_keys::Ending::none;
    let planned = plan(dir.path(), None, &gone, None, None).unwrap();
    revoke(
        planned,
        &gone,
        ending(),
        dir.path(),
        &NotRunning,
        &NoSecrets,
    )
    .await
    .unwrap();
    assert_ne!(current(), old);

    let laptop = start_laptop(dir.path(), &cfg).await;
    let duties = root_duties(&laptop, dir.path()).await;
    let made = laptop.make().await;
    let keys = || {
        let root = phone_dir.path().join("pib");
        let pib = FilePib::create(&root, None, ndn_security::keeper::KeyStore::File);
        ndn_security::EncKeys::open(Arc::new(pib.unwrap()))
    };
    let before = phone(phone_dir.path()).await;
    before.p.hold_enc_keys(keys(), &before.vault).await.unwrap();
    let shown = pend(&laptop, &before, &made).await;
    before.shutdown.shutdown().await;

    let store = laptop.host.approvals().unwrap().clone();
    crate::approver::decide(
        &laptop.p,
        std::slice::from_ref(&store),
        || Ok(Vec::new()),
        &shown.code,
        Decision::Approve,
        "uid 1000 (bob)",
    )
    .await
    .unwrap();
    let after = phone(phone_dir.path()).await;
    let _ = ndn_cert::load_persisted_contexts(&after.vault.root, after.p.keyring());
    after.p.hold_enc_keys(keys(), &after.vault).await.unwrap();
    let bridge = Bridge::new(after.p.engine(), &laptop.engine);
    bridge.route(ns.clone());
    let waited = crate::approval_wait::wait_for_decision(
        &after.p,
        &after.vault,
        &shown.key,
        Some(std::time::Instant::now() + Duration::from_secs(30)),
        &CancellationToken::new(),
    )
    .await;
    assert!(matches!(waited, crate::approval_wait::Waited::Ended(_)));
    let noted = PibContextStore::new(&after.vault.root).paired(&ns).unwrap();
    let (device, root) = noted.last.expect("SUCCESS says the root device");
    assert!(device.to_string() == shown.key && noted.root == Some(root));

    // Restarted, the root device serves the packet still.
    duties.cancel.cancel();
    laptop.stop().await;
    let laptop = start_laptop(dir.path(), &cfg).await;
    let duties = root_duties(&laptop, dir.path()).await;
    after.p.engine().fib().remove_nexthop(&ns, bridge.face);
    let bridge = Bridge::new(after.p.engine(), &laptop.engine);
    bridge.route(ns.clone());
    crate::enc_device::ensure_current(&after.p).await;
    let held = keys().held().unwrap();
    let holds = |key: &Name| held.iter().any(|(k, _)| k == key);
    assert!(holds(&current()) && holds(&old), "{held:?}");
    after.shutdown.shutdown().await;
    duties.cancel.cancel();
    laptop.stop().await;
}

/// Pair a member holding its encryption keys first; with `suspect`, the phone's engine suspects
/// every admin key of the laptop's PIB (the grant's signer) before it pairs.
async fn pair_holding_keys(suspect: bool) {
    let (user_dir, phone_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, ns) = person_laptop(user_dir.path(), 1, false).await;
    let pib = FilePib::open(user_dir.path(), None).unwrap();
    let duties = root_duties(&laptop, user_dir.path()).await;
    let (ctx, _) = ndn_cert::read_stored_context(user_dir.path(), &ns)
        .unwrap()
        .expect("the namespace is kept");
    let current = ctx
        .keys_with_role(ndn_security::KeyRole::PERSON_ENCRYPTION)
        .next()
        .expect("the namespace lists a person key")
        .clone();

    let made = laptop.make().await;
    // As ndn-agent's first-contact node: its engine validates by the default security profile.
    let phone = phone_with(phone_dir.path(), ndn_security::SecurityProfile::Default).await;
    let keys = || {
        ndn_security::EncKeys::open(Arc::new(
            FilePib::create(
                &phone.vault.root,
                None,
                ndn_security::keeper::KeyStore::File,
            )
            .unwrap(),
        ))
    };
    phone
        .p
        .hold_enc_keys(keys(), &phone.vault)
        .await
        .expect("encryption keys held");
    if suspect {
        let marks = ndn_security::SuspectMarks::open(
            Arc::new(crate::PibSuspectStore::new(&phone.vault.root)),
            vec![ns.clone()],
            ndn_security::SuspectMarks::wall_clock_ms,
        )
        .unwrap();
        let validator = phone.p.engine().validator().expect("a validating engine");
        validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        let admins: Vec<Name> = pib
            .list_keys()
            .unwrap()
            .into_iter()
            .filter(|k| k.components().iter().any(|c| c.value.as_ref() == b"admin"))
            .collect();
        assert!(!admins.is_empty(), "the laptop has an admin key");
        for key in &admins {
            marks.suspect(key, 0, Vec::new()).unwrap();
        }
    }
    let paired = pair_by_code(&laptop, &phone, &made.code).await;
    let Joined::Enrolled { .. } = paired
        .joined
        .unwrap_or_else(|e| panic!("{}: {}", e.code, e.reason))
    else {
        panic!("enrolled")
    };
    let after = keys();
    let held: Vec<Name> = after.held().unwrap().into_iter().map(|(k, _)| k).collect();
    if suspect {
        assert!(
            !held.contains(&current),
            "a grant signed by a suspected key is not applied; it holds {held:?}"
        );
        phone.shutdown.shutdown().await;
        duties.cancel.cancel();
        laptop.stop().await;
        return;
    }
    assert!(
        held.contains(&current),
        "the paired member holds {current} when the join returns; it holds {held:?}"
    );
    let (phone_ctx, _) = ndn_cert::read_stored_context(&phone.vault.root, &ns)
        .unwrap()
        .expect("the phone keeps the context");
    let history = ndn_security::EncHistory::from_contexts(&[phone_ctx]);
    let eph = ndn_security::RecipientKey::from_bytes([7u8; 32]).public();
    after
        .agree(
            ndn_security::AgreeKey::Current,
            &history,
            &eph,
            b"salt",
            b"info",
        )
        .unwrap_or_else(|r| panic!("it agrees with the current key: {}", r.why));
    phone.shutdown.shutdown().await;
    duties.cancel.cancel();
    laptop.stop().await;
}
