//! The person encryption key on root devices and member devices (stage 1d,
//! SHAPES-DATA-CORE §13.1d): the first key at `init`, rotation in every
//! revoking version, grants at pairing, at rotation and by the catch-up
//! pass, the outbox, renewal, escrow kits and recoveries — over `root::init`
//! in tempdir PIBs, a root device running its CA on an engine, and devices
//! on engines of their own joined to it by a face.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::EngineAppExt as _;
use ndn_cert::namespace::device_key_name;
use ndn_cert::report::{ContextRefreshInfo, TrustRefusal, code};
use ndn_cert::roles::Role;
use ndn_cert::{KitFormat, PolicyInput, RequestStore, RootSecret, YubikeyKit, read_stored_context};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::local::InProcFace;
use ndn_namespace::admin::SinkError;
use ndn_namespace::ca_host::{CaHost, CaHostConfig, CaKey, PreparedCa, RoleLifetimes};
use ndn_namespace::publish::{OwnCertificates, PublishedContexts};
use ndn_namespace::root::collections::{KeptOfKey, LostKey};
use ndn_namespace::root::device::{Adoption, DeviceSession, Reach, RecoveryLink};
use ndn_namespace::root::enc::{self, EncRotated, RootEnc};
use ndn_namespace::root::end_keys::Ending;
use ndn_namespace::root::init::{InitNamespace, InitRequest, RootStoreChoice};
use ndn_namespace::root::kit::{KitRequest, KitSpec};
use ndn_namespace::root::recover::{Recertify, RecoverFrom, RecoverRequest};
use ndn_namespace::root::{RootError, RunningDevice, SecretKind, SecretRequest, SecretSource};
use ndn_namespace::{
    Activation, ContextStore, KeyVault, Participant, ParticipantParts, PibContextStore,
};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name};
use ndn_security::{
    Certificate, EncKeys, FilePib, KeyRole, KeyUnavailable, PibError, SecurityManager,
    SignedTrustContext, Signer,
};
use parking_lot::Mutex;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

const NS: &str = "/home/bob";

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

thread_local! {
    /// The namespace of this test's [`init`]: `/home/bob`, or a
    /// self-certifying `/user/<0xA1: …>` known only once made. A test's body
    /// runs on its own thread, which every helper reading it runs on.
    static NAMESPACE: std::cell::RefCell<Option<Name>> = const { std::cell::RefCell::new(None) };
}

fn ns() -> Name {
    NAMESPACE
        .with(|ns| ns.borrow().clone())
        .unwrap_or_else(|| n(NS))
}

/// `rel` under this test's namespace.
fn under(rel: &str) -> Name {
    n(rel)
        .components()
        .iter()
        .fold(ns(), |name, c| name.append_component(c.clone()))
}

/// The kinds of namespace a person makes.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// `/home/bob`.
    Named,
    /// `/user/<0xA1: …>`, as `init` names one by default.
    SelfCertifying,
}

const KINDS: [Kind; 2] = [Kind::Named, Kind::SelfCertifying];

/// Wait, at most 15 s, until `done` holds (durable state another task
/// writes); panics naming `what` otherwise.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ── secrets, the running device ────────────────────────────────────────────

/// Every passphrase is `pw`; kit words are those set.
#[derive(Default)]
struct Secrets {
    words: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl SecretSource for Secrets {
    async fn secret(&self, request: &SecretRequest) -> Result<RootSecret, RootError> {
        match request.kind {
            SecretKind::RootPassphrase | SecretKind::KitPassphrase => {
                Ok(RootSecret::new(b"pw".to_vec()))
            }
            SecretKind::KitWords => self
                .words
                .lock()
                .clone()
                .map(|w| RootSecret::new(w.into_bytes()))
                .ok_or_else(|| RootError::new(code::SECRET_UNAVAILABLE, "no words")),
            _ => Err(RootError::new(
                code::SECRET_UNAVAILABLE,
                "not in these tests",
            )),
        }
    }
}

/// The running device on a PIB: a participant, or nothing running. `hub`:
/// the engine a recovery's first contact links to, routing `prefixes` there
/// (as a daemon's `dial-recovery` does) until the recovery unroutes them.
struct Running {
    pib: PathBuf,
    p: Option<Arc<Participant>>,
    hub: Option<FirstContact>,
}

/// What a recovery's first contact reaches: the Hub's engine, and the
/// prefixes routed toward it.
#[derive(Clone)]
struct FirstContact {
    hub: ForwarderEngine,
    prefixes: Vec<Name>,
}

#[async_trait::async_trait]
impl RunningDevice for Running {
    fn address(&self) -> String {
        "in-process".into()
    }

    async fn collections(
        &self,
        _: &[LostKey],
        _: Option<&Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        Ok(Vec::new())
    }

    fn collections_done(&self, _: bool) {}

    async fn device_certificates(&self, ns: &Name) -> Result<Vec<Certificate>, RootError> {
        let recorded = PibContextStore::new(&self.pib).recorded_device_certs(ns);
        let recorded = recorded.unwrap().into_iter();
        let certs = recorded.filter_map(|wire| Data::decode(wire).ok());
        Ok(certs.filter_map(|d| Certificate::decode(&d).ok()).collect())
    }

    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(match &self.p {
            Some(p) => Reach::Running(Box::new(Session {
                pib: self.pib.clone(),
                p: Arc::clone(p),
                hub: self.hub.clone(),
            })),
            None => Reach::NotRunning {
                error: "nothing listens".into(),
            },
        })
    }
}

struct Session {
    pib: PathBuf,
    p: Arc<Participant>,
    hub: Option<FirstContact>,
}

fn refused(refusal: TrustRefusal) -> RootError {
    let mut e = RootError::new(code::DEVICE_FAILED, refusal.reason.clone());
    e.refusal = refusal;
    e
}

#[async_trait::async_trait]
impl DeviceSession for Session {
    async fn pib(&self) -> Result<PathBuf, RootError> {
        Ok(self.pib.clone())
    }

    async fn take(&self, data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>> {
        ndn_namespace::keep::apply_update(&self.p, data.raw().clone())
            .await
            .map_err(SinkError::Refused)
    }

    async fn refresh(&self, namespace: &Name) -> Result<Option<ContextRefreshInfo>, RootError> {
        if self.p.keyring().version_of(namespace).is_none() {
            return Ok(None);
        }
        let mut results =
            ndn_namespace::refresh::refresh_contexts(&self.p, Some(namespace.clone()))
                .await
                .map_err(refused)?;
        Ok(results.pop())
    }

    async fn adopt(&self, adoption: &Adoption<'_>) -> Result<u64, RootError> {
        let link = ndn_cert::AnchorLink::from_envelope(&adoption.link())
            .map_err(|e| RootError::new(code::LINK_INVALID, "no link").with("error", e))?;
        let adopted = match adoption.introduced() {
            Some(lineage) => ndn_namespace::keep::adopt_introduced(&self.p, &link, &lineage).await,
            None => ndn_namespace::keep::adopt_link(&self.p, &link).await,
        };
        adopted.map(|info| info.version).map_err(refused)
    }

    async fn forget(&self, namespace: &Name) -> Result<(), RootError> {
        ndn_namespace::keep::forget(&self.p, namespace, &[])
            .await
            .map(drop)
            .map_err(refused)
    }

    async fn route(
        &self,
        _namespace: &Name,
        endpoints: &[std::net::SocketAddr],
    ) -> Result<Vec<RecoveryLink>, RootError> {
        if let Some(contact) = &self.hub {
            let face = join(self.p.engine(), &contact.prefixes, &contact.hub, &[]);
            return Ok(vec![RecoveryLink(face.0.to_string())]);
        }
        Ok(endpoints
            .iter()
            .map(|e| RecoveryLink(e.to_string()))
            .collect())
    }

    async fn unroute(&self, _namespace: &Name, links: &[RecoveryLink]) {
        let Some(contact) = &self.hub else {
            return;
        };
        let fib = self.p.engine().fib();
        for RecoveryLink(face) in links {
            let face = ndn_transport::FaceId(face.parse().unwrap());
            for prefix in &contact.prefixes {
                fib.remove_nexthop(prefix, face);
            }
        }
    }
}

// ── a device's keys ────────────────────────────────────────────────────────

/// A device's keys in the PIB at `root`, as a host keeps them;
/// `on_store` runs when an enrolment stores the device's certificate (from
/// then on a host's status lists the membership, and its links learn the
/// certificate and remake the enrollment link once it is activated).
struct TestVault {
    root: PathBuf,
    on_store: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
        if let Some(hook) = self.on_store.lock().unwrap().take() {
            hook();
        }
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

// ── nodes ──────────────────────────────────────────────────────────────────

/// An engine with a security manager (content store off: every fetch
/// reaches its producer).
async fn engine() -> (ForwarderEngine, ShutdownHandle, Arc<SecurityManager>) {
    let mgr = Arc::new(SecurityManager::new());
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(ndn_security::SecurityProfile::Disabled)
        .security(Arc::clone(&mgr))
        .build()
        .await
        .expect("engine builds");
    engine.cs().set_admit(false);
    engine.cs().set_serve(false);
    (engine, shutdown, mgr)
}

/// A participant on `engine` keeping contexts at `pib`: every stored
/// version held, published (contexts and encryption packets) and its own
/// certificates `own` served.
fn participant(
    engine: &ForwarderEngine,
    mgr: &SecurityManager,
    pib: &Path,
    own: Vec<Bytes>,
    cas: Vec<Arc<ndn_cert::CaState>>,
    cancel: &CancellationToken,
    tasks: &TaskTracker,
) -> (Arc<Participant>, PublishedContexts) {
    let store = PibContextStore::new(pib);
    let keyring = Arc::clone(mgr.keyring());
    // As a device starts: a self-certifying namespace from its genesis.
    let _ = ndn_cert::load_persisted_contexts(pib, &keyring);
    let face_id = engine.faces().alloc_id();
    let (face, publisher) = ndn_namespace::publish::prepare(&store, face_id);
    engine.add_face(face, cancel.child_token());
    let published = publisher.spawn(engine, cancel.child_token(), tasks);
    let own_certs = OwnCertificates::spawn(engine, own, &[], &keyring, cancel.child_token(), tasks);
    let p = Arc::new(Participant::new(ParticipantParts {
        engine: engine.clone(),
        keyring,
        store: Arc::new(store),
        publisher: Some(published.clone()),
        own_certs: Some(own_certs),
        sync: None,
        cas,
        words: Default::default(),
    }));
    (p, published)
}

/// Join `a` and `b` by one face each; `a` routes `to_b` toward `b`, `b`
/// routes `to_a` toward `a`. `a`'s face.
fn join(
    a: &ForwarderEngine,
    to_b: &[Name],
    b: &ForwarderEngine,
    to_a: &[Name],
) -> ndn_transport::FaceId {
    let cancel = CancellationToken::new();
    let a_id = a.faces().alloc_id();
    let (a_face, a_handle) = InProcFace::new(a_id, 256);
    a.add_face(a_face, cancel.clone());
    let b_id = b.faces().alloc_id();
    let (b_face, b_handle) = InProcFace::new(b_id, 256);
    b.add_face(b_face, cancel.clone());
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(pkt) = a_handle.recv() => { let _ = b_handle.send(pkt).await; }
                Some(pkt) = b_handle.recv() => { let _ = a_handle.send(pkt).await; }
                else => return,
            }
        }
    });
    for name in to_b {
        a.fib().add_nexthop(name, a_id, 0);
    }
    for name in to_a {
        b.fib().add_nexthop(name, b_id, 0);
    }
    a_id
}

/// Remove `engine`'s upstream routes of the namespace (the link to a
/// device that is gone), keeping the route toward its own publisher, which
/// answers the issuer certificates it keeps behind every upstream path.
fn drop_upstream(engine: &ForwarderEngine) {
    let fib = engine.fib();
    for hop in fib
        .get(&ns())
        .map(|e| e.nexthops.clone())
        .unwrap_or_default()
    {
        if hop.cost < ndn_namespace::publish::HELD_ROUTE_COST {
            fib.remove_nexthop(&ns(), hop.face_id);
        }
    }
}

/// Join the device engine `device` (its identity `identity`) to the root
/// device's restarted engine `root`, in place of the link to the stopped
/// one.
fn rejoin(device: &ForwarderEngine, root: &ForwarderEngine, identity: &Name) {
    drop_upstream(device);
    join(device, &[ns()], root, std::slice::from_ref(identity));
}

/// Bob's root device: the PIB `root::init` made, running its CA, its
/// participant and its encryption duties on one engine.
struct Root {
    pib: PathBuf,
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
    host: CaHost,
    p: Arc<Participant>,
    enc: RootEnc,
    cancel: CancellationToken,
}

/// Make `/home/bob` in `pib` (members and admins by invite alone).
async fn init(pib: &Path) -> ndn_namespace::root::init::Initialized {
    init_as(pib, Kind::Named).await
}

/// Make a namespace of `kind` in `pib` (members and admins by invite
/// alone); it is this test's [`ns`] from now on.
async fn init_as(pib: &Path, kind: Kind) -> ndn_namespace::root::init::Initialized {
    init_with(pib, kind, RootStoreChoice::File).await
}

/// [`init_as`], its root kept in `root`.
async fn init_with(
    pib: &Path,
    kind: Kind,
    root: RootStoreChoice,
) -> ndn_namespace::root::init::Initialized {
    let namespace = match kind {
        Kind::Named => InitNamespace::Named(n(NS)),
        Kind::SelfCertifying => InitNamespace::self_certifying(None).expect("a root key"),
    };
    let made = ndn_namespace::root::init::init(
        InitRequest {
            pib_dir: pib.to_path_buf(),
            namespace,
            device: "desk".into(),
            force: false,
            stated: PolicyInput {
                approval_roles: Some(Vec::new()),
                ..Default::default()
            },
            root,
            keeper: None,
            key_store: Some(ndn_security::keeper::KeyStore::File),
        },
        &Secrets::default(),
    )
    .await
    .expect("init");
    let made_ns = made.persisted.init.context.namespace().clone();
    NAMESPACE.with(|ns| *ns.borrow_mut() = Some(made_ns));
    made
}

fn ca_cfg(pib: &Path) -> CaHostConfig {
    CaHostConfig {
        identity: under("/CA"),
        prefix: ns(),
        key: CaKey::Pib {
            pib_root: pib.to_path_buf(),
        },
        lifetimes: RoleLifetimes::uniform(Duration::from_secs(90 * 86_400)),
        renewable: vec![Role::Admin, Role::Member, Role::Node],
        approval: PolicyInput::default(),
        approval_request_ttl: Duration::from_secs(7 * 86_400),
        challenges: Vec::new(),
        require_attestation: None,
        emit_attestations: false,
        pairing: Default::default(),
        info: "bob".into(),
    }
}

/// Every certificate the root PIB keeps (its device, the CA, the root).
fn pib_certs(pib: &Path) -> Vec<Bytes> {
    let pib = FilePib::open(pib, None).unwrap();
    pib.list_keys()
        .unwrap()
        .iter()
        .filter_map(|k| pib.get_cert(k).ok())
        .filter_map(|c| c.data_wire())
        .collect()
}

impl Root {
    /// Start the root device on the PIB at `pib` (a restart is another
    /// call): its encryption duties' start pass has run when this returns.
    async fn start(pib: &Path) -> Root {
        let (engine, shutdown, mgr) = engine().await;
        let cancel = CancellationToken::new();
        let tasks = TaskTracker::new();
        let prepared =
            PreparedCa::prepare(ca_cfg(pib), Arc::new(PibContextStore::new(pib)), None, None)
                .await
                .expect("CA prepares");
        let host = prepared.start(&engine, cancel.clone()).expect("CA starts");
        let (p, published) = participant(
            &engine,
            &mgr,
            pib,
            pib_certs(pib),
            vec![Arc::clone(host.state())],
            &cancel,
            &tasks,
        );
        let enc = host.run_enc(published);
        enc.started().await;
        Root {
            pib: pib.to_path_buf(),
            engine,
            shutdown,
            host,
            p,
            enc,
            cancel,
        }
    }

    fn running(&self) -> Running {
        Running {
            pib: self.pib.clone(),
            p: Some(Arc::clone(&self.p)),
            hub: None,
        }
    }

    fn held(&self) -> SignedTrustContext {
        read_stored_context(&self.pib, &ns()).unwrap().unwrap().0
    }

    fn invite(&self, role: &str) -> String {
        let request = ndn_cert::InviteRequest {
            role: role.into(),
            ..Default::default()
        };
        self.host
            .invites()
            .create(&request, "test")
            .expect("invite")
            .link
    }

    async fn stop(self) {
        self.host.stop().await;
        self.cancel.cancel();
        self.shutdown.shutdown().await;
    }
}

/// The current person key a context lists.
fn current(ctx: &SignedTrustContext) -> Name {
    ctx.keys_with_role(KeyRole::PERSON_ENCRYPTION)
        .next()
        .expect("a code-3 entry")
        .clone()
}

/// A device of Bob's: its own engine and PIB, joined to the root's engine.
struct Device {
    _dir: TempDir,
    p: Arc<Participant>,
    vault: TestVault,
    keys: EncKeys,
    identity: Name,
    _shutdown: ShutdownHandle,
}

impl Device {
    /// A device that will be `identity`, joined to `root`; with
    /// `encryption`, it holds its `EncKeys` before it enrolls (a 1d host).
    async fn new(root: &ForwarderEngine, identity: &str, encryption: bool) -> Device {
        let dir = tempfile::tempdir().unwrap();
        let pib = dir.path().join("pib");
        let (engine, shutdown, mgr) = engine().await;
        join(&engine, &[ns()], root, &[n(identity)]);
        let (p, _) = participant(
            &engine,
            &mgr,
            &pib,
            Vec::new(),
            Vec::new(),
            &CancellationToken::new(),
            &TaskTracker::new(),
        );
        let vault = TestVault {
            root: pib.clone(),
            on_store: Default::default(),
        };
        let keys = EncKeys::open(Arc::new(
            FilePib::create(&pib, None, ndn_security::keeper::KeyStore::File).unwrap(),
        ));
        let device = Device {
            _dir: dir,
            p,
            vault,
            keys,
            identity: n(identity),
            _shutdown: shutdown,
        };
        if encryption {
            device.hold().await;
        }
        device
    }

    /// The host hands the device its `EncKeys` (a start on 1d).
    async fn hold(&self) {
        let keys = EncKeys::open(Arc::new(
            FilePib::create(&self.vault.root, None, ndn_security::keeper::KeyStore::File).unwrap(),
        ));
        self.p
            .hold_enc_keys(keys, &self.vault)
            .await
            .expect("encryption keys held");
    }

    /// Enroll with `link`; the outcome (an admin's request waits for an
    /// approval: [`enroll_admin`](Self::enroll_admin)).
    async fn enroll(&self, link: String) -> ndn_cert::report::EnrollOutcome {
        self.enroll_with(link, false).await
    }

    /// [`enroll`](Self::enroll); with `force`, though it holds a certificate.
    async fn enroll_with(&self, link: String, force: bool) -> ndn_cert::report::EnrollOutcome {
        ndn_namespace::enroll::enroll(
            &self.p,
            &self.vault,
            ndn_cert::report::EnrollRequest {
                link_uri: link,
                identity: self.identity.clone(),
                force,
            },
        )
        .await
        .expect("enrolled")
    }

    /// Enroll as an admin of `root`: invited, the request approved by the
    /// root's local operator, the device waiting for the decision.
    async fn enroll_admin(&self, root: &Root) {
        let ndn_cert::report::EnrollOutcome::Pending(pending) =
            self.enroll(root.invite("admin")).await
        else {
            return;
        };
        self.approved(root, pending).await;
    }

    /// The root's local operator approves the request the device waits with.
    async fn approved(&self, root: &Root, pending: ndn_cert::report::PendingEnrollInfo) {
        root.host
            .approvals()
            .expect("admins by approval")
            .decide_locally(&pending.code, ndn_cert::Decision::Approve, "test")
            .expect("approved");
        let waited = ndn_namespace::approval_wait::wait_for_decision(
            &self.p,
            &self.vault,
            &pending.key,
            Some(std::time::Instant::now() + Duration::from_secs(15)),
            &CancellationToken::new(),
        )
        .await;
        assert!(
            matches!(waited, ndn_namespace::approval_wait::Waited::Ended(_)),
            "the admin's request ended"
        );
    }

    fn holds(&self, key: &Name) -> bool {
        self.keys.held().unwrap().iter().any(|(k, _)| k == key)
    }

    /// This device's delivery key, if it made one.
    fn delivery(&self) -> Option<Name> {
        let under = self.identity.clone().append_component(enc_component());
        self.keys
            .held()
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .find(|k| k.has_prefix(&under))
    }

    async fn refresh(&self) {
        ndn_namespace::refresh::refresh_contexts(&self.p, Some(ns()))
            .await
            .expect("refreshed");
    }

    async fn fetch(&self, name: Name, prefix: bool) -> Option<Data> {
        let cancel = CancellationToken::new();
        let _face = cancel.clone().drop_guard();
        let mut consumer = self.p.engine().app_consumer(cancel);
        let mut interest = InterestBuilder::new(name).must_be_fresh();
        if prefix {
            interest = interest.can_be_prefix();
        }
        consumer.fetch_with(interest).await.ok()
    }
}

fn enc_component() -> ndn_packet::NameComponent {
    ndn_packet::NameComponent::keyword(Bytes::from_static(b"enc"))
}

fn kid(key: &Name) -> ndn_packet::NameComponent {
    key.components().last().unwrap().clone()
}

/// `<ns>/32=enc/32=grant/<kid>`.
fn grants_of(key: &Name) -> Name {
    ns().append_component(enc_component())
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"grant",
        )))
        .append_component(kid(key))
}

/// The grants of `key` the newest set `device` fetches names.
async fn grants(device: &Device, key: &Name) -> Vec<Data> {
    let set_prefix = grants_of(key).append_component(ndn_packet::NameComponent::keyword(
        Bytes::from_static(b"set"),
    ));
    let set = device.fetch(set_prefix, true).await.expect("a grant set");
    let content = set.content().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for r in content.chunks(16) {
        let name = grants_of(key).append_component(ndn_packet::NameComponent::generic(
            Bytes::copy_from_slice(r),
        ));
        out.push(device.fetch(name, false).await.expect("each grant listed"));
    }
    out
}

/// Whether any of `grants` opens with `device`'s delivery key.
fn opens_any(device: &Device, grants: &[Data], cert: &ndn_security::PersonEncKey) -> bool {
    let Some(via) = device.delivery() else {
        return false;
    };
    grants
        .iter()
        .any(|g| device.keys.apply_grant(g, cert, &via).is_ok())
}

/// The person key `key`'s certificate, fetched and resolved under `ctx`.
async fn resolved(
    device: &Device,
    ctx: &SignedTrustContext,
    key: &Name,
) -> ndn_security::PersonEncKey {
    let cert = device.fetch(key.clone(), true).await.expect("certificate");
    let cancel = CancellationToken::new();
    let _faces = cancel.clone().drop_guard();
    let engine = device.p.engine();
    let cache = engine.security().unwrap().cert_cache_arc();
    let fetcher = ndn_app::engine_cert_fetcher(engine, Arc::clone(&cache), cancel.clone());
    let validator = ndn_security::Validator::with_keyring(
        Arc::clone(device.p.keyring()),
        cache,
        Some(fetcher),
        8,
    );
    ndn_security::resolve(ctx, &cert, &validator, now_ms())
        .await
        .expect("resolves")
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn revoke(
    root: &Root,
    device: &Name,
    running: &Running,
) -> ndn_namespace::root::revoke::Revoked {
    let plan =
        ndn_namespace::root::revoke::plan(&root.pib, None, device, None, None).expect("plan");
    ndn_namespace::root::revoke::revoke(
        plan,
        device,
        Ending::none(),
        &root.pib,
        running,
        &Secrets::default(),
    )
    .await
    .expect("revoked")
}

// ── tests ──────────────────────────────────────────────────────────────────

/// p2, e5: a member joiner holds the current key from its SUCCESS grant, its
/// secret's public key is the certificate's, and the published grant set
/// lists it; a guest joiner that sends a delivery key anyway gets no grant
/// and no directory entry.
#[tokio::test(flavor = "multi_thread")]
async fn p2_e5_a_member_holds_the_key_from_its_pairing_grant() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());

    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    assert!(phone.holds(&key), "the member holds {key} from SUCCESS");
    let cert = resolved(&phone, &root.held(), &key).await;
    let listed = grants(&phone, &key).await;
    assert!(
        opens_any(&phone, &listed, &cert),
        "the published set lists its grant"
    );

    let tv = Device::new(&root.engine, "/home/bob/guest/tv", true).await;
    tv.enroll(root.invite("guest")).await;
    assert!(!tv.holds(&key));
    assert!(tv.delivery().is_none(), "a guest makes no delivery key");
    let directory = enc::directory(&root.pib).unwrap();
    assert!(
        directory
            .iter()
            .all(|(device, _)| !device.has_prefix(&n("/home/bob/guest"))),
        "{directory:?}"
    );
    assert!(
        directory
            .iter()
            .any(|(device, _)| device.has_prefix(&phone.identity))
    );
    root.stop().await;
}

/// The way to the CA is there only 1 s after a device starts to enroll, which has the trust
/// context still to fetch, and is gone again for 2 s (its Hub makes a link again), and
/// the CA's answer that spends the invite is lost too: the device asks again and is enrolled, by
/// the one invite and with one certificate.
#[tokio::test]
async fn an_enrollment_outlasts_a_way_that_is_gone_for_a_moment() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", false).await;
    drop_upstream(phone.p.engine());

    let up = |engine: &ForwarderEngine| {
        let id = engine.faces().alloc_id();
        let (face, handle) = InProcFace::new(id, 256);
        engine.add_face(face, CancellationToken::new());
        (id, handle)
    };
    let (way, near) = up(phone.p.engine());
    let (_, far) = up(&root.engine);
    let device = phone.p.engine().clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        device.fib().add_nexthop(&ns(), way, 0);
    });
    let device = phone.p.engine().clone();
    let lost = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lost);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(pkt) = near.recv() => { let _ = far.send(pkt).await; }
                Some(pkt) = far.recv() => {
                    let answered = Data::decode(pkt.clone()).map(|d| d.name.to_string());
                    let answered = answered.unwrap_or_default();
                    let first = |step: &str| {
                        answered.contains(step) && !seen.lock().contains(&step.to_owned())
                    };
                    if first("/CA/NEW") {
                        seen.lock().push("/CA/NEW".into());
                        device.fib().remove_nexthop(&ns(), way);
                        let device = device.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            device.fib().add_nexthop(&ns(), way, 0);
                        });
                    } else if first("/CA/CHALLENGE") {
                        seen.lock().push("/CA/CHALLENGE".into());
                        continue;
                    }
                    let _ = near.send(pkt).await;
                }
                else => return,
            }
        }
    });

    let outcome = phone.enroll(root.invite("member")).await;
    assert!(
        matches!(outcome, ndn_cert::report::EnrollOutcome::Enrolled(_)),
        "{outcome:?}"
    );
    assert_eq!(*lost.lock(), ["/CA/NEW", "/CA/CHALLENGE"]);
    root.stop().await;
}

/// Whoever hears that a device enrolled on an admin's approval reads its requests, and no event
/// follows: the request says issued by then. Read at the event itself, while the device, which
/// holds another certificate here, still checks the trust context over the network.
#[tokio::test]
async fn an_approved_request_says_issued_when_the_enrollment_is_told() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let mut tab = Device::new(&root.engine, "/home/bob/member/tab", false).await;
    tab.enroll(root.invite("member")).await;
    tab.identity = n("/home/bob/admin/tab");
    join(
        &tab.p.engine().clone(),
        &[],
        &root.engine,
        &[tab.identity.clone()],
    );

    let mut events = tab.p.events();
    let store = tab.vault.request_store().unwrap();
    let heard = tokio::spawn(async move {
        loop {
            use ndn_cert::report::{MembershipChange, TrustEvent};
            if let TrustEvent::MembershipChanged(m) = events.recv().await.unwrap()
                && m.change == MembershipChange::Enrolled
            {
                return (m.request, store.list().unwrap().pop().unwrap());
            }
        }
    });
    let ndn_cert::report::EnrollOutcome::Pending(pending) =
        tab.enroll_with(root.invite("admin"), true).await
    else {
        panic!("an admin waits for an approval");
    };
    tab.approved(&root, pending).await;
    let (told, request) = tokio::time::timeout(Duration::from_secs(5), heard)
        .await
        .expect("the enrollment is told")
        .unwrap();
    assert_eq!(told.as_ref(), Some(&request.request_id));
    assert!(
        matches!(request.state, ndn_cert::OutgoingState::Issued { .. }),
        "{:?}",
        request.state
    );
    root.stop().await;
}

/// e5 over an enrollment link: the path the device enrolls over carries
/// only its enrollment (`<ns>/CA`, `<ns>/32=trust-context`), so nothing
/// else of the namespace
/// answers when its certificate is installed; once the full path is up
/// (a route to `<ns>`), the device opens the grant SUCCESS carried by
/// itself, with no refresh asked.
#[tokio::test(flavor = "multi_thread")]
async fn e5_a_member_paired_over_an_enrollment_link_opens_its_grant_once_linked() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());

    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    drop_upstream(phone.p.engine());
    let enrollment = [
        n("/home/bob/CA"),
        ns().append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"trust-context",
        ))),
    ];
    join(
        phone.p.engine(),
        &enrollment,
        &root.engine,
        std::slice::from_ref(&phone.identity),
    );
    phone.enroll(root.invite("member")).await;
    assert!(!phone.holds(&key), "nothing but the CA answers yet");
    join(phone.p.engine(), &[ns()], &root.engine, &[]);
    until("the member opens its grant once linked", || {
        phone.holds(&key)
    })
    .await;
    root.stop().await;
}

/// e5 by the moment the device's certificate is stored: the grant SUCCESS
/// carried opens first, while the enrollment path stands, so a host that
/// lists the membership (or remakes its links, or tells its request issued)
/// finds the member holding the key.
#[tokio::test(flavor = "multi_thread")]
async fn e5_the_pairing_grant_opens_before_the_certificate_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());

    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    let held_then = Arc::new(std::sync::Mutex::new(None));
    let (pib, seen, wanted) = (
        phone.vault.root.clone(),
        Arc::clone(&held_then),
        key.clone(),
    );
    *phone.vault.on_store.lock().unwrap() = Some(Box::new(move || {
        let keys = EncKeys::open(Arc::new(
            FilePib::create(&pib, None, ndn_security::keeper::KeyStore::File).unwrap(),
        ));
        let held = keys.held().unwrap().iter().any(|(k, _)| *k == wanted);
        *seen.lock().unwrap() = Some(held);
    }));
    phone.enroll(root.invite("member")).await;
    assert_eq!(
        *held_then.lock().unwrap(),
        Some(true),
        "the member holds {key} from SUCCESS when its certificate is stored"
    );
    root.stop().await;
}

/// A node joined to `engine` that never answers an Interest `engine` routes
/// to it under `prefix` (cost 0); when it heard each.
fn silent(engine: &ForwarderEngine, prefix: &Name) -> Arc<std::sync::Mutex<Vec<Instant>>> {
    let id = engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(id, 64);
    engine.add_face(face, CancellationToken::new());
    engine.fib().add_nexthop(prefix, id, 0);
    let heard = Arc::new(std::sync::Mutex::new(Vec::new()));
    let at = Arc::clone(&heard);
    tokio::spawn(async move {
        while handle.recv().await.is_some() {
            at.lock().unwrap().push(Instant::now());
        }
    });
    heard
}

/// Review D2: the enrolment stores its certificate once the grant SUCCESS
/// carried opens (one certificate fetch), never after the whole follow of
/// the namespace's encryption packets: an upstream that stays silent for
/// the grant sets delays nothing before the certificate is durable.
#[tokio::test(flavor = "multi_thread")]
async fn d2_the_certificate_is_stored_without_waiting_for_the_full_follow() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());

    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    let heard = silent(phone.p.engine(), &grants_of(&key));
    let stored = Arc::new(std::sync::Mutex::new(None));
    let (pib, seen, wanted) = (phone.vault.root.clone(), Arc::clone(&stored), key.clone());
    *phone.vault.on_store.lock().unwrap() = Some(Box::new(move || {
        let keys = EncKeys::open(Arc::new(
            FilePib::create(&pib, None, ndn_security::keeper::KeyStore::File).unwrap(),
        ));
        let held = keys.held().unwrap().iter().any(|(k, _)| *k == wanted);
        *seen.lock().unwrap() = Some((Instant::now(), held));
    }));
    phone.enroll(root.invite("member")).await;
    let (at, held) = stored.lock().unwrap().expect("the certificate is stored");
    assert!(
        held,
        "the member holds {key} from SUCCESS when it is stored"
    );
    // The first question comes from the adoption's follow, the second from the enrolment's own.
    // A wait for that one lasts the 2 s it is asked for, however busy the host is.
    let own = heard.lock().unwrap().get(1).copied();
    assert!(
        own.is_none_or(|t| at < t + Duration::from_millis(1500)),
        "stored {:?} after the enrolment's follow asked the silent upstream: it waited for it",
        own.map(|t| at - t)
    );
    root.stop().await;
}

/// e2, p3, p4: revoking a member rotates the key in the same version, the
/// old one revoked; the grants go to the root device and the admin only;
/// the admin adopts N+1, fetches the set and opens its grant, holding old
/// and new; the revoked member's delivery secret opens none of them and it
/// still holds the old key.
#[tokio::test(flavor = "multi_thread")]
async fn e2_p3_p4_a_revoke_rotates_and_grants_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let old = current(&root.held());
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let tv = Device::new(&root.engine, "/home/bob/guest/tv", true).await;
    tv.enroll(root.invite("guest")).await;
    assert!(laptop.holds(&old) && phone.holds(&old));

    let revoked = revoke(&root, &phone.identity, &root.running()).await;
    let rotated: EncRotated = revoked.enc.clone().expect("the version rotates");
    assert_eq!(
        rotated.grants, 2,
        "the root device and the admin: {rotated:?}"
    );
    assert_eq!(rotated.retired.as_ref(), Some(&old));
    assert!(rotated.revoked);
    let held = root.held();
    let new = current(&held);
    assert_eq!(new, rotated.key);
    assert_ne!(new, old);
    assert!(
        held.is_revoked(&old),
        "the old key is revoked without a cut"
    );

    laptop.refresh().await;
    until("the admin opens its grant of the new key", || {
        laptop.holds(&new)
    })
    .await;
    assert!(laptop.holds(&old), "the old key stays held");

    let cert = resolved(&laptop, &held, &new).await;
    let after = grants(&laptop, &new).await;
    assert_eq!(after.len(), 2);
    assert!(
        !opens_any(&phone, &after, &cert),
        "the revoked member opens none"
    );
    assert!(phone.holds(&old) && !phone.holds(&new));
    root.stop().await;
}

/// The root's directory entry of `device` replaced by its delivery-key
/// Data signed again by `device`'s real device key, its KeyLocator naming
/// `locator`: what a joiner whose software was hostile at enrolment could
/// have had kept.
async fn forge_directory_entry(root_pib: &Path, device: &Device, locator: &Name) {
    let dir = root_pib.join("enc").join("delivery");
    let (path, data) = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find_map(|path| {
            let data = Data::decode(Bytes::from(std::fs::read(&path).ok()?)).ok()?;
            data.name
                .has_prefix(&device.identity)
                .then_some((path, data))
        })
        .expect("the device's directory entry");
    let key = device
        .vault
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&device.identity))
        .unwrap();
    let signer = device.vault.signer(&key).unwrap();
    let forged =
        ndn_packet::encode::DataBuilder::new((*data.name).clone(), data.content().unwrap())
            .sign_fallible(signer.sig_type(), Some(locator), |region| {
                let (s, region) = (Arc::clone(&signer), region.to_vec());
                async move { s.sign(&region).await }
            })
            .await
            .unwrap();
    std::fs::write(&path, &forged).unwrap();
}

/// Review H1: a member whose directory entry carries a KeyLocator naming
/// another device is still known as itself: once revoked it is no target,
/// and its delivery secret opens none of the next key's grants; the
/// catch-up pass replaces a bad entry of a device it serves.
#[tokio::test(flavor = "multi_thread")]
async fn h1_a_foreign_key_locator_never_keeps_a_revoked_member_a_target() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let tv = Device::new(&root.engine, "/home/bob/member/tv", true).await;
    tv.enroll(root.invite("member")).await;
    let key_of = |device: &Device| {
        device
            .vault
            .keys()
            .unwrap()
            .into_iter()
            .find(|k| k.has_prefix(&device.identity))
            .unwrap()
    };
    // The phone's entry names the admin's key.
    forge_directory_entry(&root.pib, &phone, &key_of(&laptop)).await;

    let revoked = revoke(&root, &phone.identity, &root.running()).await;
    let rotated = revoked.enc.expect("the version rotates");
    assert_eq!(
        rotated.grants, 3,
        "the root device, the admin and the tv: {rotated:?}"
    );
    let held = root.held();
    let new = current(&held);
    laptop.refresh().await;
    until("the admin opens its grant of the new key", || {
        laptop.holds(&new)
    })
    .await;
    let cert = resolved(&laptop, &held, &new).await;
    let after = grants(&laptop, &new).await;
    assert!(
        !opens_any(&phone, &after, &cert),
        "the revoked member opens none"
    );

    // The catch-up pass fetches the tv's own entry in place of a bad one.
    let ghost = n("/home/bob/member/ghost/KEY/x");
    forge_directory_entry(&root.pib, &tv, &ghost).await;
    root.enc.pass().await;
    let directory = enc::directory(&root.pib).unwrap();
    assert!(
        directory.iter().any(|(device, _)| *device == key_of(&tv)),
        "{directory:?}"
    );
    assert!(
        directory.iter().all(|(device, _)| *device != ghost),
        "{directory:?}"
    );
    root.stop().await;
}

/// `data` signed by a fresh Ed25519 key that `/home/bob` never certified,
/// its KeyLocator naming an admin key: what any node answering an Interest
/// can make.
async fn forged(name: Name, content: &[u8]) -> Bytes {
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let locator = n("/home/bob/admin/evil/KEY/x");
    let signer: Arc<dyn Signer> = Arc::new(pib.generate_ed25519(&locator).unwrap());
    ndn_packet::encode::DataBuilder::new(name, content)
        .sign_fallible(signer.sig_type(), Some(&locator), |region| {
            let (s, region) = (Arc::clone(&signer), region.to_vec());
            async move { s.sign(&region).await }
        })
        .await
        .unwrap()
}

/// A node joined to `engine` that answers every Interest `engine` routes to
/// it under `prefix` with `wire`.
fn mallory(engine: &ForwarderEngine, prefix: &Name, wire: Bytes) {
    let id = engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(id, 64);
    engine.add_face(face, CancellationToken::new());
    engine.fib().add_nexthop(prefix, id, 0);
    tokio::spawn(async move {
        while handle.recv().await.is_some() {
            let _ = handle.send(wire.clone()).await;
        }
    });
}

fn version_of(data: &Data) -> u64 {
    data.name.components().last().unwrap().as_version().unwrap()
}

/// Review M1: a grant set at the highest version, signed by no admin key,
/// that a node answers a member with is neither kept nor served by the
/// member; the genuine set still delivers the key.
#[tokio::test(flavor = "multi_thread")]
async fn m1_a_forged_grant_set_is_neither_kept_nor_served() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let tv = Device::new(&root.engine, "/home/bob/member/tv", true).await;
    tv.enroll(root.invite("member")).await;
    revoke(&root, &tv.identity, &root.running()).await;
    let new = current(&root.held());
    let set_prefix = grants_of(&new).append_component(ndn_packet::NameComponent::keyword(
        Bytes::from_static(b"set"),
    ));
    let fake = forged(set_prefix.clone().append_version(u64::MAX), &[7u8; 16]).await;
    let fake_name = (*Data::decode(fake.clone()).unwrap().name).clone();
    mallory(phone.p.engine(), &set_prefix, fake);
    phone.refresh().await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    let kept: Vec<Name> = PibContextStore::new(&phone.vault.root)
        .stored_enc_packets(&ns())
        .unwrap()
        .into_iter()
        .map(|w| (*Data::decode(w).unwrap().name).clone())
        .collect();
    assert!(
        !kept.contains(&fake_name),
        "the forged set is kept: {kept:?}"
    );

    phone.p.engine().fib().remove_prefix(&set_prefix);
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    assert!(phone.holds(&new), "the genuine set delivers the key");
    let served = phone.fetch(set_prefix, true).await.expect("a set served");
    assert_ne!(version_of(&served), u64::MAX, "the forged set is served");
    root.stop().await;
}

/// The root device's admin key and a newer certificate of it, issued by
/// the CA in the root PIB at `pib` and kept there (a renewal); its name.
async fn renew_admin(pib: &Path) -> Name {
    let admin_key = n("/home/bob/admin/desk/KEY/device");
    let ca_key = n("/home/bob/CA/KEY/ca");
    let pib = FilePib::open(pib, None).unwrap();
    let mgr = SecurityManager::new();
    mgr.register_signer(ca_key.clone(), pib.get_signer(&ca_key).unwrap());
    let old = pib.get_cert(&admin_key).unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let cert = mgr
        .certify_as(
            &admin_key,
            old.public_key.clone(),
            &ca_key,
            90 * 86_400_000,
            ndn_security::cert_name::NDNCERT_ISSUER,
            None,
        )
        .await
        .unwrap();
    pib.store_cert(&admin_key, &cert).unwrap();
    (*cert.name).clone()
}

/// Review N1: an adopter never answers for the issuers it keeps. After
/// the root's admin certificate is renewed, the adopter's Interest for the
/// admin key gets the renewed one; it keeps that one in place of the old
/// copy, and grants signed after the renewal still open there.
#[tokio::test(flavor = "multi_thread")]
async fn n1_a_renewed_admin_certificate_is_fetched_and_replaces_the_kept_copy() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let tv = Device::new(&root.engine, "/home/bob/member/tv", true).await;
    tv.enroll(root.invite("member")).await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    let admin_key = n("/home/bob/admin/desk/KEY/device");
    let old = (*phone
        .fetch(admin_key.clone(), true)
        .await
        .expect("the admin certificate")
        .name)
        .clone();
    assert!(
        kept_enc_names(&phone.vault.root).contains(&old),
        "the adopter keeps the admin certificate as validator material"
    );
    root.stop().await;

    let renewed = renew_admin(dir.path()).await;
    let root = Root::start(dir.path()).await;
    rejoin(phone.p.engine(), &root.engine, &phone.identity);
    rejoin(tv.p.engine(), &root.engine, &tv.identity);
    let got = phone
        .fetch(admin_key.clone(), true)
        .await
        .expect("the admin certificate");
    assert_eq!(*got.name, renewed, "answered locally with the kept copy");
    // The validator learns the renewed copy in place of the old one (as it
    // does once the old one expires and its fetch reaches the root).
    let cache = phone.p.engine().security().unwrap().cert_cache_arc();
    cache.remove(&old);
    cache.insert_unverified(Certificate::decode(&got).unwrap());

    revoke(&root, &tv.identity, &root.running()).await;
    let new = current(&root.held());
    phone.refresh().await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    assert!(phone.holds(&new), "a grant signed after the renewal opens");
    let kept = kept_enc_names(&phone.vault.root);
    assert!(
        kept.contains(&renewed),
        "the renewed copy is kept: {kept:?}"
    );
    assert!(!kept.contains(&old), "the old copy is replaced: {kept:?}");
    root.stop().await;
}

/// A node joined to `engine` that Nacks (NoRoute) every Interest `engine`
/// routes to it under `prefix`, at cost 0; the face's id.
fn nacker(engine: &ForwarderEngine, prefix: &Name) -> ndn_transport::FaceId {
    let id = engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(id, 64);
    engine.add_face(face, CancellationToken::new());
    engine.fib().add_nexthop(prefix, id, 0);
    let producer = ndn_app::Producer::from_handle(handle, prefix.clone());
    tokio::spawn(async move {
        let _ = producer
            .serve(|_, responder| async move {
                let _ = responder.nack(ndn_packet::NackReason::NoRoute).await;
            })
            .await;
    });
    id
}

/// Who asks this device sends a hop limit; its own looks don't.
const ASKER: u8 = 9;

/// A node joined to `engine` under `prefix` that never answers `engine`'s own looks, and has
/// nothing for anybody else; the names it was looked for.
fn aloof(engine: &ForwarderEngine, prefix: &Name) -> Arc<std::sync::Mutex<Vec<Name>>> {
    let id = engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(id, 64);
    engine.add_face(face, CancellationToken::new());
    engine.fib().add_nexthop(prefix, id, 0);
    let looks = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&looks);
    let unanswered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let producer = ndn_app::Producer::from_handle(handle, prefix.clone());
    tokio::spawn(async move {
        let _ = producer
            .serve(move |interest, responder| {
                let look = interest.hop_limit().is_none();
                let unanswered = Arc::clone(&unanswered);
                if look {
                    seen.lock().unwrap().push((*interest.name).clone());
                }
                async move {
                    if look {
                        unanswered.lock().unwrap().push(responder);
                    } else {
                        let _ = responder.nack(ndn_packet::NackReason::NoRoute).await;
                    }
                }
            })
            .await;
    });
    looks
}

/// While a device looks for newer versions and encryption packets and nobody upstream answers,
/// whoever asks it gets what it holds at once: versions, grant sets, certificates.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_looks_answers_others_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());
    let hub = Device::new(&root.engine, "/home/bob/member/hub", true).await;
    hub.enroll(root.invite("member")).await;
    ndn_namespace::enc_device::ensure_current(&hub.p).await;
    let (asker, _shutdown, _) = engine().await;
    join(&asker, &[ns()], hub.p.engine(), &[]);
    let set = ndn_packet::NameComponent::keyword(Bytes::from_static(b"set"));
    let version = hub.p.keyring().version_of(&ns()).unwrap();
    let context = ndn_cert::rdr_prefix(&ns());
    let held = [
        (ndn_cert::rdr_metadata_name(&ns()), true),
        (context.append_version(version), false),
        (key.clone(), true),
        (grants_of(&key).append_component(set), true),
        (n("/home/bob/admin/desk/KEY/device"), true),
    ];

    drop_upstream(hub.p.engine());
    let looks = aloof(hub.p.engine(), &ns());
    let store = PibContextStore::new(&hub.vault.root);
    let grants = grants_of(&key);
    let pib = hub.vault.root.clone();
    let versions = {
        let p = Arc::clone(&hub.p);
        tokio::spawn(async move { ndn_namespace::refresh::refresh_contexts(&p, None).await })
    };
    let packets = {
        let (p, ns) = (Arc::clone(&hub.p), ns());
        tokio::spawn(async move {
            loop {
                // Lacking a grant its set names, it looks for everything. All go: it may keep
                // one the set names no more. What the enrolment began may put them back.
                for grant in stored_enc_names(&pib) {
                    if grant.has_prefix(&grants) && grant.len() == grants.len() + 1 {
                        store.forget_enc_packet(&ns, &grant).unwrap();
                    }
                }
                ndn_namespace::enc_device::ensure_current(&p).await;
            }
        })
    };
    until("both looks are under way", || {
        let seen = looks.lock().unwrap();
        [&held[0].0, &held[2].0].iter().all(|n| seen.contains(n))
    })
    .await;

    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(3) {
        for (name, prefix) in &held {
            let mut interest = InterestBuilder::new(name.clone())
                .must_be_fresh()
                .hop_limit(ASKER);
            if *prefix {
                interest = interest.can_be_prefix();
            }
            let cancel = CancellationToken::new();
            let _face = cancel.clone().drop_guard();
            let mut consumer = asker.app_consumer(cancel);
            let answer = consumer.fetch_with(interest);
            let answer = tokio::time::timeout(Duration::from_secs(1), answer).await;
            let answer = answer.unwrap_or_else(|_| panic!("{name}: no answer in a second"));
            answer.unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!versions.is_finished());
    versions.abort();
    packets.abort();
    root.stop().await;
}

/// Review N1: an adopter's kept issuers answer under `<ns>` only behind
/// the upstream route: when upstream Nacks, the held copy answers; with no
/// upstream, a name it holds no certificate for is Nacked at once.
#[tokio::test(flavor = "multi_thread")]
async fn n1_an_upstream_nack_makes_the_held_copy_answer() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    let admin_key = n("/home/bob/admin/desk/KEY/device");
    let held = phone
        .fetch(admin_key.clone(), true)
        .await
        .expect("the admin certificate");

    drop_upstream(phone.p.engine());
    let upstream = nacker(phone.p.engine(), &ns());
    let got = phone
        .fetch(admin_key.clone(), true)
        .await
        .expect("the held copy answers after the Nack");
    assert_eq!(got.name, held.name);

    phone.p.engine().fib().remove_nexthop(&ns(), upstream);
    let started = std::time::Instant::now();
    assert!(phone.fetch(n("/home/bob/nothing"), true).await.is_none());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "Nacked at once, not timed out"
    );
    root.stop().await;
}

/// The names of the encryption packets `pib` keeps of the namespace.
fn stored_enc_names(pib: &Path) -> Vec<Name> {
    PibContextStore::new(pib)
        .stored_enc_packets(&ns())
        .unwrap_or_default()
        .into_iter()
        .map(|w| (*Data::decode(w).unwrap().name).clone())
        .collect()
}

/// Review R2, with F4: a grant set another admin device signed while
/// trusted (here at the highest version, shadowing the root's sets) is
/// never kept by an adopter (only the root device signs sets), before and
/// after a version that revokes that admin; the admin's recorded device
/// key goes with the revocation.
#[tokio::test(flavor = "multi_thread")]
async fn r2_an_admins_set_is_never_kept_and_its_revoked_key_is_forgotten() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let tv = Device::new(&root.engine, "/home/bob/member/tv", true).await;
    tv.enroll(root.invite("member")).await;
    let first = current(&root.held());

    // The admin signs a set of the first key at the highest version.
    let set_prefix = grants_of(&first).append_component(ndn_packet::NameComponent::keyword(
        Bytes::from_static(b"set"),
    ));
    let under = laptop.identity.clone().append("KEY");
    let laptop_key = laptop
        .vault
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&under))
        .expect("the admin's device key");
    let signer = laptop.vault.signer(&laptop_key).unwrap();
    let fake = ndn_packet::encode::DataBuilder::new(
        set_prefix.clone().append_version(u64::MAX),
        &[7u8; 16],
    )
    .sign_fallible(signer.sig_type(), Some(&laptop_key), |region| {
        let (s, region) = (Arc::clone(&signer), region.to_vec());
        async move { s.sign(&region).await }
    })
    .await
    .unwrap();
    let fake_name = (*Data::decode(fake.clone()).unwrap().name).clone();
    mallory(phone.p.engine(), &set_prefix, fake);

    // A version the phone follows: it does not keep the admin's set.
    revoke(&root, &tv.identity, &root.running()).await;
    phone.refresh().await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    let pib = phone.vault.root.clone();
    assert!(
        !stored_enc_names(&pib).contains(&fake_name),
        "the phone keeps the admin's set"
    );
    // Review D3: the record of the namespace's devices holds the admin's key.
    let recorded = |pib: &Path| -> Vec<Name> {
        PibContextStore::new(pib)
            .recorded_device_certs(&ns())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|w| Data::decode(w).ok())
            .filter_map(|d| ndn_security::Certificate::decode(&d).ok())
            .map(|c| c.key_name())
            .collect()
    };
    ndn_namespace::enc_device::record_devices(&phone.p);
    assert!(
        recorded(&pib).contains(&laptop_key),
        "the phone records the admin's device key"
    );

    // A version revoking the admin: its recorded key goes.
    phone.p.engine().fib().remove_prefix(&set_prefix);
    revoke(&root, &laptop.identity, &root.running()).await;
    phone.refresh().await;
    assert!(
        !stored_enc_names(&pib).contains(&fake_name),
        "the phone keeps the revoked admin's set"
    );
    until("the phone forgets the revoked admin's recorded key", || {
        !recorded(&pib).contains(&laptop_key)
    })
    .await;
    drop_upstream(phone.p.engine());
    let served = phone.fetch(set_prefix, true).await;
    assert!(
        served.is_none_or(|d| version_of(&d) != u64::MAX),
        "the purged set is still served"
    );
    root.stop().await;
}

/// Review F4: only the root device's key (KeyRole::ROOT_DEVICE) signs
/// grants and grant sets. A set of the current key at the highest
/// version, signed by another certified, unrevoked admin device of the
/// namespace, is neither kept nor served by a follower; the root's set is
/// kept and delivers the key.
#[tokio::test(flavor = "multi_thread")]
async fn f4_a_grant_set_signed_by_an_admin_other_than_the_root_device_is_not_kept() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let tv = Device::new(&root.engine, "/home/bob/member/tv", true).await;
    tv.enroll(root.invite("member")).await;
    revoke(&root, &tv.identity, &root.running()).await;
    let new = current(&root.held());
    let set_prefix = grants_of(&new).append_component(ndn_packet::NameComponent::keyword(
        Bytes::from_static(b"set"),
    ));
    let under = laptop.identity.clone().append("KEY");
    let laptop_key = laptop
        .vault
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&under))
        .expect("the admin's device key");
    assert!(
        !root
            .held()
            .keys_with_role(KeyRole::ROOT_DEVICE)
            .any(|k| *k == laptop_key),
        "the laptop is not the root device"
    );
    let signer = laptop.vault.signer(&laptop_key).unwrap();
    let fake =
        ndn_packet::encode::DataBuilder::new(set_prefix.clone().append_version(u64::MAX), &[])
            .sign_fallible(signer.sig_type(), Some(&laptop_key), |region| {
                let (s, region) = (Arc::clone(&signer), region.to_vec());
                async move { s.sign(&region).await }
            })
            .await
            .unwrap();
    let fake_name = (*Data::decode(fake.clone()).unwrap().name).clone();
    mallory(phone.p.engine(), &set_prefix, fake);
    phone.refresh().await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    let pib = phone.vault.root.clone();
    assert!(
        !stored_enc_names(&pib).contains(&fake_name),
        "the admin's set is kept: {:?}",
        stored_enc_names(&pib)
    );

    phone.p.engine().fib().remove_prefix(&set_prefix);
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    assert!(phone.holds(&new), "the root's set delivers the key");
    let served = phone.fetch(set_prefix, true).await.expect("a set served");
    assert_ne!(version_of(&served), u64::MAX, "the admin's set is served");
    root.stop().await;
}

/// Review F2: a root device's record of the namespace's devices loses a
/// device key the held context revokes (a root never follows, so the
/// follower's purge never runs there).
#[tokio::test(flavor = "multi_thread")]
async fn f2_a_root_devices_record_loses_a_revoked_key() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let phone_key = phone
        .vault
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&phone.identity))
        .unwrap();
    let phone_cert = phone.vault.issued_certificate(&phone_key).unwrap().unwrap();
    let cache = root.engine.security().unwrap().cert_cache_arc();
    cache.insert(Certificate::decode(&Data::decode(phone_cert).unwrap()).unwrap());
    let recorded = || -> Vec<Name> {
        PibContextStore::new(&root.pib)
            .recorded_device_certs(&ns())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|w| Data::decode(w).ok())
            .filter_map(|d| Certificate::decode(&d).ok())
            .map(|c| c.key_name())
            .collect()
    };
    ndn_namespace::enc_device::record_devices(&root.p);
    assert!(
        recorded().contains(&phone_key),
        "the root records the phone"
    );

    revoke(&root, &phone.identity, &root.running()).await;
    assert!(root.held().is_revoked(&phone_key));
    ndn_namespace::enc_device::record_devices(&root.p);
    assert!(
        !recorded().contains(&phone_key),
        "the root's record loses the revoked key"
    );
    root.stop().await;
}

/// e6: a CanBePrefix Interest for the key's name answers its certificate
/// (X25519 SPKI), never a grant or a set, after a rotation and a pairing.
#[tokio::test(flavor = "multi_thread")]
async fn e6_only_certificates_answer_under_the_key_name() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    revoke(&root, &phone.identity, &root.running()).await;
    // The admin adopts N+1 and keeps what it names, which it serves too.
    let new = current(&root.held());
    laptop.refresh().await;
    until("the admin opens its grant of the new key", || {
        laptop.holds(&new)
    })
    .await;
    for key in [new] {
        let data = laptop.fetch(key.clone(), true).await.expect("answered");
        assert!(
            data.name.has_prefix(&key.clone().append("NDNCERT")),
            "{}",
            data.name
        );
        assert!(ndn_security::is_x25519_spki(data.content().unwrap()));
    }
    root.stop().await;
}

/// e10: the daemon is stopped when `revoke` signs N+1; the grants wait in
/// the outbox and are published at its next start; the admin opens its.
#[tokio::test(flavor = "multi_thread")]
async fn e10_grants_signed_while_the_daemon_is_stopped_publish_at_its_next_start() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    let phone_key_holder = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone_key_holder.enroll(root.invite("member")).await;
    root.stop().await;

    let stopped = Running {
        pib: dir.path().to_path_buf(),
        p: None,
        hub: None,
    };
    let plan =
        ndn_namespace::root::revoke::plan(dir.path(), None, &phone_key_holder.identity, None, None)
            .unwrap();
    let revoked = ndn_namespace::root::revoke::revoke(
        plan,
        &phone_key_holder.identity,
        Ending::none(),
        dir.path(),
        &stopped,
        &Secrets::default(),
    )
    .await
    .expect("kept for the next start");
    let new = revoked.enc.expect("rotated").key;

    let root = Root::start(dir.path()).await;
    rejoin(
        laptop.p.engine(),
        &root.engine,
        &n("/home/bob/admin/laptop"),
    );
    laptop.refresh().await;
    until("the admin opens its grant from the outbox", || {
        laptop.holds(&new)
    })
    .await;
    root.stop().await;
}

/// A root device whose grant sets could never be written (every Android
/// phone while std's file lock was used) made its person, started and paired
/// a member, none of them granted. Its next start, once a set can be kept,
/// writes and publishes the missing set by itself: the member opens its
/// grant, and the root device is listed too.
#[tokio::test(flavor = "multi_thread")]
async fn a_root_made_without_grants_writes_them_at_its_next_start() {
    let dir = tempfile::tempdir().unwrap();
    // A file where the grant sets' directory belongs: refused where the
    // lock was.
    let sets = dir.path().join("enc/grants");
    std::fs::create_dir_all(sets.parent().unwrap()).unwrap();
    std::fs::write(&sets, b"").unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    assert!(!phone.holds(&key), "no grant at pairing");
    let set_prefix = grants_of(&key).append_component(ndn_packet::NameComponent::keyword(
        Bytes::from_static(b"set"),
    ));
    assert!(
        phone.fetch(set_prefix, true).await.is_none(),
        "no grant set was published"
    );
    root.stop().await;

    std::fs::remove_file(&sets).unwrap();
    let root = Root::start(dir.path()).await;
    rejoin(phone.p.engine(), &root.engine, &phone.identity);
    assert_eq!(
        grants(&phone, &key).await.len(),
        2,
        "the root device and the member, once each"
    );
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    assert!(phone.holds(&key), "granted by the start pass");
    root.stop().await;
}

/// x11, p5: a member that joined without a delivery key (its host held no
/// `EncKeys` then) makes one at its first start on 1d; it reports
/// `enc-grant-missing` until the root's next start, whose catch-up pass
/// grants it the current key.
#[tokio::test(flavor = "multi_thread")]
async fn x11_p5_the_catch_up_pass_grants_a_member_paired_without_a_key() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", false).await;
    phone.enroll(root.invite("member")).await;
    assert!(!phone.holds(&key));
    phone.hold().await;
    assert!(phone.delivery().is_some(), "made at its first start on 1d");
    let missing = ndn_namespace::enc_device::ensure_current(&phone.p).await;
    assert!(
        missing
            .iter()
            .any(|(_, e)| e.why.starts_with("enc-grant-missing")),
        "{missing:?}"
    );
    root.stop().await;

    let root = Root::start(dir.path()).await;
    rejoin(phone.p.engine(), &root.engine, &phone.identity);
    root.enc.pass().await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    assert!(phone.holds(&key), "granted by the catch-up pass");
    root.stop().await;
}

/// e13 by event: a running root device that vouches for the certificate of
/// a member it holds no delivery key of (it met the device: validated its
/// Data) runs its catch-up pass then, not at its next start or timed pass,
/// and the member holds the key.
#[tokio::test(flavor = "multi_thread")]
async fn e13_a_device_met_by_the_running_root_is_granted_at_once() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", false).await;
    phone.enroll(root.invite("member")).await;
    phone.hold().await;
    let cert = phone
        .vault
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&phone.identity))
        .and_then(|k| phone.vault.issued_certificate(&k).unwrap())
        .unwrap();
    root.engine
        .security()
        .unwrap()
        .cert_cache()
        .insert(Certificate::decode(&Data::decode(cert).unwrap()).unwrap());
    let mut held = false;
    for _ in 0..100 {
        ndn_namespace::enc_device::ensure_current(&phone.p).await;
        held = phone.holds(&key);
        if held {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(held, "granted by the pass the vouched certificate ran");
    root.stop().await;
}

/// Rule 8, "it dies with the device key": a member that enrolls again with
/// a new device key (its old certificate revoked, as a compromised recovery
/// revokes the old CA's chain)
/// sends a delivery key signed by that new key, which the CA keeps in its
/// directory, so its SUCCESS carries a grant again.
#[tokio::test(flavor = "multi_thread")]
async fn e5_a_device_enrolled_again_sends_a_delivery_key_of_its_new_key() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let first: Vec<Name> = phone.vault.keys().unwrap();
    revoke(&root, &phone.identity, &root.running()).await;
    phone.refresh().await;
    ndn_namespace::enroll::enroll(
        &phone.p,
        &phone.vault,
        ndn_cert::report::EnrollRequest {
            link_uri: root.invite("member"),
            identity: phone.identity.clone(),
            force: true,
        },
    )
    .await
    .expect("enrolled again");
    let second = phone
        .vault
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&phone.identity) && !first.contains(k))
        .expect("a new device key");
    assert!(
        enc::directory(&root.pib)
            .unwrap()
            .iter()
            .any(|(device, _)| *device == second),
        "the CA keeps a delivery key of {second}"
    );
    root.stop().await;
}

/// x12: a certificate in its last third is reissued with `v` + 1 for the
/// same key; no context version is made.
#[tokio::test(flavor = "multi_thread")]
async fn x12_renewal_reissues_the_certificate_in_its_last_third() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let before = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    let key = current(&before);
    let first = enc::certificate(dir.path(), &ns(), &key)
        .unwrap()
        .expect("held");
    let validity = ndn_cert::ENC_CERT_VALIDITY_MS;
    // Not due in its first two thirds.
    let early = now_ms() + validity / 2;
    assert!(
        enc::renew(dir.path(), None, &ns(), early)
            .await
            .unwrap()
            .is_empty()
    );
    let late = now_ms() + validity * 3 / 4;
    let renewed = enc::renew(dir.path(), None, &ns(), late).await.unwrap();
    let second = enc::certificate(dir.path(), &ns(), &key).unwrap().unwrap();
    assert_eq!(renewed, vec![(*second.name).clone()]);
    let version = |d: &Data| d.name.components().last().unwrap().as_version().unwrap();
    assert_eq!(version(&second), version(&first) + 1);
    assert_eq!(second.content(), first.content(), "the same key");
    let after = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    assert_eq!(after.version(), before.version(), "no context version");
}

/// e4 (schema half): Data whose KeyLocator names the encryption key or its
/// certificate is refused by the generated schema; the grant rule takes
/// only an admin key.
#[tokio::test(flavor = "multi_thread")]
async fn e4_the_schema_takes_no_data_signed_by_the_encryption_key() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let ctx = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    let key = current(&ctx);
    let cert = key.clone().append("NDNCERT").append_version(1);
    for data in [
        "/home/bob/32=obj/a/b",
        "/home/bob/admin/desk/x",
        "/home/bob/32=enc/32=grant/a/b",
    ] {
        assert!(!ctx.authorizes_hop(&n(data), &key, None), "{data} by {key}");
        assert!(
            !ctx.authorizes_hop(&n(data), &cert, None),
            "{data} by {cert}"
        );
    }
}

/// e12: before `schema update` (a context without rule G) a revoke makes no
/// key and no grant; after it the first key is listed.
#[tokio::test(flavor = "multi_thread")]
async fn e12_no_key_before_the_schema_update_then_the_first_key() {
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    // A namespace made before 1d: its schema has no grant rule, no code 3.
    let made = ndn_cert::init_namespace_in_pib_with(
        &pib,
        &ns(),
        "desk",
        false,
        &ndn_cert::NewRootStore::File,
        &ndn_cert::NamespacePolicies {
            approval: ndn_cert::ApprovalPolicy {
                roles: Vec::new(),
                invite_also: false,
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    downgrade_schema(dir.path(), &pib, &made).await;
    let ctx = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    assert!(!enc::has_rule_g(&ctx));

    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    assert!(
        phone
            .keys
            .held()
            .unwrap()
            .iter()
            .all(|(k, _)| !ndn_security::is_enc_key_name(&ns(), k))
    );
    let revoked = revoke(&root, &phone.identity, &root.running()).await;
    assert!(revoked.enc.is_none(), "no key without rule G");
    assert_eq!(
        root.held()
            .keys_with_role(KeyRole::PERSON_ENCRYPTION)
            .count(),
        0
    );

    let pib = FilePib::open(&root.pib, None).unwrap();
    let held = ndn_cert::root_device(&pib, Some(&ns()), "the schema is updated").unwrap();
    let plan = ndn_namespace::root::schema::plan_update(held, &PolicyInput::default(), false)
        .expect("plan");
    let updated = ndn_namespace::root::schema::update(
        plan,
        Ending::none(),
        &root.pib,
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("updated");
    let first = updated.enc.expect("the first key");
    assert_eq!(first.retired, None);
    assert_eq!(current(&root.held()), first.key);
    root.stop().await;
}

/// e11: a request replayed with the member's delivery key gets a grant
/// wrapped to the member's key, which the replayer's secrets cannot open.
#[tokio::test(flavor = "multi_thread")]
async fn e11_a_replayed_request_gets_a_grant_it_cannot_open() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let delivery = enc::directory(&root.pib)
        .unwrap()
        .into_iter()
        .find(|(device, _)| device.has_prefix(&phone.identity))
        .expect("the member's delivery key")
        .1;
    // The replayer sends the member's request again, with its delivery key.
    let thief = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    let device_key = phone
        .vault
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&phone.identity))
        .unwrap();
    let signer = phone.vault.signer(&device_key).unwrap();
    let mut exchange = Wire(thief.p.engine().app_consumer(CancellationToken::new()));
    let mut params = serde_json::Map::new();
    let token = ndn_cert::InviteLink::from_uri(&root.invite("member"))
        .unwrap()
        .token;
    params.insert("token".into(), token.into());
    let _ = ndn_cert::client::one_challenge_round(
        &mut exchange,
        &ns(),
        signer,
        0,
        "token",
        params,
        Some(delivery.raw().clone()),
    )
    .await;
    let cert = resolved(&phone, &root.held(), &key).await;
    let listed = grants(&thief, &key).await;
    assert!(
        !opens_any(&thief, &listed, &cert),
        "the replayer opens nothing"
    );
    root.stop().await;
}

/// e7, e8 (refusals): a YubiKey kit with escrow refuses
/// `escrow-unsupported-kit` and changes nothing; a second escrow kit refuses
/// `escrow-exists`; the warnings are rule 10's words exactly.
#[tokio::test(flavor = "multi_thread")]
async fn e7_e8_escrow_refusals_and_warnings() {
    assert_eq!(
        enc::FILE_KIT_ESCROW_WARNING,
        "anyone with this file and its passphrase can open everything sealed to you"
    );
    assert_eq!(
        enc::WORD_KIT_ESCROW_WARNING,
        "anyone with these words can open everything sealed to you"
    );
    assert_eq!(
        enc::escrow_warning(KitFormat::Words),
        Some(enc::WORD_KIT_ESCROW_WARNING)
    );
    assert_eq!(
        enc::escrow_warning(KitFormat::File),
        Some(enc::FILE_KIT_ESCROW_WARNING)
    );
    assert_eq!(enc::escrow_warning(KitFormat::Yubikey), None);

    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let none = Running {
        pib: dir.path().to_path_buf(),
        p: None,
        hub: None,
    };
    let before = read_stored_context(dir.path(), &ns())
        .unwrap()
        .unwrap()
        .0
        .version();
    let refused = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Yubikey, true),
        Ending::none(),
        &none,
        &Secrets::default(),
    )
    .await
    .err()
    .expect("refused");
    assert!(
        refused.is(code::ESCROW_UNSUPPORTED_KIT),
        "{:?}",
        refused.refusal
    );
    assert_eq!(
        read_stored_context(dir.path(), &ns())
            .unwrap()
            .unwrap()
            .0
            .version(),
        before
    );

    let made = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, true),
        Ending::none(),
        &none,
        &Secrets::default(),
    )
    .await
    .expect("an escrow word kit");
    let escrow = made.escrow.clone().expect("escrow listed");
    let ctx = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    assert_eq!(
        ctx.keys_with_role(KeyRole::ESCROW).collect::<Vec<_>>(),
        vec![&escrow]
    );
    let status = enc::status(dir.path(), None, Some(&ns())).unwrap();
    assert_eq!(status.escrow.as_ref(), Some(&escrow));
    assert!(
        status.describe().ends_with("escrow on"),
        "{}",
        status.describe()
    );

    let second = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, true),
        Ending::none(),
        &none,
        &Secrets::default(),
    )
    .await
    .err()
    .expect("refused");
    assert!(second.is(code::ESCROW_EXISTS), "{:?}", second.refusal);

    // e8: revoking the escrow kit drops code 4, revokes the escrow key and
    // rotates code 3.
    let old = current(&ctx);
    let gone = ndn_namespace::root::kit::revoke(
        dir.path(),
        None,
        &made.key,
        Some(&ns()),
        Ending::none(),
        &none,
        &Secrets::default(),
    )
    .await
    .expect("revoked");
    assert!(gone.enc.is_some());
    let ctx = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    assert_eq!(ctx.keys_with_role(KeyRole::ESCROW).count(), 0);
    assert!(ctx.is_revoked(&escrow) && ctx.is_revoked(&old));
    assert_ne!(current(&ctx), old);
}

fn kit(pib: &Path, format: KitFormat, escrow: bool) -> KitRequest {
    KitRequest {
        pib_dir: pib.to_path_buf(),
        keeper: None,
        namespace: Some(ns()),
        format,
        out: None,
        yubikey: YubikeyKit {
            serial: None,
            slot: ndn_cert::recovery::DEFAULT_KIT_SLOT.to_string(),
            touch_policy: "always".to_string(),
        },
        replace_slot: false,
        escrow,
    }
}

/// The replacement device's running device for a recovery into `pib`.
async fn replacement(
    pib: &Path,
    root_engine: Option<&ForwarderEngine>,
) -> (Running, ForwarderEngine) {
    let (engine, _shutdown, mgr) = engine().await;
    std::mem::forget(_shutdown);
    if let Some(root) = root_engine {
        join(&engine, &[ns()], root, &[]);
    }
    let (p, _) = participant(
        &engine,
        &mgr,
        pib,
        Vec::new(),
        Vec::new(),
        &CancellationToken::new(),
        &TaskTracker::new(),
    );
    (
        Running {
            pib: pib.to_path_buf(),
            p: Some(p),
            hub: None,
        },
        engine,
    )
}

fn recover_request(pib: &Path, link: &ndn_trust_envelope::TrustEnvelope) -> RecoverRequest {
    let _ = link;
    RecoverRequest {
        pib_dir: pib.to_path_buf(),
        kit: KitSpec::Words,
        namespace: Some(ns()),
        device: "laptop2".into(),
        kept_kits: Vec::new(),
        cuts: Vec::new(),
        lost: None,
        in_hand: Vec::new(),
        from: RecoverFrom::Held,
        from_held: true,
        root: RootStoreChoice::File,
        recertify: Recertify::No,
        keeper: None,
        key_store: Some(ndn_security::keeper::KeyStore::File),
        without_escrow: false,
    }
}

/// e9, e13, ok7-1: a recovery revokes the old key and lists a new one; the
/// recovered root holds a delivery key; a member the person had in hand, not
/// paired again, finds its new certificate and holds the new key from the
/// catch-up pass of the recovered root (its delivery key unreachable at
/// recovery).
#[tokio::test(flavor = "multi_thread")]
async fn e9_e13_a_recovery_rotates_and_survivors_get_the_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let made = init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let old = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let kit = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, false),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("a kit");
    let words = kit.words.as_ref().unwrap().to_words().to_string();
    let link = made.fingerprint_link.clone();
    // The person's laptop is lost; a new laptop holds the namespace.
    let its_keys = phone.vault.keys().unwrap().into_iter();
    let phone_key = { its_keys }
        .find(|k| k.has_prefix(&phone.identity))
        .unwrap();
    let phone_cert = phone.vault.issued_certificate(&phone_key).unwrap().unwrap();
    root.stop().await;

    let new_dir = tempfile::tempdir().unwrap();
    let (running, new_engine) = replacement(new_dir.path(), None).await;
    // The new laptop holds the context (adopted from the person's phone).
    let held_data = read_stored_context(dir.path(), &ns()).unwrap().unwrap().1;
    running
        .p
        .as_ref()
        .unwrap()
        .keyring()
        .adopt(Arc::new(
            read_stored_context(dir.path(), &ns()).unwrap().unwrap().0,
        ))
        .unwrap();
    PibContextStore::new(new_dir.path())
        .persist(
            &read_stored_context(dir.path(), &ns()).unwrap().unwrap().0,
            &held_data,
        )
        .unwrap();
    // As an adopter the new laptop met the phone (validated its Data,
    // vouching for its certificate): it records the device durably.
    let cache = new_engine.security().unwrap().cert_cache_arc();
    for wire in std::iter::once(phone_cert.clone()).chain(phone.vault.issuers()) {
        cache.insert(Certificate::decode(&Data::decode(wire).unwrap()).unwrap());
    }
    assert_eq!(
        ndn_namespace::enc_device::record_devices(running.p.as_ref().unwrap()),
        2,
        "the phone's certificate and its CA's are recorded"
    );
    // It verified something the phone said before the loss, and the person has the phone.
    let its = Certificate::decode(&Data::decode(phone_cert).unwrap()).unwrap();
    let said = ndn_security::FirstVerified {
        name: phone_key.clone().append("said"),
        implicit_digest: [1; 32],
        signed_digest: [2; 32],
        key_digest: ndn_security::public_key_digest(&its.public_key),
        at_ms: 500,
        seq: 1,
    };
    let records = ndn_namespace::PibSuspectStore::new(new_dir.path());
    ndn_security::SuspectStore::put_record(&records, &phone_key, &said).unwrap();
    let mut request = recover_request(new_dir.path(), &link);
    request.lost = Some(1_000);
    request.in_hand = vec![phone_key.clone()];
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words);
    let recovered = ndn_namespace::root::recover::recover(request, &running, &secrets)
        .await
        .expect("recovered");
    drop(new_engine);
    let rotated = recovered.enc.clone().expect("the recovery rotates");
    assert!(rotated.revoked);
    let ctx = read_stored_context(new_dir.path(), &ns())
        .unwrap()
        .unwrap()
        .0;
    assert!(ctx.is_revoked(&old) && !ctx.is_revoked(&phone_key));
    let new = current(&ctx);
    assert_eq!(new, rotated.key);
    assert!(
        enc::directory(new_dir.path())
            .unwrap()
            .iter()
            .any(|(device, _)| device.has_prefix(&n("/home/bob/admin/laptop2"))),
        "the recovered root holds a delivery key"
    );

    // e13: the recovered root starts with an empty certificate cache; the
    // record names the phone, and its catch-up pass grants the phone the
    // new key.
    let root = Root::start(new_dir.path()).await;
    rejoin(phone.p.engine(), &root.engine, &phone.identity);
    phone.refresh().await;
    let found = ndn_namespace::renewal::certified_again(&phone.p, &phone.vault).await;
    let found = found.expect("its keys can be read");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].key_name(), phone_key);
    root.enc.pass().await;
    ndn_namespace::enc_device::ensure_current(&phone.p).await;
    until("the phone holds the new key", || phone.holds(&new)).await;
    root.stop().await;
}

/// Bob's namespace with a member revoked (two keys: `first` revoked,
/// `second` current) and a kit made with escrow (`kit`; `words` for a word
/// kit); Alice's node adopted it and keeps every encryption packet the
/// root served; the root stopped. The new laptop (`new_dir`) adopted from
/// Alice and keeps every packet Alice keeps: what an escrow recovery with
/// every device gone starts from. `before`: what the root device's
/// `agree` answered for `first` and `second` ([`agreed`]). `tablet`: the
/// PIB directory of a member that joined after the rotation (it held
/// `second` only), stopped with the rest; `alice`: Alice's node's PIB.
struct Escrowed {
    tablet: TempDir,
    alice: PathBuf,
    _dirs: Vec<TempDir>,
    root_dir: TempDir,
    new_dir: TempDir,
    running: Running,
    engines: Vec<ForwarderEngine>,
    words: String,
    kit: KitSpec,
    link: ndn_trust_envelope::TrustEnvelope,
    first: Name,
    second: Name,
    escrow: Name,
    before: Vec<Result<[u8; 32], String>>,
}

/// [`escrowed_in`] for `/home/bob` with a word kit.
async fn escrowed() -> Escrowed {
    escrowed_in(Kind::Named, KitFormat::Words).await
}

/// The [`Escrowed`] scene for a namespace of `kind`, with an escrow kit of
/// `format` (words, or a file in a directory of its own).
async fn escrowed_in(kind: Kind, format: KitFormat) -> Escrowed {
    let dir = tempfile::tempdir().unwrap();
    let made = init_as(dir.path(), kind).await;
    let root = Root::start(dir.path()).await;
    let first = current(&root.held());
    let phone = Device::new(&root.engine, &under("/member/phone").to_string(), true).await;
    phone.enroll(root.invite("member")).await;
    revoke(&root, &phone.identity, &root.running()).await;
    let second = current(&root.held());
    let tablet = Device::new(&root.engine, &under("/member/tablet").to_string(), true).await;
    tablet.enroll(root.invite("member")).await;
    until("the tablet holds the current key", || tablet.holds(&second)).await;
    let kit_dir = tempfile::tempdir().unwrap();
    let mut request = kit(dir.path(), format, true);
    let kit_spec = match format {
        KitFormat::File => {
            let path = kit_dir.path().join("bob.kit");
            request.out = Some(path.clone());
            KitSpec::File(path)
        }
        _ => KitSpec::Words,
    };
    let escrow_kit = ndn_namespace::root::kit::create(
        request,
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    let words = escrow_kit
        .words
        .as_ref()
        .map(|w| w.to_words().to_string())
        .unwrap_or_default();
    let escrow = escrow_kit.escrow.clone().expect("escrow listed");
    let before = agreed(dir.path(), &[first.clone(), second.clone()]);
    assert!(
        before.iter().all(Result::is_ok),
        "the root device agrees with both keys: {before:?}"
    );
    // Another person's node adopted Bob's context and keeps what it serves.
    let alice_dir = tempfile::tempdir().unwrap();
    let (alice, alice_engine) = replacement(alice_dir.path(), Some(&root.engine)).await;
    let alice_p = alice.p.clone().unwrap();
    let link = ndn_cert::AnchorLink::from_envelope(&made.fingerprint_link).unwrap();
    ndn_namespace::keep::adopt_link(&alice_p, &link)
        .await
        .expect("alice adopts");
    let ns_dir = alice_dir.path().to_path_buf();
    let root_pib = dir.path().to_path_buf();
    until(
        "alice keeps every encryption packet the root serves",
        || keeps_all(&root_pib, &ns_dir),
    )
    .await;
    root.stop().await;
    // The link to Bob's root goes down with it.
    drop_upstream(&alice_engine);
    drop(phone);
    let Device { _dir: tablet, .. } = tablet;

    // Every device of Bob is gone; the new laptop reaches Alice's node.
    let new_dir = tempfile::tempdir().unwrap();
    let (running, new_engine) = replacement(new_dir.path(), Some(&alice_engine)).await;
    let p = running.p.clone().unwrap();
    ndn_namespace::keep::adopt_link(&p, &link)
        .await
        .expect("adopts from alice");
    let new_pib = new_dir.path().to_path_buf();
    until("the new laptop keeps every packet alice serves", || {
        keeps_all(&ns_dir, &new_pib)
    })
    .await;
    Escrowed {
        alice: ns_dir,
        tablet,
        _dirs: vec![alice_dir, kit_dir],
        root_dir: dir,
        new_dir,
        running,
        engines: vec![alice_engine, new_engine],
        words,
        kit: kit_spec,
        link: made.fingerprint_link.clone(),
        first,
        second,
        escrow,
        before,
    }
}

/// What `agree` answers on the PIB at `pib`, by name, for each of `keys`
/// (a fixed ephemeral key, salt and info), from the versions it holds.
fn agreed(pib: &Path, keys: &[Name]) -> Vec<Result<[u8; 32], String>> {
    let mut held: Vec<SignedTrustContext> = ndn_cert::read_stored_versions(pib, &ns())
        .unwrap()
        .into_iter()
        .filter_map(|(_, stored)| stored.ok().map(|(c, _)| c))
        .collect();
    held.extend(read_stored_context(pib, &ns()).unwrap().map(|(c, _)| c));
    let history = ndn_security::EncHistory::from_contexts(&held);
    let eph = ndn_security::RecipientKey::from_bytes([7u8; 32]).public();
    let keys_here = EncKeys::open(Arc::new(FilePib::open(pib, None).unwrap()));
    keys.iter()
        .map(|k| {
            keys_here
                .agree(
                    ndn_security::AgreeKey::Named(k),
                    &history,
                    &eph,
                    b"salt",
                    b"info",
                )
                .map(|(_, out)| *out)
                .map_err(|r| r.why)
        })
        .collect()
}

impl Escrowed {
    async fn recover(&self) -> ndn_namespace::root::recover::Recovered {
        self.recover_on(self.new_dir.path(), &self.running).await
    }

    /// The recovery with this scene's kit into `pib`, run by `running`.
    async fn recover_on(
        &self,
        pib: &Path,
        running: &Running,
    ) -> ndn_namespace::root::recover::Recovered {
        let secrets = Secrets::default();
        *secrets.words.lock() = Some(self.words.clone());
        let mut request = recover_request(pib, &self.link);
        request.kit = self.kit.clone();
        ndn_namespace::root::recover::recover(request, running, &secrets)
            .await
            .expect("recovered")
    }

    fn held(&self) -> Vec<Name> {
        let keys = EncKeys::open(Arc::new(FilePib::open(self.new_dir.path(), None).unwrap()));
        keys.held().unwrap().into_iter().map(|(k, _)| k).collect()
    }

    /// What `agree` answers on `pib` for `first` and `second` is what the
    /// root device answered before every device was lost.
    fn agrees_as_before(&self, pib: &Path) {
        let after = agreed(pib, &[self.first.clone(), self.second.clone()]);
        assert_eq!(after, self.before, "agree answers as before the loss");
    }
}

/// e7 (recovery half), e8: a word kit made with escrow
/// recovers the current key and the retired and revoked ones with every
/// device of the person stopped, from what the replacement device adopted;
/// in a named and a self-certifying namespace.
#[tokio::test(flavor = "multi_thread")]
async fn e7_an_escrow_kit_recovers_every_key() {
    for kind in KINDS {
        let e = escrowed_in(kind, KitFormat::Words).await;
        let recovered = e.recover().await;
        let held = e.held();
        assert!(
            held.contains(&e.first) && held.contains(&e.second),
            "{kind:?}: {held:?}"
        );
        assert!(recovered.enc.is_some());
        let ctx = read_stored_context(e.new_dir.path(), &ns())
            .unwrap()
            .unwrap()
            .0;
        assert!(
            ctx.is_revoked(&e.second),
            "{kind:?}: the old key is revoked"
        );
        e.agrees_as_before(e.new_dir.path());
    }
}

/// R50: an escrow recovery of a self-certifying namespace (`/user/…`, as
/// `init` names one by default) with every device lost opens every key,
/// with a word kit and with a file kit, and `agree` answers on the new
/// device what it answered before the loss.
#[tokio::test(flavor = "multi_thread")]
async fn r50_a_self_certifying_escrow_recovery_agrees_as_before() {
    for format in [KitFormat::Words, KitFormat::File] {
        let e = escrowed_in(Kind::SelfCertifying, format).await;
        e.recover().await;
        let held = e.held();
        assert!(
            held.contains(&e.first) && held.contains(&e.second),
            "{format:?}: {held:?}"
        );
        e.agrees_as_before(e.new_dir.path());
    }
}

/// R50: an escrow recovery of a self-certifying namespace on one of the
/// person's own devices (the tablet, a member that joined after the
/// rotation) recovers every key from what it keeps, and `agree` there
/// answers as the root device did before the loss.
#[tokio::test(flavor = "multi_thread")]
async fn r50_a_self_certifying_escrow_recovery_on_an_own_device() {
    let e = escrowed_in(Kind::SelfCertifying, KitFormat::Words).await;
    let pib = e.tablet.path().join("pib");
    let (running, _engine) = replacement(&pib, Some(&e.engines[0])).await;
    let link = ndn_cert::AnchorLink::from_envelope(&e.link).unwrap();
    ndn_namespace::keep::adopt_link(running.p.as_ref().unwrap(), &link)
        .await
        .expect("the tablet follows alice");
    until("the tablet keeps every packet alice serves", || {
        keeps_all(&e.alice, &pib)
    })
    .await;
    e.recover_on(&pib, &running).await;
    e.agrees_as_before(&pib);
}

/// A6: a device that joined after a rotation never received the retired
/// key: asked for it by name or by id, `agree` answers
/// `agree-key-not-held` (another device of the person may hold it); a key
/// name of another namespace is `agree-unknown-key`.
#[tokio::test(flavor = "multi_thread")]
async fn a6_a_device_joined_after_a_rotation_says_another_device_may_hold_it() {
    let e = escrowed_in(Kind::Named, KitFormat::Words).await;
    let pib = e.tablet.path().join("pib");
    let first_id = EncKeys::open(Arc::new(FilePib::open(e.root_dir.path(), None).unwrap()))
        .held()
        .unwrap()
        .into_iter()
        .find_map(|(k, id)| (k == e.first).then_some(id))
        .expect("the root device holds the retired key");
    let held: Vec<SignedTrustContext> = read_stored_context(&pib, &ns())
        .unwrap()
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    let history = ndn_security::EncHistory::from_contexts(&held);
    let keys = EncKeys::open(Arc::new(FilePib::open(&pib, None).unwrap()));
    let eph = ndn_security::RecipientKey::from_bytes([7u8; 32]).public();
    let code = |which: ndn_security::AgreeKey<'_>| {
        let refused = keys
            .agree(which, &history, &eph, b"", b"")
            .map(|(public, _)| public)
            .expect_err("refused");
        (
            refused.why.split(':').next().unwrap().to_owned(),
            refused.next(),
        )
    };
    for which in [
        ndn_security::AgreeKey::Named(&e.first),
        ndn_security::AgreeKey::Id(first_id),
    ] {
        assert_eq!(
            code(which),
            (
                "agree-key-not-held".to_owned(),
                ndn_refusal::NextStep::UseOtherDevice
            ),
            "{which:?}"
        );
    }
    let foreign = n("/home/alice/32=enc/KEY/0123456789abcdef");
    assert_eq!(
        code(ndn_security::AgreeKey::Named(&foreign)),
        (
            "agree-unknown-key".to_owned(),
            ndn_refusal::NextStep::FixRequest
        )
    );
    assert!(
        keys.agree(
            ndn_security::AgreeKey::Named(&e.second),
            &history,
            &eph,
            b"",
            b""
        )
        .is_ok(),
        "the key it received answers"
    );
}

/// Review M4: the escrow secret opens the escrow grants during the
/// recovery only; the recovered root device never keeps it, so its later
/// compromise opens no future grant to escrow.
#[tokio::test(flavor = "multi_thread")]
async fn m4_an_escrow_recovery_keeps_no_escrow_secret() {
    for kind in KINDS {
        let e = escrowed_in(kind, KitFormat::Words).await;
        e.recover().await;
        let held = e.held();
        assert!(held.contains(&e.second), "{kind:?}: {held:?}");
        assert!(
            held.iter()
                .all(|k| !ndn_security::is_escrow_key_name(&ns(), k)),
            "{kind:?}: the escrow secret is not kept: {held:?} (escrow {})",
            e.escrow
        );
    }
}

/// Review M3: after a recovery that keeps the escrow kit, the
/// recovered root keeps the escrow key's certificate, so the recovery's
/// rotation grants the new key to escrow as well as to its own delivery
/// key, and so does every later one.
#[tokio::test(flavor = "multi_thread")]
async fn m3_a_recovery_with_escrow_keeps_granting_to_escrow() {
    let e = escrowed().await;
    let recovered = e.recover().await;
    let rotated = recovered.enc.expect("the recovery rotates");
    assert!(
        enc::certificate(e.new_dir.path(), &ns(), &e.escrow)
            .unwrap()
            .is_some(),
        "the recovered root keeps the escrow certificate"
    );
    assert_eq!(
        rotated.grants, 2,
        "its own delivery key and escrow: {rotated:?}"
    );
}

/// Review I4: an escrow recovery refused before it signs keeps nothing it
/// opened (the keys are stored only once the recovery version is signed),
/// so the same recovery done right afterwards opens them all.
#[tokio::test(flavor = "multi_thread")]
async fn i4_a_refused_escrow_recovery_keeps_nothing_and_can_be_redone() {
    for kind in KINDS {
        let e = escrowed_in(kind, KitFormat::Words).await;
        let secrets = Secrets::default();
        *secrets.words.lock() = Some(e.words.clone());
        let mut wrong = recover_request(e.new_dir.path(), &e.link);
        wrong.kept_kits = vec![under("/KEY/no-such-kit")];
        ndn_namespace::root::recover::recover(wrong, &e.running, &secrets)
            .await
            .err()
            .expect("refused: no such kit");
        let held = e.held();
        assert!(
            !held.contains(&e.first) && !held.contains(&e.second),
            "{kind:?}: nothing opened is kept: {held:?}"
        );
        e.recover().await;
        let held = e.held();
        assert!(
            held.contains(&e.first) && held.contains(&e.second),
            "{kind:?}: {held:?}"
        );
    }
}

/// Review I5: a context listing code 3 under a schema without rule G (a
/// narrowed schema) can still be recovered: the recovery rotates the key,
/// as every recovery of a context listing one must.
#[tokio::test(flavor = "multi_thread")]
async fn i5_a_context_listing_a_key_without_rule_g_still_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let made = init(dir.path()).await;
    let old = current(&made.persisted.init.context);
    let pib = FilePib::open(dir.path(), None).unwrap();
    downgrade_schema(dir.path(), &pib, &made.persisted).await;
    let held = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    assert!(!enc::has_rule_g(&held));
    assert_eq!(current(&held), old, "code 3 is still listed");
    let none = Running {
        pib: dir.path().to_path_buf(),
        p: None,
        hub: None,
    };
    let kit = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, false),
        Ending::none(),
        &none,
        &Secrets::default(),
    )
    .await
    .expect("a kit");
    let words = kit.words.as_ref().unwrap().to_words().to_string();

    let new_dir = tempfile::tempdir().unwrap();
    let (running, _engine) = replacement(new_dir.path(), None).await;
    let (ctx, data) = read_stored_context(dir.path(), &ns()).unwrap().unwrap();
    PibContextStore::new(new_dir.path())
        .persist(&ctx, &data)
        .unwrap();
    running
        .p
        .as_ref()
        .unwrap()
        .keyring()
        .adopt(Arc::new(ctx))
        .unwrap();
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words);
    let recovered = ndn_namespace::root::recover::recover(
        recover_request(new_dir.path(), &made.fingerprint_link),
        &running,
        &secrets,
    )
    .await
    .expect("recovered");
    let rotated = recovered.enc.expect("the recovery rotates");
    assert_eq!(rotated.retired.as_ref(), Some(&old));
}

/// Review I6: the escrow key's certificate is renewed by the same rule as
/// the person key's (last third, `v` + 1, same key), so an escrow recovery
/// a year on still finds it valid.
#[tokio::test(flavor = "multi_thread")]
async fn i6_renewal_reissues_the_escrow_certificate_too() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let none = Running {
        pib: dir.path().to_path_buf(),
        p: None,
        hub: None,
    };
    let made = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, true),
        Ending::none(),
        &none,
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    let escrow = made.escrow.expect("escrow listed");
    let first = enc::certificate(dir.path(), &ns(), &escrow)
        .unwrap()
        .expect("held");
    let late = now_ms() + ndn_cert::ENC_CERT_VALIDITY_MS * 3 / 4;
    enc::renew(dir.path(), None, &ns(), late).await.unwrap();
    let second = enc::certificate(dir.path(), &ns(), &escrow)
        .unwrap()
        .unwrap();
    assert_eq!(version_of(&second), version_of(&first) + 1);
    assert_eq!(second.content(), first.content(), "the same key");
}

/// Review M2: a certificate of the current key at the highest version
/// with an attacker's public key, and a grant to the escrow key wrapping
/// the attacker's secret, both signed by no key of the namespace and kept
/// by the replacement device, never shadow the real key: the escrow
/// recovery opens only grants that validate, with certificates that
/// resolve under the held versions.
#[tokio::test(flavor = "multi_thread")]
async fn m2_a_forged_certificate_and_grant_never_replace_the_real_key() {
    let e = escrowed().await;
    let public_of = |cert: &Data| ndn_security::unwrap_x25519(cert.content().unwrap()).unwrap();
    let real = public_of(
        &enc::certificate(e.root_dir.path(), &ns(), &e.second)
            .unwrap()
            .unwrap(),
    );
    let escrow_public = public_of(
        &enc::certificate(e.root_dir.path(), &ns(), &e.escrow)
            .unwrap()
            .unwrap(),
    );
    let attacker_dir = tempfile::tempdir().unwrap();
    let attacker = EncKeys::open(Arc::new(
        FilePib::create(
            attacker_dir.path(),
            None,
            ndn_security::keeper::KeyStore::File,
        )
        .unwrap(),
    ));
    let fake_public = attacker.generate(&e.second).unwrap();
    let cert = forged(
        e.second.clone().append("NDNCERT").append_version(u64::MAX),
        &ndn_security::wrap_x25519(&fake_public),
    )
    .await;
    let grant_name = grants_of(&e.second).append_component(ndn_packet::NameComponent::generic(
        Bytes::from_static(&[9u8; 16]),
    ));
    let grant = attacker
        .grant(&e.second, &escrow_public, &grant_name)
        .unwrap();
    let grant = forged(grant_name, &grant.encode()).await;
    let store = PibContextStore::new(e.new_dir.path());
    store.persist_enc_packet(&ns(), &cert).unwrap();
    store.persist_enc_packet(&ns(), &grant).unwrap();

    e.recover().await;
    let keys = EncKeys::open(Arc::new(FilePib::open(e.new_dir.path(), None).unwrap()));
    let held = keys.held().unwrap();
    let (_, id) = held
        .iter()
        .find(|(k, _)| *k == e.second)
        .expect("the real key is held");
    assert_eq!(
        *id,
        ndn_security::KeyId::of(&real),
        "the key held is the real one, not the forged"
    );
}

/// The encryption packets `pib` keeps of the namespace, by name, a grant
/// set only in its newest version (a fetch gets that one).
fn kept_enc_names(pib: &Path) -> std::collections::BTreeSet<Name> {
    let mut newest: std::collections::BTreeMap<Name, Name> = Default::default();
    for wire in PibContextStore::new(pib)
        .stored_enc_packets(&ns())
        .unwrap_or_default()
    {
        let name = (*Data::decode(wire).unwrap().name).clone();
        let set = name.len() >= 2 && name.components()[name.len() - 2].value.as_ref() == b"set";
        let key = if set {
            Name::from_components(name.components()[..name.len() - 1].iter().cloned())
        } else {
            name.clone()
        };
        let slot = newest.entry(key).or_insert_with(|| name.clone());
        if name > *slot {
            *slot = name;
        }
    }
    newest.into_values().collect()
}

/// Whether `to` keeps every encryption packet `from` keeps (and some).
fn keeps_all(from: &Path, to: &Path) -> bool {
    let want = kept_enc_names(from);
    !want.is_empty() && want.is_subset(&kept_enc_names(to))
}

/// R52: Bob's namespace of `kind`, with a kit of `format` made with escrow
/// and no rotation after it, and his Hub: a node that adopted his context
/// before the kit and took the kit's version by a refresh, as in normal
/// operation (no route, wait or fetch made for the test). How much of the
/// root the Hub reached while it took the version is `reach`
/// ([`HubReach`]); afterwards it reaches all of the root again. `key`: the
/// person key, `before`: what the root device's `agree` answered for it.
struct KitThenLoss {
    root: Option<Root>,
    root_dir: TempDir,
    hub_dir: TempDir,
    hub: Arc<Participant>,
    hub_engine: ForwarderEngine,
    _kit_dir: TempDir,
    words: String,
    kit: KitSpec,
    envelope: ndn_trust_envelope::TrustEnvelope,
    link: ndn_cert::AnchorLink,
    key: Name,
    escrow: Name,
    before: Vec<Result<[u8; 32], String>>,
}

/// What the Hub reached of the root while it took the kit's version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HubReach {
    /// All of it.
    All,
    /// Only the root's trust contexts: its follow fetched nothing.
    VersionAlone,
    /// Everything but the person key's grant sets: it kept the escrow
    /// certificate and still the set from before the kit (R53 gap 2).
    StaleSet,
}

async fn kit_then_loss(kind: Kind, format: KitFormat, reach: HubReach) -> KitThenLoss {
    let dir = tempfile::tempdir().unwrap();
    let made = init_as(dir.path(), kind).await;
    let root = Root::start(dir.path()).await;
    let key = current(&root.held());
    let hub_dir = tempfile::tempdir().unwrap();
    let (hub, hub_engine) = replacement(hub_dir.path(), Some(&root.engine)).await;
    let hub_p = hub.p.clone().unwrap();
    let link = ndn_cert::AnchorLink::from_envelope(&made.fingerprint_link).unwrap();
    ndn_namespace::keep::adopt_link(&hub_p, &link)
        .await
        .expect("the hub adopts");
    let kit_dir = tempfile::tempdir().unwrap();
    let mut request = kit(dir.path(), format, true);
    let kit_spec = match format {
        KitFormat::File => {
            let path = kit_dir.path().join("bob.kit");
            request.out = Some(path.clone());
            KitSpec::File(path)
        }
        _ => KitSpec::Words,
    };
    let made_kit = ndn_namespace::root::kit::create(
        request,
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    assert!(made_kit.enc.is_none(), "the kit rotates nothing");
    let set = grants_of(&key).append_component(ndn_packet::NameComponent::keyword(
        Bytes::from_static(b"set"),
    ));
    let heard = match reach {
        HubReach::All => None,
        // The Hub reaches the root's trust contexts alone: everything else
        // under the namespace is Nacked at once, and heard.
        HubReach::VersionAlone => {
            drop_upstream(&hub_engine);
            join(
                &hub_engine,
                &[ndn_cert::rdr_prefix(&ns())],
                &root.engine,
                &[],
            );
            Some(hearing_nacker(&hub_engine, &ns()))
        }
        // Every Interest for the person key's grant sets is Nacked at once,
        // and heard; the rest reaches the root.
        HubReach::StaleSet => Some(hearing_nacker(&hub_engine, &set)),
    };
    ndn_namespace::refresh::refresh_contexts(&hub_p, Some(ns()))
        .await
        .expect("the hub refreshes");
    assert_eq!(
        hub_p.keyring().version_of(&ns()),
        Some(made_kit.version),
        "the hub took the kit's version"
    );
    if let Some((nacker, heard)) = heard {
        // Its follow asked for the person key's newest grant set, then for
        // the one the version names, by its exact name (and, reaching only
        // the contexts, for the escrow key's certificate): each Nacked, and
        // no set is asked for after. Then the Hub reaches the root again:
        // once each Nack has come, for an Interest whose Nack finds another
        // route goes over that one, and brings what the Hub is to lack.
        let own = hub_p.publisher().expect("the hub publishes").face().0;
        let pending = |name: &Name| {
            use ndn_store::PitKeyDiscriminator::{Classical, Past};
            let pit = hub_engine.pit();
            [Past(own), Classical]
                .into_iter()
                .any(|kind| pit.with_named_entry(name, kind, |_| ()).is_some())
        };
        let escrow = made_kit.escrow.clone().expect("escrow listed");
        let ctx = hub_p.keyring().held(&ns()).unwrap();
        let named = ctx
            .keys_with_role(KeyRole::GRANT_SET)
            .next()
            .expect("the kit's version names a grant set");
        until(
            "the hub's follow asked for the grant set and escrow certificate",
            || {
                let heard = heard.lock();
                heard.contains(named)
                    && (reach == HubReach::StaleSet || heard.iter().any(|n| n.has_prefix(&escrow)))
                    && !heard.iter().any(pending)
            },
        )
        .await;
        match reach {
            HubReach::StaleSet => {
                hub_engine.fib().remove_nexthop(&set, nacker);
                until("the hub keeps the escrow certificate", || {
                    kept_enc_names(hub_dir.path())
                        .iter()
                        .any(|n| n.has_prefix(&escrow))
                })
                .await;
            }
            _ => {
                hub_engine.fib().remove_nexthop(&ns(), nacker);
                join(&hub_engine, &[ns()], &root.engine, &[]);
            }
        }
    }
    let before = agreed(dir.path(), std::slice::from_ref(&key));
    assert!(before[0].is_ok(), "the root device agrees: {before:?}");
    KitThenLoss {
        root: Some(root),
        root_dir: dir,
        hub_dir,
        hub: hub_p,
        hub_engine,
        _kit_dir: kit_dir,
        words: made_kit
            .words
            .as_ref()
            .map(|w| w.to_words().to_string())
            .unwrap_or_default(),
        kit: kit_spec,
        envelope: made.fingerprint_link.clone(),
        link,
        key,
        escrow: made_kit.escrow.clone().expect("escrow listed"),
        before,
    }
}

/// [`nacker`] under `prefix`, recording the name of every Interest it
/// Nacks.
fn hearing_nacker(
    engine: &ForwarderEngine,
    prefix: &Name,
) -> (ndn_transport::FaceId, Arc<Mutex<Vec<Name>>>) {
    let id = engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(id, 64);
    engine.add_face(face, CancellationToken::new());
    engine.fib().add_nexthop(prefix, id, 0);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let producer = ndn_app::Producer::from_handle(handle, prefix.clone());
    let record = Arc::clone(&heard);
    tokio::spawn(async move {
        let _ = producer
            .serve(move |interest, responder| {
                record.lock().push((*interest.name).clone());
                async move {
                    let _ = responder.nack(ndn_packet::NackReason::NoRoute).await;
                }
            })
            .await;
    });
    (id, heard)
}

fn sorted(names: impl IntoIterator<Item = Name>) -> Vec<Name> {
    let mut names: Vec<Name> = names.into_iter().collect();
    names.sort();
    names
}

impl KitThenLoss {
    /// The grant set the version the Hub holds names.
    fn named_set(&self) -> Name {
        let ctx = self.hub.keyring().held(&ns()).unwrap();
        ctx.keys_with_role(KeyRole::GRANT_SET)
            .next()
            .expect("the kit's version names a grant set")
            .clone()
    }

    /// What the Hub says it lacks.
    fn hub_lacks(&self) -> Vec<Name> {
        sorted(ndn_namespace::enc_device::missing_packets(&self.hub))
    }

    /// Of a Hub that keeps everything: each packet its store loses is named,
    /// and nothing else is; the root device, which makes them, lacks none.
    /// The store is as before afterwards.
    fn each_lost_packet_is_named(&self, kind: Kind) {
        let root = &self.root.as_ref().unwrap().p;
        assert!(ndn_namespace::enc_device::missing_packets(root).is_empty());
        let store = PibContextStore::new(self.hub_dir.path());
        let grants = grants_of(&self.key);
        let mut lost = 0;
        for name in kept_enc_names(self.hub_dir.path()) {
            let named = if name == self.named_set() {
                name.clone()
            } else if name.has_prefix(&grants) {
                assert_eq!(name.len(), grants.len() + 1, "a grant: {name}");
                name.clone()
            } else if name.has_prefix(&self.key) {
                self.key.clone()
            } else if name.has_prefix(&self.escrow) {
                self.escrow.clone()
            } else {
                // An issuer's certificate, kept beside them.
                continue;
            };
            let wire = store
                .stored_enc_packets(&ns())
                .unwrap()
                .into_iter()
                .find(|wire| *Data::decode(wire.clone()).unwrap().name == name)
                .unwrap();
            store.forget_enc_packet(&ns(), &name).unwrap();
            assert_eq!(self.hub_lacks(), [named], "{kind:?}: {name}");
            store.persist_enc_packet(&ns(), &wire).unwrap();
            assert_eq!(self.hub_lacks(), [], "{kind:?}: {name}");
            lost += 1;
        }
        assert!(lost >= 5, "two certificates, a set and two grants: {lost}");
    }

    /// Every device of Bob is lost: the root stops, and the Hub's link to
    /// it goes down with it.
    async fn lose_every_device(&mut self) {
        self.root.take().unwrap().stop().await;
        drop_upstream(&self.hub_engine);
    }

    /// Recover onto the empty directory `pib` over the network: a new
    /// computer whose only route is the recovery's first contact with the
    /// Hub, routing `prefixes`. An ordinary namespace's link is adopted
    /// first over the same first contact, as the person's agent does.
    async fn recover_onto(
        &self,
        pib: &Path,
        prefixes: Vec<Name>,
        without_escrow: bool,
    ) -> Result<ndn_namespace::root::recover::Recovered, RootError> {
        let (mut running, _engine) = replacement(pib, None).await;
        running.hub = Some(FirstContact {
            hub: self.hub_engine.clone(),
            prefixes,
        });
        let held = running
            .p
            .as_ref()
            .unwrap()
            .keyring()
            .version_of(&ns())
            .is_some();
        if !self.link.is_self_certifying() && !held {
            let Ok(Reach::Running(session)) = running.reach().await else {
                unreachable!()
            };
            let links = session.route(&ns(), &[]).await.unwrap();
            ndn_namespace::keep::adopt_link(running.p.as_ref().unwrap(), &self.link)
                .await
                .expect("the new computer adopts the link");
            session.unroute(&ns(), &links).await;
        }
        let secrets = Secrets::default();
        *secrets.words.lock() = Some(self.words.clone());
        let mut request = recover_request(pib, &self.envelope);
        request.kit = self.kit.clone();
        request.from = RecoverFrom::Network {
            endpoints: vec!["127.0.0.1:9".parse().unwrap()],
        };
        request.from_held = false;
        request.without_escrow = without_escrow;
        ndn_namespace::root::recover::recover(request, &running, &secrets).await
    }
}

/// R52 (gap 1): once the root device has published the version listing
/// the escrow key, with no rotation after it, the Hub keeps the escrow
/// key's certificate and every grant the root serves (the escrow grants
/// among them): taken as it takes the version, and, when its follow then
/// reached nothing, by the next periodic check ([`ensure_current`]), which
/// follows a namespace whose held version lists a key whose packets this
/// node lacks.
///
/// [`ensure_current`]: ndn_namespace::enc_device::ensure_current
#[tokio::test(flavor = "multi_thread")]
async fn r52_the_hub_keeps_the_escrow_packets_with_no_rotation() {
    for kind in KINDS {
        let mut s = kit_then_loss(kind, KitFormat::Words, HubReach::All).await;
        let (root, hub) = (
            s.root_dir.path().to_path_buf(),
            s.hub_dir.path().to_path_buf(),
        );
        let escrow = s.escrow.clone();
        until(
            "the hub keeps every packet the root serves, the escrow certificate among them",
            || keeps_all(&root, &hub) && kept_enc_names(&hub).iter().any(|n| n.has_prefix(&escrow)),
        )
        .await;
        s.lose_every_device().await;

        let mut s = kit_then_loss(kind, KitFormat::Words, HubReach::VersionAlone).await;
        let (root, hub) = (
            s.root_dir.path().to_path_buf(),
            s.hub_dir.path().to_path_buf(),
        );
        assert!(
            !kept_enc_names(&hub).iter().any(|n| n.has_prefix(&s.escrow)),
            "{kind:?}: the hub's follow reached nothing as it took the version"
        );
        let named = s.named_set();
        assert_eq!(s.hub_lacks(), sorted([named, s.escrow.clone()]), "{kind:?}");
        let missing = ndn_namespace::enc_device::ensure_current(&s.hub).await;
        assert!(missing.is_empty(), "{kind:?}: {missing:?}");
        assert_eq!(s.hub_lacks(), [], "{kind:?}");
        assert!(
            keeps_all(&root, &hub) && kept_enc_names(&hub).iter().any(|n| n.has_prefix(&s.escrow)),
            "{kind:?}: the periodic check kept every packet the root serves: {:?} of {:?}",
            kept_enc_names(&hub),
            kept_enc_names(&root)
        );
        s.each_lost_packet_is_named(kind);
        // Holding them all, the next check fetches nothing again.
        drop_upstream(&s.hub_engine);
        let heard = hearing_nacker(&s.hub_engine, &ns()).1;
        ndn_namespace::enc_device::ensure_current(&s.hub).await;
        assert!(heard.lock().is_empty(), "{kind:?}: {:?}", heard.lock());
        s.lose_every_device().await;
    }
}

/// R53 gap 2: a Hub that took the kit's version and the escrow key's
/// certificate but still keeps the grant set from before the kit (the new
/// one did not reach it) learns from the version itself that a newer set
/// exists: the version names the grant set current when it was signed
/// (KeyRole 5), so the periodic check ([`ensure_current`]) follows it and
/// keeps that set and its grants, the escrow grant among them. Nothing is
/// timed: the check runs once.
///
/// [`ensure_current`]: ndn_namespace::enc_device::ensure_current
#[tokio::test(flavor = "multi_thread")]
async fn r53_a_hub_keeping_a_stale_grant_set_follows_the_version_to_the_newest() {
    for kind in KINDS {
        let mut s = kit_then_loss(kind, KitFormat::Words, HubReach::StaleSet).await;
        let (root, hub) = (
            s.root_dir.path().to_path_buf(),
            s.hub_dir.path().to_path_buf(),
        );
        assert_eq!(s.hub_lacks(), [s.named_set()], "{kind:?}");
        let missing = ndn_namespace::enc_device::ensure_current(&s.hub).await;
        assert!(missing.is_empty(), "{kind:?}: {missing:?}");
        assert!(
            keeps_all(&root, &hub),
            "{kind:?}: the check followed the version to the newest set and its grants: {:?} of \
             {:?}",
            kept_enc_names(&hub),
            kept_enc_names(&root)
        );
        s.lose_every_device().await;
    }
}

/// R53 review F2: a node answering the newest-set Interest with a forged
/// set at the highest version does not stop a Hub keeping a stale set from
/// following the version: the forged set fails validation, so the Hub
/// fetches the set the version names by its exact name (routed to the root
/// here) and keeps it and its grants.
#[tokio::test(flavor = "multi_thread")]
async fn r53_a_forged_newest_set_does_not_hide_the_named_one() {
    let mut s = kit_then_loss(KINDS[0], KitFormat::Words, HubReach::StaleSet).await;
    let (root, hub) = (
        s.root_dir.path().to_path_buf(),
        s.hub_dir.path().to_path_buf(),
    );
    let sets = grants_of(&s.key).append_component(ndn_packet::NameComponent::keyword(
        Bytes::from_static(b"set"),
    ));
    let named = s.named_set();
    assert!(named.has_prefix(&sets), "{named} names a set of {}", s.key);
    mallory(
        &s.hub_engine,
        &sets,
        forged(sets.clone().append_version(u64::MAX), &[7u8; 16]).await,
    );
    join(
        &s.hub_engine,
        std::slice::from_ref(&named),
        &s.root.as_ref().unwrap().engine,
        &[],
    );
    ndn_namespace::enc_device::ensure_current(&s.hub).await;
    assert!(
        kept_enc_names(&hub).contains(&named) && keeps_all(&root, &hub),
        "the hub followed the version to {named} and its grants: {:?} of {:?}",
        kept_enc_names(&hub),
        kept_enc_names(&root)
    );
    s.lose_every_device().await;
}

/// R52: a kit made with escrow, every device lost with no rotation in
/// between, recovered onto an empty computer over the network (its only
/// route the recovery's first contact with the Hub): `agree` with the old
/// person key answers what the root device answered before. Both
/// namespace kinds, word and file kits.
#[tokio::test(flavor = "multi_thread")]
async fn r52_an_escrow_kit_with_no_rotation_recovers_onto_an_empty_computer() {
    for kind in KINDS {
        for format in [KitFormat::Words, KitFormat::File] {
            let mut s = kit_then_loss(kind, format, HubReach::All).await;
            let hub = s.hub_dir.path().to_path_buf();
            let escrow = s.escrow.clone();
            // What the Hub takes in normal operation, by state.
            until("the hub keeps the escrow certificate", || {
                kept_enc_names(&hub).iter().any(|n| n.has_prefix(&escrow))
            })
            .await;
            s.lose_every_device().await;
            let new = tempfile::tempdir().unwrap();
            s.recover_onto(new.path(), ndn_cert::recovery_prefixes(&ns()), false)
                .await
                .unwrap_or_else(|e| panic!("{kind:?} {format:?}: {e:?}"));
            assert_eq!(
                agreed(new.path(), std::slice::from_ref(&s.key)),
                s.before,
                "{kind:?} {format:?}: agree answers as before the loss"
            );
            // Review F2: the recovered device, running no CA yet, served
            // what the recovery signed before it announced the versions:
            // nothing is left in its outbox.
            let left = PibContextStore::new(new.path())
                .take_enc_outbox(&ns())
                .unwrap();
            assert!(
                left.is_empty(),
                "{kind:?} {format:?}: {} packets left in the outbox",
                left.len()
            );
        }
    }
}

/// Review M3: a kit made with escrow and a rotation after it, both while no
/// grant set could be kept: neither key was granted to escrow. The root
/// device's next start grants it the rotated-away key as well as the
/// current one, so with every device lost the kit opens both.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn m3_the_start_pass_grants_escrow_every_held_key() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    // No set can be written, and none reads as absent: as on a phone.
    let sets = dir.path().join("enc/grants");
    let mode = |mode| std::fs::set_permissions(&sets, std::fs::Permissions::from_mode(mode));
    std::fs::create_dir_all(&sets).unwrap();
    mode(0o500).unwrap();
    let made = init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let first = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let made_kit = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, true),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    revoke(&root, &phone.identity, &root.running()).await;
    let second = current(&root.held());
    assert_ne!(first, second);
    root.stop().await;

    mode(0o700).unwrap();
    let root = Root::start(dir.path()).await;
    let before = agreed(dir.path(), &[first.clone(), second.clone()]);
    assert!(before.iter().all(Result::is_ok), "{before:?}");
    // Another pass has nothing left to grant.
    let served = kept_enc_names(dir.path());
    root.enc.pass().await;
    assert_eq!(kept_enc_names(dir.path()), served);

    let hub_dir = tempfile::tempdir().unwrap();
    let (hub, hub_engine) = replacement(hub_dir.path(), Some(&root.engine)).await;
    let link = ndn_cert::AnchorLink::from_envelope(&made.fingerprint_link).unwrap();
    let hub = hub.p.unwrap();
    ndn_namespace::keep::adopt_link(&hub, &link)
        .await
        .expect("the hub adopts");
    let mut s = KitThenLoss {
        root: Some(root),
        root_dir: dir,
        hub_dir,
        hub,
        hub_engine,
        _kit_dir: tempfile::tempdir().unwrap(),
        words: made_kit.words.as_ref().unwrap().to_words().to_string(),
        kit: KitSpec::Words,
        envelope: made.fingerprint_link.clone(),
        link,
        key: first.clone(),
        escrow: made_kit.escrow.clone().expect("escrow listed"),
        before,
    };
    until("the hub keeps every packet the root serves", || {
        keeps_all(s.root_dir.path(), s.hub_dir.path())
    })
    .await;
    s.lose_every_device().await;
    let new = tempfile::tempdir().unwrap();
    s.recover_onto(new.path(), ndn_cert::recovery_prefixes(&ns()), false)
        .await
        .expect("recovered");
    assert_eq!(
        agreed(new.path(), &[first, second]),
        s.before,
        "the kit opens the rotated-away key too"
    );
}

/// The file a root device at `pib` keeps `key`'s grant set in: a line per
/// recipient. The PIB holds one namespace.
fn set_file(pib: &Path, key: &Name) -> PathBuf {
    let sets = std::fs::read_dir(pib.join("enc/grants"))
        .unwrap()
        .next()
        .expect("one namespace's sets")
        .unwrap();
    sets.path()
        .join(String::from_utf8(kid(key).value.to_vec()).unwrap())
}

/// Review M6: the running root device still holds an old version while the
/// PIB stores a newer one that revokes a member and the escrow kit. A pass
/// that makes the old key's set anew grants it to neither, though the version
/// held lists both, and the new keys to neither.
#[tokio::test(flavor = "multi_thread")]
async fn m6_a_pass_on_an_old_version_grants_nothing_the_stored_one_revokes() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let made = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, true),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    let escrow = made.escrow.clone().expect("escrow listed").to_string();
    let first = current(&root.held());
    let old = root.p.keyring().version_of(&ns());

    // Both revoked as with no device running: stored, not taken by it.
    let unreached = Running {
        pib: dir.path().to_path_buf(),
        p: None,
        hub: None,
    };
    let second = ndn_namespace::root::kit::revoke(
        dir.path(),
        None,
        &made.key,
        Some(&ns()),
        Ending::none(),
        &unreached,
        &Secrets::default(),
    )
    .await
    .expect("the kit is revoked")
    .enc
    .expect("rotated")
    .key;
    revoke(&root, &phone.identity, &unreached).await;
    let third = current(&root.held());
    assert_eq!(root.p.keyring().version_of(&ns()), old);
    assert!(root.held().is_revoked(&n(&escrow)));

    std::fs::remove_file(set_file(dir.path(), &first)).unwrap();
    root.enc.pass().await;
    let sets: Vec<String> = [&first, &third]
        .map(|key| std::fs::read_to_string(set_file(dir.path(), key)).unwrap())
        .into();
    for set in &sets {
        assert!(set.contains("/admin/desk/"), "{set}");
        assert!(
            !set.contains("/member/phone/") && !set.contains(&escrow),
            "{set}"
        );
    }
    let set = std::fs::read_to_string(set_file(dir.path(), &second)).unwrap();
    assert!(!set.contains(&escrow), "{set}");
    root.stop().await;
}

/// A version stored by the running root device runs a pass then, not hours
/// later: what a pass skipped while the version was not stored, or an
/// operation could not write, is granted at once.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_version_runs_a_pass() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let sets = set_file(dir.path(), &current(&root.held()));
    let sets = sets.parent().unwrap();
    let mode = |mode| std::fs::set_permissions(sets, std::fs::Permissions::from_mode(mode));
    mode(0o500).unwrap();
    revoke(&root, &phone.identity, &root.running()).await;
    let new = current(&root.held());
    // The pass that version ran is over: it could not write the set either.
    root.enc.pass().await;
    let set = set_file(dir.path(), &new);
    assert!(!set.exists());
    mode(0o700).unwrap();

    ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, false),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("a kit");
    until("the stored version ran a pass", || set.exists()).await;
    root.stop().await;
}

/// Runs a pass of the running root device while an operation waits for a
/// secret, counting them.
struct PassWhileAsked(RootEnc, std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl SecretSource for PassWhileAsked {
    async fn secret(&self, _: &SecretRequest) -> Result<RootSecret, RootError> {
        self.0.pass().await;
        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(RootSecret::new(b"pw".to_vec()))
    }
}

/// Review M6: the owner revokes a stolen escrow kit. The new person key is
/// kept before the root's passphrase is asked, and the running root device
/// still holds the version listing the kit's escrow key: a pass it runs
/// meanwhile, or later, seals the new key to nobody but its own devices.
#[tokio::test(flavor = "multi_thread")]
async fn m6_a_pass_during_a_kit_revocation_grants_it_nothing_new() {
    let dir = tempfile::tempdir().unwrap();
    init_with(dir.path(), Kind::Named, RootStoreChoice::SealedFile).await;
    let root = Root::start(dir.path()).await;
    let made = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, true),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    let escrow = made.escrow.clone().expect("escrow listed");
    let first = current(&root.held());
    let recipients = |key: &Name| std::fs::read_to_string(set_file(dir.path(), key)).unwrap();
    assert!(recipients(&first).contains(&escrow.to_string()));
    let waiting = PassWhileAsked(root.enc.clone(), Default::default());
    let gone = ndn_namespace::root::kit::revoke(
        dir.path(),
        None,
        &made.key,
        Some(&ns()),
        Ending::none(),
        &root.running(),
        &waiting,
    )
    .await
    .expect("revoked");
    assert_eq!(waiting.1.into_inner(), 1, "a pass ran during the wait");
    let new = gone.enc.expect("rotated").key;
    root.enc.pass().await;
    let listed = recipients(&new);
    assert!(listed.contains("/admin/desk/"), "{listed}");
    assert!(
        !listed.contains(&escrow.to_string()),
        "the new key is sealed to the stolen kit: {listed}"
    );
    root.stop().await;
}

/// R52: a recovery with an escrow kit whose network serves no escrow grant
/// (its first contact routes the trust contexts alone) is refused, naming
/// what is missing, rather than recovering while opening nothing.
#[tokio::test(flavor = "multi_thread")]
async fn r52_an_escrow_recovery_reaching_no_escrow_grant_is_refused() {
    for kind in KINDS {
        let mut s = kit_then_loss(kind, KitFormat::Words, HubReach::All).await;
        let hub = s.hub_dir.path().to_path_buf();
        let escrow = s.escrow.clone();
        until("the hub keeps the escrow certificate", || {
            kept_enc_names(&hub).iter().any(|n| n.has_prefix(&escrow))
        })
        .await;
        s.lose_every_device().await;
        let new = tempfile::tempdir().unwrap();
        let refused = s
            .recover_onto(new.path(), vec![ndn_cert::rdr_prefix(&ns())], false)
            .await
            .err()
            .unwrap_or_else(|| panic!("{kind:?}: recovered while opening nothing"));
        assert_eq!(
            refused.refusal.code, "escrow-grants-missing",
            "{kind:?}: {refused:?}"
        );
        assert!(
            refused.refusal.reason.contains(&s.key.to_string()),
            "{kind:?}: names the key: {}",
            refused.refusal.reason
        );
        let no_escrow_secret = |pib: &Path| {
            EncKeys::open(Arc::new(FilePib::open(pib, None).unwrap()))
                .held()
                .unwrap_or_default()
                .iter()
                .all(|(k, _)| !ndn_security::is_escrow_key_name(&ns(), k))
        };
        assert!(no_escrow_secret(new.path()), "{kind:?}: refused");
        // Told what is missing, the person recovers without escrow: it
        // proceeds, opening nothing through escrow.
        s.recover_onto(new.path(), vec![ndn_cert::rdr_prefix(&ns())], true)
            .await
            .unwrap_or_else(|e| panic!("{kind:?}: without escrow: {e:?}"));
        assert!(no_escrow_secret(new.path()), "{kind:?}: without escrow");
        assert!(
            agreed(new.path(), std::slice::from_ref(&s.key))[0].is_err(),
            "{kind:?}: the old key stays closed"
        );
    }
}

/// e7 (escrow off): a kit made without escrow opens no grant.
#[tokio::test(flavor = "multi_thread")]
async fn e7_a_kit_without_escrow_lists_no_escrow_key() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let none = Running {
        pib: dir.path().to_path_buf(),
        p: None,
        hub: None,
    };
    let made = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, false),
        Ending::none(),
        &none,
        &Secrets::default(),
    )
    .await
    .unwrap();
    assert!(made.escrow.is_none());
    let ctx = read_stored_context(dir.path(), &ns()).unwrap().unwrap().0;
    assert_eq!(ctx.keys_with_role(KeyRole::ESCROW).count(), 0);
    assert!(
        enc::status(dir.path(), None, Some(&ns()))
            .unwrap()
            .describe()
            .ends_with("escrow off")
    );
}

/// Interests out through a consumer of an engine.
struct Wire(ndn_app::Consumer);

impl ndn_cert::CaExchange for Wire {
    async fn express(&mut self, interest: Bytes) -> Result<Data, ndn_cert::CertError> {
        self.0
            .fetch_wire(interest, Duration::from_secs(4))
            .await
            .map_err(|e| ndn_cert::CertError::Transport(e.to_string()))
    }
}

/// Version N+1 of the namespace `made` made in `pib`, its schema as a
/// namespace made before 1d has it: the native rules without the person
/// key's (O, P, A, K, G); the LVS blob (certificate rules) as it is.
async fn downgrade_schema(dir: &Path, pib: &FilePib, made: &ndn_cert::PersistedNamespace) {
    let held = &made.init.context_data;
    let blobs: Vec<ndn_security::SchemaBlob> = made
        .init
        .context
        .published_schemas()
        .into_iter()
        .map(|b| {
            if b.format != ndn_security::SchemaFormat::NativeText {
                return b;
            }
            let text = String::from_utf8(b.body.to_vec()).unwrap();
            let old: Vec<&str> = text
                .lines()
                .filter(|l| {
                    !["32=obj", "32=pol", "32=acl", "32=key", "32=enc"]
                        .iter()
                        .any(|k| l.contains(k))
                })
                .collect();
            ndn_security::SchemaBlob {
                format: ndn_security::SchemaFormat::NativeText,
                body: Bytes::from(old.join("\n") + "\n"),
            }
        })
        .collect();
    let root = ndn_cert::RootStore::open_for(pib, &ns())
        .unwrap()
        .unwrap()
        .signer(None)
        .await
        .unwrap();
    let bump = ndn_cert::bump_context_schema(
        root.as_ref(),
        held,
        &blobs,
        made.init.context.enrollment_hint().unwrap(),
        None,
        None,
        true,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .expect("a narrower schema signs");
    ndn_cert::persist_context(dir, &bump.bump.context, &bump.bump.data).unwrap();
}

/// The key `device` signs with in Bob's namespace.
fn device_key(device: &Device) -> Name {
    let keys = device.vault.keys().unwrap();
    (keys.into_iter())
        .find(|k| k.has_prefix(&device.identity))
        .expect("enrolled")
}

/// Whether `device` takes older keys when it looks now.
async fn looks(device: &Device) {
    ndn_namespace::enc_device::ensure_current(&device.p).await;
}

/// A device the person approved after a removal reads what was sealed before it; one that came by
/// an invite alone gets the current key only, until the person lets it read older things. What a
/// removed device was given is served no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_the_person_let_in_gets_the_earlier_keys() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let old = current(&root.held());
    let lost = Device::new(&root.engine, "/home/bob/member/lost", true).await;
    lost.enroll(root.invite("member")).await;
    revoke(&root, &lost.identity, &root.running()).await;
    let new = current(&root.held());

    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    laptop.enroll_admin(&root).await;
    phone.enroll(root.invite("member")).await;
    root.enc.pass().await;
    looks(&laptop).await;
    looks(&phone).await;
    assert!(laptop.holds(&new) && phone.holds(&new));
    assert!(laptop.holds(&old), "approved by the person");
    assert!(!phone.holds(&old), "nobody approved it");

    let history = ndn_security::EncHistory::from_contexts(&[root.held()]);
    let eph = ndn_security::RecipientKey::from_bytes([7u8; 32]).public();
    let named = ndn_security::AgreeKey::Named(&old);
    assert!(laptop.keys.agree(named, &history, &eph, b"", b"").is_ok());

    let of_phone = device_key(&phone);
    ndn_namespace::older::let_read_older(&root.pib, &ns(), &of_phone).unwrap();
    root.enc.pass().await;
    looks(&phone).await;
    assert!(phone.holds(&old), "the person let it");

    let tv = Device::new(&root.engine, "/home/bob/guest/tv", true).await;
    tv.enroll(root.invite("guest")).await;
    let refused = ndn_namespace::older::let_read_older(&root.pib, &ns(), &device_key(&tv));
    assert!(refused.is_err(), "a guest is given nothing");

    let id = phone
        .delivery()
        .unwrap()
        .components()
        .last()
        .unwrap()
        .clone();
    let older = ns()
        .append_component(enc_component())
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"grant",
        )))
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"older",
        )))
        .append_component(id);
    assert!(laptop.fetch(older.clone(), true).await.is_some());
    revoke(&root, &phone.identity, &root.running()).await;
    root.enc.pass().await;
    let readers = ndn_namespace::older::readers_of_older(&root.pib, &ns()).unwrap();
    assert_eq!(readers, [device_key(&laptop)]);
    let served = PibContextStore::new(&root.pib)
        .stored_enc_packets(&ns())
        .unwrap();
    let served = |under: &Name| {
        (served.iter()).any(|w| Data::decode(w.clone()).unwrap().name.has_prefix(under))
    };
    assert!(
        !served(&older),
        "a removed device's packet stays on nobody's disk"
    );
    assert!(
        ndn_namespace::older::let_read_older(&root.pib, &ns(), &of_phone).is_err(),
        "a removed device is given nothing"
    );

    // The key that removal ended comes to the laptop too: it holds it since its pairing, and the
    // one made for the next device says every earlier one.
    let desk = Device::new(&root.engine, "/home/bob/admin/desk2", true).await;
    desk.enroll_admin(&root).await;
    looks(&desk).await;
    assert!(desk.holds(&old) && desk.holds(&new));
    root.stop().await;
}

/// Earlier keys are taken from the root device of the last pairing the person confirmed, known by
/// the bits of its key from that pairing's SUCCESS: from no other, whatever its name, nor because
/// another pairing ended; and by a device with no such note only with the key's certificate.
#[tokio::test(flavor = "multi_thread")]
async fn earlier_keys_come_from_the_root_device_the_code_led_to_alone() {
    use ndn_namespace::older::{Paired, PairedRoot};
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let old = current(&root.held());
    let lost = Device::new(&root.engine, "/home/bob/member/lost", true).await;
    lost.enroll(root.invite("member")).await;
    revoke(&root, &lost.identity, &root.running()).await;

    let tablet = Device::new(&root.engine, "/home/bob/admin/tablet", true).await;
    tablet.enroll_admin(&root).await;
    let desk = device_key_name(&n("/home/bob/admin/desk"));
    let pib = FilePib::open(&root.pib, None).unwrap();
    let bits = pib.get_signer(&desk).unwrap().public_key().unwrap();
    let real = PairedRoot {
        key: desk.clone(),
        digest: ndn_security::public_key_digest(&bits),
    };
    let paired = |d: &Device| PibContextStore::new(&d.vault.root).paired(&ns()).unwrap();
    assert_eq!(
        paired(&tablet).root.as_ref(),
        Some(&real),
        "its first pairing"
    );

    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    let store = PibContextStore::new(&laptop.vault.root);
    let other = |key: Name| Paired {
        root: Some(PairedRoot {
            key,
            digest: [7; 32],
        }),
        taken: 0,
        last: None,
    };
    store.keep_paired(&ns(), &other(desk)).unwrap();
    laptop.enroll_admin(&root).await;
    looks(&laptop).await;
    assert!(!laptop.holds(&old), "another key under the same name");
    assert!(
        laptop
            .p
            .paired_by_code(&ns(), &device_key(&tablet))
            .is_err()
    );
    laptop
        .p
        .paired_by_code(&ns(), &device_key(&laptop))
        .unwrap();
    assert_eq!(paired(&laptop).root, Some(real));
    looks(&laptop).await;
    assert!(laptop.holds(&old));

    // A false key it held under that name gives way to the one that the certificate names.
    let false_one = ndn_security::RecipientKey::from_bytes([9; 32]);
    let pib = FilePib::open(&laptop.vault.root, None).unwrap();
    pib.store_secret(&old, false_one.expose()).unwrap();
    looks(&laptop).await;
    assert_ne!(&pib.secret(&old).unwrap().unwrap()[..], false_one.expose());

    // Neither is lost, whatever comes first: both are there to be tried.
    let ids = |keys: &EncKeys| -> Vec<ndn_security::KeyId> {
        let of = keys.person_keys(&ns()).unwrap().into_iter();
        of.filter(|(k, _)| *k == old).map(|(_, id)| id).collect()
    };
    let false_id = ndn_security::KeyId::of(&false_one.public());
    assert!(ids(&laptop.keys).contains(&false_id) && ids(&laptop.keys).len() == 2);

    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    assert_eq!(paired(&phone), Paired::default(), "nobody compared digits");
    ndn_namespace::older::let_read_older(&root.pib, &ns(), &device_key(&phone)).unwrap();
    root.enc.pass().await;
    looks(&phone).await;
    assert!(phone.holds(&old), "its certificate validates");
    root.stop().await;
}

/// A root device recovered on an empty computer from a kit without escrow gets the earlier keys
/// from a device paired with it again, and gives them to the next one. It takes none from a device
/// nobody approved, and a device hands none to a root device it wasn't paired with.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_hands_the_earlier_keys_up_to_a_recovered_root_device() {
    let dir = tempfile::tempdir().unwrap();
    let made = init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let first = current(&root.held());
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let lost = Device::new(&root.engine, "/home/bob/member/lost", true).await;
    lost.enroll(root.invite("member")).await;
    revoke(&root, &lost.identity, &root.running()).await;
    let kit = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, false),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("a kit");
    let words = kit.words.as_ref().unwrap().to_words().to_string();
    laptop.refresh().await;
    phone.refresh().await;
    let second = current(&root.held());
    until("both devices hold the second key", || {
        laptop.holds(&second) && phone.holds(&second)
    })
    .await;
    let (held, data) = read_stored_context(dir.path(), &ns()).unwrap().unwrap();
    root.stop().await;

    let new_dir = tempfile::tempdir().unwrap();
    let (running, _) = replacement(new_dir.path(), None).await;
    let p = running.p.as_ref().unwrap();
    PibContextStore::new(new_dir.path())
        .persist(&held, &data)
        .unwrap();
    p.keyring().adopt(Arc::new(held)).unwrap();
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words);
    let link = made.fingerprint_link.clone();
    let request = recover_request(new_dir.path(), &link);
    ndn_namespace::root::recover::recover(request, &running, &secrets)
        .await
        .expect("recovered");

    let root = Root::start(new_dir.path()).await;
    let root_holds = |key: &Name| {
        let keys = EncKeys::open(Arc::new(FilePib::open(new_dir.path(), None).unwrap()));
        keys.held().unwrap().iter().any(|(k, _)| k == key)
    };
    for device in [&laptop, &phone] {
        rejoin(device.p.engine(), &root.engine, &device.identity);
        device.refresh().await;
    }
    let signer = |d: &Device| d.vault.signer(&device_key(d)).unwrap();
    // What its first pairing noted is the lost root device.
    let stale = laptop.p.paired_by_code(&ns(), &device_key(&laptop));
    assert!(stale.is_err());

    // Another device approved there: the root device serves what hand-ups are sealed to.
    let desk = Device::new(&root.engine, "/home/bob/admin/desk2", true).await;
    desk.enroll_admin(&root).await;
    root.enc.pass().await;
    let refused = laptop.p.hand_up_older(&ns(), signer(&laptop)).await;
    assert!(refused.unwrap_err().contains("not the root device"));

    // Paired again by a code: approved there.
    let ndn_cert::report::EnrollOutcome::Pending(pending) =
        laptop.enroll_with(root.invite("admin"), true).await
    else {
        panic!("an admin waits for the approval");
    };
    laptop.approved(&root, pending).await;
    let newest = laptop.vault.keys().unwrap().into_iter();
    let newest = newest.filter(|k| k.has_prefix(&laptop.identity));
    let readers = ndn_namespace::older::readers_of_older(&root.pib, &ns()).unwrap();
    let key = newest
        .into_iter()
        .find(|k| readers.contains(k))
        .expect("noted");
    laptop.p.paired_by_code(&ns(), &key).unwrap();
    let of = |d: &Device| PibContextStore::new(&d.vault.root);
    let theirs = of(&laptop).paired(&ns()).unwrap();
    of(&phone).keep_paired(&ns(), &theirs).unwrap();
    assert_eq!(phone.p.hand_up_older(&ns(), signer(&phone)).await, Ok(2));
    root.enc.pass().await;
    assert!(!root_holds(&first), "nobody approved the phone there");

    // Whoever hands something up first keeps nobody out: these bits are false.
    let ids = |keys: &EncKeys| -> Vec<ndn_security::KeyId> {
        let of = keys.person_keys(&ns()).unwrap().into_iter();
        of.filter(|(k, _)| *k == first).map(|(_, id)| id).collect()
    };
    let root_keys = EncKeys::open(Arc::new(FilePib::open(new_dir.path(), None).unwrap()));
    let real = ids(&laptop.keys);
    let pib = FilePib::open(&desk.vault.root, None).unwrap();
    pib.store_secret(&first, &[9; 32]).unwrap();
    assert_eq!(desk.p.hand_up_older(&ns(), signer(&desk)).await, Ok(1));
    root.enc.pass().await;
    assert_eq!(ids(&root_keys), ids(&desk.keys));

    let signed = laptop.vault.signer(&key).unwrap();
    // It may have been given the false ones meanwhile, and hands them up too.
    assert!(laptop.p.hand_up_older(&ns(), signed).await.unwrap() >= 2);
    root.enc.pass().await;
    assert_eq!(ids(&root_keys).len(), 2, "both stand");
    assert!(ids(&root_keys).contains(&real[0]));
    assert!(root_holds(&first) && root_holds(&second), "handed up");

    looks(&desk).await;
    assert!(
        ids(&desk.keys).contains(&real[0]) && desk.holds(&second),
        "and given to the next one"
    );

    // A device let in by mistake hands up more: other bits for the first key, and keys it made
    // up. No key is lost by it, on the root device or on one paired later, before it is removed
    // or after.
    let thief = Device::new(&root.engine, "/home/bob/admin/thief", true).await;
    thief.enroll_admin(&root).await;
    let pib = FilePib::open(&thief.vault.root, None).unwrap();
    pib.store_secret(&first, &[8; 32]).unwrap();
    for _ in 0..5 {
        let made_up = ndn_security::enc_key_name(&ns()).unwrap();
        thief.keys.generate(&made_up).unwrap();
    }
    let handed = thief.p.hand_up_older(&ns(), signer(&thief)).await.unwrap();
    assert!(handed >= 6);
    root.enc.pass().await;
    assert_eq!(ids(&root_keys).len(), 3);
    assert!(ids(&root_keys).contains(&real[0]));

    let all_of = |d: &Device| d.keys.person_keys(&ns()).unwrap().len();
    let tablet = Device::new(&root.engine, "/home/bob/admin/tablet", true).await;
    tablet.enroll_admin(&root).await;
    root.enc.pass().await;
    looks(&tablet).await;
    assert!(ids(&tablet.keys).contains(&real[0]) && tablet.holds(&second));
    assert!(all_of(&tablet) > 5, "with what the other made up");

    revoke(&root, &thief.identity, &root.running()).await;
    root.enc.pass().await;
    assert!(ids(&root_keys).contains(&real[0]));
    let tv = Device::new(&root.engine, "/home/bob/admin/tv", true).await;
    tv.enroll_admin(&root).await;
    root.enc.pass().await;
    looks(&tv).await;
    assert!(ids(&tv.keys).contains(&real[0]) && tv.holds(&second));
    root.stop().await;
}

/// Bits put in first by a device let in by mistake: the true key handed up later stands beside
/// them on the root device and comes to the next one. A device back without a code, whose noted
/// root device is gone, takes what a certificate vouches for from the new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_false_earlier_key_keeps_no_true_one_out() {
    use ndn_namespace::older::{Paired, PairedRoot};
    let dir = tempfile::tempdir().unwrap();
    init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let old = current(&root.held());
    let lost = Device::new(&root.engine, "/home/bob/member/lost", true).await;
    lost.enroll(root.invite("member")).await;
    revoke(&root, &lost.identity, &root.running()).await;
    let signer = |d: &Device| d.vault.signer(&device_key(d)).unwrap();
    let ids = |keys: &EncKeys| -> Vec<ndn_security::KeyId> {
        let of = keys.person_keys(&ns()).unwrap().into_iter();
        of.filter(|(k, _)| *k == old).map(|(_, id)| id).collect()
    };
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    looks(&laptop).await;
    let real = ids(&laptop.keys)[0];

    // The root device has other bits under that name, as after an empty recovery it took them
    // from the first device that had any.
    let pib = FilePib::open(&root.pib, None).unwrap();
    pib.store_secret(&old, &[9; 32]).unwrap();
    let root_keys = EncKeys::open(Arc::new(pib));
    root.enc.pass().await;
    assert!(!ids(&root_keys).contains(&real));
    laptop
        .p
        .hand_up_older(&ns(), signer(&laptop))
        .await
        .unwrap();
    root.enc.pass().await;
    assert_eq!(ids(&root_keys).len(), 2);
    assert!(ids(&root_keys).contains(&real));
    let phone = Device::new(&root.engine, "/home/bob/admin/phone", true).await;
    phone.enroll_admin(&root).await;
    root.enc.pass().await;
    looks(&phone).await;
    assert!(ids(&phone.keys).contains(&real));

    // Its first packet may bring false bits, over a true one held: that one stays.
    let desk = Device::new(&root.engine, "/home/bob/member/desk2", true).await;
    desk.enroll(root.invite("member")).await;
    let gone = PairedRoot {
        key: n("/home/bob/admin/gone/KEY/1"),
        digest: [7; 32],
    };
    let store = PibContextStore::new(&desk.vault.root);
    let noted = Paired {
        root: Some(gone),
        ..Paired::default()
    };
    store.keep_paired(&ns(), &noted).unwrap();
    ndn_namespace::older::let_read_older(&root.pib, &ns(), &device_key(&desk)).unwrap();
    root.enc.pass().await;
    looks(&desk).await;
    assert_eq!(ids(&desk.keys), [real], "the certified one alone");
    root.stop().await;
}

/// A device let in by mistake gave false bits for an earlier key first, and no certificate names
/// the true ones: a kit made then, with escrow, is given both once the true ones come, and a
/// recovery with it alone, on an empty computer, holds both.
#[tokio::test(flavor = "multi_thread")]
async fn an_escrow_kit_brings_every_secret_held_for_an_earlier_key() {
    let dir = tempfile::tempdir().unwrap();
    let made = init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let first = current(&root.held());
    let lost = Device::new(&root.engine, "/home/bob/member/lost", true).await;
    lost.enroll(root.invite("member")).await;
    revoke(&root, &lost.identity, &root.running()).await;
    let laptop = Device::new(&root.engine, "/home/bob/admin/laptop", true).await;
    laptop.enroll_admin(&root).await;
    looks(&laptop).await;
    let ids = |keys: &EncKeys| -> Vec<ndn_security::KeyId> {
        let of = keys.person_keys(&ns()).unwrap().into_iter();
        of.filter(|(k, _)| *k == first).map(|(_, id)| id).collect()
    };
    let real = ids(&laptop.keys);
    assert_eq!(real.len(), 1);
    root.stop().await;

    let store = PibContextStore::new(dir.path());
    for wire in store.stored_enc_packets(&ns()).unwrap() {
        let name = (*Data::decode(wire).unwrap().name).clone();
        if name.has_prefix(&first) {
            store.forget_enc_packet(&ns(), &name).unwrap();
        }
    }
    let pib = FilePib::open(dir.path(), None).unwrap();
    pib.store_secret(&first, &[9; 32]).unwrap();
    let root_keys = EncKeys::open(Arc::new(pib));

    let root = Root::start(dir.path()).await;
    rejoin(laptop.p.engine(), &root.engine, &laptop.identity);
    let made_kit = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, true),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("an escrow kit");
    let signer = laptop.vault.signer(&device_key(&laptop)).unwrap();
    laptop.p.hand_up_older(&ns(), signer).await.unwrap();
    root.enc.pass().await;
    let both = ids(&root_keys);
    assert!(both.len() == 2 && both.contains(&real[0]), "{both:?}");
    let served = kept_enc_names(dir.path());
    root.enc.pass().await;
    assert_eq!(
        kept_enc_names(dir.path()),
        served,
        "nothing is granted twice"
    );

    let new = tempfile::tempdir().unwrap();
    let (running, _) = replacement(new.path(), Some(&root.engine)).await;
    let link = ndn_cert::AnchorLink::from_envelope(&made.fingerprint_link).unwrap();
    ndn_namespace::keep::adopt_link(running.p.as_ref().unwrap(), &link)
        .await
        .expect("adopts");
    // The grants of the first key and the set that lists them.
    let of_first: Vec<Name> = kept_enc_names(dir.path())
        .into_iter()
        .filter(|n| n.components().contains(first.components().last().unwrap()))
        .collect();
    until("the new computer keeps what the first key has", || {
        let kept = kept_enc_names(new.path());
        of_first.iter().all(|n| kept.contains(n))
    })
    .await;
    assert!(
        !kept_enc_names(new.path())
            .iter()
            .any(|n| n.has_prefix(&first)),
        "no certificate names its bits"
    );
    root.stop().await;

    let secrets = Secrets::default();
    *secrets.words.lock() = Some(made_kit.words.as_ref().unwrap().to_words().to_string());
    let request = recover_request(new.path(), &made.fingerprint_link);
    ndn_namespace::root::recover::recover(request, &running, &secrets)
        .await
        .expect("recovered");
    let keys = EncKeys::open(Arc::new(FilePib::open(new.path(), None).unwrap()));
    let mut brought = ids(&keys);
    let mut want = both;
    brought.sort_by_key(|id| id.0);
    want.sort_by_key(|id| id.0);
    assert_eq!(brought, want);
    // Neither passes for the new root device's own in what the next kit gets.
    let notes = new.path().join("enc/older");
    let notes = std::fs::read_dir(notes).unwrap().next().unwrap().unwrap();
    let handed = std::fs::read_to_string(notes.path().join("handed")).unwrap();
    let escrow = made_kit.escrow.unwrap().to_string();
    assert_eq!(handed.lines().filter(|l| l.ends_with(&escrow)).count(), 2);
}

fn root_delivery_prefix() -> Name {
    ns().append_component(enc_component())
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"grant",
        )))
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"older",
        )))
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"root",
        )))
}

fn paired_to_root(pib_dir: &Path, device_identity: &Name) -> ndn_namespace::older::Paired {
    let pib = FilePib::open(pib_dir, None).unwrap();
    let prefix = device_identity.clone().append("KEY");
    let key = pib
        .list_keys()
        .unwrap()
        .into_iter()
        .find(|k| k.has_prefix(&prefix))
        .expect("root device key");
    let bits = pib.get_signer(&key).unwrap().public_key().unwrap();
    ndn_namespace::older::Paired {
        root: Some(ndn_namespace::older::PairedRoot {
            key,
            digest: ndn_security::public_key_digest(&bits),
        }),
        taken: 0,
        last: None,
    }
}

/// A device approved via `ask_again` (no `ENC_DELIVERY` in NEW) is noted for older keys,
/// `<ns>/32=enc/32=grant/32=older/32=root` is served at once, `hand_up_older` succeeds, and
/// `RootEnc::pass` takes the handed-up earlier keys.
#[tokio::test(flavor = "multi_thread")]
async fn ask_again_approves_device_for_older_keys_and_serves_root_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let made = init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let first = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let lost = Device::new(&root.engine, "/home/bob/member/lost", true).await;
    lost.enroll(root.invite("member")).await;
    revoke(&root, &lost.identity, &root.running()).await;
    let second = current(&root.held());
    let kit = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, false),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("a kit");
    let words = kit.words.as_ref().unwrap().to_words().to_string();
    phone.refresh().await;
    until("phone holds both keys", || {
        phone.holds(&first) && phone.holds(&second)
    })
    .await;
    let phone_key = device_key(&phone);
    let (held, data) = read_stored_context(dir.path(), &ns()).unwrap().unwrap();
    root.stop().await;

    let new_dir = tempfile::tempdir().unwrap();
    let (running, _) = replacement(new_dir.path(), None).await;
    let p = running.p.as_ref().unwrap();
    PibContextStore::new(new_dir.path())
        .persist(&held, &data)
        .unwrap();
    p.keyring().adopt(Arc::new(held)).unwrap();
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words);
    let mut request = recover_request(new_dir.path(), &made.fingerprint_link);
    request.lost = Some(1_000);
    ndn_namespace::root::recover::recover(request, &running, &secrets)
        .await
        .expect("recovered");

    let root = Root::start(new_dir.path()).await;
    rejoin(phone.p.engine(), &root.engine, &phone.identity);
    phone.refresh().await;
    assert!(
        ndn_namespace::older::readers_of_older(&root.pib, &ns())
            .unwrap()
            .is_empty()
    );
    assert!(
        phone.fetch(root_delivery_prefix(), true).await.is_none(),
        "root delivery is not served before any device is approved"
    );

    let ndn_cert::report::EnrollOutcome::Pending(pending) =
        ndn_namespace::enroll::ask_again(&phone.p, &phone.vault, &phone_key)
            .await
            .expect("ask_again starts")
    else {
        panic!("ask_again waits for approval");
    };
    root.host
        .asked_again()
        .unwrap()
        .accept(&pending.code, "her")
        .unwrap();
    // Complete the approved `ask_again` request WITHOUT `ENC_DELIVERY`, matching the
    // no-delivery path in `CaState::with_grant`.
    let signer = phone.vault.signer(&phone_key).unwrap();
    let issued = ndn_identity::poll_approval_via_engine(
        phone.p.engine(),
        phone.p.keyring(),
        &ns(),
        &ns(),
        Arc::clone(&signer),
        Some(&pending.request),
        None,
        None,
        None,
        &ndn_identity::Asking::default(),
    )
    .await
    .expect("poll_approval succeeds");
    assert!(
        matches!(issued, ndn_cert::ApprovalPoll::Issued(_)),
        "ask_again must issue: {issued:?}"
    );
    let found = ndn_namespace::renewal::certified_again(&phone.p, &phone.vault)
        .await
        .expect("certified_again");
    assert_eq!(found.len(), 1);

    let readers = ndn_namespace::older::readers_of_older(&root.pib, &ns()).unwrap();
    assert!(
        readers.contains(&phone_key),
        "ask_again must note the approved device for older keys: {readers:?}"
    );
    assert!(
        phone.fetch(root_delivery_prefix(), true).await.is_some(),
        "root delivery must be served immediately at SUCCESS"
    );

    let paired = paired_to_root(new_dir.path(), &n("/home/bob/admin/laptop2"));
    PibContextStore::new(&phone.vault.root)
        .keep_paired(&ns(), &paired)
        .unwrap();
    let signer = phone.vault.signer(&phone_key).unwrap();
    assert_eq!(phone.p.hand_up_older(&ns(), signer).await, Ok(2));
    root.enc.pass().await;
    let root_keys = EncKeys::open(Arc::new(FilePib::open(new_dir.path(), None).unwrap()));
    let root_holds = |k: &Name| root_keys.held().unwrap().iter().any(|(h, _)| h == k);
    assert!(
        root_holds(&first) && root_holds(&second),
        "RootEnc::pass must take the handed-up earlier keys"
    );
    root.stop().await;
}

/// A `RunningDevice` wrapper that also supplies extra device certificates (e.g. a Hub's, which
/// `record_devices` does not store) and optionally refuses `N+1` at `hand_over`.
struct WithCerts {
    inner: Running,
    extra_certs: Vec<Certificate>,
    refuse_take: bool,
}

struct MaybeRefusingSession {
    inner: Session,
    refuse_take: bool,
}

#[async_trait::async_trait]
impl RunningDevice for WithCerts {
    fn address(&self) -> String {
        self.inner.address()
    }
    async fn collections(
        &self,
        lost: &[LostKey],
        new_enc: Option<&Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        self.inner.collections(lost, new_enc).await
    }
    fn collections_done(&self, signed: bool) {
        self.inner.collections_done(signed)
    }
    async fn device_certificates(&self, ns: &Name) -> Result<Vec<Certificate>, RootError> {
        let mut certs = self.inner.device_certificates(ns).await?;
        certs.extend(self.extra_certs.clone());
        Ok(certs)
    }
    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(match &self.inner.p {
            Some(p) => Reach::Running(Box::new(MaybeRefusingSession {
                inner: Session {
                    pib: self.inner.pib.clone(),
                    p: Arc::clone(p),
                    hub: self.inner.hub.clone(),
                },
                refuse_take: self.refuse_take,
            })),
            None => Reach::NotRunning {
                error: "nothing listens".into(),
            },
        })
    }
}

#[async_trait::async_trait]
impl DeviceSession for MaybeRefusingSession {
    async fn pib(&self) -> Result<PathBuf, RootError> {
        self.inner.pib().await
    }
    async fn take(&self, data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>> {
        if self.refuse_take {
            return Err(SinkError::Refused(TrustRefusal::new(
                code::UPDATE_REFUSED,
                "refused for test",
            )));
        }
        self.inner.take(data).await
    }
    async fn refresh(&self, namespace: &Name) -> Result<Option<ContextRefreshInfo>, RootError> {
        self.inner.refresh(namespace).await
    }
    async fn adopt(&self, adoption: &Adoption<'_>) -> Result<u64, RootError> {
        self.inner.adopt(adoption).await
    }
    async fn forget(&self, namespace: &Name) -> Result<(), RootError> {
        self.inner.forget(namespace).await
    }
    async fn route(
        &self,
        namespace: &Name,
        endpoints: &[std::net::SocketAddr],
    ) -> Result<Vec<RecoveryLink>, RootError> {
        self.inner.route(namespace, endpoints).await
    }
    async fn unroute(&self, namespace: &Name, links: &[RecoveryLink]) {
        self.inner.unroute(namespace, links).await
    }
}

/// Ticked `in_hand` devices in `recover`:
/// - a recovery undone before `hand_over` leaves no `older::notes` or `32=root` outbox packet;
/// - a ticked `Role::Node` Hub is never added to `older::notes` and does not publish `32=root`;
/// - a ticked `Member` IS added to `older::notes`, `32=root` is served right after `recover`, and
///   `hand_up_older` + `RootEnc::pass` succeed.
#[tokio::test(flavor = "multi_thread")]
async fn in_hand_recovery_approves_ticked_device_and_excludes_hub_and_undo() {
    let dir = tempfile::tempdir().unwrap();
    let made = init(dir.path()).await;
    let root = Root::start(dir.path()).await;
    let first = current(&root.held());
    let phone = Device::new(&root.engine, "/home/bob/member/phone", true).await;
    phone.enroll(root.invite("member")).await;
    let hub = Device::new(&root.engine, "/home/bob/node/hub", false).await;
    match hub.enroll(root.invite("node")).await {
        ndn_cert::report::EnrollOutcome::Enrolled(_) => {}
        ndn_cert::report::EnrollOutcome::Pending(pending) => hub.approved(&root, pending).await,
    }
    let lost = Device::new(&root.engine, "/home/bob/member/lost", true).await;
    lost.enroll(root.invite("member")).await;
    revoke(&root, &lost.identity, &root.running()).await;
    let second = current(&root.held());
    let kit = ndn_namespace::root::kit::create(
        kit(dir.path(), KitFormat::Words, false),
        Ending::none(),
        &root.running(),
        &Secrets::default(),
    )
    .await
    .expect("a kit");
    let words = kit.words.as_ref().unwrap().to_words().to_string();
    phone.refresh().await;
    until("phone holds both keys", || {
        phone.holds(&first) && phone.holds(&second)
    })
    .await;
    let phone_key = device_key(&phone);
    let phone_cert = phone.vault.issued_certificate(&phone_key).unwrap().unwrap();
    let hub_key = device_key(&hub);
    let hub_cert = hub.vault.issued_certificate(&hub_key).unwrap().unwrap();
    let (held, held_data) = read_stored_context(dir.path(), &ns()).unwrap().unwrap();
    root.stop().await;

    let hub_cert_parsed = Certificate::decode(&Data::decode(hub_cert.clone()).unwrap()).unwrap();
    let prepare_node = async |target_dir: &Path, refuse_take: bool| {
        let (running, engine) = replacement(target_dir, None).await;
        let p = running.p.as_ref().unwrap();
        PibContextStore::new(target_dir)
            .persist(&held, &held_data)
            .unwrap();
        let ctx = ndn_cert::open_signed_context(&held_data).unwrap().0;
        p.keyring().adopt(Arc::new(ctx)).unwrap();
        let cache = engine.security().unwrap().cert_cache_arc();
        for wire in [phone_cert.clone(), hub_cert.clone()]
            .into_iter()
            .chain(phone.vault.issuers())
        {
            cache.insert(Certificate::decode(&Data::decode(wire).unwrap()).unwrap());
        }
        ndn_namespace::enc_device::record_devices(p);
        let records = ndn_namespace::PibSuspectStore::new(target_dir);
        for (key, wire) in [(&phone_key, &phone_cert), (&hub_key, &hub_cert)] {
            let its = Certificate::decode(&Data::decode(wire.clone()).unwrap()).unwrap();
            let said = ndn_security::FirstVerified {
                name: key.clone().append("said"),
                implicit_digest: [1; 32],
                signed_digest: [2; 32],
                key_digest: ndn_security::public_key_digest(&its.public_key),
                at_ms: 500,
                seq: 1,
            };
            ndn_security::SuspectStore::put_record(&records, key, &said).unwrap();
        }
        let dev = WithCerts {
            inner: running,
            extra_certs: vec![hub_cert_parsed.clone()],
            refuse_take,
        };
        (dev, engine)
    };
    let has_root_delivery = |pib_dir: &Path| {
        let store = PibContextStore::new(pib_dir);
        let of = root_delivery_prefix();
        let stored = store.stored_enc_packets(&ns()).unwrap_or_default();
        let outbox = store.take_enc_outbox(&ns()).unwrap_or_default();
        stored
            .into_iter()
            .chain(outbox)
            .any(|w| Data::decode(w).is_ok_and(|d| d.name.has_prefix(&of)))
    };

    // (3c) Recovery refused at hand_over of N+1: leaves no older::notes and no 32=root packet.
    let undo_dir = tempfile::tempdir().unwrap();
    let (refusing, _undo_engine) = prepare_node(undo_dir.path(), true).await;
    let mut request = recover_request(undo_dir.path(), &made.fingerprint_link);
    request.lost = Some(1_000);
    request.in_hand = vec![phone_key.clone()];
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words.clone());
    assert!(
        ndn_namespace::root::recover::recover(request, &refusing, &secrets)
            .await
            .is_err()
    );
    assert!(
        ndn_namespace::older::readers_of_older(undo_dir.path(), &ns())
            .unwrap()
            .is_empty(),
        "undone recovery must leave no older::notes"
    );
    assert!(
        !has_root_delivery(undo_dir.path()),
        "undone recovery must leave no 32=root packet"
    );

    // (3a) Only a Role::Node Hub ticked: NOT added to older::notes, does NOT publish 32=root.
    let hub_only_dir = tempfile::tempdir().unwrap();
    let (running, _hub_engine) = prepare_node(hub_only_dir.path(), false).await;
    let mut request = recover_request(hub_only_dir.path(), &made.fingerprint_link);
    request.lost = Some(1_000);
    request.in_hand = vec![hub_key.clone()];
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words.clone());
    ndn_namespace::root::recover::recover(request, &running, &secrets)
        .await
        .expect("hub-only recovery succeeds");
    assert!(
        ndn_namespace::older::readers_of_older(hub_only_dir.path(), &ns())
            .unwrap()
            .is_empty(),
        "ticked Node Hub must not be noted for older keys"
    );
    assert!(
        !has_root_delivery(hub_only_dir.path()),
        "ticked Node Hub must not trigger publish_own"
    );

    // (2) Member phone ticked (alongside Hub): phone IS noted (Hub is NOT), 32=root is published
    // right after recover, and hand_up_older + RootEnc::pass succeed.
    let new_dir = tempfile::tempdir().unwrap();
    let (running, _new_engine) = prepare_node(new_dir.path(), false).await;
    let mut request = recover_request(new_dir.path(), &made.fingerprint_link);
    request.lost = Some(1_000);
    request.in_hand = vec![phone_key.clone(), hub_key.clone()];
    let secrets = Secrets::default();
    *secrets.words.lock() = Some(words);
    ndn_namespace::root::recover::recover(request, &running, &secrets)
        .await
        .expect("member+hub recovery succeeds");
    let readers = ndn_namespace::older::readers_of_older(new_dir.path(), &ns()).unwrap();
    assert_eq!(readers, vec![phone_key.clone()]);
    assert!(
        PibContextStore::new(new_dir.path())
            .stored_enc_packets(&ns())
            .unwrap()
            .into_iter()
            .any(|w| Data::decode(w).is_ok_and(|d| d.name.has_prefix(&root_delivery_prefix()))),
        "32=root must be drained and stored right after recover"
    );

    let root = Root::start(new_dir.path()).await;
    rejoin(phone.p.engine(), &root.engine, &phone.identity);
    phone.refresh().await;
    let found = ndn_namespace::renewal::certified_again(&phone.p, &phone.vault)
        .await
        .expect("certified_again");
    assert_eq!(found.len(), 1);
    assert!(
        phone.fetch(root_delivery_prefix(), true).await.is_some(),
        "32=root must be served"
    );
    let paired = paired_to_root(new_dir.path(), &n("/home/bob/admin/laptop2"));
    PibContextStore::new(&phone.vault.root)
        .keep_paired(&ns(), &paired)
        .unwrap();
    let signer = phone.vault.signer(&phone_key).unwrap();
    assert_eq!(phone.p.hand_up_older(&ns(), signer).await, Ok(2));
    root.enc.pass().await;
    let root_keys = EncKeys::open(Arc::new(FilePib::open(new_dir.path(), None).unwrap()));
    let root_holds = |k: &Name| root_keys.held().unwrap().iter().any(|(h, _)| h == k);
    assert!(
        root_holds(&first) && root_holds(&second),
        "RootEnc::pass must take the handed-up earlier keys"
    );
    root.stop().await;
}
