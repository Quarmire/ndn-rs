//! Recovering onto a device that holds nothing of the namespace (R45): the
//! running device is a [`Participant`] on an in-process engine using the
//! replacement PIB; the person's Hub is a publisher of another directory's
//! versions, reached once a route to it is made.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ndn_cert::report::{ContextRefreshInfo, code};
use ndn_cert::{KeysToEnd, RecoverySeed, RootSecret};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_packet::{Data, Name};
use ndn_security::{Ed25519Signer, Keyring, SecurityManager, SignedTrustContext, Signer};
use parking_lot::Mutex;
use tempfile::TempDir;

use super::collections::{KeptOfKey, LostKey, OtherDevice};
use super::device::{Adoption, DeviceSession, Reach, RecoveryLink, RunningDevice};
use super::init::RootStoreChoice;
use super::kit::KitSpec;
use super::recover::{NewestSource, Recertify, RecoverFrom, RecoverRequest, RevokedKind, recover};
use super::{RootError, SecretKind, SecretRequest, SecretSource};
use crate::admin::SinkError;
use crate::{Participant, ParticipantParts, PibContextStore};

/// A self-certifying namespace's line: version 1 its genesis, a word kit
/// listed from version 2, then versions signed by the genesis root.
struct Line {
    ns: Name,
    genesis: Arc<dyn Signer>,
    seed: Arc<RecoverySeed>,
    kit: ndn_security::Certificate,
    versions: Vec<Data>,
}

impl Line {
    /// Versions 1 to `newest`, the kit listed from version 2.
    async fn new(newest: u64) -> Self {
        let genesis_seed = [61u8; 32];
        let public = Ed25519Signer::from_seed(&genesis_seed, Name::root()).public_key_bytes();
        let ns = ndn_security::self_certifying::self_certifying_name(&public);
        let genesis: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &genesis_seed,
            ns.clone().append("KEY").append("genesis"),
        ));
        let seed = Arc::new(RecoverySeed::generate().unwrap());
        let kit = ndn_cert::recovery_anchor(Arc::new(seed.signer(&ns)))
            .await
            .unwrap();
        Self::build(ns, genesis, seed, kit, None, newest).await
    }

    /// Another line of the same namespace, version 1 on: its genesis key
    /// (a thief's copy) signed another version 1, and the same kit.
    async fn fork(&self, newest: u64) -> Self {
        Self::build(
            self.ns.clone(),
            Arc::clone(&self.genesis),
            Arc::clone(&self.seed),
            self.kit.clone(),
            Some("thief"),
            newest,
        )
        .await
    }

    /// A line of the ordinary (not self-certifying) namespace `/home/bob`
    /// signed by a root of someone else's (whoever rewrote a kit file's
    /// fingerprint), listing this kit from version 2.
    async fn ordinary(newest: u64) -> Self {
        let ns: Name = "/home/bob".parse().unwrap();
        let genesis: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &[71u8; 32],
            ns.clone().append("KEY").append("eve"),
        ));
        let seed = Arc::new(RecoverySeed::generate().unwrap());
        let kit = ndn_cert::recovery_anchor(Arc::new(seed.signer(&ns)))
            .await
            .unwrap();
        Self::build(ns, genesis, seed, kit, None, newest).await
    }

    async fn build(
        ns: Name,
        genesis: Arc<dyn Signer>,
        seed: Arc<RecoverySeed>,
        kit: ndn_security::Certificate,
        other: Option<&str>,
        newest: u64,
    ) -> Self {
        let anchor = ndn_cert::recovery_anchor(Arc::clone(&genesis))
            .await
            .unwrap();
        let mut first = SignedTrustContext::hierarchical(ns.clone()).with_version(1);
        if let Some(other) = other {
            first = first.with_ca_endpoint(ns.clone().append(other).append("CA"));
        }
        assert!(first.add_anchor(anchor));
        let v1 = first.sign_into_data_async(genesis.as_ref()).await.unwrap();
        let v2 = ndn_cert::add_recovery_anchor(
            genesis.as_ref(),
            &v1,
            &kit,
            None,
            &KeysToEnd::default(),
            None,
        )
        .await
        .unwrap()
        .data;
        let mut line = Self {
            ns,
            genesis,
            seed,
            kit,
            versions: vec![v1, v2],
        };
        line.extend_to(newest).await;
        line
    }

    /// Versions up to `newest`, each the one before re-signed by the root.
    async fn extend_to(&mut self, newest: u64) {
        while (self.versions.len() as u64) < newest {
            let next =
                ndn_cert::reissue_version(self.genesis.as_ref(), self.versions.last().unwrap())
                    .await
                    .unwrap();
            self.versions.push(next.data);
        }
    }

    /// The next version, revoking `key`.
    async fn revoke(&mut self, key: &Name) {
        let next = ndn_cert::bump_context_revoking(
            self.genesis.as_ref(),
            self.versions.last().unwrap(),
            std::slice::from_ref(key),
            &[],
            None,
        )
        .await
        .unwrap()
        .unwrap();
        self.versions.push(next.data);
    }

    /// The next version, recording `<ns>/admin/desk/KEY/d` as a key of the root device; that key.
    async fn record_root_device(&mut self) -> Name {
        let key: Name = format!("{}/admin/desk/KEY/d", self.ns).parse().unwrap();
        let held = open(self.versions.last().unwrap());
        let version = held.version() + 1;
        let next = held
            .with_key_role(ndn_security::KeyRole::ROOT_DEVICE, key.clone())
            .with_version(version)
            .sign_into_data_async(self.genesis.as_ref())
            .await
            .unwrap();
        self.versions.push(next);
        key
    }

    /// The next version, saying `digest` of the public key of `key`.
    async fn say(&mut self, key: &Name, digest: [u8; 32]) {
        let held = open(self.versions.last().unwrap());
        let version = held.version() + 1;
        let next = held.with_key_digest(key, digest).with_version(version);
        let next = next.sign_into_data_async(self.genesis.as_ref()).await;
        self.versions.push(next.unwrap());
    }

    /// The next version, without the kit.
    async fn remove_kit(&mut self) {
        let next = ndn_cert::remove_recovery_anchor(
            self.genesis.as_ref(),
            self.versions.last().unwrap(),
            &self.kit.key_name(),
            &KeysToEnd::default(),
            None,
        )
        .await
        .unwrap();
        self.versions.push(next.data);
    }

    fn words(&self) -> String {
        self.seed.to_words().to_string()
    }

    /// Keep versions 1 to `upto` in `dir`, as a device holding the line
    /// up to there does.
    fn keep_in(&self, dir: &Path, upto: u64) {
        for data in &self.versions[..upto as usize] {
            let ctx = ndn_cert::open_signed_context(data).unwrap().0;
            ndn_cert::persist_context(dir, &ctx, data).unwrap();
        }
    }

    /// The kit as a file made (or last refreshed) when `v_kit` was the
    /// newest version: its lineage up to there, written at `written`.
    fn kit_file(&self, dir: &Path, v_kit: u64) -> PathBuf {
        self.kit_file_naming(dir, v_kit, None)
    }

    /// [`Self::kit_file`], its envelope's `AnchorFingerprint` (beside the
    /// sealed key: anyone who can write the file can write one) set to
    /// `fingerprint`.
    fn kit_file_naming(&self, dir: &Path, v_kit: u64, fingerprint: Option<[u8; 32]>) -> PathBuf {
        let lineage = ndn_cert::kit_lineage(&self.versions[..v_kit as usize]);
        assert!(!lineage.is_empty());
        let uri = ndn_cert::seal_file_kit(
            &self.seed,
            &self.kit,
            &self.ns,
            &ndn_cert::KitPublic {
                lineage,
                written_secs: Some(WRITTEN),
                endpoints: Vec::new(),
            },
            &RootSecret::new(b"kit passphrase".to_vec()),
        )
        .unwrap();
        let uri = match ndn_trust_envelope::TrustEnvelope::from_uri(&uri).unwrap() {
            ndn_trust_envelope::TrustEnvelope::Bag {
                key_name,
                safebag,
                namespace,
                lineage,
                lineage_at,
                endpoints,
                ..
            } => ndn_trust_envelope::TrustEnvelope::Bag {
                key_name,
                safebag,
                namespace,
                fingerprint,
                lineage,
                lineage_at,
                endpoints,
            }
            .to_uri(),
            other => panic!("{other:?}"),
        };
        let path = dir.join("bob.kit");
        std::fs::write(&path, format!("{uri}\n")).unwrap();
        path
    }

    /// A key of the old root device's line, certified by the genesis root:
    /// its certificate, and a Data it signed.
    async fn laptop_key(&self) -> (Name, Laptop) {
        let laptop = self.laptop_by(Arc::clone(&self.genesis), "l1").await;
        (laptop.cert.key_name(), laptop)
    }

    /// The laptop with the key `id`, certified by `issuer`.
    async fn laptop_by(&self, issuer: Arc<dyn Signer>, id: &str) -> Laptop {
        let key = self
            .ns
            .clone()
            .append("member")
            .append("laptop")
            .append("KEY")
            .append(id);
        let laptop = Ed25519Signer::from_seed(&[5; 32], key.clone());
        let mgr = SecurityManager::new();
        let by = issuer.key_name().clone();
        mgr.register_signer(by.clone(), issuer);
        let cert = mgr
            .certify_as(
                &key,
                bytes::Bytes::copy_from_slice(&laptop.public_key_bytes()),
                &by,
                30 * 86_400 * 1000,
                ndn_security::cert_name::NDNCERT_ISSUER,
                None,
            )
            .await
            .unwrap();
        let wire = ndn_packet::encode::DataBuilder::new(
            self.ns
                .clone()
                .append("member")
                .append("laptop")
                .append("note"),
            b"written on the laptop",
        )
        .sign_sync(laptop.sig_type(), Some(&key), |region| {
            laptop.sign_sync(region).unwrap()
        });
        let data = Data::decode(wire).unwrap();
        Laptop { cert, data }
    }
}

/// The laptop's certificate and a Data its key signed.
struct Laptop {
    cert: ndn_security::Certificate,
    data: Data,
}

/// When a kit file's lineage was written, as the confirmation names it.
const WRITTEN: u64 = 1_765_000_000;

/// Whether the laptop's Data validates under `ctx` (its certificate known,
/// to be walked to an anchor), a version of `line` (its self-certifying
/// namespace taken from its genesis).
async fn validates(line: &Line, ctx: SignedTrustContext, laptop: &Laptop) -> bool {
    walks(line, ctx, laptop, true).await
}

/// [`validates`], the laptop's certificate known only when `held`; by the walk for links and by
/// the one for kept data, which must agree.
async fn walks(line: &Line, ctx: SignedTrustContext, laptop: &Laptop, held: bool) -> bool {
    let keyring = Arc::new(Keyring::new());
    let genesis = ndn_security::self_certifying::Genesis::open_stored(&line.versions[0])
        .await
        .unwrap();
    keyring.adopt_genesis(&genesis, Arc::new(ctx)).unwrap();
    let certs = Arc::new(ndn_security::CertCache::new());
    if held {
        certs.insert_unverified(laptop.cert.clone());
    }
    let validator = ndn_security::Validator::with_keyring(keyring, certs, None, 8);
    let valid = |r| matches!(r, ndn_security::ValidationResult::Valid(_));
    let kept = valid(validator.validate_durable_cached(&laptop.data).await.0);
    let live = valid(validator.validate_chain_cached(&laptop.data).await.0);
    assert_eq!(kept, live);
    live
}

fn open(data: &Data) -> SignedTrustContext {
    ndn_cert::open_signed_context(data).unwrap().0
}

/// Secrets from memory: the kit's words, and the kit passphrase.
struct Secrets {
    words: String,
}

#[async_trait::async_trait]
impl SecretSource for Secrets {
    async fn secret(&self, request: &SecretRequest) -> Result<RootSecret, RootError> {
        match request.kind {
            SecretKind::KitWords => Ok(RootSecret::new(self.words.clone().into_bytes())),
            SecretKind::KitPassphrase => Ok(RootSecret::new(b"kit passphrase".to_vec())),
            other => Err(RootError::new(code::SECRET_UNAVAILABLE, "not in this test")
                .with("secret", other.as_str())),
        }
    }
}

/// The replacement device's running device: a participant on an engine,
/// keeping in the PIB recovered into. The Hub, when there is one, serves
/// the versions kept in its directory once a route toward its endpoint is
/// made ([`DeviceSession::route`]).
struct Device {
    pib: PathBuf,
    p: Arc<Participant>,
    shutdown: Mutex<Option<ShutdownHandle>>,
    hub: Option<(SocketAddr, PathBuf)>,
    routed: Arc<Mutex<bool>>,
    /// The links a recovery took down again ([`DeviceSession::unroute`]).
    unrouted: Arc<Mutex<Vec<RecoveryLink>>>,
    /// The device adopts, but its answer never reaches the recovery (a
    /// timed-out exchange: `device-failed`).
    adopt_answer_lost: bool,
    /// What it says to a version handed over, in place of taking it.
    no_take: Option<fn() -> SinkError<RootError>>,
    /// What the program that keeps the collections heard, and answers.
    told: Mutex<Vec<String>>,
    /// What it says apps had signed before.
    stood: Mutex<Vec<ndn_security::stood::Listing>>,
    keeps: Option<Keeps>,
    /// The program is ended while the collections are asked: they tell this, and never answer.
    ended: Option<Arc<tokio::sync::Notify>>,
    others: Vec<OtherDevice>,
    /// The certificates it knows.
    certs: Vec<ndn_security::Certificate>,
}

type Keeps = Box<dyn Fn(&[LostKey]) -> Result<Vec<KeptOfKey>, RootError> + Send + Sync>;

/// Where the Hub takes faces.
const HUB: &str = "192.0.2.7:6363";

fn hub_addr() -> SocketAddr {
    HUB.parse().unwrap()
}

impl Device {
    async fn new(pib: &Path, hub: Option<&Path>) -> Self {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .build()
            .await
            .unwrap();
        let p = Arc::new(Participant::new(ParticipantParts {
            engine,
            keyring: Arc::new(Keyring::new()),
            store: Arc::new(PibContextStore::new(pib)),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        }));
        Self {
            pib: pib.to_path_buf(),
            p,
            shutdown: Mutex::new(Some(shutdown)),
            hub: hub.map(|dir| (hub_addr(), dir.to_path_buf())),
            routed: Arc::new(Mutex::new(false)),
            unrouted: Arc::new(Mutex::new(Vec::new())),
            adopt_answer_lost: false,
            no_take: None,
            told: Mutex::default(),
            stood: Mutex::default(),
            keeps: None,
            ended: None,
            others: Vec::new(),
            certs: Vec::new(),
        }
    }

    /// The device comes to reach `dir`'s versions (another device of the
    /// person turning up).
    fn reaches(&self, dir: &Path) {
        serve(self.p.engine(), dir);
    }

    async fn stop(&self) {
        let shutdown = self.shutdown.lock().take();
        if let Some(shutdown) = shutdown {
            shutdown.shutdown().await;
        }
    }
}

/// Serve the versions kept in `dir` to `engine` on a face of their own,
/// routed toward each namespace kept.
fn serve(engine: &ForwarderEngine, dir: &Path) {
    let face_id = engine.faces().alloc_id();
    let (face, publisher) = crate::publish::prepare(&PibContextStore::new(dir), face_id);
    let cancel = tokio_util::sync::CancellationToken::new();
    engine.add_face(face, cancel.child_token());
    std::mem::forget(publisher.spawn(engine, cancel, &tokio_util::task::TaskTracker::new()));
}

#[async_trait::async_trait]
impl RunningDevice for Device {
    fn address(&self) -> String {
        "in-process".into()
    }

    async fn other_devices(&self, _: &Name, _: u64) -> Result<Vec<OtherDevice>, RootError> {
        Ok(self.others.clone())
    }

    async fn device_certificates(
        &self,
        _: &Name,
    ) -> Result<Vec<ndn_security::Certificate>, RootError> {
        Ok(self.certs.clone())
    }

    async fn collections(
        &self,
        lost: &[LostKey],
        _: Option<&ndn_security::Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        if let Some(ended) = &self.ended {
            ended.notify_one();
            std::future::pending::<()>().await;
        }
        let mut told = self.told.lock();
        told.push(format!("{} lost", lost.len()));
        match &self.keeps {
            Some(keeps) => keeps(lost),
            None => Ok(Vec::new()),
        }
    }

    fn collections_done(&self, signed: bool) {
        self.told.lock().push(format!("done {signed}"));
    }

    async fn stood(
        &self,
        _: &super::stood::StoodAsk<'_>,
    ) -> Result<Vec<ndn_security::stood::Listing>, RootError> {
        Ok(std::mem::take(&mut *self.stood.lock()))
    }

    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(Reach::Running(Box::new(Session {
            pib: self.pib.clone(),
            p: Arc::clone(&self.p),
            hub: self.hub.clone(),
            routed: Arc::clone(&self.routed),
            unrouted: Arc::clone(&self.unrouted),
            adopt_answer_lost: self.adopt_answer_lost,
            no_take: self.no_take,
        })))
    }
}

struct Session {
    pib: PathBuf,
    p: Arc<Participant>,
    hub: Option<(SocketAddr, PathBuf)>,
    routed: Arc<Mutex<bool>>,
    unrouted: Arc<Mutex<Vec<RecoveryLink>>>,
    adopt_answer_lost: bool,
    /// What it says to a version handed over, in place of taking it.
    no_take: Option<fn() -> SinkError<RootError>>,
}

#[async_trait::async_trait]
impl DeviceSession for Session {
    async fn pib(&self) -> Result<PathBuf, RootError> {
        Ok(self.pib.clone())
    }

    async fn take(&self, data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>> {
        if let Some(why) = self.no_take {
            return Err(why());
        }
        crate::keep::apply_update(&self.p, data.raw().clone())
            .await
            .map_err(SinkError::Refused)
    }

    async fn refresh(&self, namespace: &Name) -> Result<Option<ContextRefreshInfo>, RootError> {
        if self.p.keyring().version_of(namespace).is_none() {
            return Ok(None);
        }
        let mut results = crate::refresh::refresh_contexts(&self.p, Some(namespace.clone()))
            .await
            .map_err(refused)?;
        Ok(results.pop())
    }

    async fn adopt(&self, adoption: &Adoption<'_>) -> Result<u64, RootError> {
        let link = ndn_cert::AnchorLink::from_envelope(&adoption.link())
            .map_err(|e| RootError::new(code::LINK_INVALID, "no link").with("error", e))?;
        let adopted = match adoption.introduced() {
            Some(lineage) => crate::keep::adopt_introduced(&self.p, &link, &lineage).await,
            None => crate::keep::adopt_link(&self.p, &link).await,
        };
        let version = adopted.map(|info| info.version).map_err(refused)?;
        if self.adopt_answer_lost {
            return Err(RootError::new(
                code::DEVICE_FAILED,
                "an exchange with the running device failed",
            ));
        }
        Ok(version)
    }

    async fn forget(&self, namespace: &Name) -> Result<(), RootError> {
        crate::keep::forget(&self.p, namespace, &[])
            .await
            .map(drop)
            .map_err(refused)
    }

    /// Each endpoint given links (the Hub's serves its directory): one link
    /// each, named by its endpoint.
    async fn route(
        &self,
        _namespace: &Name,
        endpoints: &[SocketAddr],
    ) -> Result<Vec<RecoveryLink>, RootError> {
        if let Some((addr, dir)) = &self.hub
            && endpoints.contains(addr)
        {
            let mut routed = self.routed.lock();
            if !*routed {
                serve(self.p.engine(), dir);
                *routed = true;
            }
        }
        Ok(endpoints
            .iter()
            .map(|e| RecoveryLink(e.to_string()))
            .collect())
    }

    async fn unroute(&self, _namespace: &Name, links: &[RecoveryLink]) {
        self.unrouted.lock().extend_from_slice(links);
    }
}

/// The participant's refusal as the device's.
fn refused(refusal: ndn_cert::report::TrustRefusal) -> RootError {
    let mut e = RootError::new(code::DEVICE_FAILED, refusal.reason.clone());
    e.refusal = refusal;
    e
}

fn request(pib: &Path, kit: KitSpec, namespace: Option<Name>, from: RecoverFrom) -> RecoverRequest {
    RecoverRequest {
        pib_dir: pib.to_path_buf(),
        kit,
        namespace,
        device: "laptop2".into(),
        kept_kits: Vec::new(),
        cuts: Vec::new(),
        lost: None,
        in_hand: Vec::new(),
        from,
        from_held: false,
        root: RootStoreChoice::File,
        recertify: Recertify::No,
        keeper: None,
        key_store: Some(ndn_security::KeyStore::File),
        without_escrow: false,
    }
}

fn via_hub() -> RecoverFrom {
    RecoverFrom::Network {
        endpoints: vec![hub_addr()],
    }
}

/// From the Hub, else from the kit's own copy at `kit_copy`: the version
/// of it the person said yes to (`None`: not asked yet).
fn else_kit(kit_copy: Option<u64>) -> RecoverFrom {
    RecoverFrom::NetworkElseKit {
        endpoints: vec![hub_addr()],
        kit_copy,
    }
}

fn dirs() -> (TempDir, TempDir) {
    (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap())
}

fn secrets(line: &Line) -> Secrets {
    Secrets {
        words: line.words(),
    }
}

#[track_caller]
fn assert_code(e: &RootError, kind: ndn_cert::report::RefusalCode) {
    assert!(e.is(kind), "{} expected, got {:?}", kind.code, e.refusal);
}

/// Nothing of the namespace is left on the device or in the PIB: not held,
/// no version stored, no root, no kit-alone mark.
fn left_empty(device: &Device, pib: &Path, ns: &Name) {
    assert_eq!(device.p.keyring().version_of(ns), None, "still held");
    assert!(
        ndn_cert::read_stored_context(pib, ns).unwrap().is_none(),
        "a version is still stored"
    );
    if let Ok(opened) = ndn_security::FilePib::open(pib, None) {
        assert!(
            ndn_cert::RootStore::open_for(&opened, ns)
                .unwrap()
                .is_none()
        );
    }
    assert!(ndn_cert::read_kit_alone_marks(pib).unwrap().is_empty());
}

/// The request's test: a word kit made on the old master, whose directory
/// is gone; the Hub holds `N` = 5. Recovered into an empty PIB with the
/// words, the namespace line and the Hub's endpoint: this device is the
/// root device. The newest came from the Hub alone, so the recovery jumps
/// (owner decision 2): the kit signs `N + 64`, the new root `N + 65`, which
/// this device holds and stores — not the request's `N + 2`.
#[tokio::test]
async fn recover_into_empty_pib_from_hub() {
    let line = Line::new(5).await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;

    let done = recover(
        request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub()),
        &device,
        &secrets(&line),
    )
    .await
    .unwrap_or_else(|e| panic!("{:?}", e.refusal));

    assert_eq!(done.namespace, line.ns);
    assert_eq!(
        done.source,
        NewestSource::Network {
            version: 5,
            via: vec![hub_addr()],
            jumped_to: Some(5 + 64),
        }
    );
    assert_eq!(done.recovered.previous_version, 5);
    assert_eq!(done.recovered.version.bump.context.version(), 5 + 64);
    assert_eq!(done.recovered.root_version.context.version(), 5 + 65);
    assert!(done.root_handed.is_ok());
    assert_eq!(device.p.keyring().version_of(&line.ns), Some(5 + 65));
    let (stored, _) = ndn_cert::read_stored_context(b.path(), &line.ns)
        .unwrap()
        .unwrap();
    assert_eq!(stored.version(), 5 + 65);
    let pib = ndn_security::FilePib::open(b.path(), None).unwrap();
    assert!(
        ndn_cert::RootStore::open_for(&pib, &line.ns)
            .unwrap()
            .is_some()
    );
    device.stop().await;
}

/// A device that had the namespace: a recovery on it also revokes the key it had
/// until now, and says so to the collections; it counts as lost from the moment they answered,
/// whatever the person said of the old computer.
#[tokio::test]
async fn a_recovery_revokes_the_key_this_device_had() {
    {
        let mut line = Line::new(4).await;
        let desk = line.record_root_device().await;
        let b = TempDir::new().unwrap();
        let mut device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &ndn_cert::kit_lineage(&line.versions),
        };
        session.adopt(&adoption).await.unwrap();
        let old = line.ns.clone().append("member").append("phone");
        let old = old.append("KEY").append("p");
        let elsewhere = "/user/other/member/phone/KEY/p".parse::<Name>().unwrap();
        let files = ndn_security::KeyStore::File;
        let pib = ndn_security::FilePib::create(b.path(), None, files).unwrap();
        for key in [&old, &elsewhere] {
            pib.generate_ed25519(key).unwrap();
        }
        let answered = Arc::new(Mutex::new(0));
        let when = Arc::clone(&answered);
        device.keeps = Some(Box::new(move |_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            *when.lock() = super::enc::now_ms();
            Ok(Vec::new())
        }));
        let from = RecoverFrom::Held;
        let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), from);
        asked.from_held = true;
        asked.lost = Some(1_234);
        let done = recover(asked, &device, &secrets(&line)).await;
        let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
        let n2 = &done.recovered.root_version.context;
        assert!(!n2.is_revoked(&elsewhere));
        assert!(!n2.is_revoked(&done.recovered.device_key));
        assert!(n2.is_revoked(&old));
        let told = device.told.lock().clone();
        assert_eq!(told, ["2 lost", "done true"]);
        let at = |key: &Name| n2.revocation_cut(key).unwrap().lost_at().unwrap();
        assert_eq!(at(&desk), 1_234);
        assert!(at(&old) >= *answered.lock() && *answered.lock() > 0);
        assert!(done.revoked.contains(&(old, RevokedKind::OwnOldKey)));
        device.stop().await;
    }
}

/// The person's other devices the collections know of are revoked too: one that wrote before the
/// old computer was lost counts until they answered, one first seen after it since then. A key
/// that is revoked already, or isn't a device's of the namespace's, changes nothing or is refused.
#[tokio::test]
async fn a_recovery_revokes_the_other_devices_known() {
    for odd in [false, true] {
        let mut line = Line::new(4).await;
        let desk = line.record_root_device().await;
        let b = TempDir::new().unwrap();
        let mut device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &ndn_cert::kit_lineage(&line.versions),
        };
        session.adopt(&adoption).await.unwrap();
        let key = |at: &str| {
            let device = line.ns.clone().append("member").append(at);
            device.append("KEY").append("k")
        };
        let (tablet, late) = (key("tablet"), key("late"));
        let other = |key: &Name, lost_at| OtherDevice {
            key: key.clone(),
            digest: [7; 32],
            lost_at,
        };
        device.others = vec![
            other(&tablet, None),
            other(&late, Some(1_234)),
            other(&desk, None),
        ];
        if odd {
            let elsewhere = "/user/x/member/y/KEY/k".parse().unwrap();
            device.others.push(other(&elsewhere, None));
        }
        let from = RecoverFrom::Held;
        let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), from);
        asked.from_held = true;
        asked.lost = Some(1_234);
        let before = super::enc::now_ms();
        let done = recover(asked, &device, &secrets(&line)).await;
        if odd {
            assert_code(&done.err().expect("refused"), code::ROOT_BAD_REQUEST);
            device.stop().await;
            continue;
        }
        let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
        let n2 = &done.recovered.root_version.context;
        let cut = |key: &Name| n2.revocation_cut(key).unwrap().clone();
        assert!(cut(&tablet).lost_at().unwrap() >= before);
        assert_eq!(cut(&tablet).key_digest(), Some(&[7; 32]));
        assert_eq!(cut(&late).lost_at(), Some(1_234));
        assert_eq!(cut(&desk).lost_at(), Some(1_234));
        for key in [&tablet, &late] {
            assert!(n2.is_revoked(key));
            let revoked = (key.clone(), RevokedKind::OtherDevice);
            assert!(done.revoked.contains(&revoked));
        }
        assert_eq!(*device.told.lock(), ["3 lost", "done true"]);
        device.stop().await;
    }
}

/// This device's record: `key`, with this public key, first verified here at `at`.
fn verified(pib: &Path, key: &Name, public_key: &[u8], at: u64) {
    use ndn_security::SuspectStore as _;
    let store = crate::PibSuspectStore::new(pib);
    let rec = ndn_security::FirstVerified {
        name: key.clone().append("said"),
        implicit_digest: [1; 32],
        signed_digest: [2; 32],
        key_digest: ndn_security::public_key_digest(public_key),
        at_ms: at,
        seq: at,
    };
    store.put_record(key, &rec).unwrap();
}

/// A device of `line`'s, certified by the lost root.
async fn certified(line: &Line, at: &str, seed: u8) -> (Name, ndn_security::Certificate) {
    let [role, name, id] = at.split('/').collect::<Vec<_>>()[..] else {
        panic!("{at}")
    };
    let key = line.ns.clone().append(role).append(name);
    let key = key.append("KEY").append(id);
    let public = Ed25519Signer::from_seed(&[seed; 32], key.clone()).public_key_bytes();
    let mgr = SecurityManager::new();
    mgr.register_signer(line.genesis.key_name().clone(), Arc::clone(&line.genesis));
    let cert = mgr.certify_as(
        &key,
        bytes::Bytes::copy_from_slice(&public),
        line.genesis.key_name(),
        86_400_000,
        ndn_security::cert_name::NDNCERT_ISSUER,
        None,
    );
    let cert = cert.await.unwrap();
    (key, cert)
}

/// Recovering where the person was, with `lost` the time given.
fn on_held(pib: &Path, line: &Line, lost: u64) -> RecoverRequest {
    let from = RecoverFrom::Held;
    let mut asked = request(pib, KitSpec::Words, Some(line.ns.clone()), from);
    asked.from_held = true;
    asked.lost = Some(lost);
    asked
}

/// ok7-2, ok7-6, ok7-7: who may be offered: one that this device verified itself before the loss.
/// Not one seen first after it, nor one removed in any version, though the last one says nothing
/// of it, nor either of two that have one name, nor this device or the lost one.
#[tokio::test]
async fn ok7_only_who_was_verified_here_before_the_loss_is_offered() {
    let mut line = Line::new(3).await;
    let mut certs = Vec::new();
    let mut seen = Vec::new();
    for (seed, (at, when)) in (20..).zip([
        ("member/tablet/a", 500),
        ("node/hub/a", 999),
        ("member/late/a", 1_000),
        ("member/removed/a", 500),
        ("member/phone/a", 500),
        ("admin/own/a", 500),
        ("guest/friend/a", 500),
        ("member/unknown/a", 500),
    ]) {
        let (key, cert) = certified(&line, at, seed).await;
        seen.push((key, cert, when));
    }
    // A thief removed the removal.
    let before = open(line.versions.last().unwrap());
    let removed = seen[3].0.clone();
    line.revoke(&removed).await;
    let again = before.with_version(5);
    let again = again.sign_into_data_async(line.genesis.as_ref()).await;
    line.versions.push(again.unwrap());
    let desk = line.record_root_device().await;
    let b = TempDir::new().unwrap();
    line.keep_in(b.path(), 6);
    let pib = ndn_security::FilePib::create(b.path(), None, ndn_security::KeyStore::File).unwrap();
    pib.generate_ed25519(&seen[5].0).unwrap();
    for (key, cert, when) in &seen {
        verified(b.path(), key, &cert.public_key, *when);
        let key = key.to_string();
        if key.contains("hub") {
            // Nobody but the PIB has it.
            use crate::ContextStore as _;
            let wire = ndn_cert::ca::serialize_cert(cert).into();
            let kept = PibContextStore::new(b.path());
            assert!(kept.record_device_cert(&line.ns, &wire).unwrap());
        } else if !key.contains("unknown") {
            certs.push(cert.clone());
        }
    }
    verified(b.path(), &desk, &[9; 32], 100);
    // His "Phone", with an old date, that never said anything.
    certs.push(certified(&line, "admin/Phone/b", 77).await.1);
    let mut device = Device::new(b.path(), None).await;
    device.certs = certs;
    let offered = super::in_hand::offered(&device, b.path(), &line.ns, 1_000).await;
    let offered = offered.unwrap();
    let keys: Vec<_> = offered.iter().map(|o| o.key.clone()).collect();
    let mut expected = vec![seen[0].0.clone(), seen[1].0.clone()];
    expected.sort();
    assert_eq!(keys, expected);
    let tablet = offered.iter().find(|o| o.key == seen[0].0).unwrap();
    assert_eq!(tablet.public_key, seen[0].1.public_key);
    assert_eq!((tablet.first_seen_ms, tablet.last_seen_ms), (500, 500));
    // Another key under the one name was verified here too.
    verified(b.path(), &seen[0].0, &[8; 32], 600);
    let offered = super::in_hand::offered(&device, b.path(), &line.ns, 1_000).await;
    assert_eq!(offered.unwrap().len(), 1);
    // The Hub was marked as lost here, by its public key alone.
    let mark = ndn_security::MarkEntry {
        key: line.ns.clone().append("node").append("renamed"),
        since_ms: 900,
        seq: 1_000,
        public_keys: vec![ndn_security::public_key_digest(&seen[1].1.public_key)],
    };
    use ndn_security::SuspectStore as _;
    crate::PibSuspectStore::new(b.path())
        .put_marks(&[mark])
        .unwrap();
    let offered = super::in_hand::offered(&device, b.path(), &line.ns, 1_000).await;
    assert_eq!(offered.unwrap(), []);
    // Nobody is told from a thief's without the time of the loss.
    let mut asked = on_held(b.path(), &line, 1_000);
    (asked.in_hand, asked.lost) = (vec![seen[1].0.clone()], None);
    let refused = recover(asked, &device, &secrets(&line))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.refusal.code, "loss-time-missing");
    device.stop().await;
}

/// ok7-1: the laptop ticked: its key stands in the new version, though it signed in a
/// collection, and what it wrote counts by the certificate the new CA made in the same run, which
/// the CA serves. The tablet, not ticked, is revoked as ever.
#[tokio::test]
async fn ok7_a_device_in_hand_is_certified_again_and_not_revoked() {
    let mut line = Line::new(3).await;
    let next = open(line.versions.last().unwrap());
    let next = next.with_ca_endpoint(line.ns.clone().append("CA"));
    let next = next.with_version(4);
    let next = next.sign_into_data_async(line.genesis.as_ref()).await;
    line.versions.push(next.unwrap());
    line.record_root_device().await;
    let (laptop, its) = line.laptop_key().await;
    let (tablet, of_tablet) = certified(&line, "member/tablet/a", 30).await;
    let b = TempDir::new().unwrap();
    line.keep_in(b.path(), 5);
    for (key, cert) in [(&laptop, &its.cert), (&tablet, &of_tablet)] {
        verified(b.path(), key, &cert.public_key, 500);
    }
    let mut device = Device::new(b.path(), None).await;
    let Reach::Running(session) = device.reach().await.unwrap() else {
        panic!("the device runs");
    };
    let lineage = ndn_cert::kit_lineage(&line.versions);
    let adoption = Adoption::Lineage {
        namespace: &line.ns,
        lineage: &lineage,
    };
    session.adopt(&adoption).await.unwrap();
    device.certs = vec![its.cert.clone(), of_tablet.clone()];
    let other = |key: &Name, cert: &ndn_security::Certificate| OtherDevice {
        key: key.clone(),
        digest: ndn_security::public_key_digest(&cert.public_key),
        lost_at: None,
    };
    device.others = vec![other(&laptop, &its.cert), other(&tablet, &of_tablet)];
    let mut asked = on_held(b.path(), &line, 1_000);
    asked.in_hand = vec![laptop.clone()];
    let done = recover(asked, &device, &secrets(&line)).await;
    let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    let n2 = &done.recovered.root_version;
    assert!(!n2.context.is_revoked(&laptop) && n2.context.is_revoked(&tablet));
    let [cert] = &done.recovered.again[..] else {
        panic!("{:?}", done.recovered.again)
    };
    assert_eq!(cert.key_name(), laptop);
    assert_eq!(cert.public_key, its.cert.public_key);
    let store = ndn_cert::FileCaStore::open(ndn_cert::ca_dir(b.path(), &line.ns)).unwrap();
    let kept = ndn_cert::CaStore::load(&store).unwrap().issued;
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].0, cert.name.to_string());

    let keyring = Arc::new(Keyring::new());
    let genesis = ndn_security::self_certifying::Genesis::open_stored(&line.versions[0]).await;
    let ctx = Arc::new(open(&n2.data));
    keyring.adopt_genesis(&genesis.unwrap(), ctx).unwrap();
    for (with, valid) in [(&its.cert, false), (cert, true)] {
        let certs = Arc::new(ndn_security::CertCache::new());
        for c in [with, &done.recovered.ca_cert] {
            certs.insert_unverified(c.clone());
        }
        let validator = ndn_security::Validator::with_keyring(Arc::clone(&keyring), certs, None, 8);
        let said = validator.validate_durable_cached(&its.data).await.0;
        let is = matches!(said, ndn_security::ValidationResult::Valid(_));
        assert_eq!(is, valid, "{}: {said:?}", with.name);
    }
    device.stop().await;
}

/// ok7-3 and ok7-4: one that isn't offered ends the recovery with nothing changed, and so does
/// any on an empty computer, whatever the Hub has; a version that isn't taken leaves no
/// certificate in the CA's store.
#[tokio::test]
async fn ok7_who_is_not_offered_is_refused_and_nothing_stays() {
    let mut line = Line::new(4).await;
    line.record_root_device().await;
    let (laptop, its) = line.laptop_key().await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let mut device = Device::new(b.path(), Some(hub.path())).await;
    device.certs = vec![its.cert.clone()];
    verified(b.path(), &laptop, &its.cert.public_key, 500);
    let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub());
    asked.in_hand = vec![laptop.clone()];
    asked.lost = Some(1_000);
    let e = recover(asked, &device, &secrets(&line)).await;
    assert_code(&e.err().expect("refused"), code::DEVICE_NOT_OFFERED);
    left_empty(&device, b.path(), &line.ns);
    device.stop().await;

    let b = TempDir::new().unwrap();
    line.keep_in(b.path(), 5);
    let mut device = Device::new(b.path(), None).await;
    device.certs = vec![its.cert.clone()];
    let Reach::Running(session) = device.reach().await.unwrap() else {
        panic!("the device runs");
    };
    let lineage = ndn_cert::kit_lineage(&line.versions);
    let adoption = Adoption::Lineage {
        namespace: &line.ns,
        lineage: &lineage,
    };
    session.adopt(&adoption).await.unwrap();
    // First verified after the loss, then before it.
    for (at, code) in [(2_000, code::DEVICE_NOT_OFFERED), (500, code::CUT_REFUSED)] {
        verified(b.path(), &laptop, &its.cert.public_key, at);
        device.others = vec![OtherDevice {
            key: line
                .ns
                .clone()
                .append("member")
                .append("x")
                .append("KEY")
                .append("k"),
            digest: [7; 32],
            lost_at: None,
        }];
        // The program that keeps the collections refuses once the new CA has certified.
        device.keeps = Some(Box::new(|_| {
            Err(RootError::new(ndn_cert::report::code::CUT_REFUSED, "no"))
        }));
        let mut asked = on_held(b.path(), &line, 1_000);
        asked.in_hand = vec![laptop.clone()];
        let e = recover(asked, &device, &secrets(&line)).await;
        assert_code(&e.err().expect("refused"), code);
        let pib = ndn_security::FilePib::open(b.path(), None).unwrap();
        let root = ndn_cert::RootStore::open_for(&pib, &line.ns).unwrap();
        assert!(root.is_none());
        let issued = ndn_cert::ca_dir(b.path(), &line.ns).join("issued");
        assert!(!issued.exists() || std::fs::read_dir(issued).unwrap().next().is_none());
    }
    device.stop().await;
}

/// sb4: what another device had apps sign before the recovery counts in both versions it makes,
/// though its CA is gone and it isn't paired again; what it signed and nobody listed doesn't.
#[tokio::test]
async fn a_recovery_lists_what_other_devices_had_signed() {
    for (listed, ended) in [
        (true, None),
        (false, None),
        (true, Some("")),
        (true, Some("/member/laptop")),
    ] {
        let mut line = Line::new(4).await;
        line.record_root_device().await;
        let (key, laptop) = line.laptop_key().await;
        let mut last = open(line.versions.last().unwrap());
        last = last.with_ca_endpoint(line.ns.clone().append("CA"));
        if let Some(below) = ended {
            // The thief of the root: no key under that name is to count again.
            let name: Name = format!("{}{below}", line.ns).parse().unwrap();
            last = last.with_revocation(name);
        }
        let version = last.version() + 1;
        let last = last.with_version(version);
        let last = last.sign_into_data_async(line.genesis.as_ref()).await;
        line.versions.push(last.unwrap());
        let b = TempDir::new().unwrap();
        let mut device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &ndn_cert::kit_lineage(&line.versions),
        };
        session.adopt(&adoption).await.unwrap();
        device.others = vec![OtherDevice {
            key: key.clone(),
            digest: ndn_security::public_key_digest(&laptop.cert.public_key),
            lost_at: None,
        }];
        if listed {
            device.stood.lock().push(ndn_security::stood::Listing {
                key: key.clone(),
                sig_type: ndn_packet::SignatureType::SignatureEd25519,
                public_key: laptop.cert.public_key.clone(),
                lost_at: super::enc::now_ms(),
                digests: vec![laptop.data.implicit_digest()],
            });
        }
        let from = RecoverFrom::Held;
        let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), from);
        asked.from_held = true;
        // What a recovery that was given up would have carried on.
        let noted: Name = "/an/earlier/list".parse().unwrap();
        ndn_cert::persist_unfinished_list(b.path(), &line.ns, &noted).unwrap();
        let done = recover(asked, &device, &secrets(&line)).await;
        let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
        let noted = ndn_cert::read_unfinished_list(b.path(), &line.ns);
        assert_eq!(noted, None, "the note is this recovery's now");
        assert_eq!(done.stood.added.len(), usize::from(listed));
        let genesis = ndn_security::self_certifying::Genesis::open_stored(&line.versions[0]);
        let genesis = genesis.await.unwrap();
        for data in [
            &done.recovered.version.bump.data,
            &done.recovered.root_version.data,
        ] {
            let ctx = open(data);
            assert_eq!(ctx.stood_before(), done.stood.list.as_ref());
            let keyring = Arc::new(Keyring::new());
            keyring.adopt_genesis(&genesis, Arc::new(ctx)).unwrap();
            let certs = Arc::new(ndn_security::CertCache::new());
            for (_, wire) in ndn_cert::read_cut_manifest_packets(b.path(), &line.ns).unwrap() {
                let part = Data::decode(wire.unwrap()).unwrap();
                let _ = certs.stood().insert(&part);
            }
            let v = ndn_security::Validator::with_keyring(keyring, certs, None, 8);
            let valid = |r| matches!(r, ndn_security::ValidationResult::Valid(_));
            assert_eq!(valid(v.validate_durable(&laptop.data).await), listed);
            assert!(!valid(v.validate_chain(&laptop.data).await), "nothing live");
        }
        // Paired again under its old name, it counts.
        let ca = done.recovered.ca_key.clone();
        let pib = super::open_pib(b.path(), None).unwrap();
        let again = line.laptop_by(pib.get_signer(&ca).unwrap(), "l2").await;
        let certs = Arc::new(ndn_security::CertCache::new());
        certs.insert_unverified(again.cert.clone());
        certs.insert_unverified(done.recovered.ca_cert.clone());
        let keyring = Arc::new(Keyring::new());
        let now = open(&done.recovered.root_version.data);
        keyring.adopt_genesis(&genesis, Arc::new(now)).unwrap();
        let v = ndn_security::Validator::with_keyring(keyring, certs, None, 8);
        let live = v.validate_chain_cached(&again.data).await.0;
        assert!(
            matches!(live, ndn_security::ValidationResult::Valid(_)),
            "{ended:?}: {live:?}"
        );
        device.stop().await;
    }
}

/// lt1, lt3: a recovery says when the old root device's key was lost, though this computer
/// holds no certificate of it: from the network onto an empty computer, from the kit's own
/// copy, and from what this device holds; as the person said, else the moment it began. Nobody
/// is asked to certify that key again, for its cut accepts nothing, and the version after the
/// recovery's carries the cut on.
#[tokio::test]
async fn lt1_lt3_a_recovery_says_when_the_old_root_device_was_lost() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum At {
        Network,
        Kit,
        Held,
    }
    for (at, lost) in [
        (At::Network, None),
        (At::Network, Some(1_234)),
        (At::Kit, None),
        (At::Kit, Some(1_234)),
        (At::Held, None),
        (At::Held, Some(1_234)),
    ] {
        let mut line = Line::new(4).await;
        let desk = line.record_root_device().await;
        let (other, b) = dirs();
        let (kit, from, hub) = match at {
            At::Network => {
                line.keep_in(other.path(), 5);
                (KitSpec::Words, via_hub(), Some(other.path()))
            }
            At::Kit => {
                let kit = KitSpec::File(line.kit_file(other.path(), 5));
                (kit, else_kit(Some(5)), None)
            }
            At::Held => (KitSpec::Words, RecoverFrom::Held, None),
        };
        let device = Device::new(b.path(), hub).await;
        if at == At::Held {
            let Reach::Running(session) = device.reach().await.unwrap() else {
                panic!("the device runs");
            };
            let adoption = Adoption::Lineage {
                namespace: &line.ns,
                lineage: &ndn_cert::kit_lineage(&line.versions),
            };
            session.adopt(&adoption).await.unwrap();
        }
        let mut asked = request(b.path(), kit, Some(line.ns.clone()), from);
        asked.lost = lost;
        asked.from_held = at == At::Held;
        asked.recertify = Recertify::Ask(Box::new(|cuts| panic!("asked about {cuts:?}")));
        let now = || super::enc::now_ms();
        let before = now();
        let done = recover(asked, &device, &secrets(&line))
            .await
            .unwrap_or_else(|e| panic!("{at:?}: {:?}", e.refusal));
        for ctx in [
            &done.recovered.version.bump.context,
            &done.recovered.root_version.context,
        ] {
            assert!(ctx.is_revoked(&desk));
            let cut = ctx.revocation_cut(&desk).unwrap();
            assert!(cut.names_nothing());
            match (lost, cut.lost_at().unwrap()) {
                (Some(said), signed) => assert_eq!(signed, said),
                (None, signed) => assert!((before..=now()).contains(&signed)),
            }
        }
        device.stop().await;
    }
}

/// Which public key of the lost root device's a recovery goes by: the kit's copy, then what this
/// device verified before the loss, then the oldest version that says one.
#[tokio::test]
async fn which_public_key_the_lost_root_device_had() {
    const HERS: [u8; 32] = [1; 32];
    const HIS: [u8; 32] = [2; 32];
    let digest = |public: &[u8]| ndn_security::public_key_digest(public);
    let mut line = Line::new(3).await;
    let desk = line.record_root_device().await;
    let said = async |line: &Line, kit: Option<u64>, seen: &[(&[u8], u64)]| {
        let (dir, pib) = dirs();
        line.keep_in(pib.path(), line.versions.len() as u64);
        for (public, at) in seen {
            verified(pib.path(), &desk, public, *at);
        }
        let kit = kit.map(|v| ndn_cert::FileKit::read(&line.kit_file(dir.path(), v)).unwrap());
        let held = open(line.versions.last().unwrap());
        let keys = [desk.clone()];
        let known =
            super::in_hand::root_device_digests(pib.path(), &held, kit.as_ref(), 100, &keys);
        let known = known.await;
        let digest = known.digests.first().map(|(_, digest)| *digest);
        (digest, !known.otherwise.is_empty())
    };
    assert_eq!(said(&line, None, &[]).await, (None, false), "nobody says");
    assert_eq!(said(&line, Some(4), &[]).await, (None, false));
    let seen: (&[u8], u64) = (b"seen", 50);
    let one = Some(digest(b"seen"));
    assert_eq!(said(&line, None, &[seen]).await, (one, false));
    let late: (&[u8], u64) = (b"late", 100);
    assert_eq!(said(&line, None, &[seen, late]).await, (one, false));
    let second: (&[u8], u64) = (b"second", 60);
    assert_eq!(said(&line, None, &[seen, second]).await, (None, false));

    line.say(&desk, HERS).await;
    line.say(&desk, HIS).await;
    assert_eq!(said(&line, None, &[]).await, (Some(HERS), false), "oldest");
    assert_eq!(said(&line, None, &[seen]).await, (one, false));
    assert_eq!(said(&line, Some(5), &[seen]).await, (Some(HERS), true));
    // A kit from before that says nothing.
    assert_eq!(said(&line, Some(4), &[]).await, (Some(HERS), false));

    // Another root's version of a lower number: whose it is isn't known.
    let mut hers = Line::ordinary(4).await;
    let root = Ed25519Signer::from_seed(&[72u8; 32], hers.ns.clone().append("KEY").append("other"));
    let root: Arc<dyn Signer> = Arc::new(root);
    let (seed, kit) = (Arc::clone(&hers.seed), hers.kit.clone());
    let mut other = Line::build(hers.ns.clone(), root, seed, kit, None, 2).await;
    let desk = hers.record_root_device().await;
    hers.say(&desk, HERS).await;
    let held = open(hers.versions.last().unwrap());
    other.record_root_device().await;
    for (theirs, expected) in [(HERS, Some(HERS)), (HIS, None)] {
        other.versions.truncate(3);
        other.say(&desk, theirs).await;
        let (_dir, pib) = dirs();
        for data in other.versions.last().into_iter().chain(&hers.versions[4..]) {
            let ctx = ndn_cert::open_signed_context(data).unwrap().0;
            ndn_cert::persist_context(pib.path(), &ctx, data).unwrap();
        }
        let keys = [desk.clone()];
        let known = super::in_hand::root_device_digests(pib.path(), &held, None, 100, &keys).await;
        assert_eq!(known.digests.first().map(|(_, d)| *d), expected);
    }
}

/// A recovery puts the lost root device's public key in its cut, so that its time counts, and says
/// those of the new root device. By a thief's word the lost key is ended all the same.
#[tokio::test]
async fn a_recovery_ends_the_public_key_the_versions_say() {
    use ndn_security::KeyRole;
    for digest in [[1; 32], [2; 32]] {
        let mut line = Line::new(3).await;
        let desk = line.record_root_device().await;
        line.say(&desk, digest).await;
        line.say(&desk, [2; 32]).await;
        let (_kit, b) = dirs();
        let device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &ndn_cert::kit_lineage(&line.versions),
        };
        session.adopt(&adoption).await.unwrap();
        // It followed them one by one.
        line.keep_in(b.path(), line.versions.len() as u64);
        let asked = on_held(b.path(), &line, 1_234);
        let done = recover(asked, &device, &secrets(&line)).await;
        let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
        assert!(done.keys_otherwise.is_empty());
        let recovered = &done.recovered;
        let versions = [
            &recovered.version.bump.context,
            &recovered.root_version.context,
        ];
        for ctx in versions {
            assert!(ctx.is_revoked(&desk));
            let cut = ctx.revocation_cut(&desk).unwrap();
            let said = (cut.key_digest(), cut.lost_at());
            assert_eq!(said, (Some(&digest), Some(1_234)));
            assert!(cut.names_nothing() && ctx.names_root_device_digests());
            assert_eq!(ctx.key_digest(&desk), None, "the new ones' alone");
            assert_eq!(ctx.keys_with_role(KeyRole::ROOT_DEVICE).count(), 2);
        }
        let pib = ndn_security::FilePib::open(b.path(), None).unwrap();
        let own = ndn_cert::root_device_digests(&pib, versions[1]).unwrap();
        for (key, digest) in own {
            assert_eq!(versions[1].key_digest(&key), Some(digest));
        }
        device.stop().await;
    }
}
/// Whoever had the root names hundreds of keys as the root device's, each with a digest, and hers
/// last: her key's cut says the public key all the same, and the version stays small enough.
#[tokio::test]
async fn hundreds_of_named_root_device_keys_hide_none_and_fill_nothing() {
    use ndn_security::KeyRole;
    let mut line = Line::new(3).await;
    let desk = line.record_root_device().await;
    line.say(&desk, [1; 32]).await;
    let held = open(line.versions.last().unwrap());
    let mut his = held
        .with_version(6)
        .without_key_roles(|role, _| [KeyRole::ROOT_DEVICE, KeyRole::KEY_DIGEST].contains(&role));
    for i in 0..400 {
        let key: Name = format!("{}/admin/his-{i}/KEY/{i:016x}", line.ns)
            .parse()
            .unwrap();
        his = his
            .with_key_role(KeyRole::ROOT_DEVICE, key.clone())
            .with_key_digest(&key, [2; 32]);
    }
    his = his
        .with_key_role(KeyRole::ROOT_DEVICE, desk.clone())
        .with_key_digest(&desk, [2; 32]);
    let his = his.sign_into_data_async(line.genesis.as_ref()).await;
    line.versions.push(his.unwrap());

    let (_other, b) = dirs();
    let device = Device::new(b.path(), None).await;
    let Reach::Running(session) = device.reach().await.unwrap() else {
        panic!("the device runs");
    };
    let adoption = Adoption::Lineage {
        namespace: &line.ns,
        lineage: &ndn_cert::kit_lineage(&line.versions[..5]),
    };
    session.adopt(&adoption).await.unwrap();
    let taken = session.take(&line.versions[5]).await;
    assert!(taken.is_ok(), "the device takes the thief's version");
    let asked = on_held(b.path(), &line, 1_234);
    let done = recover(asked, &device, &secrets(&line)).await;
    let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    let made = &done.recovered.version;
    assert!(made.left_out.still.is_none());
    for bump in [&made.bump, &done.recovered.root_version] {
        assert!(bump.data.raw().len() <= ndn_cert::RECOVERY_VERSION_MAX);
        let cut = bump.context.revocation_cut(&desk).unwrap();
        let said = (cut.key_digest(), cut.lost_at());
        assert_eq!(said, (Some(&[1; 32]), Some(1_234)));
    }
    device.stop().await;
}

/// hk1, hk2: a recovery tells the collections of the old root device's key before the kit signs,
/// and signs what they keep into its cut. Their refusal undoes it.
#[tokio::test]
async fn hk_a_recovery_lets_the_collections_make_ready() {
    for refuses in [false, true] {
        let mut line = Line::new(4).await;
        let desk = line.record_root_device().await;
        let (hub, b) = dirs();
        line.keep_in(hub.path(), 5);
        let mut device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &ndn_cert::kit_lineage(&line.versions),
        };
        session.adopt(&adoption).await.unwrap();
        let kept = line
            .ns
            .clone()
            .append_component(ndn_packet::NameComponent::keyword(
                bytes::Bytes::from_static(b"pol"),
            ));
        let kept = kept.append("photos").append_implicit_digest([1; 32]);
        let exact = vec![kept.clone()];
        device.keeps = Some(Box::new(move |lost| match refuses {
            true => Err(RootError::new(code::DEVICE_FAILED, "the person said no")),
            false => Ok(vec![KeptOfKey {
                key: lost[0].key.clone(),
                digest: [3; 32],
                exact: exact.clone(),
            }]),
        }));
        let from = RecoverFrom::Held;
        let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), from);
        asked.from_held = true;
        let done = recover(asked, &device, &secrets(&line)).await;
        let told = device.told.lock().clone();
        match refuses {
            true => {
                let e = done.err().expect("refused");
                assert_code(&e, code::DEVICE_FAILED);
                assert_eq!(told, ["1 lost", "done false"]);
                assert_eq!(device.p.keyring().version_of(&line.ns), Some(5));
                let pib = ndn_security::FilePib::open(b.path(), None).unwrap();
                let root = ndn_cert::RootStore::open_for(&pib, &line.ns).unwrap();
                assert!(root.is_none(), "the new root is undone");
            }
            false => {
                let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
                assert_eq!(told, ["1 lost", "done true"]);
                let n1 = &done.recovered.version.bump.context;
                assert_eq!(n1.revocation_cut(&desk).unwrap().exact(), [kept]);
            }
        }
        device.stop().await;
    }
}

/// What the root alone wrote into the version recovered from, through the whole recovery: names of
/// encryption keys that end everything or stop it, and a kit of his that she is made to keep.
#[tokio::test]
async fn a_recovery_drops_what_the_root_made_up() {
    use ndn_security::KeyRole;
    let enc = |line: &Line, id: &str| {
        format!("{}/32=enc/KEY/{id}", line.ns)
            .parse::<Name>()
            .unwrap()
    };
    for case in ["all", "two", "his kit"] {
        let mut line = Line::new(3).await;
        let his = Arc::new(RecoverySeed::generate().unwrap().signer(&line.ns));
        let his_kit = ndn_cert::recovery_anchor(his).await.unwrap();
        let held = open(line.versions.last().unwrap()).with_version(4);
        let next = match case {
            "all" => held.with_key_role(KeyRole::PERSON_ENCRYPTION, line.ns.clone()),
            "two" => held
                .with_key_role(KeyRole::PERSON_ENCRYPTION, enc(&line, "0000000000000001"))
                .with_key_role(KeyRole::PERSON_ENCRYPTION, enc(&line, "0000000000000002")),
            _ => {
                assert!(held.add_anchor(his_kit.clone()));
                held.with_key_role(KeyRole::RECOVERY_ANCHOR, his_kit.key_name())
            }
        };
        let next = next.sign_into_data_async(line.genesis.as_ref()).await;
        line.versions.push(next.unwrap());

        let (_other, b) = dirs();
        let device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let lineage = ndn_cert::kit_lineage(&line.versions[..3]);
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &lineage,
        };
        session.adopt(&adoption).await.unwrap();
        let taken = session.take(&line.versions[3]).await;
        assert!(
            taken.is_ok(),
            "{case}: the device takes the thief's version"
        );
        let asked = || {
            let mut asked = request(
                b.path(),
                KitSpec::Words,
                Some(line.ns.clone()),
                RecoverFrom::Held,
            );
            asked.from_held = true;
            asked
        };
        if case == "his kit" {
            let mut keeping = asked();
            keeping.kept_kits = vec![his_kit.key_name()];
            let refused = recover(keeping, &device, &secrets(&line)).await;
            assert_code(&refused.err().unwrap(), code::KIT_NOT_AN_ANCHOR);
        }
        let done = recover(asked(), &device, &secrets(&line)).await;
        let done = done.unwrap_or_else(|e| panic!("{case}: {:?}", e.refusal));
        let now = &done.recovered.root_version.context;
        assert!(!now.is_revoked(&line.ns), "{case}");
        assert_eq!(now.anchors().len(), 2, "{case}");
        let encrypts = now.keys_with_role(KeyRole::PERSON_ENCRYPTION).count();
        assert_eq!(encrypts, usize::from(case != "his kit"), "{case}");
        if case == "two" {
            for id in ["0000000000000001", "0000000000000002"] {
                assert!(now.is_revoked(&enc(&line, id)));
            }
        }
        device.stop().await;
    }
}

/// lt1: a recovery refuses a loss that is still to come, before it asks anybody for anything.
#[tokio::test]
async fn lt1_a_recovery_refuses_a_loss_to_come() {
    let line = Line::new(5).await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub());
    asked.lost = Some(u64::MAX);
    let refused = recover(asked, &device, &secrets(&line))
        .await
        .err()
        .unwrap();
    assert!(
        refused.refusal.is(code::CUT_REFUSED),
        "{:?}",
        refused.refusal
    );
    device.stop().await;
}

/// lt2: a cut that says only when its key was lost accepts nothing the key signed, whether or
/// not the cut names the public key, and whether or not the reader holds the certificate.
#[tokio::test]
async fn lt2_a_cut_with_only_a_time_accepts_nothing() {
    let line = Line::new(3).await;
    let (key, laptop) = line.laptop_key().await;
    assert!(validates(&line, open(&line.versions[2]), &laptop).await);
    let digest = ndn_security::public_key_digest(&laptop.cert.public_key);
    for digest in [None, Some(digest)] {
        let cuts = ndn_cert::with_loss_times(
            &open(&line.versions[2]),
            std::slice::from_ref(&key),
            Vec::new(),
            u64::MAX,
            |_| digest,
        );
        let [cut] = &cuts[..] else {
            panic!("{cuts:?}");
        };
        assert_eq!(cut.key_digest(), digest.as_ref());
        for held in [true, false] {
            let ctx = open(&line.versions[2])
                .with_revocation(key.clone())
                .with_revocation_cut(cut.clone());
            assert!(!walks(&line, ctx, &laptop, held).await, "{held}");
        }
    }
}

/// Review F1 (R52): the device adopted the namespace from the network but
/// its answer was lost (`device-failed`, e.g. a timed-out exchange): the
/// recovery-adoption mark stays, so the next recovery forgets that copy
/// first and again jumps and is compromised, never taking the stranger's
/// copy as held.
#[tokio::test]
async fn a_lost_adoption_answer_keeps_the_recovery_adoption_mark() {
    let line = Line::new(5).await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let mut device = Device::new(b.path(), Some(hub.path())).await;
    device.adopt_answer_lost = true;
    let refused = recover(
        request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub()),
        &device,
        &secrets(&line),
    )
    .await
    .err()
    .expect("the lost answer refuses this recovery");
    assert!(
        ndn_cert::recovery_adoption_kept(b.path(), &line.ns).unwrap(),
        "the mark stays: {:?}",
        refused.refusal
    );
    device.adopt_answer_lost = false;
    let done = recover(
        request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub()),
        &device,
        &secrets(&line),
    )
    .await
    .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert!(
        matches!(
            done.source,
            NewestSource::Network {
                jumped_to: Some(_),
                ..
            }
        ),
        "{:?}",
        done.source
    );
    device.stop().await;
}

/// What this computer had stored before the loss gives the relays and settings, and the keys it
/// knew by then stay revoked, whatever the last version was filled with. On an empty one the relays
/// of the oldest versions are kept.
#[tokio::test]
async fn a_recovery_goes_by_the_version_from_before_the_loss() {
    for empty in [false, true] {
        let line = Line::new(4).await;
        let next = |last: &Data| {
            let ctx = open(last);
            let version = ctx.version() + 1;
            ctx.with_version(version)
        };
        let mut line = line;
        let name = |s: &str| -> Name { format!("{}/{s}", line.ns).parse().unwrap() };
        let relay = |device: Name, address: &str| ndn_security::AdvertisedRelay {
            device,
            key: None,
            endpoints: vec![address.into()],
            preference: 0,
        };
        let (hub, old) = (name("node/hub"), name("member/old/KEY/1"));
        let hers = next(&line.versions[3])
            .with_relays(vec![relay(hub.clone(), "10.0.0.1:6363")])
            .with_revocation(old.clone());
        let his = (0..900).map(|i| relay(name(&format!("node/a{i}")), "6.6.6.6:1"));
        let his: Vec<_> = his.chain([relay(hub.clone(), "6.6.6.6:2")]).collect();
        let hers = hers
            .sign_into_data_async(line.genesis.as_ref())
            .await
            .unwrap();
        let last = (0..400).fold(next(&hers).with_relays(his), |ctx, i| {
            ctx.with_revocation(name(&format!("member/his{i:04}/KEY/{i:016x}")))
        });
        let last = last
            .sign_into_data_async(line.genesis.as_ref())
            .await
            .unwrap();
        line.versions.push(hers);

        let b = TempDir::new().unwrap();
        let device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &ndn_cert::kit_lineage(&line.versions),
        };
        session.adopt(&adoption).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let lost = super::enc::now_ms();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        session.take(&last).await.map_err(|_| "taken").unwrap();
        // All it has came after the loss: as on an empty computer.
        let lost = if empty { 1 } else { lost };
        let done = recover(on_held(b.path(), &line, lost), &device, &secrets(&line)).await;
        let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
        let version = &done.recovered.version;
        let now = open(&done.recovered.root_version.data);
        assert!(done.recovered.root_version.data.raw().len() <= ndn_cert::RECOVERY_VERSION_MAX);
        let at = now.relays().iter().find(|r| r.device == hub).unwrap();
        if empty {
            assert_eq!((version.settings_of, now.relays().len()), (None, 16));
            assert_eq!(version.left_out.relays.len(), 885);
        } else {
            assert_eq!(version.settings_of, Some(5));
            assert_eq!(
                (now.relays().len(), at.endpoints[0].as_str()),
                (1, "10.0.0.1:6363")
            );
            assert!(now.is_revoked(&old));
        }
        device.stop().await;
    }
}

/// That devices may ask again is kept before the version is handed over: whoever stops waiting for
/// the answer, or is killed, has it once the version is taken. Of one refused nothing is left.
#[tokio::test]
async fn devices_may_ask_again_though_no_answer_came() {
    let refused = || {
        let why = "no".to_string();
        SinkError::Refused(ndn_cert::report::TrustRefusal::new(
            code::UPDATE_REFUSED,
            why,
        ))
    };
    for (says, may) in [
        (
            (|| SinkError::NoAnswer) as fn() -> SinkError<RootError>,
            true,
        ),
        (refused, false),
    ] {
        let line = Line::new(4).await;
        let b = TempDir::new().unwrap();
        let mut device = Device::new(b.path(), None).await;
        let Reach::Running(session) = device.reach().await.unwrap() else {
            panic!("the device runs");
        };
        let adoption = Adoption::Lineage {
            namespace: &line.ns,
            lineage: &ndn_cert::kit_lineage(&line.versions),
        };
        session.adopt(&adoption).await.unwrap();
        device.no_take = Some(says);
        let asked = on_held(b.path(), &line, super::enc::now_ms() - 60_000);
        let e = recover(asked, &device, &secrets(&line)).await.err();
        assert!(
            e.is_some_and(|e| e.param("root_key").is_some()),
            "handed over"
        );
        let kept = ndn_cert::ca_dir(b.path(), &line.ns).join("asked-again.json");
        assert_eq!(kept.exists(), may);
        device.stop().await;
    }
}

/// No Hub answers: a file kit carrying its lineage (made at v5) recovers
/// alone, once the person said yes (`from_held`): keeping
/// nothing, signed at `V_kit + 64`, then `+ 65` by the new root. The old
/// root's certificates stop chaining, and the kit-alone mark is kept. The kit
/// is given by what its file holds, as a phone has it.
#[tokio::test]
async fn recover_from_file_kit_alone() {
    let line = Line::new(5).await;
    let (kit_dir, b) = dirs();
    let kit = std::fs::read(line.kit_file(kit_dir.path(), 5)).unwrap();
    let kit = KitSpec::Text(ndn_cert::KitText::new(kit));
    let device = Device::new(b.path(), None).await;
    let asked = request(b.path(), kit, None, else_kit(Some(5)));

    let done = recover(asked, &device, &secrets(&line))
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));

    assert_eq!(
        done.source,
        NewestSource::Kit {
            v_kit: 5,
            written_secs: Some(WRITTEN),
            jumped_to: 5 + 64,
        }
    );
    let x = &done.recovered.version;
    assert_eq!(x.bump.context.version(), 69);
    assert_eq!(done.recovered.root_version.context.version(), 70);
    assert_eq!(device.p.keyring().version_of(&line.ns), Some(70));
    // The old root is no anchor and is
    // revoked, and no other kit is kept.
    let old_root = line.genesis.key_name().clone();
    assert!(x.old_root_keys.contains(&old_root));
    assert!(x.bump.context.is_revoked(&old_root));
    assert_eq!(x.kept_kits, vec![line.kit.key_name()]);
    let (_, laptop) = line.laptop_key().await;
    assert!(validates(&line, open(&line.versions[4]), &laptop).await);
    assert!(!validates(&line, open(&done.recovered.root_version.data), &laptop).await);
    assert_eq!(
        ndn_cert::read_kit_alone_marks(b.path()).unwrap(),
        vec![ndn_cert::KitAloneMark {
            namespace: line.ns.clone(),
            v_kit: 5,
            jumped_to: 69,
        }]
    );
    device.stop().await;
}

/// A kit's copy as large as one is written, more than a kit before 2026-12-30 carried: an empty
/// computer recovers from it with no network. With more, the kit has the newest version alone.
#[tokio::test]
async fn a_kit_at_the_writers_bound_recovers_alone() {
    use ndn_security::self_certifying::LINEAGE_OCTETS_MAX as BEFORE;
    // The line: version 1, a version that adds a root, and one that root signs.
    let build = async |octets: usize| {
        let mut line = Line::new(3).await;
        let second = Ed25519Signer::from_seed(&[8; 32], line.ns.clone().append("KEY").append("r2"));
        let second: Arc<dyn Signer> = Arc::new(second);
        let root = ndn_cert::recovery_anchor(Arc::clone(&second))
            .await
            .unwrap();
        let next = |version: u64| {
            let next = open(line.versions.last().unwrap()).with_version(version);
            assert!(next.add_anchor(root.clone()));
            next
        };
        let mut large = next(4);
        for i in 0u32.. {
            if large.encode_content().len() + line.versions[0].raw().len() + 700 > octets {
                break;
            }
            let ca = line.ns.clone().append([7; 40]).append(i.to_be_bytes());
            large = large.with_ca_endpoint(ca);
        }
        let large = large.sign_into_data_async(line.genesis.as_ref()).await;
        let last = next(5).sign_into_data_async(second.as_ref()).await;
        line.versions.extend([large.unwrap(), last.unwrap()]);
        line
    };
    let line = build(BEFORE).await;
    let copy = ndn_cert::kit_lineage(&line.versions);
    let before: usize = copy[..2].iter().map(|d| d.raw().len()).sum();
    assert!(copy.len() == 3 && before > BEFORE - 1024, "{before}");
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let asked = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));
    let done = recover(asked, &device, &secrets(&line)).await;
    let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert_eq!(done.recovered.root_version.context.version(), 70);
    device.stop().await;

    let over = build(BEFORE + 2048).await;
    for (line, alone) in [(&line, true), (&over, false)] {
        let copy = ndn_cert::KitPublic {
            lineage: ndn_cert::kit_lineage(&line.versions),
            ..Default::default()
        };
        assert_eq!(copy.lineage.len(), if alone { 3 } else { 1 });
        assert_eq!(copy.recovers_alone(&line.ns), alone);
    }
}

/// Recovering from the kit's own copy alone leaves out nothing that it revokes, however large it
/// is: nothing in there is a thief's.
#[tokio::test]
async fn a_large_copy_of_the_kit_loses_no_revocation() {
    let mut line = Line::new(4).await;
    let name = |i: u32| format!("{}/member/old-{i}/KEY/1", line.ns).parse::<Name>();
    let removed: Vec<Name> = (0..470).map(|i| name(i).unwrap()).collect();
    let last = open(line.versions.last().unwrap()).with_version(5);
    let last = (removed.iter().cloned()).fold(last, SignedTrustContext::with_revocation);
    let last = last.sign_into_data_async(line.genesis.as_ref()).await;
    line.versions.push(last.unwrap());
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let asked = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));
    let done = recover(asked, &device, &secrets(&line)).await;
    let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    let version = &done.recovered.version;
    assert!(version.left_out.still.is_some(), "{:?}", version.left_out);
    let now = &done.recovered.root_version.context;
    assert!(removed.iter().all(|key| now.is_revoked(key)));
    device.stop().await;
}

/// The old master revoked the laptop key at `V_kit + 3`, then was lost; the
/// network is blocked, so the recovery downgrades to the kit's copy (v5,
/// which does not know the revocation). The laptop's certificate does not
/// verify under the kit line: blocking the network re-admits no key.
#[tokio::test]
async fn kit_alone_does_not_readmit_revoked() {
    let mut line = Line::new(5).await;
    let (laptop_key, laptop) = line.laptop_key().await;
    line.extend_to(7).await;
    line.revoke(&laptop_key).await;
    assert!(!validates(&line, open(&line.versions[7]), &laptop).await);
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let asked = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));

    let done = recover(asked, &device, &secrets(&line))
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert!(matches!(done.source, NewestSource::Kit { v_kit: 5, .. }));
    assert!(!validates(&line, open(&done.recovered.version.bump.data), &laptop).await);
    assert!(!validates(&line, open(&done.recovered.root_version.data), &laptop).await);
    device.stop().await;
}

/// A device that comes back holding `V_kit + 10`, whose anchors still list
/// the kit, takes the kit line's jump directly: no split.
#[tokio::test]
async fn kit_alone_jump_converges() {
    let mut line = Line::new(5).await;
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let asked = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));
    let done = recover(asked, &device, &secrets(&line))
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));

    line.extend_to(15).await;
    let returning = open(&line.versions[14]);
    let (taken, _) = ndn_cert::open_context_update(&returning, &done.recovered.version.bump.data)
        .await
        .unwrap();
    assert_eq!(taken.version(), 69);
    ndn_cert::open_context_update(&taken, &done.recovered.root_version.data)
        .await
        .unwrap();
    device.stop().await;
}

/// A device comes back holding `V_kit + 100` of the real line: the kit line
/// cannot be its next version, and the recovered device's refresh tells
/// its host (`kit-line-diverged`, next step: recover again).
#[tokio::test]
async fn kit_alone_reports_divergence() {
    use ndn_cert::report::TrustEvent;
    let mut line = Line::new(5).await;
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let asked = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));
    recover(asked, &device, &secrets(&line))
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));

    line.extend_to(105).await;
    let returning = tempfile::tempdir().unwrap();
    line.keep_in(returning.path(), 105);
    device.reaches(returning.path());
    let mut events = device.p.events();
    let results = crate::refresh::refresh_contexts(&device.p, Some(line.ns.clone()))
        .await
        .unwrap();
    assert_eq!(results[0].detail.code, code::KIT_LINE_DIVERGED.code);
    let diverged = loop {
        match events.try_recv().expect("an event") {
            TrustEvent::KitLineDiverged {
                namespace,
                v_kit,
                jumped_to,
                offered,
                code: c,
            } => break (namespace, v_kit, jumped_to, offered, c),
            _ => continue,
        }
    };
    assert_eq!(
        diverged,
        (
            line.ns.to_string(),
            5,
            69,
            105,
            code::KIT_LINE_DIVERGED.code.to_owned()
        )
    );
    assert_eq!(
        code::KIT_LINE_DIVERGED.next,
        ndn_cert::report::NextStep::RecoverAgain
    );
    // The mark stays until the person recovers again or dismisses it.
    assert_eq!(ndn_cert::read_kit_alone_marks(b.path()).unwrap().len(), 1);
    super::recover::dismiss_kit_line(b.path(), &line.ns).unwrap();
    assert!(ndn_cert::read_kit_alone_marks(b.path()).unwrap().is_empty());
    device.stop().await;
}

/// Words alone, nothing answering: refused — a word kit carries no version
/// to start from (`kit-alone-needs-file-kit`). Words without the namespace
/// line, or with an ordinary namespace and no anchor link, are refused
/// before anything is asked. Nothing is left behind.
#[tokio::test]
async fn words_alone_offline_refused() {
    let line = Line::new(5).await;
    let (_unused, b) = dirs();
    let device = Device::new(b.path(), None).await;
    let asked = request(
        b.path(),
        KitSpec::Words,
        Some(line.ns.clone()),
        else_kit(Some(5)),
    );
    let refused = recover(asked, &device, &secrets(&line))
        .await
        .err()
        .unwrap();
    assert_code(&refused, code::KIT_ALONE_NEEDS_FILE_KIT);
    left_empty(&device, b.path(), &line.ns);

    let refused = recover(
        request(b.path(), KitSpec::Words, None, via_hub()),
        &device,
        &secrets(&line),
    )
    .await
    .err()
    .unwrap();
    assert_code(&refused, code::KIT_NAMES_NO_NAMESPACE);
    let refused = recover(
        request(
            b.path(),
            KitSpec::Words,
            Some("/home/bob".parse().unwrap()),
            via_hub(),
        ),
        &device,
        &secrets(&line),
    )
    .await
    .err()
    .unwrap();
    assert_code(&refused, code::KIT_NEEDS_ANCHOR_LINK);
    left_empty(&device, b.path(), &line.ns);
    device.stop().await;
}

/// The Hub serves a line whose newest no longer lists the kit: the
/// adoption succeeded, the recovery is refused (`kit-not-an-anchor`), and
/// what was adopted is forgotten again — the PIB is as empty as before.
#[tokio::test]
async fn failed_adoption_leaves_pib_empty() {
    let mut line = Line::new(5).await;
    line.remove_kit().await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 6);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let refused = recover(
        request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub()),
        &device,
        &secrets(&line),
    )
    .await
    .err()
    .unwrap();
    assert_code(&refused, code::KIT_NOT_AN_ANCHOR);
    left_empty(&device, b.path(), &line.ns);
    device.stop().await;
}

/// A Hub withholding the newest, serving v3 to a kit made at v5: refused
/// (`kit-newer-than-network`) — the kit's version is a floor — and never
/// downgraded to the kit's copy, as something answered. Forgotten again.
#[tokio::test]
async fn fake_hub_older_than_kit_refused() {
    let line = Line::new(5).await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 3);
    let kit_dir = tempfile::tempdir().unwrap();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let asked = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));
    let refused = recover(asked, &device, &secrets(&line))
        .await
        .err()
        .unwrap();
    assert_code(&refused, code::KIT_NEWER_THAN_NETWORK);
    assert_eq!(refused.param("v_kit"), Some("5"));
    assert_eq!(refused.param("newest"), Some("3"));
    left_empty(&device, b.path(), &line.ns);
    device.stop().await;
}

/// A Hub serving another line of the namespace, its version 1 signed by
/// the same genesis key (a thief's copy): what the kit carries differs, so
/// it is a fork (`genesis-fork`), forgotten again.
#[tokio::test]
async fn fake_hub_forged_genesis() {
    let line = Line::new(5).await;
    let forged = line.fork(6).await;
    let (hub, b) = dirs();
    forged.keep_in(hub.path(), 6);
    let kit_dir = tempfile::tempdir().unwrap();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let refused = recover(
        request(b.path(), KitSpec::File(kit), None, via_hub()),
        &device,
        &secrets(&line),
    )
    .await
    .err()
    .unwrap();
    assert_code(&refused, code::GENESIS_FORK);
    left_empty(&device, b.path(), &line.ns);
    device.stop().await;
}

/// Review H1: the Hub withholds the version revoking the laptop key (it
/// serves v5; the real newest, v8, revokes the key). Recovered from the
/// Hub: a holder of v8, whose anchors
/// list the kit, takes the jump directly — and the laptop's key must not
/// chain there again.
#[tokio::test]
async fn a_withheld_revocation_readmits_nothing() {
    let mut line = Line::new(5).await;
    let (laptop_key, laptop) = line.laptop_key().await;
    line.extend_to(7).await;
    line.revoke(&laptop_key).await;
    assert!(!validates(&line, open(&line.versions[7]), &laptop).await);
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub());

    let done = recover(asked, &device, &secrets(&line))
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert!(
        matches!(
            done.source,
            NewestSource::Network {
                version: 5,
                jumped_to: Some(69),
                ..
            }
        ),
        "{:?}",
        done.source
    );
    let holder = open(&line.versions[7]);
    let (taken, _) = ndn_cert::open_context_update(&holder, &done.recovered.version.bump.data)
        .await
        .unwrap();
    assert_eq!(taken.version(), 69);
    assert!(
        !validates(&line, taken, &laptop).await,
        "the jump re-admitted a key the withheld version revoked"
    );
    assert!(!validates(&line, open(&done.recovered.root_version.data), &laptop).await);
    device.stop().await;
}

/// Re-review Low1: a recovery that jumps (the newest from the Hub alone)
/// keeps no other kit, whatever `kept_kits` names — as a kit-alone one: a
/// withheld version may have revoked the kit named.
#[tokio::test]
async fn a_jump_keeps_no_other_kit() {
    let mut line = Line::new(4).await;
    let other_seed = RecoverySeed::generate().unwrap();
    let other = ndn_cert::recovery_anchor(Arc::new(other_seed.signer(&line.ns)))
        .await
        .unwrap();
    let next = ndn_cert::add_recovery_anchor(
        line.genesis.as_ref(),
        line.versions.last().unwrap(),
        &other,
        None,
        &KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    line.versions.push(next);
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub());
    asked.kept_kits = vec![other.key_name().clone()];

    let done = recover(asked, &device, &secrets(&line))
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert!(
        matches!(
            done.source,
            NewestSource::Network {
                jumped_to: Some(69),
                ..
            }
        ),
        "{:?}",
        done.source
    );
    let x = &done.recovered.version;
    assert_eq!(x.kept_kits, vec![line.kit.key_name()]);
    assert!(
        x.bump.context.is_revoked(&other.key_name()),
        "a jump kept a kit named with kept_kits"
    );
    device.stop().await;
}

/// Review H2: an ordinary namespace's file kit whose fingerprint — written
/// beside the sealed key, rewritable without the passphrase — names
/// someone else's root, whose context lists the person's kit key. On a
/// device holding none of it, from the Hub or from the kit's own lineage:
/// refused before anything is adopted or signed.
#[tokio::test]
async fn ordinary_namespace_on_the_kit_fingerprint_alone_refused() {
    let forged = Line::ordinary(3).await;
    let fingerprint = ndn_cert::anchor_fingerprint(
        open(&forged.versions[0])
            .anchors()
            .iter()
            .next()
            .unwrap()
            .value(),
    );
    let (hub, b) = dirs();
    forged.keep_in(hub.path(), 3);
    let kit_dir = tempfile::tempdir().unwrap();
    let kit = forged.kit_file_naming(kit_dir.path(), 3, Some(fingerprint));
    let device = Device::new(b.path(), Some(hub.path())).await;
    let refused = recover(
        request(b.path(), KitSpec::File(kit.clone()), None, via_hub()),
        &device,
        &secrets(&forged),
    )
    .await
    .err()
    .expect("a namespace adopted on the kit file's fingerprint alone");
    assert_code(&refused, code::KIT_NEEDS_ANCHOR_LINK);
    left_empty(&device, b.path(), &forged.ns);
    device.stop().await;

    let offline = tempfile::tempdir().unwrap();
    let device = Device::new(offline.path(), None).await;
    let asked = request(offline.path(), KitSpec::File(kit), None, else_kit(Some(3)));
    let refused = recover(asked, &device, &secrets(&forged))
        .await
        .err()
        .expect("a namespace adopted from the kit file's lineage on its fingerprint alone");
    assert_code(&refused, code::KIT_NEEDS_ANCHOR_LINK);
    left_empty(&device, offline.path(), &forged.ns);
    device.stop().await;
}

/// Secrets of a person who stops the recovery at the kit passphrase
/// (Ctrl-C): told when it is asked, never answered.
struct Stopped {
    asked: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl SecretSource for Stopped {
    async fn secret(&self, _request: &SecretRequest) -> Result<RootSecret, RootError> {
        self.asked.notify_one();
        std::future::pending().await
    }
}

/// Review M2: a recovery from the kit's own copy stopped at the passphrase
/// prompt (the process ends: nothing after it runs), then run again:
/// still the kit-alone rule, the jump and the mark.
#[tokio::test]
async fn stopped_at_the_passphrase_then_rerun_keeps_the_kit_alone_rule() {
    let line = Line::new(5).await;
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let stopped = Stopped {
        asked: tokio::sync::Notify::new(),
    };
    let asked = request(
        b.path(),
        KitSpec::File(kit.clone()),
        None,
        else_kit(Some(5)),
    );
    tokio::select! {
        _ = recover(asked, &device, &stopped) => panic!("the recovery went on without the passphrase"),
        () = stopped.asked.notified() => {}
    }

    let again = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));
    let done = recover(again, &device, &secrets(&line))
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert!(
        matches!(
            done.source,
            NewestSource::Kit {
                v_kit: 5,
                jumped_to: 69,
                ..
            }
        ),
        "{:?}",
        done.source
    );
    assert!(
        done.recovered
            .version
            .old_root_keys
            .contains(line.genesis.key_name())
    );
    assert_eq!(ndn_cert::read_kit_alone_marks(b.path()).unwrap().len(), 1);
    device.stop().await;
}

/// Review M5: the device holds v3 of the line (adopted earlier) and nothing
/// answers; the file kit's own copy is v5. Recovering from the held v3
/// would vouch for an older version than the kit's: refused — the kit's
/// version is a floor on the held path too.
#[tokio::test]
async fn held_older_than_the_kit_refused() {
    let line = Line::new(5).await;
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let Reach::Running(session) = device.reach().await.unwrap() else {
        panic!("the device runs");
    };
    let older = ndn_cert::kit_lineage(&line.versions[..3]);
    session
        .adopt(&Adoption::Lineage {
            namespace: &line.ns,
            lineage: &older,
        })
        .await
        .unwrap();
    let mut asked = request(b.path(), KitSpec::File(kit), None, else_kit(Some(5)));
    asked.from_held = true;
    let refused = recover(asked, &device, &secrets(&line))
        .await
        .err()
        .expect("recovered from a held version older than the kit's");
    assert_code(&refused, code::KIT_NEWER_THAN_NETWORK);
    assert_eq!(refused.param("newest"), Some("3"));
    assert_eq!(device.p.keyring().version_of(&line.ns), Some(3));
    device.stop().await;
}

/// Review L6: a namespace named that is not the one the file kit recovers:
/// refused before anything is adopted (`kit-other-namespace`).
#[tokio::test]
async fn named_namespace_other_than_the_kit_refused() {
    let line = Line::new(5).await;
    let other = ndn_security::self_certifying::self_certifying_name(
        &Ed25519Signer::from_seed(&[62; 32], Name::root()).public_key_bytes(),
    );
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    let asked = request(
        b.path(),
        KitSpec::File(kit),
        Some(other.clone()),
        else_kit(Some(5)),
    );
    let refused = recover(asked, &device, &secrets(&line))
        .await
        .err()
        .expect("recovered another namespace than the kit's");
    assert_code(&refused, code::KIT_OTHER_NAMESPACE);
    left_empty(&device, b.path(), &other);
    left_empty(&device, b.path(), &line.ns);
    device.stop().await;
}

/// Review M4: every endpoint given is linked, and every link made for step
/// 1 is taken down once the newest version is known — after a recovery,
/// and after a refusal — so no stranger keeps the namespace's trust
/// context routed to it.
#[tokio::test]
async fn recovery_links_taken_down_after_the_newest_is_known() {
    let line = Line::new(5).await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let other: SocketAddr = "198.51.100.9:6363".parse().unwrap();
    let both = RecoverFrom::Network {
        endpoints: vec![other, hub_addr()],
    };
    recover(
        request(
            b.path(),
            KitSpec::Words,
            Some(line.ns.clone()),
            both.clone(),
        ),
        &device,
        &secrets(&line),
    )
    .await
    .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    let links = vec![
        RecoveryLink(other.to_string()),
        RecoveryLink(hub_addr().to_string()),
    ];
    assert_eq!(*device.unrouted.lock(), links);
    device.stop().await;

    let mut removed = Line::new(5).await;
    removed.remove_kit().await;
    let (hub, b) = dirs();
    removed.keep_in(hub.path(), 6);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let refused = recover(
        request(b.path(), KitSpec::Words, Some(removed.ns.clone()), both),
        &device,
        &secrets(&removed),
    )
    .await
    .err()
    .unwrap();
    assert_code(&refused, code::KIT_NOT_AN_ANCHOR);
    assert_eq!(*device.unrouted.lock(), links);
    device.stop().await;
}

/// Review L1: the kit's own copy is used only at the version the person
/// said yes to. Not asked yet, the refusal names the kit's version and
/// date; a yes to another version (the file changed since) is refused the
/// same way; nothing is left behind either time.
#[tokio::test]
async fn kit_copy_used_only_at_the_version_confirmed() {
    let line = Line::new(5).await;
    let (kit_dir, b) = dirs();
    let kit = line.kit_file(kit_dir.path(), 5);
    let device = Device::new(b.path(), None).await;
    for asked in [None, Some(4)] {
        let refused = recover(
            request(b.path(), KitSpec::File(kit.clone()), None, else_kit(asked)),
            &device,
            &secrets(&line),
        )
        .await
        .err()
        .expect("recovered from the kit's copy without a yes to its version");
        assert_code(&refused, code::NEWEST_UNCONFIRMED);
        assert_eq!(refused.param("v_kit"), Some("5"));
        assert_eq!(refused.param("written_secs"), Some(&*WRITTEN.to_string()));
        left_empty(&device, b.path(), &line.ns);
    }
    let done = recover(
        request(b.path(), KitSpec::File(kit), None, else_kit(Some(5))),
        &device,
        &secrets(&line),
    )
    .await
    .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert!(matches!(done.source, NewestSource::Kit { v_kit: 5, .. }));
    device.stop().await;
}

/// ok7-3: recovered on an empty computer, whatever the Hub has: the tablet asks by itself with the
/// key it has, the digits it shows are typed, and it goes on with that key. Another one whose
/// request ends keeps its key too.
#[tokio::test]
async fn ok7_a_device_asks_by_itself_after_a_recovery() {
    use crate::KeyVault as _;
    use ndn_cert::OutgoingState;
    use ndn_cert::report::EnrollOutcome;
    let mut line = Line::new(3).await;
    let next = open(line.versions.last().unwrap());
    let next = next.with_ca_endpoint(line.ns.clone().append("CA"));
    let schema = ndn_cert::namespace_schema(&line.ns).unwrap();
    let next = next
        .with_schema_blobs(schema.blobs())
        .unwrap()
        .schema_authoritative();
    let old_ca = ndn_cert::ca_key_name(&line.ns);
    let next = next.with_key_role(ndn_security::KeyRole::ROOT_DEVICE, old_ca.clone());
    let next = next.with_version(4);
    let next = next.sign_into_data_async(line.genesis.as_ref()).await;
    line.versions.push(next.unwrap());
    line.record_root_device().await;
    let (hub, b) = dirs();
    line.keep_in(hub.path(), 5);
    let device = Device::new(b.path(), Some(hub.path())).await;
    let mut asked = request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub());
    asked.lost = Some(1_000);
    let done = recover(asked, &device, &secrets(&line)).await;
    let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));

    // The tablet, its certificate of before, and the version it took since.
    let c = TempDir::new().unwrap();
    let vault = crate::ca_host::tests::pair_join::TestVault {
        root: c.path().to_path_buf(),
    };
    let mgr = SecurityManager::new();
    let root = line.genesis.key_name();
    mgr.register_signer(root.clone(), Arc::clone(&line.genesis));
    let signer = Ed25519Signer::from_seed(&[70; 32], old_ca.clone());
    let public = signer.public_key_bytes().to_vec();
    mgr.register_signer(old_ca.clone(), Arc::new(signer));
    let ca_cert = mgr.certify(&old_ca, public.into(), root, 86_400_000).await;
    let data = |cert: &ndn_security::Certificate| {
        Data::decode(ndn_cert::ca::serialize_cert(cert).into()).unwrap()
    };
    vault.keep_issuers(&[data(&ca_cert.unwrap())]).unwrap();
    let mut keys = Vec::new();
    for at in ["tablet", "phone"] {
        let key = line.ns.clone().append("member").append(at);
        let key = key.append("KEY").append("k");
        let public = vault.generate(&key).unwrap().public_key().unwrap();
        let by = ndn_security::cert_name::NDNCERT_ISSUER;
        let cert = mgr.certify_as(&key, public.clone(), &old_ca, 86_400_000, by, None);
        vault
            .store_certificate(&key, &data(&cert.await.unwrap()))
            .unwrap();
        keys.push((key, public));
    }
    verified(b.path(), &keys[0].0, &keys[0].1, 500);
    let keyring = Arc::new(Keyring::new());
    let genesis = ndn_security::self_certifying::Genesis::open_stored(&line.versions[0]).await;
    let ctx = Arc::new(open(&line.versions[4]));
    keyring.adopt_genesis(&genesis.unwrap(), ctx).unwrap();
    line.keep_in(c.path(), 5);
    let as_held = |keyring: &Arc<Keyring>| {
        Participant::new(ParticipantParts {
            engine: device.p.engine().clone(),
            keyring: Arc::clone(keyring),
            store: Arc::new(PibContextStore::new(c.path())),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        })
    };
    let tablet = as_held(&keyring);
    let mut cfg = crate::ca_host::tests::namespace_cfg(b.path(), Vec::new());
    (cfg.identity, cfg.prefix) = (line.ns.clone().append("CA"), line.ns.clone());
    let contexts = Arc::new(PibContextStore::new(b.path()));
    let ca = crate::ca_host::PreparedCa::prepare(cfg, contexts, None, None).await;
    let ca = ca.unwrap_or_else(|e| panic!("{e:?}"));
    let cancel = tokio_util::sync::CancellationToken::new();
    let ca = ca.start(device.p.engine(), cancel.clone()).unwrap();
    let again = ca.asked_again().unwrap();
    assert!(ca.pairing().asks_again_for(&line.ns) && !ca.pairing().code_open_for(&line.ns));

    let ask = |key| crate::enroll::ask_again(&tablet, &vault, key);
    // Who has the lost computer ends its CA himself and names one of his own.
    let his = open(&line.versions[4]).with_version(1_000);
    let his = his.with_revocation(old_ca.clone());
    let his = his
        .sign_into_data_async(line.genesis.as_ref())
        .await
        .unwrap();
    let theirs = Arc::new(Keyring::new());
    let genesis = ndn_security::self_certifying::Genesis::open_stored(&line.versions[0]).await;
    let before = Arc::new(open(&line.versions[4]));
    theirs.adopt_genesis(&genesis.unwrap(), before).unwrap();
    theirs.adopt_update(Arc::new(open(&his))).unwrap();
    let followed = crate::enroll::ask_again(&as_held(&theirs), &vault, &keys[0].0).await;
    let followed = followed.expect_err("refused");
    assert!(
        followed.reason.contains("by the root it is from"),
        "{followed:?}"
    );
    // By the version of before it would take the word of whoever has the old CA.
    let early = ask(&keys[0].0).await.expect_err("refused");
    assert!(
        early.reason.contains("no recovery this device knows of"),
        "{early:?}"
    );
    for version in [&done.recovered.version.bump, &done.recovered.root_version] {
        keyring.adopt_update(Arc::new(open(&version.data))).unwrap();
    }
    let mut shown = Vec::new();
    for (key, _) in &keys {
        let Ok(EnrollOutcome::Pending(asked)) = ask(key).await else {
            panic!("{key} asks");
        };
        shown.push(asked.code);
    }
    let known: Vec<_> = again
        .waiting()
        .iter()
        .map(|w| (w.device.clone(), w.known))
        .collect();
    assert!(known.contains(&("tablet".into(), true)) && known.contains(&("phone".into(), false)));
    assert!(
        ca.approvals().unwrap().pending().is_empty(),
        "no admin's list has them"
    );
    again.accept(&shown[0], "her").unwrap();
    again.close().unwrap();
    assert!(!ca.pairing().asks_again_for(&line.ns));

    for (i, (key, public)) in keys.iter().enumerate() {
        let name = key.to_string();
        let ended = crate::approval_wait::wait_for_decision(
            &tablet,
            &vault,
            &name,
            Some(std::time::Instant::now() + std::time::Duration::from_secs(20)),
            &cancel,
        );
        let ended = ended.await;
        let crate::approval_wait::Waited::Ended(ended) = ended else {
            panic!("{key}: {ended:?}");
        };
        let issued = matches!(ended.state, OutgoingState::Issued { .. });
        assert_eq!(issued, i == 0, "{:?}", ended.state);
        let held = vault.issued_certificate(key).unwrap().unwrap();
        let held = Data::decode(held).unwrap();
        let held = ndn_security::Certificate::decode(&held).unwrap();
        assert_eq!(&held.public_key, public);
        let by = ndn_security::cert_name::key_name_of(held.issuer.as_ref().unwrap());
        assert_eq!(by == done.recovered.ca_key, issued);
        assert!(vault.signer(key).is_ok(), "its key stays");
    }
    device.stop().await;
}

/// ok7-4: ended between the certificates and `N+1`. Nobody follows anything new: the version held
/// stands, no CA's store has the certificate, and the recovery done again is as if it were the first.
#[tokio::test]
async fn ok7_ended_before_the_version_nothing_new_counts() {
    let mut line = Line::new(4).await;
    line.record_root_device().await;
    let (laptop, its) = line.laptop_key().await;
    let b = TempDir::new().unwrap();
    line.keep_in(b.path(), 5);
    verified(b.path(), &laptop, &its.cert.public_key, 500);
    let mut device = Device::new(b.path(), None).await;
    device.certs = vec![its.cert.clone()];
    let Reach::Running(session) = device.reach().await.unwrap() else {
        panic!("the device runs");
    };
    let lineage = ndn_cert::kit_lineage(&line.versions);
    let adoption = Adoption::Lineage {
        namespace: &line.ns,
        lineage: &lineage,
    };
    session.adopt(&adoption).await.unwrap();
    let asked = || {
        let mut asked = on_held(b.path(), &line, 1_000);
        asked.in_hand = vec![laptop.clone()];
        asked
    };
    let ended = Arc::new(tokio::sync::Notify::new());
    device.ended = Some(Arc::clone(&ended));
    let words = secrets(&line);
    tokio::select! {
        _ = recover(asked(), &device, &words) => panic!("the recovery went on"),
        () = ended.notified() => {}
    }
    assert_eq!(device.p.keyring().version_of(&line.ns), Some(5));
    let held = ndn_cert::read_stored_context(b.path(), &line.ns)
        .unwrap()
        .unwrap();
    assert_eq!(held.0.version(), 5);
    let pib = ndn_security::FilePib::open(b.path(), None).unwrap();
    assert!(
        ndn_cert::RootStore::open_for(&pib, &line.ns)
            .unwrap()
            .is_none()
    );
    assert!(!ndn_cert::ca_dir(b.path(), &line.ns).exists());

    device.ended = None;
    let done = recover(asked(), &device, &words).await;
    let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert_eq!(done.recovered.again.len(), 1);
    let n2 = &done.recovered.root_version.context;
    assert_eq!(n2.version(), 7);
    assert!(!n2.is_revoked(&laptop));
    device.stop().await;
}

/// ok7-13, ok7-14, ok7-15: a Hub counts as known by the record or by a version stored before the
/// loss that advertises it. Ticked, it goes on with its key; not ticked, and on an empty computer,
/// its key is revoked by name.
#[tokio::test]
async fn ok7_a_hub_that_is_not_ticked_is_revoked_by_name() {
    for empty in [false, true] {
        let mut line = Line::new(3).await;
        let mut of = Vec::new();
        for (at, seed) in [("node/hub/a", 40), ("node/old/a", 41), ("node/seen/a", 42)] {
            of.push(certified(&line, at, seed).await);
        }
        let relay =
            |(key, cert): &(Name, ndn_security::Certificate)| ndn_security::AdvertisedRelay {
                device: crate::renewal::key_identity(key),
                key: Some(ndn_security::public_key_digest(&cert.public_key)),
                endpoints: vec!["192.0.2.7:6363".into()],
                preference: 0,
            };
        let next = open(line.versions.last().unwrap());
        let next = next.with_ca_endpoint(line.ns.clone().append("CA"));
        let next = next.with_relays(vec![relay(&of[0]), relay(&of[1])]);
        let next = next.with_version(4);
        let next = next.sign_into_data_async(line.genesis.as_ref()).await;
        line.versions.push(next.unwrap());
        line.record_root_device().await;
        let (hub, b) = dirs();
        line.keep_in(if empty { hub.path() } else { b.path() }, 5);
        if !empty {
            let store = ndn_security::KeyStore::File;
            ndn_security::FilePib::create(b.path(), None, store).unwrap();
            verified(b.path(), &of[2].0, &of[2].1.public_key, 500);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let lost = super::enc::now_ms();
        let mut device = Device::new(b.path(), empty.then(|| hub.path())).await;
        // The certificate of one that only a version names isn't known: it stays unnamed.
        device.certs = vec![of[0].1.clone(), of[2].1.clone()];
        let mut asked = match empty {
            true => request(b.path(), KitSpec::Words, Some(line.ns.clone()), via_hub()),
            false => on_held(b.path(), &line, lost),
        };
        if !empty {
            let Reach::Running(session) = device.reach().await.unwrap() else {
                panic!("the device runs");
            };
            let adoption = Adoption::Lineage {
                namespace: &line.ns,
                lineage: &ndn_cert::kit_lineage(&line.versions),
            };
            session.adopt(&adoption).await.unwrap();
            let offered = super::in_hand::offered(&device, b.path(), &line.ns, lost).await;
            let offered = offered.unwrap();
            assert!(
                offered
                    .iter()
                    .all(|o| o.role == ndn_cert::roles::Role::Node)
            );
            let keys: Vec<_> = offered.into_iter().map(|o| o.key).collect();
            assert_eq!(keys, [of[0].0.clone(), of[2].0.clone()]);
            // Not by a version stored since.
            let before = super::in_hand::offered(&device, b.path(), &line.ns, 1_000).await;
            assert_eq!(before.unwrap().len(), 1);
            asked.in_hand = vec![of[0].0.clone()];
        }
        let done = recover(asked, &device, &secrets(&line)).await;
        let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
        let n2 = &done.recovered.root_version.context;
        let revoked = |i: usize| n2.revocations().contains(&of[i].0);
        assert_eq!([0, 1, 2].map(revoked), [empty, false, !empty]);
        assert_eq!(done.recovered.again.len(), usize::from(!empty));
        let gone = if empty { &of[0] } else { &of[2] };
        let cut = n2.revocation_cut(&gone.0).expect("with a cut");
        let digest = ndn_security::public_key_digest(&gone.1.public_key);
        assert_eq!(cut.key_digest(), Some(&digest));
        assert!(cut.lost_at().is_some());
        device.stop().await;
    }
}

/// LinkSec on H7: whoever has the lost computer makes Hubs of his own, certifies the real one's
/// key under another name, and advertises its name with a key of his. The version still fits in a
/// packet, and names the Hub known before, by the key recorded.
#[tokio::test]
async fn ok7_a_thiefs_hubs_crowd_out_no_real_one() {
    let mut line = Line::new(3).await;
    let real = certified(&line, "node/hub/a", 40).await;
    let named = certified(&line, "node/named/a", 41).await;
    let alias = certified(&line, "node/alias/a", 41).await;
    let his = certified(&line, "node/hub/a", 77).await;
    // The real key once more under its own device's name.
    let evil = certified(&line, "node/named/evil", 41).await;
    let relay = |(key, cert): &(Name, ndn_security::Certificate)| ndn_security::AdvertisedRelay {
        device: crate::renewal::key_identity(key),
        key: Some(ndn_security::public_key_digest(&cert.public_key)),
        endpoints: vec!["192.0.2.7:6363".into()],
        preference: 0,
    };
    let mut made = Vec::new();
    for i in 0..60 {
        made.push(certified(&line, &format!("node/his{i}/a"), 100 + i).await);
    }
    let honest = vec![relay(&named)];
    let mut theirs = vec![relay(&his), relay(&named)];
    theirs.extend(made.iter().take(20).map(relay));
    for (version, relays) in [(4, honest), (5, theirs)] {
        let next = open(line.versions.last().unwrap()).with_relays(relays);
        let next = next.with_version(version);
        let next = next.sign_into_data_async(line.genesis.as_ref()).await;
        line.versions.push(next.unwrap());
    }
    line.record_root_device().await;
    let b = TempDir::new().unwrap();
    line.keep_in(b.path(), 6);
    // Kept here before the loss.
    for (path, read) in ndn_cert::read_stored_versions(b.path(), &line.ns).unwrap() {
        if read.unwrap().0.version() == 4 {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            let then = std::time::UNIX_EPOCH + std::time::Duration::from_millis(500);
            file.set_modified(then).unwrap();
        }
    }
    let mut device = Device::new(b.path(), None).await;
    let Reach::Running(session) = device.reach().await.unwrap() else {
        panic!("the device runs");
    };
    let adoption = Adoption::Lineage {
        namespace: &line.ns,
        lineage: &ndn_cert::kit_lineage(&line.versions),
    };
    session.adopt(&adoption).await.unwrap();
    verified(b.path(), &real.0, &real.1.public_key, 500);
    device.certs = vec![
        alias.1.clone(),
        evil.1.clone(),
        named.1.clone(),
        his.1.clone(),
        real.1.clone(),
    ];
    for (key, cert) in &made {
        verified(b.path(), key, &cert.public_key, 2_000);
        device.certs.push(cert.clone());
    }
    let done = recover(on_held(b.path(), &line, 1_000), &device, &secrets(&line)).await;
    let done = done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    let n2 = &done.recovered.root_version;
    assert!(n2.data.raw().len() <= 8_800, "{}", n2.data.raw().len());
    let hubs = n2.context.revocations().iter();
    let hubs = hubs.filter(|r| r.to_string().contains("/node/")).count();
    assert_eq!(hubs, 16);
    for (key, cert) in [&real, &named, &evil] {
        let cut = n2.context.revocation_cut(key).expect("named");
        let digest = ndn_security::public_key_digest(&cert.public_key);
        assert_eq!(cut.key_digest(), Some(&digest));
    }
    assert!(!n2.context.is_revoked(&alias.0));
    device.stop().await;
}

/// No program runs on this computer.
struct Off;

#[async_trait::async_trait]
impl RunningDevice for Off {
    fn address(&self) -> String {
        "off".into()
    }
    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(Reach::NotRunning {
            error: "nothing listens".into(),
        })
    }
    async fn collections(
        &self,
        _: &[LostKey],
        _: Option<&ndn_security::Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        Ok(Vec::new())
    }
    fn collections_done(&self, _: bool) {}
}

/// The versions of `ns` kept in `pib`, oldest first.
fn kept(pib: &Path, ns: &Name) -> Vec<Data> {
    let versions = ndn_cert::read_stored_versions(pib, ns).unwrap();
    versions.into_iter().map(|(_, v)| v.unwrap().1).collect()
}

/// Whether the kit with this public key counts for a program that has these versions, oldest first,
/// and nobody who says where the history starts: one that runs without an agent.
fn kit_counts(versions: &[Data], kit: &[u8]) -> bool {
    let opened: Vec<_> = versions.iter().map(open).collect();
    ndn_cert::judge_in_order(None, opened.iter().zip(versions), None);
    opened.last().unwrap().kits().counts(kit)
}

/// The kit file `uri` without `version` in its copy.
fn without_a_version(uri: &str, version: &Data) -> String {
    use ndn_trust_envelope::TrustEnvelope;
    let mut envelope = TrustEnvelope::from_uri(uri.trim()).unwrap();
    let TrustEnvelope::Bag { lineage, .. } = &mut envelope else {
        panic!("a kit");
    };
    let before = lineage.len();
    lineage.retain(|wire| wire != version.raw());
    assert_eq!(lineage.len() + 1, before);
    envelope.to_uri()
}

/// A person as an app makes one, and the first kit in a file: the encryption key is listed in a
/// version of its own before the kit. Her only computer is lost and she recovers on an empty one with
/// the file alone. Whoever knew nothing of her, and meets her by an introduction or by her name,
/// finds that her kit counts, and so do the programs on her own new computer.
#[tokio::test]
async fn who_meets_her_after_a_recovery_finds_that_her_kit_counts() {
    use super::init::{InitNamespace, InitRequest, init};
    use super::kit::{self, KitRequest};
    use ndn_cert::KitFormat;
    let (lost, kit_dir) = dirs();
    let kit_file = kit_dir.path().join("kit");
    let blank = Secrets {
        words: String::new(),
    };
    let made = InitRequest {
        pib_dir: lost.path().to_path_buf(),
        namespace: InitNamespace::self_certifying(None).unwrap(),
        device: "laptop".into(),
        force: false,
        stated: Default::default(),
        root: RootStoreChoice::File,
        keeper: None,
        key_store: Some(ndn_security::KeyStore::File),
    };
    let made = init(made, &blank)
        .await
        .unwrap_or_else(|e| panic!("{:?}", e.refusal));
    let ns = made.persisted.init.context.namespace().clone();
    let make = |format, out| KitRequest {
        pib_dir: lost.path().to_path_buf(),
        keeper: None,
        namespace: Some(ns.clone()),
        format,
        out,
        yubikey: ndn_cert::YubikeyKit {
            serial: None,
            slot: ndn_cert::recovery::DEFAULT_KIT_SLOT.into(),
            touch_policy: "always".into(),
        },
        replace_slot: false,
        escrow: false,
    };
    let device = Off;
    let file = make(KitFormat::File, Some(kit_file.clone()));
    let created = kit::create(file, super::end_keys::Ending::none(), &device, &blank).await;
    let created = created.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert_eq!(created.version, 3);
    let kit = ndn_cert::FileKit::read(&kit_file).unwrap();
    assert!(kit.counts_alone());
    // A file from before says that it lacks that version, and has it once it is brought up to date.
    let older = kit_dir.path().join("older");
    let line = kept(lost.path(), &ns);
    let envelope = std::fs::read_to_string(&kit_file).unwrap();
    std::fs::write(&older, without_a_version(&envelope, &line[1])).unwrap();
    assert!(!ndn_cert::FileKit::read(&older).unwrap().counts_alone());
    ndn_cert::refresh_file_kit(&older, lost.path()).unwrap();
    assert!(ndn_cert::FileKit::read(&older).unwrap().counts_alone());

    let b = tempfile::tempdir().unwrap();
    let device = Device::new(b.path(), None).await;
    let asked = request(
        b.path(),
        KitSpec::File(kit_file.clone()),
        None,
        else_kit(Some(3)),
    );
    let done = recover(asked, &device, &blank).await;
    done.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    let versions = kept(b.path(), &ns);
    assert!(kit_counts(&versions, &kit.public_key), "hers");

    // What an introduction and a code carry.
    let mut introduced = ndn_cert::shortest_lineage(&versions);
    introduced.extend(versions.into_iter().next_back());
    assert!(kit_counts(&introduced, &kit.public_key), "introduced");

    let c = tempfile::tempdir().unwrap();
    let reader = Device::new(c.path(), None).await;
    reader.reaches(b.path());
    let Reach::Running(session) = reader.reach().await.unwrap() else {
        panic!("it runs");
    };
    let by_name = Adoption::Network { namespace: &ns };
    let read = session.adopt(&by_name).await;
    read.unwrap_or_else(|e| panic!("{:?}", e.refusal));
    assert!(kit_counts(&kept(c.path(), &ns), &kit.public_key), "by name");
    reader.stop().await;
    device.stop().await;
}
