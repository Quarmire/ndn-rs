//! A world of persons, keys and devices for the authority tests: `O` (`/o`) owns the
//! policies; `/bob`, `/carol`, `/mallory`, `/alice` write. Every device holds every
//! person's trust context, the certificates of every device key, its own suspect marks, a
//! `Policy` over its own `Objects`, and both revocation sources.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use ndn_object::{
    Draft, KIND_DATA_MIN, KIND_POL, LocalLedger, ObjectRoot, Objects, Oid, Store, Value,
    VersionName, key_digest,
};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Name, NameComponent, SignatureType};
use ndn_security::{
    CertCache, Certificate, Keyring, MemorySuspectStore, RevocationCut, SchemaRule,
    SignedTrustContext, SuspectMarks, SuspectStore, TrustSchema, Validator,
};
use ndn_signer::{Claim, PacketSigner, StreamLedger};
use ndn_sync::{DataStore, MemoryStore, StoreOp};

use super::{TestSigner, n};
use crate::{
    Admitted, ContextRevocations, MarkRevocations, Policy, PolicyBody, PolicyId, RevocationSource,
    Trust, ValidatorTrust, Verdict,
};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(1_000) };
    /// When non-zero, each `authenticate` moves the clock here (a step 2 that spans an edge).
    static ON_AUTH: Cell<u64> = const { Cell::new(0) };
}

pub(crate) fn clock() -> u64 {
    NOW.with(Cell::get)
}

pub(crate) fn set_clock(ms: u64) {
    NOW.with(|c| c.set(ms));
}

/// Every `authenticate` through `Counted` sets the clock to `ms` (0: off).
pub(crate) fn set_clock_on_auth(ms: u64) {
    ON_AUTH.with(|c| c.set(ms));
}

/// A key: its Name and Ed25519 seed.
#[derive(Clone)]
pub(crate) struct Key {
    pub name: Name,
    pub seed: u8,
}

impl Key {
    pub(crate) fn new(name: &str, seed: u8) -> Key {
        Key {
            name: n(name),
            seed,
        }
    }

    pub(crate) fn signer(&self) -> TestSigner {
        TestSigner::new(self.seed, self.name.clone())
    }

    pub(crate) fn raw(&self) -> [u8; 32] {
        self.signer().public()
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        key_digest(&self.raw())
    }

    /// The person namespace: the components before the role (`/<p>`, or `/user/<h>`).
    pub(crate) fn person(&self) -> Name {
        let c = self.name.components();
        let len = if c[0].value.as_ref() == b"user" { 2 } else { 1 };
        Name::from_components(c[..len].iter().cloned())
    }

    pub(crate) fn anchor(&self) -> Certificate {
        Certificate {
            name: Arc::new(self.name.clone()),
            public_key: Bytes::copy_from_slice(&self.raw()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }
    }

    pub(crate) fn certified_by(&self, issuer: &Key, from: u64, until: u64) -> Certificate {
        self.certified_at(issuer, 1, from, until)
    }

    /// Version `v` of its certificate: a renewal.
    pub(crate) fn certified_at(&self, issuer: &Key, v: u64, from: u64, until: u64) -> Certificate {
        let mut c = self.certified_wire(issuer, v);
        c.valid_from = from;
        c.valid_until = until;
        c
    }

    fn certified_wire(&self, issuer: &Key, v: u64) -> Certificate {
        let name = self.name.clone().append("NA").append_version(v);
        let wire = DataBuilder::new(name, &self.raw())
            .content_type(ndn_packet::meta_info::ContentType::Key)
            .sign_sync(SignatureType::SignatureEd25519, Some(&issuer.name), |r| {
                issuer.signer().sign_now_region(r)
            });
        Certificate::decode(&ndn_packet::Data::decode(wire).unwrap()).unwrap()
    }
}

/// SHA-256 of a wire's signed region.
pub(crate) fn signed_digest(wire: &Bytes) -> [u8; 32] {
    ndn_security::signed_region_digest(&ndn_packet::Data::decode(wire.clone()).unwrap())
}

/// A `Trust` that counts `authenticate` calls (pj7, pj8) and `recorded` ones (pa65).
pub(crate) struct Counted {
    pub inner: ValidatorTrust,
    pub calls: Arc<AtomicU64>,
    pub recorded: Arc<AtomicU64>,
}

impl Trust for Counted {
    fn authenticate<'a>(
        &'a self,
        data: &'a Bytes,
    ) -> ndn_signer::BoxFuture<'a, crate::TrustVerdict> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fut = self.inner.authenticate(data);
        Box::pin(async move {
            let r = fut.await;
            match ON_AUTH.with(Cell::get) {
                0 => {}
                ms => set_clock(ms),
            }
            r
        })
    }
    fn authenticate_again<'a>(
        &'a self,
        data: &'a Bytes,
        key: &'a [u8; 32],
    ) -> ndn_signer::BoxFuture<'a, crate::TrustVerdict> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.authenticate_again(data, key)
    }
    fn authenticate_packet<'a>(
        &'a self,
        wire: &'a Bytes,
    ) -> ndn_signer::BoxFuture<'a, crate::TrustVerdict> {
        self.inner.authenticate_packet(wire)
    }
    fn generation(&self, key_digest: &[u8; 32]) -> u64 {
        self.inner.generation(key_digest)
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn recheck_at(&self, key: &[u8; 32]) -> Option<u64> {
        self.inner.recheck_at(key)
    }
    fn recorded(
        &self,
        key: &Name,
        bound: ndn_security::RecordBound,
    ) -> Result<(Vec<ndn_security::Candidate>, u64), ndn_refusal::Refused> {
        self.recorded.fetch_add(1, Ordering::SeqCst);
        self.inner.recorded(key, bound)
    }
    fn recorded_of(
        &self,
        key: &Name,
        key_digest: &[u8; 32],
        bound: ndn_security::RecordBound,
    ) -> Result<Vec<ndn_security::Candidate>, ndn_refusal::Refused> {
        self.recorded.fetch_add(1, Ordering::SeqCst);
        self.inner.recorded_of(key, key_digest, bound)
    }
    fn record_full(&self, key: &Name) -> bool {
        self.inner.record_full(key)
    }
    fn contradicted(&self, wire: &Bytes, key: &Name, key_digest: &[u8; 32]) -> bool {
        self.inner.contradicted(wire, key, key_digest)
    }
    fn root_device(&self, owner: &Name) -> bool {
        self.inner.root_device(owner)
    }
    fn signs_rules(&self, owner: &Name) -> bool {
        self.inner.signs_rules(owner)
    }
    fn revokes(&self, signer: &crate::Signer) -> bool {
        self.inner.revokes(signer)
    }
    fn marked(&self, key_digest: &[u8; 32]) -> bool {
        self.inner.marked(key_digest)
    }
    fn unheld_namespace(&self, name: &Name) -> Option<Name> {
        self.inner.unheld_namespace(name)
    }
    fn context_version(&self, person: &Name) -> Option<u64> {
        self.inner.context_version(person)
    }
    fn may_announce(&self, signer: &crate::Signer) -> bool {
        self.inner.may_announce(signer)
    }
    fn certified_until(&self, signer: &crate::Signer) -> Result<u64, ndn_refusal::Refused> {
        self.inner.certified_until(signer)
    }
}

impl TestSigner {
    pub(crate) fn sign_now_region(&self, r: &[u8]) -> Bytes {
        use ed25519_dalek::Signer as _;
        Bytes::copy_from_slice(&self.sk.sign(r).to_bytes())
    }
}

/// A records store that counts its writes (pj7, pa7), and writes at most the first `tear`
/// operations of a batch, as a backend without atomic batches does when killed.
pub(crate) struct Counting {
    inner: MemoryStore,
    /// The store the same process writes, with which its writes here end.
    with: parking_lot::Mutex<Option<Arc<Crash>>>,
    pub writes: AtomicU64,
    pub reads: AtomicU64,
    pub tear: AtomicU64,
}

impl Default for Counting {
    fn default() -> Self {
        Counting {
            inner: MemoryStore::new(),
            with: parking_lot::Mutex::default(),
            writes: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            tear: AtomicU64::new(u64::MAX),
        }
    }
}

impl Counting {
    pub(crate) fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    pub(crate) fn dies_with(&self, crash: &Arc<Crash>) {
        *self.with.lock() = Some(Arc::clone(crash));
    }

    fn live(&self) -> bool {
        self.with.lock().as_ref().is_none_or(|c| c.live())
    }
}

impl DataStore for Counting {
    fn insert(&self, name: Name, wire: Bytes) {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.live() {
            self.inner.insert(name, wire)
        }
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get(name)
    }
    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        self.inner.scan_under(prefix, limit)
    }
    fn remove(&self, name: &Name) {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.live() {
            self.inner.remove(name)
        }
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.writes.fetch_add(ops.len() as u64, Ordering::SeqCst);
        let whole = usize::try_from(self.tear.load(Ordering::SeqCst)).unwrap();
        if self.live() {
            self.inner.apply(ops.into_iter().take(whole).collect())
        }
    }
    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }
}

/// An objects store that drops every write from the `die_at`-th on: a process killed in
/// the middle of a put (lc2's crash, for `Policy::open`'s replay).
pub(crate) struct Crash {
    inner: MemoryStore,
    writes: AtomicU64,
    die_at: AtomicU64,
}

impl Crash {
    pub(crate) fn new() -> Crash {
        Crash {
            inner: MemoryStore::new(),
            writes: AtomicU64::new(0),
            die_at: AtomicU64::new(u64::MAX),
        }
    }

    pub(crate) fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    /// Drop every write from the `n`-th (counting from 0) on; `u64::MAX` revives.
    pub(crate) fn die_at(&self, n: u64) {
        self.die_at.store(n, Ordering::SeqCst);
    }

    fn live(&self) -> bool {
        self.writes.fetch_add(1, Ordering::SeqCst) < self.die_at.load(Ordering::SeqCst)
    }
}

impl DataStore for Crash {
    fn insert(&self, name: Name, wire: Bytes) {
        if self.live() {
            self.inner.insert(name, wire)
        }
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        self.inner.get(name)
    }
    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        self.inner.scan_under(prefix, limit)
    }
    fn remove(&self, name: &Name) {
        if self.live() {
            self.inner.remove(name)
        }
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        if self.live() {
            self.inner.apply(ops)
        }
    }
    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }
}

/// The persons and their keys.
pub(crate) struct People {
    pub o_root: Key,
    pub k1: Key,
    pub k2: Key,
    pub k3: Key,
    pub bob: Key,
    pub carol: Key,
    pub mallory: Key,
    pub alice: Key,
    pub guest: Key,
    pub roots: HashMap<String, Key>,
}

pub(crate) fn people() -> People {
    let mut roots = HashMap::new();
    for (p, s) in [
        ("o", 1u8),
        ("bob", 2),
        ("carol", 3),
        ("mallory", 4),
        ("alice", 5),
    ] {
        roots.insert(p.to_string(), Key::new(&format!("/{p}/KEY/0"), s));
    }
    People {
        o_root: roots["o"].clone(),
        k1: Key::new("/o/admin/laptop/KEY/1", 11),
        k2: Key::new("/o/admin/phone/KEY/2", 12),
        k3: Key::new("/o/admin/tablet/KEY/3", 13),
        bob: Key::new("/bob/member/d/KEY/1", 21),
        carol: Key::new("/carol/member/d/KEY/1", 31),
        mallory: Key::new("/mallory/member/d/KEY/1", 41),
        alice: Key::new("/alice/member/d/KEY/1", 51),
        guest: Key::new("/bob/guest/g/KEY/9", 29),
        roots,
    }
}

impl People {
    pub(crate) fn devices(&self) -> Vec<&Key> {
        vec![
            &self.k1,
            &self.k2,
            &self.k3,
            &self.bob,
            &self.carol,
            &self.mallory,
            &self.alice,
            &self.guest,
        ]
    }

    pub(crate) fn root_of(&self, k: &Key) -> &Key {
        let p = k.name.components()[0].value.clone();
        &self.roots[std::str::from_utf8(&p).unwrap()]
    }
}

/// The schema of every person's context: the hierarchy, and a person's `admin` and
/// `member` device keys write anything under the person (SHAPES-R47 rule P).
pub(crate) fn schema() -> TrustSchema {
    schema_of(&["admin", "member"])
}

/// The root key signs anything under its person (certificates included); keys of `roles`
/// write anything under their person.
pub(crate) fn schema_of(roles: &[&str]) -> TrustSchema {
    let mut s = TrustSchema::new();
    s.add_rule(SchemaRule::parse("/<p>/<**r> => /<p>/KEY/<k>").unwrap());
    for role in roles {
        s.add_rule(SchemaRule::parse(&format!("/<p>/<**r> => /<p>/{role}/<d>/KEY/<k>")).unwrap());
    }
    s
}

/// `root`'s context: `root` is the anchor and its person's root device.
pub(crate) fn context(root: &Key, version: u64) -> SignedTrustContext {
    context_roles(root, version, &[root])
}

/// `root`'s context with `KeyRole::ROOT_DEVICE` on `devices` only.
pub(crate) fn context_roles(root: &Key, version: u64, devices: &[&Key]) -> SignedTrustContext {
    let ctx = devices.iter().fold(
        SignedTrustContext::hierarchical(root.person())
            .with_version(version)
            .schema_authoritative(),
        |c, d| c.with_key_role(ndn_security::KeyRole::ROOT_DEVICE, d.name.clone()),
    );
    assert!(ctx.add_anchor(root.anchor()));
    ctx.set_schema(schema());
    ctx
}

/// One device: a key, its `Objects`, `Validator`, marks and `Policy`.
pub(crate) struct Device {
    pub key: Key,
    pub objects: Arc<Objects>,
    pub keyring: Arc<Keyring>,
    pub certs: Arc<CertCache>,
    pub validator: Arc<Validator>,
    pub marks: Arc<SuspectMarks>,
    pub records: Arc<Counting>,
    pub ds: Arc<dyn DataStore>,
    /// The suspect marks' durable store (kept across a restart).
    pub suspects: Arc<dyn SuspectStore>,
    pub policy: Policy,
    pub trust_calls: Arc<AtomicU64>,
    pub recorded_calls: Arc<AtomicU64>,
    instance: u8,
}

impl Device {
    /// A device of `key` knowing every person's context (version 1) and device keys.
    pub(crate) async fn new(people: &People, key: &Key) -> Device {
        Self::on_store(people, key, Arc::new(MemoryStore::new())).await
    }

    /// As `new`, over the objects store `ds`.
    pub(crate) async fn on_store(people: &People, key: &Key, ds: Arc<dyn DataStore>) -> Device {
        Self::knowing(people, key, ds, Vec::new()).await
    }

    /// As `new`, with `extra` revocation sources.
    pub(crate) async fn with_sources(
        people: &People,
        key: &Key,
        extra: Vec<Arc<dyn RevocationSource>>,
    ) -> Device {
        Self::knowing(people, key, Arc::new(MemoryStore::new()), extra).await
    }

    async fn knowing(
        people: &People,
        key: &Key,
        ds: Arc<dyn DataStore>,
        extra: Vec<Arc<dyn RevocationSource>>,
    ) -> Device {
        let keyring = Arc::new(Keyring::new());
        for root in people.roots.values() {
            keyring.adopt(Arc::new(context(root, 1))).unwrap();
        }
        let certs = Arc::new(CertCache::new());
        for d in people.devices() {
            certs.insert(d.certified_by(people.root_of(d), 0, u64::MAX));
        }
        Self::with(
            key,
            keyring,
            certs,
            ds,
            Arc::new(Counting::default()),
            extra,
        )
        .await
    }

    pub(crate) async fn with(
        key: &Key,
        keyring: Arc<Keyring>,
        certs: Arc<CertCache>,
        ds: Arc<dyn DataStore>,
        records: Arc<Counting>,
        extra: Vec<Arc<dyn RevocationSource>>,
    ) -> Device {
        let suspects = Arc::new(MemorySuspectStore::new()) as Arc<dyn SuspectStore>;
        Self::with_marks(key, keyring, certs, ds, records, extra, suspects).await
    }

    /// This device restarted: the same stores, keyring and marks, and `certs` as its
    /// (fresh, in-memory) certificate cache.
    pub(crate) async fn restart(self, certs: Arc<CertCache>) -> Device {
        let Device {
            key,
            keyring,
            ds,
            records,
            suspects,
            policy,
            objects,
            ..
        } = self;
        drop(policy);
        drop(objects);
        Self::with_marks(&key, keyring, certs, ds, records, Vec::new(), suspects).await
    }

    async fn with_marks(
        key: &Key,
        keyring: Arc<Keyring>,
        certs: Arc<CertCache>,
        ds: Arc<dyn DataStore>,
        records: Arc<Counting>,
        extra: Vec<Arc<dyn RevocationSource>>,
        suspects: Arc<dyn SuspectStore>,
    ) -> Device {
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&keyring),
            Arc::clone(&certs),
            None,
            5,
        ));
        let marks = SuspectMarks::open(
            Arc::clone(&suspects),
            vec![n("/o"), n("/bob"), n("/carol"), n("/mallory"), n("/alice")],
            clock,
        )
        .unwrap();
        validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        let store = Store::open(Arc::clone(&ds)).unwrap();
        let signer = key.signer();
        let ledger = Arc::new(LocalLedger::open(store, &[signer.public()]).unwrap());
        let objects = Arc::new(
            Objects::open_unreplayed(
                ledger,
                key.person(),
                Arc::new(signer) as Arc<dyn PacketSigner>,
                key.raw(),
            )
            .unwrap(),
        );
        let trust_calls = Arc::new(AtomicU64::new(0));
        let recorded_calls = Arc::new(AtomicU64::new(0));
        let trust = Arc::new(Counted {
            inner: ValidatorTrust::new(Arc::clone(&validator), key.name.clone(), clock),
            calls: Arc::clone(&trust_calls),
            recorded: Arc::clone(&recorded_calls),
        }) as Arc<dyn Trust>;
        let mut sources: Vec<Arc<dyn RevocationSource>> = vec![
            Arc::new(MarkRevocations::new(
                Arc::clone(&marks),
                Arc::clone(&keyring),
                Arc::clone(&objects),
            )),
            Arc::new(ContextRevocations::new(Arc::clone(&keyring))),
        ];
        sources.extend(extra);
        let policy = Policy::open(
            Arc::clone(&objects),
            Arc::clone(&records) as Arc<dyn DataStore>,
            trust,
            sources,
        )
        .await
        .unwrap();
        Device {
            key: key.clone(),
            objects,
            keyring,
            certs,
            validator,
            marks,
            records,
            ds,
            suspects,
            policy,
            trust_calls,
            recorded_calls,
            instance: 1,
        }
    }

    pub(crate) async fn claim(&self, pid: &Name) -> Claim {
        self.objects
            .ledger()
            .claim(self.key.digest(), pid, [self.instance; 16])
            .await
            .unwrap()
    }

    /// The first held copy at `v`.
    pub(crate) fn wire(&self, v: &Name) -> Bytes {
        self.objects.store().fetch(v).unwrap().unwrap()
    }

    pub(crate) async fn create(&self, oid: &Oid, body: PolicyBody) -> (PolicyId, VersionName) {
        let claim = self.claim(&oid.pid()).await;
        let p = self.policy.create(&claim, oid.clone(), body).await.unwrap();
        let v = self.policy.policy_heads(&p).await.unwrap()[0].clone();
        (p, v)
    }

    /// Copy `v` and the pieces under its object prefix from `from`, admitting the envelope.
    pub(crate) async fn carry(&self, from: &Objects, v: &VersionName) {
        let mut envelope = None;
        for full in from.store().held(&v.object_prefix()) {
            let w = from.store().fetch(&full).unwrap().unwrap();
            if full.has_prefix(v.name()) {
                envelope = Some(w);
            } else {
                self.objects.store().insert(w).unwrap();
            }
        }
        self.policy.admit(envelope.unwrap()).await.unwrap();
    }

    /// `refresh`, and every owner's context fetched fresh now: the version held.
    pub(crate) async fn fresh(&self) -> Vec<crate::Tainted> {
        let began = self.policy.fetching();
        let report = self.policy.refresh().await.unwrap();
        for o in ["/o", "/bob", "/carol", "/mallory", "/alice"].map(n) {
            if let Some(c) = self.keyring.held(&o) {
                assert!(self.policy.refreshed(&o, &began, c.version()));
            }
        }
        report
    }

    /// `change` after a fresh fetch (the owner's devices merge what they hold).
    pub(crate) async fn change(&self, p: &PolicyId, body: PolicyBody) -> VersionName {
        self.fresh().await;
        let claim = self.claim(&p.pid).await;
        self.policy.change(&claim, p, body).await.unwrap()
    }

    /// Admit `wires` in order; every one must be taken (stored or kept).
    pub(crate) async fn take(&self, wires: &[Bytes]) {
        for w in wires {
            self.policy.admit(w.clone()).await.unwrap();
        }
    }

    pub(crate) async fn admit(&self, w: &Bytes) -> Result<Admitted, ndn_refusal::Refused> {
        self.policy.admit(w.clone()).await
    }

    pub(crate) async fn judge(&self, v: &VersionName) -> Verdict {
        self.policy.judge(v).await
    }

    /// Adopt `ctx` as the next version of its namespace.
    pub(crate) fn adopt(&self, ctx: impl Into<Arc<SignedTrustContext>>) {
        let ctx = ctx.into();
        let held = self.keyring.held(ctx.namespace()).unwrap();
        self.keyring.adopt_update_from(&held, ctx).unwrap();
    }

    /// Mark `key` suspected since `since`.
    pub(crate) fn mark(&self, key: &Key, since: u64) {
        self.validator.suspect(&key.name, since).unwrap();
    }
}

/// A key making versions by hand or by `Objects::put`, on its own store (a thief, a
/// stranger, or a writer whose versions are carried to devices as wires).
pub(crate) struct Pen {
    pub key: Key,
    pub objects: Arc<Objects>,
}

impl Pen {
    pub(crate) fn new(key: &Key) -> Pen {
        let ds = Arc::new(MemoryStore::new());
        let store = Store::open(ds as Arc<dyn DataStore>).unwrap();
        let signer = key.signer();
        let ledger = Arc::new(LocalLedger::open(store, &[signer.public()]).unwrap());
        let objects = Arc::new(
            Objects::open(
                ledger,
                key.person(),
                Arc::new(signer) as Arc<dyn PacketSigner>,
                key.raw(),
            )
            .unwrap(),
        );
        Pen {
            key: key.clone(),
            objects,
        }
    }

    pub(crate) async fn claim(&self, pid: &Name, instance: u16) -> Claim {
        let mut i = [0u8; 16];
        i[..2].copy_from_slice(&instance.to_be_bytes());
        self.objects
            .ledger()
            .claim(self.key.digest(), pid, i)
            .await
            .unwrap()
    }

    pub(crate) fn wire(&self, v: &VersionName) -> Bytes {
        self.objects.store().fetch(v.name()).unwrap().unwrap()
    }

    /// A `pol` version of `oid` with `body` and `parents`, through the ledger.
    pub(crate) async fn pol(
        &self,
        oid: &Oid,
        parents: Vec<VersionName>,
        body: &PolicyBody,
    ) -> (VersionName, Bytes) {
        let claim = self.claim(&oid.pid(), 1).await;
        let v = self
            .objects
            .put(Draft {
                oid: Some(oid.clone()),
                kind: KIND_POL,
                parents,
                policy: None,
                claim,
                value: Value::Plain(body.encode()),
                path: None,
            })
            .await
            .unwrap();
        let w = self.wire(&v);
        (v, w)
    }

    /// A version of `kind` of `oid` under `pv`, through the ledger (lane of `instance`).
    pub(crate) async fn put(
        &self,
        pv: &VersionName,
        oid: &Oid,
        kind: u64,
        parents: Vec<VersionName>,
        instance: u16,
        value: &[u8],
    ) -> (VersionName, Bytes) {
        let claim = self.claim(&pv.pid(), instance).await;
        let v = self
            .objects
            .put(Draft {
                oid: Some(oid.clone()),
                kind,
                parents,
                policy: Some(pv.clone()),
                claim,
                value: Value::Plain(Bytes::copy_from_slice(value)),
                path: None,
            })
            .await
            .unwrap();
        let w = self.wire(&v);
        (v, w)
    }

    /// A data version of `oid` under `pv` on lane 0.
    pub(crate) async fn data(
        &self,
        pv: &VersionName,
        oid: &Oid,
        value: &[u8],
    ) -> (VersionName, Bytes) {
        self.put(pv, oid, KIND_DATA_MIN, Vec::new(), 1, value).await
    }
}

/// An oid under `creator` named `id` (readable).
pub(crate) fn oid(creator: &Name, id: &str) -> Oid {
    Oid {
        root: ObjectRoot::derived(creator, id.as_bytes()),
        readable: vec![NameComponent::generic(Bytes::copy_from_slice(
            id.as_bytes(),
        ))],
    }
}

/// The policy body with `writers` (persons) and every oid in scope.
pub(crate) fn body(writers: &[&Key]) -> PolicyBody {
    let mut w: Vec<Name> = writers.iter().map(|k| k.person()).collect();
    w.sort();
    w.dedup();
    PolicyBody {
        scope: vec![Name::root()],
        writers: w,
        ..PolicyBody::default()
    }
}

/// The next version of `root`'s context revoking `key` with a cut that re-admits `exact`
/// (full names).
pub(crate) fn revoking(root: &Key, version: u64, key: &Key, exact: &[Name]) -> SignedTrustContext {
    let mut cut = RevocationCut::new(key.name.clone());
    cut.set_key_digest(ndn_security::public_key_digest(&key.raw()));
    for e in exact {
        cut.readmit(e.clone()).unwrap();
    }
    context(root, version)
        .with_revocation(key.name.clone())
        .with_revocation_cut(cut)
}

/// The full name of the first copy of `v` held by `objects`.
pub(crate) fn full(objects: &Objects, v: &VersionName) -> Name {
    let d = objects.store().copies(v.name()).unwrap()[0];
    v.name().clone().append_implicit_digest(d)
}

pub(crate) fn valid(v: &Verdict) -> bool {
    matches!(v, Verdict::Valid)
}

#[track_caller]
pub(crate) fn refused(v: &Verdict, class: ndn_refusal::NextStep, k: u8) {
    match v {
        Verdict::Refused(e) if e.reason == ndn_refusal::Reason::new(class, k) => {}
        other => panic!("expected {class:?} {k}, got {other:?}"),
    }
}

#[track_caller]
pub(crate) fn unproven(v: &Verdict) -> Vec<Name> {
    match v {
        Verdict::Unproven { want, .. } => want.clone(),
        other => panic!("expected Unproven, got {other:?}"),
    }
}
