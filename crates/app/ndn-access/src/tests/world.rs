//! A world of persons and devices for the access tests. Each person `/<p>` has a root key
//! `/<p>/KEY/0` (the anchor of its context), device keys `/<p>/<role>/<dev>/KEY/<i>` (one of
//! them with `KeyRole::ROOT_DEVICE`) and a code-3 key `/<p>/32=enc/KEY/<n>` whose
//! certificate `<key>/NDNCERT/v=<m>` the root key signs. Every device holds every person's
//! context and device certificates, every code-3 certificate in its object store, its
//! person's code-3 secrets in its own `FilePib`, and a `Policy`, `LocalOpener`,
//! `ValidatorPersonKeys` and `Access` of its own.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use ndn_object::{
    Draft, KIND_DATA_MIN, LocalLedger, ObjectRoot, Objects, Oid, Store, Value, VersionName,
    envelope, key_digest,
};
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Name, NameComponent};
use ndn_policy::{
    ContextRevocations, MarkRevocations, Policy, PolicyBody, PolicyId, RevocationSource, Trust,
    ValidatorTrust,
};
use ndn_refusal::Refused;
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, EncKeys, FilePib, KeyRole, KeyStore, Keyring,
    MemorySuspectStore, RecipientKey, RevocationCut, SchemaRule, SignedTrustContext, SuspectMarks,
    SuspectStore, TrustSchema, Validator,
};
use ndn_signer::{BoxFuture, Claim, KeyOpener, LocalSigner, OpenFuture, PacketSigner, Unwrapped};
use ndn_sync::test_kit::{Disk, Life};
use ndn_sync::{DataStore, MemoryStore, StoreOp};
use sha2::{Digest, Sha256};

use crate::{Access, From, HeldPersonKeys, LocalOpener, Reader, ValidatorPersonKeys};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(1_000_000) };
}

/// The test clock (ms since the Unix epoch), one per test thread.
pub(crate) fn clock() -> u64 {
    NOW.with(Cell::get)
}

pub(crate) fn set_clock(ms: u64) {
    NOW.with(|c| c.set(ms));
}

pub(crate) fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// An Ed25519 key: its Name and seed.
#[derive(Clone)]
pub(crate) struct Key {
    pub name: Name,
    pub seed: [u8; 32],
}

impl Key {
    pub(crate) fn new(name: Name) -> Key {
        let seed: [u8; 32] = Sha256::digest(name.encode_to_tlv()).into();
        Key { name, seed }
    }

    pub(crate) fn signer(&self) -> Ed25519Signer {
        Ed25519Signer::from_seed(&self.seed, self.name.clone())
    }

    pub(crate) fn raw(&self) -> [u8; 32] {
        self.signer().public_key_bytes()
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        key_digest(&self.raw())
    }

    fn anchor(&self) -> Certificate {
        Certificate {
            name: Arc::new(self.name.clone()),
            public_key: Bytes::copy_from_slice(&self.raw()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        }
    }
}

/// A code-3 key: its Name and X25519 secret.
#[derive(Clone)]
pub(crate) struct Enc {
    pub key: Name,
    pub secret: [u8; 32],
}

impl Enc {
    pub(crate) fn public(&self) -> [u8; 32] {
        RecipientKey::from_bytes(self.secret).public()
    }

    /// As `resolve` gives it (the certificate Name is the newest issued).
    pub(crate) fn person_key(&self, cert: Name) -> ndn_security::PersonEncKey {
        ndn_security::PersonEncKey {
            key: self.key.clone(),
            cert,
            public: self.public(),
            id: ndn_security::KeyId::of(&self.public()),
            not_after_ms: u64::MAX,
        }
    }
}

/// A person: keys, and the state its next context version is built from.
pub(crate) struct Person {
    pub ns: Name,
    pub root: Key,
    pub devices: BTreeMap<String, Key>,
    pub root_device: String,
    pub enc: Vec<Enc>,
    /// The code-3 key the context lists (an index into `enc`).
    pub listed: usize,
    pub version: u64,
    pub revoked: Vec<Name>,
    pub cuts: Vec<RevocationCut>,
    /// The CA the context names, if any: `/<p>/CA`.
    pub ca: Option<Name>,
    /// Code-3 certificates issued, every version.
    pub certs: Vec<Bytes>,
    pub ctx: Arc<SignedTrustContext>,
}

impl Person {
    pub(crate) fn enc_now(&self) -> &Enc {
        &self.enc[self.listed]
    }

    pub(crate) fn device(&self, d: &str) -> &Key {
        &self.devices[d]
    }

    fn build(&self) -> SignedTrustContext {
        let mut ctx = SignedTrustContext::hierarchical(self.ns.clone())
            .with_version(self.version)
            .schema_authoritative()
            .with_key_role(
                KeyRole::ROOT_DEVICE,
                self.devices[&self.root_device].name.clone(),
            )
            .with_key_role(KeyRole::PERSON_ENCRYPTION, self.enc_now().key.clone());
        for r in &self.revoked {
            ctx = ctx.with_revocation(r.clone());
        }
        for c in &self.cuts {
            ctx = ctx.with_revocation_cut(c.clone());
        }
        if let Some(ca) = &self.ca {
            ctx = ctx.with_ca_endpoint(ca.clone());
        }
        assert!(ctx.add_anchor(self.root.anchor()));
        ctx.set_schema(schema());
        ctx
    }
}

/// The root key and the CA's sign anything under their person; admin and member device keys
/// write anything under their person.
pub(crate) fn schema() -> TrustSchema {
    let mut s = TrustSchema::new();
    s.add_rule(SchemaRule::parse("/<p>/<**r> => /<p>/KEY/<k>").unwrap());
    s.add_rule(SchemaRule::parse("/<p>/<**r> => /<p>/CA/KEY/<k>").unwrap());
    for role in ["admin", "member"] {
        s.add_rule(SchemaRule::parse(&format!("/<p>/<**r> => /<p>/{role}/<d>/KEY/<k>")).unwrap());
    }
    s
}

/// A certificate Data signed by `by`.
async fn cert_wire(name: &Name, content: &[u8], by: &Key, until_ns: u64) -> Bytes {
    ndn_security::encode_cert_data(name, content, &by.signer(), 0, until_ns)
        .await
        .unwrap()
}

/// The persons. `alice` owns the policies; her phone is her root device.
pub(crate) struct World {
    pub persons: BTreeMap<String, Person>,
}

/// What a new device holds.
#[derive(Clone, Default)]
pub(crate) struct Opts {
    /// The code-3 keys of its person held (default: every one issued so far).
    pub enc: Option<Vec<Name>>,
    /// Persons whose context it never held.
    pub without: Vec<String>,
}

impl World {
    /// alice (laptop, phone, tablet: admin; phone the root device), bob (laptop, phone),
    /// carol, dave, mallory (one member device `d` each).
    pub(crate) async fn new() -> World {
        Self::with(&[], 0).await
    }

    /// As `new`, with `extra` persons (no devices) and `alice_more` further admin devices of
    /// alice (`d0`, `d1`, …).
    pub(crate) async fn with(extra: &[String], alice_more: usize) -> World {
        let mut alice: Vec<(String, &str)> = vec![
            ("laptop".into(), "admin"),
            ("phone".into(), "admin"),
            ("tablet".into(), "admin"),
        ];
        for i in 0..alice_more {
            alice.push((format!("d{i}"), "admin"));
        }
        let mut specs: Vec<PersonSpec> = vec![
            ("alice".into(), alice, "phone".into()),
            (
                "bob".into(),
                vec![("laptop".into(), "member"), ("phone".into(), "member")],
                "laptop".into(),
            ),
        ];
        for p in ["carol", "dave", "mallory"] {
            specs.push((p.into(), vec![("d".into(), "member")], "d".into()));
        }
        for p in extra {
            specs.push((p.clone(), vec![("d".into(), "member")], "d".into()));
        }
        let mut persons = BTreeMap::new();
        for (p, devs, root_device) in specs {
            let ns = n(&format!("/{p}"));
            let root = Key::new(ns.clone().append("KEY").append("0"));
            let devices = devs
                .into_iter()
                .enumerate()
                .map(|(i, (d, role))| {
                    let k = Key::new(n(&format!("/{p}/{role}/{d}/KEY/{}", i + 1)));
                    (d, k)
                })
                .collect();
            let enc_key = enc_name(&ns, 1);
            let secret: [u8; 32] = Sha256::digest(enc_key.encode_to_tlv()).into();
            let mut person = Person {
                ns,
                root,
                devices,
                root_device,
                enc: vec![Enc {
                    key: enc_key,
                    secret,
                }],
                listed: 0,
                version: 1,
                revoked: Vec::new(),
                cuts: Vec::new(),
                ca: None,
                certs: Vec::new(),
                ctx: Arc::new(SignedTrustContext::hierarchical(Name::root())),
            };
            person.ctx = Arc::new(person.build());
            persons.insert(p, person);
        }
        let mut w = World { persons };
        let names: Vec<String> = w.persons.keys().cloned().collect();
        for p in names {
            let public = w.persons[&p].enc_now().public();
            w.certify(&p, 0, &ndn_security::wrap_x25519(&public), u64::MAX)
                .await;
        }
        w
    }

    pub(crate) fn p(&self, p: &str) -> &Person {
        &self.persons[p]
    }

    pub(crate) fn ns(&self, p: &str) -> Name {
        self.persons[p].ns.clone()
    }

    /// A new certificate of `p`'s code-3 key `enc[i]` with `content` (an SPKI), valid until
    /// `until_ns`; returns its wire (also kept for new devices).
    pub(crate) async fn certify(
        &mut self,
        p: &str,
        i: usize,
        content: &[u8],
        until_ns: u64,
    ) -> Bytes {
        let person = &self.persons[p];
        let key = &person.enc[i].key;
        let version = person
            .certs
            .iter()
            .filter(|c| {
                ndn_packet::Data::decode((*c).clone())
                    .unwrap()
                    .name
                    .has_prefix(key)
            })
            .count() as u64
            + 1;
        let name = key.clone().append("NDNCERT").append_version(version);
        let wire = cert_wire(&name, content, &person.root, until_ns).await;
        self.persons.get_mut(p).unwrap().certs.push(wire.clone());
        wire
    }

    /// A new code-3 key for `p` (`/<p>/32=enc/KEY/<n>`), certified, not listed yet.
    pub(crate) async fn new_enc(&mut self, p: &str) -> Enc {
        let person = self.persons.get_mut(p).unwrap();
        let key = enc_name(&person.ns, person.enc.len() as u64 + 1);
        let secret: [u8; 32] = Sha256::digest(key.encode_to_tlv()).into();
        let e = Enc { key, secret };
        person.enc.push(e.clone());
        let i = person.enc.len() - 1;
        self.certify(p, i, &ndn_security::wrap_x25519(&e.public()), u64::MAX)
            .await;
        e
    }

    /// `p`'s next context version, built from its state after `edit`.
    pub(crate) fn publish(
        &mut self,
        p: &str,
        edit: impl FnOnce(&mut Person),
    ) -> Arc<SignedTrustContext> {
        let person = self.persons.get_mut(p).unwrap();
        edit(person);
        person.version += 1;
        person.ctx = Arc::new(person.build());
        Arc::clone(&person.ctx)
    }

    /// A device of `p` named `d`, holding what `Opts::default()` says.
    pub(crate) async fn device(&self, p: &str, d: &str) -> Dev {
        self.device_with(p, d, Opts::default()).await
    }

    pub(crate) async fn device_with(&self, p: &str, d: &str, opts: Opts) -> Dev {
        let ds: Arc<dyn DataStore> = Arc::new(MemoryStore::new());
        let keyring = Arc::new(Keyring::new());
        for (name, person) in &self.persons {
            if !opts.without.contains(name) {
                keyring.adopt(Arc::clone(&person.ctx)).unwrap();
            }
        }
        let certs = Arc::new(CertCache::new());
        for person in self.persons.values() {
            for k in person.devices.values() {
                let wire = cert_wire(
                    &k.name.clone().append("NA").append_version(1),
                    &k.raw(),
                    &person.root,
                    u64::MAX,
                )
                .await;
                certs
                    .insert(Certificate::decode(&ndn_packet::Data::decode(wire).unwrap()).unwrap());
            }
        }
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let pib = Arc::new(FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap());
        let person = &self.persons[p];
        for e in &person.enc {
            if opts.enc.as_ref().is_none_or(|h| h.contains(&e.key)) {
                pib.store_secret(&e.key, &e.secret).unwrap();
            }
        }
        let spec = DevSpec {
            ns: person.ns.clone(),
            key: person.devices[d].clone(),
            namespaces: self.persons.values().map(|x| x.ns.clone()).collect(),
            ds,
            keyring,
            certs,
            suspects: Arc::new(MemorySuspectStore::new()),
            records: Arc::new(MemoryStore::new()),
            _dir: dir,
            pib,
            stops: Arc::default(),
        };
        let dev = Dev::build(spec).await;
        for person in self.persons.values() {
            for c in &person.certs {
                dev.objects.store().insert(c.clone()).unwrap();
            }
        }
        dev
    }
}

/// `<ns>/32=enc/KEY/<id>`, the id 16 lowercase hex of `i`.
pub(crate) fn enc_name(ns: &Name, i: u64) -> Name {
    let mut s = ns.to_string();
    s.push_str(&format!("/32=enc/KEY/{i:016x}"));
    n(&s)
}

/// What a device is built from (kept for a restart).
#[derive(Clone)]
pub(crate) struct DevSpec {
    pub ns: Name,
    pub key: Key,
    namespaces: Vec<Name>,
    pub ds: Arc<dyn DataStore>,
    pub keyring: Arc<Keyring>,
    pub certs: Arc<CertCache>,
    suspects: Arc<dyn SuspectStore>,
    /// The policy's local records (kept across a restart).
    records: Arc<dyn DataStore>,
    /// Keeps the PIB's directory alive.
    _dir: Arc<tempfile::TempDir>,
    pub pib: Arc<FilePib>,
    pub stops: Arc<Stops>,
}

/// One device.
pub(crate) struct Dev {
    pub spec: DevSpec,
    pub objects: Arc<Objects>,
    pub validator: Arc<Validator>,
    pub policy: Arc<Policy>,
    pub opener: Arc<LocalOpener>,
    pub access: Access,
}

impl Dev {
    pub(crate) async fn build(spec: DevSpec) -> Dev {
        Self::build_with(spec, None).await
    }

    /// As `build`; `opener` (given this device's `LocalOpener`) replaces the opener `Access`
    /// uses.
    pub(crate) async fn build_with(
        spec: DevSpec,
        wrap: Option<&dyn Fn(Arc<LocalOpener>) -> Arc<dyn KeyOpener>>,
    ) -> Dev {
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&spec.keyring),
            Arc::clone(&spec.certs),
            None,
            5,
        ));
        let marks =
            SuspectMarks::open(Arc::clone(&spec.suspects), spec.namespaces.clone(), clock).unwrap();
        validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        let store = Store::open(Arc::clone(&spec.ds)).unwrap();
        let signer = Arc::new(Stopping {
            inner: LocalSigner::new(Arc::new(spec.key.signer())),
            stops: Arc::clone(&spec.stops),
        });
        let ledger = Arc::new(LocalLedger::open(store, &[spec.key.raw()]).unwrap());
        let objects = Arc::new(
            Objects::open_unreplayed(
                ledger,
                spec.ns.clone(),
                Arc::clone(&signer) as Arc<dyn PacketSigner>,
                spec.key.raw(),
            )
            .unwrap(),
        );
        let trust = Arc::new(ValidatorTrust::new(
            Arc::clone(&validator),
            spec.key.name.clone(),
            clock,
        )) as Arc<dyn Trust>;
        let sources: Vec<Arc<dyn RevocationSource>> = vec![
            Arc::new(MarkRevocations::new(
                Arc::clone(&marks),
                Arc::clone(&spec.keyring),
                Arc::clone(&objects),
            )),
            Arc::new(ContextRevocations::new(Arc::clone(&spec.keyring))),
        ];
        let policy = Arc::new(
            Policy::open(
                Arc::clone(&objects),
                Arc::clone(&spec.records),
                trust,
                sources,
            )
            .await
            .unwrap(),
        );
        let enc = HeldPersonKeys::new(
            Arc::new(EncKeys::open(Arc::clone(&spec.pib))),
            Arc::clone(&spec.keyring),
            spec.ns.clone(),
            spec.key.name.clone(),
        );
        let opener = Arc::new(LocalOpener::new(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::new(enc),
        ));
        let keys = Arc::new(Stopping {
            inner: ValidatorPersonKeys::new(Arc::clone(&validator), Arc::clone(&objects), clock),
            stops: Arc::clone(&spec.stops),
        }) as Arc<dyn crate::PersonKeys>;
        let used: Arc<dyn KeyOpener> = Arc::new(Stopping {
            inner: match wrap {
                Some(f) => f(Arc::clone(&opener)),
                None => Arc::clone(&opener) as Arc<dyn KeyOpener>,
            },
            stops: Arc::clone(&spec.stops),
        });
        let access = Access::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            signer as Arc<dyn PacketSigner>,
            keys,
            used,
            [0xAC; 16],
        );
        Dev {
            spec,
            objects,
            validator,
            policy,
            opener,
            access,
        }
    }

    /// This device restarted over the same stores, keyring and PIB.
    pub(crate) async fn restart(self) -> Dev {
        let spec = self.spec.clone();
        drop(self);
        Dev::build(spec).await
    }

    pub(crate) fn person(&self) -> &Name {
        &self.spec.ns
    }

    /// A claim on `pid` for versions this test writes by hand (a lane of its own).
    pub(crate) async fn claim(&self, pid: &Name) -> Claim {
        use ndn_signer::StreamLedger as _;
        self.objects
            .ledger()
            .claim(self.objects.key_digest(), pid, [0xEE; 16])
            .await
            .unwrap()
    }

    /// The held copy of `v`.
    pub(crate) fn wire(&self, v: &Name) -> Bytes {
        self.objects.store().fetch(v).unwrap().unwrap()
    }

    pub(crate) fn holds(&self, v: &Name) -> bool {
        self.objects.store().fetch(v).unwrap().is_some()
    }

    /// The full Names of the version envelopes held under `prefix`.
    pub(crate) fn versions(&self, prefix: &Name) -> Vec<Name> {
        self.objects
            .store()
            .held(prefix)
            .into_iter()
            .filter(is_version)
            .map(|f| bare(&f))
            .collect()
    }

    /// Adopt `ctx` as the next version of its namespace.
    pub(crate) fn adopt(&self, ctx: &Arc<SignedTrustContext>) {
        let held = self.spec.keyring.held(ctx.namespace());
        match held {
            Some(h) => self
                .spec
                .keyring
                .adopt_update_from(&h, Arc::clone(ctx))
                .unwrap(),
            None => self.spec.keyring.adopt(Arc::clone(ctx)).unwrap(),
        }
    }

    /// Store certificates (or any Data) as they are.
    pub(crate) fn insert(&self, wires: &[Bytes]) {
        for w in wires {
            self.objects.store().insert(w.clone()).unwrap();
        }
    }

    /// Mark the device key `k` suspected since `since`.
    pub(crate) fn mark(&self, k: &Key, since: u64) {
        self.validator.suspect(&k.name, since).unwrap();
    }

    /// `refresh`, and this device's person's context fetched fresh now: the version held.
    pub(crate) async fn refresh(&self) {
        let began = self.policy.fetching();
        self.policy.refresh().await.unwrap();
        let own = self.objects.writer().clone();
        let held = self.spec.keyring.held(&own).unwrap().version();
        assert!(self.policy.refreshed(&own, &began, held));
    }

    /// `person`'s context was fetched fresh now: the version held.
    pub(crate) fn fetched_fresh(&self, person: &Name) {
        let began = self.policy.fetching();
        let held = self.spec.keyring.held(person).unwrap().version();
        assert!(!self.access.refreshed(person, &began, held + 1), "not held");
        assert!(self.access.refreshed(person, &began, held));
    }

    /// Copy every Data `from` holds under `prefix` and this device does not: certificates
    /// and pieces stored, version envelopes admitted (policies first, then lists, key
    /// packets, data). Returns the admissions not stored (refused or pending), shown.
    pub(crate) async fn sync(&self, from: &Dev, prefix: &Name) -> Vec<(Name, String)> {
        self.sync_names(from, &from.objects.store().held(prefix))
            .await
    }

    /// `sync` of the given full Names.
    pub(crate) async fn sync_names(&self, from: &Dev, names: &[Name]) -> Vec<(Name, String)> {
        let mut envs: Vec<(u64, Name, Bytes)> = Vec::new();
        for full in names {
            // A copy forgotten here is taken again.
            if crate::unforgotten(&self.objects, full).unwrap().is_some() {
                continue;
            }
            let Some(w) = from.objects.store().fetch(full).unwrap() else {
                continue;
            };
            if is_version(full) {
                envs.push((envelope(&w).unwrap().kind, full.clone(), w));
            } else {
                self.objects.store().insert(w).unwrap();
            }
        }
        envs.sort_by_key(|(k, _, _)| *k);
        let mut out = Vec::new();
        for (_, full, w) in envs {
            match self.policy.admit(w).await {
                Ok(ndn_policy::Admitted::Stored(_)) => {}
                other => out.push((full, format!("{other:?}"))),
            }
        }
        out
    }

    /// `sync` of everything `from` holds of `person`, which must all be admitted; then a
    /// refresh (this device has caught up: A2's gate lets it merge what it took).
    pub(crate) async fn take(&self, from: &Dev, person: &Name) {
        let r = self.sync(from, person).await;
        assert!(r.is_empty(), "refused: {r:?}");
        self.refresh().await;
    }

    /// The policy `id` of this device's person, with `writers` and every oid in scope.
    pub(crate) async fn create(&self, id: &str, writers: &[Name]) -> (PolicyId, VersionName) {
        let shared = NameComponent::generic(Bytes::from_static(ndn_object::SHARED));
        let o = Oid {
            readable: vec![shared],
            ..oid(self.person(), id)
        };
        self.create_at(o, writers).await
    }

    /// One that everybody reads, and that never has a list.
    pub(crate) async fn create_public(
        &self,
        id: &str,
        writers: &[Name],
    ) -> (PolicyId, VersionName) {
        self.create_at(oid(self.person(), id), writers).await
    }

    async fn create_at(&self, o: Oid, writers: &[Name]) -> (PolicyId, VersionName) {
        let claim = self.claim(&o.pid()).await;
        let mut w = writers.to_vec();
        w.sort();
        w.dedup();
        let body = PolicyBody {
            scope: vec![Name::root()],
            writers: w,
            ..PolicyBody::default()
        };
        let p = self.policy.create(&claim, o, body).await.unwrap();
        let v = self.policy.policy_heads(&p).await.unwrap()[0].clone();
        (p, v)
    }

    /// The in-force head of `p` (exactly one).
    pub(crate) async fn head(&self, p: &PolicyId) -> VersionName {
        let h = self.policy.policy_heads(p).await.unwrap();
        assert_eq!(h.len(), 1, "{h:?}");
        h[0].clone()
    }

    /// The first of the in-force heads of `p`.
    pub(crate) async fn head_of(&self, p: &PolicyId) -> VersionName {
        self.policy.policy_heads(p).await.unwrap()[0].clone()
    }

    /// The `P_ACL`s the in-force heads of `p` name.
    pub(crate) async fn acls(&self, p: &PolicyId) -> Vec<Option<Name>> {
        let mut out = Vec::new();
        for h in self.policy.policy_heads(p).await.unwrap() {
            out.push(self.policy.body(&h).await.unwrap().acl);
        }
        out.sort();
        out.dedup();
        out
    }

    /// A version under `pv` with `value`, at `oid` (`None`: a new sealed root is reserved
    /// when `value` is sealed).
    pub(crate) async fn put(
        &self,
        pv: &VersionName,
        oid: Option<Oid>,
        parents: Vec<VersionName>,
        value: Value,
    ) -> Result<VersionName, Refused> {
        let claim = self.claim(&pv.pid()).await;
        self.objects
            .put(Draft {
                oid,
                kind: KIND_DATA_MIN,
                parents,
                policy: Some(pv.clone()),
                claim,
                value,
                path: None,
            })
            .await
    }

    /// Seal `plain` under `pv` at a new reserved root and put it.
    pub(crate) async fn put_sealed(&self, pv: &VersionName, plain: &[u8]) -> VersionName {
        let root = self.objects.reserve_sealed_root().unwrap();
        let value = match self.access.seal(pv, root, plain).await.unwrap() {
            crate::Sealed::Value(v) => v,
            other => panic!("not sealed: {other:?}"),
        };
        self.put(pv, Some(sealed_oid(root)), Vec::new(), value)
            .await
            .unwrap()
    }

    /// An opener over this device's policy with only the code-3 secrets `encs` held.
    pub(crate) fn opener_with(&self, encs: &[&Enc]) -> (tempfile::TempDir, LocalOpener) {
        let dir = tempfile::tempdir().unwrap();
        let pib = Arc::new(FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap());
        for e in encs {
            pib.store_secret(&e.key, &e.secret).unwrap();
        }
        let held = HeldPersonKeys::new(
            Arc::new(EncKeys::open(pib)),
            Arc::clone(&self.spec.keyring),
            self.spec.ns.clone(),
            self.spec.key.name.clone(),
        );
        let o = LocalOpener::new(
            Arc::clone(&self.policy),
            Arc::clone(&self.objects),
            Arc::new(held),
        );
        (dir, o)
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

/// The oid of a sealed root.
pub(crate) fn sealed_oid(root: ObjectRoot) -> Oid {
    Oid {
        root,
        readable: Vec::new(),
    }
}

/// Whether a full Name is a version's (`…/162=<vd>/<digest>`).
pub(crate) fn is_version(full: &Name) -> bool {
    let c = full.components();
    c.len() >= 2 && c[c.len() - 2].typ == VERSION_DIGEST
}

/// A full Name without its implicit digest.
pub(crate) fn bare(full: &Name) -> Name {
    match full.components().last() {
        Some(c) if c.typ == ndn_packet::tlv_type::IMPLICIT_SHA256 => {
            Name::from_components(full.components()[..full.len() - 1].iter().cloned())
        }
        _ => full.clone(),
    }
}

/// `persons` as readers from now.
pub(crate) fn readers(persons: &[Name]) -> Vec<Reader> {
    readers_from(persons, From::Now)
}

pub(crate) fn readers_from(persons: &[Name], from: From) -> Vec<Reader> {
    persons
        .iter()
        .map(|p| Reader {
            person: p.clone(),
            from,
        })
        .collect()
}

/// The full Names of the key packets held under list version `a`.
pub(crate) fn packets(d: &Dev, a: &Name) -> Vec<Name> {
    let l = crate::ListName::parse(a).unwrap();
    d.versions(&l.keys_prefix())
}

/// The key packet of this person's under `a` held on `d`, and its wire.
pub(crate) async fn own_packet(d: &Dev, opener: &dyn KeyOpener, a: &Name) -> Option<(Name, Bytes)> {
    let acl = list_acl(d, a).await;
    own_packet_by(d, opener, a, &acl).await
}

/// `own_packet` with the list version's `ACL` read elsewhere: the first copy under this
/// person's tags that `opener` opens, else the first held.
pub(crate) async fn own_packet_by(
    d: &Dev,
    opener: &dyn KeyOpener,
    a: &Name,
    acl: &crate::Acl,
) -> Option<(Name, Bytes)> {
    let l = crate::ListName::parse(a).unwrap();
    let mut first = None;
    for tag in opener.tags(&acl.tag_key).await.unwrap() {
        for full in d.objects.store().held(&l.key_prefix(&tag)) {
            if !is_version(&full) {
                continue;
            }
            let name = bare(&full);
            let wire = d.wire(&name);
            if matches!(opener.unwrap(&wire).await, Ok(Unwrapped::Key(_))) {
                return Some((name, wire));
            }
            first.get_or_insert((name, wire));
        }
    }
    first
}

/// The `ACL` value of the list version `a`, held whole on `d`.
pub(crate) async fn list_acl(d: &Dev, a: &Name) -> crate::Acl {
    let v = VersionName::parse(a.clone()).unwrap();
    match d.objects.value(&v, None).await.unwrap() {
        Value::Plain(b) => crate::Acl::decode(&b).unwrap(),
        other => panic!("{a} carries {other:?}"),
    }
}

/// The reader list of `a`, opened with `d`'s packet.
pub(crate) async fn reader_list(d: &Dev, a: &Name) -> crate::ReaderList {
    let l = crate::ListName::parse(a).unwrap();
    match d
        .access
        .open_list(&l, |_| crate::refusal::grant_missing("no packet"))
        .await
        .unwrap()
    {
        crate::Got::Yes((_, _, rl)) => rl,
        crate::Got::Want(w) => panic!("{a} wants {w:?}"),
    }
}

/// The persons `a` lists.
pub(crate) async fn listed(d: &Dev, a: &Name) -> Vec<Name> {
    reader_list(d, a)
        .await
        .readers
        .iter()
        .map(|e| e.person.clone())
        .collect()
}

/// Open the key packet `wire` with `opener`: the key, or panic.
pub(crate) async fn unwrapped(opener: &dyn KeyOpener, wire: &Bytes) -> ndn_signer::OpenedKey {
    match opener.unwrap(wire).await {
        Ok(Unwrapped::Key(k)) => k,
        Ok(Unwrapped::Unproven { want }) => panic!("unproven: {want:?}"),
        Err(e) => panic!("refused: {e:?}"),
    }
}

/// A person: name, devices (name, role) and the root device's name.
type PersonSpec = (String, Vec<(String, &'static str)>, String);
/// A `KeyOpener` counting its unwraps (V3).
pub(crate) struct Counting {
    pub inner: Arc<LocalOpener>,
    pub unwraps: AtomicU64,
}

impl Counting {
    pub(crate) fn count(&self) -> u64 {
        self.unwraps.load(Ordering::SeqCst)
    }
}

impl KeyOpener for Counting {
    fn unwrap<'a>(&'a self, key_packet: &'a Bytes) -> OpenFuture<'a, Result<Unwrapped, Refused>> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        self.inner.unwrap(key_packet)
    }
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        self.inner.tags(t_pub)
    }
}

/// Where a device's signer, person keys and key opener stop once before they answer, as real
/// ones wait; whose key they do not find; and how many signatures the signer still gives.
#[derive(Default)]
pub(crate) struct Stops {
    on: AtomicBool,
    hangs: AtomicBool,
    signs: parking_lot::Mutex<Option<u64>>,
    hidden: parking_lot::Mutex<Option<Name>>,
}

impl Stops {
    pub(crate) fn set(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
    }

    pub(crate) fn hide(&self, person: Option<Name>) {
        *self.hidden.lock() = person;
    }

    /// The signer answers `n` more asks and refuses each after them; `None`: it answers all.
    pub(crate) fn sign_only(&self, n: Option<u64>) {
        *self.signs.lock() = n;
    }

    async fn stop(&self) {
        if self.on.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    }

    /// The signer answers no ask.
    pub(crate) fn hang(&self, on: bool) {
        self.hangs.store(on, Ordering::SeqCst);
    }

    async fn may_sign(&self) -> Result<(), Refused> {
        if self.hangs.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        match &mut *self.signs.lock() {
            Some(0) => Err(crate::refusal::local("the agent is locked")),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

struct Stopping<T> {
    inner: T,
    stops: Arc<Stops>,
}

impl PacketSigner for Stopping<LocalSigner<Ed25519Signer>> {
    fn key(&self) -> &Name {
        self.inner.key()
    }
    fn sign<'a>(
        &'a self,
        data: ndn_packet::encode::DataBuilder,
    ) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            self.stops.stop().await;
            self.stops.may_sign().await?;
            self.inner.sign(data).await
        })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<ndn_packet::encode::DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move {
            self.stops.stop().await;
            self.stops.may_sign().await?;
            self.inner.sign_many(data).await
        })
    }
    fn sign_interest<'a>(
        &'a self,
        interest: ndn_packet::encode::InterestBuilder,
    ) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.inner.sign_interest(interest)
    }
}

impl crate::PersonKeys for Stopping<ValidatorPersonKeys> {
    fn current<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, crate::KeyAnswer> {
        Box::pin(async move {
            self.stops.stop().await;
            if self.stops.hidden.lock().as_ref() == Some(person) {
                return crate::KeyAnswer::Unproven(vec![person.clone()]);
            }
            self.inner.current(person).await
        })
    }
    fn held(&self, person: &Name) -> Option<Arc<SignedTrustContext>> {
        self.inner.held(person)
    }
}

impl KeyOpener for Stopping<Arc<dyn KeyOpener>> {
    fn unwrap<'a>(&'a self, key_packet: &'a Bytes) -> OpenFuture<'a, Result<Unwrapped, Refused>> {
        Box::pin(async move {
            self.stops.stop().await;
            self.inner.unwrap(key_packet).await
        })
    }
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        Box::pin(async move {
            self.stops.stop().await;
            self.inner.tags(t_pub).await
        })
    }
}

/// An objects store that drops every write from the `die_at`-th on (a process killed).
pub(crate) struct Crash {
    inner: MemoryStore,
    writes: Arc<AtomicU64>,
    die_at: Arc<AtomicU64>,
}

impl Crash {
    pub(crate) fn new() -> Crash {
        Crash {
            inner: MemoryStore::new(),
            writes: Arc::new(AtomicU64::new(0)),
            die_at: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }

    /// Another store the same process writes.
    fn beside(&self) -> Crash {
        Crash {
            inner: MemoryStore::new(),
            writes: Arc::clone(&self.writes),
            die_at: Arc::clone(&self.die_at),
        }
    }

    pub(crate) fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    /// Drop every write from the `n`-th on; `u64::MAX` revives.
    pub(crate) fn die_at(&self, n: u64) {
        self.die_at.store(n, Ordering::SeqCst);
    }

    fn live(&self) -> bool {
        self.writes.fetch_add(1, Ordering::SeqCst) < self.die_at.load(Ordering::SeqCst)
    }
}

impl DevSpec {
    fn mount(&mut self, disks: &[Arc<Disk>; 2], life: &Arc<Life>) {
        // The objects' syncs take a while, so that something may happen meanwhile.
        self.ds = disks[0].mount(life, true);
        self.records = disks[1].mount(life, false);
    }

    /// Everything written so far is durable.
    pub(crate) fn sync(&self) {
        self.ds.sync().unwrap();
        self.records.sync().unwrap();
    }
}

impl Dev {
    /// The power is cut, and the device started again as the process `life`.
    pub(crate) async fn after_power_loss(self, disks: &[Arc<Disk>; 2], life: &Arc<Life>) -> Dev {
        let mut spec = self.spec.clone();
        drop(self);
        spec.mount(disks, life);
        Dev::build(spec).await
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

impl World {
    /// A device over the objects store `ds` and records that die with it (kept for restarts).
    pub(crate) async fn device_on(&self, p: &str, d: &str, ds: Arc<Crash>) -> Dev {
        let dev = self.device(p, d).await;
        let mut spec = dev.spec.clone();
        drop(dev);
        spec.records = Arc::new(ds.beside());
        spec.ds = ds;
        let dev = Dev::build(spec).await;
        for person in self.persons.values() {
            for c in &person.certs {
                dev.objects.store().insert(c.clone()).unwrap();
            }
        }
        dev
    }

    /// A device whose objects and policy records lie in `ds`.
    pub(crate) async fn device_in(&self, p: &str, d: &str, ds: [Arc<dyn DataStore>; 2]) -> Dev {
        let dev = self.device(p, d).await;
        let mut spec = dev.spec.clone();
        drop(dev);
        let store = Store::open(Arc::clone(&ds[0])).unwrap();
        for person in self.persons.values() {
            for c in &person.certs {
                store.insert(c.clone()).unwrap();
            }
        }
        [spec.ds, spec.records] = ds;
        Dev::build(spec).await
    }

    /// A device whose objects and policy records lie on `disks`, as the process `life`.
    pub(crate) async fn device_on_disks(
        &self,
        p: &str,
        d: &str,
        disks: &[Arc<Disk>; 2],
        life: &Arc<Life>,
    ) -> Dev {
        let dev = self.device(p, d).await;
        let mut spec = dev.spec.clone();
        drop(dev);
        spec.mount(disks, life);
        for person in self.persons.values() {
            let store = Store::open(Arc::clone(&spec.ds)).unwrap();
            for c in &person.certs {
                store.insert(c.clone()).unwrap();
            }
        }
        spec.sync();
        Dev::build(spec).await
    }

    /// The next context of `p` revoking the device key `d`, with a cut re-admitting `exact`
    /// (full Names), after `edit`.
    pub(crate) fn revoke_device(
        &mut self,
        p: &str,
        d: &str,
        exact: &[Name],
        edit: impl FnOnce(&mut Person),
    ) -> Arc<SignedTrustContext> {
        let k = self.persons[p].devices[d].clone();
        let mut cut = RevocationCut::new(k.name.clone());
        cut.set_key_digest(ndn_security::public_key_digest(&k.raw()));
        for e in exact {
            cut.readmit(e.clone()).unwrap();
        }
        self.publish(p, move |person| {
            person.revoked.push(k.name.clone());
            person.cuts.push(cut);
            edit(person);
        })
    }
}

/// What an unwrap came to, printable.
pub(crate) fn shown(r: Result<Unwrapped, Refused>) -> Result<String, Refused> {
    r.map(|u| match u {
        Unwrapped::Key(_) => "Key".to_string(),
        Unwrapped::Unproven { want } => format!("Unproven {want:?}"),
    })
}

/// The full Name of the first copy of `v` `d` holds.
pub(crate) fn full(d: &Dev, v: &Name) -> Name {
    let digest = d.objects.store().copies(v).unwrap()[0];
    v.clone().append_implicit_digest(digest)
}

/// RK1 and RK3 on `root`: mark the device key `k` since `bound`, then ratify each of `ps`.
/// Returns the full Names of every checkpoint (the manifest's tops).
pub(crate) async fn ratify(root: &Dev, k: &Key, bound: u64, ps: &[&PolicyId]) -> Vec<Name> {
    root.mark(k, bound);
    let mut tops = Vec::new();
    for p in ps {
        let claim = root.claim(&p.pid).await;
        let r = root
            .policy
            .ratify(&claim, p, &[run(k, bound)])
            .await
            .unwrap();
        tops.extend(r.checkpoints.iter().map(|c| full(root, c.name())));
    }
    tops
}

/// `k`'s run entry (`ratify`, `reissue`).
pub(crate) fn run(k: &Key, bound: u64) -> ([u8; 32], ndn_security::RecordBound) {
    (
        k.digest(),
        ndn_security::RecordBound {
            held_before_ms: Some(bound),
        },
    )
}
