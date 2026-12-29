//! Persons and devices with a real data core. Each person `/<p>` has a root key, which anchors its
//! trust context and signs its devices' certificates, and one encryption key. A device holds every
//! person's context and certificates and nothing of a collection until it takes it from another.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use ndn_access::{
    Access, From, HeldPersonKeys, LocalOpener, PersonKeys, Reader, Sealed, ValidatorPersonKeys,
};
use ndn_app::Node;
use ndn_notice::{Config, Contexts, Notices};
use ndn_object::{
    Draft, KIND_DATA_MIN, LocalLedger, Net, ObjectRoot, Objects, Oid, Store, Value, VersionName,
    envelope,
};
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Data, Name, NameComponent, SignatureType};
use ndn_policy::{
    Admitted, ContextRevocations, MarkRevocations, Policy, PolicyBody, PolicyId, RevocationSource,
    Signer, ValidatorTrust,
};
use ndn_refusal::Refused;
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, EncKeys, FilePib, KeyRole, KeyStore, Keyring,
    MemorySuspectStore, RecipientKey, RevocationCut, SchemaRule, SignedTrustContext, SuspectMarks,
    SuspectStore, TrustSchema, Validator,
};
use ndn_signer::{
    BoxFuture, Claim, KeyOpener, LocalSigner, OpenFuture, PacketSigner, StreamLedger, Unwrapped,
};
use ndn_sync::{DataStore, MemoryStore};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::kit::{FakeConn, begin_clock, clock};
use crate::local_core::LocalCore;

fn n(name: &str) -> Name {
    name.parse().unwrap()
}

/// A signing key: its name, and a seed made of it.
#[derive(Clone)]
pub(crate) struct Key(pub(crate) Name);

impl Key {
    fn new(name: &str) -> Key {
        Key(n(name))
    }

    fn seed(&self) -> [u8; 32] {
        Sha256::digest(self.0.encode_to_tlv()).into()
    }

    pub(crate) fn signer(&self) -> Ed25519Signer {
        Ed25519Signer::from_seed(&self.seed(), self.0.clone())
    }

    fn raw(&self) -> [u8; 32] {
        self.signer().public_key_bytes()
    }

    /// `/<p>`.
    pub(crate) fn person(&self) -> Name {
        Name::from_components(self.0.components()[..1].iter().cloned())
    }

    /// The key as the channels know it.
    pub(crate) fn who(&self) -> Signer {
        Signer {
            key: self.0.clone(),
            key_digest: ndn_object::key_digest(&self.raw()),
            device: Name::from_components(self.0.components()[..3].iter().cloned()),
            person: self.person(),
        }
    }

    fn anchor(&self) -> Certificate {
        Certificate {
            name: Arc::new(self.0.clone()),
            public_key: Bytes::copy_from_slice(&self.raw()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }
    }

    /// Its certificate by `issuer`, valid until `until` (ms).
    pub(crate) async fn certified(&self, issuer: &Key, until: u64) -> Certificate {
        let name = self.0.clone().append("NA").append_version(1);
        let until = until.saturating_mul(1_000_000);
        let (raw, by) = (self.raw(), issuer.signer());
        let wire = ndn_security::encode_cert_data(&name, &raw, &by, 0, until).await;
        Certificate::decode(&Data::decode(wire.unwrap()).unwrap()).unwrap()
    }
}

/// A certificate of `key` that looks newer than its own and names an issuer nobody holds.
pub(crate) async fn forged(key: &Key) -> Certificate {
    let device = &key.0.components()[..key.0.len() - 2];
    let device = Name::from_components(device[..device.len() - 1].iter().cloned());
    let issuer = Key(device.append("nobody").append("KEY").append("1"));
    let name = key.0.clone().append("NA").append_version(9);
    let (raw, by) = ([7; 32], issuer.signer());
    let until = u64::MAX;
    let wire = ndn_security::encode_cert_data(&name, &raw, &by, 1_000, until).await;
    Certificate::decode(&Data::decode(wire.unwrap()).unwrap()).unwrap()
}

const PERSONS: [&str; 4] = ["alice", "bob", "carol", "dave"];

/// The keys by device: `/<p>/<role>/<d>`, the first of a person its root device. Carol's watch is
/// certified by her hub.
const DEVICES: [&str; 10] = [
    "/alice/admin/laptop",
    "/alice/admin/phone",
    "/bob/member/phone",
    "/bob/member/tablet",
    "/bob/guest/visitor",
    "/bob/node/box",
    "/carol/member/phone",
    "/carol/member/hub",
    "/carol/member/watch",
    "/dave/member/phone",
];

pub(crate) struct People {
    keys: BTreeMap<String, Key>,
    certs: Vec<Certificate>,
}

fn root(person: &str) -> Key {
    Key::new(&format!("/{person}/KEY/0"))
}

fn enc_name(person: &str) -> Name {
    n(&format!("/{person}/32=enc/KEY/{:016x}", 1))
}

fn enc_secret(person: &str) -> [u8; 32] {
    Sha256::digest(enc_name(person).encode_to_tlv()).into()
}

impl People {
    pub(crate) async fn new() -> People {
        begin_clock();
        let keys: BTreeMap<String, Key> = (DEVICES.iter())
            .map(|d| (d.to_string(), Key::new(&format!("{d}/KEY/1"))))
            .collect();
        let mut certs = Vec::new();
        for (device, key) in &keys {
            let person = String::from_utf8_lossy(&key.0.components()[0].value).into_owned();
            let issuer = match device.as_str() {
                "/carol/member/watch" => keys["/carol/member/hub"].clone(),
                _ => root(&person),
            };
            certs.push(key.certified(&issuer, u64::MAX / 1_000_000).await);
        }
        People { keys, certs }
    }

    pub(crate) fn key(&self, device: &str) -> &Key {
        &self.keys[device]
    }

    /// The certificate of `device` ends at `until` (ms).
    pub(crate) async fn ending(&mut self, device: &str, until: u64) {
        let key = self.keys[device].clone();
        let person = String::from_utf8_lossy(&key.0.components()[0].value).into_owned();
        self.certs.retain(|c| c.key_name() != key.0);
        self.certs.push(key.certified(&root(&person), until).await);
    }

    /// Version `version` of `person`'s context, which revokes `revoked`. A cut of each key lets the
    /// versions `keeps` (full names) stand.
    pub(crate) fn context(
        &self,
        person: &str,
        version: u64,
        revoked: &[&Key],
        keeps: &[Name],
    ) -> Arc<SignedTrustContext> {
        let own = DEVICES
            .iter()
            .find(|d| n(d).has_prefix(&n(&format!("/{person}"))));
        let mut ctx = SignedTrustContext::hierarchical(n(&format!("/{person}")))
            .with_version(version)
            .schema_authoritative()
            .with_key_role(KeyRole::ROOT_DEVICE, self.keys[*own.unwrap()].0.clone())
            .with_key_role(KeyRole::PERSON_ENCRYPTION, enc_name(person));
        for key in revoked {
            let mut cut = RevocationCut::new(key.0.clone());
            cut.set_key_digest(ndn_security::public_key_digest(&key.raw()));
            for name in keeps {
                cut.readmit(name.clone()).unwrap();
            }
            ctx = ctx.with_revocation(key.0.clone()).with_revocation_cut(cut);
        }
        assert!(ctx.add_anchor(root(person).anchor()));
        let mut schema = TrustSchema::new();
        schema.add_rule(SchemaRule::parse("/<p>/<**r> => /<p>/KEY/<k>").unwrap());
        for role in ["admin", "member"] {
            let rule = format!("/<p>/<**r> => /<p>/{role}/<d>/KEY/<k>");
            schema.add_rule(SchemaRule::parse(&rule).unwrap());
        }
        ctx.set_schema(schema);
        Arc::new(ctx)
    }

    /// The device `device`, which lacks the certificates of the keys `without`.
    pub(crate) async fn device(&self, device: &str, without: &[&Key]) -> Dev {
        let key = self.key(device).clone();
        let person = String::from_utf8_lossy(&key.0.components()[0].value).into_owned();
        let keyring = Arc::new(Keyring::new());
        for p in PERSONS {
            keyring.adopt(self.context(p, 1, &[], &[])).unwrap();
        }
        let certs = Arc::new(CertCache::new());
        for cert in &self.certs {
            if !without.iter().any(|k| k.0 == cert.key_name()) {
                certs.insert(cert.clone());
            }
        }
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&keyring),
            certs,
            None,
            5,
        ));
        let marks = SuspectMarks::open(
            Arc::new(MemorySuspectStore::new()) as Arc<dyn SuspectStore>,
            PERSONS.map(|p| n(&format!("/{p}"))).to_vec(),
            clock,
        )
        .unwrap();
        validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        let store = Store::open(Arc::new(MemoryStore::new()) as Arc<dyn DataStore>).unwrap();
        let signer: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(key.signer())));
        let ledger = Arc::new(LocalLedger::open(store, &[key.raw()]).unwrap());
        let objects = Arc::new(
            Objects::open_unreplayed(ledger, key.person(), Arc::clone(&signer), key.raw()).unwrap(),
        );
        let sources: Vec<Arc<dyn RevocationSource>> = vec![
            Arc::new(MarkRevocations::new(
                marks,
                Arc::clone(&keyring),
                Arc::clone(&objects),
            )),
            Arc::new(ContextRevocations::new(Arc::clone(&keyring))),
        ];
        let trust = ValidatorTrust::new(Arc::clone(&validator), key.0.clone(), clock);
        let policy = Policy::open(
            Arc::clone(&objects),
            Arc::new(MemoryStore::new()),
            Arc::new(trust),
            sources,
        );
        let policy = Arc::new(policy.await.unwrap());
        let dir = tempfile::tempdir().unwrap();
        let pib = Arc::new(FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap());
        pib.store_secret(&enc_name(&person), &enc_secret(&person))
            .unwrap();
        for p in PERSONS {
            let public = RecipientKey::from_bytes(enc_secret(p)).public();
            let name = enc_name(p).append("NDNCERT").append_version(1);
            let content = ndn_security::wrap_x25519(&public);
            let by = root(p).signer();
            let wire = ndn_security::encode_cert_data(&name, &content, &by, 0, u64::MAX);
            objects.store().insert(wire.await.unwrap()).unwrap();
        }
        let held = HeldPersonKeys::new(
            Arc::new(EncKeys::open(pib)),
            Arc::clone(validator.keyring()),
            objects.writer().clone(),
            key.0.clone(),
        );
        let opener = LocalOpener::new(Arc::clone(&policy), Arc::clone(&objects), Arc::new(held));
        let keys = ValidatorPersonKeys::new(Arc::clone(&validator), Arc::clone(&objects), clock);
        let meets: Meets = Arc::default();
        let opener = Arc::new(Meeting {
            inner: opener,
            meets: Arc::clone(&meets),
        });
        let access = Access::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::new(keys) as Arc<dyn PersonKeys>,
            opener as Arc<dyn KeyOpener>,
            [0xAC; 16],
        );
        let access = Arc::new(access);
        let node = Node::from_connection(Arc::new(FakeConn::default()));
        let notices = Notices::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::clone(&validator),
            Net::new(node, std::time::Duration::from_secs(4)),
            Arc::new(FakeConn::default()),
            Arc::new(MemoryStore::new()),
            Arc::new(NoContexts),
            key.who().device,
            Config::default(),
        )
        .await
        .unwrap();
        let core = LocalCore::new(
            Arc::clone(&policy),
            Arc::clone(&access),
            Arc::clone(&objects),
            Arc::clone(&notices),
            Arc::clone(&validator),
            key.0.clone(),
        );
        Dev {
            key,
            keyring,
            validator,
            objects,
            policy,
            access,
            signer,
            core,
            meets,
            _dir: dir,
        }
    }
}

/// What happens while the next key packet is opened.
type Meets = Arc<Mutex<Option<BoxFuture<'static, ()>>>>;

struct Meeting {
    inner: LocalOpener,
    meets: Meets,
}

impl KeyOpener for Meeting {
    fn unwrap<'a>(&'a self, packet: &'a Bytes) -> OpenFuture<'a, Result<Unwrapped, Refused>> {
        let meets = self.meets.lock().take();
        Box::pin(async move {
            if let Some(meets) = meets {
                meets.await;
            }
            self.inner.unwrap(packet).await
        })
    }
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> OpenFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        self.inner.tags(t_pub)
    }
}

struct NoContexts;

impl Contexts for NoContexts {
    fn want(&self, _: &Name, _: Vec<Name>) {}
    fn held(&self, _: &Name) -> Vec<Bytes> {
        Vec::new()
    }
}

/// One device.
pub(crate) struct Dev {
    pub(crate) key: Key,
    pub(crate) keyring: Arc<Keyring>,
    pub(crate) validator: Arc<Validator>,
    pub(crate) objects: Arc<Objects>,
    pub(crate) policy: Arc<Policy>,
    pub(crate) access: Arc<Access>,
    pub(crate) signer: Arc<dyn PacketSigner>,
    pub(crate) core: Arc<LocalCore>,
    pub(crate) meets: Meets,
    _dir: tempfile::TempDir,
}

fn is_version(full: &Name) -> bool {
    let c = full.components();
    c.len() >= 2 && c[c.len() - 2].typ == VERSION_DIGEST
}

/// These persons, as readers from the first version on.
pub(crate) fn readers(persons: &[&str]) -> Vec<Reader> {
    (persons.iter())
        .map(|p| Reader {
            person: n(p),
            from: From::Now,
        })
        .collect()
}

impl Dev {
    async fn claim(&self, pid: &Name) -> Claim {
        let ledger = self.objects.ledger();
        let claim = ledger.claim(self.objects.key_digest(), pid, [0xEE; 16]);
        claim.await.unwrap()
    }

    pub(crate) fn adopt(&self, ctx: &Arc<SignedTrustContext>) {
        let held = self.keyring.held(ctx.namespace()).unwrap();
        self.keyring
            .adopt_update_from(&held, Arc::clone(ctx))
            .unwrap();
    }

    /// This device has caught up with its own person's context, and judges what it holds.
    pub(crate) async fn refresh(&self) {
        let began = self.policy.fetching();
        self.policy.refresh().await.unwrap();
        let own = self.key.person();
        let held = self.keyring.held(&own).unwrap().version();
        assert!(self.policy.refreshed(&own, &began, held));
    }

    /// The collection `id` of this device's person, which `writers` write in too and everybody
    /// reads.
    pub(crate) async fn create(&self, id: &str, writers: &[&str]) -> PolicyId {
        self.create_at(id, Vec::new(), writers).await
    }

    /// One for a list of readers.
    pub(crate) async fn create_shared(&self, id: &str, writers: &[&str]) -> PolicyId {
        let shared = NameComponent::generic(Bytes::from_static(ndn_object::SHARED));
        self.create_at(id, vec![shared], writers).await
    }

    async fn create_at(
        &self,
        id: &str,
        readable: Vec<NameComponent>,
        writers: &[&str],
    ) -> PolicyId {
        let oid = Oid {
            root: ObjectRoot::derived(&self.key.person(), id.as_bytes()),
            readable,
        };
        let claim = self.claim(&oid.pid()).await;
        let mut persons: Vec<Name> = writers.iter().map(|w| n(w)).collect();
        persons.sort();
        let body = PolicyBody {
            scope: vec![Name::root()],
            writers: persons,
            ..PolicyBody::default()
        };
        self.policy.create(&claim, oid, body).await.unwrap()
    }

    /// The next version of `p`'s policy, changed by hand.
    pub(crate) async fn change(&self, p: &PolicyId, edit: impl FnOnce(&mut PolicyBody)) {
        let (_, mut body) = self.policy.merge_base(p).await.unwrap();
        edit(&mut body);
        let claim = self.claim(&p.pid).await;
        self.policy.change(&claim, p, body).await.unwrap();
    }

    pub(crate) async fn head(&self, p: &PolicyId) -> VersionName {
        self.policy.policy_heads(p).await.unwrap()[0].clone()
    }

    /// Everything `from` holds, admitted here: the policies first, then lists, keys, data.
    pub(crate) async fn take(&self, from: &Dev) {
        self.take_but(from, |_| false).await;
        self.refresh().await;
    }

    /// The same without what `leave` says to leave, and without judging anything again.
    pub(crate) async fn take_but(&self, from: &Dev, leave: impl Fn(&Name) -> bool) {
        let mut versions: Vec<(u64, Bytes)> = Vec::new();
        for full in from.objects.store().held(&Name::root()) {
            if leave(&full) || self.objects.store().fetch(&full).unwrap().is_some() {
                continue;
            }
            let wire = from.objects.store().fetch(&full).unwrap().unwrap();
            if is_version(&full) {
                versions.push((envelope(&wire).unwrap().kind, wire));
            } else {
                self.objects.store().insert(wire).unwrap();
            }
        }
        versions.sort_by_key(|(kind, _)| *kind);
        for (_, wire) in versions {
            let done = self.policy.admit(wire).await.unwrap();
            assert!(
                matches!(done, Admitted::Stored(_) | Admitted::Pending { .. }),
                "{done:?}"
            );
        }
    }

    async fn put_as(
        &self,
        kind: u64,
        p: &PolicyId,
        oid: Oid,
        parents: &[&VersionName],
        value: Value,
        path: Option<Bytes>,
    ) -> VersionName {
        let policy = self.head(p).await;
        let draft = Draft {
            oid: Some(oid),
            kind,
            parents: parents.iter().map(|v| (*v).clone()).collect(),
            claim: self.claim(&policy.pid()).await,
            policy: Some(policy),
            value,
            path,
        };
        self.objects.put(draft).await.unwrap()
    }

    /// A plain version at `path` of `p`, in place of `parents`.
    pub(crate) async fn put(
        &self,
        p: &PolicyId,
        path: &str,
        parents: &[&VersionName],
        value: &[u8],
    ) -> VersionName {
        self.put_of(KIND_DATA_MIN, p, path, parents, value).await
    }

    /// The same, of the data kind `kind`.
    pub(crate) async fn put_of(
        &self,
        kind: u64,
        p: &PolicyId,
        path: &str,
        parents: &[&VersionName],
        value: &[u8],
    ) -> VersionName {
        let below = n(path);
        let at = p.pid.components()[1..].iter().chain(below.components());
        let oid = Oid {
            root: ObjectRoot(p.pid.components()[0].value[..].try_into().unwrap()),
            readable: at.cloned().collect::<Vec<NameComponent>>(),
        };
        let value = Value::Plain(Bytes::copy_from_slice(value));
        self.put_as(kind, p, oid, parents, value, None).await
    }

    /// A sealed version at `path` (`None`: at none), of a new object or in place of `parents`.
    pub(crate) async fn seal(
        &self,
        p: &PolicyId,
        path: Option<&str>,
        parents: &[&VersionName],
        value: &[u8],
    ) -> VersionName {
        self.seal_of(KIND_DATA_MIN, p, path, parents, value).await
    }

    /// The same, of the data kind `kind`.
    pub(crate) async fn seal_of(
        &self,
        kind: u64,
        p: &PolicyId,
        path: Option<&str>,
        parents: &[&VersionName],
        value: &[u8],
    ) -> VersionName {
        let root = match parents.first() {
            Some(parent) => parent.root(),
            None => self.objects.reserve_sealed_root().unwrap(),
        };
        let policy = self.head(p).await;
        let sealed = self.access.seal(&policy, root, value).await.unwrap();
        let Sealed::Value(value) = sealed else {
            panic!("{sealed:?}");
        };
        let path = match path {
            Some(path) => Some(self.access.seal_path(&value, root, &n(path)).await.unwrap()),
            None => None,
        };
        let oid = Oid {
            root,
            readable: Vec::new(),
        };
        self.put_as(kind, p, oid, parents, value, path).await
    }
}
