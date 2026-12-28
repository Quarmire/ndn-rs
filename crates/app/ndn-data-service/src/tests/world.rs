//! A world of real persons and devices on one forwarder: each device has a scripted agent that
//! holds its keys, and a disk that loses what was not synced.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::wire::WRAPPED_LEN;
use ndn_access::{HeldPersonKeys, PersonOpen};
use ndn_app::{Connection, EngineAppExt};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_object::{Draft, KIND_DATA_MIN, ObjectRoot, Oid, Value, VersionName};
use ndn_packet::{Data, Name, NameComponent};
use ndn_policy::{PolicyBody, PolicyId};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::keeper::KeyStore;
use ndn_security::self_certifying::{Genesis, self_certifying_name};
use ndn_security::{
    Certificate, ContentKey, Ed25519Signer, EncKeys, FilePib, KeyRole, Keyring, RecipientKey,
    SchemaRule, SignedTrustContext, TrustSchema, encode_cert_data, wrap_x25519,
};
use ndn_signer::{BoxFuture, LocalSigner, PacketSigner, StreamLedger};
use ndn_strategy::{ErasedStrategy, MulticastStrategy};
use ndn_sync::test_kit::{Disk, Life};
use ndn_sync::{DataStore, SvsConfig};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::service::Timing;
use crate::{Agent, Event, Me, Service, Serving};

/// The clock of marks and policies (ms).
static NOW: AtomicU64 = AtomicU64::new(1_000_000);

pub(crate) fn clock() -> u64 {
    NOW.load(Ordering::SeqCst)
}

#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) name: Name,
    seed: [u8; 32],
}

impl Key {
    fn new(name: Name) -> Key {
        let seed = Sha256::digest(name.encode_to_tlv()).into();
        Key { name, seed }
    }

    pub(crate) fn signer(&self) -> Ed25519Signer {
        Ed25519Signer::from_seed(&self.seed, self.name.clone())
    }

    fn raw(&self) -> [u8; 32] {
        self.signer().public_key_bytes()
    }

    async fn certified(&self, issuer: &Key) -> Bytes {
        let name = self.name.clone().append("NA").append_version(1);
        let wire = encode_cert_data(&name, &self.raw(), &issuer.signer(), 0, u64::MAX).await;
        wire.unwrap()
    }
}

fn cert(wire: &Bytes) -> Certificate {
    Certificate::decode(&Data::decode(wire.clone()).unwrap()).unwrap()
}

/// A person whose name proves their key, with an encryption key.
pub(crate) struct Person {
    pub(crate) ns: Name,
    root: Key,
    anchor: Certificate,
    enc: Key,
    enc_cert: Bytes,
    /// Every version of the trust context, oldest first.
    pub(crate) contexts: Vec<Bytes>,
}

impl Person {
    async fn new(who: &str) -> Person {
        let mut root = Key::new(Name::root().append(who));
        let ns = self_certifying_name(&root.raw());
        root.name = ns.clone().append("KEY").append("0");
        let anchor = cert(&root.certified(&root).await);
        let enc = ns
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(b"enc")));
        let enc = Key::new(enc.append("KEY").append(format!("{:016x}", 1)));
        let spki = wrap_x25519(&RecipientKey::from_bytes(enc.seed).public());
        let name = enc.name.clone().append("NDNCERT").append_version(1);
        let enc_cert = encode_cert_data(&name, &spki, &root.signer(), 0, u64::MAX).await;
        let mut p = Person {
            ns,
            root,
            anchor,
            enc,
            enc_cert: enc_cert.unwrap(),
            contexts: Vec::new(),
        };
        p.publish();
        p
    }

    /// The next version of the trust context.
    pub(crate) fn publish(&mut self) {
        let mut schema = TrustSchema::new();
        let vars: String = (0..self.ns.len()).map(|i| format!("/<p{i}>")).collect();
        for by in ["KEY/<k>", "admin/<d>/KEY/<k>", "member/<d>/KEY/<k>"] {
            let rule = format!("{vars}/<**r> => {vars}/{by}");
            schema.add_rule(SchemaRule::parse(&rule).unwrap());
        }
        let ctx = SignedTrustContext::hierarchical(self.ns.clone())
            .with_version(self.contexts.len() as u64 + 1)
            .schema_authoritative()
            .with_key_role(KeyRole::PERSON_ENCRYPTION, self.enc.name.clone());
        assert!(ctx.add_anchor(self.anchor.clone()));
        ctx.set_schema(schema);
        let signed = ctx.sign_into_data(&self.root.signer()).unwrap();
        self.contexts.push(signed.raw().clone());
    }
}

pub(crate) struct World {
    pub(crate) engine: ForwarderEngine,
    pub(crate) people: BTreeMap<&'static str, Person>,
}

/// What of a device outlives its programs.
#[derive(Clone)]
pub(crate) struct Kept {
    person: Name,
    disk: Arc<Disk>,
    agent: Arc<TestAgent>,
}

pub(crate) struct Dev {
    pub(crate) kept: Kept,
    pub(crate) life: Arc<Life>,
    pub(crate) service: Service,
}

/// The agent of one device.
pub(crate) struct TestAgent {
    me: Me,
    key: Key,
    engine: ForwarderEngine,
    held: HeldPersonKeys,
    pub(crate) chain: Mutex<Vec<Bytes>>,
    pub(crate) contexts: watch::Sender<Arc<Vec<Bytes>>>,
    pub(crate) events: Mutex<Option<mpsc::Sender<Event>>>,
    pub(crate) marks: Mutex<Vec<(Name, u64)>>,
    pub(crate) carried: Mutex<(Vec<Name>, Vec<Name>)>,
    pub(crate) no_carry: Mutex<Option<Refused>>,
    /// Ends the connections of the program that has the role.
    faces: Mutex<CancellationToken>,
    _dir: tempfile::TempDir,
}

impl TestAgent {
    /// The agent's program ends: its forwarder's faces and its role go with it.
    pub(crate) fn dies(&self) {
        self.events.lock().take();
        std::mem::take(&mut *self.faces.lock()).cancel();
    }
}

fn no(n: u8, why: &str) -> Refused {
    Refused {
        reason: Reason::new(NextStep::RetryLater, n),
        why: why.into(),
        retry_after_ms: None,
    }
}

impl Agent for TestAgent {
    fn me(&self) -> Me {
        self.me.clone()
    }
    fn signer(&self) -> Arc<dyn PacketSigner> {
        Arc::new(LocalSigner::new(Arc::new(self.key.signer())))
    }
    fn serve(&self) -> BoxFuture<'_, Result<Serving, Refused>> {
        Box::pin(async move {
            let mut role = self.events.lock();
            if role.as_ref().is_some_and(|tx| !tx.is_closed()) {
                return Err(no(7, "another program has the role; close it first"));
            }
            let (tx, events) = mpsc::channel(16);
            *role = Some(tx);
            Ok(Serving {
                marks: self.marks.lock().clone(),
                events,
            })
        })
    }
    fn connection(&self) -> BoxFuture<'_, Result<Arc<dyn Connection>, Refused>> {
        Box::pin(async move {
            let until = self.faces.lock().child_token();
            Ok(self.engine.app_face(until).connection)
        })
    }
    fn chain(&self) -> BoxFuture<'_, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move { Ok(self.chain.lock().clone()) })
    }
    fn contexts(&self) -> watch::Receiver<Arc<Vec<Bytes>>> {
        self.contexts.subscribe()
    }
    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> BoxFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        self.held.tags(t_pub)
    }
    fn unwrap<'a>(
        &'a self,
        t_pub: &'a [u8; 32],
        name: &'a Name,
        wrapped: &'a [u8; WRAPPED_LEN],
    ) -> BoxFuture<'a, Result<ContentKey, Refused>> {
        self.held.unwrap(t_pub, name, wrapped)
    }
    fn carry<'a>(
        &'a self,
        groups: &'a [Name],
        persons: &'a [Name],
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            if let Some(e) = self.no_carry.lock().clone() {
                return Err(e);
            }
            for g in groups {
                let all = Arc::new(MulticastStrategy::new()) as Arc<dyn ErasedStrategy>;
                self.engine.strategy_table().insert(g, all);
            }
            *self.carried.lock() = (groups.to_vec(), persons.to_vec());
            Ok(())
        })
    }
}

impl World {
    pub(crate) async fn new() -> World {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .build()
            .await
            .unwrap();
        shutdown.detach();
        let mut people = BTreeMap::new();
        for who in ["alice", "bob", "carol"] {
            people.insert(who, Person::new(who).await);
        }
        World { engine, people }
    }

    pub(crate) fn ns(&self, who: &str) -> Name {
        self.people[who].ns.clone()
    }

    /// The contexts of these persons, as an agent keeps them.
    pub(crate) fn contexts(&self, of: &[&str]) -> Arc<Vec<Bytes>> {
        let all = of.iter().flat_map(|who| self.people[who].contexts.clone());
        Arc::new(all.collect())
    }

    /// The device `at` (`<role>/<device>`) of `who`, whose agent keeps the contexts of `knows`.
    pub(crate) async fn kept(&self, who: &str, at: &str, knows: &[&str]) -> Kept {
        let person = &self.people[who];
        let (role, device) = at.split_once('/').unwrap();
        let device = person.ns.clone().append(role).append(device);
        let key = Key::new(device.clone().append("KEY").append("1"));
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap();
        pib.store_secret(&person.enc.name, &person.enc.seed)
            .unwrap();
        let keyring = Arc::new(Keyring::new());
        let first = Data::decode(person.contexts[0].clone()).unwrap();
        let genesis = Genesis::open_stored(&first).await.unwrap();
        let (ctx, _) = ndn_cert::open_signed_context(&first).unwrap();
        keyring.adopt_genesis(&genesis, Arc::new(ctx)).unwrap();
        let agent = TestAgent {
            me: Me {
                person: person.ns.clone(),
                device,
                key: key.name.clone(),
                public: key.raw(),
            },
            engine: self.engine.clone(),
            held: HeldPersonKeys::new(
                Arc::new(EncKeys::open(Arc::new(pib))),
                keyring,
                person.ns.clone(),
                key.name.clone(),
            ),
            chain: Mutex::new(vec![key.certified(&person.root).await]),
            contexts: watch::Sender::new(self.contexts(knows)),
            events: Mutex::default(),
            marks: Mutex::default(),
            carried: Mutex::default(),
            no_carry: Mutex::default(),
            faces: Mutex::default(),
            key,
            _dir: dir,
        };
        Kept {
            person: person.ns.clone(),
            disk: Arc::default(),
            agent: Arc::new(agent),
        }
    }

    pub(crate) async fn device(&self, who: &str, at: &str, knows: &[&str]) -> Dev {
        let kept = self.kept(who, at, knows).await;
        let dev = kept.open().await.unwrap();
        // As an enrolled device has it.
        let store = dev.service.parts().objects.store();
        store.insert(self.people[who].enc_cert.clone()).unwrap();
        dev
    }
}

fn svs() -> SvsConfig {
    SvsConfig {
        sync_interval: Duration::from_secs(5),
        jitter_ms: 500,
        suppression_period: Duration::from_millis(100),
        ..SvsConfig::default()
    }
}

impl Kept {
    pub(crate) fn agent(&self) -> &Arc<TestAgent> {
        &self.agent
    }

    pub(crate) fn device(&self) -> Name {
        self.agent.me.device.clone()
    }

    pub(crate) async fn open_as(&self, life: &Arc<Life>) -> Result<Dev, Refused> {
        let ds: Arc<dyn DataStore> = self.disk.mount(life, false);
        let agent = Arc::clone(&self.agent) as Arc<dyn Agent>;
        let timing = Timing { clock, svs: svs() };
        Ok(Dev {
            service: Service::over(ds, agent, timing).await?,
            kept: self.clone(),
            life: Arc::clone(life),
        })
    }

    pub(crate) async fn open(&self) -> Result<Dev, Refused> {
        self.open_as(&Arc::default()).await
    }

    /// The same device with its disk as it is now, on a disk of its own.
    pub(crate) fn backup(&self) -> Arc<Disk> {
        let copy = Arc::<Disk>::default();
        let to = copy.mount(&Arc::default(), false);
        for (name, wire) in self.disk.under(&Name::root()) {
            to.insert(name, wire);
        }
        to.sync().unwrap();
        copy
    }

    pub(crate) fn with_disk(&self, disk: Arc<Disk>) -> Kept {
        Kept {
            disk,
            ..self.clone()
        }
    }
}

pub(crate) fn oid(p: &PolicyId, path: &str) -> Oid {
    let below: Name = path.parse().unwrap();
    let at = p.pid.components()[1..].iter().chain(below.components());
    Oid {
        root: ObjectRoot(p.pid.components()[0].value[..].try_into().unwrap()),
        readable: at.cloned().collect(),
    }
}

impl Dev {
    pub(crate) fn device(&self) -> Name {
        self.kept.device()
    }

    /// A collection anybody reads and these persons write in.
    pub(crate) async fn create(&self, id: &str, writers: &[Name]) -> Result<PolicyId, Refused> {
        let me = self.service.parts();
        let oid = Oid {
            root: ObjectRoot::derived(&self.kept.person, id.as_bytes()),
            readable: Vec::new(),
        };
        let ledger = me.objects.ledger();
        let pid = oid.pid();
        let claim = ledger.claim(me.objects.key_digest(), &pid, [1; 16]).await?;
        let mut writers = writers.to_vec();
        writers.sort();
        let body = PolicyBody {
            scope: vec![Name::root()],
            writers,
            ..PolicyBody::default()
        };
        let p = me.policy.create(&claim, oid, body).await?;
        me.objects.store().barrier().await?;
        self.service.follow(&p, &[], &self.device()).await?;
        Ok(p)
    }

    pub(crate) async fn put(
        &self,
        p: &PolicyId,
        path: &str,
        parents: &[VersionName],
        value: &str,
    ) -> Result<VersionName, Refused> {
        let me = self.service.parts();
        let heads = me.policy.policy_heads(p).await?;
        let head = heads
            .first()
            .cloned()
            .ok_or_else(|| no(9, "no policy in force"))?;
        let ledger = me.objects.ledger();
        let pid = head.pid();
        let claim = ledger.claim(me.objects.key_digest(), &pid, [1; 16]);
        let draft = Draft {
            oid: Some(oid(p, path)),
            kind: KIND_DATA_MIN,
            parents: parents.to_vec(),
            claim: claim.await?,
            policy: Some(head),
            value: Value::Plain(Bytes::copy_from_slice(value.as_bytes())),
            path: None,
        };
        let v = me.objects.put(draft).await?;
        me.objects.store().barrier().await?;
        Ok(v)
    }

    /// What stands at `path`, by who wrote it.
    pub(crate) async fn stands(&self, p: &PolicyId, path: &str) -> Vec<(Name, String)> {
        use ndn_channel::Core as _;
        let core = self.service.core();
        let at = oid(p, path).pid();
        let Ok(Some(found)) = core.objects(p, Some(std::slice::from_ref(&at))).await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for o in &found.objects {
            for v in &o.stands.heads {
                if let Ok(value) = core.value(p, v, false).await {
                    let text = String::from_utf8_lossy(&value).into_owned();
                    out.push((o.stands.by.clone(), text));
                }
            }
        }
        out
    }

    /// The process is killed: nothing it does later reaches the disk.
    pub(crate) async fn killed(self) -> Kept {
        self.life.die_after(0);
        let _ = self.service.close().await;
        self.kept.clone()
    }
}

/// Wait until `done`, for at most `secs`.
#[track_caller]
pub(crate) fn until(secs: u64, done: impl AsyncFnMut() -> bool) -> impl Future<Output = ()> {
    until_at(std::panic::Location::caller(), secs, done)
}

async fn until_at(
    at: &'static std::panic::Location<'static>,
    secs: u64,
    mut done: impl AsyncFnMut() -> bool,
) {
    for _ in 0..secs * 10 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("not within {secs} s: {at}");
}
