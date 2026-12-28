//! Devices of several persons on one small network, in virtual time. The hub takes each device's
//! asks and Sync Interests, keeps a list of them, and answers from what the other devices hold:
//! a device's own prefixes through [`Notices::answer`], a person's names from the stores of
//! their devices, and first of all from what a test put in the caches on the way.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use ndn_app::{AppError, Connection, InProcConnection, Node, RouteEvents, RouteUp};
use ndn_face_local::InProcFace;
use ndn_object::{
    Draft, KIND_DATA_MIN, LocalLedger, Net, ObjectRoot, Objects, Oid, Store, Value, VersionName,
    key_digest,
};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, NameComponent, SignatureType};
use ndn_policy::{
    ContextRevocations, MarkRevocations, Policy, PolicyBody, PolicyId, ValidatorTrust,
};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, KeyRole, Keyring, MemorySuspectStore, RevocationCut,
    SchemaRule, SignedTrustContext, SuspectMarks, SuspectStore, TrustSchema, Validator,
    encode_cert_data,
};
use ndn_signer::{BoxFuture, Claim, PacketSigner, StreamLedger};
use ndn_sync::{DataStore, StateEntry, StoreOp, SvsConfig, WireDialect};
use ndn_transport::{FaceId, Transport};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc};
use tokio::time::{Instant, sleep};

use crate::wire::Notice;
use crate::{Config, Contexts, Notices, group_of};

pub(crate) fn n(s: &str) -> Name {
    s.parse().unwrap()
}

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(1_000) };
}

fn clock() -> u64 {
    NOW.with(Cell::get)
}

/// The policies' clock (ms). The validator's own is the real one, far past it.
pub(crate) fn set_clock(ms: u64) {
    NOW.with(|c| c.set(ms));
}

/// A key: its Name and Ed25519 seed.
#[derive(Clone)]
pub(crate) struct Key {
    pub name: Name,
    pub seed: u8,
}

pub(crate) struct TestSigner {
    key: Name,
    sk: SigningKey,
}

impl TestSigner {
    fn sign_now(&self, b: DataBuilder) -> Bytes {
        b.sign_sync(SignatureType::SignatureEd25519, Some(&self.key), |r| {
            Bytes::copy_from_slice(&self.sk.sign(r).to_bytes())
        })
    }
}

impl PacketSigner for TestSigner {
    fn key(&self) -> &Name {
        &self.key
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        let w = self.sign_now(data);
        Box::pin(async move { Ok(w) })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        let w: Vec<Bytes> = data.into_iter().map(|d| self.sign_now(d)).collect();
        Box::pin(async move { Ok(w) })
    }
    fn sign_interest<'a>(&'a self, _: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        let e = Refused {
            reason: Reason::new(NextStep::FixLocal, 1),
            why: "the test signer signs no Interest".into(),
            retry_after_ms: None,
        };
        Box::pin(async move { Err(e) })
    }
}

impl Key {
    pub(crate) fn new(name: &str, seed: u8) -> Key {
        Key {
            name: n(name),
            seed,
        }
    }

    pub(crate) fn signer(&self) -> TestSigner {
        TestSigner {
            key: self.name.clone(),
            sk: SigningKey::from_bytes(&[self.seed; 32]),
        }
    }

    pub(crate) fn raw(&self) -> [u8; 32] {
        self.signer().sk.verifying_key().to_bytes()
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        key_digest(&self.raw())
    }

    /// What stands before the role.
    pub(crate) fn person(&self) -> Name {
        let c = self.name.components();
        let role =
            |c: &NameComponent| matches!(&c.value[..], b"admin" | b"member" | b"guest" | b"KEY");
        let at = c.iter().position(role).unwrap();
        Name::from_components(c[..at].iter().cloned())
    }

    /// `/<p>/<role>/<d>`.
    pub(crate) fn device(&self) -> Name {
        let c = self.name.components();
        Name::from_components(c[..self.person().len() + 2].iter().cloned())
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
            sig_type: SignatureType::SignatureEd25519,
        }
    }

    /// Version `v` of its certificate, by `issuer`, valid from the epoch until `until` (ms).
    pub(crate) async fn certified(&self, issuer: &Key, v: u64, until: u64) -> Certificate {
        let by = Ed25519Signer::from_seed(&[issuer.seed; 32], issuer.name.clone());
        let name = self.name.clone().append("NA").append_version(v);
        let until = until.saturating_mul(1_000_000);
        let wire = encode_cert_data(&name, &self.raw(), &by, 0, until).await;
        Certificate::decode(&Data::decode(wire.unwrap()).unwrap()).unwrap()
    }

    /// A notice of this key's device, signed by hand.
    pub(crate) fn notice(&self, n: &Notice) -> Bytes {
        self.signer()
            .sign_now(DataBuilder::new(n.name(), &n.content()))
    }

    /// `content` at `name`, signed.
    pub(crate) fn data(&self, name: Name, content: &[u8]) -> Bytes {
        self.signer().sign_now(DataBuilder::new(name, content))
    }

    /// The same in other octets: it says how long it is fresh.
    pub(crate) fn fresh_data(&self, name: Name, content: &[u8]) -> Bytes {
        let b = DataBuilder::new(name, content).freshness(Duration::from_secs(1));
        self.signer().sign_now(b)
    }
}

/// The persons: `/o` owns the collections; its laptop is its root device. One is named under
/// another, who is no kin.
pub(crate) struct People {
    roots: BTreeMap<String, Key>,
    pub laptop: Key,
    pub phone: Key,
    pub bob: Key,
    pub bob2: Key,
    pub guest: Key,
    pub carol: Key,
    pub mallory: Key,
    pub under_carol: Key,
}

pub(crate) fn people() -> People {
    let roots = ["o", "bob", "carol", "mallory", "carol/k"];
    People {
        roots: (roots.iter().zip(1u8..))
            .map(|(p, s)| (p.to_string(), Key::new(&format!("/{p}/KEY/0"), s)))
            .collect(),
        laptop: Key::new("/o/admin/laptop/KEY/1", 11),
        phone: Key::new("/o/admin/phone/KEY/2", 12),
        bob: Key::new("/bob/member/phone/KEY/1", 21),
        bob2: Key::new("/bob/member/laptop/KEY/2", 22),
        guest: Key::new("/bob/guest/g/KEY/9", 29),
        carol: Key::new("/carol/member/d/KEY/1", 31),
        mallory: Key::new("/mallory/member/d/KEY/1", 41),
        under_carol: Key::new("/carol/k/member/d/KEY/1", 51),
    }
}

impl People {
    pub(crate) fn root(&self, p: &str) -> &Key {
        &self.roots[p]
    }

    pub(crate) fn root_of(&self, k: &Key) -> &Key {
        self.root(&k.person().to_string()[1..])
    }

    fn devices(&self) -> [&Key; 8] {
        [
            &self.laptop,
            &self.phone,
            &self.bob,
            &self.bob2,
            &self.guest,
            &self.carol,
            &self.mallory,
            &self.under_carol,
        ]
    }

    /// Version `version` of `p`'s context: `/<p>/{admin,member}/<d>` keys write anything of the
    /// person's, and `o`'s laptop is its root device.
    pub(crate) fn context(&self, p: &str, version: u64) -> SignedTrustContext {
        let root = self.root(p);
        let ctx = SignedTrustContext::hierarchical(root.person())
            .with_version(version)
            .schema_authoritative()
            .with_key_role(
                KeyRole::ROOT_DEVICE,
                if p == "o" { &self.laptop } else { root }.name.clone(),
            );
        assert!(ctx.add_anchor(root.anchor()));
        let mut s = TrustSchema::new();
        let of = if p.contains('/') { "/<u>/<p>" } else { "/<p>" };
        s.add_rule(SchemaRule::parse(&format!("{of}/<**r> => {of}/KEY/<k>")).unwrap());
        for role in ["admin", "member"] {
            let rule = format!("{of}/<**r> => {of}/{role}/<d>/KEY/<k>");
            s.add_rule(SchemaRule::parse(&rule).unwrap());
        }
        ctx.set_schema(s);
        ctx
    }

    /// The same, revoking `key` with a cut that re-admits `exact` (full names).
    pub(crate) fn revoking(
        &self,
        p: &str,
        version: u64,
        key: &Key,
        exact: &[Name],
    ) -> SignedTrustContext {
        let mut cut = RevocationCut::new(key.name.clone());
        cut.set_key_digest(ndn_security::public_key_digest(&key.raw()));
        for e in exact {
            cut.readmit(e.clone()).unwrap();
        }
        self.context(p, version)
            .with_revocation(key.name.clone())
            .with_revocation_cut(cut)
    }
}

/// A disk: what was written, and what of it a power cut leaves.
#[derive(Default)]
pub(crate) struct Disk {
    st: Mutex<DiskState>,
    pub writes: AtomicU64,
}

#[derive(Default)]
struct DiskState {
    now: BTreeMap<Name, Bytes>,
    /// Since the last sync: what stood at each name written.
    undo: BTreeMap<Name, Option<Bytes>>,
    fail_sync: bool,
    /// Writes that name something under these are lost.
    swallow: Vec<Name>,
    /// The process that may write.
    run: u64,
}

impl Disk {
    pub(crate) fn fail_sync(&self, on: bool) {
        self.st.lock().fail_sync = on;
    }

    /// From now on what is written under `prefix` is lost without a word.
    pub(crate) fn swallow(&self, prefix: &Name) {
        self.st.lock().swallow.push(prefix.clone());
    }

    /// Everything written since the last sync is gone.
    pub(crate) fn cut_power(&self) {
        let mut st = self.st.lock();
        for (n, was) in std::mem::take(&mut st.undo) {
            match was {
                Some(v) => st.now.insert(n, v),
                None => st.now.remove(&n),
            };
        }
    }

    /// What stands under `prefix`.
    pub(crate) fn under(&self, prefix: &Name) -> Vec<(Name, Bytes)> {
        let st = self.st.lock();
        (st.now.range(prefix.clone()..))
            .take_while(|(n, _)| n.has_prefix(prefix))
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect()
    }

    pub(crate) fn put(&self, name: Name, v: Bytes) {
        self.st.lock().now.insert(name, v);
    }

    /// A copy of the disk now.
    pub(crate) fn image(&self) -> Arc<Disk> {
        let d = Disk::default();
        d.st.lock().now = self.st.lock().now.clone();
        Arc::new(d)
    }

    /// The disk as a new process sees it: writes of earlier ones no longer reach it.
    fn mount(self: &Arc<Disk>, life: &Life) -> Arc<Mounted> {
        let mut st = self.st.lock();
        st.run += 1;
        Arc::new(Mounted {
            disk: Arc::clone(self),
            life: Arc::clone(life),
            run: st.run,
        })
    }
}

/// How many more writes, to whichever of its disks, a process makes before it dies.
type Life = Arc<Mutex<Option<u64>>>;

struct Mounted {
    disk: Arc<Disk>,
    life: Life,
    run: u64,
}

impl Mounted {
    /// One write, whole or not at all, as a real store's batch is.
    fn write(&self, ops: Vec<StoreOp>) {
        let mut st = self.disk.st.lock();
        let mut left = self.life.lock();
        if st.run != self.run || *left == Some(0) {
            return;
        }
        if let Some(l) = &mut *left {
            *l -= 1;
        }
        let lost = |op: &StoreOp| match op {
            StoreOp::Insert(n, _) => st.swallow.iter().any(|s| n.has_prefix(s)),
            StoreOp::Remove(_) => false,
        };
        if ops.iter().any(lost) {
            return;
        }
        self.disk.writes.fetch_add(1, Ordering::SeqCst);
        for op in ops {
            let (name, was) = match op {
                StoreOp::Insert(n, v) => (n.clone(), st.now.insert(n, v)),
                StoreOp::Remove(n) => (n.clone(), st.now.remove(&n)),
            };
            st.undo.entry(name).or_insert(was);
        }
    }
}

impl DataStore for Mounted {
    fn insert(&self, name: Name, wire: Bytes) {
        self.write(vec![StoreOp::Insert(name, wire)]);
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.write(ops);
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        self.disk.st.lock().now.get(name).cloned()
    }
    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        let mut v = self.disk.under(prefix);
        if limit > 0 {
            v.truncate(limit);
        }
        v
    }
    fn remove(&self, name: &Name) {
        self.write(vec![StoreOp::Remove(name.clone())]);
    }
    fn sync(&self) -> std::io::Result<()> {
        let mut st = self.disk.st.lock();
        if st.fail_sync {
            return Err(std::io::Error::other("the disk is gone"));
        }
        if st.run == self.run && *self.life.lock() != Some(0) {
            st.undo.clear();
        }
        Ok(())
    }
    fn sync_is_immediate(&self) -> bool {
        true
    }
}

/// What a device asked: by its own name, or as someone's held copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    pub by: Name,
    /// The holder, of a held copy.
    pub of: Option<Name>,
    pub name: Name,
    pub at: Duration,
    pub answered: bool,
}

struct Port {
    device: Name,
    person: Name,
    store: Store,
    notices: Weak<Notices>,
    sync: mpsc::Sender<Bytes>,
    routes: broadcast::Sender<RouteUp>,
    groups: BTreeSet<Name>,
    online: bool,
}

#[derive(Default)]
struct HubState {
    ports: BTreeMap<Name, Port>,
    asks: Vec<Asked>,
    /// Sync Interests sent: by whom, and when.
    vectors: Vec<(Name, Duration, Bytes)>,
    /// What answers an exact name before anyone is reached.
    caches: HashMap<Name, Bytes>,
    /// What a holder answers beside what its device does, by (holder, name).
    lies: HashMap<(Name, Name), Bytes>,
    /// Names nobody answers.
    lost: Vec<Name>,
    open: BTreeMap<Name, usize>,
    /// The most asks of one device waiting at once.
    pub most: usize,
}

pub(crate) struct Hub {
    st: Mutex<HubState>,
    start: Instant,
}

/// The holder and the name of a held copy's ask.
fn held(name: &Name) -> Option<(Name, Name)> {
    let c = name.components();
    let at = c
        .iter()
        .position(|c| c.typ == 32 && c.value.as_ref() == b"held")?;
    let holder = Name::from_components(c[..at].iter().cloned());
    let wanted = Name::decode_from_tlv(c.last()?.value.clone()).ok()?;
    Some((holder, wanted))
}

/// The Name that asks `holder` for its copy of `wanted`.
pub(crate) fn copy_ask(holder: &Name, wanted: &Name) -> Name {
    holder
        .clone()
        .append_component(NameComponent::keyword(Bytes::from_static(b"held")))
        .append([7u8; 8])
        .append_component(NameComponent::generic(wanted.encode_to_tlv()))
}

impl Hub {
    pub(crate) fn new() -> Arc<Hub> {
        Arc::new(Hub {
            st: Mutex::default(),
            start: Instant::now(),
        })
    }

    pub(crate) fn asks(&self, by: &Name) -> Vec<Asked> {
        let st = self.st.lock();
        st.asks.iter().filter(|a| a.by == *by).cloned().collect()
    }

    /// Forget what was asked and sent so far.
    pub(crate) fn clear(&self) {
        let mut st = self.st.lock();
        st.asks.clear();
        st.vectors.clear();
        st.most = 0;
    }

    pub(crate) fn most_at_once(&self) -> usize {
        self.st.lock().most
    }

    pub(crate) fn vectors(&self, by: &Name) -> Vec<Vec<StateEntry>> {
        let st = self.st.lock();
        st.vectors
            .iter()
            .filter(|(d, _, _)| d == by)
            .map(|(_, _, w)| entries(w))
            .collect()
    }

    pub(crate) fn longest_vector(&self) -> usize {
        let st = self.st.lock();
        st.vectors
            .iter()
            .map(|(_, _, w)| w.len())
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn cache(&self, name: &Name, wire: Bytes) {
        self.st.lock().caches.insert(name.clone(), wire);
    }

    pub(crate) fn lie(&self, holder: &Name, name: &Name, wire: Bytes) {
        let at = (holder.clone(), name.clone());
        self.st.lock().lies.insert(at, wire);
    }

    pub(crate) fn lose(&self, prefix: &Name) {
        self.st.lock().lost.push(prefix.clone());
    }

    /// What is lost under `prefix` answers again.
    pub(crate) fn find(&self, prefix: &Name) {
        self.st.lock().lost.retain(|p| p != prefix);
    }

    /// A route toward `prefix` comes up at `device`'s forwarder.
    pub(crate) fn route_up(&self, device: &Name, prefix: &Name) {
        let _ = self.st.lock().ports[device].routes.send(RouteUp {
            prefix: prefix.clone(),
            face: FaceId(9),
        });
    }

    pub(crate) fn online(&self, device: &Name, on: bool) {
        self.st.lock().ports.get_mut(device).unwrap().online = on;
    }

    /// A Sync Interest from anywhere reaches everyone: `entries` in `p`'s group.
    pub(crate) fn shout(&self, p: &PolicyId, entries: &[(Name, u64)]) {
        let all: Vec<StateEntry> = (entries.iter())
            .map(|(name, seq)| StateEntry {
                name: name.clone(),
                boot: 0,
                seq: *seq,
            })
            .collect();
        let name = group_of(p).append_version(WireDialect::V2.sync_version());
        let wire = InterestBuilder::new(name)
            .app_parameters(WireDialect::V2.encode_state_vector(&all))
            .build();
        self.spread(None, wire);
    }

    fn spread(&self, from: Option<&Name>, wire: Bytes) {
        let i = Interest::decode(wire.clone()).unwrap();
        let st = self.st.lock();
        for (d, p) in &st.ports {
            if Some(d) != from && p.online && p.groups.iter().any(|g| i.name.has_prefix(g)) {
                let _ = p.sync.try_send(wire.clone());
            }
        }
    }

    /// What the network answers `by`'s Interest `i` with.
    fn answer(&self, by: &Name, i: &Interest) -> Option<Bytes> {
        let name = &*i.name;
        let (notices, store) = {
            let st = self.st.lock();
            if st.ports.get(by).is_none_or(|p| !p.online)
                || st.lost.iter().any(|l| name.has_prefix(l))
            {
                return None;
            }
            if let Some((holder, wanted)) = held(name)
                && let Some(w) = st.lies.get(&(holder, wanted))
            {
                return Some(DataBuilder::new(name.clone(), w).sign_digest_sha256());
            }
            if let Some(w) = st.caches.get(name) {
                return Some(w.clone());
            }
            let own = (st.ports.values()).find(|p| p.online && name.has_prefix(&p.device));
            let word = |c: &NameComponent| c.typ == 32 && matches!(&c.value[..], b"ntc" | b"held");
            match own {
                Some(p)
                    if name.components()[p.device.len()..]
                        .first()
                        .is_some_and(word) =>
                {
                    (p.notices.upgrade(), None)
                }
                _ => {
                    let of = |p: &&Port| p.online && p.device != *by && name.has_prefix(&p.person);
                    let holds = |p: &Port| p.store.fetch(name).ok().flatten();
                    (None, st.ports.values().filter(of).find_map(holds))
                }
            }
        };
        store.or_else(|| notices?.answer(i))
    }
}

pub(crate) fn entries(wire: &Bytes) -> Vec<StateEntry> {
    let i = Interest::decode(wire.clone()).unwrap();
    let params = i.app_parameters().unwrap();
    WireDialect::V2.decode_state_vector(params).unwrap()
}

/// A device's connection for the groups.
struct SyncFace {
    hub: Arc<Hub>,
    device: Name,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
}

#[async_trait]
impl Connection for SyncFace {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        {
            let mut st = self.hub.st.lock();
            if st.ports.get(&self.device).is_none_or(|p| !p.online) {
                return Ok(());
            }
            let at = self.hub.start.elapsed();
            st.vectors.push((self.device.clone(), at, wire.clone()));
        }
        self.hub.spread(Some(&self.device), wire);
        Ok(())
    }

    async fn recv(&self) -> Option<Bytes> {
        self.rx.lock().await.recv().await
    }

    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        let mut st = self.hub.st.lock();
        let p = st.ports.get_mut(&self.device).unwrap();
        p.groups.insert(prefix.clone());
        Ok(())
    }

    fn routes(&self) -> Option<RouteEvents> {
        let rx = self.hub.st.lock().ports[&self.device].routes.subscribe();
        Some(RouteEvents::new(rx, |_| true))
    }
}

/// The packet that carries `person`'s trust context.
pub(crate) fn context_packet(person: &Name) -> Bytes {
    let of = NameComponent::keyword(Bytes::from_static(b"trust-context"));
    let name = person.clone().append_component(of).append_version(1);
    DataBuilder::new(name, b"context").sign_digest_sha256()
}

/// The host's part with contexts: what it was asked for, and what it gives.
#[derive(Default)]
pub(crate) struct Host {
    pub wants: Mutex<Vec<(Name, Vec<Name>)>>,
}

impl Contexts for Host {
    fn want(&self, name: &Name, sources: Vec<Name>) {
        self.wants.lock().push((name.clone(), sources));
    }
    fn held(&self, person: &Name) -> Vec<Bytes> {
        vec![context_packet(person)]
    }
}

/// The one person's collection every test shares, and who is in it.
pub(crate) struct World {
    pub hub: Arc<Hub>,
    pub pp: People,
    pub certs: Vec<Certificate>,
}

/// What a device starts with.
#[derive(Clone, Default)]
pub(crate) struct Opts {
    /// The keys whose certificates it lacks.
    pub without: Vec<Name>,
    /// The persons whose context it doesn't hold.
    pub strangers: Vec<&'static str>,
    pub hold: bool,
}

pub(crate) struct Dev {
    pub key: Key,
    pub hub: Arc<Hub>,
    /// The versions and the notices; the policy's records; the notices'.
    pub disks: [Arc<Disk>; 3],
    pub keyring: Arc<Keyring>,
    pub certs: Arc<CertCache>,
    pub validator: Arc<Validator>,
    pub objects: Arc<Objects>,
    pub policy: Arc<Policy>,
    pub notices: Arc<Notices>,
    pub host: Arc<Host>,
    life: Life,
    run: u8,
}

fn timing() -> SvsConfig {
    SvsConfig {
        sync_interval: Duration::from_secs(5),
        jitter_ms: 500,
        suppression_period: Duration::from_millis(100),
        ..SvsConfig::default()
    }
}

/// The lifetime of an ask.
pub(crate) const ASK: Duration = Duration::from_secs(4);

impl World {
    pub(crate) async fn new() -> World {
        set_clock(1_000);
        let pp = people();
        let mut certs = Vec::new();
        for d in pp.devices() {
            certs.push(d.certified(pp.root_of(d), 1, u64::MAX / 1_000_000).await);
        }
        World {
            hub: Hub::new(),
            pp,
            certs,
        }
    }

    pub(crate) async fn device(&self, key: &Key) -> Dev {
        self.device_with(key, Opts::default()).await
    }

    pub(crate) async fn device_with(&self, key: &Key, o: Opts) -> Dev {
        let keyring = Arc::new(Keyring::new());
        for p in self.pp.roots.keys() {
            if !o.strangers.contains(&&**p) {
                keyring.adopt(Arc::new(self.pp.context(p, 1))).unwrap();
            }
        }
        let certs = Arc::new(CertCache::new());
        for c in &self.certs {
            if !o.without.contains(&c.key_name()) {
                certs.insert(c.clone());
            }
        }
        let disks = [Arc::default(), Arc::default(), Arc::default()];
        Dev::open(&self.hub, key, disks, keyring, certs, o.hold, 1)
            .await
            .unwrap()
    }
}

impl Dev {
    pub(crate) async fn open(
        hub: &Arc<Hub>,
        key: &Key,
        disks: [Arc<Disk>; 3],
        keyring: Arc<Keyring>,
        certs: Arc<CertCache>,
        hold: bool,
        run: u8,
    ) -> Result<Dev, Refused> {
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&keyring),
            Arc::clone(&certs),
            None,
            5,
        ));
        let life = Life::default();
        let persons = ["/o", "/bob", "/carol", "/mallory", "/carol/k"].map(n);
        let marks = SuspectMarks::open(
            Arc::new(MemorySuspectStore::new()) as Arc<dyn SuspectStore>,
            persons.to_vec(),
            clock,
        )
        .unwrap();
        validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        let store = Store::open(disks[0].mount(&life) as Arc<dyn DataStore>)?;
        let signer: Arc<dyn PacketSigner> = Arc::new(key.signer());
        let ledger = Arc::new(LocalLedger::open(store.clone(), &[key.raw()])?);
        let objects = Arc::new(Objects::open_unreplayed(
            ledger,
            key.person(),
            Arc::clone(&signer),
            key.raw(),
        )?);
        let trust = ValidatorTrust::new(Arc::clone(&validator), key.name.clone(), clock);
        let policy = Policy::open(
            Arc::clone(&objects),
            disks[1].mount(&life) as Arc<dyn DataStore>,
            Arc::new(trust),
            vec![
                Arc::new(MarkRevocations::new(
                    marks,
                    Arc::clone(&keyring),
                    Arc::clone(&objects),
                )),
                Arc::new(ContextRevocations::new(Arc::clone(&keyring))),
            ],
        )
        .await?;
        let policy = Arc::new(policy);
        let device = key.device();
        let (face, handle) = InProcFace::new(FaceId(7), 1_024);
        let node = Node::from_connection(Arc::new(InProcConnection::new(handle)));
        let (sync_tx, sync_rx) = mpsc::channel(4_096);
        hub.st.lock().ports.insert(
            device.clone(),
            Port {
                device: device.clone(),
                person: key.person(),
                store,
                notices: Weak::new(),
                sync: sync_tx,
                routes: broadcast::channel(8).0,
                groups: BTreeSet::new(),
                online: true,
            },
        );
        tokio::spawn(carry(Arc::clone(hub), device.clone(), Arc::new(face)));
        let sync = Arc::new(SyncFace {
            hub: Arc::clone(hub),
            device: device.clone(),
            rx: tokio::sync::Mutex::new(sync_rx),
        });
        let host = Arc::new(Host::default());
        let notices = Notices::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            signer,
            Arc::clone(&validator),
            Net::new(node, ASK),
            sync,
            disks[2].mount(&life) as Arc<dyn DataStore>,
            Arc::clone(&host) as Arc<dyn Contexts>,
            device.clone(),
            Config {
                svs: timing(),
                hold,
            },
        )
        .await?;
        hub.st.lock().ports.get_mut(&device).unwrap().notices = Arc::downgrade(&notices);
        Ok(Dev {
            key: key.clone(),
            hub: Arc::clone(hub),
            disks,
            keyring,
            certs,
            validator,
            objects,
            policy,
            notices,
            host,
            life,
            run,
        })
    }

    /// The process dies after `n` more writes.
    pub(crate) fn die_after(&self, n: u64) {
        *self.life.lock() = Some(n);
    }

    pub(crate) fn died(&self) -> bool {
        *self.life.lock() == Some(0)
    }

    pub(crate) fn device(&self) -> Name {
        self.key.device()
    }

    /// The process is killed, and started again on `disks` or its own.
    pub(crate) async fn restart(self, disks: Option<[Arc<Disk>; 3]>, hold: bool) -> Dev {
        let disks = disks.unwrap_or_else(|| self.disks.clone());
        Dev::open(
            &self.hub,
            &self.key,
            disks,
            Arc::clone(&self.keyring),
            Arc::clone(&self.certs),
            hold,
            self.run + 1,
        )
        .await
        .unwrap()
    }

    pub(crate) fn adopt(&self, ctx: SignedTrustContext) {
        let held = self.keyring.held(ctx.namespace()).unwrap();
        self.keyring
            .adopt_update_from(&held, Arc::new(ctx))
            .unwrap();
    }

    pub(crate) async fn claim(&self, pid: &Name) -> Claim {
        let ledger = self.objects.ledger();
        (ledger.claim(self.key.digest(), pid, [self.run; 16]).await).unwrap()
    }

    /// The policy `id` with `writers`, joined.
    pub(crate) async fn create(&self, id: &str, writers: &[&Key]) -> (PolicyId, VersionName) {
        let o = oid(&self.key.person(), id);
        let claim = self.claim(&o.pid()).await;
        let p = self.policy.create(&claim, o, body(writers)).await.unwrap();
        self.notices.join(&p).await.unwrap();
        let v = self.head(&p).await;
        (p, v)
    }

    pub(crate) async fn head(&self, p: &PolicyId) -> VersionName {
        self.policy.policy_heads(p).await.unwrap()[0].clone()
    }

    /// Change `p`, its owner's context just fetched.
    pub(crate) async fn change(&self, p: &PolicyId, b: PolicyBody) -> VersionName {
        self.fresh(p);
        self.policy.refresh().await.unwrap();
        let claim = self.claim(&p.pid).await;
        self.policy.change(&claim, p, b).await.unwrap()
    }

    pub(crate) fn fresh(&self, p: &PolicyId) {
        let began = self.policy.fetching();
        let held = self.keyring.held(&p.owner).unwrap().version();
        assert!(self.policy.refreshed(&p.owner, &began, held));
    }

    /// A version of this person's object `id` under `pv`.
    pub(crate) async fn put(&self, pv: &VersionName, id: &str, value: &[u8]) -> VersionName {
        let claim = self.claim(&pv.pid()).await;
        let draft = Draft {
            oid: Some(oid(&self.key.person(), id)),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(pv.clone()),
            claim,
            value: Value::Plain(Bytes::copy_from_slice(value)),
            path: None,
        };
        self.objects.put(draft).await.unwrap()
    }

    pub(crate) fn has(&self, v: &Name) -> bool {
        self.objects.store().fetch(v).unwrap().is_some()
    }

    pub(crate) async fn valid(&self, v: &VersionName) -> bool {
        self.policy.judge(v).await == ndn_policy::Verdict::Valid
    }

    /// The notices of `d` held, by number, every copy.
    pub(crate) fn log(&self, d: &Name, p: &PolicyId) -> Vec<Notice> {
        let store = self.objects.store();
        let mut out: Vec<Notice> = (store
            .held(&Notice::prefix_of(d, &crate::wire::gid_of(p)))
            .iter())
        .map(|full| Notice::decode(&store.fetch(full).unwrap().unwrap()).unwrap())
        .collect();
        out.sort_by_key(|x| x.seq);
        out
    }

    /// The packet of the notice `seq` of `d`.
    pub(crate) fn notice(&self, d: &Name, p: &PolicyId, seq: u64) -> Option<Bytes> {
        let at = Notice::name_of(d, &crate::wire::gid_of(p), seq);
        self.objects.store().fetch(&at).unwrap()
    }

    pub(crate) fn full(&self, v: &VersionName) -> Name {
        let d = self.objects.store().copies(v.name()).unwrap()[0];
        v.name().clone().append_implicit_digest(d)
    }

    /// What this device asked for so far.
    pub(crate) fn asked(&self) -> Vec<Asked> {
        self.hub.asks(&self.device())
    }

    /// How often it asked for `name`, by whatever source and with a digest or not.
    pub(crate) fn asked_for(&self, name: &Name) -> usize {
        self.asked()
            .iter()
            .filter(|a| a.name.has_prefix(name))
            .count()
    }
}

/// A device moved by hand: what it announces stands in the caches on the way.
pub(crate) struct Hand {
    pub key: Key,
    p: PolicyId,
    hub: Arc<Hub>,
    pub seq: u64,
    prev: Option<[u8; 32]>,
}

impl Hand {
    pub(crate) fn new(hub: &Arc<Hub>, key: &Key, p: &PolicyId) -> Hand {
        Hand {
            key: key.clone(),
            p: p.clone(),
            hub: Arc::clone(hub),
            seq: 0,
            prev: None,
        }
    }

    /// Goes on from the notice `wire`.
    pub(crate) fn after(mut self, seq: u64, wire: &Bytes) -> Hand {
        self.seq = seq;
        self.prev = Some(Sha256::digest(wire).into());
        self
    }

    /// The next notice, listing `names` (full), without a word to the group.
    pub(crate) fn write(&mut self, names: Vec<Name>) -> Bytes {
        self.seq += 1;
        let notice = Notice {
            device: self.key.device(),
            gid: crate::wire::gid_of(&self.p),
            seq: self.seq,
            prev: self.prev,
            names,
        };
        let wire = self.key.notice(&notice);
        let digest: [u8; 32] = Sha256::digest(&wire).into();
        self.prev = Some(digest);
        self.hub.cache(&notice.name(), wire.clone());
        let full = notice.name().append_implicit_digest(digest);
        self.hub.cache(&full, wire.clone());
        wire
    }

    pub(crate) fn tell(&self) {
        self.hub.shout(&self.p, &[(self.key.device(), self.seq)]);
    }

    pub(crate) fn say(&mut self, names: Vec<Name>) -> Bytes {
        let w = self.write(names);
        self.tell();
        w
    }
}

/// `wire`'s full name, answered from the caches on the way.
pub(crate) fn publish(hub: &Hub, wire: &Bytes) -> Name {
    let name = Data::decode(wire.clone()).unwrap().name;
    let full = (*name)
        .clone()
        .append_implicit_digest(Sha256::digest(wire).into());
    hub.cache(&full, wire.clone());
    full
}

/// `n` versions nobody has, under `pv`'s policy, by `key`'s person: their full names.
pub(crate) fn absent(key: &Key, n: std::ops::Range<u32>) -> Vec<Name> {
    n.map(|i| {
        let digest: [u8; 32] = Sha256::digest(i.to_be_bytes()).into();
        key.person()
            .append_component(NameComponent::keyword(Bytes::from_static(b"obj")))
            .append([5u8; 16])
            .append(format!("a{i}"))
            .append_component(NameComponent::new(162, Bytes::copy_from_slice(&digest)))
            .append_implicit_digest(digest)
    })
    .collect()
}

/// Carry one device's asks to the hub and back.
async fn carry(hub: Arc<Hub>, device: Name, face: Arc<InProcFace>) {
    while let Ok(wire) = face.recv_bytes().await {
        let (hub, device, face) = (Arc::clone(&hub), device.clone(), Arc::clone(&face));
        tokio::spawn(async move {
            let Ok(i) = Interest::decode(wire) else {
                return;
            };
            let (of, name) = match held(&i.name) {
                Some((h, w)) => (Some(h), w),
                None => (None, (*i.name).clone()),
            };
            let at = {
                let mut st = hub.st.lock();
                let at = hub.start.elapsed();
                st.asks.push(Asked {
                    by: device.clone(),
                    of,
                    name,
                    at,
                    answered: false,
                });
                let open = st.open.entry(device.clone()).or_default();
                *open += 1;
                let open = *open;
                st.most = st.most.max(open);
                st.asks.len() - 1
            };
            sleep(Duration::from_millis(10)).await;
            let reply = hub.answer(&device, &i);
            if let Some(a) = hub.st.lock().asks.get_mut(at) {
                a.answered = reply.is_some();
            }
            match reply {
                Some(w) => {
                    let _ = face.send_bytes(w).await;
                }
                // Over just before the asker gives up, so none is counted twice.
                None => sleep(ASK - Duration::from_millis(20)).await,
            }
            *hub.st.lock().open.get_mut(&device).unwrap() -= 1;
        });
    }
}

pub(crate) fn oid(creator: &Name, id: &str) -> Oid {
    Oid {
        root: ObjectRoot::derived(creator, id.as_bytes()),
        readable: vec![NameComponent::generic(Bytes::copy_from_slice(
            id.as_bytes(),
        ))],
    }
}

/// `writers` (persons), every oid in scope.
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

/// Wait until `cond`, at most `most` of virtual time; how long it took.
#[track_caller]
pub(crate) fn until<'a, F>(
    what: &'a str,
    most: Duration,
    mut cond: F,
) -> impl Future<Output = Duration> + 'a
where
    F: AsyncFnMut() -> bool + 'a,
{
    let at = std::panic::Location::caller();
    async move {
        let start = Instant::now();
        while !cond().await {
            assert!(start.elapsed() < most, "{at}: not within {most:?}: {what}");
            sleep(Duration::from_millis(20)).await;
        }
        start.elapsed()
    }
}

pub(crate) async fn secs(s: u64) {
    sleep(Duration::from_secs(s)).await;
}
