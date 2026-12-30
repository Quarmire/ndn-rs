//! Devices of several persons on one small network, in virtual time. A device begins knowing its
//! own person alone. The hub carries asks: an introduction to the device it names, over a link
//! or a relay; a version, a certificate or a held copy from whoever has it. What a device writes
//! goes to four disks, which a kill stops at any write.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ndn_access::{Access, HeldPersonKeys, LocalOpener, PersonKeys, Reader, ValidatorPersonKeys};
use ndn_app::{AppError, Connection, InProcConnection, Node};
use ndn_face_local::InProcFace;
use ndn_notice::{Contexts, Notices};
use ndn_object::{
    Draft, KIND_DATA_MIN, LocalLedger, Net, ObjectRoot, Objects, Oid, Store, Value, VersionName,
    key_digest,
};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_pair_code::{HintCandidate, HintKind, LinkHint};
use ndn_policy::{
    ContextRevocations, MarkRevocations, Policy, PolicyBody, PolicyId, ValidatorTrust,
};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::self_certifying::Genesis;
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_security::{
    CertCache, Ed25519Signer, EncKeys, FilePib, KeyStore, Keyring, MemorySuspectStore,
    SuspectMarks, SuspectStore, Validator, anchor_fingerprint,
};
use ndn_signer::{BoxFuture, Claim, LocalSigner, PacketSigner, StreamLedger};
use ndn_surface::{Departure, Grant};
use ndn_sync::SvsConfig;
use ndn_sync::test_kit::{Disk, Life};
use ndn_transport::{FaceId, Transport};
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep};

use super::people::{Key, Person, cert, open};
use crate::{Adoption, Anchor, Config, Host, Joins, Line, Parts, Stands, Stranger};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(0) };
}

/// The clock of codes and policies (ms). The validator's own is the real one.
pub(crate) fn clock() -> u64 {
    NOW.with(Cell::get)
}

pub(crate) fn set_clock(ms: u64) {
    NOW.with(|c| c.set(ms));
}

pub(crate) const START: u64 = 1_000_000;
pub(crate) const HOUR: u64 = 3_600_000;

/// What a device asked for, and when.
#[derive(Clone, Debug)]
pub(crate) struct Asked {
    pub(crate) by: Name,
    pub(crate) name: Name,
    pub(crate) at: Duration,
}

struct Port {
    person: Name,
    store: Store,
    notices: Weak<Notices>,
    face: Arc<InProcFace>,
    sync: mpsc::Sender<Bytes>,
    groups: BTreeSet<Name>,
    online: bool,
}

/// What becomes of an introduction's answer on the way.
type Bend = Box<dyn FnMut(&Name, Bytes) -> Option<Bytes> + Send>;

#[derive(Default)]
struct HubState {
    ports: BTreeMap<Name, Port>,
    asks: Vec<Asked>,
    /// Introductions under way: the ask's name, and who asked.
    introduced: Vec<(Name, Name)>,
    /// Who may ask whom for an introduction, by a link.
    links: BTreeSet<(Name, Name)>,
    bend: Option<Bend>,
    /// Names nobody answers.
    lost: Vec<Name>,
    /// The newest context of each person, for whoever may have it.
    contexts: BTreeMap<Name, Vec<Bytes>>,
    /// The certificates of their encryption keys, given with the context.
    keys: BTreeMap<Name, Bytes>,
    /// Persons whose context nobody gives.
    hidden: BTreeSet<Name>,
}

pub(crate) struct Hub {
    st: Mutex<HubState>,
    start: Instant,
}

fn is_kw(c: &NameComponent, word: &[u8]) -> bool {
    c.typ == 32 && c.value.as_ref() == word
}

impl Hub {
    pub(crate) fn asks(&self, by: &Name) -> Vec<Asked> {
        let st = self.st.lock();
        st.asks.iter().filter(|a| a.by == *by).cloned().collect()
    }

    /// The introductions `by` asked for.
    pub(crate) fn introductions(&self, by: &Name) -> Vec<Asked> {
        let mut of = self.asks(by);
        of.retain(|a| a.name.components().iter().any(|c| is_kw(c, b"intro")));
        of
    }

    pub(crate) fn online(&self, device: &Name, on: bool) {
        self.st.lock().ports.get_mut(device).unwrap().online = on;
    }

    pub(crate) fn lose(&self, prefix: &Name) {
        self.st.lock().lost.push(prefix.clone());
    }

    pub(crate) fn find_all(&self) {
        let mut st = self.st.lock();
        st.lost.clear();
        st.hidden.clear();
    }

    /// Nobody gives this person's context.
    pub(crate) fn hide(&self, person: &Name) {
        self.st.lock().hidden.insert(person.clone());
    }

    pub(crate) fn show(&self, person: &Name) {
        self.st.lock().hidden.remove(person);
    }

    pub(crate) fn bend(&self, how: impl FnMut(&Name, Bytes) -> Option<Bytes> + Send + 'static) {
        self.st.lock().bend = Some(Box::new(how));
    }

    pub(crate) fn publish(&self, p: &Person) {
        let mut st = self.st.lock();
        st.contexts.insert(p.ns.clone(), p.contexts.clone());
        for (_, _, wire) in &p.enc {
            st.keys.insert((*cert(wire).name).clone(), wire.clone());
        }
    }

    fn context(&self, person: &Name) -> Option<Vec<Bytes>> {
        let st = self.st.lock();
        let hidden = st.hidden.contains(person);
        (st.contexts.get(person).cloned()).filter(|_| !hidden)
    }

    /// What the network answers a plain ask of `by` with.
    fn answer(&self, by: &Name, i: &Interest) -> Option<Bytes> {
        let name = &*i.name;
        let st = self.st.lock();
        let wanted = (name.components().last())
            .filter(|_| name.components().iter().any(|c| is_kw(c, b"held")))
            .and_then(|c| Name::decode_from_tlv(c.value.clone()).ok());
        let lost = |x: &Name| st.lost.iter().any(|l| x.has_prefix(l));
        if st.ports.get(by).is_none_or(|p| !p.online)
            || lost(name)
            || wanted.is_some_and(|w| lost(&w))
        {
            return None;
        }
        let own = (st.ports.iter()).find(|(d, p)| p.online && name.has_prefix(d));
        if let Some((d, p)) = own
            && (name.components().get(d.len()))
                .is_some_and(|c| is_kw(c, b"ntc") || is_kw(c, b"held"))
        {
            let notices = p.notices.upgrade();
            drop(st);
            return notices?.answer(i);
        }
        let holds = |p: &Port| p.store.fetch(name).ok().flatten();
        (st.ports.iter())
            .filter(|(d, p)| p.online && *d != by && name.has_prefix(&p.person))
            .find_map(|(_, p)| holds(p))
    }

    /// Carry `wire`, which `by`'s app sent.
    async fn carry(self: &Arc<Self>, by: &Name, wire: Bytes) {
        let nack = is_lp_packet(&wire);
        let inner = match nack {
            true => LpPacket::decode(wire.clone()).unwrap().fragment.unwrap(),
            false => wire.clone(),
        };
        let name = match (nack, Interest::decode(inner.clone())) {
            (true, Ok(i)) => (*i.name).clone(),
            (false, Ok(i)) => return self.ask(by, i, wire).await,
            _ => (*Data::decode(inner).unwrap().name).clone(),
        };
        // An answer or a Nack to an introduction.
        let to = {
            let mut st = self.st.lock();
            let st = &mut *st;
            let online = st.ports.get(by).is_some_and(|p| p.online);
            let wire = match &mut st.bend {
                Some(f) if !nack => f(&name, wire),
                _ => Some(wire),
            };
            let mut to = Vec::new();
            st.introduced.retain(|(asked, who)| {
                if *asked == name && online {
                    to.extend(st.ports.get(who).map(|p| Arc::clone(&p.face)));
                }
                *asked != name
            });
            wire.map(|w| (w, to))
        };
        if let Some((wire, to)) = to {
            for face in to {
                let _ = face.send_bytes(wire.clone()).await;
            }
        }
    }

    async fn ask(self: &Arc<Self>, by: &Name, i: Interest, wire: Bytes) {
        let name = (*i.name).clone();
        let intro = name.components().iter().position(|c| is_kw(c, b"intro"));
        let device = intro.map(|at| Name::from_components(name.components()[..at].iter().cloned()));
        let to = {
            let mut st = self.st.lock();
            st.asks.push(Asked {
                by: by.clone(),
                name: name.clone(),
                at: self.start.elapsed(),
            });
            let up = st.ports.get(by).is_some_and(|p| p.online);
            let to = device.filter(|_| up).and_then(|d| {
                let hinted = i.forwarding_hint().is_some_and(|h| !h.is_empty());
                let linked = st.links.contains(&(by.clone(), d.clone()));
                let p = st
                    .ports
                    .get(&d)
                    .filter(|p| p.online && (linked || hinted))?;
                Some(Arc::clone(&p.face))
            });
            if to.is_some() {
                st.introduced.push((name, by.clone()));
            }
            to
        };
        if intro.is_some() {
            if let Some(face) = to {
                sleep(Duration::from_millis(5)).await;
                let _ = face.send_bytes(wire).await;
            }
            return;
        }
        sleep(Duration::from_millis(10)).await;
        if let Some(w) = self.answer(by, &i) {
            let face = {
                let st = self.st.lock();
                st.ports.get(by).map(|p| Arc::clone(&p.face))
            };
            if let Some(face) = face {
                let _ = face.send_bytes(w).await;
            }
        }
    }
}

struct SyncFace {
    hub: Arc<Hub>,
    device: Name,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
}

#[async_trait]
impl Connection for SyncFace {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        let i = Interest::decode(wire.clone()).unwrap();
        let st = self.hub.st.lock();
        if st.ports.get(&self.device).is_none_or(|p| !p.online) {
            return Ok(());
        }
        for (d, p) in &st.ports {
            if *d != self.device && p.online && p.groups.iter().any(|g| i.name.has_prefix(g)) {
                let _ = p.sync.try_send(wire.clone());
            }
        }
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
}

/// What a host was told and asked, and how it behaves. It outlives a restart of its device, as
/// what it took in does.
#[derive(Default)]
pub(crate) struct Told {
    pub(crate) adopted: Vec<Name>,
    /// The persons whose code was typed here while they were known.
    pub(crate) typed: Vec<Name>,
    pub(crate) grants: Vec<Grant>,
    pub(crate) revoked: Vec<([u8; 32], Name)>,
    pub(crate) departures: Vec<Departure>,
    pub(crate) carried: Vec<BTreeSet<Name>>,
    pub(crate) reached: Vec<(Name, Option<SocketAddr>)>,
    pub(crate) released: Vec<Name>,
    pub(crate) followed: Vec<(PolicyId, Vec<Name>)>,
    pub(crate) refreshed: usize,
    /// What `adopt` refuses with.
    pub(crate) refuses: Option<Refused>,
    /// `adopt` never answers.
    pub(crate) hangs: bool,
    /// `refresh` fails.
    pub(crate) no_refresh: bool,
    /// Why the next `reach`es fail, one each.
    pub(crate) unreachable: Vec<String>,
    /// The addresses given, and whether they are given at all.
    pub(crate) addresses: Option<Vec<SocketAddr>>,
    /// Another link key than the device's.
    pub(crate) link_key: Option<[u8; 32]>,
    /// Stop once before `adopt` answers, and at every signature.
    pub(crate) yields: bool,
    /// How many more signatures are made; the next then wait until this is cleared.
    pub(crate) signs: Option<u32>,
    /// `refresh` never answers.
    pub(crate) refresh_hangs: bool,
    /// The links are told nothing until this is cleared.
    pub(crate) links_wait: bool,
    /// What the person was asked about.
    pub(crate) questions: Vec<(Stranger, Line)>,
}

/// A signer that waits, as a real one does.
struct Yielding {
    inner: LocalSigner<Ed25519Signer>,
    told: Arc<Mutex<Told>>,
}

impl Yielding {
    async fn wait(&self) {
        let (yields, hangs) = {
            let mut t = self.told.lock();
            let hangs = t.signs == Some(0);
            t.signs = t.signs.map(|n| n.saturating_sub(1));
            (t.yields, hangs)
        };
        while hangs && self.told.lock().signs.is_some() {
            sleep(Duration::from_secs(1)).await;
        }
        if yields {
            tokio::task::yield_now().await;
        }
    }
}

impl PacketSigner for Yielding {
    fn key(&self) -> &Name {
        self.inner.key()
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            self.wait().await;
            self.inner.sign(data).await
        })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move {
            self.wait().await;
            self.inner.sign_many(data).await
        })
    }
    fn sign_interest<'a>(&'a self, i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.inner.sign_interest(i)
    }
}

pub(crate) struct TestHost {
    pub(crate) told: Arc<Mutex<Told>>,
    hub: Arc<Hub>,
    device: Name,
    key: [u8; 32],
    keyring: Arc<Keyring>,
    policy: Arc<Policy>,
    access: Arc<Access>,
    notices: Mutex<Weak<Notices>>,
    /// The person this host shows, and the lineage it gives.
    pub(crate) shows: Mutex<Option<Anchor>>,
}

/// The parts of a context's name that say whose it is.
fn person_of(context: &Name) -> Option<Name> {
    let at = (context.components().iter()).position(|c| is_kw(c, TRUST_CONTEXT_KEYWORD))?;
    Some(Name::from_components(
        context.components()[..at].iter().cloned(),
    ))
}

/// Take `contexts`, oldest first, into `keyring`.
pub(crate) async fn take_in(keyring: &Keyring, contexts: &[Bytes]) {
    let newest = Arc::new(open(contexts.last().unwrap()));
    match keyring.held(newest.namespace()) {
        Some(h) if h.version() >= newest.version() => {}
        Some(h) => keyring.adopt_update_from(&h, newest).unwrap(),
        None => {
            let first = Data::decode(contexts[0].clone()).unwrap();
            match Genesis::open_received(&first).await {
                Ok(g) => keyring.adopt_genesis(&g, newest).unwrap(),
                Err(_) => keyring.adopt(newest).unwrap(),
            }
        }
    }
}

/// What a real host does with a context that is wanted: it fetches it by name.
struct Fetching {
    hub: Arc<Hub>,
    keyring: Arc<Keyring>,
}

impl Contexts for Fetching {
    fn want(&self, name: &Name, _: Vec<Name>) {
        let Some(person) = person_of(name) else {
            return;
        };
        let (hub, keyring) = (Arc::downgrade(&self.hub), Arc::downgrade(&self.keyring));
        // Asked for until somebody gives it.
        tokio::spawn(async move {
            sleep(Duration::from_millis(20)).await;
            while let (Some(hub), Some(keyring)) = (hub.upgrade(), keyring.upgrade()) {
                if let Some(of) = hub.context(&person) {
                    return take_in(&keyring, &of).await;
                }
                drop((hub, keyring));
                sleep(Duration::from_secs(2)).await;
            }
        });
    }
    fn held(&self, _: &Name) -> Vec<Bytes> {
        Vec::new()
    }
}

fn unwilling(why: &str) -> Refused {
    Refused {
        reason: Reason::new(NextStep::RetryLater, 9),
        why: why.into(),
        retry_after_ms: None,
    }
}

impl Host for TestHost {
    fn anchor(&self) -> Option<Anchor> {
        self.shows.lock().clone()
    }

    fn adopt<'a>(&'a self, a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let (refuses, hangs, yields) = {
                let t = self.told.lock();
                (t.refuses.clone(), t.hangs, t.yields)
            };
            if hangs {
                std::future::pending::<()>().await;
            }
            if yields {
                tokio::task::yield_now().await;
            }
            if let Some(e) = refuses {
                return Err(e);
            }
            // Known at that version or a newer one, under that anchor: nothing to take in.
            let link = a.link();
            if a.typed() {
                self.told.lock().typed.push(link.namespace.clone());
            }
            let known = self.keyring.held(&link.namespace).is_some_and(|h| {
                Some(h.version()) >= link.min_version
                    && (h.anchors().iter())
                        .any(|x| anchor_fingerprint(x.value()) == link.expected_fingerprint)
            });
            if known {
                return Ok(());
            }
            let r = ndn_cert::adopt_introduced(&self.keyring, link, a.lineage(), |_| Ok(()));
            if let Err(e) = r.await {
                return Err(Refused {
                    reason: Reason::new(NextStep::AskOwner, 9),
                    why: e.to_string(),
                    retry_after_ms: None,
                });
            }
            self.told.lock().adopted.push(a.link().namespace.clone());
            Ok(())
        })
    }

    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let (fails, hangs) = {
                let mut t = self.told.lock();
                t.refreshed += 1;
                (t.no_refresh, t.refresh_hangs)
            };
            if hangs {
                std::future::pending::<()>().await;
            }
            sleep(Duration::from_millis(20)).await;
            let of = self.hub.context(person).filter(|_| !fails);
            let of = of.ok_or_else(|| unwilling("no fresh context"))?;
            let (policy, access) = (self.policy.fetching(), self.policy.fetching());
            take_in(&self.keyring, &of).await;
            {
                let st = self.hub.st.lock();
                let store = &st.ports[&self.device].store;
                for (_, w) in st.keys.iter().filter(|(k, _)| k.has_prefix(person)) {
                    store.insert(w.clone())?;
                }
            }
            self.policy.refresh().await?;
            let v = open(of.last().unwrap()).version();
            self.policy.refreshed(person, &policy, v);
            self.access.refreshed(person, &access, v);
            Ok(())
        })
    }

    fn line_of<'a>(&'a self, from: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>> {
        Box::pin(async move {
            sleep(Duration::from_millis(20)).await;
            if self.hub.st.lock().hidden.contains(&from.person) {
                return Err(unwilling("no context comes"));
            }
            // Of somebody the network doesn't know: who poses as them has a line of his own.
            let Some(of) = self.hub.context(&from.person) else {
                return Ok(Line {
                    version: 1,
                    anchor: [0; 32],
                    stands: Stands::Apart,
                });
            };
            let of: Vec<Data> = of
                .iter()
                .map(|w| Data::decode(w.clone()).unwrap())
                .collect();
            let held = || self.keyring.held(&from.person).unwrap();
            for data in &of {
                if let Ok((next, _)) = ndn_cert::open_context_update(&held(), data).await {
                    let next = Arc::new(next);
                    self.keyring.adopt_update_from(&held(), next).unwrap();
                }
            }
            let (last, signer) = ndn_cert::open_signed_context(of.last().unwrap()).unwrap();
            let held = held();
            Ok(Line {
                version: last.version(),
                anchor: anchor_fingerprint(&signer),
                stands: match held.version().cmp(&last.version()) {
                    _ if held.encode_content() == last.encode_content() => Stands::Held,
                    std::cmp::Ordering::Greater => Stands::Older,
                    _ => Stands::Apart,
                },
            })
        })
    }

    fn ask_about(&self, from: &Stranger, line: &Line) {
        self.told.lock().questions.push((from.clone(), *line));
    }

    fn follow<'a>(
        &'a self,
        p: &'a PolicyId,
        want: &'a [Name],
        by: &'a Name,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            self.told.lock().followed.push((p.clone(), want.to_vec()));
            let notices = self.notices.lock().upgrade();
            let notices = notices.ok_or_else(|| unwilling("closed"))?;
            notices.join(p).await?;
            notices.want_from(p, want, by);
            Ok(())
        })
    }

    fn links_told(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {
            while self.told.lock().links_wait {
                sleep(Duration::from_millis(10)).await;
            }
        })
    }

    fn carry(&self, persons: &BTreeSet<Name>) {
        self.told.lock().carried.push(persons.clone());
    }

    fn addresses(&self) -> Option<LinkHint> {
        let t = self.told.lock();
        let of = t.addresses.clone()?;
        Some(LinkHint {
            key: t.link_key.unwrap_or(self.key),
            candidates: (of.into_iter())
                .map(|addr| HintCandidate {
                    kind: HintKind::Host,
                    addr,
                })
                .collect(),
        })
    }

    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        _within: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let fails = {
                let mut t = self.told.lock();
                t.reached.push((inviter.clone(), at));
                t.unreachable.pop()
            };
            sleep(Duration::from_millis(50)).await;
            if let Some(why) = fails {
                return Err(why);
            }
            let mut st = self.hub.st.lock();
            st.links.insert((self.device.clone(), inviter.clone()));
            Ok(())
        })
    }

    fn release(&self, inviter: &Name) {
        self.told.lock().released.push(inviter.clone());
        let mut st = self.hub.st.lock();
        st.links.remove(&(self.device.clone(), inviter.clone()));
    }

    fn grant(&self, g: &Grant) {
        self.told.lock().grants.push(g.clone());
    }
    fn revoke_grant(&self, key: &[u8; 32], folder: &Name) {
        self.told.lock().revoked.push((*key, folder.clone()));
    }
    fn departure(&self, d: &Departure) {
        self.told.lock().departures.push(d.clone());
    }
}

/// The persons and their network.
pub(crate) struct World {
    pub(crate) hub: Arc<Hub>,
    pub(crate) people: BTreeMap<String, Person>,
}

/// What a device keeps when its process ends.
#[derive(Clone)]
pub(crate) struct Kept {
    pub(crate) key: Key,
    person: Name,
    shows: Anchor,
    /// Versions and notices; the policy's records; the notices'; the codes and joins.
    pub(crate) disks: [Arc<Disk>; 4],
    pub(crate) keyring: Arc<Keyring>,
    pub(crate) certs: Arc<CertCache>,
    suspects: Arc<dyn SuspectStore>,
    pib: Arc<FilePib>,
    _dir: Arc<tempfile::TempDir>,
    pub(crate) told: Arc<Mutex<Told>>,
}

pub(crate) struct Dev {
    pub(crate) hub: Arc<Hub>,
    pub(crate) kept: Kept,
    pub(crate) life: Arc<Life>,
    pub(crate) objects: Arc<Objects>,
    pub(crate) policy: Arc<Policy>,
    pub(crate) access: Arc<Access>,
    pub(crate) notices: Arc<Notices>,
    pub(crate) host: Arc<TestHost>,
    pub(crate) joins: Arc<Joins>,
    run: u8,
}

pub(crate) fn config() -> Config {
    Config {
        local_addresses: true,
        ..Config::default()
    }
}

impl World {
    /// alice (laptop, tablet, phone: admin), bob (phone, laptop: member; tv: guest), carol,
    /// dave and mallory (one member device `d` each), whose names prove their keys; and erin,
    /// whose name proves nothing.
    pub(crate) async fn new() -> World {
        set_clock(START);
        let mut people = BTreeMap::new();
        people.insert(
            "alice".into(),
            Person::named("/alice", &["admin/laptop", "admin/tablet", "admin/phone"]).await,
        );
        people.insert(
            "bob".into(),
            Person::named("/bob", &["member/phone", "member/laptop", "guest/tv"]).await,
        );
        for p in ["carol", "dave", "mallory"] {
            people.insert(
                p.into(),
                Person::named(&format!("/{p}"), &["member/d"]).await,
            );
        }
        let erin = Person::named("/erin", &["member/d", "member/e"]).await;
        people.insert("erin".into(), erin);
        let hub = Arc::new(Hub {
            st: Mutex::default(),
            start: Instant::now(),
        });
        let w = World { hub, people };
        for p in w.people.values() {
            w.hub.publish(p);
        }
        w
    }

    pub(crate) fn p(&self, p: &str) -> &Person {
        &self.people[p]
    }

    pub(crate) fn ns(&self, p: &str) -> Name {
        self.people[p].ns.clone()
    }

    /// The next version of `p`'s context.
    pub(crate) fn publish(&mut self, p: &str, edit: impl FnOnce(&mut Person)) {
        let person = self.people.get_mut(p).unwrap();
        person.publish(edit);
        self.hub.publish(person);
    }

    /// `p` has a new root key, by a version that `by` signs and one of its own.
    pub(crate) async fn recovers(&mut self, p: &str, by: Key) {
        let person = self.people.get_mut(p).unwrap();
        person.new_root(by).await;
        self.hub.publish(person);
    }

    pub(crate) async fn device(&self, p: &str, d: &str) -> Dev {
        let dev = Dev::open(&self.hub, self.keeps(p, d).await, 1, config())
            .await
            .unwrap();
        // Its person's encryption certificate, as an enrolled device has it.
        for (_, _, wire) in &self.p(p).enc {
            dev.objects.store().insert(wire.clone()).unwrap();
        }
        dev
    }

    pub(crate) async fn keeps(&self, p: &str, d: &str) -> Kept {
        let person = self.p(p);
        let keyring = Arc::new(Keyring::new());
        take_in(&keyring, &person.contexts).await;
        let certs = Arc::new(CertCache::new());
        for c in &person.chains[d] {
            certs.insert(cert(c));
        }
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let pib = Arc::new(FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap());
        for (key, secret, _) in &person.enc {
            pib.store_secret(key, secret).unwrap();
        }
        let told = Told {
            addresses: Some(vec!["192.0.2.7:4433".parse().unwrap()]),
            ..Told::default()
        };
        Kept {
            key: person.device(d).clone(),
            person: person.ns.clone(),
            shows: Anchor {
                context: person.contexts.last().unwrap().clone(),
                lineage: person.lineage(),
            },
            disks: Default::default(),
            keyring,
            certs,
            suspects: Arc::new(MemorySuspectStore::new()),
            pib,
            _dir: dir,
            told: Arc::new(Mutex::new(told)),
        }
    }

    /// Alice's laptop with `photos`, whose list names nobody.
    pub(crate) async fn alice(&self) -> (Dev, PolicyId) {
        let laptop = self.device("alice", "laptop").await;
        let p = laptop.sealed("photos", &[]).await;
        (laptop, p)
    }
}

impl Kept {
    /// This device holds none of its person's encryption keys.
    pub(crate) fn forget_secrets(&mut self) {
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let pib = FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap();
        self.pib = Arc::new(pib);
        self._dir = dir;
    }
}

impl Dev {
    pub(crate) async fn open(
        hub: &Arc<Hub>,
        kept: Kept,
        run: u8,
        cfg: Config,
    ) -> Result<Dev, Refused> {
        let life = Arc::<Life>::default();
        let disk = |i: usize| kept.disks[i].mount(&life, i == 3);
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&kept.keyring),
            Arc::clone(&kept.certs),
            None,
            9,
        ));
        let marks =
            SuspectMarks::open(Arc::clone(&kept.suspects), vec![kept.person.clone()], clock)
                .unwrap();
        validator.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        let store = Store::open(disk(0))?;
        let signer: Arc<dyn PacketSigner> = Arc::new(Yielding {
            inner: LocalSigner::new(Arc::new(kept.key.signer())),
            told: Arc::clone(&kept.told),
        });
        let ledger = Arc::new(LocalLedger::open(store.clone(), &[kept.key.raw()])?);
        let objects = Arc::new(Objects::open_unreplayed(
            ledger,
            kept.person.clone(),
            Arc::clone(&signer),
            kept.key.raw(),
        )?);
        let trust = ValidatorTrust::new(Arc::clone(&validator), kept.key.name.clone(), clock);
        let policy = Policy::open(
            Arc::clone(&objects),
            disk(1),
            Arc::new(trust),
            vec![
                Arc::new(MarkRevocations::new(
                    marks,
                    Arc::clone(&kept.keyring),
                    Arc::clone(&objects),
                )),
                Arc::new(ContextRevocations::new(Arc::clone(&kept.keyring))),
            ],
        )
        .await?;
        let policy = Arc::new(policy);
        let keys: Arc<dyn PersonKeys> = Arc::new(ValidatorPersonKeys::new(
            Arc::clone(&validator),
            Arc::clone(&objects),
            clock,
        ));
        let held = HeldPersonKeys::new(
            Arc::new(EncKeys::open(Arc::clone(&kept.pib))),
            Arc::clone(&kept.keyring),
            kept.person.clone(),
            kept.key.name.clone(),
        );
        let opener = LocalOpener::new(Arc::clone(&policy), Arc::clone(&objects), Arc::new(held));
        let access = Arc::new(Access::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::clone(&keys),
            Arc::new(opener),
            [0xAC; 16],
        ));
        let device = kept.key.device();
        let port = |id: u64| {
            let (face, handle) = InProcFace::new(FaceId(id), 1_024);
            let node = Node::from_connection(Arc::new(InProcConnection::new(handle)));
            (Arc::new(face), node)
        };
        let (face, app) = port(1);
        let (sync_tx, sync_rx) = mpsc::channel(4_096);
        hub.st.lock().ports.insert(
            device.clone(),
            Port {
                person: kept.person.clone(),
                store,
                notices: Weak::new(),
                face: Arc::clone(&face),
                sync: sync_tx,
                groups: BTreeSet::new(),
                online: true,
            },
        );
        tokio::spawn(carry(Arc::downgrade(hub), device.clone(), face));
        // The notices ask over a face of their own, answered in the same way.
        let (asking, asker) = port(2);
        tokio::spawn(fetch(Arc::downgrade(hub), device.clone(), asking));
        let host = Arc::new(TestHost {
            told: Arc::clone(&kept.told),
            hub: Arc::clone(hub),
            device: device.clone(),
            key: kept.key.digest(),
            keyring: Arc::clone(&kept.keyring),
            policy: Arc::clone(&policy),
            access: Arc::clone(&access),
            notices: Mutex::default(),
            shows: Mutex::new(Some(kept.shows.clone())),
        });
        let sync = Arc::new(SyncFace {
            hub: Arc::clone(hub),
            device: device.clone(),
            rx: tokio::sync::Mutex::new(sync_rx),
        });
        let svs = SvsConfig {
            sync_interval: Duration::from_secs(5),
            jitter_ms: 500,
            suppression_period: Duration::from_millis(100),
            ..SvsConfig::default()
        };
        let notices = Notices::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::clone(&validator),
            Net::new(asker, Duration::from_secs(4)),
            sync,
            disk(2),
            Arc::new(Fetching {
                hub: Arc::clone(hub),
                keyring: Arc::clone(&kept.keyring),
            }),
            device.clone(),
            ndn_notice::Config { svs, hold: false },
        )
        .await?;
        hub.st.lock().ports.get_mut(&device).unwrap().notices = Arc::downgrade(&notices);
        *host.notices.lock() = Arc::downgrade(&notices);
        let parts = Parts {
            policy: Arc::clone(&policy),
            access: Arc::clone(&access),
            objects: Arc::clone(&objects),
            signer,
            notices: Arc::clone(&notices),
            validator,
            keys,
            app: Arc::new(app),
            records: disk(3),
            host: Arc::clone(&host) as Arc<dyn Host>,
            device,
            clock,
        };
        let joins = Joins::open(parts, cfg).await?;
        Ok(Dev {
            hub: Arc::clone(hub),
            kept,
            life,
            objects,
            policy,
            access,
            notices,
            host,
            joins,
            run,
        })
    }

    pub(crate) fn name(&self) -> Name {
        self.kept.key.device()
    }

    /// The process dies after `n` more writes.
    pub(crate) fn die_after(&self, n: u64) {
        self.life.die_after(n);
    }

    pub(crate) fn died(&self) -> bool {
        self.life.is_dead()
    }

    pub(crate) fn fail_sync(&self, on: bool) {
        self.life.fail_sync(on);
    }

    /// Killed, and started again.
    pub(crate) async fn restart(self) -> Dev {
        let kept = self.kept.clone();
        self.restart_with(kept, config()).await
    }

    pub(crate) async fn restart_with(self, kept: Kept, cfg: Config) -> Dev {
        let (hub, run) = (Arc::clone(&self.hub), self.run + 1);
        self.life.die_after(0);
        // It stops everything, and then says so if the disk failed before.
        let _ = self.notices.close().await;
        drop(self);
        Dev::open(&hub, kept, run, cfg).await.unwrap()
    }

    pub(crate) fn told<T>(&self, f: impl FnOnce(&mut Told) -> T) -> T {
        f(&mut self.kept.told.lock())
    }

    async fn claim(&self, pid: &Name) -> Claim {
        let ledger = self.objects.ledger();
        (ledger
            .claim(key_digest(&self.kept.key.raw()), pid, [self.run; 16])
            .await)
            .unwrap()
    }

    /// A collection anyone reads, with these writers.
    pub(crate) async fn plain(&self, id: &str, writers: &[Name]) -> PolicyId {
        self.collection(oid(self.objects.writer(), id), writers)
            .await
    }

    async fn collection(&self, o: Oid, writers: &[Name]) -> PolicyId {
        let claim = self.claim(&o.pid()).await;
        let body = PolicyBody {
            scope: vec![Name::root()],
            writers: writers.to_vec(),
            ..PolicyBody::default()
        };
        let p = self.policy.create(&claim, o, body).await.unwrap();
        self.notices.join(&p).await.unwrap();
        p
    }

    /// One with a list of these readers.
    pub(crate) async fn sealed(&self, id: &str, readers: &[Name]) -> PolicyId {
        let shared = NameComponent::generic(Bytes::from_static(ndn_object::SHARED));
        let o = Oid {
            readable: vec![shared],
            ..oid(self.objects.writer(), id)
        };
        let p = self.collection(o, &[]).await;
        let list = readers.iter().map(reader).collect();
        self.access.create_list(&p, list).await.unwrap();
        p
    }

    pub(crate) async fn heads(&self, p: &PolicyId) -> Vec<VersionName> {
        self.policy.policy_heads(p).await.unwrap()
    }

    /// The writers beside the owner.
    pub(crate) async fn writers(&self, p: &PolicyId) -> Vec<Name> {
        let mut m = self.policy.members(p).await.unwrap().writers;
        m.retain(|w| *w != p.owner);
        m
    }

    pub(crate) async fn readers(&self, p: &PolicyId) -> Vec<Name> {
        let r = self.access.readers(p).await.unwrap().agreed;
        r.into_iter().map(|r| r.person).collect()
    }

    /// How many versions of `p` this device signed.
    pub(crate) fn signed(&self, p: &PolicyId) -> usize {
        let own = self.kept.key.digest();
        let of = self.policy.versions(p, None);
        of.iter().filter(|(_, s)| s.key_digest == own).count()
    }

    pub(crate) async fn let_go(&self, p: &PolicyId, person: &Name) {
        // Nothing of theirs stays.
        let none = ndn_signer::StreamKey {
            key_digest: [1; 32],
            pid: p.pid.clone(),
            lane: 0,
        };
        let bound = ndn_policy::CutBound {
            held_before_ms: None,
            upto: vec![(none, 0)],
        };
        self.access.let_go(p, person, bound, &[]).await.unwrap();
    }

    /// Fetch this device's person's context fresh, so that what it took may be merged.
    pub(crate) async fn refresh(&self) {
        let own = self.objects.writer().clone();
        self.host.refresh(&own).await.unwrap();
    }

    /// Everything `from` holds of `p`'s owner, and may be merged.
    pub(crate) async fn take(&self, from: &Dev, p: &PolicyId) {
        self.take_raw(from, &p.owner).await;
        self.refresh().await;
    }

    pub(crate) async fn take_raw(&self, from: &Dev, prefix: &Name) {
        let own = from.kept.certs.get_valid(&from.kept.key.name).unwrap();
        self.kept.certs.insert(own);
        let mut versions = Vec::new();
        for full in from.objects.store().held(prefix) {
            let Some(w) = from.objects.store().fetch(&full).unwrap() else {
                continue;
            };
            match ndn_object::envelope(&w) {
                Ok(env) => versions.push((env.kind, w)),
                Err(_) => {
                    let _ = self.objects.store().insert(w);
                }
            }
        }
        versions.sort_by_key(|(k, _)| *k);
        for (_, w) in versions {
            let _ = self.policy.admit(w).await.unwrap();
        }
    }

    /// A value of this person's in `p`, sealed if `p` is, and whether it counts.
    pub(crate) async fn write(&self, p: &PolicyId, id: &str) -> Result<VersionName, Refused> {
        let head = self.heads(p).await.remove(0);
        let claim = self.claim(&p.pid).await;
        let sealed = self.policy.acl_of(&head).is_some();
        let root = match sealed {
            true => self.objects.reserve_sealed_root()?,
            false => ObjectRoot::derived(self.objects.writer(), id.as_bytes()),
        };
        let value = match sealed {
            false => Value::Plain(Bytes::from(id.to_string())),
            true => match self.access.seal(&head, root, id.as_bytes()).await? {
                ndn_access::Sealed::Value(v) => v,
                ndn_access::Sealed::Unproven { want } => {
                    self.notices.want(p, &want);
                    return Err(unwilling(&format!("wants {want:?}")));
                }
            },
        };
        let draft = Draft {
            oid: Some(Oid {
                root,
                readable: Vec::new(),
            }),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(head),
            claim,
            value,
            path: None,
        };
        self.objects.put(draft).await
    }
}

pub(crate) fn reader(person: &Name) -> Reader {
    Reader {
        person: person.clone(),
        from: ndn_access::From::Current,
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

/// Carry what an app sends.
async fn carry(hub: Weak<Hub>, device: Name, face: Arc<InProcFace>) {
    while let Ok(wire) = face.recv_bytes().await {
        let Some(hub) = hub.upgrade() else {
            return;
        };
        // The device restarted: this is its former self.
        let current = {
            let st = hub.st.lock();
            (st.ports.get(&device)).is_some_and(|p| Arc::ptr_eq(&p.face, &face))
        };
        if !current {
            return;
        }
        let device = device.clone();
        tokio::spawn(async move { hub.carry(&device, wire).await });
    }
}

/// Answer what the notices ask for.
async fn fetch(hub: Weak<Hub>, device: Name, face: Arc<InProcFace>) {
    while let Ok(wire) = face.recv_bytes().await {
        let Some(hub) = hub.upgrade() else {
            return;
        };
        let (device, face) = (device.clone(), Arc::clone(&face));
        tokio::spawn(async move {
            let Ok(i) = Interest::decode(wire) else {
                return;
            };
            sleep(Duration::from_millis(10)).await;
            if let Some(w) = hub.answer(&device, &i) {
                let _ = face.send_bytes(w).await;
            }
        });
    }
}

/// Wait until `cond`, at most `most` of virtual time.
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
            sleep(Duration::from_millis(50)).await;
        }
        start.elapsed()
    }
}

pub(crate) async fn secs(s: u64) {
    sleep(Duration::from_secs(s)).await;
}
