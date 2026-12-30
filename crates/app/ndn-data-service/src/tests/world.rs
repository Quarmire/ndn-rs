//! A world of real persons and devices on one forwarder: each device has a scripted agent that
//! holds its keys, and a disk that loses what was not synced.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::wire::WRAPPED_LEN;
use ndn_access::{From, HeldPersonKeys, PersonOpen, Reader};
use ndn_app::{Connection, EngineAppExt, Node, ServeGuard};
use ndn_cert::{AnchorLink, namespace_schema};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_join::{Adoption, Anchor, Line, Stranger};
use ndn_object::{Draft, KIND_DATA_MIN, ObjectRoot, Oid, Value, VersionName};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, NameComponent};
use ndn_pair_code::{HintCandidate, HintKind, LinkHint};
use ndn_policy::{PolicyBody, PolicyId};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::keeper::KeyStore;
use ndn_security::self_certifying::{Genesis, self_certifying_name};
use ndn_security::{
    Certificate, ContentKey, Ed25519Signer, EncKeys, FilePib, KeyRole, Keyring, RecipientKey,
    RevocationCut, SchemaBlob, SignedTrustContext, encode_cert_data, wrap_x25519,
};
use ndn_signer::{BoxFuture, LocalSigner, PacketSigner, StreamLedger};
use ndn_strategy::{ErasedStrategy, MulticastStrategy};
use ndn_surface::{Entry, Sink, Table};
use ndn_sync::test_kit::{Disk, Life};
use ndn_sync::{DataStore, SvsConfig};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::service::Surroundings;
use crate::values::Disk as Room;
use crate::{Agent, Allowed, App, Event, Me, Right, Service, Serving};

thread_local! {
    /// The clock of marks and policies (ms). Every case runs in a thread of its own.
    static NOW: Cell<u64> = const { Cell::new(1_000_000) };
}

pub(crate) fn clock() -> u64 {
    NOW.get()
}

pub(crate) fn hours_pass(n: u64) {
    NOW.set(NOW.get() + n * 3_600_000);
}

#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) name: Name,
    seed: [u8; 32],
}

impl Key {
    pub(crate) fn new(name: Name) -> Key {
        let seed = Sha256::digest(name.encode_to_tlv()).into();
        Key { name, seed }
    }

    pub(crate) fn signer(&self) -> Ed25519Signer {
        Ed25519Signer::from_seed(&self.seed, self.name.clone())
    }

    pub(crate) fn raw(&self) -> [u8; 32] {
        self.signer().public_key_bytes()
    }

    async fn certified(&self, issuer: &Key) -> Bytes {
        // Another root's is another certificate.
        let root = issuer.name.components().last().unwrap();
        let of = 1 + u64::from(root.value.as_ref() == b"1");
        let name = self.name.clone().append("NA").append_version(of);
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
    pub(crate) root: Key,
    anchor: Certificate,
    /// The key of their recovery kit, and its certificate.
    kit: (Key, Certificate),
    /// The one before it, listed too.
    first_kit: Option<(Key, Certificate)>,
    /// They have made none yet.
    pub(crate) no_kit: bool,
    enc: Key,
    enc_cert: Bytes,
    pub(crate) revoked: Vec<Name>,
    /// Devices of theirs that the next versions revoke.
    pub(crate) cuts: Vec<RevocationCut>,
    /// The next versions of the trust context list no encryption key.
    pub(crate) unlisted: bool,
    /// The key of the device that makes the context, as the context names it.
    pub(crate) rooted: Option<Name>,
    /// Every version of the trust context, oldest first.
    pub(crate) contexts: Vec<Bytes>,
}

impl Person {
    async fn new(who: &str) -> Person {
        let mut root = Key::new(Name::root().append(who));
        let ns = self_certifying_name(&root.raw());
        root.name = ns.clone().append("KEY").append("0");
        let anchor = cert(&root.certified(&root).await);
        let (enc, enc_cert) = Self::encryption_key(&ns, &root, 1).await;
        let kit = Key::new(ns.clone().append("KEY").append("kit"));
        let kit_cert = cert(&kit.certified(&kit).await);
        let mut p = Person {
            ns,
            root,
            anchor,
            kit: (kit, kit_cert),
            first_kit: None,
            no_kit: false,
            enc,
            enc_cert,
            revoked: Vec::new(),
            cuts: Vec::new(),
            unlisted: false,
            rooted: None,
            contexts: Vec::new(),
        };
        p.publish();
        p
    }

    async fn encryption_key(ns: &Name, root: &Key, n: u64) -> (Key, Bytes) {
        let enc = ns
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(b"enc")));
        let enc = Key::new(enc.append("KEY").append(format!("{n:016x}")));
        let spki = wrap_x25519(&RecipientKey::from_bytes(enc.seed).public());
        let name = enc.name.clone().append("NDNCERT").append_version(1);
        let cert = encode_cert_data(&name, &spki, &root.signer(), 0, u64::MAX).await;
        (enc, cert.unwrap())
    }

    /// The next version of the trust context names encryption key number `n`.
    pub(crate) async fn change_key(&mut self, n: u64) {
        (self.enc, self.enc_cert) = Self::encryption_key(&self.ns, &self.root, n).await;
    }

    /// The person lost what signs their trust context, and has a new one from their recovery
    /// kit: the next version has it as its anchor, and an encryption key it certified, names
    /// `main` as the device that makes it, and revokes the keys of `lost`.
    pub(crate) async fn recovers(&mut self, main: &Name, lost: Vec<RevocationCut>) {
        self.revoked.push(self.root.name.clone());
        self.revoked.push(self.enc.name.clone());
        self.root = Key::new(self.ns.clone().append("KEY").append("1"));
        self.anchor = cert(&self.root.certified(&self.root).await);
        self.change_key(2).await;
        self.rooted = Some(main.clone());
        self.cuts.extend(lost);
        // Nobody who held the version before knows the new root.
        self.publish_by(self.kit.0.signer());
    }

    /// One more recovery kit from the next version on, which [`recovers`](Self::recovers) uses.
    pub(crate) async fn another_kit(&mut self) {
        let key = Key::new(self.ns.clone().append("KEY").append("kit2"));
        let certificate = cert(&key.certified(&key).await);
        self.first_kit = Some(std::mem::replace(&mut self.kit, (key, certificate)));
    }

    pub(crate) fn enc_cert(&self) -> Bytes {
        self.enc_cert.clone()
    }

    /// Their encryption key, to give to another device.
    pub(crate) fn enc_secret(&self) -> (Name, [u8; 32]) {
        (self.enc.name.clone(), self.enc.seed)
    }

    pub(crate) fn enc_public(&self) -> [u8; 32] {
        RecipientKey::from_bytes(self.enc.seed).public()
    }

    pub(crate) fn enc_key(&self) -> Name {
        self.enc.name.clone()
    }

    /// The next version of the trust context.
    pub(crate) fn publish(&mut self) {
        self.publish_by(self.root.signer());
    }

    fn publish_by(&mut self, signer: Ed25519Signer) {
        // What a device may sign is what every real person's schema says. Here the root certifies
        // the devices itself, without a CA between them.
        let vars: String = (0..self.ns.len()).map(|i| format!("/<p{i}>")).collect();
        let mut rules = namespace_schema(&self.ns).unwrap().native_rules;
        rules.push_str(&format!("{vars}/<**r> => {vars}/KEY/<k>\n"));
        let mut ctx = SignedTrustContext::hierarchical(self.ns.clone())
            .with_schema_blob(SchemaBlob::native_text(rules))
            .unwrap()
            .with_version(self.contexts.len() as u64 + 1)
            .schema_authoritative();
        if let Some(main) = &self.rooted {
            ctx = ctx.with_key_role(KeyRole::ROOT_DEVICE, main.clone());
        }
        if !self.unlisted {
            ctx = ctx.with_key_role(KeyRole::PERSON_ENCRYPTION, self.enc.name.clone());
        }
        for key in &self.revoked {
            ctx = ctx.with_revocation(key.clone());
        }
        for cut in &self.cuts {
            let key = cut.key().clone();
            ctx = ctx.with_revocation(key).with_revocation_cut(cut.clone());
        }
        assert!(ctx.add_anchor(self.anchor.clone()));
        let kits = self.first_kit.iter().chain([&self.kit]);
        for (kit, certificate) in kits.filter(|_| !self.no_kit) {
            ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, kit.name.clone());
            assert!(ctx.add_anchor(certificate.clone()));
        }
        let signed = ctx.sign_into_data(&signer).unwrap();
        self.contexts.push(signed.raw().clone());
    }
}

pub(crate) struct World {
    pub(crate) engine: ForwarderEngine,
    pub(crate) people: BTreeMap<&'static str, Person>,
}

/// Holds up the next call that comes to it, once, until it is told to let it go on.
#[derive(Default)]
pub(crate) struct Gate(Mutex<Option<Arc<Notify>>>);

impl Gate {
    pub(crate) fn holds_the_next(&self) -> Arc<Notify> {
        let held = Arc::new(Notify::new());
        *self.0.lock() = Some(Arc::clone(&held));
        held
    }

    /// Whether the call came.
    pub(crate) fn holds(&self) -> bool {
        self.0.lock().is_none()
    }

    async fn pass(&self) {
        let held = self.0.lock().take();
        if let Some(held) = held {
            held.notified().await;
        }
    }
}

/// The agent's signatures, at a gate, and refused while a refusal is set.
struct Signs(
    LocalSigner<Ed25519Signer>,
    Arc<Gate>,
    Arc<Mutex<Option<Refused>>>,
);

impl Signs {
    async fn may(&self) -> Result<(), Refused> {
        self.1.pass().await;
        self.2.lock().clone().map_or(Ok(()), Err)
    }
}

impl PacketSigner for Signs {
    fn key(&self) -> &Name {
        self.0.key()
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            self.may().await?;
            self.0.sign(data).await
        })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move {
            self.may().await?;
            self.0.sign_many(data).await
        })
    }
    fn sign_interest<'a>(
        &'a self,
        interest: ndn_packet::encode::InterestBuilder,
    ) -> BoxFuture<'a, Result<Bytes, Refused>> {
        self.0.sign_interest(interest)
    }
}

/// What of a device outlives its programs.
#[derive(Clone)]
pub(crate) struct Kept {
    person: Name,
    disk: Arc<Disk>,
    /// How many octets go on its disk.
    space: Arc<AtomicU64>,
    /// How many octets may be on their way to one program, and to one app in a sandbox.
    pub(crate) room: u64,
    pub(crate) app_room: u64,
    pub(crate) on_battery: bool,
    /// How many persons its agent carries.
    pub(crate) crowd: usize,
    /// Its disk takes a while to sync.
    pub(crate) slow: bool,
    /// Programs end by themselves here, and the power never goes.
    pub(crate) after_kill: bool,
    agent: Arc<TestAgent>,
}

pub(crate) struct Dev {
    pub(crate) kept: Kept,
    pub(crate) life: Arc<Life>,
    pub(crate) service: Service,
}

/// How an agent takes people in.
#[derive(Default)]
pub(crate) struct Keeps {
    pub(crate) by_id: BTreeMap<[u8; 16], Name>,
    pub(crate) void: BTreeSet<[u8; 16]>,
    /// How long it thinks before it takes somebody in; forever if there is no end.
    pub(crate) thinks: Option<Duration>,
    /// So many times it doesn't answer that somebody is let go, though they are.
    pub(crate) unheard: u32,
}

/// The agent of one device.
pub(crate) struct TestAgent {
    me: Me,
    key: Key,
    engine: ForwarderEngine,
    held: HeldPersonKeys,
    pub(crate) chain: Mutex<Vec<Bytes>>,
    /// The encryption key the person accepted as they paired this device again.
    pub(crate) accepted: Mutex<Option<[u8; 32]>>,
    /// The earlier keys that a device paired with this one isn't given.
    pub(crate) not_given: Mutex<Vec<Name>>,
    pub(crate) contexts: watch::Sender<Arc<Vec<Bytes>>>,
    pub(crate) events: Mutex<Option<mpsc::Sender<Event>>>,
    pub(crate) marks: Mutex<Vec<(Name, u64)>>,
    pub(crate) carried: Mutex<(Vec<Name>, Vec<Name>)>,
    pub(crate) no_carry: Mutex<Option<Refused>>,
    /// It carries nothing with this group in it.
    pub(crate) never: Mutex<Option<Name>>,
    /// How often it was asked to carry something.
    pub(crate) asked: AtomicU64,
    /// Which version of a person's context the network gives: the agent's own answer if nothing
    /// is said here, and none at all with `offline`.
    pub(crate) fresh: Mutex<BTreeMap<Name, u64>>,
    pub(crate) offline: AtomicBool,
    /// Whose context it was asked to fetch anew.
    pub(crate) refreshed: Mutex<Vec<Name>>,
    /// Whom it took in from codes, and what happens to the next ones.
    pub(crate) keeps: Arc<Mutex<Keeps>>,
    /// Answers for the links; the next commands it refuses, and the entries it gave them.
    pub(crate) table: Table,
    pub(crate) no_links: AtomicU64,
    /// Before the links look at a command.
    pub(crate) links: Gate,
    pub(crate) entries: Mutex<Vec<Entry>>,
    /// The ways to inviters it opened and ended, in order: whether one was opened.
    pub(crate) ways: Mutex<Vec<bool>>,
    /// The devices it may dial, as told last, and how often that was.
    pub(crate) known: Mutex<(Vec<(Name, LinkHint)>, usize)>,
    /// It has the person's keys and can't use them now.
    pub(crate) locked: AtomicBool,
    pib: Arc<FilePib>,
    pub(crate) opens: Gate,
    pub(crate) signs: Arc<Gate>,
    /// Why it signs nothing now.
    pub(crate) signs_not: Arc<Mutex<Option<Refused>>>,
    /// How often it was asked for a content key.
    pub(crate) opened: AtomicU64,
    /// How many commands it took.
    pub(crate) commands: AtomicU64,
    /// The programs it gave a pass.
    pub(crate) passes: Mutex<BTreeMap<[u8; 16], App>>,
    /// What each app in a sandbox is allowed, how many collections one may own, and what they
    /// would like.
    pub(crate) allowed: Mutex<BTreeMap<String, Allowed>>,
    pub(crate) owns_most: AtomicU64,
    pub(crate) wishes: Mutex<Vec<(String, Name, Right)>>,
    /// Ends the connections of the program that has the role.
    faces: Mutex<CancellationToken>,
    _dir: tempfile::TempDir,
}

impl TestAgent {
    /// The agent's program ends: its forwarder's faces and its role go with it.
    pub(crate) fn dies(&self) {
        self.events.lock().take();
        self.hangs_up();
    }

    /// The program that has the role is gone, and its connections with it.
    fn hangs_up(&self) {
        std::mem::take(&mut *self.faces.lock()).cancel();
    }

    pub(crate) fn key_name(&self) -> Name {
        self.me.key.clone()
    }

    /// The person changes what `app` is allowed.
    pub(crate) async fn allow(&self, app: &str, change: impl FnOnce(&mut Allowed)) {
        let allowed = {
            let mut all = self.allowed.lock();
            let of = all.entry(app.to_owned()).or_default();
            change(of);
            of.clone()
        };
        let role = self.events.lock().clone();
        if let Some(role) = role {
            let app = app.to_owned();
            role.send(Event::Allowed { app, allowed }).await.unwrap();
        }
    }
}

fn no(n: u8, why: &str) -> Refused {
    Refused {
        reason: Reason::new(NextStep::RetryLater, n),
        why: why.into(),
        retry_after_ms: None,
    }
}

/// What asking again doesn't mend.
fn unfit(why: &str) -> Refused {
    Refused {
        reason: Reason::new(NextStep::FixLocal, 9),
        ..no(9, why)
    }
}

impl Agent for TestAgent {
    fn me(&self) -> Me {
        self.me.clone()
    }
    fn who<'a>(&'a self, pass: &'a [u8; 16]) -> BoxFuture<'a, Result<App, Refused>> {
        let app = self.passes.lock().remove(pass);
        Box::pin(async move { app.ok_or_else(|| no(9, "no such pass")) })
    }
    fn made<'a>(&'a self, app: &'a str, name: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let owned = {
                let all = self.allowed.lock();
                let of = all.get(app).into_iter().flat_map(|a| &a.rights);
                of.filter(|(r, _)| *r == Right::Own).count() as u64
            };
            if owned >= self.owns_most.load(Ordering::SeqCst) {
                return Err(unfit("it owns as many as it may"));
            }
            let own = |a: &mut Allowed| a.rights.push((Right::Own, name.clone()));
            self.allow(app, own).await;
            Ok(())
        })
    }
    fn asked(&self, app: &str, name: &Name, right: Right) {
        let wish = (app.to_owned(), name.clone(), right);
        self.wishes.lock().push(wish);
    }
    fn signer(&self) -> Arc<dyn PacketSigner> {
        let signer = LocalSigner::new(Arc::new(self.key.signer()));
        let (gate, refuses) = (Arc::clone(&self.signs), Arc::clone(&self.signs_not));
        Arc::new(Signs(signer, gate, refuses))
    }
    fn serve(&self) -> BoxFuture<'_, Result<Serving, Refused>> {
        Box::pin(async move {
            let mut role = self.events.lock();
            if role.as_ref().is_some_and(|tx| !tx.is_closed()) {
                return Err(no(7, "another program has the role; close it first"));
            }
            let (tx, events) = mpsc::channel(16);
            let here = HintCandidate {
                kind: HintKind::Host,
                addr: ([192, 0, 2, 1], 6363).into(),
            };
            let address = LinkHint {
                key: ndn_security::public_key_digest(&self.key.raw()),
                candidates: vec![here],
            };
            tx.try_send(Event::Address(Some(address))).unwrap();
            *role = Some(tx);
            Ok(Serving {
                marks: self.marks.lock().clone(),
                allowed: self.allowed.lock().clone().into_iter().collect(),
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
    fn accepted_key(&self) -> BoxFuture<'_, Result<Option<[u8; 32]>, Refused>> {
        Box::pin(async { Ok(*self.accepted.lock()) })
    }
    fn contexts(&self) -> watch::Receiver<Arc<Vec<Bytes>>> {
        self.contexts.subscribe()
    }
    fn keys_not_given(&self) -> BoxFuture<'_, Result<Vec<Name>, Refused>> {
        Box::pin(async { Ok(self.not_given.lock().clone()) })
    }

    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> BoxFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        match self.locked.load(Ordering::SeqCst) {
            true => Box::pin(async { Err(no(8, "the keys are locked")) }),
            false => self.held.tags(t_pub),
        }
    }
    fn unwrap<'a>(
        &'a self,
        t_pub: &'a [u8; 32],
        name: &'a Name,
        wrapped: &'a [u8; WRAPPED_LEN],
    ) -> BoxFuture<'a, Result<ContentKey, Refused>> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.opens.pass().await;
            self.held.unwrap(t_pub, name, wrapped).await
        })
    }
    fn anchor(&self) -> BoxFuture<'_, Result<Anchor, Refused>> {
        Box::pin(async move {
            let of = |wire: &Bytes| {
                let data = Data::decode(wire.clone()).unwrap();
                let (ctx, _) = ndn_cert::open_signed_context(&data).unwrap();
                (*ctx.namespace() == self.me.person).then_some(data)
            };
            let own: Vec<Data> = self.contexts.borrow().iter().filter_map(of).collect();
            let lineage = ndn_cert::shortest_lineage(&own);
            Ok(Anchor {
                context: own.last().unwrap().raw().clone(),
                lineage: lineage.iter().map(|d| d.raw().clone()).collect(),
            })
        })
    }
    fn adopt<'a>(&'a self, id: [u8; 16], a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>> {
        let copy = |d: &Data| Data::decode(d.raw().clone()).unwrap();
        let link = AnchorLink {
            namespace: a.link().namespace.clone(),
            context_data: a.link().context_data.as_ref().map(copy),
            ..*a.link()
        };
        let lineage: Vec<Data> = a.lineage().iter().map(copy).collect();
        let (keeps, contexts) = (Arc::clone(&self.keeps), self.contexts.clone());
        // It goes on, whether anybody waits for it or not.
        let taking = tokio::spawn(async move {
            let thinks = keeps.lock().thinks;
            match thinks {
                Some(t) => tokio::time::sleep(t).await,
                None => std::future::pending().await,
            }
            let keyring = Keyring::new();
            let taken = ndn_cert::adopt_introduced(&keyring, &link, &lineage, |_| Ok(()));
            let taken = taken.await.map_err(|e| no(5, &e.to_string()))?;
            let mut keeps = keeps.lock();
            if keeps.void.contains(&id) {
                return Err(no(6, "undone"));
            }
            keeps.by_id.insert(id, link.namespace.clone());
            let earlier = taken.earlier.iter().map(|s| s.data.raw().clone());
            let mut all = (**contexts.borrow()).clone();
            all.extend(earlier.chain([taken.data.raw().clone()]));
            contexts.send_replace(Arc::new(all));
            Ok(())
        });
        Box::pin(async move { taking.await.unwrap() })
    }
    fn unadopt(&self, id: [u8; 16]) -> BoxFuture<'_, Result<(), Refused>> {
        Box::pin(async move {
            let mut keeps = self.keeps.lock();
            keeps.by_id.remove(&id);
            keeps.void.insert(id);
            if keeps.unheard > 0 {
                keeps.unheard -= 1;
                return Err(no(4, "the answer is lost"));
            }
            Ok(())
        })
    }
    fn links<'a>(&'a self, command: &'a Bytes) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            self.links.pass().await;
            let left = self.no_links.load(Ordering::SeqCst);
            if left > 0 {
                self.no_links.store(left - 1, Ordering::SeqCst);
                self.table.end();
                return Err(no(3, "the links did not take it"));
            }
            let entries = self.table.apply(command)?;
            self.entries.lock().extend(entries);
            self.commands.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
    fn reach<'a>(
        &'a self,
        _: &'a Name,
        _: Option<SocketAddr>,
        _: Duration,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        self.ways.lock().push(true);
        Box::pin(async { Ok(()) })
    }
    fn known<'a>(&'a self, devices: &'a [(Name, LinkHint)]) -> BoxFuture<'a, Result<(), Refused>> {
        let mut known = self.known.lock();
        *known = (devices.to_vec(), known.1 + 1);
        Box::pin(async { Ok(()) })
    }
    fn release<'a>(&'a self, _: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        self.ways.lock().push(false);
        Box::pin(async { Ok(()) })
    }
    fn line_of<'a>(&'a self, _: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>> {
        Box::pin(async { Err(no(8, "nobody answers")) })
    }
    fn ask_about(&self, _: &Stranger, _: &Line) {}
    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<u64, Refused>> {
        Box::pin(async move {
            self.refreshed.lock().push(person.clone());
            if self.offline.load(Ordering::SeqCst) {
                return Err(no(8, "nobody answers"));
            }
            let said = self.fresh.lock().get(person).copied();
            let of = |wire: &Bytes| {
                let data = Data::decode(wire.clone()).unwrap();
                let (ctx, _) = ndn_cert::open_signed_context(&data).unwrap();
                (ctx.namespace() == person).then(|| ctx.version())
            };
            let kept = self.contexts.borrow().iter().filter_map(of).max();
            Ok(said.or(kept).unwrap())
        })
    }
    fn carry<'a>(
        &'a self,
        groups: &'a [Name],
        persons: &'a [Name],
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if let Some(e) = self.no_carry.lock().clone() {
                return Err(e);
            }
            if self
                .never
                .lock()
                .as_ref()
                .is_some_and(|g| groups.contains(g))
            {
                return Err(unfit("not this group"));
            }
            // As the links do.
            let octets: usize = groups.iter().map(|g| g.encode_to_tlv().len()).sum();
            if groups.len() > ndn_security::FOLLOWED_GROUPS_MAX
                || octets > ndn_security::FOLLOWED_OCTETS_MAX
            {
                return Err(unfit("too many groups"));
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

impl TestAgent {
    /// The person certified this device's key anew.
    pub(crate) async fn gets_certificate(&self, person: &Person) {
        *self.chain.lock() = vec![self.key.certified(&person.root).await];
        let role = self.events.lock().clone();
        if let Some(role) = role {
            role.send(Event::Chain).await.unwrap();
        }
    }

    /// The person's encryption key as it is now is held on this device too.
    pub(crate) fn gets_key(&self, person: &Person) {
        self.gets_secret(&person.enc.name, &person.enc.seed);
    }

    /// The encryption keys held on this device.
    pub(crate) fn secrets(&self) -> Vec<(Name, [u8; 32])> {
        let names = self.pib.list_secrets().unwrap();
        let of = |k: &Name| self.pib.secret(k).unwrap().unwrap()[..].try_into().unwrap();
        names.into_iter().map(|k| (k.clone(), of(&k))).collect()
    }

    pub(crate) fn gets_secret(&self, key: &Name, seed: &[u8; 32]) {
        self.pib.store_secret(key, seed).unwrap();
    }
}

impl World {
    pub(crate) async fn new() -> World {
        // It caches nothing: a packet comes only from somebody who has it.
        let config = EngineConfig {
            cs_capacity_bytes: 0,
            ..EngineConfig::default()
        };
        let (engine, shutdown) = EngineBuilder::new(config)
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .build()
            .await
            .unwrap();
        shutdown.detach();
        let mut people = BTreeMap::new();
        for who in ["alice", "bob", "carol", "dora"] {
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

    /// The network gives `who`'s trust context, and the certificate of their encryption key, as
    /// they are now, until the guard is dropped. Whoever doesn't ask for a fresh one is told of
    /// the first version, as a cache does.
    pub(crate) async fn publishes(&self, who: &str) -> (Node, ServeGuard, DropGuard) {
        let person = &self.people[who];
        let all: Vec<Data> = (person.contexts.iter())
            .chain([&person.enc_cert])
            .map(|wire| Data::decode(wire.clone()).unwrap())
            .collect();
        let newest = person.contexts.len() - 1;
        let up = CancellationToken::new();
        let node = Node::from_connection(self.engine.app_face(up.clone()).connection);
        let pointer = ndn_cert::rdr_metadata_name(&person.ns);
        let serve = node.serve(person.ns.clone(), move |ask, reply| {
            let s = ask.selectors();
            let answer = if *ask.name == pointer {
                let of = if s.must_be_fresh { newest } else { 0 };
                let at = all[of].name.encode_to_tlv();
                Some(DataBuilder::new(pointer.clone(), &at).sign_digest_sha256())
            } else {
                let mut found = (all.iter().rev()).filter(|d| {
                    *d.name == *ask.name || s.can_be_prefix && d.name.has_prefix(&ask.name)
                });
                found.next().map(|d| d.raw().clone())
            };
            async move {
                if let Some(wire) = answer {
                    reply.respond_bytes(wire).await.unwrap();
                }
            }
        });
        let guard = serve.await.unwrap();
        (node, guard, up.drop_guard())
    }

    /// Somebody has the packet `wire`, and gives it once `when`.
    pub(crate) async fn gives(
        &self,
        wire: Bytes,
        when: impl Fn() -> bool + Send + Sync + 'static,
    ) -> (Node, ServeGuard, DropGuard) {
        let name = Data::decode(wire.clone()).unwrap().name.as_ref().clone();
        let up = CancellationToken::new();
        let node = Node::from_connection(self.engine.app_face(up.clone()).connection);
        let serve = node.serve(name, move |_, reply| {
            let answer = when().then(|| wire.clone());
            async move {
                if let Some(wire) = answer {
                    reply.respond_bytes(wire).await.unwrap();
                }
            }
        });
        let guard = serve.await.unwrap();
        (node, guard, up.drop_guard())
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
        let pib = Arc::new(pib);
        let keyring = Arc::new(Keyring::new());
        let first = Data::decode(person.contexts[0].clone()).unwrap();
        let genesis = Genesis::open_stored(&first).await.unwrap();
        let (ctx, _) = ndn_cert::open_signed_context(&first).unwrap();
        keyring.adopt_genesis(&genesis, Arc::new(ctx)).unwrap();
        let sink: Sink = Box::new(|_, _, _| Box::pin(async { Ok(()) }));
        let table = Table::new(device.clone(), person.ns.clone(), clock, sink);
        let keeps = Keeps {
            thinks: Some(Duration::ZERO),
            ..Keeps::default()
        };
        let agent = TestAgent {
            me: Me {
                person: person.ns.clone(),
                device,
                key: key.name.clone(),
                public: key.raw(),
            },
            engine: self.engine.clone(),
            held: HeldPersonKeys::new(
                Arc::new(EncKeys::open(Arc::clone(&pib) as _)),
                keyring,
                person.ns.clone(),
                key.name.clone(),
            ),
            chain: Mutex::new(vec![key.certified(&person.root).await]),
            accepted: Mutex::default(),
            not_given: Mutex::default(),
            contexts: watch::Sender::new(self.contexts(knows)),
            events: Mutex::default(),
            marks: Mutex::default(),
            carried: Mutex::default(),
            no_carry: Mutex::default(),
            never: Mutex::default(),
            asked: AtomicU64::new(0),
            fresh: Mutex::default(),
            offline: AtomicBool::new(false),
            refreshed: Mutex::default(),
            keeps: Arc::new(Mutex::new(keeps)),
            table,
            no_links: AtomicU64::new(0),
            entries: Mutex::default(),
            ways: Mutex::default(),
            known: Mutex::default(),
            locked: AtomicBool::new(false),
            pib: Arc::clone(&pib),
            opens: Gate::default(),
            links: Gate::default(),
            signs: Arc::default(),
            signs_not: Arc::default(),
            opened: AtomicU64::new(0),
            commands: AtomicU64::new(0),
            passes: Mutex::default(),
            allowed: Mutex::default(),
            owns_most: AtomicU64::new(100),
            wishes: Mutex::default(),
            faces: Mutex::default(),
            key,
            _dir: dir,
        };
        Kept {
            person: person.ns.clone(),
            disk: Arc::default(),
            space: Arc::new(AtomicU64::new(100 << 30)),
            room: crate::service::ROOM,
            app_room: crate::service::APP_ROOM,
            on_battery: false,
            crowd: crate::service::CROWD,
            slow: false,
            after_kill: false,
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

fn used(disk: &Disk) -> u64 {
    let all = disk.under(&Name::root());
    all.iter().map(|(_, wire)| wire.len() as u64).sum()
}

impl Kept {
    /// So many octets go on the disk until it has less free than is kept free of what nobody
    /// asked for: a twentieth of 100 GiB, which is more than 2.
    pub(crate) fn leaves(&self, octets: u64) {
        let space = used(&self.disk) + (5 << 30) + octets;
        self.space.store(space, Ordering::SeqCst);
    }

    /// The disk, to write on while no service is open.
    pub(crate) fn disk(&self) -> Arc<dyn DataStore> {
        self.disk.mount(&Arc::default(), false)
    }

    pub(crate) fn agent(&self) -> &Arc<TestAgent> {
        &self.agent
    }

    pub(crate) fn device(&self) -> Name {
        self.agent.me.device.clone()
    }

    pub(crate) async fn open_as(&self, life: &Arc<Life>) -> Result<Dev, Refused> {
        let ds: Arc<dyn DataStore> = match self.after_kill {
            true => self.disk.mount_after_kill(life, self.slow),
            false => self.disk.mount(life, self.slow),
        };
        let agent = Arc::clone(&self.agent) as Arc<dyn Agent>;
        let (space, disk) = (Arc::clone(&self.space), Arc::clone(&self.disk));
        let measure = move || {
            let free = space.load(Ordering::SeqCst).saturating_sub(used(&disk));
            Ok((free, 100 << 30))
        };
        let of = Surroundings {
            clock,
            svs: svs(),
            joins: ndn_join::Config::default(),
            disk: Room {
                measure: Box::new(measure),
                keep_free: None,
            },
            room: self.room,
            app_room: self.app_room,
            leaves_after: self.on_battery.then_some(Duration::from_secs(60)),
            crowd: self.crowd,
        };
        Ok(Dev {
            service: Service::over(ds, agent, of).await?,
            kept: self.clone(),
            life: Arc::clone(life),
        })
    }

    pub(crate) async fn open(&self) -> Result<Dev, Refused> {
        self.open_as(&Arc::default()).await
    }

    /// So many octets are free on its disk from now on; how many were before.
    pub(crate) fn free(&self, octets: u64) -> u64 {
        let now = used(&self.disk);
        let before = self.space.swap(now + octets, Ordering::SeqCst);
        before.saturating_sub(now)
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
        self.create_for(id, crate::Sharing::Public, writers).await
    }

    /// The first rules of one for few, which [`list`](Self::list) is to follow.
    pub(crate) async fn create_shared(
        &self,
        id: &str,
        writers: &[Name],
    ) -> Result<PolicyId, Refused> {
        self.create_for(id, crate::Sharing::Shared, writers).await
    }

    async fn create_for(
        &self,
        id: &str,
        sharing: crate::Sharing,
        writers: &[Name],
    ) -> Result<PolicyId, Refused> {
        let me = self.service.parts();
        let root = ObjectRoot::derived(&self.kept.person, id.as_bytes());
        let p = crate::make::id_of(&self.kept.person, root.0, sharing);
        let oid = Oid {
            root,
            readable: p.pid.components()[1..].to_vec(),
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

    /// Only these persons read `p` from now on.
    pub(crate) async fn list(&self, p: &PolicyId, readers: &[Name]) -> Result<(), Refused> {
        let me = self.service.parts();
        let of = readers.iter().map(|person| Reader {
            person: person.clone(),
            from: From::Now,
        });
        let first = self.lists(p).await.is_empty();
        match first {
            true => me.access.create_list(p, of.collect()).await?,
            false => me.access.change_list(p, of.collect()).await?,
        };
        Ok(())
    }

    /// `person` is in `p` no more, and nothing of theirs stays.
    pub(crate) async fn lets_go(&self, p: &PolicyId, person: &Name) {
        let none = ndn_signer::StreamKey {
            key_digest: [1; 32],
            pid: p.pid.clone(),
            lane: 0,
        };
        let bound = ndn_policy::CutBound {
            held_before_ms: None,
            upto: vec![(none, 0)],
        };
        let me = self.service.parts();
        me.access.let_go(p, person, bound, &[]).await.unwrap();
    }

    /// The lists of `p` in force, by name.
    pub(crate) async fn lists(&self, p: &PolicyId) -> BTreeSet<Name> {
        let me = self.service.parts();
        let heads = me.policy.policy_heads(p).await.unwrap();
        heads.iter().filter_map(|v| me.policy.acl_of(v)).collect()
    }

    /// `person` may write in `p` from now on.
    pub(crate) async fn let_write(
        &self,
        p: &PolicyId,
        person: &Name,
    ) -> Result<VersionName, Refused> {
        let me = self.service.parts();
        let (_, mut body) = me.policy.merge_base(p).await?;
        body.writers.push(person.clone());
        body.writers.sort();
        let ledger = me.objects.ledger();
        let claim = ledger.claim(me.objects.key_digest(), &p.pid, [1; 16]);
        me.policy.change(&claim.await?, p, body).await
    }

    pub(crate) async fn put(
        &self,
        p: &PolicyId,
        path: &str,
        parents: &[VersionName],
        value: &str,
    ) -> Result<VersionName, Refused> {
        let head = self.in_force(p).await?;
        self.draft(Draft {
            oid: Some(oid(p, path)),
            kind: KIND_DATA_MIN,
            parents: parents.to_vec(),
            claim: self.claim(&head).await?,
            policy: Some(head),
            value: Value::Plain(Bytes::copy_from_slice(value.as_bytes())),
            path: None,
        })
        .await
    }

    /// A new object at `path` for the readers of `p` alone.
    pub(crate) async fn seal(
        &self,
        p: &PolicyId,
        path: &str,
        value: impl AsRef<[u8]>,
    ) -> VersionName {
        let me = self.service.parts();
        let head = self.in_force(p).await.unwrap();
        let root = me.objects.reserve_sealed_root().unwrap();
        let sealed = me.access.seal(&head, root, value.as_ref()).await;
        let ndn_access::Sealed::Value(value) = sealed.unwrap() else {
            panic!("it waits for something");
        };
        let path: Name = path.parse().unwrap();
        let path = me.access.seal_path(&value, root, &path).await.unwrap();
        let draft = Draft {
            oid: Some(Oid {
                root,
                readable: Vec::new(),
            }),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            claim: self.claim(&head).await.unwrap(),
            policy: Some(head),
            value,
            path: Some(path),
        };
        self.draft(draft).await.unwrap()
    }

    async fn in_force(&self, p: &PolicyId) -> Result<VersionName, Refused> {
        let heads = self.service.parts().policy.policy_heads(p).await?;
        let head = heads.first().cloned();
        head.ok_or_else(|| no(9, "no policy in force"))
    }

    async fn claim(&self, head: &VersionName) -> Result<ndn_signer::Claim, Refused> {
        let me = self.service.parts();
        let ledger = me.objects.ledger();
        let pid = head.pid();
        ledger.claim(me.objects.key_digest(), &pid, [1; 16]).await
    }

    async fn draft(&self, draft: Draft) -> Result<VersionName, Refused> {
        let me = self.service.parts();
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
        self.kept.agent().hangs_up();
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
