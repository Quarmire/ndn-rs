//! Notices (M2; `docs/specs/notice.md`).
//!
//! Every policy has one sync group. A device that writes under the policy signs numbered
//! notices, each listing the full names of new versions; a device that follows the group
//! fetches what they name. A notice decides nothing: whether a version counts is
//! `ndn-policy`'s verdict alone.

mod follow;
mod log;
mod owed;
mod publish;
mod refusal;
mod rt;
mod serve;
pub mod wire;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{Connection, RouteNews};
use ndn_object::{Net, Objects};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{MayAnnounce, Policy, PolicyId, Signer};
use ndn_refusal::{NextStep, Refused};
use ndn_security::{KeyRole, Validator};
use ndn_signer::PacketSigner;
use ndn_sync::{
    DataStore, MultiSvs, ObservedState, ProducerVouch, SvsConfig, SyncHandle, spawn_multi_svs,
};
use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::follow::Claim;
use crate::log::Log;
use crate::owed::Queue;
use crate::rt::Instant;

pub use ndn_policy::Changed;
pub use wire::{Notice, group_of};

/// The devices one group's state vector holds beside this one.
const PRODUCERS_MAX: usize = 64;
/// Of these, the devices with an accepted notice that keep their place, and per person.
const VOUCHED_MAX: usize = 48;
const VOUCHED_PER_PERSON: usize = 8;
/// Alerts not taken yet.
const ALERTS_MAX: usize = 64;
/// The objects `take_changed` lists; past it, everything.
const CHANGED_MAX: usize = 4_096;

/// A path that comes up has its groups told at most this often, and so many groups at once.
const PATHS_EVERY: Duration = Duration::from_secs(1);
/// How often changes end the pauses in one group, in how long: a peer whose link comes and goes
/// makes nobody ask all the time for what nobody has.
const EASED_MAX: usize = 4;
const EASED_IN: Duration = Duration::from_secs(64);
const PATHS_AT_ONCE: usize = 32;

/// What the host does with trust contexts, which have their own sync group.
pub trait Contexts: Send + Sync {
    /// The trust context or cut manifest `name` is wanted: by its name, or as a held copy of
    /// one of these devices.
    fn want(&self, name: &Name, sources: Vec<Name>);
    /// The signed versions of `person`'s trust context held, to give to others.
    fn held(&self, person: &Name) -> Vec<Bytes>;
}

/// How the notices run.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// The groups' timing; what depends on the group is set at the join.
    pub svs: SvsConfig,
    /// Make no notice yet ([`Notices::hold`]).
    pub hold: bool,
}

/// What the host should look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoticeAlert {
    /// The device signed two notices of this number: it was restored from a backup, or its key
    /// was copied.
    Forked { device: Name, seq: u64 },
}

/// How a followed collection stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Devices with an accepted notice.
    pub devices: usize,
    /// What is still asked for, of every writer together; not a promise that nothing else is
    /// missing. A certificate held versions wait for counts for as long as nobody gives it, and
    /// of a gap in a device's notices at most 65 numbers.
    pub owed: usize,
    /// Held versions that wait for something to be judged.
    pub unproven: usize,
    /// Policy versions the owner's notices name that are not held.
    pub policy_missing: usize,
    pub on_hold: bool,
}

/// What `take_changed` gives the host.
#[derive(Debug)]
struct ChangeList {
    all: bool,
    order: Vec<(PolicyId, Name)>,
    members: HashSet<(PolicyId, Name)>,
}

impl ChangeList {
    fn add(&mut self, c: Changed) {
        match c {
            Changed::All => self.all = true,
            Changed::These(v) => {
                for x in v {
                    if self.members.insert(x.clone()) {
                        self.order.push(x);
                    }
                }
                self.all |= self.order.len() > CHANGED_MAX;
            }
        }
        if self.all {
            self.order.clear();
            self.members.clear();
        }
    }
}

/// Per device, when its last notice was accepted (a count).
type Accepted = HashMap<Name, u64>;

/// One followed collection.
struct Group {
    p: PolicyId,
    gid: [u8; 16],
    /// Each device's held notices.
    logs: BTreeMap<Name, Log>,
    /// Whether the device of each notice-signing key may announce, as last asked.
    may: HashMap<Name, MayAnnounce>,
    /// The same of this device's own key.
    own: MayAnnounce,
    /// Who may announce now: `O`, and the writers once the policy is known.
    announcers: BTreeSet<Name>,
    on_hold: bool,
    accepted: Accepted,
    /// The devices the sync driver keeps a place for.
    vouched: Arc<Mutex<HashSet<Name>>>,
    publish: publish::State,
    claims: BTreeMap<Name, Claim>,
    /// Per (person charged, device or writer): what is owed.
    owed: BTreeMap<(Name, Name), Queue>,
    /// Names the host wants ([`Notices::want`]), and the device that told it of each.
    asked: BTreeMap<Name, Option<Name>>,
    /// Copies, by implicit digest, taken or refused for good in this run.
    settled: HashSet<[u8; 32]>,
    /// The contexts the host was asked for since the last adoption, and how many devices
    /// announced then.
    contexts: HashMap<Name, usize>,
    /// Something changed that may bring what is paused; and when pauses were last ended so.
    ease: bool,
    eased: VecDeque<Instant>,
    /// The device whose copy last served each announcer.
    best: HashMap<Name, Option<Name>>,
    /// What the vectors heard say of each device: read for this one's own number.
    observed: Option<Arc<ObservedState>>,
    acks: mpsc::UnboundedSender<(Name, u64)>,
    left: CancellationToken,
}

impl Group {
    fn may(&self, key: &Name) -> MayAnnounce {
        self.may.get(key).copied().unwrap_or(MayAnnounce::NotYet)
    }

    /// Whether some key of `device` may announce.
    fn heard(&self, device: &Name) -> bool {
        self.logs.get(device).is_some_and(|l| {
            l.keys()
                .into_iter()
                .any(|k| self.may(k) == MayAnnounce::Yes)
        })
    }

    /// Whether what is owed for `device` (or, being `person` itself, what a writer's versions
    /// wait for) is asked: what the notices of a device that may no longer announce still owe
    /// is not.
    fn asks_for(&self, person: &Name, device: &Name) -> bool {
        person == device || self.heard(device)
    }

    /// The announcing person `device` is of: the nearest above it, as one person may be named
    /// under another.
    fn person_of(&self, device: &Name) -> Option<Name> {
        (self.announcers.iter())
            .filter(|w| device.has_prefix(w))
            .max_by_key(|w| w.len())
            .cloned()
    }

    /// The devices the vectors heard name above what is held of them and nobody claimed: whom
    /// this device didn't know to be a writer's when it heard them.
    fn unclaimed(&self) -> Vec<(Name, u64)> {
        let seen = self.observed.as_ref().map(|o| o.snapshot());
        (seen.into_iter().flatten())
            .filter(|(d, _, seq)| !self.claims.contains_key(d) && *seq > self.highest(d))
            .map(|(d, _, seq)| (d, seq))
            .collect()
    }

    /// Whether some device of `person` is heard.
    fn knows(&self, person: &Name) -> bool {
        (self.logs.keys()).any(|d| self.heard(d) && self.person_of(d).as_ref() == Some(person))
    }

    /// Whether a path to `prefix` leads to somebody who may announce here.
    fn led_by(&self, prefix: &Name) -> bool {
        let of = |w: &Name| w.has_prefix(prefix) || prefix.has_prefix(w);
        self.announcers.iter().any(of)
    }

    /// When the pauses may end for a change that waits.
    fn eases_at(&self, now: Instant) -> Option<Instant> {
        let full = self.eased.len() >= EASED_MAX;
        let from = full.then(|| self.eased.front().map(|at| *at + EASED_IN));
        self.ease.then(|| from.flatten().unwrap_or(now))
    }

    /// End the pauses for a change since: whatever is in flight is asked for once more too, as
    /// it may have gone out before.
    fn ends_pauses(&mut self, now: Instant) {
        if self.eases_at(now).is_none_or(|at| at > now) {
            return;
        }
        self.ease = false;
        let mut any = false;
        for c in self.claims.values_mut() {
            any |= c.ease();
        }
        for q in self.owed.values_mut() {
            any |= q.ease();
        }
        if any {
            if self.eased.len() >= EASED_MAX {
                self.eased.pop_front();
            }
            self.eased.push_back(now);
        }
    }

    /// Accepted devices that may announce, the latest heard first.
    fn devices(&self) -> Vec<Name> {
        let mut out: Vec<(u64, &Name)> = (self.logs.keys())
            .filter(|d| self.heard(d))
            .map(|d| (self.accepted.get(d).copied().unwrap_or(0), d))
            .collect();
        out.sort_by(|a, b| b.cmp(a));
        out.into_iter().map(|(_, d)| d.clone()).collect()
    }

    /// Per notice-signing key: the device, the key, and the full name of its highest notice.
    fn signed(&self) -> Vec<(Name, Name, Name)> {
        let mut out = Vec::new();
        for (d, log) in &self.logs {
            for key in log.keys() {
                if let Some((seq, digest)) = log.last_by(key) {
                    let at = Notice::name_of(d, &self.gid, seq).append_implicit_digest(digest);
                    out.push((d.clone(), key.clone(), at));
                }
            }
        }
        out
    }

    /// Take in who may announce now. Whether anything moved.
    fn stand(&mut self, s: Standing) -> bool {
        let mut moved = s.own != self.own || s.announcers != self.announcers;
        for (key, m) in s.may {
            moved |= self.may.insert(key, m) != Some(m);
        }
        self.own = s.own;
        self.on_hold = s.on_hold;
        self.announcers = s.announcers;
        if moved {
            self.logs.values_mut().for_each(Log::stir);
            self.vouch();
        }
        moved
    }

    /// Give the sync driver its places: at most 8 devices per person, those heard last, and 48
    /// in all, the owner's first, then persons in turn.
    fn vouch(&self) {
        let mut per: BTreeMap<Name, VecDeque<Name>> = BTreeMap::new();
        for d in self.devices() {
            if let Some(w) = self.person_of(&d) {
                let of = per.entry(w).or_default();
                if of.len() < VOUCHED_PER_PERSON {
                    of.push_back(d);
                }
            }
        }
        let mut out: HashSet<Name> = per.remove(&self.p.owner).into_iter().flatten().collect();
        while out.len() < VOUCHED_MAX && !per.is_empty() {
            per.retain(|_, of| {
                if out.len() < VOUCHED_MAX {
                    out.extend(of.pop_front());
                }
                !of.is_empty()
            });
        }
        *self.vouched.lock() = out;
    }
}

/// Who may announce in a group, as asked of the policy.
struct Standing {
    may: Vec<(Name, MayAnnounce)>,
    own: MayAnnounce,
    on_hold: bool,
    announcers: BTreeSet<Name>,
}

struct State {
    groups: BTreeMap<PolicyId, Group>,
    hold: bool,
    alerts: VecDeque<NoticeAlert>,
    changed: ChangeList,
    /// A context was adopted, or something came: judge again.
    judge: bool,
    /// Who may announce is to be asked again.
    weigh: bool,
    /// The admission number the policy last judged at.
    admitted: u64,
    /// Notices accepted so far, across restarts of a group's order.
    count: u64,
    asks: follow::Asks,
}

struct Inner {
    policy: Arc<Policy>,
    objects: Arc<Objects>,
    signer: Arc<dyn PacketSigner>,
    validator: Arc<Validator>,
    net: Net,
    sync: Arc<dyn Connection>,
    svs: MultiSvs,
    records: Arc<dyn DataStore>,
    contexts: Arc<dyn Contexts>,
    /// This device, its person, and its key as the policy knows signers.
    device: Name,
    person: Name,
    me: Signer,
    cfg: SvsConfig,
    st: Mutex<State>,
    /// One turn at a time, and joins between them.
    busy: tokio::sync::Mutex<()>,
    /// The certificates kept for others in this run.
    kept: Mutex<HashSet<Name>>,
    /// The owners whose groups the sync connection registered.
    registered: Mutex<BTreeSet<Name>>,
    wake: Notify,
    /// Something was announced, or failed to be.
    told: Notify,
    lease: Mutex<Option<Lease>>,
    stop: CancellationToken,
}

/// The stores a `Notices` runs on in this process: a second one would number the same notices.
static OPEN: LazyLock<Mutex<HashSet<usize>>> = LazyLock::new(Mutex::default);

/// The right to number the notices of one store, given back when dropped.
struct Lease(usize);

impl Lease {
    fn take(objects: &Arc<Objects>) -> Option<Lease> {
        let at = Arc::as_ptr(objects) as usize;
        // A `Lease` made and dropped would give back the other one's.
        OPEN.lock().insert(at).then(|| Lease(at))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        OPEN.lock().remove(&self.0);
    }
}

/// Tells of this device's versions and follows other devices', in the groups joined.
pub struct Notices {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Notices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notices")
            .field("device", &self.inner.device)
            .finish_non_exhaustive()
    }
}

impl Drop for Notices {
    fn drop(&mut self) {
        self.inner.stop.cancel();
    }
}

/// `/localhost/ndn-notice/<kind>/<gid>[/<device Name TLV>]`.
fn record(kind: &str, gid: &[u8; 16], device: Option<&Name>) -> Name {
    let n = Name::root()
        .append("localhost")
        .append("ndn-notice")
        .append(kind)
        .append(gid);
    match device {
        Some(d) => n.append_component(NameComponent::generic(d.encode_to_tlv())),
        None => n,
    }
}

/// The number a record holds.
fn number(at: &Name, v: &Bytes) -> Result<u64, Refused> {
    <[u8; 8]>::try_from(v.as_ref())
        .map(u64::from_be_bytes)
        .map_err(|_| refusal::local(format_args!("the record {at} is damaged")))
}

impl Notices {
    /// Notices for `device`, whose versions `objects` signs with `signer`, judged by `policy`
    /// over `validator`. `net` asks for what is owed; `sync` is a connection of its own for the
    /// groups' Sync Interests; `records` keeps which devices were heard and what was announced,
    /// neither of them evidence.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        policy: Arc<Policy>,
        objects: Arc<Objects>,
        signer: Arc<dyn PacketSigner>,
        validator: Arc<Validator>,
        net: Net,
        sync: Arc<dyn Connection>,
        records: Arc<dyn DataStore>,
        contexts: Arc<dyn Contexts>,
        device: Name,
        cfg: Config,
    ) -> Result<Arc<Self>, Refused> {
        let person = objects.writer().clone();
        if !validator.anchor_required(&person) {
            return Err(refusal::local(
                "the validator accepts a signature without walking to a trust anchor, so anybody \
                 could sign notices; open it without accept_signed",
            ));
        }
        Notice::parse_name(&Notice::name_of(&device, &[0; 16], 1))?;
        if !device.has_prefix(&person) || !signer.key().has_prefix(&device) {
            return Err(refusal::local(format_args!(
                "the device {device}, its key {} and its person {person} do not lie one under the \
                 other",
                signer.key()
            )));
        }
        let lease = Lease::take(&objects).ok_or_else(|| {
            refusal::local(
                "notices are open on this store already, and two would number the same notices; \
                 use the open one, or close it first",
            )
        })?;
        let me = Signer {
            key: signer.key().clone(),
            device: device.clone(),
            person: person.clone(),
            key_digest: objects.key_digest(),
        };
        let stop = CancellationToken::new();
        let (out_tx, out_rx) = mpsc::channel(256);
        let (in_tx, in_rx) = mpsc::channel(256);
        let svs = spawn_multi_svs(device.clone(), out_tx, in_rx);
        let inner = Arc::new(Inner {
            policy,
            objects,
            signer,
            validator,
            net,
            sync,
            svs,
            records,
            contexts,
            device,
            person,
            me,
            cfg: cfg.svs,
            st: Mutex::new(State {
                groups: BTreeMap::new(),
                hold: cfg.hold,
                alerts: VecDeque::new(),
                changed: ChangeList {
                    all: true,
                    order: Vec::new(),
                    members: HashSet::new(),
                },
                judge: true,
                weigh: true,
                admitted: 0,
                count: 0,
                asks: follow::Asks::default(),
            }),
            busy: tokio::sync::Mutex::default(),
            kept: Mutex::default(),
            registered: Mutex::default(),
            wake: Notify::new(),
            told: Notify::new(),
            lease: Mutex::new(Some(lease)),
            stop: stop.clone(),
        });
        inner.keep_own_certificates()?;
        inner.load_certificates()?;
        inner.pump(out_rx, in_tx);
        let weak = Arc::downgrade(&inner);
        inner.validator.keyring().on_adoption(move |context| {
            if let Some(i) = weak.upgrade() {
                {
                    let mut st = i.st.lock();
                    st.judge = true;
                    st.weigh = true;
                    for g in st.groups.values_mut() {
                        g.contexts.clear();
                        g.owed.values_mut().for_each(Queue::unpark);
                        let theirs = |d: &Name| d.has_prefix(context.namespace());
                        (g.claims.iter_mut().filter(|(d, _)| theirs(d)))
                            .for_each(|(_, c)| c.afresh());
                    }
                }
                i.wake.notify_one();
            }
        });
        rt::spawn(Arc::clone(&inner).run());
        Ok(Arc::new(Notices { inner }))
    }

    /// Follow `p` and announce this device's versions of it. For another person's collection
    /// the host marks [`group_of`] on its forwarder first. A no-op when joined already.
    pub async fn join(&self, p: &PolicyId) -> Result<(), Refused> {
        let i = &self.inner;
        if p.owner.is_host_scoped() {
            return Err(refusal::host_scoped(&p.owner));
        }
        let _turn = i.busy.lock().await;
        if i.st.lock().groups.contains_key(p) {
            return Ok(());
        }
        i.register(&p.owner).await?;
        // An own notice stored and not synced must not be announced by the number joined with.
        i.objects.store().barrier().await?;
        let gid = wire::gid_of(p);
        let (logs, accepted) = i.read_logs(&gid)?;
        let own_at = record("own", &gid, None);
        let announced_to = match i.records.get(&own_at) {
            Some(v) => number(&own_at, &v)?,
            None => 0,
        };
        let vouched: Arc<Mutex<HashSet<Name>>> = Arc::default();
        let (acks, ack_rx) = mpsc::unbounded_channel();
        let left = i.stop.child_token();
        let mut g = Group {
            p: p.clone(),
            gid,
            logs,
            may: HashMap::new(),
            own: MayAnnounce::NotYet,
            announcers: BTreeSet::from([p.owner.clone()]),
            on_hold: false,
            accepted,
            vouched: Arc::clone(&vouched),
            publish: publish::State::from(announced_to),
            claims: BTreeMap::new(),
            owed: BTreeMap::new(),
            asked: BTreeMap::new(),
            settled: HashSet::new(),
            contexts: HashMap::new(),
            ease: false,
            eased: VecDeque::new(),
            best: HashMap::new(),
            observed: None,
            acks,
            left: left.clone(),
        };
        let w = i.weigh(p, g.signed()).await;
        g.stand(w);
        g.publish.announced = g
            .logs
            .get(&i.device)
            .and_then(|l| l.end(|k| g.may(k)))
            .map_or(0, |(s, _)| s);
        g.vouch();
        let handle = i
            .svs
            .join(
                group_of(p),
                SvsConfig {
                    local_seq: g.publish.announced,
                    auto_ack: false,
                    max_producers: PRODUCERS_MAX,
                    vouch: Some(ProducerVouch(Arc::new(move |d| vouched.lock().contains(d)))),
                    ..i.cfg.clone()
                },
            )
            .await
            .ok_or_else(|| refusal::local("the sync driver stopped, or has this group already"))?;
        g.observed = handle.observed_shared();
        for d in g.vouched.lock().iter() {
            if let Some((s, _)) = g.logs.get(d).and_then(|l| l.highest(|k| g.may(k))) {
                let _ = g.acks.send((d.clone(), s));
            }
        }
        rt::spawn(Arc::clone(i).listen(p.clone(), handle, ack_rx, left));
        {
            let mut st = i.st.lock();
            st.count = st
                .count
                .max(g.accepted.values().copied().max().unwrap_or(0));
            g.publish.check_all = true;
            st.groups.insert(p.clone(), g);
            st.judge = true;
        }
        i.requeue(p).await;
        i.wake.notify_one();
        Ok(())
    }

    /// Stop following `p`: nothing more is asked or announced, and what is held stays.
    pub async fn leave(&self, p: &PolicyId) {
        let i = &self.inner;
        let _turn = i.busy.lock().await;
        let gone = i.st.lock().groups.remove(p);
        if let Some(g) = gone {
            g.left.cancel();
            i.svs.leave(group_of(p)).await;
        }
        i.told.notify_waiters();
    }

    /// While `on`, no notice is made: the owner's revocation run holds them back until the
    /// context that revokes the key is about to be published.
    pub fn hold(&self, on: bool) {
        self.inner.st.lock().hold = on;
        self.inner.wake.notify_one();
    }

    /// Wait until every version of `p` this device signed and stored before the call is
    /// announced. While notices are held back it waits for that too.
    pub async fn announced(&self, p: &PolicyId) -> Result<(), Refused> {
        let i = &self.inner;
        let until = *i.objects.store().admissions().borrow();
        i.wake.notify_one();
        loop {
            let told = i.told.notified();
            tokio::pin!(told);
            told.as_mut().enable();
            {
                let mut st = i.st.lock();
                let hold = st.hold;
                let Some(g) = st.groups.get_mut(p) else {
                    return Err(refusal::local(format_args!(
                        "the collection {} of {} is not joined",
                        p.pid, p.owner
                    )));
                };
                if g.publish.covers(until) {
                    return Ok(());
                }
                if let Some(e) = g.publish.failed() {
                    return Err(e);
                }
                if g.own == MayAnnounce::No && !hold {
                    return Err(refusal::not_announcer(&i.device));
                }
            }
            tokio::select! {
                () = told => {}
                () = i.stop.cancelled() => {
                    return Err(refusal::local("the notices were closed"));
                }
            }
        }
    }

    /// The ways to other devices changed: what a link carries, or who may be asked over it. What
    /// brought nothing so far is asked for again now, and not after its pause.
    pub fn ways_changed(&self) {
        self.inner.ease(|_| true);
    }

    /// Version Names to fetch, held or known by name or not (`ndn-access`'s `Unproven.want`); a
    /// trust context among them goes to the host's [`Contexts`]. A key packet's prefix is
    /// ignored: every key packet its group names is fetched anyway.
    pub fn want(&self, p: &PolicyId, names: &[Name]) {
        self.wanted(p, names, None);
    }

    /// As [`want`](Self::want), when the device `by` told of `names`: each is asked of it first,
    /// as a held copy, though it was not heard in the group yet.
    pub fn want_from(&self, p: &PolicyId, names: &[Name], by: &Name) {
        self.wanted(p, names, Some(by));
    }

    fn wanted(&self, p: &PolicyId, names: &[Name], by: Option<&Name>) {
        let i = &self.inner;
        {
            let mut st = i.st.lock();
            if let Some(g) = st.groups.get_mut(p) {
                for n in names {
                    let of = g.asked.entry(n.clone()).or_default();
                    *of = by.cloned().or_else(|| of.take());
                }
            }
            st.judge = true;
        }
        i.wake.notify_one();
    }

    /// The network with the devices announcing in `p` as further sources, for
    /// `Objects::value`.
    pub fn net(&self, p: &PolicyId) -> Net {
        let mut of = self.devices(p);
        of.truncate(follow::OTHERS_MAX);
        self.inner.net.with_sources(of)
    }

    /// The other devices announcing in `p`, the latest heard first.
    pub fn devices(&self, p: &PolicyId) -> Vec<Name> {
        let st = self.inner.st.lock();
        let mut of = st.groups.get(p).map(Group::devices).unwrap_or_default();
        of.retain(|d| *d != self.inner.device);
        of
    }

    pub fn status(&self, p: &PolicyId) -> Status {
        let unproven = self.inner.policy.unproven(p);
        let st = self.inner.st.lock();
        let Some(g) = st.groups.get(p) else {
            return Status::default();
        };
        let policies = |q: &Queue| {
            q.versions()
                .filter(|n| wire::version_of(n).is_some_and(|(v, _)| v.keyword() == b"pol"))
                .count()
        };
        Status {
            devices: g.devices().len(),
            owed: (g.owed.iter())
                .filter(|((w, d), _)| g.asks_for(w, d))
                .map(|(_, q)| q.len())
                .sum(),
            unproven,
            policy_missing: (g.owed.iter())
                .filter(|((w, _), _)| *w == p.owner)
                .map(|(_, q)| policies(q))
                .sum(),
            on_hold: g.on_hold,
        }
    }

    /// The alerts since the last call, at most 64, the oldest dropped first.
    pub fn take_alerts(&self) -> Vec<NoticeAlert> {
        self.inner.st.lock().alerts.drain(..).collect()
    }

    /// The objects of which a version became valid or stopped being valid since the last call:
    /// what `Policy::take_changed` tells, which these notices empty.
    pub fn take_changed(&self) -> Changed {
        let mut st = self.inner.st.lock();
        let c = &mut st.changed;
        if std::mem::take(&mut c.all) {
            return Changed::All;
        }
        c.members.clear();
        Changed::These(std::mem::take(&mut c.order))
    }

    /// [`Policy::changes`], ticking once more when a change is in
    /// [`take_changed`](Self::take_changed)'s queue: for every `pol`, `acl` or `key` version
    /// admitted, every object changed and every hold that begins or ends, whether anybody
    /// empties the queue or not.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.inner.policy.changes()
    }

    /// This device's certificate was renewed: it is kept for others to have from here.
    pub async fn renewed(&self) -> Result<(), Refused> {
        self.inner.keep_own_certificates()?;
        let mut st = self.inner.st.lock();
        st.weigh = true;
        st.judge = true;
        drop(st);
        self.inner.wake.notify_one();
        Ok(())
    }

    /// Stop, once the turn under way has ended; what was announced is durable already.
    pub async fn close(&self) -> Result<(), Refused> {
        let i = &self.inner;
        i.stop.cancel();
        let _turn = i.busy.lock().await;
        i.svs.shutdown();
        i.svs.ended().cancelled().await;
        let owners = std::mem::take(&mut *i.registered.lock());
        let sync = Arc::clone(&i.sync);
        // The connection may be kept, and nobody reads it any more. A forwarder that is slow to
        // answer holds up nothing here.
        rt::spawn(async move {
            for owner in owners {
                let _ = sync.unregister_prefix(&sync_of(&owner)).await;
            }
        });
        i.objects.store().barrier().await?;
        i.lease.lock().take();
        Ok(())
    }
}

/// Under it lie the Sync groups of `owner`'s collections.
fn sync_of(owner: &Name) -> Name {
    owner
        .clone()
        .append_component(NameComponent::keyword(Bytes::from_static(b"sync")))
}

impl Inner {
    /// Carry the groups' Sync Interests between the driver and its connection.
    fn pump(self: &Arc<Self>, mut out: mpsc::Receiver<Bytes>, into: mpsc::Sender<Bytes>) {
        let (sync, stop) = (Arc::clone(&self.sync), self.stop.clone());
        rt::spawn(async move {
            while let Some(p) =
                tokio::select! { p = out.recv() => p, () = stop.cancelled() => None }
            {
                if sync.send(p).await.is_err() {
                    break;
                }
            }
        });
        let i = Arc::clone(self);
        rt::spawn(async move {
            while let Some(p) = tokio::select! {
                p = i.sync.recv() => p,
                () = i.stop.cancelled() => None,
            } {
                if into.send(p).await.is_err() {
                    break;
                }
                // The driver tells nothing of an entry that names this device; look for one.
                i.wake.notify_one();
            }
        });
        rt::spawn(Arc::clone(self).tell_new_paths());
    }

    /// Tell a group what this device has as soon as a path to it comes up, not at the next
    /// period: what either side told meanwhile was lost, and whoever has more answers.
    async fn tell_new_paths(self: Arc<Self>) {
        let Some(mut routes) = self.sync.routes() else {
            return;
        };
        while let Some(first) = tokio::select! {
            r = routes.next() => r,
            () = self.stop.cancelled() => None,
        } {
            let mut news = vec![first];
            while let Some(more) = routes.next_ready() {
                news.push(more);
            }
            self.ease(|g| {
                news.iter().any(|n| match n {
                    RouteNews::Up(prefix) => g.led_by(prefix),
                    RouteNews::Missed => true,
                })
            });
            let mut groups: Vec<Name> = self.st.lock().groups.keys().map(group_of).collect();
            groups.retain(|g| {
                news.iter().any(|n| match n {
                    RouteNews::Up(prefix) => g.has_prefix(prefix),
                    RouteNews::Missed => true,
                })
            });
            for some in groups.chunks(PATHS_AT_ONCE) {
                for g in some {
                    self.svs.announce(g.clone()).await;
                }
                // What comes up meanwhile waits in the stream.
                tokio::select! {
                    () = rt::sleep(PATHS_EVERY) => {}
                    () = self.stop.cancelled() => return,
                }
            }
        }
    }

    /// Something changed that may bring what the groups `of` still lack.
    fn ease(&self, of: impl Fn(&Group) -> bool) {
        for g in self.st.lock().groups.values_mut().filter(|g| of(g)) {
            g.ease = true;
        }
        self.wake.notify_one();
    }

    /// Ask the forwarder for `<O>/32=sync`, once per owner.
    async fn register(&self, owner: &Name) -> Result<(), Refused> {
        if self.registered.lock().contains(owner) {
            return Ok(());
        }
        let prefix = sync_of(owner);
        self.sync.register_prefix(&prefix).await.map_err(|e| {
            refusal::local(format_args!(
                "the forwarder did not take {prefix} ({e}); check this program's rights to it"
            ))
        })?;
        self.registered.lock().insert(owner.clone());
        Ok(())
    }

    /// Hand the driver what is confirmed, and take what it hears.
    async fn listen(
        self: Arc<Self>,
        p: PolicyId,
        mut handle: SyncHandle,
        mut acks: mpsc::UnboundedReceiver<(Name, u64)>,
        left: CancellationToken,
    ) {
        loop {
            tokio::select! {
                () = left.cancelled() => return,
                u = handle.recv() => {
                    let Some(u) = u else { return };
                    self.claimed(&p, &u.name, u.high_seq);
                }
                a = acks.recv() => {
                    let Some((d, seq)) = a else { return };
                    let _ = handle.ack(&d.to_string(), seq).await;
                }
            }
        }
    }

    /// The notices held in the group `gid`, and when each device was last heard.
    fn read_logs(&self, gid: &[u8; 16]) -> Result<(BTreeMap<Name, Log>, Accepted), Refused> {
        let mut accepted = Accepted::new();
        let prefix = record("dev", gid, None);
        for (at, v) in self.records.scan_under(&prefix, 0) {
            let device = at
                .components()
                .last()
                .and_then(|c| Name::decode_from_tlv(c.value.clone()).ok())
                .ok_or_else(|| refusal::local(format_args!("the record {at} is damaged")))?;
            accepted.insert(device, number(&at, &v)?);
        }
        let mut logs = BTreeMap::new();
        for d in accepted.keys().chain([&self.device]) {
            let mut log = Log::default();
            for full in self.objects.store().held(&Notice::prefix_of(d, gid)) {
                let Some(wire) = self.objects.store().fetch(&full)? else {
                    continue;
                };
                let (n, h) = log::read(&wire).map_err(|e| {
                    refusal::local(format_args!(
                        "the stored notice {full} is damaged ({})",
                        e.why
                    ))
                })?;
                log.insert(n.seq, h, |_| MayAnnounce::NotYet);
            }
            logs.insert(d.clone(), log);
        }
        // Recorded, and killed before its notice was stored: not heard.
        accepted.retain(|d, _| !logs[d].is_empty());
        logs.retain(|_, l| !l.is_empty());
        Ok((logs, accepted))
    }

    /// Who may announce in `p` now; `signed`: a notice of each key ([`Group::signed`]).
    async fn weigh(&self, p: &PolicyId, signed: Vec<(Name, Name, Name)>) -> Standing {
        let mut may = Vec::with_capacity(signed.len());
        for (device, key, at) in signed {
            let answer = match self.objects.store().fetch(&at) {
                Ok(Some(w)) => self.may_announce(p, &device, &w).await,
                _ => MayAnnounce::NotYet,
            };
            may.push((key, answer));
        }
        let mut announcers = BTreeSet::from([p.owner.clone()]);
        if let Ok(m) = self.policy.members(p).await {
            announcers.extend(m.writers);
        }
        Standing {
            may,
            own: (self.policy.may_announce(p, &self.me).await).unwrap_or(MayAnnounce::NotYet),
            on_hold: self.policy.on_hold(p).await.unwrap_or(true),
            announcers,
        }
    }

    /// Whether the signer of the held notice `wire` of `device` may announce in `p`.
    async fn may_announce(&self, p: &PolicyId, device: &Name, wire: &Bytes) -> MayAnnounce {
        match self.policy.authenticate_packet(wire).await {
            Ok(s) if s.device == *device => self
                .policy
                .may_announce(p, &s)
                .await
                .unwrap_or(MayAnnounce::NotYet),
            Ok(_) => MayAnnounce::No,
            Err(e) if e.reason.next() == NextStep::AskOwner => MayAnnounce::No,
            Err(_) => MayAnnounce::NotYet,
        }
    }

    /// Whether this device is one of `owner`'s root devices.
    fn is_root(&self, owner: &Name) -> bool {
        self.validator
            .keyring()
            .held(owner)
            .is_some_and(|c| c.has_key_role(&self.me.key, KeyRole::ROOT_DEVICE))
    }

    fn alert(st: &mut State, a: NoticeAlert) {
        if st.alerts.len() >= ALERTS_MAX {
            st.alerts.pop_front();
        }
        st.alerts.push_back(a);
    }

    /// Until the policy has a change to tell of.
    async fn moved(&self, ticks: &mut watch::Receiver<u64>) {
        while ticks.changed().await.is_ok() {
            if self.policy.has_changed() {
                return;
            }
        }
        std::future::pending().await
    }

    /// Work until stopped: each turn does what can be done, then waits for something to happen.
    async fn run(self: Arc<Self>) {
        let mut admitted = self.objects.store().admissions();
        let mut ticks = self.policy.changes();
        while !self.stop.is_cancelled() {
            admitted.borrow_and_update();
            ticks.borrow_and_update();
            self.turn().await;
            let now = Instant::now();
            let until = self.next_event(now);
            tokio::select! {
                () = self.stop.cancelled() => return,
                () = self.wake.notified() => {}
                r = admitted.changed() => if r.is_err() { return },
                () = self.moved(&mut ticks) => {}
                () = rt::sleep(until.saturating_duration_since(now)) => {}
            }
        }
    }

    /// When there is something to do without anything happening.
    fn next_event(&self, now: Instant) -> Instant {
        let edge = self.policy.next_edge().map(|ms| {
            // At least a little later: a walk past its step cap goes on at every turn.
            now + Duration::from_millis(ms.saturating_sub(self.policy.now_ms()).max(1))
        });
        let st = self.st.lock();
        let pauses = st.groups.values().flat_map(|g| {
            let looks = g.claims.values().filter_map(|c| c.until);
            let owed = g.owed.values().filter_map(Queue::next);
            (looks.chain(owed).chain(g.publish.retry())).chain(g.eases_at(now))
        });
        edge.into_iter()
            .chain(pauses)
            .min()
            .unwrap_or(now + Duration::from_secs(3_600))
    }

    async fn turn(self: &Arc<Self>) {
        let _turn = self.busy.lock().await;
        self.judge().await;
        let joined: Vec<PolicyId> = self.st.lock().groups.keys().cloned().collect();
        for p in &joined {
            self.name_again(p).await;
            if let Err(e) = self.announce(p).await {
                tracing::warn!(policy = %p.pid, owner = %p.owner, why = %e.why, "not announced");
            }
        }
        self.told.notify_waiters();
        self.ask();
    }

    /// Let the policy judge what can have changed, and draw what follows for the groups.
    async fn judge(self: &Arc<Self>) {
        let edge = (self.policy.next_edge()).is_some_and(|ms| ms <= self.policy.now_ms());
        // Every admission, by whatever way, may have changed something.
        let admitted = *self.objects.store().admissions().borrow();
        let weigh = {
            let mut st = self.st.lock();
            // Whoever judges a version may find a change: the turn that its admission began can
            // be over by then.
            let news = std::mem::replace(&mut st.admitted, admitted) != admitted
                || self.policy.has_changed();
            if !(std::mem::take(&mut st.judge) | news | edge) {
                return;
            }
            std::mem::take(&mut st.weigh) | edge
        };
        if weigh {
            self.keep_contexts();
        }
        if let Err(e) = self.policy.refresh().await {
            tracing::warn!(why = %e.why, "the policy could not judge again");
        }
        let changed = self.policy.take_changed();
        let joined: Vec<PolicyId> = self.st.lock().groups.keys().cloned().collect();
        for p in &joined {
            // `p` itself moved, or its hold ended (which queues what it held back).
            let (mine, policy) = match &changed {
                Changed::All => (None, true),
                Changed::These(v) => {
                    let of: Vec<Name> = (v.iter().filter(|(q, _)| q == p))
                        .map(|(_, o)| o.clone())
                        .collect();
                    let own = of.contains(&p.pid);
                    (Some(of), own)
                }
            };
            let hold = self.policy.on_hold(p).await.unwrap_or(true);
            let signed = {
                let mut st = self.st.lock();
                let Some(g) = st.groups.get_mut(p) else {
                    continue;
                };
                match mine {
                    None => g.publish.check_all = true,
                    Some(of) => g.publish.check.extend(of),
                }
                (weigh || policy || g.on_hold != hold).then(|| g.signed())
            };
            if let Some(signed) = signed {
                let s = self.weigh(p, signed).await;
                let mut unclaimed = Vec::new();
                if let Some(g) = self.st.lock().groups.get_mut(p)
                    && (g.stand(s) || policy)
                {
                    g.publish.check_all = true;
                    g.ease = true;
                    g.owed.values_mut().for_each(Queue::unpark);
                    unclaimed = g.unclaimed();
                }
                for (device, high) in unclaimed {
                    self.claimed(p, &device, high);
                }
            }
            self.requeue(p).await;
        }
        let nothing = matches!(&changed, Changed::These(v) if v.is_empty());
        self.st.lock().changed.add(changed);
        if !nothing {
            self.policy.queued_on();
        }
    }
}

#[cfg(test)]
mod tests;
