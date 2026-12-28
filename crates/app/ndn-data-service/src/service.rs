//! Opening, following, staying and ending.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::{Access, LocalOpener, PersonKeys, ValidatorPersonKeys};
use ndn_app::{Node, ServeGuard};
use ndn_channel::LocalCore;
use ndn_notice::{Contexts, Notices, group_of};
use ndn_object::{HeldAsk, LocalLedger, Net, Objects, Store, held_ask};
use ndn_packet::{Data, Name, NameComponent};
use ndn_policy::{ContextRevocations, MarkRevocations, Policy, PolicyId, ValidatorTrust};
use ndn_refusal::Refused;
use ndn_security::{CertCache, Certificate, Keyring, SuspectMarks, Validator};
use ndn_sync::{DataStore, SvsConfig};
use parking_lot::Mutex;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::agent::{Agent, AgentKeys, Event, Me};
use crate::alerts::{Alert, Alerts};
use crate::contexts::Persons;
use crate::feed::{Changes, Feed, FeedCore};
use crate::refusal;
use crate::store::{self, record};
use crate::suspects::Suspects;

/// How long one ask of the network is awaited.
const ASK_FOR: Duration = Duration::from_secs(4);
/// How long the certificate chains the validator walks may be.
const CHAIN_MAX: usize = 9;
/// The collections of other people this device follows: what a link's greeting can name.
pub(crate) const OTHERS_MAX: usize = 32;
/// How long ending takes at most.
const CLOSE_WITHIN: Duration = Duration::from_secs(20);

/// Where the service keeps what it keeps.
#[derive(Clone, Debug)]
pub struct Config {
    /// The person's own directory for this, made when it isn't there.
    pub dir: PathBuf,
}

/// Why a service no longer runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The agent is gone, and with it the forwarder, the links and the signatures.
    AgentGone,
    /// [`Service::close`].
    Closed,
}

/// A collection kept here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: PolicyId,
    /// Why nothing of it comes or goes at present.
    pub waiting: Option<Refused>,
}

/// What a test sets otherwise than a program.
pub(crate) struct Timing {
    pub(crate) clock: fn() -> u64,
    pub(crate) svs: SvsConfig,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            clock: SuspectMarks::wall_clock_ms,
            svs: SvsConfig::default(),
        }
    }
}

/// Keeps the collections of one person on this device.
pub struct Service {
    parts: Arc<Parts>,
    /// Ends whatever still runs when this is dropped without [`close`](Self::close).
    _stop: tokio_util::sync::DropGuard,
}

pub(crate) struct Parts {
    pub(crate) me: Me,
    agent: Arc<dyn Agent>,
    ds: Arc<dyn DataStore>,
    validator: Arc<Validator>,
    marks: Arc<SuspectMarks>,
    clock: fn() -> u64,
    persons: Arc<Persons>,
    pub(crate) objects: Arc<Objects>,
    pub(crate) policy: Arc<Policy>,
    pub(crate) access: Arc<Access>,
    pub(crate) notices: Arc<Notices>,
    net: Net,
    feed: Arc<Feed>,
    alerts: Alerts,
    /// The followed collections, and why nothing of one comes or goes.
    followed: Mutex<BTreeMap<PolicyId, Option<Refused>>>,
    /// What the agent carries, held while that and the followed collections change.
    carried: tokio::sync::Mutex<(BTreeSet<Name>, BTreeSet<Name>)>,
    /// The prefixes of lists answered for.
    serving: Mutex<BTreeSet<Name>>,
    guards: Mutex<Vec<ServeGuard>>,
    ended: watch::Sender<Option<Ended>>,
    closing: tokio::sync::Mutex<()>,
    stop: CancellationToken,
    tasks: TaskTracker,
}

fn keyword(word: &'static str) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word.as_bytes()))
}

/// The number that tells the lists' claims on this store from any other's, drawn once.
async fn instance(ds: &Arc<dyn DataStore>) -> Result<[u8; 16], Refused> {
    let at = record("instance");
    if let Some(kept) = ds.get(&at) {
        return <[u8; 16]>::try_from(kept.as_ref()).map_err(|_| {
            refusal::store_failed("the store's own number cannot be read", "it is damaged")
        });
    }
    let mut drawn = [0; 16];
    getrandom::getrandom(&mut drawn)
        .map_err(|e| refusal::store_failed("the system's random source failed", e))?;
    ds.insert(at, Bytes::copy_from_slice(&drawn));
    store::sync(ds).await?;
    Ok(drawn)
}

/// `chain` as certificates, if its first is of `me`'s key.
fn own_chain(me: &Me, chain: &[Bytes]) -> Result<Vec<Certificate>, Refused> {
    let mut certs = Vec::with_capacity(chain.len());
    for wire in chain {
        let data = Data::decode(wire.clone()).map_err(refusal::agent_unfit)?;
        let cert = Certificate::decode(&data).map_err(refusal::agent_unfit)?;
        certs.push(cert);
    }
    let own = certs.first();
    if own.is_none_or(|c| c.key_name() != me.key || c.public_key[..] != me.public) {
        return Err(refusal::agent_unfit(format_args!(
            "the agent gives no certificate of this device's key {}, without which nothing this \
             device wrote would count",
            me.key
        )));
    }
    Ok(certs)
}

impl Service {
    /// Open the person's collections on this device. Refused while another program keeps them
    /// here, or as this device's anywhere.
    pub async fn open(cfg: Config, agent: Arc<dyn Agent>) -> Result<Service, Refused> {
        let ds = store::open(&cfg.dir)?;
        Self::over(ds, agent, Timing::default()).await
    }

    /// [`open`](Self::open) over a store that is open. Each step comes before the next because
    /// the next would judge wrongly without it.
    pub(crate) async fn over(
        ds: Arc<dyn DataStore>,
        agent: Arc<dyn Agent>,
        timing: Timing,
    ) -> Result<Service, Refused> {
        let me = agent.me();
        let clock = timing.clock;
        let serving = agent.serve().await?;
        let stop = CancellationToken::new();
        let guard = stop.clone().drop_guard();

        let net = Net::new(Node::from_connection(agent.connection().await?), ASK_FOR);
        let keyring = Arc::new(Keyring::new());
        let mut contexts = agent.contexts();
        let known = Arc::clone(&contexts.borrow_and_update());
        let persons = Persons::open(
            Arc::clone(&keyring),
            Arc::clone(&ds),
            net.with_sources(Vec::new()),
            &known,
            &me.person,
            stop.clone(),
        )
        .await?;

        let certs = Arc::new(CertCache::new());
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&keyring),
            Arc::clone(&certs),
            None,
            CHAIN_MAX,
        ));
        let marks = SuspectMarks::open(
            Arc::new(Suspects(Arc::clone(&ds))),
            vec![me.person.clone()],
            clock,
        )?;
        validator
            .attach_suspect_marks(Arc::clone(&marks))
            .map_err(|_| refusal::agent_unfit("the validator has suspect marks already"))?;
        mark(&validator, &marks, clock, &serving.marks)?;
        // Before the policies are read: else what this device wrote waits for a certificate that
        // only the network could bring.
        for cert in own_chain(&me, &agent.chain().await?)? {
            certs.insert(cert);
        }

        let signer = agent.signer();
        let own = me.public;
        let ledger = LocalLedger::open(Store::open(Arc::clone(&ds))?, &[own])?;
        let objects = Objects::open_unreplayed(
            Arc::new(ledger),
            me.person.clone(),
            Arc::clone(&signer),
            own,
        )?;
        let objects = Arc::new(objects);
        let trust = ValidatorTrust::new(Arc::clone(&validator), me.key.clone(), clock);
        let policy = Policy::open(
            Arc::clone(&objects),
            Arc::clone(&ds),
            Arc::new(trust),
            vec![
                Arc::new(MarkRevocations::new(
                    Arc::clone(&marks),
                    Arc::clone(&keyring),
                    Arc::clone(&objects),
                )),
                Arc::new(ContextRevocations::new(Arc::clone(&keyring))),
            ],
        )
        .await?;
        let policy = Arc::new(policy);
        let keys: Arc<dyn PersonKeys> = Arc::new(ValidatorPersonKeys::new(
            Arc::clone(&validator),
            Arc::clone(&objects),
            clock,
        ));
        let opener = LocalOpener::new(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::new(AgentKeys(Arc::clone(&agent))),
        );
        let access = Arc::new(Access::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            keys,
            Arc::new(opener),
            instance(&ds).await?,
        ));
        let notices = Notices::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            signer,
            Arc::clone(&validator),
            net.with_sources(Vec::new()),
            agent.connection().await?,
            Arc::clone(&ds),
            Arc::clone(&persons) as Arc<dyn Contexts>,
            me.device.clone(),
            ndn_notice::Config {
                svs: timing.svs,
                hold: false,
            },
        )
        .await?;
        let core = LocalCore::new(
            Arc::clone(&policy),
            Arc::clone(&access),
            Arc::clone(&objects),
            Arc::clone(&notices),
            Arc::clone(&validator),
            me.key.clone(),
        );
        let parts = Arc::new(Parts {
            alerts: Alerts::new(me.clone()),
            me,
            agent,
            ds,
            validator,
            marks,
            clock,
            persons,
            objects,
            policy,
            access,
            notices,
            net,
            feed: Feed::new(core),
            followed: Mutex::default(),
            carried: tokio::sync::Mutex::default(),
            serving: Mutex::default(),
            guards: Mutex::default(),
            ended: watch::Sender::new(None),
            closing: tokio::sync::Mutex::default(),
            stop,
            tasks: TaskTracker::new(),
        });
        // From here on something runs, which a refusal must end in order.
        match parts.begin(contexts, serving.events).await {
            Ok(()) => Ok(Service {
                parts,
                _stop: guard,
            }),
            Err(e) => {
                let _ = parts.end(Ended::Closed).await;
                Err(e)
            }
        }
    }

    /// The person and the device this is for.
    pub fn me(&self) -> &Me {
        &self.parts.me
    }

    /// Follow `p` and fetch `want` of it, first from `by`: the agent carries its group and its
    /// people from then on, and this device's changes are announced to them. `FixLocal` 193 when
    /// that would be one too many of other people's.
    pub async fn follow(&self, p: &PolicyId, want: &[Name], by: &Name) -> Result<(), Refused> {
        self.parts.follow(p).await?;
        self.parts.notices.want_from(p, want, by);
        Ok(())
    }

    /// The collections kept here.
    pub fn collections(&self) -> Vec<Collection> {
        let followed = self.parts.followed.lock();
        let all = followed.iter().map(|(id, waiting)| Collection {
            id: id.clone(),
            waiting: waiting.clone(),
        });
        all.collect()
    }

    /// A queue of what changes in the collections, for one reader.
    pub fn changes(&self) -> Changes {
        self.parts.feed.changes()
    }

    /// The data core with a queue of its own, for one [`Channels`](ndn_channel::Channels).
    pub fn core(&self) -> Arc<FeedCore> {
        self.parts.feed.core()
    }

    /// What a person should have heard of so far, and what comes.
    pub fn alerts(&self) -> (Vec<Alert>, broadcast::Receiver<Alert>) {
        self.parts.alerts.listen()
    }

    /// Returns once the service has ended, and says why.
    pub async fn ended(&self) -> Ended {
        let mut ended = self.parts.ended.subscribe();
        let why = ended.wait_for(Option::is_some).await;
        why.ok().and_then(|w| *w).unwrap_or(Ended::Closed)
    }

    /// End in order: whatever was answered is on the disk. A second call waits for the first.
    pub async fn close(&self) -> Result<(), Refused> {
        self.parts.end(Ended::Closed).await
    }

    #[cfg(test)]
    pub(crate) fn parts(&self) -> &Arc<Parts> {
        &self.parts
    }
}

/// The keys in `now` are suspected, and no other: what the agent says. A time to come would be
/// refused, and means the clocks differ: then it counts from this moment.
fn mark(
    validator: &Validator,
    marks: &SuspectMarks,
    clock: fn() -> u64,
    now: &[(Name, u64)],
) -> Result<(), Refused> {
    for (key, since) in now {
        let since = (*since).min(clock());
        if marks.suspected(key) != Some(since) {
            validator.suspect(key, since)?;
        }
    }
    for (key, _) in marks.suspects() {
        if !now.iter().any(|(k, _)| *k == key) {
            marks.unsuspect(&key)?;
        }
    }
    Ok(())
}

impl Parts {
    #[cfg(test)]
    pub(crate) fn validator(&self) -> &Arc<Validator> {
        &self.validator
    }

    /// Answer the network, follow what is held, and begin what runs.
    async fn begin(
        self: &Arc<Self>,
        contexts: watch::Receiver<Arc<Vec<Bytes>>>,
        events: mpsc::Receiver<Event>,
    ) -> Result<(), Refused> {
        self.serve().await?;
        self.serve_lists().await;
        for p in self.policy.policies() {
            if let Err(e) = self.follow(&p).await {
                tracing::warn!(collection = %p.prefix(), why = %e.why, "nothing of it comes or goes");
                self.followed.lock().insert(p, Some(e));
            }
        }
        let me = Arc::downgrade(self);
        self.run(Arc::clone(&self.feed).run());
        self.run(Self::watch_changes(me.clone(), self.feed.ticks()));
        self.run(Self::watch_contexts(me.clone(), contexts));
        // Not among the others: it ends them.
        tokio::spawn(Self::watch_agent(me, events, self.stop.clone()));
        Ok(())
    }

    /// Run `task` until the service stops.
    fn run(&self, task: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            stop.run_until_cancelled(task).await;
        });
    }

    /// Answer for this person's objects and policies, and for this device's notices and copies.
    async fn serve(self: &Arc<Self>) -> Result<(), Refused> {
        for word in ["obj", "pol"] {
            let prefix = self.me.person.clone().append_component(keyword(word));
            self.serve_store(prefix);
        }
        let notice = self.me.device.clone().append_component(keyword("ntc"));
        let held = self.me.device.clone().append_component(keyword("held"));
        for prefix in [notice, held] {
            let me = Arc::downgrade(self);
            let guard = self.net.node().serve(prefix.clone(), move |ask, reply| {
                let me = me.clone();
                async move {
                    let Some(me) = me.upgrade() else { return };
                    let proof = held_ask(&me.me.device, &ask) == Some(HeldAsk::Proof);
                    let answer = if proof {
                        me.access.answer(ask.raw(), 0).await.ok().flatten()
                    } else {
                        me.notices.answer(&ask)
                    };
                    if let Some(wire) = answer {
                        let _ = reply.respond_bytes(wire).await;
                    }
                }
            });
            let guard = guard.await;
            self.guards
                .lock()
                .push(guard.map_err(|e| refusal::no_forwarder(&prefix, e))?);
        }
        Ok(())
    }

    /// Answer under `prefix` from the store.
    fn serve_store(self: &Arc<Self>, prefix: Name) {
        let me = Arc::clone(self);
        self.run(async move {
            let store = me.objects.store().clone();
            if let Err(e) = me.net.serve(store, &prefix, me.stop.clone()).await {
                me.serving.lock().remove(&prefix);
                tracing::warn!(%prefix, why = %e.why, "nothing under it is given from here");
            }
        });
    }

    /// Answer for the lists of the collections this person owns or writes in.
    async fn serve_lists(self: &Arc<Self>) {
        let prefixes = match self.access.serve_prefixes().await {
            Ok(all) => all,
            Err(e) => {
                tracing::warn!(why = %e.why, "which lists to answer for is not known yet");
                return;
            }
        };
        for prefix in prefixes {
            if self.serving.lock().insert(prefix.clone()) {
                self.serve_store(prefix);
            }
        }
    }

    async fn follow(&self, p: &PolicyId) -> Result<(), Refused> {
        if self.stop.is_cancelled() {
            return Err(refusal::ended());
        }
        let mut carried = self.carried.lock().await;
        let (mut groups, mut persons) = carried.clone();
        if groups.insert(group_of(p)) {
            let theirs = |p: &PolicyId| p.owner != self.me.person;
            let others = {
                let followed = self.followed.lock();
                followed
                    .iter()
                    .filter(|(p, w)| theirs(p) && w.is_none())
                    .count()
            };
            if theirs(p) && others >= OTHERS_MAX {
                return Err(refusal::too_many(OTHERS_MAX));
            }
            persons.extend(self.people(p).await);
            self.carry(&mut carried, groups, persons).await?;
        }
        self.notices.join(p).await?;
        self.followed.lock().insert(p.clone(), None);
        Ok(())
    }

    async fn carry(
        &self,
        carried: &mut (BTreeSet<Name>, BTreeSet<Name>),
        groups: BTreeSet<Name>,
        persons: BTreeSet<Name>,
    ) -> Result<(), Refused> {
        let of = |names: &BTreeSet<Name>| names.iter().cloned().collect::<Vec<_>>();
        self.agent.carry(&of(&groups), &of(&persons)).await?;
        *carried = (groups, persons);
        Ok(())
    }

    /// Everybody in `p` but this person: whose names the forwarder must let through.
    async fn people(&self, p: &PolicyId) -> BTreeSet<Name> {
        let mut all = BTreeSet::from([p.owner.clone()]);
        all.extend(self.policy.signers(p).into_iter().map(|s| s.person));
        if let Ok(m) = self.policy.members(p).await {
            all.extend(m.writers);
        }
        if let Ok(readers) = self.access.agreed(p).await {
            all.extend(readers);
        }
        all.remove(&self.me.person);
        all
    }

    /// Have the agent carry whoever is in the followed collections now.
    async fn carry_people(&self) {
        let mut carried = self.carried.lock().await;
        let mut persons = BTreeSet::new();
        let followed: Vec<PolicyId> = {
            let followed = self.followed.lock();
            let on = followed.iter().filter(|(_, waiting)| waiting.is_none());
            on.map(|(p, _)| p.clone()).collect()
        };
        for p in &followed {
            persons.extend(self.people(p).await);
        }
        if persons == carried.1 {
            return;
        }
        let groups = carried.0.clone();
        if let Err(e) = self.carry(&mut carried, groups, persons).await {
            tracing::warn!(why = %e.why, "the agent does not carry everybody in the collections");
        }
    }

    /// After each change: the alerts, the lists to answer for, and the people to carry.
    async fn watch_changes(me: Weak<Parts>, mut ticks: watch::Receiver<u64>) {
        loop {
            {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                me.tell_alerts();
                me.serve_lists().await;
                me.carry_people().await;
            }
            if ticks.changed().await.is_err() {
                return;
            }
        }
    }

    fn tell_alerts(&self) {
        for a in self.notices.take_alerts() {
            self.alerts.of_notices(a);
        }
        for a in self.objects.take_alerts() {
            self.alerts.of_objects(a);
        }
        for a in self.policy.take_alerts() {
            self.alerts.of_policies(a, |digest| {
                let mut signers =
                    (self.policy.policies().into_iter()).flat_map(|p| self.policy.signers(&p));
                signers.find(|s| s.key_digest == *digest)
            });
        }
    }

    /// Take the contexts the agent keeps, whenever it keeps others.
    async fn watch_contexts(me: Weak<Parts>, mut contexts: watch::Receiver<Arc<Vec<Bytes>>>) {
        while contexts.changed().await.is_ok() {
            let now = Arc::clone(&contexts.borrow_and_update());
            let Some(me) = me.upgrade() else { return };
            me.persons.told(&now).await;
        }
    }

    /// What the agent says, until it is gone: then the service ends.
    async fn watch_agent(
        me: Weak<Parts>,
        mut events: mpsc::Receiver<Event>,
        stop: CancellationToken,
    ) {
        while let Some(event) = stop.run_until_cancelled(events.recv()).await {
            let Some(me) = me.upgrade() else { return };
            let done = match event {
                Some(Event::Marks(now)) => mark(&me.validator, &me.marks, me.clock, &now),
                Some(Event::Chain) => me.renewed().await,
                None => {
                    if let Err(e) = me.end(Ended::AgentGone).await {
                        tracing::warn!(why = %e.why, "the service ended with the agent, and not in order");
                    }
                    return;
                }
            };
            if let Err(e) = done {
                tracing::warn!(why = %e.why, "what the agent said is not in force here");
            }
        }
    }

    /// This device has a new certificate.
    async fn renewed(&self) -> Result<(), Refused> {
        let certs = self.validator.cert_cache();
        for cert in own_chain(&self.me, &self.agent.chain().await?)? {
            certs.insert(cert);
        }
        self.notices.renewed().await
    }

    async fn end(&self, why: Ended) -> Result<(), Refused> {
        let _one = self.closing.lock().await;
        if self.ended.borrow().is_some() {
            return Ok(());
        }
        self.stop.cancel();
        self.guards.lock().clear();
        self.tasks.close();
        let in_order = async {
            self.tasks.wait().await;
            let notices = self.notices.close().await;
            let objects = self.objects.close().await;
            let synced = store::sync(&self.ds).await;
            notices.and(objects).and(synced)
        };
        let done = tokio::time::timeout(CLOSE_WITHIN, in_order).await;
        self.ended.send_replace(Some(why));
        done.unwrap_or_else(|_| {
            tracing::warn!("ending took too long; whatever was answered is on the disk");
            Ok(())
        })
    }
}
