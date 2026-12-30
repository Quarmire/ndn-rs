//! Opening, following, staying and ending.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::{Access, LocalOpener, PersonKeys, ValidatorPersonKeys};
use ndn_app::{Node, ServeGuard};
use ndn_channel::{Kept, LocalCore};
use ndn_data_client::{
    Alert, Connecting, LetGo, LiveParts, Lost, Members, Options, Session, Sharing, Socket, Split,
};
use ndn_join::{Code, CodeEntry, Joined, JoinedEntry, Joins, Offer};
use ndn_notice::{Contexts, Notices, group_of};
use ndn_object::{HeldAsk, LocalLedger, Net, Objects, Store, VersionName, held_ask};
use ndn_packet::{Data, Name, NameComponent};
use ndn_policy::{ContextRevocations, MarkRevocations, Policy, PolicyId, ValidatorTrust};
use ndn_refusal::{NextStep, Refused};
use ndn_security::{
    CertCache, Certificate, FOLLOWED_GROUPS_MAX, FOLLOWED_OCTETS_MAX, Keyring, SuspectMarks,
    Validator,
};
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_surface::Surfaced;
use ndn_sync::{DataStore, SvsConfig};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::agent::{Agent, Event, Me};
use crate::alerts::Alerts;
use crate::apps::{Apps, Caller};
use crate::budget::Budgets;
use crate::contexts::Persons;
use crate::durable;
use crate::duties::Splits;
use crate::feed::{Changes, Feed, FeedCore};
use crate::host::{Hosted, Hosting};
use crate::index::{Reasons, is_index};
use crate::keys::AgentKeys;
use crate::live::Lives;
use crate::own_key::OwnKeys;
use crate::peer::Peer;
use crate::places::Places;
use crate::recovering::{Pen, Signed};
use crate::refusal;
use crate::revoke::{self, Run};
use crate::run::KeepsSyncing;
use crate::session::Comes;
use crate::store::{self, record};
use crate::suspects::Suspects;
use crate::unasked::Unasked;
use crate::values::Disk;
use crate::write::{Intents, Syncs};

/// How long one ask of the network is awaited.
pub(crate) const ASK_FOR: Duration = Duration::from_secs(4);
/// How long the certificate chains the validator walks may be.
const CHAIN_MAX: usize = 9;
/// How long ending takes at most.
const CLOSE_WITHIN: Duration = Duration::from_secs(20);

/// Where the service keeps what it keeps.
#[derive(Clone, Debug)]
pub struct Config {
    /// The person's own directory for this, made when it isn't there.
    pub dir: PathBuf,
    /// How many octets of the disk stay free of what nobody asked for; `None`: a twentieth of the
    /// disk, but at least 2 GiB and at most 10. What is written or read here is not held to it,
    /// except what a program in a sandbox writes.
    pub keep_free: Option<u64>,
    /// This computer has a battery: [`Service::run`] then ends once no program uses it, unless
    /// the person chose otherwise.
    pub on_battery: bool,
    /// How long after the last program left that is.
    pub grace: Duration,
}

impl Config {
    /// In the directory `dir`, on a computer without a battery.
    pub fn new(dir: PathBuf) -> Config {
        Config {
            dir,
            keep_free: None,
            on_battery: false,
            grace: Duration::from_secs(60),
        }
    }
}

/// Why a service no longer runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ended {
    /// The agent is gone, and with it the forwarder, the links and the signatures.
    AgentGone,
    /// [`Service::close`].
    Closed,
    /// No program used it, and it costs battery to stay ([`Service::run`]).
    NoApps,
}

/// A collection kept here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: PolicyId,
    /// Why nothing of it comes or goes at present.
    pub waiting: Option<Refused>,
}

/// What a test sets otherwise than a program.
pub(crate) struct Surroundings {
    pub(crate) clock: fn() -> u64,
    pub(crate) svs: SvsConfig,
    pub(crate) joins: ndn_join::Config,
    pub(crate) disk: Disk,
    /// How many octets the values on their way to and from one program may have together, and one
    /// app in a sandbox.
    pub(crate) room: u64,
    pub(crate) app_room: u64,
    /// How long after the last program left it ends; `None`: it stays.
    pub(crate) leaves_after: Option<Duration>,
    /// How many persons the agent carries at most.
    pub(crate) crowd: usize,
}

/// As many as the agent takes.
pub(crate) const CROWD: usize = 16_384;

/// What a program of the person's may have on the way: two of the longest values.
pub(crate) const ROOM: u64 = 128 << 20;
/// The same of an app in a sandbox.
pub(crate) const APP_ROOM: u64 = 32 << 20;

/// Keeps the collections of one person on this device.
pub struct Service {
    parts: Arc<Parts>,
    /// Ends whatever still runs when this is dropped without [`close`](Self::close).
    _stop: tokio_util::sync::DropGuard,
}

pub(crate) struct Parts {
    pub(crate) me: Me,
    pub(crate) agent: Arc<dyn Agent>,
    pub(crate) ds: Arc<dyn DataStore>,
    pub(crate) validator: Arc<Validator>,
    marks: Arc<SuspectMarks>,
    pub(crate) suspected: revoke::Marks,
    pub(crate) revokes: revoke::Revokes,
    pub(crate) clock: fn() -> u64,
    pub(crate) persons: Arc<Persons>,
    /// The people whose context was asked for in this run because it was never here.
    pub(crate) met: Mutex<BTreeSet<Name>>,
    /// The encryption keys of everybody whose context is held.
    pub(crate) keys: Arc<dyn PersonKeys>,
    pub(crate) objects: Arc<Objects>,
    pub(crate) policy: Arc<Policy>,
    pub(crate) access: Arc<Access>,
    pub(crate) notices: Arc<Notices>,
    pub(crate) net: Net,
    signer: Arc<dyn PacketSigner>,
    /// The same.
    pub(crate) pen: Arc<Pen>,
    joins: OnceLock<Arc<Joins>>,
    pub(crate) hosted: Hosted,
    /// Ticks when everybody was looked after.
    pub(crate) rounds: watch::Sender<u64>,
    pub(crate) splits: Splits,
    pub(crate) feed: Arc<Feed>,
    pub(crate) alerts: Alerts,
    pub(crate) disk: Arc<Disk>,
    pub(crate) budgets: Budgets,
    pub(crate) apps: Apps,
    pub(crate) lives: Lives,
    pub(crate) keeps_syncing: KeepsSyncing,
    pub(crate) own_keys: OwnKeys,
    /// How often this device got another certificate.
    pub(crate) renewals: AtomicU64,
    pub(crate) places: Places,
    pub(crate) intents: Intents,
    pub(crate) syncs: Syncs,
    /// Held while a collection is made.
    pub(crate) making: tokio::sync::Mutex<()>,
    crowd: usize,
    /// The followed collections, and why nothing of one comes or goes.
    followed: Mutex<BTreeMap<PolicyId, Option<Refused>>>,
    /// Why each is.
    pub(crate) reasons: Reasons,
    /// Collections for few whose list isn't here, and when this device gives an own one a list.
    pub(crate) unlisted: Mutex<BTreeMap<PolicyId, tokio::time::Instant>>,
    pub(crate) unasked: Unasked,
    /// What the agent carries, held while that and the followed collections change.
    pub(crate) carried: tokio::sync::Mutex<(BTreeSet<Name>, BTreeSet<Name>)>,
    /// The prefixes of lists answered for.
    serving: Mutex<BTreeSet<Name>>,
    guards: Mutex<Vec<ServeGuard>>,
    ended: watch::Sender<Option<Ended>>,
    closing: tokio::sync::Mutex<()>,
    /// Cancelled once a sync of the store failed.
    pub(crate) store_failed: CancellationToken,
    stop: CancellationToken,
    pub(crate) tasks: TaskTracker,
}

/// Whether the links can name `more` beside `groups`; what they name already they can.
/// `FixLocal` 193.
pub(crate) fn room(groups: &BTreeSet<Name>, more: &Name) -> Result<(), Refused> {
    if groups.contains(more) {
        return Ok(());
    }
    if groups.len() >= FOLLOWED_GROUPS_MAX {
        return Err(refusal::too_many());
    }
    let all = groups.iter().chain([more]);
    let octets: usize = all.map(|g| g.encode_to_tlv().len()).sum();
    match octets <= FOLLOWED_OCTETS_MAX {
        true => Ok(()),
        false => Err(refusal::too_long()),
    }
}

/// [`room`] for `more`, for which as many of `names` leave `groups` as have to: those come to
/// `gives_way`.
fn make_room(
    groups: &mut BTreeSet<Name>,
    more: &Name,
    names: &BTreeSet<PolicyId>,
    gives_way: &mut Vec<PolicyId>,
) -> Result<(), Refused> {
    let mut names = names.iter();
    loop {
        let Err(full) = room(groups, more) else {
            return Ok(());
        };
        let next = names.find(|p| groups.contains(&group_of(p)));
        let next = next.ok_or(full)?;
        groups.remove(&group_of(next));
        gives_way.push(next.clone());
    }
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
    /// here, which is given a few seconds to end, or as this device's anywhere.
    pub async fn open(cfg: Config, agent: Arc<dyn Agent>) -> Result<Service, Refused> {
        let ds = store::open(&cfg.dir).await?;
        let dir = cfg.dir;
        let measure = move || {
            let disk = fs4::statvfs(&dir)?;
            Ok((disk.available_space(), disk.total_space()))
        };
        let of = Surroundings {
            clock: SuspectMarks::wall_clock_ms,
            svs: SvsConfig::default(),
            joins: ndn_join::Config::default(),
            disk: Disk {
                measure: Box::new(measure),
                keep_free: cfg.keep_free,
            },
            room: ROOM,
            app_room: APP_ROOM,
            leaves_after: cfg.on_battery.then_some(cfg.grace),
            crowd: CROWD,
        };
        Self::over(ds, agent, of).await
    }

    /// [`open`](Self::open) over a store that is open.
    pub(crate) async fn over(
        ds: Arc<dyn DataStore>,
        agent: Arc<dyn Agent>,
        of: Surroundings,
    ) -> Result<Service, Refused> {
        let (ds, failed) = durable::watched(ds);
        let full = of.disk.is_full();
        let opened = Self::over_watched(ds, failed.clone(), agent, of).await;
        opened.map_err(|e| match failed.is_cancelled() {
            true => refusal::not_on_disk(full),
            false => e,
        })
    }

    /// Each step comes before the next because the next would judge wrongly without it.
    async fn over_watched(
        ds: Arc<dyn DataStore>,
        store_failed: CancellationToken,
        agent: Arc<dyn Agent>,
        of: Surroundings,
    ) -> Result<Service, Refused> {
        let me = agent.me();
        let clock = of.clock;
        let serving = agent.serve().await?;
        let stop = CancellationToken::new();
        let guard = stop.clone().drop_guard();

        let net = Net::new(Node::from_connection(agent.connection().await?), ASK_FOR);
        let keyring = Arc::new(Keyring::new());
        let mut contexts = agent.contexts();
        let known = Arc::clone(&contexts.borrow_and_update());
        let left = Run::left(&ds);
        let persons = Persons::open(
            Arc::clone(&keyring),
            Arc::clone(&ds),
            net.with_sources(Vec::new()),
            &known,
            &me,
            left.as_ref().map(Run::keys).unwrap_or_default(),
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
        let signed = Arc::<Signed>::default();
        let marks = SuspectMarks::open(
            Arc::new(Suspects(Arc::clone(&ds), Arc::clone(&signed))),
            vec![me.person.clone()],
            clock,
        )?;
        validator
            .attach_suspect_marks(Arc::clone(&marks))
            .map_err(|_| refusal::agent_unfit("the validator has suspect marks already"))?;
        let suspected = revoke::Suspected::new(serving.marks);
        mark(&validator, &marks, clock, &suspected.said)?;
        // Before the policies are read: else what this device wrote waits for a certificate that
        // only the network could bring.
        for cert in own_chain(&me, &agent.chain().await?)? {
            certs.insert(cert);
        }

        let pen = Pen::new(agent.signer(), signed);
        let signer = Arc::clone(&pen) as Arc<dyn PacketSigner>;
        let own = me.public;
        let ledger = LocalLedger::open(Store::open(Arc::clone(&ds))?, &[own])?;
        let objects = Objects::open_unreplayed(
            Arc::new(ledger),
            me.person.clone(),
            Arc::clone(&signer),
            own,
        )?;
        let objects = Arc::new(objects);
        let trust =
            ValidatorTrust::new(Arc::clone(&validator), me.key.clone(), clock).recording_data();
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
            Arc::new(AgentKeys::new(Arc::clone(&agent), Arc::clone(&keyring))),
        );
        let access = Arc::new(Access::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::clone(&keys),
            Arc::new(opener),
            instance(&ds).await?,
        ));
        let notices = Notices::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::clone(&signer),
            Arc::clone(&validator),
            net.with_sources(Vec::new()),
            agent.connection().await?,
            Arc::clone(&ds),
            Arc::clone(&persons) as Arc<dyn Contexts>,
            me.device.clone(),
            ndn_notice::Config {
                svs: of.svs,
                hold: left.is_some(),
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
        let unasked = Unasked(Arc::clone(&ds));
        let feed = Feed::new(core, unasked.clone());
        let parts = Arc::new(Parts {
            places: Places::new(
                Arc::clone(feed.local()),
                feed.changes(),
                Arc::clone(&ds),
                of.clock,
            ),
            intents: Intents::open(&ds),
            syncs: Syncs::default(),
            making: tokio::sync::Mutex::default(),
            suspected: Mutex::new(suspected),
            revokes: revoke::Revokes::default(),
            alerts: Alerts::new(me.clone()),
            disk: Arc::new(of.disk),
            crowd: of.crowd,
            budgets: Budgets::new(of.room, of.app_room),
            lives: Lives::default(),
            keeps_syncing: KeepsSyncing::open(&ds, of.leaves_after),
            apps: Apps::new(serving.allowed),
            renewals: AtomicU64::new(0),
            own_keys: OwnKeys::default(),
            me,
            agent,
            ds,
            validator,
            marks,
            clock,
            persons,
            met: Mutex::default(),
            keys,
            objects,
            policy,
            access,
            notices,
            net,
            signer,
            pen,
            joins: OnceLock::new(),
            hosted: Hosted::default(),
            rounds: watch::Sender::new(0),
            splits: watch::Sender::new(Arc::default()),
            feed,
            followed: Mutex::default(),
            reasons: Reasons::default(),
            unlisted: Mutex::default(),
            unasked,
            carried: tokio::sync::Mutex::default(),
            serving: Mutex::default(),
            guards: Mutex::default(),
            ended: watch::Sender::new(None),
            closing: tokio::sync::Mutex::default(),
            store_failed,
            stop,
            tasks: TaskTracker::new(),
        });
        // From here on something runs, which a refusal must end in order.
        match parts.begin(contexts, serving.events, of.joins).await {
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
    /// that would be one too many.
    pub async fn follow(&self, p: &PolicyId, want: &[Name], by: &Name) -> Result<(), Refused> {
        self.parts.wants_again(p).await;
        self.parts.follow(p).await?;
        self.parts.notices.want_from(p, want, by);
        Ok(())
    }

    /// The collection of this person's with the root `root`, 16 random octets, made if it isn't
    /// there. Asked again with the same root it is the same one. Durable by then. `FixLocal`
    /// 193, before anything is signed, when this device's links can't name one more.
    pub async fn create(&self, root: [u8; 16], sharing: Sharing) -> Result<PolicyId, Refused> {
        self.parts.create_for(&Caller::Person, root, sharing).await
    }

    /// Who `p` is for.
    pub async fn sharing(&self, p: &PolicyId) -> Result<Sharing, Refused> {
        self.parts.sharing(p).await
    }

    /// Save `value` at `path` of `p` over what stands there; an empty one removes that. The
    /// version, durable by then, or `None` when there was nothing to remove.
    ///
    /// `id`: 16 random octets for this write. Whoever didn't hear the answer asks once more with
    /// the same `id` and value and `again`: then what was saved is not saved a second time, over
    /// what others wrote since. After 10 minutes, or 4,096 other writes, that isn't known any
    /// more (`RetryLater` 196).
    ///
    /// # Errors
    ///
    /// `AskOwner` 128 for a person who may not write; `RetryLater` 128 while that isn't known, 65
    /// to 67 while nothing can be sealed for the readers; `FixRequest` 128 for a path of no or
    /// more than 255 octets and a value over 64 MiB, 201 for an `id` used with another value.
    pub async fn put(
        &self,
        p: &PolicyId,
        path: &Name,
        value: &Bytes,
        id: &[u8; 16],
        again: bool,
    ) -> Result<Option<VersionName>, Refused> {
        let who = &Caller::Person;
        self.parts.put(who, p, path, value, id, again).await
    }

    /// What stands at `path` of `p`, fetched from the others if it isn't here; `None` for
    /// nothing.
    pub async fn read(&self, p: &PolicyId, path: &Name) -> Result<Option<Kept>, Refused> {
        self.parts.read(p, path).await
    }

    /// Who is in `p`.
    pub async fn members(&self, p: &PolicyId) -> Result<Members, Refused> {
        self.parts.members(p).await
    }

    /// `person` is in `p` no more; what of theirs is here stays. If something would be lost to
    /// everybody by it, nothing is done and the answer says how much: ask the person, then call
    /// again with that as `agreed`. `seen`: [`Members::version`], as it was when they were chosen;
    /// without it somebody let go already stays so, though they were let in again meanwhile.
    pub async fn let_go(
        &self,
        p: &PolicyId,
        person: &Name,
        seen: Option<&Name>,
        agreed: Option<Lost>,
    ) -> Result<LetGo, Refused> {
        self.parts.let_go(p, person, seen, agreed).await
    }

    /// A code that lets one person into `p`, as [`Joins::invite`] makes it. `FixRequest` 193 for
    /// this person's private collection.
    pub async fn invite(&self, p: &PolicyId, offer: Offer) -> Result<Code, Refused> {
        self.parts.invite(p, offer).await
    }

    /// Join by the code another person gave, as [`Joins::join`] does. `FixLocal` 193, before
    /// anybody is asked, when this device's links can't name one collection more.
    pub async fn join(&self, code: &str) -> Result<Joined, Refused> {
        self.parts.join_for(&Caller::Person, code).await
    }

    /// The codes of this device whose holders are still told of them.
    pub fn codes(&self) -> Result<Vec<CodeEntry>, Refused> {
        Ok(self.parts.joins()?.codes())
    }

    /// End the code `id`; if somebody is in by it, it counts as used.
    pub async fn close_code(&self, id: &[u8; 16]) -> Result<(), Refused> {
        self.parts.joins()?.close_code(id).await
    }

    /// The collections of others this device was let into, and what each still lacks.
    pub fn joined(&self) -> Result<Vec<JoinedEntry>, Refused> {
        let mut all = self.parts.joins()?.joined();
        all.retain(|j| !self.parts.reasons.is_left(&j.joined.collection));
        Ok(all)
    }

    /// Leave `p`, which is somebody else's: it goes from all this person's devices, except what
    /// was read or written there. Its owner isn't told, and lets them in again by a new code.
    /// `FixRequest` 208 for one of their own.
    pub async fn leave(&self, p: &PolicyId) -> Result<(), Refused> {
        self.parts.leave(p).await
    }

    /// This person's collections in which nobody can write until a person settles who is in,
    /// now and at each change.
    pub fn splits(&self) -> watch::Receiver<Arc<BTreeSet<PolicyId>>> {
        self.parts.splits.subscribe()
    }

    /// Whom the lists of `p` agree on, and whom only some name; `None` once they agree.
    pub async fn split(&self, p: &PolicyId) -> Result<Option<Split>, Refused> {
        self.parts.split(p).await
    }

    /// End the split of `p`: beside its writers, just these people are in. Any device of the
    /// person's may; it is gone on all of them then. The same said twice changes nothing.
    /// `FixRequest` 195 for somebody no list names, `RetryLater` 198 when it is settled
    /// otherwise.
    pub async fn settle(&self, p: &PolicyId, people: &[Name]) -> Result<(), Refused> {
        self.parts.settle(p, people).await
    }

    /// The collections kept here: those this person made or was let into on any of their devices.
    pub fn collections(&self) -> Vec<Collection> {
        let unlisted = self.parts.unlisted.lock();
        let followed = self.parts.followed.lock();
        let all = followed.iter().filter(|(id, _)| !is_index(id));
        let all = all.map(|(id, waiting)| Collection {
            id: id.clone(),
            waiting: match waiting {
                None if unlisted.contains_key(id) => Some(refusal::key_not_here(&id.owner)),
                waiting => waiting.clone(),
            },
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

    /// Speak with a program of this person's that connected to this device's socket for the
    /// collections (`ndn-data-client`), until it or this service ends. One of another user gets
    /// no answer.
    #[cfg(unix)]
    pub fn accept(&self, socket: tokio::net::UnixStream) {
        let mine = tokio::net::UnixStream::pair().and_then(|(a, _)| a.peer_cred());
        let (Ok(theirs), Ok(mine)) = (socket.peer_cred(), mine) else {
            return;
        };
        if theirs.uid() != mine.uid() {
            tracing::warn!(uid = theirs.uid(), "another user asked for the collections");
            return;
        }
        let pid = theirs.pid().and_then(|pid| u32::try_from(pid).ok());
        let parts = Arc::clone(&self.parts);
        let comes = Comes::With(Peer::new(pid));
        self.parts.run(parts.attend_to(socket, comes));
    }

    /// Speak over `socket` with the app `id` in a sandbox, which this program knows it to be, as
    /// its agent's table names it (`android:<package>`). The pass it shows says nothing.
    pub fn accept_app<S>(&self, socket: S, id: &str)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let who = Caller::App(id.into());
        let comes = Comes::Known(std::process::id(), who);
        let parts = Arc::clone(&self.parts);
        self.parts.run(parts.attend_to(socket, comes));
    }

    /// The collections for this program itself, as every other program has them.
    pub async fn data(&self, o: Options) -> Result<ndn_data_client::Data, Refused> {
        let within = Within {
            parts: Arc::downgrade(&self.parts),
            agent: Arc::clone(&self.parts.agent),
            disk: Arc::clone(&self.parts.disk),
            store_failed: self.parts.store_failed.clone(),
            stop: self.parts.stopping(),
        };
        ndn_data_client::Data::open(Arc::new(within), o).await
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
    /// `FixLocal` 194 when the service ended, or ends now, because its store failed: then open
    /// it again, which reads what is on the disk.
    pub async fn close(&self) -> Result<(), Refused> {
        self.parts.end(Ended::Closed).await
    }

    pub(crate) fn parts(&self) -> &Arc<Parts> {
        &self.parts
    }
}

/// The keys in `now` are suspected, and no other: what the agent says. A time to come would be
/// refused, and means the clocks differ: then it counts from this moment. A mark that is there
/// only ever moves to an earlier time: what the key signed since stays suspected.
fn mark(
    validator: &Validator,
    marks: &SuspectMarks,
    clock: fn() -> u64,
    now: &[(Name, u64)],
) -> Result<(), Refused> {
    for (key, since) in now {
        let since = (*since).min(clock());
        if marks.suspected(key).is_none_or(|marked| marked > since) {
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

/// How this program reaches the service in it: as the others do, but for the socket.
struct Within {
    parts: Weak<Parts>,
    agent: Arc<dyn Agent>,
    disk: Arc<Disk>,
    store_failed: CancellationToken,
    stop: CancellationToken,
}

/// The octets on the way within one process.
const WITHIN: usize = 256 * 1024;

impl Session for Within {
    fn connect(&self) -> Connecting<'_> {
        Box::pin(async {
            if let Some(why) = self.over() {
                return Err(why);
            }
            let parts = self.parts.upgrade().ok_or_else(refusal::closed_within)?;
            let (ours, theirs) = tokio::io::duplex(WITHIN);
            let comes = Comes::Known(std::process::id(), Caller::Person);
            parts.run(Arc::clone(&parts).attend_to(theirs, comes));
            Ok((Box::new(ours) as Box<dyn Socket>, [0; 16]))
        })
    }

    fn live(&self) -> BoxFuture<'_, Result<LiveParts, Refused>> {
        Box::pin(async { Ok((self.agent.connection().await?, self.agent.signer())) })
    }

    fn over(&self) -> Option<Refused> {
        if self.store_failed.is_cancelled() {
            return Some(refusal::not_on_disk_within(self.disk.is_full()));
        }
        let ends = self.stop.is_cancelled();
        ends.then(refusal::closed_within)
    }

    fn clock(&self) -> fn() -> u64 {
        let parts = self.parts.upgrade();
        parts.map_or(SuspectMarks::wall_clock_ms, |p| p.clock)
    }
}

impl Parts {
    pub(crate) fn mark(&self, now: &[(Name, u64)]) -> Result<(), Refused> {
        mark(&self.validator, &self.marks, self.clock, now)
    }

    /// Answer the network, follow what is held, and begin what runs.
    async fn begin(
        self: &Arc<Self>,
        contexts: watch::Receiver<Arc<Vec<Bytes>>>,
        events: mpsc::Receiver<Event>,
        joins: ndn_join::Config,
    ) -> Result<(), Refused> {
        self.serve().await?;
        self.serve_lists().await;
        self.takes_own_key().await;
        self.end_what_was_left().await;
        self.renew_anchor().await;
        let me = Arc::downgrade(self);
        let joins = Joins::open(self.for_joins(), joins).await?;
        let (surface, changes) = (joins.surface(), self.feed.changes());
        let _ = self.joins.set(joins);
        // Before anything is followed: what is here may be a thief's.
        self.find_made();
        if let Err(e) = self.read_index().await {
            tracing::debug!(why = %e.why, "the list of collections can't be read yet");
        }
        let mut all: BTreeSet<PolicyId> = self.policy.policies().into_iter().collect();
        all.extend(self.index());
        self.follow_finished(all.into_iter().collect()).await;
        self.run(Self::tell_links(me.clone(), surface, changes));
        self.run(Self::fetch_values(me.clone(), self.feed.changes()));
        self.run(Self::tell_addresses(me.clone(), self.feed.ticks()));
        self.run(Self::take_revocations(me.clone()));
        self.run(Arc::clone(&self.feed).run());
        self.run(Self::watch_changes(me.clone(), self.feed.ticks()));
        self.run(Self::watch_contexts(me.clone(), contexts));
        self.run(Self::rounds(me.clone()));
        self.run(Self::attend(me.clone()));
        self.run(Self::keep_index(me.clone(), self.feed.changes()));
        // Not among the others: they end them.
        tokio::spawn(Self::watch_agent(me, events, self.stop.clone()));
        tokio::spawn(Arc::clone(self).watch_store());
        Ok(())
    }

    fn for_joins(self: &Arc<Self>) -> ndn_join::Parts {
        ndn_join::Parts {
            policy: Arc::clone(&self.policy),
            access: Arc::clone(&self.access),
            objects: Arc::clone(&self.objects),
            signer: Arc::clone(&self.signer),
            notices: Arc::clone(&self.notices),
            validator: Arc::clone(&self.validator),
            keys: Arc::clone(&self.keys),
            app: Arc::clone(self.net.node()),
            records: Arc::clone(&self.ds),
            host: Arc::new(Hosting(Arc::downgrade(self))),
            device: self.me.device.clone(),
            clock: self.clock,
        }
    }

    pub(crate) fn joins(&self) -> Result<&Arc<Joins>, Refused> {
        let running = !self.stop.is_cancelled();
        (self.joins.get())
            .filter(|_| running)
            .ok_or_else(refusal::ended)
    }

    /// Cancelled once the service ends.
    pub(crate) fn stopping(&self) -> CancellationToken {
        self.stop.clone()
    }

    /// Run `task` until the service stops.
    pub(crate) fn run(&self, task: impl Future<Output = ()> + Send + 'static) {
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
        // It ends by itself, and tells the forwarder.
        self.tasks.spawn(async move {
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
        let owners: BTreeSet<Name> = self.kept().into_iter().map(|p| p.owner).collect();
        for prefix in prefixes {
            let own = prefix.has_prefix(&self.me.person);
            if !own && !owners.iter().any(|o| prefix.has_prefix(o)) {
                continue;
            }
            if self.serving.lock().insert(prefix.clone()) {
                self.serve_store(prefix);
            }
        }
    }

    /// Follow all of these, asking the agent once; one by one if it carries them all for no
    /// asking again. Those that can't be are kept with the reason; if the links can't name them
    /// all, the last ones in [`ranked`](Self::ranked). What isn't wanted is passed over.
    pub(crate) async fn follow_all(&self, mut all: Vec<PolicyId>) {
        all = self.ranked(all).await;
        let names = self.only_named();
        let mut over = BTreeMap::new();
        let mut gives_way = Vec::new();
        let done = {
            let mut carried = self.carried.lock().await;
            let mut groups = carried.0.clone();
            let mut more = Vec::new();
            for p in &all {
                let group = group_of(p);
                let has_room = match names.contains(p) {
                    true => room(&groups, &group),
                    false => make_room(&mut groups, &group, &names, &mut gives_way),
                };
                match has_room {
                    Ok(()) => {
                        groups.insert(group);
                        more.push(p.clone());
                    }
                    Err(e) => {
                        over.insert(p.clone(), e);
                    }
                }
            }
            let (persons, crowded) = self.gather(&more).await;
            for (p, e) in crowded.into_iter().filter(|(p, _)| more.contains(p)) {
                let group = group_of(&p);
                if !carried.0.contains(&group) {
                    groups.remove(&group);
                }
                over.insert(p, e);
            }
            let persons = self.and_by_code(persons);
            let done = self.carry(&mut carried, groups, persons).await;
            if done.is_ok() {
                self.give_way(&gives_way).await;
            }
            done
        };
        for p in all {
            let done = match (over.remove(&p), &done) {
                (Some(e), _) => Err(e),
                (None, Ok(())) => self.join_carried(&p).await,
                (None, Err(e)) if e.reason.next() == NextStep::RetryLater => Err(e.clone()),
                (None, Err(_)) => self.follow_one(&p).await,
            };
            if let Err(e) = done {
                tracing::warn!(collection = %p.prefix(), why = %e.why, "nothing of it comes or goes");
                self.followed.lock().insert(p, Some(e));
            }
        }
    }

    /// Follow these but for those whose making isn't finished: nobody is told of them.
    async fn follow_finished(&self, mut all: Vec<PolicyId>) {
        let unfinished = self.finish_all().await;
        all.retain(|p| !unfinished.contains(p));
        if !all.is_empty() {
            self.follow_all(all).await;
        }
    }

    /// Follow what could not be followed before.
    pub(crate) async fn follow_waiting(&self) {
        let mut waiting: BTreeSet<PolicyId> = self.policy.policies().into_iter().collect();
        {
            let followed = self.followed.lock();
            // Also those that are only known by the person's list.
            waiting.extend(followed.keys().cloned());
            waiting.retain(|p| followed.get(p).is_none_or(Option::is_some));
        }
        self.follow_finished(waiting.into_iter().collect()).await;
    }

    /// Ticks after each turn of the feed.
    pub(crate) fn ticks(&self) -> watch::Receiver<u64> {
        self.feed.ticks()
    }

    /// Whether one more can be followed, whose group is `more`: those that are no more than a
    /// name give way to it. `FixLocal` 193.
    pub(crate) async fn has_room(&self, more: &Name) -> Result<(), Refused> {
        let mut groups = self.carried.lock().await.0.clone();
        make_room(&mut groups, more, &self.only_named(), &mut Vec::new())
    }

    /// The collections known only by the person's list: no rules of theirs ever came here, and
    /// nobody asked for them on this device.
    pub(crate) fn only_named(&self) -> BTreeSet<PolicyId> {
        let mut names = self.reasons.only_listed();
        let held = self.policy.policies().into_iter();
        for p in held.chain(self.joined_here()) {
            names.remove(&p);
        }
        names
    }

    /// `these`, whose groups aren't carried any more, wait.
    async fn give_way(&self, these: &[PolicyId]) {
        for p in these {
            self.notices.leave(p).await;
            let why = Some(refusal::too_many());
            self.followed.lock().insert(p.clone(), why);
        }
    }

    /// Leave what nothing is a reason to keep any more: whoever entered it in the list was
    /// removed, or did so after their device was lost. What is stored of it stays. Whether there
    /// was any.
    pub(crate) async fn leave_unwanted(&self) -> Result<bool, Refused> {
        let joined = self.joined_here();
        let mut gone = self.kept();
        gone.retain(|p| !self.is_wanted(p, &joined));
        if gone.is_empty() {
            return Ok(false);
        }
        {
            let mut carried = self.carried.lock().await;
            let (mut groups, persons) = carried.clone();
            gone.iter().for_each(|p| _ = groups.remove(&group_of(p)));
            self.carry(&mut carried, groups, persons).await?;
            for p in &gone {
                self.notices.leave(p).await;
                self.followed.lock().remove(p);
            }
        }
        self.carry_people().await;
        // What was fetched of them goes.
        self.feed.turn();
        Ok(true)
    }

    /// Follow `p`, for which somebody asked here. One that was left only a join brings back, not
    /// what is still to be done of an earlier one.
    pub(crate) async fn follow(&self, p: &PolicyId) -> Result<(), Refused> {
        if self.reasons.is_joining(p) {
            self.wants_again(p).await;
        }
        if self.reasons.is_left(p) {
            return Err(refusal::not_a_collection());
        }
        self.reasons.asked(p);
        self.follow_one(p).await
    }

    async fn follow_one(&self, p: &PolicyId) -> Result<(), Refused> {
        if self.stop.is_cancelled() {
            return Err(refusal::ended());
        }
        let mut carried = self.carried.lock().await;
        let mut groups = carried.0.clone();
        let mut gives_way = Vec::new();
        let group = group_of(p);
        make_room(&mut groups, &group, &self.only_named(), &mut gives_way)?;
        let (persons, mut crowded) = self.gather(std::slice::from_ref(p)).await;
        if let Some(e) = crowded.remove(p) {
            return Err(e);
        }
        let persons = self.and_by_code(persons);
        if groups.insert(group) || persons != carried.1 {
            self.carry(&mut carried, groups, persons).await?;
        }
        self.give_way(&gives_way).await;
        self.join_carried(p).await
    }

    /// Follow `p`, whose group and people the agent carries.
    async fn join_carried(&self, p: &PolicyId) -> Result<(), Refused> {
        self.notices.join(p).await?;
        self.followed.lock().insert(p.clone(), None);
        Ok(())
    }

    /// Everybody in the followed collections and in `more`, as many as the agent carries; and the
    /// collections whose people are too many beside the others', another person's before one's
    /// own: of those nobody.
    async fn gather(&self, more: &[PolicyId]) -> (BTreeSet<Name>, BTreeMap<PolicyId, Refused>) {
        let (mut persons, mut crowded) = (BTreeSet::new(), BTreeMap::new());
        let mut all = self.ranked(self.followed()).await;
        all.extend(more.iter().cloned());
        for p in all {
            let people = self.people(&p).await;
            let new = people.difference(&persons).count();
            if new > 0 && persons.len() + new > self.crowd {
                crowded.insert(p, refusal::too_crowded(self.crowd));
            } else {
                persons.extend(people);
            }
        }
        (persons, crowded)
    }

    /// `persons`, and those that come by a code, as long as the agent carries more.
    fn and_by_code(&self, mut persons: BTreeSet<Name>) -> BTreeSet<Name> {
        for x in self.hosted.persons.lock().iter() {
            if persons.len() < self.crowd && *x != self.me.person {
                persons.insert(x.clone());
            }
        }
        persons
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

    /// The collections kept here, also those that wait.
    pub(crate) fn kept(&self) -> Vec<PolicyId> {
        self.followed.lock().keys().cloned().collect()
    }

    /// The collections whose changes come and go.
    pub(crate) fn followed(&self) -> Vec<PolicyId> {
        let followed = self.followed.lock();
        let on = followed.iter().filter(|(_, waiting)| waiting.is_none());
        on.map(|(p, _)| p.clone()).collect()
    }

    /// Everybody in `p` but this person: whose names the forwarder must let through.
    pub(crate) async fn people(&self, p: &PolicyId) -> BTreeSet<Name> {
        let mut all = self.listed(p).await;
        all.extend(self.policy.signers(p).into_iter().map(|s| s.person));
        all.remove(&self.me.person);
        all
    }

    /// The prefixes of the collections kept here that `person` is in, or may be: while it can't
    /// be told who is in one, anybody may.
    async fn that_list(&self, person: &Name) -> Vec<Name> {
        let mut all = BTreeSet::from_iter(self.kept());
        all.extend(self.policy.policies());
        let mut of = Vec::new();
        for p in all {
            // Nobody else is ever in the list of these.
            if is_index(&p) {
                continue;
            }
            if p.owner == *person || (self.everybody(&p).await).is_none_or(|x| x.contains(person)) {
                of.push(p.prefix());
            }
        }
        of
    }

    /// Everybody whom the rules or some list of `p` name, if they all can be read now.
    async fn everybody(&self, p: &PolicyId) -> Option<BTreeSet<Name>> {
        let writers = self.policy.members(p).await.ok()?.writers;
        // None: its rules aren't here, or not settled.
        if writers.is_empty() || self.policy.policy_heads(p).await.ok()?.is_empty() {
            return None;
        }
        let r = self.access.readers(p).await.ok()?;
        let readers = [r.agreed, r.confirm, r.elsewhere].into_iter().flatten();
        Some(readers.map(|r| r.person).chain(writers).collect())
    }

    /// The owner of `p`, who may write in it, and who may read it.
    pub(crate) async fn listed(&self, p: &PolicyId) -> BTreeSet<Name> {
        let mut all = BTreeSet::from([p.owner.clone()]);
        if let Ok(m) = self.policy.members(p).await {
            all.extend(m.writers);
        }
        if let Ok(readers) = self.access.agreed(p).await {
            all.extend(readers);
        }
        all
    }

    /// Have the agent carry whoever is in the followed collections now, or is about to be. A
    /// collection whose people are too many beside the others' waits, one's own last. Who is in
    /// the others.
    pub(crate) async fn carry_people(&self) -> BTreeSet<Name> {
        let mut carried = self.carried.lock().await;
        let (members, crowded) = self.gather(&[]).await;
        for (p, e) in crowded {
            tracing::warn!(collection = %p.prefix(), why = %e.why, "its people are not carried");
            self.followed.lock().insert(p, Some(e));
        }
        let persons = self.and_by_code(members.clone());
        if persons != carried.1 {
            let groups = carried.0.clone();
            if let Err(e) = self.carry(&mut carried, groups, persons).await {
                tracing::warn!(why = %e.why, "the agent does not carry everybody in the collections");
            }
        }
        members
    }

    /// After each change: the alerts, the lists to answer for, and the people to carry.
    async fn watch_changes(me: Weak<Parts>, mut ticks: watch::Receiver<u64>) {
        loop {
            {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                me.tell_alerts();
                me.serve_lists().await;
                let members = me.carry_people().await;
                me.meet_new(members);
            }
            let Some(asked) = me.upgrade() else { return };
            tokio::select! {
                r = ticks.changed() => if r.is_err() { return },
                () = asked.hosted.persons_moved.notified() => {}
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
            // It may be the revocation that was made ready for.
            me.revoked(true).await;
            me.renew_anchor().await;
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
                Some(Event::Marks(now)) => {
                    me.suspected.lock().said = now;
                    me.mark_all()
                }
                Some(Event::Allowed { app, allowed }) => {
                    me.apps.told(app, allowed);
                    // What waits to be written looks again whether it may.
                    me.feed.turn();
                    Ok(())
                }
                Some(Event::OtherDevices { lost_at, answer }) => {
                    let _ = answer.send(me.other_devices(lost_at));
                    Ok(())
                }
                Some(Event::Revoking {
                    lost,
                    new_enc,
                    answer,
                }) => {
                    let of = Arc::clone(&me);
                    me.run(async move {
                        let _ = answer.send(of.revoking(lost, new_enc).await);
                    });
                    Ok(())
                }
                Some(Event::Revoked(signed)) => {
                    let of = Arc::clone(&me);
                    me.run(async move { of.revoked(signed).await });
                    Ok(())
                }
                Some(Event::Wrote { key, answer }) => {
                    let _ = answer.send(me.wrote(&key));
                    Ok(())
                }
                Some(Event::Lists { person, answer }) => {
                    let of = Arc::clone(&me);
                    me.run(async move {
                        let _ = answer.send(of.that_list(&person).await);
                    });
                    Ok(())
                }
                Some(Event::Chain) => {
                    let done = me.renewed().await;
                    me.takes_own_key().await;
                    let of = Arc::clone(&me);
                    me.run(async move { of.give_keys().await });
                    me.renewals.fetch_add(1, Ordering::SeqCst);
                    me.feed.turn();
                    done
                }
                Some(Event::Address(at)) => {
                    *me.hosted.address.lock() = at;
                    me.hosted.whereabouts.send_modify(|n| *n += 1);
                    Ok(())
                }
                Some(Event::Unreached(devices)) => {
                    *me.hosted.unreached.lock() = devices.into_iter().collect();
                    me.hosted.whereabouts.send_modify(|n| *n += 1);
                    Ok(())
                }
                Some(Event::Departed {
                    from,
                    folder,
                    version,
                    answer,
                }) => {
                    let joins = me.joins.get().map(|j| j.surface());
                    me.run(async move {
                        let taken = match joins {
                            Some(j) => j.take_departure(&from, &folder, &version).await,
                            None => Err(refusal::ended()),
                        };
                        let _ = answer.send(taken);
                    });
                    Ok(())
                }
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

    pub(crate) async fn end(&self, why: Ended) -> Result<(), Refused> {
        let _one = self.closing.lock().await;
        if self.ended.borrow().is_some() {
            return self.store_failure().map_or(Ok(()), Err);
        }
        self.stop.cancel();
        self.guards.lock().clear();
        self.tasks.close();
        let in_order = async {
            let joins = match self.joins.get() {
                Some(joins) => joins.close().await,
                None => Ok(()),
            };
            self.lives.close().await;
            self.tasks.wait().await;
            let notices = self.notices.close().await;
            let objects = self.objects.close().await;
            let synced = store::sync(&self.ds).await;
            joins.and(notices).and(objects).and(synced)
        };
        let done = tokio::time::timeout(CLOSE_WITHIN, in_order).await;
        self.ended.send_replace(Some(why));
        let done = done.unwrap_or_else(|_| {
            tracing::warn!("ending took too long; whatever was answered is on the disk");
            Ok(())
        });
        self.store_failure().map_or(done, Err)
    }
}
