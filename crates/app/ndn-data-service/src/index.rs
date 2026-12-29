//! The list of a person's collections, which their devices keep for each other so that each
//! collection appears on all of them (`docs/specs/data-service.md`, §7e). It is a private
//! collection itself; no program names it, and no guest device follows it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::{Role, roles};
use ndn_channel::Core as _;
use ndn_data_client::Sharing;
use ndn_notice::Changed;
use ndn_object::ObjectRoot;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_security::FOLLOWED_GROUPS_MAX;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::apps::Caller;
use crate::duties::Pace;
use crate::feed::Changes;
use crate::make::id_of;
use crate::refusal;
use crate::service::Parts;

/// How long a device that has something to enter waits for another's list before it makes one.
const COMES_WITHIN: Duration = Duration::from_secs(10);
/// How long after a try that failed the next is made: at first, and at most.
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(600);
/// How long after an entry was written it is written again if it is gone or wrong: at first, and
/// at most. Whoever takes it away again and again makes this device sign no more than that.
const AGAIN: Duration = Duration::from_secs(60);
const AGAIN_MAX: Duration = Duration::from_secs(3_600);

fn root_of(person: &Name) -> ObjectRoot {
    ObjectRoot::derived(person, b"ndn-data/index/1")
}

/// Whether `p` is where a person's devices list their collections. No program names it.
pub(crate) fn is_index(p: &PolicyId) -> bool {
    let first = p.pid.components().first();
    first.is_some_and(|c| c.value[..] == root_of(&p.owner).0)
}

/// Where the collection with the Name TLV `name` is entered.
fn path_of(name: &[u8]) -> Name {
    use std::fmt::Write as _;
    let digest = Sha256::digest(name);
    let hex = digest[..16].iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    });
    Name::root().append(hex)
}

/// The collection that `value` at `path` enters: none, if it belongs elsewhere.
fn entered(path: &Name, value: &Bytes) -> Option<PolicyId> {
    let name = Name::decode_from_tlv(value.clone()).ok()?;
    let is = name.encode_to_tlv() == *value && path_of(value) == *path;
    let p = PolicyId::of_prefix(&name).filter(|_| is)?;
    (!is_index(&p)).then_some(p)
}

fn sooner(a: Option<Instant>, b: Instant) -> Option<Instant> {
    Some(a.map_or(b, |a| a.min(b)))
}

/// What one run of the service knows of the list.
#[derive(Default)]
struct Keeping {
    /// What is entered, and the epoch at which that was read.
    read: Option<(u64, BTreeSet<PolicyId>)>,
    /// When this device makes a list, if none came.
    makes: Option<Instant>,
    /// The next try after one that failed.
    tried: Option<Pace>,
    /// When an entry of this device's may be written again.
    again: BTreeMap<PolicyId, Pace>,
}

impl Parts {
    /// This person's list, if this device keeps it: a guest device or a relay isn't told what
    /// the person has.
    pub(crate) fn index(&self) -> Option<PolicyId> {
        let (me, device) = (&self.me.person, &self.me.device);
        let role = roles::parse_device_identity(me, device)?.role;
        let own = matches!(role, Role::Admin | Role::Member);
        own.then(|| id_of(me, root_of(me).0, Sharing::Private))
    }

    /// Follow every collection the list names, and enter there every one this person made or was
    /// let into; for ever.
    pub(crate) async fn keep_index(me: Weak<Parts>, changes: Changes) {
        let mut keeping = Keeping::default();
        let (index, mut ticks, mut rounds) = {
            let Some(me) = me.upgrade() else { return };
            let Some(index) = me.index() else { return };
            (index, changes.ticks(), me.rounds.subscribe())
        };
        loop {
            let next = {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                rounds.borrow_and_update();
                let changed = match changes.take() {
                    Changed::All => true,
                    Changed::These(these) => these.iter().any(|(p, _)| *p == index),
                };
                keeping.see(&me, &index, changed).await
            };
            let next = async {
                match next {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                r = ticks.changed() => if r.is_err() { return },
                r = rounds.changed() => if r.is_err() { return },
                () = next => {}
            }
        }
    }

    /// The collections kept here that this person made or was let into.
    async fn to_enter(&self) -> BTreeSet<PolicyId> {
        let mut all = BTreeSet::new();
        for p in self.policy.policies() {
            if is_index(&p) || self.is_unfinished(&p) {
                continue;
            }
            // One that somebody else's code named and that never let this person in isn't theirs.
            if p.owner == self.me.person || self.listed(&p).await.contains(&self.me.person) {
                all.insert(p);
            }
        }
        all
    }

    /// The collections entered in `index`. Of several values at one path each counts that
    /// belongs there; that an entry was removed counts nowhere.
    async fn entries(&self, index: &PolicyId) -> Result<BTreeSet<PolicyId>, Refused> {
        let core = self.feed.local();
        let found = core.objects(index, None).await?;
        let mut all = BTreeSet::new();
        for o in found.ok_or_else(refusal::on_hold)?.objects {
            for v in &o.stands.heads {
                // However it came into the rules, nobody else's counts.
                if v.writer() != self.me.person {
                    continue;
                }
                if let Ok(value) = core.value(index, v, false).await {
                    all.extend(entered(&o.path, &value));
                }
            }
        }
        Ok(all)
    }

    /// Whether this device can open what is sealed for its person.
    async fn has_own_key(&self) -> bool {
        if self.access.own_current().await.is_err() {
            self.fetch_key(&self.me.person).await;
        }
        let Ok(key) = self.access.own_current().await else {
            return false;
        };
        let tags = self.agent.tags(&key.public).await;
        tags.is_ok_and(|tags| !tags.is_empty())
    }

    async fn enter(self: &Arc<Self>, index: &PolicyId, p: &PolicyId) -> Result<(), Refused> {
        let name = p.prefix().encode_to_tlv();
        let mut id = [0; 16];
        getrandom::getrandom(&mut id)
            .map_err(|e| refusal::store_failed("the system's random source failed", e))?;
        let (who, path) = (&Caller::Service, path_of(&name));
        self.put(who, index, &path, &name, &id, false).await?;
        Ok(())
    }
}

impl Keeping {
    /// After a try that failed. When the next is made.
    fn failed(&mut self, what: &str, why: &str) -> Option<Instant> {
        tracing::debug!(why, "{what}; it is tried again");
        let first = Pace::first(RETRY);
        let next = self.tried.unwrap_or(first).later(RETRY_MAX);
        self.tried = Some(next);
        Some(next.next)
    }

    /// Do what is to be done now. When to look again, if nothing moves before.
    async fn see(&mut self, me: &Arc<Parts>, index: &PolicyId, changed: bool) -> Option<Instant> {
        if changed {
            self.read = None;
        }
        let made = me.policy.policies().contains(index);
        if made && let Err(e) = self.read(me, index).await {
            // What is missing of it ticks when it comes.
            tracing::debug!(why = %e.why, "the list of collections can't be read yet");
            return None;
        }
        if let Some(tried) = &self.tried
            && Instant::now() < tried.next
        {
            return Some(tried.next);
        }
        let mine = me.to_enter().await;
        if !made {
            if mine.is_empty() {
                return None;
            }
            let at = *(self.makes).get_or_insert_with(|| Instant::now() + COMES_WITHIN);
            if Instant::now() < at {
                return Some(at);
            }
            // A device that was just paired gets the person's key later.
            if !me.has_own_key().await {
                return self.failed("no list of collections is made", "the key isn't here");
            }
            let root = root_of(&me.me.person).0;
            if let Err(e) = me.create(root, Sharing::Private).await {
                return self.failed("the list of collections isn't made", &e.why);
            }
        }
        let now = Instant::now();
        let mut next = None;
        let mut missing = Vec::new();
        for p in mine {
            if (self.read.as_ref()).is_some_and(|(_, entered)| entered.contains(&p)) {
                continue;
            }
            match self.again.get(&p).filter(|a| now < a.next) {
                Some(again) => next = sooner(next, again.next),
                None => missing.push(p),
            }
        }
        if missing.is_empty() {
            self.tried = None;
            return next;
        }
        // Lists made apart become one, and one that names somebody goes, before more is sealed.
        if me.is_torn(index).await
            && let Err(e) = Arc::clone(me).mend_list(index).await
        {
            return self.failed("the list of collections isn't mended", &e.why);
        }
        for p in missing {
            if let Err(e) = me.enter(index, &p).await {
                return self.failed("a collection isn't entered", &e.why);
            }
            let pace = self.again.get(&p).copied();
            let pace = pace.unwrap_or(Pace::first(AGAIN)).later(AGAIN_MAX);
            self.again.insert(p, pace);
        }
        self.tried = None;
        // It is read again once it ticks.
        next
    }

    /// Read what is entered, if it may be other than it was, and follow what is new.
    async fn read(&mut self, me: &Parts, index: &PolicyId) -> Result<(), Refused> {
        let epoch = me.feed.local().epoch_of(index)();
        if self.read.as_ref().is_some_and(|(at, _)| *at == epoch) {
            return Ok(());
        }
        let entered = me.entries(index).await?;
        me.forget_names(&entered).await?;
        me.follow_new(&entered).await;
        self.read = Some((epoch, entered));
        Ok(())
    }
}

impl Parts {
    /// Follow those of `entered` that aren't kept here yet. Of more than the links can name so
    /// many wait: a stolen device could enter names without end.
    async fn follow_new(&self, entered: &BTreeSet<PolicyId>) {
        let kept: BTreeSet<PolicyId> = self.kept().into_iter().collect();
        let mut new: Vec<PolicyId> = entered.difference(&kept).cloned().collect();
        new.sort_by_key(|p| p.owner != self.me.person);
        new.truncate((2 * FOLLOWED_GROUPS_MAX).saturating_sub(kept.len()));
        if !new.is_empty() {
            self.named.lock().extend(new.iter().cloned());
            self.follow_all(new).await;
        }
    }
}
