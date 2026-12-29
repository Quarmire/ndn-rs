//! The list of a person's collections, which their devices keep for each other so that each
//! collection appears on all of them (`docs/specs/data-service.md`, §7e). It is a private
//! collection itself; no program names it, and no guest device follows it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::{Opened, Placed};
use ndn_cert::{Role, roles};
use ndn_channel::Core as _;
use ndn_data_client::Sharing;
use ndn_notice::Changed;
use ndn_object::{ObjectRoot, VersionName, envelope};
use ndn_packet::Name;
use ndn_policy::{PolicyId, Verdict};
use ndn_refusal::Refused;
use ndn_security::FOLLOWED_GROUPS_MAX;
use parking_lot::Mutex;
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
/// How long after an entry was written it is written again if it doesn't count: at first, and at
/// most.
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

/// Why a collection is kept here, as this run knows it.
#[derive(Default)]
pub(crate) struct Reasons {
    /// Made on this device.
    made: Mutex<BTreeSet<PolicyId>>,
    /// Asked for on this device in this run, whether anybody let the person in or not.
    asked: Mutex<BTreeSet<PolicyId>>,
    /// Named by the person's list, as far as that can be read.
    listed: Mutex<Option<BTreeSet<PolicyId>>>,
    /// What each version in the list enters: that never changes, only whether it counts.
    read: Mutex<HashMap<Name, Option<PolicyId>>>,
}

impl Reasons {
    pub(crate) fn made(&self, p: &PolicyId) {
        self.made.lock().insert(p.clone());
    }

    pub(crate) fn asked(&self, p: &PolicyId) {
        self.asked.lock().insert(p.clone());
    }

    /// Those only the person's list names, not this device.
    pub(crate) fn only_listed(&self) -> BTreeSet<PolicyId> {
        let mut all = self.listed.lock().clone().unwrap_or_default();
        let (made, asked) = (self.made.lock(), self.asked.lock());
        all.retain(|p| !made.contains(p) && !asked.contains(p));
        all
    }

    #[cfg(test)]
    pub(crate) fn lists(&self, p: &PolicyId) -> bool {
        self.listed
            .lock()
            .as_ref()
            .is_some_and(|all| all.contains(p))
    }
}

/// What one run of the service knows of the list.
#[derive(Default)]
struct Keeping {
    /// The epoch at which it was read.
    read: Option<u64>,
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

    /// The collections this device made or joined itself: those it enters. Of no other it can
    /// tell whether the person wanted it: who has a stolen device can write a collection's rules
    /// so that they name the person, or join one there.
    fn to_enter(&self) -> BTreeSet<PolicyId> {
        let mut all = self.reasons.made.lock().clone();
        all.extend(self.joined_here());
        all.retain(|p| !is_index(p) && !self.is_unfinished(p));
        all
    }

    pub(crate) fn joined_here(&self) -> BTreeSet<PolicyId> {
        let all = self.joins().map(|j| j.joined()).unwrap_or_default();
        all.into_iter().map(|j| j.joined.collection).collect()
    }

    /// Find those this device made in earlier runs: their first rules are its own. That it
    /// changed the rules of one says nothing.
    pub(crate) fn find_made(&self) {
        for p in self.policy.policies() {
            if p.owner != self.me.person {
                continue;
            }
            let first = |v: &VersionName| {
                let wire = self.objects.store().fetch(v.name()).ok().flatten();
                let read = wire.and_then(|wire| envelope(&wire).ok());
                read.is_some_and(|e| e.parents.is_empty())
            };
            let mut rules = self.policy.versions(&p, Some(&p.pid)).into_iter();
            if rules.any(|(v, s)| v.keyword() == b"pol" && s.device == self.me.device && first(&v))
            {
                self.reasons.made(&p);
            }
        }
    }

    /// Whether anything but its being here is a reason to keep `p`: the person's list names it, or
    /// this device made it, joined it or was asked for it. While the list can't be read, that it
    /// is here is one.
    pub(crate) fn is_wanted(&self, p: &PolicyId, joined: &BTreeSet<PolicyId>) -> bool {
        let of = |all: &Mutex<BTreeSet<PolicyId>>| all.lock().contains(p);
        let listed = self.reasons.listed.lock();
        is_index(p)
            || listed.as_ref().is_none_or(|all| all.contains(p))
            || of(&self.reasons.made)
            || of(&self.reasons.asked)
            || joined.contains(p)
    }

    /// Those of `all` that are [wanted](Self::is_wanted), in the order in which they get a place:
    /// the list, the person's own, those joined or asked for here, those whose rules name the
    /// person, the others, and last those that are no more than a name.
    pub(crate) async fn ranked(&self, all: Vec<PolicyId>) -> Vec<PolicyId> {
        let (joined, names) = (self.joined_here(), self.only_named());
        let mut out = Vec::with_capacity(all.len());
        for p in all.into_iter().filter(|p| self.is_wanted(p, &joined)) {
            let rank = if is_index(&p) {
                0
            } else if names.contains(&p) {
                5
            } else if p.owner == self.me.person {
                1
            } else if joined.contains(&p) || self.reasons.asked.lock().contains(&p) {
                2
            } else if self.listed(&p).await.contains(&self.me.person) {
                3
            } else {
                4
            };
            out.push((rank, p));
        }
        out.sort();
        out.into_iter().map(|(_, p)| p).collect()
    }

    /// The collections entered in `index`: by any version there that counts and belongs where it
    /// lies, whatever was written over it or removed it. So nobody takes one away, and what a
    /// stolen device entered goes when what it signed counts no more.
    async fn entries(&self, index: &PolicyId) -> Result<BTreeSet<PolicyId>, Refused> {
        if self.policy.policy_heads(index).await?.is_empty() {
            return Err(refusal::on_hold());
        }
        // If the list opens, whatever of it doesn't now never will here.
        self.access.agreed(index).await?;
        let mut all = BTreeSet::new();
        for (v, _) in self.policy.versions(index, None) {
            // However they came into the rules, nobody else's counts.
            if v.keyword() != b"obj"
                || v.writer() != self.me.person
                || !matches!(self.policy.judge(&v).await, Verdict::Valid)
            {
                continue;
            }
            let known = self.reasons.read.lock().get(v.name()).cloned();
            let enters = match known {
                Some(enters) => enters,
                None => {
                    let Some(enters) = self.reads(&v).await else {
                        continue;
                    };
                    let mut read = self.reasons.read.lock();
                    read.insert(v.name().clone(), enters.clone());
                    enters
                }
            };
            all.extend(enters);
        }
        Ok(all)
    }

    /// What the version `v` of the list enters, if it can be opened.
    async fn reads(&self, v: &VersionName) -> Option<Option<PolicyId>> {
        let at = self.access.open_path(std::slice::from_ref(v)).await.pop()?;
        let (Ok(Placed::At(path)), Ok(Opened::Value(value))) =
            (at, self.access.open_value(v).await)
        else {
            return None;
        };
        Some(entered(&path, &value))
    }

    /// The collections of others the list names, if it can be read.
    pub(crate) async fn others_listed(&self) -> BTreeSet<PolicyId> {
        let Some(index) = self.index() else {
            return BTreeSet::new();
        };
        let mut all = self.entries(&index).await.unwrap_or_default();
        all.retain(|p| p.owner != self.me.person);
        all
    }

    /// Read the list, if it is here and can be: what isn't wanted any more is known then.
    pub(crate) async fn read_index(&self) -> Result<(), Refused> {
        let Some(index) = self.index() else {
            return Ok(());
        };
        if self.policy.policies().contains(&index) {
            let entered = self.entries(&index).await?;
            *self.reasons.listed.lock() = Some(entered);
        }
        Ok(())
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
        let mine = me.to_enter();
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
        let listed = me.reasons.listed.lock().clone().unwrap_or_default();
        for p in mine {
            if listed.contains(&p) {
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

    /// Read what is entered, if it may be other than it was, follow what is new, and leave what
    /// nothing names any more.
    async fn read(&mut self, me: &Parts, index: &PolicyId) -> Result<(), Refused> {
        let epoch = me.feed.local().epoch_of(index)();
        if self.read == Some(epoch) {
            return Ok(());
        }
        me.read_index().await?;
        let left = me.leave_unwanted().await?;
        let entered = me.reasons.listed.lock().clone().unwrap_or_default();
        me.follow_new(&entered).await;
        if left {
            // Others may have waited for the places.
            me.follow_waiting().await;
        }
        self.read = Some(epoch);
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
            self.follow_all(new).await;
        }
    }
}
