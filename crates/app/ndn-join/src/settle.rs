//! Keeping it so: who may link follows who is in, and a collection two of the owner's devices
//! changed apart becomes one again.
//!
//! It is all read off the heads of each collection, at the start and at every change, so
//! nothing here has to be remembered. While a collection is on hold, or nothing of it is held,
//! everything stays as it was: a link cut then could be the one that brings the end of the hold.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ndn_access::{Admission, KeyAnswer};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::{PolicyBody, PolicyId};
use ndn_refusal::Refused;

use crate::invite::{DEPARTED_MS, lacks};
use crate::records::{CodeRecord, JoinedRecord};
use crate::rt::{self, Instant};
use crate::surface::{View, Views};
use crate::{Collection, Departure, Grant, Inner, Role};

/// How long a device leaves a merge to the one whose head has the lowest name; doubled after
/// each try.
const MERGE_AFTER: Duration = Duration::from_secs(5);
const MERGE_AFTER_MAX: Duration = Duration::from_secs(300);
/// How long a merge waits for the keys of those another device let in; whose key doesn't come
/// is listed without one.
const KEYS_WITHIN: Duration = Duration::from_secs(10);
/// How often everything is looked at when nothing happens: codes are forgotten by the clock.
const IDLE: Duration = Duration::from_secs(3_600);

/// What the links were last told of a person let in, or of the inviter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    Granted { write: bool },
    Gone,
}

/// A split this device is to merge. It is kept once healed: two devices that merge at once
/// split it again, and find their way only by pauses that go on growing.
struct Merge {
    stands: bool,
    /// The heads it was last seen between.
    heads: Vec<Name>,
    due: Instant,
    pause: Duration,
    under_way: bool,
}

/// What the last looks came to.
#[derive(Default)]
pub(crate) struct Settled {
    /// By code, and by collection joined.
    codes: BTreeMap<[u8; 16], Told>,
    joined: BTreeMap<PolicyId, Told>,
    merges: BTreeMap<PolicyId, Merge>,
    /// The policy's authority and the keyring's generation each view was made at.
    seen: BTreeMap<PolicyId, (u64, u64)>,
    carried: Option<BTreeSet<Name>>,
    /// The keyring's generation the routes were made at.
    routed: Option<u64>,
}

/// Who is in a collection, as its heads say.
struct Now {
    heads: Vec<(VersionName, PolicyBody)>,
    writers: BTreeSet<Name>,
    removed: BTreeSet<Name>,
    /// Whom any list names; `None` while a list doesn't open here.
    readers: Option<BTreeSet<Name>>,
}

impl Now {
    /// Whether `person` is in; `None` while that can't be told.
    fn is_in(&self, person: &Name) -> Option<bool> {
        if self.removed.contains(person) {
            return Some(false);
        }
        if self.writers.contains(person) {
            return Some(true);
        }
        self.readers.as_ref().map(|r| r.contains(person))
    }

    /// The version that says `person` is out.
    fn without(&self, person: &Name) -> Option<Name> {
        let removes = |b: &PolicyBody| {
            (b.removes.iter()).filter(|e| e.person == *person).any(|e| {
                !b.readmits
                    .iter()
                    .any(|r| r.person == e.person && r.rid == e.rid)
            })
        };
        let head = self.heads.iter().find(|(_, b)| removes(b));
        let head = head.or_else(|| self.heads.first());
        head.map(|(v, _)| v.name().clone())
    }

    /// Whether the heads differ in who is in, as far as `persons` go: a writer not all of them
    /// list, or more than one list.
    fn splits(&self, persons: &[Name]) -> bool {
        let lists: BTreeSet<Option<&Name>> =
            self.heads.iter().map(|(_, b)| b.acl.as_ref()).collect();
        let unlisted = |x: &Name| {
            self.writers.contains(x) && !self.heads.iter().all(|(_, b)| b.writers.contains(x))
        };
        self.heads.len() > 1 && (lists.len() > 1 || persons.iter().any(unlisted))
    }
}

/// Look at everything whenever something changed, until the joins are gone.
pub(crate) async fn run(inner: Weak<Inner>, mut changes: tokio::sync::watch::Receiver<u64>) {
    loop {
        let Some((wake, stop, due)) = inner.upgrade().map(|i| {
            let due = i.next_due();
            (Arc::clone(&i.wake), i.stop.clone(), due)
        }) else {
            return;
        };
        let idle = due.map_or(IDLE, |at| at.saturating_duration_since(Instant::now()));
        tokio::select! {
            () = stop.cancelled() => return,
            r = changes.changed() => if r.is_err() {
                return;
            },
            () = wake.notified() => {}
            () = rt::sleep(idle.min(IDLE)) => {}
        }
        let Some(inner) = inner.upgrade() else {
            return;
        };
        inner.settle().await;
    }
}

impl Inner {
    fn next_due(&self) -> Option<Instant> {
        let s = self.settled.lock();
        let waiting = s.merges.values().filter(|m| m.stands && !m.under_way);
        waiting.map(|m| m.due).min()
    }

    /// One look at every collection with a used code or a join here, and at every one this
    /// person owns.
    pub(crate) async fn settle(&self) {
        let _busy = self.busy.read().await;
        let _one = self.settling.lock().await;
        if self.stop.is_cancelled() {
            return;
        }
        self.forget();
        {
            let codes = self.codes.lock();
            let mut s = self.settled.lock();
            s.codes.retain(|token, _| codes.contains_key(token));
        }
        let mut codes: BTreeMap<PolicyId, Vec<CodeRecord>> = BTreeMap::new();
        for c in self.codes.lock().values().filter(|c| c.rec.used.is_some()) {
            let of = codes.entry(c.rec.collection.clone()).or_default();
            of.push(c.rec.clone());
        }
        let joined: BTreeMap<PolicyId, JoinedRecord> = {
            let all = self.joined.lock();
            all.iter()
                .map(|(p, j)| (p.clone(), j.rec.clone()))
                .collect()
        };
        let mut all: BTreeSet<PolicyId> = codes.keys().chain(joined.keys()).cloned().collect();
        all.extend((self.parts.policy.policies().into_iter()).filter(|p| p.owner == self.person));
        let before = self.views.load_full();
        let mut views = Views::new();
        for p in all {
            let folder = crate::invite::pol_prefix(&p);
            let old = before.get(&folder);
            let used = codes.remove(&p).unwrap_or_default();
            let rec = joined.get(&p);
            let view = match self.settle_one(&p, &used, rec, old).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(pid = %p.pid, why = %e, "a collection was not looked at");
                    old.cloned()
                }
            };
            // What nothing is held of has its owner at least.
            let view = view.or_else(|| rec.map(|r| Arc::new(self.view(&p, None, None, Some(r)))));
            views.extend(view.map(|v| (folder, v)));
        }
        let persons: BTreeSet<Name> = (views.values())
            .flat_map(|v| v.persons())
            .filter(|x| **x != self.person)
            .cloned()
            .collect();
        let moved = {
            let mut s = self.settled.lock();
            let moved = s.carried.as_ref() != Some(&persons);
            if moved {
                s.carried = Some(persons.clone());
            }
            moved
        };
        if moved {
            self.parts.host.carry(&persons);
        }
        let generation = self.parts.validator.keyring().generation();
        let held = self.settled.lock().routed.replace(generation) == Some(generation);
        let same = *before == views;
        if !same || !held {
            let routes = self.routes_of(&views);
            let rerouted = **self.routes.load() != routes;
            self.views.store(Arc::new(views));
            self.routes.store(Arc::new(routes));
            if !same || rerouted {
                self.view_changes.send_modify(|n| *n += 1);
            }
        }
        for rec in joined.values() {
            let waits = |j: &crate::HeldJoin| j.waiting.is_some();
            if self.joined.lock().get(&rec.collection).is_some_and(waits) {
                self.look_at(rec).await;
            }
        }
    }

    /// Look at `p`: tell the links, and see to a split. Its view, or the old one while nothing
    /// can be told.
    async fn settle_one(
        &self,
        p: &PolicyId,
        used: &[CodeRecord],
        joined: Option<&JoinedRecord>,
        old: Option<&Arc<View>>,
    ) -> Result<Option<Arc<View>>, Refused> {
        let policy = &self.parts.policy;
        let at = (
            policy
                .authority(p)
                .load(std::sync::atomic::Ordering::Acquire),
            self.parts.validator.keyring().generation(),
        );
        let known = {
            let s = self.settled.lock();
            let told = used.iter().all(|c| s.codes.contains_key(&c.token));
            let due = s.merges.get(p).is_some_and(|m| m.stands);
            let told = told && (joined.is_none() || s.joined.contains_key(p));
            told && !due && s.seen.get(p) == Some(&at)
        };
        if known && old.is_some() {
            return Ok(old.cloned());
        }
        let now = self.now_in(p).await?;
        for rec in used {
            self.settle_code(rec, now.as_ref()).await;
        }
        if let Some(rec) = joined {
            self.settle_joined(rec, now.as_ref());
        }
        let Some(now) = now else {
            return Ok(old.cloned());
        };
        self.settle_split(p, used, &now);
        if now.readers.is_some() {
            self.settled.lock().seen.insert(p.clone(), at);
        }
        let view = self.view(p, Some(&now), old, joined);
        Ok(Some(match old {
            Some(o) if **o == view => Arc::clone(o),
            _ => Arc::new(view),
        }))
    }

    /// Who is in `p`; `None` on hold, or with no version of it in force here.
    async fn now_in(&self, p: &PolicyId) -> Result<Option<Now>, Refused> {
        let policy = &self.parts.policy;
        if policy.on_hold(p).await? {
            return Ok(None);
        }
        let mut heads = Vec::new();
        for h in policy.policy_heads(p).await? {
            let b = policy.body(&h).await?;
            heads.push((h, b));
        }
        if heads.is_empty() {
            return Ok(None);
        }
        let m = policy.members(p).await?;
        let readers = if heads.iter().all(|(_, b)| b.acl.is_none()) {
            Some(BTreeSet::new())
        } else {
            let r = self.parts.access.readers(p).await.ok();
            r.map(|r| {
                let all = [r.agreed, r.confirm, r.elsewhere].concat();
                all.into_iter().map(|x| x.person).collect()
            })
        };
        Ok(Some(Now {
            heads,
            writers: m.writers.into_iter().collect(),
            removed: m.removed.into_iter().collect(),
            readers,
        }))
    }

    fn view(
        &self,
        p: &PolicyId,
        now: Option<&Now>,
        old: Option<&Arc<View>>,
        joined: Option<&JoinedRecord>,
    ) -> View {
        let readers = now.map(|n| n.readers.clone());
        let mut writers = now.map(|n| n.writers.clone()).unwrap_or_default();
        writers.insert(p.owner.clone());
        View::new(Collection {
            write: writers.contains(&self.person),
            writers,
            removed: now.map(|n| n.removed.clone()).unwrap_or_default(),
            // A list that doesn't open just now names whom it named.
            readers: match readers.flatten() {
                Some(r) => r,
                None => old.map(|v| v.of.readers.clone()).unwrap_or_default(),
            },
            inviter: joined.map(|r| (r.inviter.clone(), r.inviter_key)),
            id: p.clone(),
        })
    }

    /// Whom a code of this device let in may link while they are in; let go, they are told by
    /// which version, for seven days.
    async fn settle_code(&self, rec: &CodeRecord, now: Option<&Now>) {
        let Some(c) = &rec.claim else {
            return;
        };
        let host = &self.parts.host;
        let told = self.settled.lock().codes.get(&rec.token).copied();
        let next = match now.and_then(|n| n.is_in(&c.person)) {
            // While it can't be told, whoever was in stays so.
            None if told.is_some() || rec.let_go_ms.is_some() => return,
            None => Told::Granted {
                write: rec.role == Role::Write,
            },
            Some(true) => Told::Granted {
                write: now.map_or(rec.role == Role::Write, |n| n.writers.contains(&c.person)),
            },
            Some(false) => Told::Gone,
        };
        let let_go_ms = match next {
            Told::Granted { .. } => None,
            Told::Gone => rec.let_go_ms.or(Some((self.parts.clock)())),
        };
        if told == Some(next) && let_go_ms == rec.let_go_ms {
            return;
        }
        match next {
            Told::Granted { write } => host.grant(&Grant {
                key: c.digest,
                person: c.person.clone(),
                collection: rec.collection.clone(),
                write,
            }),
            Told::Gone => {
                let version = now.and_then(|n| n.without(&c.person));
                if let (Some(version), Some(at)) = (version, let_go_ms) {
                    host.departure(&Departure {
                        key: c.digest,
                        person: c.person.clone(),
                        collection: rec.collection.clone(),
                        version,
                        until_ms: at.saturating_add(DEPARTED_MS),
                    });
                }
                host.revoke_grant(&c.digest, &rec.collection);
            }
        }
        self.settled.lock().codes.insert(rec.token, next);
        if let_go_ms != rec.let_go_ms {
            let _turn = self.turn.lock().await;
            let rec = CodeRecord {
                let_go_ms,
                ..rec.clone()
            };
            if let Err(e) = self.save(&rec).await {
                tracing::warn!(why = %e, "when a person was let go is not written down");
                self.settled.lock().codes.remove(&rec.token);
            }
        }
    }

    /// The inviter's device may link back while this person is in. Let go, what is held stays
    /// readable here.
    fn settle_joined(&self, rec: &JoinedRecord, now: Option<&Now>) {
        let p = &rec.collection;
        let told = self.settled.lock().joined.get(p).copied();
        let next = match now {
            Some(n) if n.removed.contains(&self.person) => Told::Gone,
            Some(n) if n.writers.contains(&self.person) => Told::Granted { write: true },
            _ => match told {
                Some(_) if now.is_none() => return,
                _ => Told::Granted {
                    write: rec.role == Role::Write,
                },
            },
        };
        if told == Some(next) {
            return;
        }
        match next {
            Told::Granted { write } => self.grant_inviter(rec, write),
            Told::Gone => self.parts.host.revoke_grant(&rec.inviter_key, p),
        }
        self.settled.lock().joined.insert(p.clone(), next);
    }

    /// A split of `p` in which somebody this device let in has a part: this device merges it at
    /// once if the lowest-named head is its own, else after a pause.
    fn settle_split(&self, p: &PolicyId, used: &[CodeRecord], now: &Now) {
        let people =
            (used.iter()).filter_map(|r| Some((r.token, r.claim.as_ref()?.person.clone())));
        let people: Vec<([u8; 16], Name)> =
            people.filter(|(_, x)| now.is_in(x) == Some(true)).collect();
        let persons: Vec<Name> = people.iter().map(|(_, x)| x.clone()).collect();
        if persons.is_empty() || !now.splits(&persons) {
            // A merge of this device's own says itself what it came to.
            let healed = {
                let mut s = self.settled.lock();
                let m = s.merges.get_mut(p);
                m.is_some_and(|m| std::mem::take(&mut m.stands) && !m.under_way)
            };
            if healed {
                people
                    .iter()
                    .for_each(|(token, _)| self.wait_for(token, None));
            }
            return;
        }
        let heads: Vec<Name> = now.heads.iter().map(|(v, _)| v.name().clone()).collect();
        let own = self.parts.objects.key_digest();
        let first = (self.parts.policy.versions(p, Some(&p.pid)).into_iter())
            .any(|(v, s)| *v.name() == heads[0] && s.key_digest == own);
        let at = Instant::now();
        let mut s = self.settled.lock();
        let m = s.merges.entry(p.clone()).or_insert_with(|| Merge {
            stands: false,
            heads: Vec::new(),
            due: at + MERGE_AFTER,
            pause: MERGE_AFTER,
            under_way: false,
        });
        if !m.stands && at >= m.due + MERGE_AFTER_MAX {
            m.pause = MERGE_AFTER;
        }
        m.stands = true;
        if m.heads != heads {
            m.heads = heads;
            m.due = if first { at } else { at + m.pause };
        }
        if m.under_way || at < m.due {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            return;
        };
        m.under_way = true;
        let admissions = (people.into_iter())
            .map(|(token, person)| {
                let write = now.writers.contains(&person);
                let a = Admission {
                    person,
                    write,
                    readmit: Vec::new(),
                };
                (token, a)
            })
            .collect();
        // Everyone the merged list is to have a key for.
        let listed = now.heads.iter().any(|(_, b)| b.acl.is_some());
        let readers = (now.writers.iter().chain(now.readers.iter().flatten()))
            .filter(|x| listed && **x != self.person)
            .cloned()
            .collect();
        rt::spawn(me.merge(p.clone(), admissions, readers));
    }

    /// Fetch the owner's context fresh, so that the other devices' heads may be merged, then
    /// let everyone in again: a version is signed only if the heads differ.
    ///
    /// The keys of `readers` this device lacks, as those another device let in, are fetched
    /// first: a list made without them has no key for them.
    async fn merge(
        self: Arc<Self>,
        p: PolicyId,
        admissions: Vec<([u8; 16], Admission)>,
        readers: BTreeSet<Name>,
    ) {
        let _busy = self.busy.read().await;
        let refresh = async {
            self.parts.host.refresh(&p.owner).await?;
            if rt::timeout(KEYS_WITHIN, self.fetch_keys(&readers))
                .await
                .is_err()
            {
                tracing::info!(pid = %p.pid, "a split is merged without some reader's key");
            }
            Ok(())
        };
        let refreshed: Result<(), Refused> = tokio::select! {
            () = self.stop.cancelled() => return,
            r = refresh => r,
        };
        for (token, a) in &admissions {
            let r = match &refreshed {
                Ok(()) => self.merge_for(&p, a).await,
                Err(e) => Err(e.clone()),
            };
            let waiting = r.unwrap_or_else(|e| {
                tracing::info!(pid = %p.pid, why = %e, "a split is not merged");
                Some(e)
            });
            self.wait_for(token, waiting);
        }
        let heads = self.parts.policy.policy_heads(&p).await;
        if let Some(m) = self.settled.lock().merges.get_mut(&p) {
            m.under_way = false;
            m.stands = heads.map_or(true, |h| h.len() > 1);
            m.due = Instant::now() + m.pause;
            m.pause = (m.pause * 2).min(MERGE_AFTER_MAX);
        }
        self.wake.notify_one();
    }

    /// Make one head of several that lets `a`'s person in. What this device or another has
    /// merged already needs no more: two devices that each made one more version would split it
    /// again. What the person lacks in the new list, if anything.
    async fn merge_for(&self, p: &PolicyId, a: &Admission) -> Result<Option<Refused>, Refused> {
        if self.parts.policy.policy_heads(p).await?.len() < 2 {
            return Ok(None);
        }
        let admitted = self.parts.access.admit(p, a).await?;
        if lacks(p, &admitted, &a.person).is_none() {
            return Ok(None);
        }
        // Their key changed while the list was made.
        let again = self.parts.access.admit(p, a).await?;
        Ok(lacks(p, &again, &a.person))
    }

    /// Fetch the encryption keys of `persons` that aren't held here.
    async fn fetch_keys(&self, persons: &BTreeSet<Name>) {
        for x in persons {
            if let KeyAnswer::Unproven(_) = self.parts.keys.current(x).await
                && let Err(e) = self.parts.host.refresh(x).await
            {
                tracing::info!(person = %x, why = %e, "a reader's key doesn't come");
            }
        }
    }
}
