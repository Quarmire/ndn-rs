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
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_security::self_certifying::self_certifying_digest;
use ndn_surface::{Collection, Departure, Grant};

use crate::invite::DEPARTED_MS;
use crate::members::Now;
use crate::records::{CodeRecord, JoinedRecord};
use crate::rt::{self, Instant};
use crate::surface::{Views, collection_of};
use crate::{Inner, Role, refusal};

/// How long a device leaves a merge to the one whose head has the lowest name; doubled after
/// each try.
const MERGE_AFTER: Duration = Duration::from_secs(5);
const MERGE_AFTER_MAX: Duration = Duration::from_secs(300);
/// How long a merge waits for the keys of those another device let in; whose key doesn't come
/// is listed without one, until the device that let them in has everybody's.
const KEYS_WITHIN: Duration = Duration::from_secs(10);
/// How often everything is looked at when nothing happens: codes are forgotten by the clock.
const IDLE: Duration = Duration::from_secs(3_600);

/// What the links were last told of a person let in, or of the inviter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    Granted { write: bool },
    Gone,
}

/// A split this device is to merge, or a list that names somebody it let in without a key. It is
/// kept once healed: two devices that merge at once split it again, and find their way only by
/// pauses that go on growing.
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
    /// The codes whose person only some of the lists name.
    doubted: BTreeSet<[u8; 16]>,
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
        self.settle_claims().await;
        let mut codes: BTreeMap<PolicyId, Vec<CodeRecord>> = BTreeMap::new();
        for c in self.codes.lock().values().filter(|c| c.rec.used.is_some()) {
            let of = codes.entry(c.rec.collection.clone()).or_default();
            of.push(c.rec.clone());
        }
        let joined: BTreeMap<PolicyId, JoinedRecord> = {
            let (all, resting) = (self.joined.lock(), self.resting.lock());
            all.iter()
                .filter(|(p, _)| !resting.contains(p))
                .map(|(p, j)| (p.clone(), j.rec.clone()))
                .collect()
        };
        let mut all: BTreeSet<PolicyId> = codes.keys().chain(joined.keys()).cloned().collect();
        let elsewhere: BTreeSet<PolicyId> = {
            let (all, resting) = (self.elsewhere.lock(), self.resting.lock());
            all.difference(&resting).cloned().collect()
        };
        all.extend(elsewhere.iter().cloned());
        all.extend((self.parts.policy.policies().into_iter()).filter(|p| p.owner == self.person));
        let before = self.views.load_full();
        let mut views = Views::new();
        for p in all {
            let folder = p.prefix();
            let old = before.get(&folder).map(|(_, c)| c);
            let used = codes.remove(&p).unwrap_or_default();
            let rec = joined.get(&p);
            let view = match self.settle_one(&p, &used, rec, old).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(pid = %p.pid, why = %e, "a collection was not looked at");
                    old.cloned()
                }
            };
            // On hold, or with nothing held, the records say who was in: over their links the
            // end of the hold comes.
            let view = view.or_else(|| {
                (rec.is_some() || !used.is_empty()).then(|| Arc::new(self.recorded(&p, &used, rec)))
            });
            // One joined on another device has its paths, so that its rules come over the links
            // that are there. By the index alone nobody gets one: this person isn't in it yet.
            let view = view.or_else(|| {
                (elsewhere.contains(&p)).then(|| Arc::new(self.view(&p, None, None, None)))
            });
            views.extend(view.map(|v| (folder, (p, v))));
        }
        // Only one person's own names: a policy may list `/`, which covers everybody's.
        let one = |x: &&Name| matches!(self_certifying_digest(x), Ok(Some(_)));
        let persons: BTreeSet<Name> = (views.values())
            .flat_map(|(_, c)| c.persons())
            .filter(|x| **x != self.person)
            .filter(one)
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
            let of = views.values().map(|(_, c)| &**c);
            let shares = ndn_surface::shares(of, &self.person, &self.shares.load());
            self.shares.store(Arc::new(shares));
            self.views.store(Arc::new(views));
            self.routes.store(Arc::new(routes));
            if !same || rerouted {
                self.view_changes.send_modify(|n| *n += 1);
                // What a link refused before may pass now.
                self.parts.notices.ways_changed();
            }
        }
        for rec in joined.values() {
            let waits = |j: &crate::HeldJoin| j.waiting.is_some();
            if self.joined.lock().get(&rec.collection).is_some_and(waits) {
                self.look_at(rec).await;
            }
        }
    }

    /// The use of each claimed code whose person is in is written down, however they came in: a
    /// crash between the admission and the record of it loses neither the code nor its link.
    async fn settle_claims(&self) {
        let claimed: Vec<[u8; 16]> = {
            let codes = self.codes.lock();
            let open = codes.values().map(|c| &c.rec);
            open.filter(|r| r.claim.is_some() && r.used.is_none())
                .map(|r| r.token)
                .collect()
        };
        for token in claimed {
            let _turn = self.turn.lock().await;
            let Some(mut rec) = self.code(&token).filter(|r| r.used.is_none()) else {
                continue;
            };
            rec.used = self.used_already(&rec).await;
            if rec.used.is_some()
                && let Err(e) = self.save(&rec).await
            {
                tracing::warn!(why = %e, "the use of a code is not written down");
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
        old: Option<&Arc<Collection>>,
    ) -> Result<Option<Arc<Collection>>, Refused> {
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
        let keyless = match used.is_empty() {
            true => Vec::new(),
            false => (self.parts.access.keyless(p).await).unwrap_or_default(),
        };
        self.settle_split(p, used, &now, &keyless);
        if now.readers.is_some() {
            self.settled.lock().seen.insert(p.clone(), at);
        }
        let view = self.view(p, Some(&now), old, joined);
        Ok(Some(match old {
            Some(o) if **o == view => Arc::clone(o),
            _ => Arc::new(view),
        }))
    }

    fn view(
        &self,
        p: &PolicyId,
        now: Option<&Now>,
        old: Option<&Arc<Collection>>,
        joined: Option<&JoinedRecord>,
    ) -> Collection {
        let readers = now.and_then(|n| {
            let named = n.readers.as_ref()?;
            let doubted: BTreeSet<Name> = n.doubtful.difference(named).cloned().collect();
            Some((named.union(&doubted).cloned().collect(), doubted))
        });
        // A list that doesn't open just now names whom it named.
        let (readers, doubted) = readers.unwrap_or_else(|| {
            old.map(|v| (v.readers.clone(), v.doubted.clone()))
                .unwrap_or_default()
        });
        let mut writers = now.map(|n| n.writers.clone()).unwrap_or_default();
        writers.insert(p.owner.clone());
        Collection {
            write: writers.contains(&self.person),
            writers,
            removed: now.map(|n| n.removed.clone()).unwrap_or_default(),
            readers,
            doubted,
            inviter: joined.map(|r| (r.inviter.clone(), r.inviter_key)),
            ..collection_of(p)
        }
    }

    /// The view of `p` that the records alone give.
    fn recorded(
        &self,
        p: &PolicyId,
        used: &[CodeRecord],
        joined: Option<&JoinedRecord>,
    ) -> Collection {
        let mut of = self.view(p, None, None, joined);
        for rec in used.iter().filter(|r| r.let_go_ms.is_none()) {
            if let Some(c) = &rec.claim {
                match rec.role {
                    Role::Read => of.readers.insert(c.person.clone()),
                    Role::Write => of.writers.insert(c.person.clone()),
                };
            }
        }
        of
    }

    /// Whom a code of this device let in may link while they are in; let go, they are told by
    /// which version, for seven days.
    async fn settle_code(&self, rec: &CodeRecord, now: Option<&Now>) {
        // Whose key was never judged by what is held of them gets no link; their next ask does
        // that.
        let Some(c) = rec.claim.as_ref().filter(|c| c.proved) else {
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
                folder: rec.collection.prefix(),
                write,
            }),
            Told::Gone => {
                let version = now.and_then(|n| n.without(&c.person));
                if let (Some(version), Some(at)) = (version, let_go_ms) {
                    host.departure(&Departure {
                        key: c.digest,
                        person: c.person.clone(),
                        folder: rec.collection.prefix(),
                        payload: self.payload_of(&version),
                        version,
                        until_ms: at.saturating_add(DEPARTED_MS),
                    });
                }
                host.revoke_grant(&c.digest, &rec.collection.prefix());
            }
        }
        if let_go_ms != rec.let_go_ms {
            let _turn = self.turn.lock().await;
            let Some(mut rec) = self.code(&rec.token) else {
                return;
            };
            rec.let_go_ms = let_go_ms;
            if let Err(e) = self.save(&rec).await {
                tracing::warn!(why = %e, "when a person was let go is not written down");
                return;
            }
        }
        // Last: until it is written down, it is told again.
        self.settled.lock().codes.insert(rec.token, next);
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
            Told::Gone => (self.parts.host).revoke_grant(&rec.inviter_key, &p.prefix()),
        }
        self.settled.lock().joined.insert(p.clone(), next);
    }

    pub(crate) async fn leave(&self, p: &PolicyId) -> Result<(), Refused> {
        {
            // A look under way would grant what is taken back here.
            let _one = self.settling.lock().await;
            let _turn = self.turn.lock().await;
            self.records.drop_joined(p).await?;
            if let Some(left) = self.joined.lock().remove(p) {
                let host = &self.parts.host;
                host.revoke_grant(&left.rec.inviter_key, &p.prefix());
            }
        }
        self.wake.notify_one();
        Ok(())
    }

    pub(crate) async fn rests(&self, all: BTreeSet<PolicyId>) {
        {
            // A look under way would grant what is taken back here.
            let _one = self.settling.lock().await;
            let before = std::mem::replace(&mut *self.resting.lock(), all.clone());
            if before == all {
                return;
            }
            let joined = self.joined.lock();
            let mut settled = self.settled.lock();
            for p in all.difference(&before) {
                if let Some(j) = joined.get(p) {
                    (self.parts.host).revoke_grant(&j.rec.inviter_key, &p.prefix());
                }
                // Granted anew once it rests no more.
                settled.joined.remove(p);
            }
        }
        self.wake.notify_one();
    }

    pub(crate) fn index_says(&self, mut all: BTreeSet<PolicyId>) {
        all.retain(|p| p.owner != self.person);
        let before = std::mem::replace(&mut *self.elsewhere.lock(), all.clone());
        if before != all {
            self.wake.notify_one();
        }
    }

    /// A split of `p` in which somebody this device let in has a part, or a list that names them
    /// among `keyless`: this device makes one list for all at once if the lowest-named head is
    /// its own, else after a pause.
    fn settle_split(&self, p: &PolicyId, used: &[CodeRecord], now: &Now, keyless: &[Name]) {
        let people =
            (used.iter()).filter_map(|r| Some((r.token, r.claim.as_ref()?.person.clone())));
        let all: Vec<([u8; 16], Name)> = people.collect();
        self.settle_doubts(&all, now);
        let people = all.into_iter();
        let people: Vec<([u8; 16], Name)> =
            people.filter(|(_, x)| now.is_in(x) == Some(true)).collect();
        let persons: Vec<Name> = people.iter().map(|(_, x)| x.clone()).collect();
        if !now.splits(&persons) && !persons.iter().any(|x| keyless.contains(x)) {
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
                let undone = now.undone.get(&person).into_iter().flatten();
                let a = Admission {
                    write,
                    readmit: undone.copied().collect(),
                    person,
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

    /// Whom only some of several lists name, this device neither lets in again nor counts as
    /// let go: another of the owner's devices may have dropped them. The code says so.
    fn settle_doubts(&self, people: &[([u8; 16], Name)], now: &Now) {
        for (token, person) in people {
            let doubted = now.lists_differ() && now.is_in(person).is_none();
            let was = {
                let doubts = &mut self.settled.lock().doubted;
                match doubted {
                    true => !doubts.insert(*token),
                    false => doubts.remove(token),
                }
            };
            match (doubted, was) {
                (true, false) => self.wait_for(token, Some(refusal::settle_it(person))),
                (false, true) => self.wait_for(token, None),
                _ => {}
            }
        }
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
            let fresh = self.parts.host.refresh(&p.owner);
            rt::within(rt::ANSWERS_WITHIN, "this device's service", fresh).await?;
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
            let in_words = |e: Refused| Refused {
                why: refusal::words(&e, true),
                ..e
            };
            self.wait_for(token, waiting.map(in_words));
        }
        let one = match self.parts.policy.policy_heads(&p).await {
            Ok(h) => h.len() == 1,
            Err(_) => false,
        };
        let keyless = self.parts.access.keyless(&p).await.unwrap_or_default();
        let lacks = |(_, a): &([u8; 16], Admission)| keyless.contains(&a.person);
        if let Some(m) = self.settled.lock().merges.get_mut(&p) {
            m.under_way = false;
            m.stands = !one || admissions.iter().any(lacks);
            m.due = Instant::now() + m.pause;
            m.pause = (m.pause * 2).min(MERGE_AFTER_MAX);
        }
        self.wake.notify_one();
    }

    /// Make one head of several that lets `a`'s person in. What this device or another has
    /// merged already needs no more: two devices that each made one more version would split it
    /// again. What the person lacks in the new list, if anything.
    ///
    /// One head whose list names them without a key is made anew too, but only once everybody's
    /// key is here: so it takes nobody's away, and no other device has anything to mend in it.
    ///
    /// Who is in is looked at again: a device of the owner's may have dropped them since.
    pub(crate) async fn merge_for(
        &self,
        p: &PolicyId,
        a: &Admission,
    ) -> Result<Option<Refused>, Refused> {
        let now = self.now_in(p).await?;
        let Some(now) = now.filter(|n| n.is_in(&a.person) == Some(true)) else {
            return Ok(None);
        };
        if now.heads.len() == 1 {
            if !self.parts.access.keyless(p).await?.contains(&a.person) {
                return Ok(None);
            }
            for x in now.readers.iter().flatten() {
                if let KeyAnswer::Unproven(_) = self.parts.keys.current(x).await {
                    return Ok(Some(refusal::no_key_here(x)));
                }
            }
        }
        self.admit(p, a).await.map(|(_, lacks)| lacks)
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
