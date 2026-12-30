//! What changed, and what `refresh` judges (`docs/specs/policy.md`, What `refresh` judges):
//! the queue `take_changed` empties (C1), the versions due for judging (C2), and what to
//! fetch for them (C3).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ndn_object::{KIND_ACL, KIND_KEY, KIND_POL, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_refusal::{NextStep, Refused};
use tokio::sync::watch;

use crate::judge::Verdict;
use crate::policy::{Body, Policy, State, Ver};
use crate::waits::{Need, PER_WRITER, Waiter};
use crate::wire::PolicyId;

/// What `Policy::take_changed` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Changed {
    /// Too much, or nobody has looked since `open`: read every object again from
    /// `Policy::held_data`.
    All,
    /// The objects of which a version, of any kind, became valid or stopped being valid:
    /// (policy, root ‖ readable), oldest first, each once.
    These(Vec<(PolicyId, Name)>),
}

/// The queue behind `take_changed`.
#[derive(Debug)]
pub(crate) struct Queue {
    /// Everything is to be read again: nothing is queued meanwhile.
    all: bool,
    order: VecDeque<(PolicyId, Name)>,
    members: HashSet<(PolicyId, Name)>,
}

impl Default for Queue {
    fn default() -> Self {
        Queue {
            all: true,
            order: VecDeque::new(),
            members: HashSet::new(),
        }
    }
}

/// What the versions of one key were judged at: its generations, and when the clock alone
/// may change step 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyWatch {
    pub fp: Vec<u64>,
    pub until: Option<u64>,
}

/// What a judgement found a version waits for.
#[derive(Clone, Debug, Default)]
pub(crate) struct Needs {
    /// Names whose arrival judges it again.
    pub names: Vec<(Need, Name)>,
    /// Names where a cut's walk of its stream stopped.
    pub stops: Vec<(Need, Name)>,
    /// A walk took its last step: the next `refresh` goes on.
    pub capped: bool,
    /// The policy is on hold: its end decides.
    pub held: bool,
    /// When refused only because its key's certificate ended: that end (ms).
    pub ended: Option<u64>,
}

/// Whether the same octets are refused for ever (C2's last row): asking for them again brings
/// the same answer.
pub fn is_final(e: &Refused) -> bool {
    match e.reason.next() {
        NextStep::FixRequest => {
            matches!(e.reason.n(), 1..=6 | 36 | 37 | 39 | 41 | 43 | 46 | 48)
        }
        NextStep::Upgrade => true,
        _ => false,
    }
}

/// Something moved that who waits on [`Policy::changes`] looks at.
pub(crate) fn tick(st: &State) {
    st.ticks.send_modify(|n| *n = n.wrapping_add(1));
}

/// Who may write or read under `p` may be another answer from here on. Called under the lock
/// that changed it.
pub(crate) fn moved(st: &mut State, p: &PolicyId) {
    match st.authority.get(p) {
        Some(a) => a.fetch_add(1, Ordering::SeqCst),
        None => {
            st.authority.insert(p.clone(), Arc::new(AtomicU64::new(1)));
            0
        }
    };
    tick(st);
}

/// A version of (`p`, `oid`) became valid or stopped being valid.
pub(crate) fn changed(st: &mut State, p: &PolicyId, oid: Name) {
    tick(st);
    let q = &mut st.changed;
    if q.all {
        return;
    }
    let key = (p.clone(), oid);
    if q.members.contains(&key) {
        return;
    }
    if q.order.len() >= st.caps.changed {
        *q = Queue::default();
        return;
    }
    q.members.insert(key.clone());
    q.order.push_back(key);
}

/// Record whether the version `v` counts; a change is queued.
pub(crate) fn counts(st: &mut State, v: &Ver, valid: bool) {
    let name = v.v.name();
    let moved = if valid {
        st.valid.insert(name.clone())
    } else {
        st.valid.remove(name)
    };
    if moved && let Some(p) = v.policy_id() {
        if matches!(v.kind, KIND_ACL | KIND_KEY) {
            self::moved(st, &p);
        }
        changed(st, &p, v.v.pid());
        crate::said_again::moved(st, v);
    }
}

/// `verdict` was reached for the held non-`pol` version `name`, which waits for `needs`.
pub(crate) fn note(st: &mut State, name: &Name, verdict: &Verdict, needs: Needs) {
    let Some(v) = st.vers.get(name).cloned() else {
        return;
    };
    counts(st, &v, matches!(verdict, Verdict::Valid));
    let who = Waiter::Version(name.clone());
    st.waits.clear(&who);
    match verdict {
        Verdict::Refused(e) if is_final(e) => {
            st.finals.insert(name.clone());
            st.lapsed.remove(name);
            return;
        }
        _ => {
            st.finals.remove(name);
        }
    }
    match needs.ended {
        Some(end) => st.lapsed.insert(name.clone(), end),
        None => st.lapsed.remove(name),
    };
    let Some(p) = v.policy_id() else { return };
    let w = v.v.writer();
    for (why, n) in needs.names {
        st.waits.add(who.clone(), &p, &w, why, n);
    }
    let below = Waiter::Stream(v.stream.clone());
    for (why, n) in needs.stops {
        st.waits.add(below.clone(), &p, &w, why, n);
    }
    if needs.capped {
        st.due.insert(name.clone());
    }
}

/// A copy at `name` was stored, kept as a Name, or fetched: what waits for it is due.
pub(crate) fn arrived(st: &mut State, name: &Name) {
    for who in st.waits.arrived(name) {
        match who {
            Waiter::Version(n) => {
                if let Some(p) = (st.vers.get(&n))
                    .filter(|v| v.kind == KIND_POL)
                    .and_then(Ver::policy_id)
                {
                    st.auth.entry(p).or_default().dirty.push(n.clone());
                    st.auth_due.insert(n);
                } else {
                    st.cache.remove(&n);
                    st.due.insert(n);
                }
            }
            Waiter::Stream(s) => due_below(st, &s),
        }
    }
}

/// The versions of stream `s` that do not count are due.
pub(crate) fn due_below(st: &mut State, s: &ndn_signer::StreamKey) {
    let names: Vec<Name> = st
        .streams
        .get(s)
        .into_iter()
        .flat_map(|m| m.values().flatten())
        .filter(|n| !st.valid.contains(*n))
        .cloned()
        .collect();
    for n in names {
        st.cache.remove(&n);
        st.due.insert(n);
    }
}

/// `v` left the index: it counts for nothing and waits for nothing.
pub(crate) fn gone(st: &mut State, v: &Ver) {
    counts(st, v, false);
    let name = v.v.name();
    st.waits.clear(&Waiter::Version(name.clone()));
    st.finals.remove(name);
    st.lapsed.remove(name);
    st.due.remove(name);
    st.auth_due.remove(name);
}

impl Policy {
    /// The authority of `p`: it only rises, and has moved before `admit` of a `pol`, `acl` or
    /// `key` version of `p` returns, and after every judgement that changed which of these are
    /// in force or valid, or the hold. Never for a data version. An answer about `p` read
    /// between two equal numbers is one state's, as far as the versions go; a key's revocation
    /// and mark have counters of their own (`Keyring::generation`, `SuspectMarks::epoch`).
    pub fn authority(&self, p: &PolicyId) -> Arc<AtomicU64> {
        Arc::clone(self.st().authority.entry(p.clone()).or_default())
    }

    /// Ticks when the [`authority`](Self::authority) of any policy moved, and when an object
    /// changed ([`take_changed`](Self::take_changed)), whether anybody takes it or not. Several
    /// may share one tick.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.st().ticks.subscribe()
    }

    /// Tick [`changes`](Self::changes) once more: whoever empties `take_changed` into a queue
    /// of its own has put something there.
    pub fn queued_on(&self) {
        tick(&self.st());
    }

    /// Whether [`take_changed`](Self::take_changed) has something to tell.
    pub fn has_changed(&self) -> bool {
        let q = &self.st().changed;
        q.all || !q.order.is_empty()
    }

    /// The objects of which a version, of any kind, became valid or stopped being valid since
    /// the last call; call it after [`refresh`](Policy::refresh), then read their heads. At
    /// most 4,096, past which, and at the first call after `open`, it answers
    /// [`Changed::All`].
    pub fn take_changed(&self) -> Changed {
        let mut st = self.st();
        if std::mem::take(&mut st.changed.all) {
            return Changed::All;
        }
        st.changed.members.clear();
        Changed::These(st.changed.order.drain(..).collect())
    }

    /// When the clock alone may change a verdict, or what waits for no Name can go on (then:
    /// now): the time (ms) to call [`refresh`](Policy::refresh) at next.
    pub fn next_edge(&self) -> Option<u64> {
        let st = self.st();
        if !st.due.is_empty() || !st.auth_due.is_empty() || st.pending.iter().any(|p| p.capped) {
            return Some(self.now_ms());
        }
        let keys = st.keys.values().filter_map(|k| k.until);
        let owners = st
            .auth
            .values()
            .flat_map(|a| a.trust_gen.values().filter_map(|(_, until)| *until));
        keys.chain(owners).min()
    }

    /// Whether version `v` is known here: held, kept as a tombstone, or as a verified Name.
    pub fn known(&self, v: &VersionName) -> bool {
        let st = self.st();
        st.vers.contains_key(v.name()) || st.verified.contains_key(v.name())
    }

    /// How many versions of `p`, held or stored and not indexed, wait for something to be judged
    /// and don't count.
    pub fn unproven(&self, p: &PolicyId) -> usize {
        let st = self.st();
        st.waits.waiting(p, |n| !st.valid.contains(n))
    }

    /// What `p`'s versions wait for, to fetch, as the last [`refresh`](Policy::refresh) left
    /// it: every Name a held revocation's manifest lists and this device lacks; the owner's
    /// trust context, when a checkpoint names a key no source revokes here; then up to 64
    /// Names per writer, writers in turn, each with the writer to charge. Versions,
    /// certificates (by the KeyLocator's Name) and contexts, told apart by their shape.
    pub fn wanted(&self, p: &PolicyId) -> Vec<(Name, Option<Name>)> {
        let mut out: Vec<(Name, Option<Name>)> = Vec::new();
        let mut seen: HashSet<Name> = HashSet::new();
        let mut per: BTreeMap<Name, VecDeque<Name>>;
        let unheard = self.unheard_revocation(p);
        let rules = self.lacking_rules(p);
        {
            let st = self.st();
            let hold = st.auth.get(p).and_then(|a| a.hold.clone());
            for n in hold.into_iter().flatten().chain(unheard) {
                if seen.insert(n.clone()) {
                    out.push((n, None));
                }
            }
            per = st
                .waits
                .wanted(p)
                .into_iter()
                .map(|(w, ns)| (w, ns.into()))
                .collect();
            if !rules.is_empty() {
                let q = per.entry(p.owner.clone()).or_default();
                q.extend(rules);
                q.truncate(PER_WRITER);
            }
            // A pending copy waits for its signer or a link: before what counts already.
            // Anyone can make one in a writer's name, so they take half its places at most, and
            // when they want more, each minute the next of them.
            let mut asked: BTreeMap<&Name, BTreeSet<&Name>> = BTreeMap::new();
            for c in st.pending.iter().filter(|c| c.policy.as_ref() == Some(p)) {
                asked.entry(&c.w).or_default().extend(&c.want);
            }
            const HALF: usize = PER_WRITER / 2;
            let turn = usize::try_from(self.now_ms() / 60_000).unwrap_or(0);
            for (w, all) in asked {
                let from = turn.wrapping_mul(HALF) % all.len().max(1);
                let from = if all.len() > HALF { from } else { 0 };
                let names: BTreeSet<&Name> = all
                    .iter()
                    .copied()
                    .cycle()
                    .skip(from)
                    .take(HALF.min(all.len()))
                    .collect();
                let q = per.entry(w.clone()).or_default();
                q.retain(|n| !names.contains(n));
                for n in names {
                    q.push_front(n.clone());
                }
                q.truncate(PER_WRITER);
            }
        }
        while !per.is_empty() {
            per.retain(|w, q| {
                let Some(n) = q.pop_front() else {
                    return false;
                };
                if seen.insert(n.clone()) {
                    out.push((n, Some(w.clone())));
                }
                !q.is_empty()
            });
        }
        out
    }

    /// Whether the held `pol` version `name` came without its value, and it wasn't read since.
    pub fn is_unread(&self, name: &Name) -> bool {
        (self.st().vers.get(name)).is_some_and(|v| matches!(v.body, Body::Unread))
    }

    /// `<O>/32=trust-context` when an in-force checkpoint of `p` names a key no source
    /// revokes: a revocation exists that this device lacks.
    fn unheard_revocation(&self, p: &PolicyId) -> Option<Name> {
        let named: BTreeSet<[u8; 32]> = {
            let st = self.st();
            let a = st.auth.get(p)?;
            a.inforce
                .iter()
                .filter_map(|n| match &st.vers.get(n)?.body {
                    Body::Full(b) => Some(b.checkpoints.iter().map(|c| c.key_digest)),
                    _ => None,
                })
                .flatten()
                .collect()
        };
        if named.is_empty() {
            return None;
        }
        let listed: HashSet<[u8; 32]> = self
            .manifests(&p.owner)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let signers: Vec<_> = {
            let st = self.st();
            let of = |m: &BTreeMap<[u8; 32], crate::policy::PolKey>| {
                m.iter()
                    .map(|(k, x)| (*k, x.signer.clone()))
                    .collect::<Vec<_>>()
            };
            [st.pol_keys.get(p), st.lists.get(p)]
                .into_iter()
                .flatten()
                .flat_map(of)
                .collect()
        };
        let revoked = |k: &[u8; 32]| {
            listed.contains(k)
                || signers
                    .iter()
                    .any(|(d, s)| d == k && self.revoked_any(s, &p.owner))
        };
        let word = ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
        named.iter().any(|k| !revoked(k)).then(|| {
            p.owner
                .clone()
                .append_component(NameComponent::keyword(bytes::Bytes::from_static(word)))
        })
    }

    /// What `name` names was fetched (a certificate, by the KeyLocator's Name it was asked
    /// for, or a context): the copies and held versions that wait for it, those refused for
    /// their key's certificate included, are judged again.
    pub async fn fetched(&self, name: &Name) {
        let copies = {
            let mut st = self.st();
            arrived(&mut st, name);
            let (now, keep): (Vec<_>, Vec<_>) =
                st.pending.drain(..).partition(|p| p.waits_for(name));
            st.pending = keep.into();
            now
        };
        for p in copies {
            let _ = self.admit_from(p.wire, p.face).await;
        }
        if let Err(e) = self.judge_due().await {
            tracing::debug!(%name, why = %e.why, "what waits for it was not judged");
        }
    }

    /// C2: judge what can have changed and nothing else: what an arrival woke, and what the
    /// moves of a policy's authority, of a key's generations or of the clock touch.
    pub(crate) async fn judge_due(&self) -> Result<(), Refused> {
        let (policies, keys): (BTreeSet<PolicyId>, Vec<[u8; 32]>) = {
            let st = self.st();
            (
                st.pols.keys().chain(st.members.keys()).cloned().collect(),
                st.by_key.keys().copied().collect(),
            )
        };
        for p in &policies {
            self.ensure_auth(p).await?;
        }
        let watched: Vec<([u8; 32], KeyWatch)> = keys
            .into_iter()
            .map(|k| {
                let w = KeyWatch {
                    fp: self.key_fp(&k),
                    until: self.inner.trust.recheck_at(&k),
                };
                (k, w)
            })
            .collect();
        // Read last: an edge that passed meanwhile is no longer in `watched`.
        let now = self.now_ms();
        let due = {
            let mut st = self.st();
            let mut due = std::mem::take(&mut st.due);
            for p in &policies {
                let epoch = st.auth.get(p).map_or(0, |a| a.epoch);
                if st.seen.insert(p.clone(), epoch) == Some(epoch) {
                    continue;
                }
                let names = st.members.get(p).cloned().unwrap_or_default();
                st.waits.clear_streams(|q, _| q == p);
                due.extend(names);
            }
            let mut moved = HashSet::new();
            for (k, w) in watched {
                let still = st
                    .keys
                    .get(&k)
                    .is_some_and(|old| old.fp == w.fp && old.until.is_none_or(|u| now < u));
                st.keys.insert(k, w);
                if !still {
                    moved.insert(k);
                    due.extend(st.by_key.get(&k).into_iter().flatten().cloned());
                }
            }
            if !moved.is_empty() {
                st.waits.clear_streams(|_, s| moved.contains(&s.key_digest));
            }
            due.retain(|n| !st.finals.contains(n));
            due
        };
        for n in due {
            let Ok(v) = VersionName::parse(n.clone()) else {
                continue;
            };
            if !self.st().vers.contains_key(&n) {
                self.index_again(&n).await;
            }
            let held = self.st().vers.get(&n).map(Ver::policy_id);
            if let Some(p) = held {
                self.judge_in(&v, p.as_ref()).await;
            }
        }
        // A certificate step 2 has just taken may have an edge nobody knew of before.
        let keys: Vec<[u8; 32]> = self.st().by_key.keys().copied().collect();
        for k in keys {
            let until = self.inner.trust.recheck_at(&k);
            if let Some(w) = self.st().keys.get_mut(&k)
                && w.until.is_none()
            {
                w.until = until;
            }
        }
        Ok(())
    }
}
