//! The heads of an object under a policy (H1–H5): the valid versions of (`PolicyId`, oid)
//! that no valid version names as parent, ranked by heap §10.1 (D3.7), kept per verdict
//! change in O(parents) and read in O(heads).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ndn_object::{KIND_DATA_MIN, VersionName};
use ndn_packet::Name;
use ndn_refusal::Refused;

use crate::judge::Verdict;
use crate::policy::{Policy, PolicyAlert, State, Ver};
use crate::wire::PolicyId;

/// `all` holds at most this many heads (H3)…
const ALL_MAX: usize = 256;
/// … the first of them up to this many per writer.
const PER_WRITER: usize = 8;
/// `missing_parents` holds at most this many Names (H4).
const MISSING_MAX: usize = 64;

/// The heads of one object under one policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Heads {
    /// The head of highest rank (D3.7). A display rule only, never a merge.
    pub winner: Option<VersionName>,
    /// Heads in rank order, at most 256: each writer's highest 8 first, then by rank (H3).
    pub all: Vec<VersionName>,
    /// Names valid versions name as parent that are neither valid nor held and refused:
    /// at most 8 per writer and 64 in all (H4).
    pub missing_parents: Vec<Name>,
    /// Heads left out of `all`.
    pub omitted: u32,
}

/// Heap §10.1's rank (`heap.md` §10.1): signed-region digest, then device name in NDN
/// canonical order, then `WSEQ`; compared highest first.
pub(crate) type Rank = ([u8; 32], Name, u64);

#[derive(Clone, Debug)]
struct Member {
    v: VersionName,
    rank: Rank,
    writer: Name,
    parents: BTreeSet<Name>,
}

/// The valid set of one (`PolicyId`, oid) and what it names (H5).
#[derive(Debug, Default)]
pub(crate) struct HeadSet {
    valid: HashMap<Name, Member>,
    /// Name → writer → valid versions of that writer naming it.
    namers: HashMap<Name, BTreeMap<Name, u32>>,
    /// The valid versions no valid version names, ascending by rank.
    heads: BTreeSet<(Rank, Name)>,
    /// Writer → the Names its valid versions name that are not valid.
    absent: BTreeMap<Name, BTreeSet<Name>>,
}

impl HeadSet {
    /// `v` is valid: add it (or re-rank it) in O(parents).
    pub(crate) fn insert(&mut self, v: VersionName, rank: Rank, parents: &[Name]) {
        let name = v.name().clone();
        let m = Member {
            writer: v.writer(),
            v,
            rank,
            parents: parents.iter().cloned().collect(),
        };
        if let Some(old) = self.valid.get(&name) {
            if old.rank == m.rank {
                return;
            }
            self.remove(&name);
        }
        for q in &m.parents {
            let by = self.namers.entry(q.clone()).or_default();
            let first = by.is_empty();
            let n = by.entry(m.writer.clone()).or_default();
            *n += 1;
            if let Some(qm) = self.valid.get(q) {
                if first {
                    self.heads.remove(&(qm.rank.clone(), q.clone()));
                }
            } else if *n == 1 {
                self.absent
                    .entry(m.writer.clone())
                    .or_default()
                    .insert(q.clone());
            }
        }
        match self.namers.get(&name) {
            Some(by) => {
                for w in by.keys() {
                    if let Some(a) = self.absent.get_mut(w) {
                        a.remove(&name);
                    }
                }
            }
            None => {
                self.heads.insert((m.rank.clone(), name.clone()));
            }
        }
        self.valid.insert(name, m);
    }

    /// Drop `name` from the valid set; whether it was in it.
    pub(crate) fn remove(&mut self, name: &Name) -> bool {
        let Some(m) = self.valid.remove(name) else {
            return false;
        };
        self.heads.remove(&(m.rank, name.clone()));
        for q in &m.parents {
            let Some(by) = self.namers.get_mut(q) else {
                continue;
            };
            if let Some(n) = by.get_mut(&m.writer) {
                *n -= 1;
                if *n == 0 {
                    by.remove(&m.writer);
                    if let Some(a) = self.absent.get_mut(&m.writer) {
                        a.remove(q);
                        if a.is_empty() {
                            self.absent.remove(&m.writer);
                        }
                    }
                }
            }
            if by.is_empty() {
                self.namers.remove(q);
                if let Some(qm) = self.valid.get(q) {
                    self.heads.insert((qm.rank.clone(), q.clone()));
                }
            }
        }
        if let Some(by) = self.namers.get(name) {
            for w in by.keys() {
                self.absent
                    .entry(w.clone())
                    .or_default()
                    .insert(name.clone());
            }
        }
        true
    }

    fn is_empty(&self) -> bool {
        self.valid.is_empty()
    }

    /// The valid versions.
    pub(crate) fn members(&self) -> impl Iterator<Item = &VersionName> {
        self.valid.values().map(|m| &m.v)
    }

    /// H2–H4 in O(heads) (plus the refused Names `missing_parents` skips).
    pub(crate) fn read(&self, refused: impl Fn(&Name) -> bool) -> Heads {
        let ranked: Vec<&Name> = self.heads.iter().rev().map(|(_, n)| n).collect();
        let mut pick = vec![false; ranked.len()];
        let mut per: HashMap<&Name, usize> = HashMap::new();
        let mut taken = 0;
        for (i, n) in ranked.iter().enumerate() {
            if taken == ALL_MAX {
                break;
            }
            let c = per.entry(&self.valid[*n].writer).or_default();
            if *c < PER_WRITER {
                *c += 1;
                pick[i] = true;
                taken += 1;
            }
        }
        for p in pick.iter_mut() {
            if taken == ALL_MAX {
                break;
            }
            if !*p {
                *p = true;
                taken += 1;
            }
        }
        let all: Vec<VersionName> = ranked
            .iter()
            .zip(&pick)
            .filter(|(_, p)| **p)
            .map(|(n, _)| self.valid[*n].v.clone())
            .collect();
        // H4: round robin over writers, at most 8 each, 64 in all.
        let mut missing = BTreeSet::new();
        let mut lists: Vec<_> = self
            .absent
            .values()
            .map(|a| (a.iter().filter(|q| !refused(q)), 0usize))
            .collect();
        let mut moved = true;
        while moved && missing.len() < MISSING_MAX {
            moved = false;
            for (it, n) in lists.iter_mut() {
                if missing.len() == MISSING_MAX {
                    break;
                }
                if *n == PER_WRITER {
                    continue;
                }
                for q in it.by_ref() {
                    if missing.insert(q.clone()) {
                        *n += 1;
                        moved = true;
                        break;
                    }
                }
            }
        }
        Heads {
            winner: all.first().cloned(),
            omitted: (ranked.len() - all.len()) as u32,
            all,
            missing_parents: missing.into_iter().collect(),
        }
    }
}

/// What the valid versions of one policy's objects were judged at (M2): the authority epoch
/// and, per writer key, its generations and validity edge.
#[derive(Debug, Default)]
pub(crate) struct Watch {
    epoch: u64,
    keys: HashMap<[u8; 32], KeyWatch>,
}

#[derive(Debug)]
struct KeyWatch {
    fp: Vec<u64>,
    until: Option<u64>,
}

/// A version of `p` stopped being valid for (`p`, oid): queue it for `take_withdrawn`.
fn withdraw(st: &mut State, key: (PolicyId, Name)) {
    if st.withdrawn_set.contains(&key) {
        return;
    }
    if st.withdrawn.len() >= st.caps.withdrawn {
        Policy::alert(st, PolicyAlert::Lagged);
        return;
    }
    st.withdrawn_set.insert(key.clone());
    st.withdrawn.push_back(key);
}

/// `v` left the index: it leaves its valid set.
pub(crate) fn forget(st: &mut State, v: &Ver) {
    if v.kind < KIND_DATA_MIN {
        return;
    }
    let Some(p) = v.policy_id() else { return };
    let key = (p, v.v.pid());
    let Some(h) = st.heads.get_mut(&key) else {
        return;
    };
    if h.remove(v.v.name()) {
        if h.is_empty() {
            st.heads.remove(&key);
        }
        withdraw(st, key);
    }
}

/// `verdict` was reached for the held version `name`: update its (`PolicyId`, oid) valid
/// set (H1, D3.8) in O(parents).
pub(crate) fn note(st: &mut State, name: &Name, verdict: &Verdict) {
    let Some(v) = st.vers.get(name) else { return };
    if v.kind < KIND_DATA_MIN {
        return;
    }
    let Some(p) = v.policy_id() else { return };
    let in_force = v
        .policy
        .as_ref()
        .is_some_and(|pv| st.auth.get(&p).is_some_and(|a| a.inforce.contains(pv)));
    let key = (p, v.v.pid());
    if matches!(verdict, Verdict::Valid) && in_force {
        let digest = v.copies.iter().map(|c| c.1).max().unwrap_or_default();
        #[cfg(test)]
        let digest = if st.tie { [0; 32] } else { digest };
        let rank = (digest, v.signer.device.clone(), v.wseq);
        let (vn, parents, k) = (v.v.clone(), v.parents.clone(), v.signer.key_digest);
        st.heads
            .entry(key.clone())
            .or_default()
            .insert(vn, rank, &parents);
        // What the verdict read, for `refresh` to see it move (M2): kept as first seen, so
        // a move is seen for every valid version of the key until all are re-judged.
        if let Some(c) = st.cache.get(name)
            && let Some((epoch, fp)) = c.fp.split_last()
        {
            let (epoch, fp, until) = (*epoch, fp.to_vec(), c.until);
            let w = st.watch.entry(key.0).or_insert_with(|| Watch {
                epoch,
                keys: HashMap::new(),
            });
            w.keys.entry(k).or_insert(KeyWatch { fp, until });
        }
    } else if let Some(h) = st.heads.get_mut(&key)
        && h.remove(name)
    {
        if h.is_empty() {
            st.heads.remove(&key);
        }
        withdraw(st, key);
    }
}

impl Policy {
    /// The heads of `oid` (root ‖ readable) under `p` (H1–H4). Every held version of the
    /// object under `p` is judged (cached verdicts are reused); nothing during D3.9's hold.
    pub async fn heads(&self, p: &PolicyId, oid: &Name) -> Result<Heads, Refused> {
        self.ensure_auth(p).await?;
        let held: Vec<VersionName> = {
            let st = self.st();
            st.oids
                .get(oid)
                .into_iter()
                .flatten()
                .filter_map(|n| st.vers.get(n))
                .filter(|v| v.policy_id().as_ref() == Some(p))
                .map(|v| v.v.clone())
                .collect()
        };
        for v in &held {
            self.judge_in(v, Some(p)).await;
        }
        let st = self.st();
        if st.auth.get(p).is_some_and(|a| a.hold.is_some()) {
            return Ok(Heads::default());
        }
        let refused = |q: &Name| {
            st.vers.contains_key(q)
                && matches!(
                    st.cache.get(q).map(|c| &c.verdict),
                    Some(Verdict::Refused(_))
                )
        };
        Ok(st
            .heads
            .get(&(p.clone(), oid.clone()))
            .map_or_else(Heads::default, |h| h.read(refused)))
    }

    /// M2 (§4.5, H5): re-judge the valid versions of `p`'s objects whose authority epoch,
    /// writer key generations or validity edge moved since they were judged, so each one
    /// refused now is withdrawn; O(writer keys) when nothing moved. `p`'s authority must
    /// be up to date.
    pub(crate) async fn recheck(&self, p: &PolicyId) {
        let now = self.inner.trust.now_ms();
        let (epoch, keys) = {
            let st = self.st();
            let Some(w) = st.watch.get(p) else { return };
            let keys: Vec<([u8; 32], Vec<u64>, Option<u64>)> = w
                .keys
                .iter()
                .map(|(k, kw)| (*k, kw.fp.clone(), kw.until))
                .collect();
            (
                (st.auth.get(p).map_or(0, |a| a.epoch) != w.epoch)
                    .then(|| st.auth.get(p).map_or(0, |a| a.epoch)),
                keys,
            )
        };
        let moved: HashSet<[u8; 32]> = keys
            .into_iter()
            .filter(|(k, fp, until)| {
                epoch.is_some() || self.key_fp(k) != *fp || until.is_some_and(|u| now >= u)
            })
            .map(|(k, _, _)| k)
            .collect();
        if moved.is_empty() {
            return;
        }
        let again: Vec<VersionName> = {
            let mut st = self.st();
            let again = st
                .heads
                .iter()
                .filter(|((q, _), _)| q == p)
                .flat_map(|(_, h)| h.members())
                .filter(|v| {
                    st.vers
                        .get(v.name())
                        .is_some_and(|x| moved.contains(&x.signer.key_digest))
                })
                .cloned()
                .collect();
            if let Some(w) = st.watch.get_mut(p) {
                w.keys.retain(|k, _| !moved.contains(k));
                if let Some(e) = epoch {
                    w.epoch = e;
                }
            }
            again
        };
        for v in &again {
            self.judge_in(v, Some(p)).await;
        }
    }

    /// The (`PolicyId`, oid) pairs a version of which stopped being valid since the last
    /// call, oldest first; at most 4,096 (past that, `PolicyAlert::Lagged`). Call it after
    /// `refresh`, which re-judges what authority or key moves touched.
    pub fn take_withdrawn(&self) -> Vec<(PolicyId, Name)> {
        let mut st = self.st();
        st.withdrawn_set.clear();
        st.withdrawn.drain(..).collect()
    }

    /// Rank every digest equal (ph4: device, then `WSEQ`, decide).
    #[cfg(test)]
    pub(crate) fn tie_digests(&self) {
        self.st().tie = true;
    }
}
