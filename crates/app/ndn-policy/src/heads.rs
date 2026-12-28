//! The heads of an object under a policy (H1–H5): the valid versions of (`PolicyId`, oid)
//! that no valid version names as parent, ranked by heap §10.1 (D3.7), kept per verdict
//! change in O(parents) and read in O(heads).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ndn_object::{KIND_DATA_MIN, VersionName};
use ndn_packet::Name;
use ndn_refusal::Refused;

use crate::judge::Verdict;
use crate::policy::{Policy, State, Ver};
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

    /// Whether the version `name` counts.
    pub(crate) fn counts(&self, name: &Name) -> bool {
        self.valid.contains_key(name)
    }

    /// Every version that counts, and what it names.
    pub(crate) fn counting(&self) -> impl Iterator<Item = (&Name, &BTreeSet<Name>)> {
        self.valid.iter().map(|(name, m)| (name, &m.parents))
    }

    /// Every head.
    pub(crate) fn standing(&self) -> impl Iterator<Item = &Name> {
        self.heads.iter().map(|(_, name)| name)
    }

    /// H2–H4 of the objects whose valid sets are `of`, together, in O(heads) (plus the refused
    /// Names `missing_parents` skips, and a sort when there are several).
    pub(crate) fn read(of: &[&HeadSet], refused: impl Fn(&Name) -> bool) -> Heads {
        let mut ranked: Vec<(&(Rank, Name), &Member)> = (of.iter())
            .flat_map(|h| h.heads.iter().rev().map(|at| (at, &h.valid[&at.1])))
            .collect();
        if of.len() > 1 {
            ranked.sort_unstable_by(|a, b| b.0.cmp(a.0));
        }
        let mut pick = vec![false; ranked.len()];
        let mut per: HashMap<&Name, usize> = HashMap::new();
        let mut taken = 0;
        for (i, (_, m)) in ranked.iter().enumerate() {
            if taken == ALL_MAX {
                break;
            }
            let c = per.entry(&m.writer).or_default();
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
            .map(|((_, m), _)| m.v.clone())
            .collect();
        // H4: round robin over writers, at most 8 each, 64 in all.
        let mut missing = BTreeSet::new();
        let mut absent: BTreeMap<&Name, Vec<&BTreeSet<Name>>> = BTreeMap::new();
        for (w, names) in of.iter().flat_map(|h| &h.absent) {
            absent.entry(w).or_default().push(names);
        }
        let mut lists: Vec<_> = absent
            .into_values()
            .map(|a| (a.into_iter().flatten().filter(|q| !refused(q)), 0usize))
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
    if h.remove(v.v.name()) && h.is_empty() {
        st.heads.remove(&key);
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
        let (vn, parents) = (v.v.clone(), v.parents.clone());
        st.heads.entry(key).or_default().insert(vn, rank, &parents);
    } else if let Some(h) = st.heads.get_mut(&key)
        && h.remove(name)
        && h.is_empty()
    {
        st.heads.remove(&key);
    }
}

impl Policy {
    /// The heads of `oid` (root ‖ readable) under `p` (H1–H4). Every held version of the
    /// object under `p` is judged (cached verdicts are reused); nothing during D3.9's hold.
    pub async fn heads(&self, p: &PolicyId, oid: &Name) -> Result<Heads, Refused> {
        self.heads_at(p, std::slice::from_ref(oid)).await
    }

    /// The heads of the objects `oids` (each root ‖ readable) under `p`, ranked together as if
    /// they were one object (H2–H4): what stands at a path several of them share. Which of them
    /// have been removed only who reads their values can tell, and leaves those out.
    pub async fn heads_at(&self, p: &PolicyId, oids: &[Name]) -> Result<Heads, Refused> {
        self.ensure_auth(p).await?;
        let oids: BTreeSet<&Name> = oids.iter().collect();
        let held: Vec<VersionName> = {
            let st = self.st();
            oids.iter()
                .filter_map(|oid| st.oids.get(*oid))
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
        let of: Vec<&HeadSet> = (oids.into_iter())
            .filter_map(|oid| st.heads.get(&(p.clone(), oid.clone())))
            .collect();
        Ok(HeadSet::read(&of, refused))
    }

    /// Rank every digest equal (ph4: device, then `WSEQ`, decide).
    #[cfg(test)]
    pub(crate) fn tie_digests(&self) {
        self.st().tie = true;
    }
}
