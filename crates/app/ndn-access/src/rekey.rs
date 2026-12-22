//! The owner's re-key on device revocation: RK4 (`reissue`) and RK5 (`reversion`). RK1–RK3,
//! RK6 and RK7 are the root device's flow around them (ndn-namespace's run, and the sim
//! driver at stage 4).

use std::collections::{BTreeMap, BTreeSet};

use ndn_object::{Draft, KIND_KEY, Oid, Value, VersionName};
use ndn_packet::Name;
use ndn_policy::{PolicyBody, PolicyId};
use ndn_refusal::Refused;
use ndn_security::{PersonEncKey, RecordBound};

use crate::keys::Reader;
use crate::lists::{Changed, intersect};
use crate::wire::{KeyName, ListName, key_list_prefix};
use crate::{Access, Got, refusal};

/// What `reissue` did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reissued {
    /// The re-signed key packets (new Names at the same prefixes).
    pub resigned: Vec<Name>,
    /// Key packets a run key signed after its bound: not re-signed.
    pub not_adopted: Vec<Name>,
}

/// The most list versions one list version names as parents (RK5's links).
const PARENTS: usize = 8;

/// The most checkpoint versions RK5 walks down to RK3's sources, per policy.
const SOURCES_MAX: usize = 4096;

/// A full Name without its implicit digest.
fn bare(full: &Name) -> Name {
    match full.components().last() {
        Some(c) if c.typ == ndn_packet::tlv_type::IMPLICIT_SHA256 => {
            Name::from_components(full.components()[..full.len() - 1].iter().cloned())
        }
        _ => full.clone(),
    }
}

impl Access {
    /// RK4: re-sign every key packet of this person that a key of the run signed before its
    /// bound, at the same prefix with its `WRAPPED` unchanged, naming an in-force head of its
    /// policy signed outside the run. No unwrap, no CK.
    pub async fn reissue(&self, revoking: &[([u8; 32], RecordBound)]) -> Result<Reissued, Refused> {
        let me = self.person().clone();
        let run: BTreeSet<[u8; 32]> = revoking.iter().map(|(k, _)| *k).collect();
        let mut pre: BTreeSet<Name> = BTreeSet::new();
        for (k, bound) in revoking {
            pre.extend(self.policy.recorded_kind(k, *bound, KIND_KEY));
        }
        let mut out = Reissued::default();
        let mut tops: BTreeMap<PolicyId, VersionName> = BTreeMap::new();
        let mut drafts = Vec::new();
        // Every held key packet of this person a run key signed.
        let mut seen = BTreeSet::new();
        for p in self.policy.policies().into_iter().filter(|p| p.owner == me) {
            let root = key_list_prefix(&me, &crate::lid_of(&p));
            for full in self.objects.store().held(&root) {
                let n = bare(&full);
                if !seen.insert(n.clone()) {
                    continue;
                }
                let Some(env) = self.envelope_of(&n)? else {
                    continue;
                };
                if env.kind != KIND_KEY || !run.contains(&env.signer) {
                    continue;
                }
                if !pre.contains(&n) {
                    out.not_adopted.push(n);
                    continue;
                }
                let Some(inline) = env.inline.clone() else {
                    continue;
                };
                let k = KeyName::parse(&n)?;
                let pv = match tops.get(&p) {
                    Some(v) => v.clone(),
                    None => {
                        let top = self.top_outside(&p, &run).await?;
                        tops.insert(p.clone(), top.clone());
                        top
                    }
                };
                let claim = self.claim(&pv.pid()).await?;
                drafts.push(Draft {
                    oid: Some(Oid {
                        root: k.list.lid,
                        readable: n.components()[n.len() - 3..n.len() - 1].to_vec(),
                    }),
                    kind: KIND_KEY,
                    parents: Vec::new(),
                    policy: Some(pv),
                    claim,
                    value: Value::Plain(inline),
                });
            }
        }
        out.resigned = self
            .put(drafts)
            .await?
            .into_iter()
            .map(|v| v.name().clone())
            .collect();
        out.not_adopted.sort();
        // RK4 is done: the root may now reduce the run keys' acl and key bodies (A4).
        self.policy
            .reissued(&run.iter().copied().collect::<Vec<_>>())?;
        Ok(out)
    }

    /// An in-force head of `p` signed by a key outside `run`.
    async fn top_outside(
        &self,
        p: &PolicyId,
        run: &BTreeSet<[u8; 32]>,
    ) -> Result<VersionName, Refused> {
        for h in self.policy.policy_heads(p).await? {
            if self
                .envelope_of(h.name())?
                .is_some_and(|e| !run.contains(&e.signer))
            {
                return Ok(h);
            }
        }
        Err(refusal::not_held(std::slice::from_ref(&p.owner)))
    }

    /// RK5: for every policy this person owns with a list, one new list version `A′` with
    /// L5's readers over the lists of the heads and their parents (the ratify sources), a
    /// fresh CK and tag key, `O`'s packet wrapped to `new_own` (never to a key in
    /// `revoking`), superseding every list the heads name (through link versions past 8);
    /// then policy changes until every head names `A′`. A policy whose current list already
    /// wraps `O`'s packet to `new_own` is done (a resumed run).
    pub async fn reversion(
        &self,
        new_own: &PersonEncKey,
        revoking: &[[u8; 32]],
    ) -> Result<Vec<Changed>, Refused> {
        let me = self.person().clone();
        let listed_now = self
            .keys
            .held(&me)
            .and_then(|c| c.person_enc_listing().ok())
            .map(|l| l.key);
        if revoking.contains(&new_own.public) || listed_now.as_ref() == Some(&new_own.key) {
            return Err(refusal::rotate_first(format_args!(
                "{} is the key the held context lists now, or a key being revoked",
                new_own.key
            )));
        }
        let mut out = Vec::new();
        for p in self.policy.policies().into_iter().filter(|p| p.owner == me) {
            let heads = self.heads(&p).await?;
            let tops: Vec<Name> = Access::acls(&heads).into_iter().flatten().collect();
            if tops.is_empty() {
                continue;
            }
            if let [one] = tops.as_slice()
                && self.wraps_own_to(one, new_own).await
            {
                continue;
            }
            let sources = self.source_lists(&heads, &tops).await?;
            let mut sets = Vec::new();
            let mut added = BTreeSet::new();
            for s in &sources {
                let a = ListName::parse(s)?;
                // A source list no device here can open contributes no reader.
                if let Ok(Got::Yes((set, add))) =
                    self.list_readers(&a, |_| refusal::grant_missing("")).await
                {
                    sets.push(set);
                    added.extend(add);
                }
            }
            let readers = intersect(&sets, &added);
            let pv = heads[0].0.clone();
            // Links: groups of ≤ 8 of the tops' lists, each a list version with only O's
            // packet; A′ names the links (or the lists, up to 8).
            let mut parents: Vec<VersionName> = tops
                .iter()
                .map(|n| VersionName::parse(n.clone()))
                .collect::<Result<_, _>>()?;
            while parents.len() > PARENTS {
                let mut next = Vec::new();
                for group in parents.chunks(PARENTS) {
                    let plan = self.plan(&[], new_own.clone()).await?;
                    let (link, _) = self.write_version(&p, &pv, group.to_vec(), plan).await?;
                    next.push(link);
                }
                parents = next;
            }
            let mut changed = self
                .rekey_list(&p, &heads, &readers.agreed, new_own, parents)
                .await?;
            changed.pending.extend(
                readers
                    .confirm
                    .iter()
                    .map(|r| (r.person.clone(), refusal::confirm(&r.person))),
            );
            out.push(changed);
        }
        Ok(out)
    }

    /// The lists of `heads` (`tops`) and of RK3's sources under them: a checkpoint (a
    /// version carrying `P_CHECKPOINT`) is walked down to the versions it restates, so a
    /// source a merged checkpoint does not restate still counts (L5's intersection).
    async fn source_lists(
        &self,
        heads: &[(VersionName, PolicyBody)],
        tops: &[Name],
    ) -> Result<Vec<Name>, Refused> {
        let mut out: BTreeSet<Name> = tops.iter().cloned().collect();
        let mut queue: Vec<VersionName> = heads
            .iter()
            .filter(|(_, b)| !b.checkpoints.is_empty())
            .map(|(h, _)| h.clone())
            .collect();
        let mut seen: BTreeSet<Name> = BTreeSet::new();
        while let Some(v) = queue.pop() {
            if seen.len() >= SOURCES_MAX || !seen.insert(v.name().clone()) {
                continue;
            }
            let Some(env) = self.envelope_of(v.name())? else {
                continue;
            };
            for parent in env.parents {
                let Ok(q) = VersionName::parse(parent) else {
                    continue;
                };
                // A source a revoked key signed is a tombstone by now: its P_ACL stays.
                if let Some(acl) = self.policy.acl_of(&q) {
                    out.insert(acl);
                }
                if self
                    .policy
                    .body(&q)
                    .await
                    .is_ok_and(|b| !b.checkpoints.is_empty())
                {
                    queue.push(q);
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Whether `acl`'s `A_READERS` records `new_own` as `O`'s key.
    async fn wraps_own_to(&self, acl: &Name, new_own: &PersonEncKey) -> bool {
        let Ok(a) = ListName::parse(acl) else {
            return false;
        };
        matches!(
            self.open_list(&a, |_| refusal::grant_missing("")).await,
            Ok(Got::Yes((_, _, rl))) if rl.own_key == new_own.key
        )
    }

    /// RK5's `A′` and its policy changes: one change per round, each merging what A2 lets
    /// it (≤ 8 heads), until every head names `A′` or no change merges further.
    async fn rekey_list(
        &self,
        p: &PolicyId,
        heads: &[(VersionName, PolicyBody)],
        readers: &[Reader],
        new_own: &PersonEncKey,
        parents: Vec<VersionName>,
    ) -> Result<Changed, Refused> {
        let first = self
            .change_with(
                p,
                heads,
                readers,
                new_own.clone(),
                parents,
                None,
                |_| Ok(()),
            )
            .await?;
        let a = first.version.clone();
        let mut last = heads.len() + 1;
        loop {
            let now = self.heads(p).await?;
            let todo = now
                .iter()
                .filter(|(_, b)| b.acl.as_ref() != Some(a.name()))
                .count();
            if todo == 0 || now.len() >= last {
                break;
            }
            last = now.len();
            let (_, mut body) = self.policy.merge_base(p).await?;
            body.acl = Some(a.name().clone());
            let claim = self.claim(&p.pid).await?;
            self.policy.change(&claim, p, body).await?;
        }
        Ok(first)
    }
}
