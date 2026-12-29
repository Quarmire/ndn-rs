//! The owner's re-key on device revocation: RK4 (`reissue`), RK5 (`reversion`) and RK6's
//! readmission (`readmits`). RK1–RK3, RK6's signing and RK7 are the root device's flow
//! around them (ndn-namespace's run, and the sim driver at stage 4).

use std::collections::BTreeSet;

use bytes::Bytes;
use ndn_object::{Draft, KIND_ACL, KIND_KEY, KIND_POL, Oid, Value, VersionName};
use ndn_packet::Name;
use ndn_policy::{PolicyBody, PolicyId, Verdict};
use ndn_refusal::{NextStep, Refused};
use ndn_security::{PersonEncKey, RecordBound};

use crate::keys::Reader;
use crate::lists::{Changed, intersect};
use crate::wire::{KeyName, ListName, key_list_prefix};
use crate::{Access, Got, is, refusal};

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

/// The most octets of CutExact entries RK6's cut may carry: one trust-context version is one
/// packet (≈ 64 KiB), and the rest of it (anchors, revocations, schema, other cuts) needs
/// room. ≈ 500 full Names of `pol` or `acl` versions.
const READMIT_OCTETS: usize = 48 * 1024;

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
    /// RK6's readmission: the full Names `N+1`'s revocation cut lists by CutExact, so they
    /// stay fetchable as content across forwarders holding `N+1` (D4.7): `checkpoints` (RK3's
    /// tops, full Names, the hold's manifest), then every `pol` and `acl` version held here
    /// that `Policy::recorded_kind` shows a key of the run signed before its bound, and every
    /// list version a run key signed that such a key packet names: RK4 re-signs the packet,
    /// which names the list by its digest, so the list's content was fixed before the bound
    /// even when it was recorded after. K4 keeps the run keys' versions out of force; the
    /// listing only lets them cross. Refused `FixRequest` 71, nothing signed, when the
    /// listing would not fit one context version.
    pub fn readmits(
        &self,
        revoking: &[([u8; 32], RecordBound)],
        checkpoints: &[Name],
    ) -> Result<Vec<Name>, Refused> {
        let mut seen: BTreeSet<Name> = checkpoints.iter().cloned().collect();
        let mut out: Vec<Name> = checkpoints.to_vec();
        let store = self.objects.store();
        let run: BTreeSet<[u8; 32]> = revoking.iter().map(|(k, _)| *k).collect();
        for (k, bound) in revoking {
            for packet in self.policy.recorded_kind(k, *bound, KIND_KEY) {
                // Whoever had the key could sign a `key` version named as no packet is.
                let Ok(k) = KeyName::parse(&packet) else {
                    continue;
                };
                for full in store.held(&k.list.name()) {
                    if self
                        .envelope_of(&full)?
                        .is_some_and(|e| run.contains(&e.signer))
                        && seen.insert(full.clone())
                    {
                        out.push(full);
                    }
                }
            }
            for kind in [KIND_POL, KIND_ACL] {
                for bare in self.policy.recorded_kind(k, *bound, kind) {
                    for full in store.held(&bare) {
                        if seen.insert(full.clone()) {
                            out.push(full);
                        }
                    }
                }
            }
        }
        let octets: usize = out.iter().map(|n| n.encode_to_tlv().len() + 4).sum();
        if octets > READMIT_OCTETS {
            return Err(refusal::too_many_readmits(
                out.len(),
                octets,
                READMIT_OCTETS,
            ));
        }
        Ok(out)
    }

    /// RK4: re-sign every key packet of this person that a key of the run signed before its
    /// bound, at the same prefix with its `WRAPPED` unchanged, naming an in-force head of its
    /// policy signed outside the run. No unwrap, no CK, so nobody gets a key they had not: a
    /// hold doesn't stop it.
    pub async fn reissue(&self, revoking: &[([u8; 32], RecordBound)]) -> Result<Reissued, Refused> {
        let _turn = self.turn.lock().await;
        let me = self.person().clone();
        let run: BTreeSet<[u8; 32]> = revoking.iter().map(|(k, _)| *k).collect();
        let mut pre: BTreeSet<Name> = BTreeSet::new();
        for (k, bound) in revoking {
            pre.extend(self.policy.recorded_kind(k, *bound, KIND_KEY));
        }
        let mut out = Reissued::default();
        // Every held key packet of this person a run key signed, by policy: what is missing for
        // one signs nothing for any.
        let mut seen = BTreeSet::new();
        let mut work: Vec<(VersionName, Vec<(Oid, Bytes)>)> = Vec::new();
        for p in self.policy.policies().into_iter().filter(|p| p.owner == me) {
            let mut packets = Vec::new();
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
                let Ok(k) = KeyName::parse(&n) else {
                    continue;
                };
                let oid = Oid {
                    root: k.list.lid,
                    readable: n.components()[n.len() - 3..n.len() - 1].to_vec(),
                };
                packets.push((oid, inline));
            }
            if !packets.is_empty() {
                work.push((self.top_outside(&p, &run).await?, packets));
            }
        }
        let mut made = Vec::new();
        for (pv, packets) in work {
            // Here, not above: a claim for another policy may end this one's.
            let claim = self.claim(&pv.pid()).await?;
            let drafts = packets.into_iter().map(|(oid, inline)| Draft {
                oid: Some(oid),
                kind: KIND_KEY,
                parents: Vec::new(),
                policy: Some(pv.clone()),
                claim: claim.clone(),
                value: Value::Plain(inline),
                path: None,
            });
            made.extend(self.put(drafts.collect()).await?);
        }
        self.show(&made).await?;
        out.resigned = made.into_iter().map(|v| v.name().clone()).collect();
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
        let _turn = self.turn.lock().await;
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
        // Every policy's readers first, so a wait signs nothing anywhere.
        let mut work = Vec::new();
        for p in self.policy.policies().into_iter().filter(|p| p.owner == me) {
            let heads = self.heads(&p).await?;
            let tops: Vec<Name> = Access::acls(&heads).into_iter().flatten().collect();
            if tops.is_empty() {
                continue;
            }
            // An earlier revocation's hold: this run's own begins once its context is adopted.
            self.no_hold(&p).await?;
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
                // Only a source a run key signed after its bound contributes no reader: its
                // own packet was not adopted (RK4) and it is refused `AskOwner` 38, so no
                // device here can open it. Dropping any other would enlarge the intersection
                // and undo a concurrent removal (L5): a wait or another error fails.
                let unopened = std::sync::atomic::AtomicBool::new(false);
                let got = self
                    .list_readers(&a, |_| {
                        unopened.store(true, std::sync::atomic::Ordering::Relaxed);
                        refusal::grant_missing(format_args!("no packet of this person under {s}"))
                    })
                    .await;
                match got {
                    Ok(Got::Yes((set, add))) => {
                        sets.push(set);
                        added.extend(add);
                    }
                    Ok(Got::Want(w)) => return Err(refusal::not_held(&w)),
                    Err(e) if is(&e, NextStep::AskOwner, 38) => {}
                    Err(e) => {
                        let run_signed = unopened.load(std::sync::atomic::Ordering::Relaxed)
                            && matches!(
                                self.policy.judge(&VersionName::parse(s.clone())?).await,
                                Verdict::Refused(r) if is(&r, NextStep::AskOwner, 38)
                            );
                        if !run_signed {
                            return Err(e);
                        }
                    }
                }
            }
            let removed = self.policy.removed(&p).await?;
            let mut readers = intersect(&sets, &added);
            readers.agreed.retain(|r| !removed.contains(&r.person));
            readers.confirm.retain(|r| !removed.contains(&r.person));
            work.push((p, heads, tops, readers));
        }
        let mut out = Vec::new();
        for (p, heads, tops, readers) in work {
            let pv = heads[0].0.clone();
            // Links: groups of ≤ 8 of the tops' lists, each a list version with only O's
            // packet; A′ names the links (or the lists, up to 8).
            let mut parents: Vec<VersionName> = tops
                .iter()
                .map(|n| VersionName::parse(n.clone()))
                .collect::<Result<_, _>>()?;
            let mut links = Vec::new();
            while parents.len() > PARENTS {
                let mut next = Vec::new();
                for group in parents.chunks(PARENTS) {
                    let plan = self.plan(&[], new_own.clone()).await?;
                    let (link, _) = self
                        .write_version(&p, &pv, group.to_vec(), plan, &mut links)
                        .await?;
                    next.push(link);
                }
                parents = next;
            }
            let mut changed = self
                .rekey_list(&p, &heads, &readers.agreed, new_own, parents, links)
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
    /// source a merged checkpoint does not restate still counts (L5's intersection). One that
    /// another was made over doesn't: whom the later one names was let in after it.
    async fn source_lists(
        &self,
        heads: &[(VersionName, PolicyBody)],
        tops: &[Name],
    ) -> Result<Vec<Name>, Refused> {
        let mut sources: BTreeSet<VersionName> = BTreeSet::new();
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
                // A checkpoint is made over what it restates, and names one list of it.
                let body = self.policy.body(&q).await;
                if body.is_ok_and(|b| !b.checkpoints.is_empty()) {
                    queue.push(q);
                } else {
                    sources.insert(q);
                }
            }
        }
        let mut out: BTreeSet<Name> = tops.iter().cloned().collect();
        // A source a revoked key signed is a tombstone by now: its P_ACL stays.
        out.extend((self.policy.newest(&sources).iter()).filter_map(|q| self.policy.acl_of(q)));
        Ok(out.into_iter().collect())
    }

    /// Whether `acl`'s `A_READERS` records `new_own` as `O`'s key: a list of a run that made it
    /// ready for a revocation.
    pub async fn wraps_own_to(&self, acl: &Name, new_own: &PersonEncKey) -> bool {
        let Ok(a) = ListName::parse(acl) else {
            return false;
        };
        matches!(
            self.open_list(&a, |_| refusal::grant_missing("")).await,
            Ok(Got::Yes((_, _, rl))) if rl.own_key == new_own.key
        )
    }

    /// RK5's `A′` and its policy changes: one change per round, each merging what A2 lets
    /// it (≤ 8 heads), until every head names `A′` or no change merges further. A head that
    /// still names another list is told in `Changed::pending` (`RetryLater` 65): sealing waits
    /// while it stands.
    async fn rekey_list(
        &self,
        p: &PolicyId,
        heads: &[(VersionName, PolicyBody)],
        readers: &[Reader],
        new_own: &PersonEncKey,
        parents: Vec<VersionName>,
        links: Vec<VersionName>,
    ) -> Result<Changed, Refused> {
        let mut first = self
            .change_with(p, heads, readers, new_own.clone(), parents, links, |_| {
                Ok(())
            })
            .await?;
        let a = first.version.clone();
        let mut last = heads.len() + 1;
        loop {
            let now = self.heads(p).await?;
            let todo: Vec<&Name> = (now.iter())
                .filter(|(_, b)| b.acl.as_ref() != Some(a.name()))
                .map(|(h, _)| h.name())
                .collect();
            if todo.is_empty() || now.len() >= last {
                let why = |h: &Name| {
                    let what = format_args!(
                        "the head {h} of {} could not be merged and names another list than {}",
                        p.pid,
                        a.name()
                    );
                    refusal::lists_disagree(what, true)
                };
                first
                    .pending
                    .extend(todo.into_iter().map(|h| (h.clone(), why(h))));
                break;
            }
            last = now.len();
            self.name_list(p, &a, readers, &[], |_| Ok(())).await?;
        }
        Ok(first)
    }
}
