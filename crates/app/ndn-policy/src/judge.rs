//! `judge` (§4.1, steps in order; the first failing step decides), the verdict cache, the
//! cut walk (C2, C3) and the cut builders (C4, K3).

use std::collections::{BTreeSet, HashSet};

use bytes::Bytes;
use ndn_object::{KIND_ACL, KIND_DATA_MIN, KIND_KEY, KIND_POL, VersionName, is_for_few, is_value};
use ndn_packet::{Name, NameComponent};
use ndn_refusal::Refused;
use ndn_security::RecordBound;
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_sync::StoreOp;
use sha2::{Digest, Sha256};

use crate::changes::{self, Needs};
use crate::cut::{CutBound, Kept, RemovalCut, cuts_from, cuts_of, fit};
use crate::lineage::lifts;
use crate::policy::{Authentic, Body, Cached, Policy, State, Unmet, Ver, bare};
use crate::records::key;
use crate::refusal;
use crate::revocation::Revocation;
use crate::trust::TrustVerdict;
use crate::waits::Need;
use crate::wire::{Cut, POLICY_CORE_MAX, PolicyBody, PolicyId, list_of};

/// What `judge` came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Refused(Refused),
    /// Fetch `want` (then `Policy::admit`) and judge again; `why` is the refusal it would
    /// otherwise be. Never cached.
    Unproven {
        want: Vec<Name>,
        why: Option<Refused>,
    },
}

/// What cuts do for a version (C2).
pub(crate) enum Pass {
    Yes,
    No,
    /// A walk stopped short of it: at these Names, or (none) at a bound.
    Want(Vec<Name>, Option<Refused>),
}

/// What the steps of a version came to.
struct Found {
    verdict: Verdict,
    needs: Needs,
}

/// The most Names `Unproven` lists.
const WANT_MAX: usize = 4;

/// The certificate a packet's KeyLocator names: what step 2 waits for (F5 finds issuers).
pub(crate) fn locator(wire: &Bytes) -> Option<Name> {
    let data = ndn_packet::Data::decode(wire.clone()).ok()?;
    data.sig_info()?.key_locator_name().map(|k| (*k).clone())
}

/// Whether `n` is a version Name of `writer`: only such a Name is asked for as a link.
fn own_version(n: &Name, writer: &Name) -> bool {
    VersionName::parse(n.clone()).is_ok_and(|v| v.writer() == *writer)
}

fn tip_id(t: &crate::wire::Tip) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(t.name.encode_to_tlv());
    h.update(t.signed_digest);
    h.finalize().into()
}

/// The fetch budget's key: the (cut, tip) pair (C3), so one tip under two cuts or entries
/// spends two budgets.
fn budget_id(c: &Cut, tid: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tid);
    h.update(c.stream.key_digest);
    h.update(c.stream.pid.encode_to_tlv());
    h.update(c.stream.lane.to_be_bytes());
    for (a, b) in &c.runs {
        h.update(a.to_be_bytes());
        h.update(b.to_be_bytes());
    }
    h.finalize().into()
}

/// Whether scope `s` covers the oid `pid` (an empty scope covers all).
fn covers(scope: &[Name], pid: &Name) -> bool {
    scope.iter().any(|s| pid.has_prefix(s))
}

impl Policy {
    /// Judge a held version (§4.1). Never sends an Interest: anything missing is `Unproven`.
    pub async fn judge(&self, v: &VersionName) -> Verdict {
        self.judge_in(v, None).await
    }

    /// `judge`, with the authority of `ensured` already brought up to date by the caller.
    pub(crate) async fn judge_in(&self, v: &VersionName, ensured: Option<&PolicyId>) -> Verdict {
        {
            // What wakes it from here on is judged again.
            let mut st = self.st();
            st.due.remove(v.name());
            #[cfg(test)]
            {
                st.judgements += 1;
            }
        }
        let (verdict, needs) = self.judge_once(v, ensured).await;
        let mut st = self.st();
        if let Some(needs) = needs {
            // What arrived while it was judged woke nobody: judge again.
            let here = |(why, n): &(Need, Name)| {
                matches!(why, Need::Policy | Need::Link | Need::Before)
                    && n != v.name()
                    && (st.vers.contains_key(n) || st.verified.contains_key(n))
            };
            let missed = needs.names.iter().chain(&needs.stops).any(here);
            changes::note(&mut st, v.name(), &verdict, needs);
            if missed {
                st.due.insert(v.name().clone());
            }
        }
        crate::heads::note(&mut st, v.name(), &verdict);
        verdict
    }

    /// ndf_7: the Names that adopt writer `w`'s trust context by name — its genesis
    /// (`<W>/32=trust-context/v=1`) and the RDR metadata naming its newest version — when
    /// `w` is a self-certifying person namespace no held context covers and some in-force
    /// `pol` version held here lists `w` as a writer, or removes `w` with a cut that keeps
    /// something. Anything else adopts nothing.
    pub(crate) async fn context_want(&self, w: &Name) -> Option<Vec<Name>> {
        let ns = self.inner.trust.unheld_namespace(w)?;
        let names = |b: &PolicyBody| {
            b.writers.contains(&ns)
                || b.removes
                    .iter()
                    .any(|e| e.person == ns && e.cuts.iter().any(|c| !c.tips.is_empty()))
        };
        // The held pol versions naming ns, by policy; then whether one of them is in force.
        let listing: Vec<(PolicyId, Name)> = {
            let st = self.st();
            st.pols
                .iter()
                .flat_map(|(p, ns)| ns.iter().map(move |n| (p, n)))
                .filter(|(_, n)| {
                    matches!(st.vers.get(*n).map(|x| &x.body), Some(Body::Full(b)) if names(b))
                })
                .map(|(p, n)| (p.clone(), n.clone()))
                .collect()
        };
        let mut listed = false;
        for (p, n) in listing {
            if self.ensure_auth(&p).await.is_ok()
                && self
                    .st()
                    .auth
                    .get(&p)
                    .is_some_and(|a| a.inforce.contains(&n))
            {
                listed = true;
                break;
            }
        }
        let kw = |k: &'static [u8]| NameComponent::keyword(Bytes::from_static(k));
        let ctx = ns.append_component(kw(TRUST_CONTEXT_KEYWORD));
        listed.then(|| {
            vec![
                ctx.clone().append_component(NameComponent::version(1)),
                ctx.append_component(kw(b"metadata")),
            ]
        })
    }

    /// The verdict, with what the version waits for when it was judged now (`None`: a cached
    /// verdict, a `pol` version, or one not held).
    async fn judge_once(
        &self,
        v: &VersionName,
        ensured: Option<&PolicyId>,
    ) -> (Verdict, Option<Needs>) {
        let name = v.name().clone();
        let known = |verdict| (verdict, None);
        if !self.st().vers.contains_key(&name) {
            let _ = self.index_stored(&name, false).await;
        }
        let held = self.st().vers.get(&name).cloned();
        let Some(ver) = held else {
            // A revoked key's list or key packet past the tombstone cap (A4): fetched
            // again, it would only be kept as a Name again.
            let gone = self.st().verified.get(&name).cloned();
            if let Some(x) = gone
                && x.kind != KIND_POL
                && self.revoked_any(&x.signer, &x.owner)
            {
                return known(Verdict::Refused(refusal::revoked(&name)));
            }
            let mut want = self.context_want(&v.writer()).await.unwrap_or_default();
            want.push(name);
            return known(Verdict::Unproven { want, why: None });
        };
        let Some(p) = ver.policy_id() else {
            return known(Verdict::Refused(refusal::not_in_force(&name, &name)));
        };
        if ensured != Some(&p)
            && let Err(e) = self.ensure_auth(&p).await
        {
            return known(Verdict::Refused(e));
        }
        if ver.kind == KIND_POL {
            let st = self.st();
            return known(match st.auth.get(&p).and_then(|a| a.st7.get(&name)) {
                Some(Ok(())) => Verdict::Valid,
                Some(Err(Unmet::Unproven(want))) => Verdict::Unproven {
                    want: want.clone(),
                    why: None,
                },
                Some(Err(Unmet::Refused(e))) => Verdict::Refused(e.clone()),
                None => Verdict::Unproven {
                    want: vec![name],
                    why: None,
                },
            });
        }
        if self
            .st()
            .vers
            .get(&name)
            .is_some_and(|x| matches!(x.body, Body::Tomb))
        {
            // A4: a revoked key's acl or key envelope reduced to its Name.
            return (
                Verdict::Refused(refusal::revoked(&name)),
                Some(Needs::default()),
            );
        }
        let mut fp = self.key_fp(&ver.signer.key_digest);
        fp.push(self.st().auth.get(&p).map_or(0, |a| a.epoch));
        // Whether the list it is sealed for counts depends on that one's key (J1).
        let of_list = {
            let st = self.st();
            ver.acl.as_ref().and_then(|a| {
                let held = st.vers.get(a).map(|x| &x.signer);
                let signer = held.or_else(|| st.verified.get(a).map(|x| &x.signer))?;
                Some(signer.key_digest)
            })
        };
        fp.extend(of_list.into_iter().flat_map(|k| self.key_fp(&k)));
        let now = self.inner.trust.now_ms();
        // Read before judging: an admission meanwhile leaves the entry stale-marked.
        let stream_gen = self.st().stream_gen.get(&ver.stream).copied().unwrap_or(0);
        {
            let st = self.st();
            if let Some(c) = st.cache.get(&name)
                && c.fp == fp
                && c.stream_gen == stream_gen
                && c.until.is_none_or(|u| now < u)
                && c.awaits.iter().all(|a| !st.vers.contains_key(a))
            {
                return known(c.verdict.clone());
            }
        }
        // Step 2 again, unless admission's step 2 of this copy still holds (§13.3a
        // change 3): `fp[0]`, the signer's trust generation, and `now` were read above.
        let wire = match self.inner.objects.store().fetch(&name) {
            Ok(Some(w)) => w,
            Ok(None) => {
                let needs = Needs {
                    names: vec![(Need::Link, name.clone())],
                    ..Needs::default()
                };
                let want = vec![name];
                return (Verdict::Unproven { want, why: None }, Some(needs));
            }
            Err(e) if e.reason.next() == ndn_refusal::NextStep::RetryLater => {
                // The person forgot it: it is not fetched back.
                let (want, why) = (Vec::new(), Some(e));
                return (Verdict::Unproven { want, why }, Some(Needs::default()));
            }
            Err(e) => return (Verdict::Refused(e), Some(Needs::default())),
        };
        let edge = self.inner.trust.recheck_at(&ver.signer.key_digest);
        let tv = match &ver.step2 {
            Some(s) if s.holds_for(&wire, fp[0], now) => None,
            _ => {
                // A copy taken here verified under this key once, and those octets always will;
                // the store holds others too, which nobody checked.
                let digest = ndn_packet::Data::decode(wire.clone()).map(|d| d.implicit_digest());
                let taken = digest.is_ok_and(|d| ver.copies.iter().any(|c| c.0 == d));
                let trust = &self.inner.trust;
                Some(if taken {
                    trust
                        .authenticate_again(&wire, &ver.signer.key_digest)
                        .await
                } else {
                    trust.authenticate(&wire).await
                })
            }
        };
        let until = edge.or_else(|| self.inner.trust.recheck_at(&ver.signer.key_digest));
        let mut ver = ver;
        let Found { verdict, mut needs } = match tv {
            Some(TrustVerdict::Unproven(mut want)) => {
                want.extend(self.context_want(&v.writer()).await.unwrap_or_default());
                let needs = Needs {
                    names: want.iter().map(|n| (Need::Signer, n.clone())).collect(),
                    ..Needs::default()
                };
                let verdict = Verdict::Unproven { want, why: None };
                Found { verdict, needs }
            }
            Some(TrustVerdict::Refused(e)) => {
                // Another certificate of its key may mend it, or a later context.
                let cert = locator(&wire).filter(|_| refusal::lagging(&e));
                let needs = Needs {
                    names: cert.into_iter().map(|n| (Need::Signer, n)).collect(),
                    ..Needs::default()
                };
                let verdict = Verdict::Refused(e);
                Found { verdict, needs }
            }
            Some(TrustVerdict::Renewable { why, ended }) => {
                let mut found = match ended {
                    Some((_, end)) if ver.kind >= KIND_DATA_MIN => {
                        self.st().ended.insert(ver.signer.key_digest, end);
                        self.past_its_end(&ver, &p, why, end)
                    }
                    _ => Found {
                        verdict: Verdict::Refused(why),
                        needs: Needs::default(),
                    },
                };
                if found.verdict != Verdict::Valid
                    && let Some(cert) = locator(&wire)
                {
                    found.needs.names.push((Need::Signer, cert));
                }
                found
            }
            Some(TrustVerdict::Ok(s)) => {
                self.st().ended.remove(&s.key_digest);
                if s != ver.signer {
                    // Its key is governed by another context than when it was admitted.
                    self.signed_by(&name, s.clone());
                    ver.signer = s;
                }
                self.steps(&ver, &p)
            }
            None => self.steps(&ver, &p),
        };
        let awaits: Vec<Name> = needs
            .names
            .iter()
            .filter(|(why, _)| *why == Need::Before)
            .map(|(_, n)| n.clone())
            .collect();
        for (why, n) in &mut needs.names {
            if *why == Need::Before && !own_version(n, &v.writer()) {
                *why = Need::Quiet;
            }
        }
        let mut st = self.st();
        match &verdict {
            Verdict::Unproven { want, .. } => {
                for w in want {
                    if st.pins.len() >= st.caps.pins {
                        st.pins.pop_front();
                    }
                    st.pins.push_back(w.clone());
                }
            }
            _ => {
                st.cache.insert(
                    name,
                    Cached {
                        verdict: verdict.clone(),
                        fp,
                        awaits,
                        until,
                        stream_gen,
                    },
                );
            }
        }
        (verdict, Some(needs))
    }

    /// C5: a held data version of `p` refused (`why`) only because its key's last
    /// certificate ended at `end` counts if steps 3–8 pass and a removal of its writer keeps
    /// it.
    fn past_its_end(&self, v: &Ver, p: &PolicyId, why: Refused, end: u64) -> Found {
        let mut found = self.steps(v, p);
        if found.verdict != Verdict::Valid {
            return found;
        }
        found.verdict = match self.kept_by_removal(v, p, &mut found.needs) {
            Pass::Yes => return found,
            Pass::Want(want, budget) => Verdict::Unproven {
                want,
                why: budget.or(Some(why)),
            },
            Pass::No => {
                found.needs.ended = Some(end);
                Verdict::Refused(why)
            }
        };
        found
    }

    /// Whether a removal of `v`'s writer in a head of `p`, lifted or not, keeps `v`, which
    /// need not be held (C5).
    pub(crate) fn kept_by_removal(&self, v: &Ver, p: &PolicyId, needs: &mut Needs) -> Pass {
        let w = v.v.writer();
        let cuts: Vec<Cut> = self
            .head_bodies(p)
            .iter()
            .flat_map(|(_, b)| b.removes.iter().filter(|e| e.person == w))
            .flat_map(|e| e.cuts.iter().cloned())
            .collect();
        self.any_cut(v, &cuts, &mut 0, needs)
    }

    /// Steps 3–8 of a held non-`pol` version of `p`.
    fn steps(&self, v: &Ver, p: &PolicyId) -> Found {
        let mut needs = Needs::default();
        let verdict = self.steps_with(v, p, &mut needs);
        Found { verdict, needs }
    }

    fn steps_with(&self, v: &Ver, p: &PolicyId, needs: &mut Needs) -> Verdict {
        let name = v.v.name();
        let w = v.v.writer();
        let refused = Verdict::Refused;
        // C3: held steps walked by this judge, across every cut.
        let mut steps = 0usize;
        // 3. Own namespace.
        if v.signer.person != w {
            return refused(refusal::not_own(name, &v.signer.person));
        }
        // 4. Policy reference.
        let Some(pv) = v.policy.clone() else {
            return refused(refusal::not_in_force(name, name));
        };
        let hold = self.st().auth.get(p).and_then(|a| a.hold.clone());
        if let Some(want) = hold {
            // Its policy version is fetched meanwhile: the end of the hold judges it again.
            let st = self.st();
            if !st.vers.contains_key(&pv) && !st.verified.contains_key(&pv) {
                needs.names.push((Need::Policy, pv));
            }
            return Verdict::Unproven { want, why: None };
        }
        // Pv is held, but step 2 has not decided it, or its body is not read: the policy's
        // authority moves once that changes.
        // That a revoked key's rules passed here while it stood is known to this device alone, and
        // a new one could never tell: what others name, or the revocation lists, is all that
        // counts everywhere. A mark is this device's own, and so is the record it goes by.
        let vouched = |st: &State, x: &Ver| {
            !matches!(x.auth, Authentic::Named)
                && self.revoked_any(&x.signer, &p.owner)
                && (self.vouched(st, p, &pv) || self.is_listed(p, x))
        };
        let counts = |st: &State, x: &Ver| match &x.auth {
            Authentic::Named => true,
            Authentic::Passed if !self.revoked_any(&x.signer, &p.owner) => true,
            Authentic::Passed if self.only_marked(&x.signer) && self.pre_bound(&x.signer, &pv) => {
                true
            }
            _ => vouched(st, x),
        };
        let unmet = {
            let st = self.st();
            st.vers.get(&pv).and_then(|x| match (&x.auth, &x.body) {
                (Authentic::Unproven(_), Body::Tomb) if vouched(&st, x) => None,
                (Authentic::Unproven(want), _) => Some(want.clone()),
                (_, Body::Unread) => Some(vec![pv.clone()]),
                _ => None,
            })
        };
        if let Some(want) = unmet {
            return Verdict::Unproven { want, why: None };
        }
        // Pv's own P_ACL (body or tombstone; `None` inside: it has none), unless Pv is
        // known only as a verified Name (J1).
        let (in_force, pv_signer, pv_body, pv_acl) = {
            let st = self.st();
            match st.vers.get(&pv) {
                Some(x) => (
                    st.auth.get(p).is_some_and(|a| a.inforce.contains(&pv)),
                    Some((x.signer.clone(), counts(&st, x))),
                    match &x.body {
                        Body::Full(b) => Some(b.clone()),
                        _ => None,
                    },
                    Some(x.acl.clone()),
                ),
                None => (
                    false,
                    st.verified.get(&pv).map(|x| {
                        let stands = !self.revoked_any(&x.signer, &p.owner);
                        (x.signer.clone(), stands || self.vouched(&st, p, &pv))
                    }),
                    None,
                    None,
                ),
            }
        };
        let refs: Vec<std::sync::Arc<PolicyBody>>;
        let mut d310 = false;
        if in_force {
            refs = pv_body.into_iter().collect();
        } else {
            let Some((ps, authentic)) = pv_signer else {
                needs.names.push((Need::Policy, pv.clone()));
                return Verdict::Unproven {
                    want: vec![pv],
                    why: None,
                };
            };
            let ks = self.key_state(&ps, &p.owner);
            if let Some(e) = &ks
                && e.reason.next() == ndn_refusal::NextStep::FixLocal
            {
                return refused(e.clone());
            }
            if !(authentic && ps.person == p.owner && ks.is_some()) {
                // A local failure that put Pv out of force is what to fix first.
                let local = self
                    .st()
                    .auth
                    .get(p)
                    .and_then(|a| a.st7.get(&pv).cloned())
                    .and_then(|r| match r {
                        Err(Unmet::Refused(e)) => Some(e),
                        _ => None,
                    })
                    .filter(|e| e.reason.next() == ndn_refusal::NextStep::FixLocal);
                return refused(local.unwrap_or_else(|| refusal::not_in_force(name, &pv)));
            }
            // D3.10: judged against the policy's heads.
            refs = self.head_bodies(p).into_iter().map(|(_, b)| b).collect();
            if refs.is_empty() {
                return refused(refusal::not_in_force(name, &pv));
            }
            d310 = true;
        }
        // Scope applies to every kind but acl and key, which are bound to their policy by
        // P_ACL (D4.2).
        if v.kind != KIND_ACL && v.kind != KIND_KEY {
            let scope: Vec<Name> = refs.iter().flat_map(|b| b.scope.iter().cloned()).collect();
            if !covers(&scope, &v.v.pid()) {
                return refused(refusal::out_of_scope(name));
            }
        }
        // 5. Who may sign this kind.
        if !is_value(v.kind) {
            if w != p.owner {
                return refused(refusal::not_owner(name));
            }
        } else if w != p.owner && !refs.iter().any(|b| b.writers.contains(&w)) {
            let entries: Vec<(crate::wire::Removal, bool)> = if d310 {
                refs.iter()
                    .flat_map(|b| {
                        b.removes
                            .iter()
                            .filter(|e| e.person == w)
                            .map(|e| (e.clone(), b.lifts(e)))
                            .collect::<Vec<_>>()
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if entries.is_empty() {
                return refused(refusal::not_writer(name, &w));
            }
            let mut pass = false;
            let mut want = None;
            for (e, _) in &entries {
                match self.any_cut(v, &e.cuts, &mut steps, needs) {
                    Pass::Yes => pass = true,
                    Pass::Want(n, why) => want = Some((n, why)),
                    Pass::No => {}
                }
            }
            if !pass {
                let lifted = entries.iter().all(|(_, l)| *l);
                let why = if lifted {
                    refusal::not_writer(name, &w)
                } else {
                    refusal::removed(name)
                };
                return match want {
                    Some((n, budget)) => Verdict::Unproven {
                        want: n,
                        why: budget.or(Some(why)),
                    },
                    None => refused(why),
                };
            }
        }
        // 6. Stream position: WPREV.
        if let Some(wp) = &v.wprev {
            let mut st = self.st();
            match st.vers.get(wp) {
                Some(t) if t.stream == v.stream && t.wseq < v.wseq => {}
                Some(_) => {
                    Self::alert(&mut st, crate::PolicyAlert::BadChain { name: name.clone() });
                    return refused(refusal::bad_chain(name));
                }
                None => needs.names.push((Need::Before, wp.clone())),
            }
        }
        // Key revocation: every revoking source must pass.
        for r in self.revocations(&v.signer, &w) {
            match r {
                Err(e) => return refused(refusal::source_unreadable(e.why)),
                Ok(Revocation::NotRevoked) => {}
                Ok(Revocation::Revoked { cuts, exact }) => {
                    if v.kind < KIND_DATA_MIN {
                        return refused(refusal::revoked(name));
                    }
                    let full: Vec<Name> = v
                        .copies
                        .iter()
                        .map(|(i, _)| name.clone().append_implicit_digest(*i))
                        .collect();
                    if full.iter().any(|f| exact.contains(f)) {
                        continue;
                    }
                    match self.any_cut(v, &cuts, &mut steps, needs) {
                        Pass::Yes => {}
                        Pass::No => return refused(refusal::revoked(name)),
                        Pass::Want(n, budget) => {
                            return Verdict::Unproven {
                                want: n,
                                why: budget.or(Some(refusal::revoked(name))),
                            };
                        }
                    }
                }
            }
        }
        // Sticky removal (S2): every pair of R(p).
        if v.kind >= KIND_DATA_MIN {
            let lane = (v.stream.key_digest, v.stream.lane);
            for (_, h) in self.head_bodies(p) {
                for e in h.removes.iter().filter(|e| e.person == w) {
                    if lifts(&h, e, lane, v.wseq) {
                        continue;
                    }
                    match self.any_cut(v, &e.cuts, &mut steps, needs) {
                        Pass::Yes => {}
                        Pass::No => return refused(refusal::removed(name)),
                        Pass::Want(n, budget) => {
                            return Verdict::Unproven {
                                want: n,
                                why: budget.or(Some(refusal::removed(name))),
                            };
                        }
                    }
                }
            }
        }
        // 8. Sealed values (J1).
        if v.kind >= KIND_DATA_MIN {
            let own = pv_acl.as_ref().and_then(Option::as_ref);
            // A list only a revoked key's rules name may be a thief's.
            let own = match own.filter(|own| d310 && v.acl.as_ref() == Some(*own)) {
                Some(a) if !refs.iter().any(|b| b.acl.as_ref() == Some(a)) => {
                    match self.list_counts(p, a) {
                        Some(true) => Some(a),
                        Some(false) => None,
                        None => {
                            needs.names.push((Need::Policy, a.clone()));
                            let want = vec![a.clone()];
                            return Verdict::Unproven { want, why: None };
                        }
                    }
                }
                _ => own,
            };
            if let Some(e) = sealed_step(v, &p.owner, &refs, d310, own, pv_acl.is_some()) {
                return refused(e);
            }
        }
        Verdict::Valid
    }

    /// Whether any of `cuts` passes `v`; else where their walks stopped, all of them noted
    /// in `needs`.
    fn any_cut(&self, v: &Ver, cuts: &[Cut], steps: &mut usize, needs: &mut Needs) -> Pass {
        let mut st = self.st();
        let mut walk = Walk {
            ops: Vec::new(),
            steps,
            want: Vec::new(),
            why: None,
            stops: Vec::new(),
            capped: false,
        };
        let yes = cuts.iter().any(|c| pass(&mut st, v, c, &mut walk));
        drop(st);
        let Walk {
            ops,
            mut want,
            why,
            stops,
            capped,
            ..
        } = walk;
        if !ops.is_empty() {
            let ops = ops
                .into_iter()
                .map(|(n, tids)| StoreOp::Insert(key("chain", Some(&n)), tids))
                .collect();
            // In the walk's order: a batch a kill tears leaves no hole.
            self.inner.records.apply(ops);
        }
        if yes {
            return Pass::Yes;
        }
        needs.stops.extend(stops);
        needs.capped |= capped;
        if want.is_empty() && why.is_none() && !capped {
            return Pass::No;
        }
        want.truncate(WANT_MAX);
        let why = why.filter(|_| want.is_empty() && !capped);
        Pass::Want(want, why)
    }

    /// C4: a cut of `person`'s held valid data versions under `p` within `bound`; tips and
    /// streams past the wire's room are dropped and named. A bound with neither
    /// `held_before_ms` nor `upto` bounds nothing: `FixRequest` 42. While `p` is on hold no
    /// version of theirs is decided, and a cut made then would keep none: `RetryLater` 39.
    ///
    /// The host looks first at what is still owed of the collection (ndn-notice's
    /// `Status::owed`), and shows the owner `left_out` and `dropped` before they sign: those
    /// versions are lost to everyone, also ones that a new certificate would have made count.
    /// Neither refuses the removal here, or a writer could make itself irremovable. What comes
    /// in between is in neither, so they sign what this answered without waiting.
    pub async fn removal_cut(
        &self,
        p: &PolicyId,
        person: &Name,
        bound: CutBound,
    ) -> Result<RemovalCut, Refused> {
        if bound.held_before_ms.is_none() && bound.upto.is_empty() {
            return Err(refusal::bad_bound(
                "a removal cut needs held_before_ms or upto; neither bounds it",
            ));
        }
        if self.on_hold(p).await? {
            return Err(refusal::cut_on_hold(&p.pid));
        }
        let vs: Vec<Ver> = {
            let st = self.st();
            st.members
                .get(p)
                .into_iter()
                .flatten()
                .filter_map(|n| st.vers.get(n))
                .filter(|v| v.kind >= KIND_DATA_MIN && v.signer.person == *person)
                .cloned()
                .collect()
        };
        // Judged first: an ended key is known by what step 2 says of its versions.
        let mut verdicts: Vec<Verdict> = Vec::with_capacity(vs.len());
        for v in &vs {
            verdicts.push(self.judge_in(&v.v, Some(p)).await);
        }
        // A key ended by `ms` took nothing into the index after: what is held of it was
        // held before (C5).
        let ended_by = |ms: u64| {
            let st = self.st();
            let ended: HashSet<[u8; 32]> = vs
                .iter()
                .map(|v| v.signer.key_digest)
                .filter(|k| st.ended.get(k).is_some_and(|end| *end <= ms))
                .collect();
            ended
        };
        // Which of them have a record from before the bound, and which none at all, by Name and
        // key digest.
        let mut always: HashSet<[u8; 32]> = HashSet::new();
        let mut recorded: Option<(Recorded, Recorded)> = None;
        match bound.held_before_ms {
            None => {}
            Some(ms) => {
                always = ended_by(ms);
                let keys: BTreeSet<(Name, [u8; 32])> = vs
                    .iter()
                    .filter(|v| !always.contains(&v.signer.key_digest))
                    .map(|v| (v.signer.key.clone(), v.signer.key_digest))
                    .collect();
                if vs.is_empty() {
                    return Err(refusal::bad_bound(format_args!(
                        "{person} has no version here recorded before {ms}"
                    )));
                }
                let before = |ms: u64| -> Result<Recorded, Refused> {
                    let bound = RecordBound {
                        held_before_ms: Some(ms),
                    };
                    let mut out = Recorded::new();
                    for (k, digest) in &keys {
                        let cands = self.inner.trust.recorded_of(k, digest, bound)?;
                        out.extend(cands.iter().map(|c| (bare(&c.full_name), *digest)));
                    }
                    Ok(out)
                };
                let of = |v: &Ver| (v.v.name().clone(), v.signer.key_digest);
                let in_time = before(ms)?;
                // Records of her other versions say nothing of these.
                if always.is_empty() && !vs.iter().any(|v| in_time.contains(&of(v))) {
                    return Err(refusal::bad_bound(format_args!(
                        "none of what {person} wrote here has a first-verified record before {ms}"
                    )));
                }
                recorded = Some((in_time, before(u64::MAX)?));
            }
        }
        // `Some(true)`: within the bound; `Some(false)`: outside it only as this device has no
        // record of when it came; `None`: outside.
        let within = |v: &Ver| -> Option<bool> {
            let upto = |(s, u): &(ndn_signer::StreamKey, u64)| *s == v.stream && v.wseq <= *u;
            if !bound.upto.is_empty() && !bound.upto.iter().any(upto) {
                return None;
            }
            let Some((in_time, ever)) = &recorded else {
                return Some(true);
            };
            let of = (v.v.name().clone(), v.signer.key_digest);
            if always.contains(&v.signer.key_digest) || in_time.contains(&of) {
                return Some(true);
            }
            (!ever.contains(&of)).then_some(false)
        };
        // The copies standing removals name as tips: of several at one Name, theirs.
        let standing: HashSet<(Name, [u8; 32])> = self
            .head_bodies(p)
            .iter()
            .flat_map(|(_, b)| b.removes.iter())
            .flat_map(|e| e.cuts.iter())
            .flat_map(|c| c.tips.iter())
            .map(|t| (t.name.clone(), t.signed_digest))
            .collect();
        // C4's validity filter: a held but refused version is never a tip, unless its key's
        // ended certificate is all that refuses it (C5).
        let mut kept: Vec<Kept> = Vec::with_capacity(vs.len());
        let mut left_out: BTreeSet<Name> = BTreeSet::new();
        for (v, verdict) in vs.into_iter().zip(verdicts) {
            let Some(in_time) = within(&v) else {
                continue;
            };
            let name = v.v.name();
            let counts = match verdict {
                Verdict::Valid => true,
                Verdict::Refused(_) => {
                    let st = self.st();
                    let lapsed = st.lapsed.contains_key(name);
                    // Another certificate or context may make it count again.
                    if !lapsed && st.waits.waits_for_signer(name) {
                        left_out.insert(name.clone());
                    }
                    lapsed
                }
                Verdict::Unproven { .. } => {
                    left_out.insert(name.clone());
                    false
                }
            };
            if !counts {
                continue;
            }
            if !in_time {
                left_out.insert(name.clone());
                continue;
            }
            if let Some(w) = &v.wprev
                && own_version(w, person)
                && !self.st().vers.contains_key(w)
            {
                left_out.insert(w.clone());
            }
            let copy = v
                .copies
                .iter()
                .find(|c| standing.contains(&(name.clone(), c.1)))
                .or(v.copies.first());
            kept.push(Kept {
                stream: v.stream.clone(),
                wseq: v.wseq,
                name: name.clone(),
                signed_digest: copy.map_or([0; 32], |c| c.1),
                wprev: v.wprev.clone(),
            });
        }
        let (_, base) = self.merge_base(p).await?;
        let entry = person.encode_to_tlv().len() + 16 + 8;
        let room = POLICY_CORE_MAX.saturating_sub(base.core_len() + entry);
        let mut cut = fit(cuts_from(kept), room);
        cut.left_out = left_out.into_iter().collect();
        Ok(cut)
    }

    /// K3: K2's cuts of `key` (its stage 1c records under `bound`), for a trust-context
    /// version at pin 9.
    pub async fn revocation_cut(
        &self,
        key: &Name,
        bound: RecordBound,
    ) -> Result<Vec<Cut>, Refused> {
        let (cands, _) = self.inner.trust.recorded(key, bound)?;
        let Some(d) = cands.first().map(|c| c.key_digest) else {
            return Ok(Vec::new());
        };
        Ok(cuts_of(&self.inner.objects, &cands, &d).0)
    }

    /// Whether `v` is `O`'s `acl` or `key` version, authenticated: held with its body,
    /// steps 1–3 and 5, no revocation and no in-force test (D4.7, U3). `Unproven { want:
    /// [v] }` while it is not held with its body (A4's conversions brought up to date
    /// first).
    pub async fn authenticated_owner(&self, v: &VersionName) -> Verdict {
        let name = v.name();
        if !self.st().vers.contains_key(name) {
            let _ = self.index_stored(name, false).await;
        }
        let p = self.st().vers.get(name).and_then(Ver::policy_id);
        if let Some(p) = &p
            && let Err(e) = self.ensure_auth(p).await
        {
            return Verdict::Refused(e);
        }
        let ver = self.st().vers.get(name).cloned();
        let unheld = || Verdict::Unproven {
            want: vec![name.clone()],
            why: None,
        };
        let Some(ver) = ver.filter(|x| !matches!(x.body, Body::Tomb)) else {
            return unheld();
        };
        let Ok(Some(wire)) = self.inner.objects.store().fetch(name) else {
            return unheld();
        };
        let g = self.inner.trust.generation(&ver.signer.key_digest);
        let now = self.inner.trust.now_ms();
        // It passed when it was admitted; nothing may certify a revoked key any more, and what
        // names its list stands for it.
        let named = || {
            let p = ver.policy_id();
            ver.kind == KIND_ACL
                && self.revoked_any(&ver.signer, &v.writer())
                && p.is_some_and(|p| self.referenced(&self.st(), &p, name))
        };
        if !ver.step2.is_some_and(|s| s.holds_for(&wire, g, now)) && !named() {
            match self.inner.trust.authenticate(&wire).await {
                TrustVerdict::Ok(_) => {}
                TrustVerdict::Unproven(want) => return Verdict::Unproven { want, why: None },
                TrustVerdict::Refused(e) | TrustVerdict::Renewable { why: e, .. } => {
                    return Verdict::Refused(e);
                }
            }
        }
        let w = v.writer();
        if ver.signer.person != w {
            return Verdict::Refused(refusal::not_own(name, &ver.signer.person));
        }
        let owner = ver.policy_id().map(|p| p.owner);
        if !(ver.kind == KIND_ACL || ver.kind == KIND_KEY) || owner.as_ref() != Some(&w) {
            return Verdict::Refused(refusal::not_owner(name));
        }
        Verdict::Valid
    }

    /// The versions of `kind` stage 1c's record shows the key with digest `key_digest`
    /// signed before `bound` (as `ratify`'s `Kpre`), bare Names; empty when no held version
    /// names that key or it has no record.
    pub fn recorded_kind(&self, key_digest: &[u8; 32], bound: RecordBound, kind: u64) -> Vec<Name> {
        let signer = self
            .st()
            .vers
            .values()
            .find(|v| v.signer.key_digest == *key_digest)
            .map(|v| v.signer.key.clone());
        let Some(k) = signer else {
            return Vec::new();
        };
        let Ok((cands, _)) = self.inner.trust.recorded(&k, bound) else {
            return Vec::new();
        };
        let mut out: Vec<Name> = cands
            .iter()
            .filter(|c| c.key_digest == *key_digest)
            .map(|c| bare(&c.full_name))
            .filter(|n| {
                VersionName::parse(n.clone()).is_ok_and(|x| x.keyword() == keyword_of(kind))
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// Versions with a first-verified record: bare Name and key digest.
type Recorded = HashSet<(Name, [u8; 32])>;

/// The keyword of `kind`'s versions.
fn keyword_of(kind: u64) -> &'static [u8] {
    match kind {
        KIND_POL => b"pol",
        KIND_ACL => b"acl",
        KIND_KEY => b"key",
        ndn_object::KIND_CAP => b"cap",
        _ => b"obj",
    }
}

/// J1 for data-kind version `v` of the policy of `owner`: `refs` is the reference set
/// (Pv's body, or under D3.10 the heads'), `own` Pv's own `P_ACL`, and `pv_held` whether Pv is
/// held (body or tombstone).
fn sealed_step(
    v: &Ver,
    owner: &Name,
    refs: &[std::sync::Arc<PolicyBody>],
    d310: bool,
    own: Option<&Name>,
    pv_held: bool,
) -> Option<Refused> {
    let name = v.v.name();
    // Under D3.10 the reference set is the heads and Pv's own list (R4k: none when Pv is
    // only a verified Name).
    let own = own.filter(|_| d310);
    let mut members = refs.iter().map(|b| b.acl.as_ref()).chain(own.map(Some));
    let Some(a) = &v.acl else {
        // 1. Plain: the named Pv must have no list (a verified-only Pv: any head's).
        let named = match d310 && pv_held {
            true => own.is_some(),
            false => refs.iter().any(|b| b.acl.is_some()),
        };
        // Its name says so from the first rules on, which name no list yet.
        let named = named || v.policy_id().is_some_and(|p| is_for_few(&p.pid));
        return named.then(|| refusal::plain_under_list(name));
    };
    // 2. ACL_REF is a list version of the policy's owner.
    if !list_of(a, owner) {
        return Some(refusal::not_owners_list(name, a));
    }
    // 3. Some member of the reference set names it.
    let mut any = false;
    for m in members.by_ref() {
        match m {
            Some(x) if x == a => return None,
            Some(_) => any = true,
            None => {}
        }
    }
    Some(if any {
        refusal::old_list(name, a)
    } else {
        refusal::no_list(name)
    })
}

/// One judgement's walks of cuts: what they record, spend and stop at.
struct Walk<'a> {
    /// The chain records to write, from each tip down: a link's Name and the tips that reach
    /// it.
    ops: Vec<(Name, Bytes)>,
    /// Links newly reached, across every cut.
    steps: &'a mut usize,
    /// Unheld Names to ask for, and the last one a spent budget keeps back.
    want: Vec<Name>,
    why: Option<Refused>,
    stops: Vec<(Need, Name)>,
    capped: bool,
}

/// C2/C3: whether `v`, held or not, passes cut `c`: its position lies in a run, and it is a
/// tip of that run by Name and signed-region digest, or a data-kind version reached from one
/// by `WPREV` through held envelopes of its stream, each step strictly lower.
///
/// Each tip's walk is recorded from the tip down and goes on from there at the next call. It
/// ends at a link another tip of the run has reached: what lies below is that tip's.
fn pass(st: &mut State, v: &Ver, c: &Cut, walk: &mut Walk<'_>) -> bool {
    if c.stream != v.stream {
        return false;
    }
    let Some(&(a, b)) = c.runs.iter().find(|(a, b)| (*a..=*b).contains(&v.wseq)) else {
        return false;
    };
    let name = v.v.name();
    let run: Vec<(&crate::wire::Tip, [u8; 32])> = c
        .tips
        .iter()
        .filter(|t| (a..=b).contains(&t.wseq) && t.wseq >= v.wseq)
        .map(|t| (t, tip_id(t)))
        .collect();
    for (t, tid) in &run {
        if t.name == *name {
            // The digest decides for its own tip, whatever is recorded at the Name.
            if v.copies.iter().any(|(_, s)| *s == t.signed_digest) {
                return true;
            }
            walk.stops.push((Need::Quiet, name.clone()));
        } else if v.kind >= KIND_DATA_MIN && st.chain.get(name).is_some_and(|s| s.contains(tid)) {
            return true;
        }
    }
    if v.kind < KIND_DATA_MIN {
        return false;
    }
    run.iter()
        .filter(|(t, _)| t.name != *name)
        .any(|(t, tid)| reaches(st, v, c, t, tid, &run, walk))
}

/// Whether the walk down from tip `t` of `c`, taken up where it last stopped, meets `v`.
fn reaches(
    st: &mut State,
    v: &Ver,
    c: &Cut,
    t: &crate::wire::Tip,
    tid: &[u8; 32],
    run: &[(&crate::wire::Tip, [u8; 32])],
    walk: &mut Walk<'_>,
) -> bool {
    let name = v.v.name();
    let mut cur = match st.front.get(tid) {
        Some(n) => n.clone(),
        None => match st.vers.get(&t.name) {
            Some(x)
                if x.stream == v.stream
                    && x.wseq == t.wseq
                    && x.copies.iter().any(|(_, s)| *s == t.signed_digest) =>
            {
                t.name.clone()
            }
            Some(_) => {
                // Another copy is held at the tip's Name: the tip's own may still come.
                walk.stops.push((Need::Quiet, t.name.clone()));
                return false;
            }
            None => {
                stop(st, c, tid, &t.name, &v.v.writer(), walk);
                return false;
            }
        },
    };
    loop {
        let Some(at) = st.vers.get(&cur) else {
            // Held when it was reached, and gone since.
            stop(st, c, tid, &cur, &v.v.writer(), walk);
            return false;
        };
        if at.wseq <= v.wseq {
            return false;
        }
        let (above, Some(prev)) = (at.wseq, at.wprev.clone()) else {
            return false;
        };
        let met = prev == *name;
        if !met {
            match st.vers.get(&prev) {
                Some(x) if x.stream == v.stream && x.wseq < above => {}
                Some(_) => return false,
                None => {
                    stop(st, c, tid, &prev, &v.v.writer(), walk);
                    return false;
                }
            }
            let joined = st.chain.get(&prev).is_some_and(|by| {
                run.iter()
                    .any(|(_, other)| other != tid && by.contains(other))
            });
            if joined {
                return false;
            }
        }
        if *walk.steps >= st.caps.steps {
            walk.capped = true;
            return false;
        }
        *walk.steps += 1;
        st.walk_steps += 1;
        let by = st.chain.entry(prev.clone()).or_default();
        by.insert(*tid);
        walk.ops.push((
            prev.clone(),
            by.iter().flatten().copied().collect::<Vec<u8>>().into(),
        ));
        st.front.insert(*tid, prev.clone());
        if met {
            return true;
        }
        cur = prev;
    }
}

/// The walk from tip `tid` of `c` stops at `link`, not held: ask for it within the budget.
fn stop(st: &mut State, c: &Cut, tid: &[u8; 32], link: &Name, writer: &Name, walk: &mut Walk<'_>) {
    if !own_version(link, writer) {
        // No version of this stream has such a Name.
        return;
    }
    let budget = st.caps.budget;
    let (names, spent) = ask(st, budget_id(c, tid), link, budget);
    let why = if names.is_empty() {
        Need::Quiet
    } else {
        Need::Link
    };
    walk.stops.push((why, link.clone()));
    walk.want.extend(
        names
            .into_iter()
            .filter(|n| !walk.want.contains(n))
            .collect::<Vec<_>>(),
    );
    walk.why = walk.why.take().or(spent);
}

/// Ask for an unheld link on the path of (cut, tip) `tid`, within the fetch budget. A spent
/// budget stays spent while the walk stops at the same link; once that link arrives by any
/// route the walk stops further down and the budget starts again (C3).
fn ask(st: &mut State, bid: [u8; 32], link: &Name, budget: usize) -> (Vec<Name>, Option<Refused>) {
    let (asked, stuck) = st.budget.entry(bid).or_default();
    if stuck.as_ref().is_some_and(|s| s != link) {
        asked.clear();
        *stuck = None;
    }
    if asked.contains(link) || asked.len() < budget {
        asked.insert(link.clone());
        (vec![link.clone()], None)
    } else {
        *stuck = Some(link.clone());
        (Vec::new(), Some(refusal::budget_spent(link)))
    }
}
