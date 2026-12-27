//! `judge` (§4.1, steps in order; the first failing step decides), the verdict cache, the
//! cut walk (C2, C3) and the cut builders (C4, K3).

use std::collections::{BTreeSet, HashSet};

use bytes::Bytes;
use ndn_object::{KIND_ACL, KIND_DATA_MIN, KIND_KEY, KIND_POL, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_refusal::Refused;
use ndn_security::RecordBound;
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_sync::StoreOp;
use sha2::{Digest, Sha256};

use crate::cut::{CutBound, Kept, RemovalCut, cuts_from, cuts_of, fit};
use crate::lineage::lifts;
use crate::policy::{Body, Cached, Policy, State, Ver, bare};
use crate::records::key;
use crate::refusal;
use crate::revocation::Revocation;
use crate::trust::TrustVerdict;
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

/// What a cut does for a version (C2).
enum Pass {
    Yes,
    No,
    Want(Vec<Name>, Option<Refused>),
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
        let verdict = self.judge_once(v, ensured).await;
        crate::heads::note(&mut self.st(), v.name(), &verdict);
        verdict
    }

    /// ndf_7: the Names that adopt writer `w`'s trust context by name — its genesis
    /// (`<W>/32=trust-context/v=1`) and the RDR metadata naming its newest version — when
    /// `w` is a self-certifying person namespace no held context covers and some in-force
    /// `pol` version held here lists `w` as a writer. Anything else adopts nothing.
    pub(crate) async fn context_want(&self, w: &Name) -> Option<Vec<Name>> {
        let ns = self.inner.trust.unheld_namespace(w)?;
        // The held pol versions listing ns, by policy; then whether one of them is in force.
        let listing: Vec<(PolicyId, Name)> = {
            let st = self.st();
            st.vers
                .iter()
                .filter(|(_, x)| {
                    x.kind == KIND_POL
                        && matches!(&x.body, Body::Full(b) if b.writers.contains(&ns))
                })
                .filter_map(|(n, x)| Some((x.policy_id()?, n.clone())))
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

    async fn judge_once(&self, v: &VersionName, ensured: Option<&PolicyId>) -> Verdict {
        let name = v.name().clone();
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
                return Verdict::Refused(refusal::revoked(&name));
            }
            let mut want = self.context_want(&v.writer()).await.unwrap_or_default();
            want.push(name);
            return Verdict::Unproven { want, why: None };
        };
        let Some(p) = ver.policy_id() else {
            return Verdict::Refused(refusal::not_in_force(&name, &name));
        };
        if ensured != Some(&p)
            && let Err(e) = self.ensure_auth(&p).await
        {
            return Verdict::Refused(e);
        }
        if ver.kind == KIND_POL {
            let st = self.st();
            return match st.auth.get(&p).and_then(|a| a.st7.get(&name)) {
                Some(Ok(())) => Verdict::Valid,
                Some(Err(_)) if matches!(ver.body, Body::Unread) => Verdict::Unproven {
                    want: vec![name],
                    why: None,
                },
                Some(Err(e)) => Verdict::Refused(e.clone()),
                None => Verdict::Unproven {
                    want: vec![name],
                    why: None,
                },
            };
        }
        if self
            .st()
            .vers
            .get(&name)
            .is_some_and(|x| matches!(x.body, Body::Tomb))
        {
            // A4: a revoked key's acl or key envelope reduced to its Name.
            return Verdict::Refused(refusal::revoked(&name));
        }
        let mut fp = self.key_fp(&ver.signer.key_digest);
        fp.push(self.st().auth.get(&p).map_or(0, |a| a.epoch));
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
                return c.verdict.clone();
            }
        }
        // Step 2 again, unless admission's step 2 of this copy still holds (§13.3a
        // change 3): `fp[0]`, the signer's trust generation, and `now` were read above.
        let wire = match self.inner.objects.store().fetch(&name) {
            Ok(Some(w)) => w,
            _ => {
                return Verdict::Unproven {
                    want: vec![name],
                    why: None,
                };
            }
        };
        let until = self.inner.trust.recheck_at(&ver.signer.key_digest);
        let tv = match &ver.step2 {
            Some(s) if s.holds_for(&wire, fp[0], now) => None,
            _ => Some(self.inner.trust.authenticate(&wire).await),
        };
        let (verdict, awaits) = match tv {
            Some(TrustVerdict::Unproven(want)) => {
                (Verdict::Unproven { want, why: None }, Vec::new())
            }
            Some(TrustVerdict::Refused(e)) => (Verdict::Refused(e), Vec::new()),
            Some(TrustVerdict::Ok(_)) | None => self.steps(&ver, &p),
        };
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
        verdict
    }

    /// Steps 3–6 of a held non-`pol` version of `p`: the verdict and the unheld Names it
    /// would change with.
    fn steps(&self, v: &Ver, p: &PolicyId) -> (Verdict, Vec<Name>) {
        let name = v.v.name();
        let w = v.v.writer();
        let refused = |e: Refused| (Verdict::Refused(e), Vec::new());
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
        if let Some(want) = self.st().auth.get(p).and_then(|a| a.hold.clone()) {
            return (Verdict::Unproven { want, why: None }, Vec::new());
        }
        // Pv's own P_ACL (body or tombstone; `None` inside: it has none), unless Pv is
        // known only as a verified Name (J1).
        let (in_force, pv_signer, pv_body, pv_acl) = {
            let st = self.st();
            match st.vers.get(&pv) {
                Some(x) => (
                    st.auth.get(p).is_some_and(|a| a.inforce.contains(&pv)),
                    Some((x.signer.clone(), x.auth.is_ok())),
                    match &x.body {
                        Body::Full(b) => Some(b.clone()),
                        _ => None,
                    },
                    Some(x.acl.clone()),
                ),
                None => (
                    false,
                    st.verified.get(&pv).map(|x| (x.signer.clone(), true)),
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
                return (
                    Verdict::Unproven {
                        want: vec![pv],
                        why: None,
                    },
                    Vec::new(),
                );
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
                    .and_then(Result::err)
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
        let mut awaits = Vec::new();
        if v.kind < KIND_DATA_MIN {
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
                match self.any_cut(v, &e.cuts, &mut steps) {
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
                    Some((n, budget)) => (
                        Verdict::Unproven {
                            want: n,
                            why: budget.or(Some(why)),
                        },
                        Vec::new(),
                    ),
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
                None => awaits.push(wp.clone()),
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
                    match self.any_cut(v, &cuts, &mut steps) {
                        Pass::Yes => {}
                        Pass::No => return refused(refusal::revoked(name)),
                        Pass::Want(n, budget) => {
                            return (
                                Verdict::Unproven {
                                    want: n,
                                    why: budget.or(Some(refusal::revoked(name))),
                                },
                                Vec::new(),
                            );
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
                    match self.any_cut(v, &e.cuts, &mut steps) {
                        Pass::Yes => {}
                        Pass::No => return refused(refusal::removed(name)),
                        Pass::Want(n, budget) => {
                            return (
                                Verdict::Unproven {
                                    want: n,
                                    why: budget.or(Some(refusal::removed(name))),
                                },
                                Vec::new(),
                            );
                        }
                    }
                }
            }
        }
        // 8. Sealed values (J1): Names only, no fetch.
        if v.kind >= KIND_DATA_MIN
            && let Some(e) = sealed_step(v, &p.owner, &refs, d310, pv_acl.as_ref())
        {
            return refused(e);
        }
        (Verdict::Valid, awaits)
    }

    /// The best of `cuts` for `v`: any passing passes; else the first that wants something.
    fn any_cut(&self, v: &Ver, cuts: &[Cut], steps: &mut usize) -> Pass {
        let mut st = self.st();
        let mut ops = Vec::new();
        let mut want = None;
        let mut out = Pass::No;
        for c in cuts {
            match pass(&mut st, v, c, &mut ops, steps) {
                Pass::Yes => {
                    out = Pass::Yes;
                    break;
                }
                Pass::Want(n, why) if want.is_none() => want = Some((n, why)),
                _ => {}
            }
        }
        drop(st);
        if !ops.is_empty() {
            self.inner.records.apply(ops);
        }
        match (out, want) {
            (Pass::Yes, _) => Pass::Yes,
            (_, Some((n, why))) => Pass::Want(n, why),
            _ => Pass::No,
        }
    }

    /// C4: a cut of `person`'s held valid data versions under `p` within `bound`; tips and
    /// streams past the wire's room are dropped and named. A bound with neither
    /// `held_before_ms` nor `upto` bounds nothing: `FixRequest` 42.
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
        self.ensure_auth(p).await?;
        let vs: Vec<Ver> = {
            let st = self.st();
            st.vers
                .values()
                .filter(|v| v.kind >= KIND_DATA_MIN && v.signer.person == *person)
                .filter(|v| v.policy_id().as_ref() == Some(p))
                .cloned()
                .collect()
        };
        let recorded: Option<HashSet<Name>> = match bound.held_before_ms {
            None => None,
            Some(ms) => {
                let keys: BTreeSet<Name> = vs.iter().map(|v| v.signer.key.clone()).collect();
                if keys.is_empty() {
                    return Err(refusal::bad_bound(format_args!(
                        "{person} has no version here recorded before {ms}"
                    )));
                }
                let mut all = HashSet::new();
                for k in keys {
                    let (cands, _) = self
                        .inner
                        .trust
                        .recorded(
                            &k,
                            RecordBound {
                                held_before_ms: Some(ms),
                            },
                        )
                        .map_err(|e| {
                            refusal::bad_bound(format_args!("{k} has no record ({})", e.why))
                        })?;
                    if cands.is_empty() {
                        return Err(refusal::bad_bound(format_args!(
                            "{k} has no first-verified record before {ms}"
                        )));
                    }
                    all.extend(cands.iter().map(|c| bare(&c.full_name)));
                }
                Some(all)
            }
        };
        let within: Vec<Ver> = vs
            .into_iter()
            .filter(|v| {
                bound.upto.is_empty()
                    || bound
                        .upto
                        .iter()
                        .any(|(s, u)| *s == v.stream && v.wseq <= *u)
            })
            .filter(|v| recorded.as_ref().is_none_or(|r| r.contains(v.v.name())))
            .collect();
        // C4's validity filter: a held but refused version is never a tip.
        let mut kept: Vec<Kept> = Vec::with_capacity(within.len());
        for v in within {
            if self.judge_in(&v.v, Some(p)).await == Verdict::Valid {
                kept.push(Kept {
                    stream: v.stream.clone(),
                    wseq: v.wseq,
                    name: v.v.name().clone(),
                    signed_digest: v.copies.first().map(|c| c.1).unwrap_or([0; 32]),
                    wprev: v.wprev.clone(),
                });
            }
        }
        let (_, base) = self.merge_base(p).await?;
        let entry = person.encode_to_tlv().len() + 16 + 8;
        let room = POLICY_CORE_MAX.saturating_sub(base.core_len() + entry);
        Ok(fit(cuts_from(kept), room))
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
        if !ver.step2.is_some_and(|s| s.holds_for(&wire, g, now)) {
            match self.inner.trust.authenticate(&wire).await {
                TrustVerdict::Ok(_) => {}
                TrustVerdict::Unproven(want) => return Verdict::Unproven { want, why: None },
                TrustVerdict::Refused(e) => return Verdict::Refused(e),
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
/// (Pv's body, or under D3.10 the heads'), `pv_acl` Pv's own `P_ACL` when Pv is held
/// (body or tombstone).
fn sealed_step(
    v: &Ver,
    owner: &Name,
    refs: &[std::sync::Arc<PolicyBody>],
    d310: bool,
    pv_acl: Option<&Option<Name>>,
) -> Option<Refused> {
    let name = v.v.name();
    // Under D3.10 the reference set is the heads and Pv's own list (R4k: none when Pv is
    // only a verified Name).
    let own = if d310 {
        pv_acl.and_then(Option::as_ref)
    } else {
        None
    };
    let mut members = refs.iter().map(|b| b.acl.as_ref()).chain(own.map(Some));
    let Some(a) = &v.acl else {
        // 1. Plain: the named Pv must have no list (a verified-only Pv: any head's).
        let named = match (d310, pv_acl) {
            (true, Some(own)) => own.is_some(),
            _ => refs.iter().any(|b| b.acl.is_some()),
        };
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

/// C2/C3: whether `v` passes cut `c`: its position lies in a run, and it is a tip of that
/// run by Name and signed-region digest, or a data-kind version reached from one by
/// `WPREV` through held envelopes of its stream, each step strictly lower.
fn pass(st: &mut State, v: &Ver, c: &Cut, ops: &mut Vec<StoreOp>, steps: &mut usize) -> Pass {
    if c.stream != v.stream {
        return Pass::No;
    }
    let Some(&(a, b)) = c.runs.iter().find(|(a, b)| (*a..=*b).contains(&v.wseq)) else {
        return Pass::No;
    };
    let name = v.v.name().clone();
    let mut want: Option<(Vec<Name>, Option<Refused>)> = None;
    let caps = st.caps;
    for t in c
        .tips
        .iter()
        .filter(|t| (a..=b).contains(&t.wseq) && t.wseq >= v.wseq)
    {
        let tid = tip_id(t);
        let bid = budget_id(c, &tid);
        if st.chain.get(&name).is_some_and(|s| s.contains(&tid)) {
            return Pass::Yes;
        }
        if t.name == name {
            if v.copies.iter().any(|(_, s)| *s == t.signed_digest) {
                return Pass::Yes;
            }
            continue;
        }
        if v.kind < KIND_DATA_MIN {
            continue;
        }
        let tip_held = st.vers.get(&t.name).filter(|x| {
            x.stream == v.stream
                && x.wseq == t.wseq
                && x.copies.iter().any(|(_, s)| *s == t.signed_digest)
        });
        let Some(tip) = tip_held.cloned() else {
            if !st.vers.contains_key(&t.name) && want.is_none() {
                want = Some(ask(st, bid, &t.name, caps.budget));
            }
            continue;
        };
        let mut path = vec![t.name.clone()];
        let mut cur = tip;
        loop {
            *steps += 1;
            st.walk_steps += 1;
            if *steps > caps.steps {
                want.get_or_insert((Vec::new(), None));
                break;
            }
            let Some(prev) = cur.wprev.clone() else { break };
            match st.vers.get(&prev) {
                Some(x) if x.stream == v.stream && x.wseq < cur.wseq => {
                    if prev == name {
                        path.push(prev);
                        for e in &path {
                            let set = st.chain.entry(e.clone()).or_default();
                            if set.insert(tid) {
                                ops.push(StoreOp::Insert(
                                    key("chain", Some(e)),
                                    bytes::Bytes::from(
                                        set.iter().flatten().copied().collect::<Vec<u8>>(),
                                    ),
                                ));
                            }
                        }
                        return Pass::Yes;
                    }
                    if x.wseq < v.wseq {
                        break;
                    }
                    path.push(prev);
                    cur = x.clone();
                }
                Some(_) => break,
                None => {
                    if want.is_none() {
                        want = Some(ask(st, bid, &prev, caps.budget));
                    }
                    break;
                }
            }
        }
    }
    match want {
        Some((n, why)) => Pass::Want(n, why),
        None => Pass::No,
    }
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
