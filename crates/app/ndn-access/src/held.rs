//! Hold proofs and retention (HP1–HP6, D4.8, D4.9; `docs/specs/access.md` §8).
//!
//! Proofs are about a payload, keyed by (object prefix, payload digest), and live in memory
//! only: a restart forgets them (they only permit forgetting).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use bytes::Bytes;
use ndn_object::{Envelope, KIND_DATA_MIN, KeepPolicy, Net, Value, VersionName};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name};
use ndn_policy::{PolicyId, Verdict};
use ndn_refusal::{NextStep, Refused};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::wire::{
    AskName, NONCE_LEN, decode_held, encode_held, held_answer, key_list_prefix, lid_of, list_prefix,
};
use crate::{Access, is, refusal};

/// Asks answered per incoming face per minute (HP3).
const FACE_BUDGET: u32 = 256;
/// Asks answered per claimed asker key per minute (HP3).
const KEY_BUDGET: u32 = 64;
/// A budget window.
const MINUTE_MS: u64 = 60_000;
/// An ask's Interest lifetime (HP2).
const ASK_LIFETIME: Duration = Duration::from_secs(4);
/// A chunk of the payload one answer covers.
const CHUNK: u64 = 4096;
/// The proofs kept per payload; the soonest to expire goes first.
const PROOFS_MAX: usize = 64;

/// A proof that `holder` (a device of `person`) held the payload `payload` of the object
/// `prefix` whole, valid until `until_ms` (HP4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldProof {
    /// The object prefix of the proved version.
    pub prefix: Name,
    /// SHA-256 of the payload.
    pub payload: [u8; 32],
    /// The answering device.
    pub holder: Name,
    /// The answering device's person.
    pub person: Name,
    /// The end of the proof's validity (ms since the Unix epoch).
    pub until_ms: u64,
}

/// An ask sent and not yet answered: what [`Access::accept`] checks the answer against.
#[derive(Clone, Debug)]
pub struct Pending {
    name: Name,
    holder: Name,
    p: PolicyId,
    prefix: Name,
    payload: [u8; 32],
    expected: [u8; 32],
    asked_ms: u64,
}

impl Pending {
    /// The ask's full Name (the answer's Name).
    pub fn name(&self) -> &Name {
        &self.name
    }
}

/// The ask budgets of one minute.
#[derive(Default)]
struct Budget {
    minute: u64,
    faces: HashMap<u64, u32>,
    /// Per (face, claimed key): junk claiming a key on one face spends nothing of that
    /// key's asks on another.
    keys: HashMap<(u64, Name), u32>,
}

/// Per (object prefix, payload digest): proofs and the answers that made them (to re-check
/// the answering key at `forget`).
type Proofs = HashMap<(Name, [u8; 32]), Vec<(HoldProof, Bytes)>>;

/// The readers L5 agrees on for one policy, read at these in-force heads (their Names).
/// A list version's content is fixed by its Name, so the set holds while the heads are
/// the same and every list they name is still authentic (re-checked on each use).
struct Agreed {
    heads: Vec<Name>,
    /// Else a list doesn't open here, and won't while this stays the same.
    persons: Result<Vec<Name>, Opening>,
}

/// What decides whether the lists of a policy open here: while it is the same, one that didn't
/// open doesn't now either.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    heads: Vec<Name>,
    /// How many lists and key packets of it are held.
    held: usize,
    /// The versions of its owner's trust context and of this person's.
    contexts: [Option<u64>; 2],
}

/// A payload read whole and verified, and the full Names of its pieces held then: the
/// pieces are content-addressed, so the same Names held are the same verified octets; a
/// forget or a new copy changes them.
struct Whole {
    pieces: Vec<Name>,
    octets: Bytes,
}

/// Payloads kept read whole; when full, one of them goes.
const WHOLES_MAX: usize = 8;

/// The hold-proof state of one `Access`.
#[derive(Default)]
pub(crate) struct State {
    /// `None`: the policy's clock.
    pub(crate) clock: Option<fn() -> u64>,
    budget: Mutex<Budget>,
    proofs: Mutex<Proofs>,
    agreed: Mutex<HashMap<PolicyId, Agreed>>,
    wholes_held: Mutex<HashMap<(Name, [u8; 32]), Whole>>,
    /// Asks that reached holder evaluation (ah3).
    #[cfg(test)]
    pub(crate) judged: std::sync::atomic::AtomicU64,
    /// Holder evaluations that opened the lists (ah6).
    #[cfg(test)]
    pub(crate) evaluations: std::sync::atomic::AtomicU64,
    /// Payloads read whole and verified (ah6).
    #[cfg(test)]
    pub(crate) wholes: std::sync::atomic::AtomicU64,
    /// Data-head computations made for HP5 (ah7).
    #[cfg(test)]
    pub(crate) head_runs: std::sync::atomic::AtomicU64,
}

/// A held version's payload facts.
struct Facts {
    p: PolicyId,
    prefix: Name,
    size: u64,
    payload: [u8; 32],
}

/// What `P_KEEP` comes to over the in-force heads (P2).
struct Keep {
    k: usize,
    validity_ms: u64,
    disposable: bool,
}

/// The device of a key Name: the Name before its `KEY` component.
fn device_of(key: &Name) -> Name {
    let c = key.components();
    let at = c
        .iter()
        .rposition(|c| c.value.as_ref() == b"KEY")
        .unwrap_or(c.len());
    Name::from_components(c[..at].iter().cloned())
}

/// A device's rank for a payload (HP5): SHA-256(device Name TLV ‖ prefix TLV ‖ digest).
pub(crate) fn rank(device: &Name, prefix: &Name, payload: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(device.encode_to_tlv());
    h.update(prefix.encode_to_tlv());
    h.update(payload);
    h.finalize().into()
}

/// The policy a version names (`O_POLICY`), when it names one.
fn policy_of(env: &Envelope) -> Option<PolicyId> {
    let pv = VersionName::parse(env.policy.clone()?).ok()?;
    Some(PolicyId::of(&pv))
}

/// Chunk `i` of `octets`.
fn chunk(octets: &Bytes, i: u64) -> Bytes {
    let start = (i * CHUNK).min(octets.len() as u64) as usize;
    let end = ((i + 1) * CHUNK).min(octets.len() as u64) as usize;
    octets.slice(start..end)
}

impl State {
    /// Take one ask from the budgets of `face` and the claimed key (HP3); `false` drops it.
    fn take(&self, now: u64, face: u64, key: Option<&Name>) -> bool {
        let mut b = self.budget.lock();
        let minute = now / MINUTE_MS;
        if b.minute != minute {
            b.faces.clear();
            b.keys.clear();
            b.minute = minute;
        }
        let f = b.faces.entry(face).or_default();
        if *f >= FACE_BUDGET {
            return false;
        }
        *f += 1;
        let Some(key) = key else {
            return false;
        };
        let k = b.keys.entry((face, key.clone())).or_default();
        if *k >= KEY_BUDGET {
            return false;
        }
        *k += 1;
        true
    }
}

impl Access {
    /// Use `clock` (ms since the Unix epoch) for ask budgets and proof expiry instead of the
    /// policy's.
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.held.clock = Some(clock);
        self
    }

    /// The proofs held for a payload (tests).
    #[cfg(test)]
    pub(crate) fn proofs_of(&self, prefix: &Name, payload: &[u8; 32]) -> Vec<HoldProof> {
        self.held
            .proofs
            .lock()
            .get(&(prefix.clone(), *payload))
            .map(|l| l.iter().map(|(p, _)| p.clone()).collect())
            .unwrap_or_default()
    }

    pub(crate) fn now(&self) -> u64 {
        match self.held.clock {
            Some(c) => c(),
            None => self.policy.now_ms(),
        }
    }

    /// This device's Name (its signer key Name before `KEY`).
    fn device(&self) -> Name {
        device_of(self.signer.key())
    }

    /// `v`'s payload facts: `None` unless its envelope is held and it is a data-kind version
    /// whose payload is in pieces under a policy.
    fn facts(&self, v: &VersionName) -> Result<Option<Facts>, Refused> {
        let Some(env) = self.envelope_of(v.name())? else {
            return Ok(None);
        };
        let (Some((size, payload)), Some(p)) = (env.blob, policy_of(&env)) else {
            return Ok(None);
        };
        if env.kind < KIND_DATA_MIN {
            return Ok(None);
        }
        Ok(Some(Facts {
            p,
            prefix: v.object_prefix(),
            size,
            payload,
        }))
    }

    /// `v`'s whole payload, every piece verified by digest (ciphertext when sealed).
    async fn whole(&self, v: &VersionName) -> Result<Bytes, Refused> {
        #[cfg(test)]
        self.held
            .wholes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(match self.objects.value(v, None).await? {
            Value::Plain(b) | Value::Sealed { ct: b, .. } => b,
        })
    }

    /// [`whole`](Self::whole) of `v` (with facts `f`), read again only when the full Names
    /// of its pieces held changed since it was last read and verified (a forget, a copy
    /// inserted); `None` when it is not held whole.
    async fn held_whole(&self, v: &VersionName, f: &Facts) -> Option<Bytes> {
        let base = ndn_object::pieces_base(&f.prefix, &f.payload);
        let store = self.objects.store();
        let pieces = store.held(&base);
        let key = (f.prefix.clone(), f.payload);
        if let Some(w) = self.held.wholes_held.lock().get(&key)
            && w.pieces == pieces
        {
            return Some(w.octets.clone());
        }
        let octets = self.whole(v).await.ok()?;
        if octets.len() as u64 != f.size {
            return None;
        }
        // Kept only when no piece changed while it was read.
        if store.held(&base) == pieces {
            let mut all = self.held.wholes_held.lock();
            if all.len() >= WHOLES_MAX
                && !all.contains_key(&key)
                && let Some(k) = all.keys().next().cloned()
            {
                all.remove(&k);
            }
            all.insert(
                key,
                Whole {
                    pieces,
                    octets: octets.clone(),
                },
            );
        }
        Some(octets)
    }

    /// HP1: the holder persons of `p`: `O`, the members, and the readers L5 agrees on (none
    /// when this device cannot open the list: fail closed).
    async fn holders(&self, p: &PolicyId) -> Result<BTreeSet<Name>, Refused> {
        let mut out = BTreeSet::new();
        out.insert(p.owner.clone());
        out.extend(self.policy.members(p).await?.writers);
        out.extend(self.agreed(p).await?);
        Ok(out)
    }

    /// The readers L5 agrees on for `p` (those a removal names not left out,
    /// `Policy::removed`), memoised per the in-force heads' Names: reused
    /// while the heads are the same and every list they name still authenticates as its
    /// owner's (U3, judged now), else the lists are opened again. Empty when a list does not
    /// open here (fail closed; [`Access::readers`] says why), which is asked again only once
    /// something came that may open it ([`Access::opening`]).
    pub async fn agreed(&self, p: &PolicyId) -> Result<Vec<Name>, Refused> {
        let heads = self.heads(p).await?;
        let names: Vec<Name> = heads.iter().map(|(h, _)| h.name().clone()).collect();
        let memo = self
            .held
            .agreed
            .lock()
            .get(p)
            .filter(|a| a.heads == names)
            .map(|a| a.persons.clone());
        match memo {
            Some(Ok(persons)) if self.lists_authentic(&heads).await => return Ok(persons),
            Some(Err(before)) if before == self.opening_at(p, &names) => return Ok(Vec::new()),
            _ => {}
        }
        let before = self.opening_at(p, &names);
        #[cfg(test)]
        self.held
            .evaluations
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let r = match self.readers(p).await {
            Ok(r) => r,
            Err(e) => {
                // What is not held, and what isn't for this person: not a keeper of keys that
                // doesn't answer just now.
                if e.reason.next() != NextStep::RetryLater || is(&e, NextStep::RetryLater, 67) {
                    let shut = Agreed {
                        heads: names,
                        persons: Err(before),
                    };
                    self.held.agreed.lock().insert(p.clone(), shut);
                }
                return Ok(Vec::new());
            }
        };
        let persons: Vec<Name> = r.agreed.into_iter().map(|r| r.person).collect();
        // Kept only when the heads did not move while the lists were read.
        let now: Vec<Name> = self
            .policy
            .policy_heads(p)
            .await?
            .iter()
            .map(|h| h.name().clone())
            .collect();
        if now == names {
            self.held.agreed.lock().insert(
                p.clone(),
                Agreed {
                    heads: names,
                    persons: Ok(persons.clone()),
                },
            );
        }
        Ok(persons)
    }

    /// What decides now whether `p`'s lists open here.
    pub async fn opening(&self, p: &PolicyId) -> Result<Opening, Refused> {
        let heads = self.policy.policy_heads(p).await?;
        let names: Vec<Name> = heads.iter().map(|h| h.name().clone()).collect();
        Ok(self.opening_at(p, &names))
    }

    fn opening_at(&self, p: &PolicyId, heads: &[Name]) -> Opening {
        let lid = lid_of(p);
        let store = self.objects.store();
        let of = [key_list_prefix(&p.owner, &lid), list_prefix(&p.owner, &lid)];
        let version = |x: &Name| self.keys.held(x).map(|c| c.version());
        Opening {
            heads: heads.to_vec(),
            held: of.iter().map(|prefix| store.held(prefix).len()).sum(),
            contexts: [version(&p.owner), version(self.person())],
        }
    }

    /// Whether every list the heads name authenticates now as its owner's (U3).
    async fn lists_authentic(&self, heads: &[(VersionName, ndn_policy::PolicyBody)]) -> bool {
        for acl in Access::acls(heads).into_iter().flatten() {
            let Ok(v) = VersionName::parse(acl) else {
                return false;
            };
            if self.policy.authenticated_owner(&v).await != Verdict::Valid {
                return false;
            }
        }
        true
    }

    /// `P_KEEP` over `p`'s in-force heads (P2; absent: k 1, 600 s, not disposable).
    async fn keep(&self, p: &PolicyId) -> Result<Keep, Refused> {
        let heads = self.heads(p).await?;
        let mut out = Keep {
            k: 1,
            validity_ms: 600_000,
            disposable: !heads.is_empty(),
        };
        let mut first = true;
        for (_, b) in &heads {
            let (k, s, d) = b
                .keep
                .as_ref()
                .map_or((1, 600, false), |k| (k.k, k.validity_s, k.disposable));
            let s = u64::from(s) * 1000;
            if first {
                out.k = usize::from(k);
                out.validity_ms = s;
                first = false;
            } else {
                out.k = out.k.max(usize::from(k));
                out.validity_ms = out.validity_ms.min(s);
            }
            out.disposable &= d;
        }
        Ok(out)
    }

    /// HP2 and HP4: ask `holder` over `net` whether it holds `v`'s payload whole, and accept
    /// its answer as a proof.
    pub async fn prove(
        &self,
        net: &Net,
        v: &VersionName,
        holder: &Name,
    ) -> Result<HoldProof, Refused> {
        let (ask, pending) = self.ask(v, holder).await?;
        let answer = net.express(ask).await?;
        self.accept(pending, &answer).await
    }

    /// HP2: the signed ask for `v`'s payload to `holder` (MustBeFresh, lifetime 4 s) and what
    /// its answer must be.
    pub async fn ask(&self, v: &VersionName, holder: &Name) -> Result<(Bytes, Pending), Refused> {
        let Some(f) = self.facts(v)? else {
            return Err(match self.envelope_of(v.name())? {
                None => refusal::not_held(std::slice::from_ref(v.name())),
                Some(_) => refusal::forget_not_allowed(format_args!(
                    "{} is not a data version with its payload in pieces; only such payloads \
                     are proved and forgotten",
                    v.name()
                )),
            });
        };
        match self.policy.judge(v).await {
            Verdict::Valid => {}
            Verdict::Refused(e) => return Err(e),
            Verdict::Unproven { want, .. } => return Err(refusal::not_held(&want)),
        }
        let octets = self.whole(v).await?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| refusal::local(format_args!("the system random source failed ({e})")))?;
        let expected = held_answer(&nonce, f.size, |i| Ok(chunk(&octets, i)))?;
        let a = AskName {
            holder: holder.clone(),
            version: v.clone(),
            nonce,
        };
        let wire = self
            .signer
            .sign_interest(
                InterestBuilder::new(a.name())
                    .must_be_fresh()
                    .lifetime(ASK_LIFETIME),
            )
            .await?;
        let i = Interest::decode(wire.clone())
            .map_err(|e| refusal::local(format_args!("a signed ask did not decode ({e})")))?;
        Ok((
            wire,
            Pending {
                name: (*i.name).clone(),
                holder: holder.clone(),
                p: f.p,
                prefix: f.prefix,
                payload: f.payload,
                expected,
                asked_ms: self.now(),
            },
        ))
    }

    /// HP4: accept `answer` to `pending` as a proof: its Name is the ask's, it is signed by
    /// the asked device, whose person is a holder now, and its `HELD` is this device's own
    /// computation; the proof lasts `T`, the smallest `P_KEEP` validity over the heads.
    /// Anything else is `FixRequest` 66; an answer later than `T` after the ask is
    /// `RetryLater` 64.
    pub async fn accept(&self, pending: Pending, answer: &Bytes) -> Result<HoldProof, Refused> {
        let data = Data::decode(answer.clone())
            .map_err(|_| refusal::malformed("a hold-proof answer is not a Data"))?;
        if *data.name != pending.name {
            return Err(refusal::malformed(format_args!(
                "the answer {} is not for the ask {}",
                data.name, pending.name
            )));
        }
        let s = self.policy.authenticate_packet(answer).await?;
        if s.device != pending.holder {
            return Err(refusal::malformed(format_args!(
                "the answer is signed by {}, not by the asked holder {}",
                s.device, pending.holder
            )));
        }
        if !self.holders(&pending.p).await?.contains(&s.person) {
            return Err(refusal::malformed(format_args!(
                "the answer's signer {} is not a holder of the payload",
                s.person
            )));
        }
        let held = decode_held(data.content().map_or(&[][..], |c| &c[..]))?;
        if held != pending.expected {
            return Err(refusal::malformed(
                "the answer's HELD is not this device's own computation; the holder does not \
                 hold the payload whole",
            ));
        }
        let keep = self.keep(&pending.p).await?;
        let now = self.now();
        if now > pending.asked_ms.saturating_add(keep.validity_ms) {
            return Err(refusal::few_proofs(
                "the answer came after its proof would have lapsed; ask again",
            ));
        }
        let proof = HoldProof {
            prefix: pending.prefix,
            payload: pending.payload,
            holder: s.device,
            person: s.person,
            until_ms: now.saturating_add(keep.validity_ms),
        };
        let mut all = self.held.proofs.lock();
        let list = all
            .entry((proof.prefix.clone(), proof.payload))
            .or_default();
        list.retain(|(p, _)| p.holder != proof.holder && p.until_ms >= now);
        if list.len() >= PROOFS_MAX
            && let Some(at) = (0..list.len()).min_by_key(|&i| list[i].0.until_ms)
        {
            list.swap_remove(at);
        }
        list.push((proof.clone(), answer.clone()));
        Ok(proof)
    }

    /// HP3: answer a hold-proof ask (a signed Interest) received on `face`. `Ok(None)` (send
    /// nothing) when over a budget, when the ask is not for this device, when the asker is
    /// not an authenticated holder, or when this device does not hold the payload whole. What it
    /// proves is durable first: the asker may forget its own copy on it.
    pub async fn answer(&self, ask: &Bytes, face: u64) -> Result<Option<Bytes>, Refused> {
        let now = self.now();
        let i = Interest::decode(ask.clone()).ok();
        let claimed = i
            .as_ref()
            .and_then(|i| i.sig_info())
            .and_then(|s| s.key_locator_name());
        if !self.held.take(now, face, claimed.as_deref()) {
            return Ok(None);
        }
        let Some(i) = i else { return Ok(None) };
        let Ok(a) = AskName::parse(&i.name) else {
            return Ok(None);
        };
        if a.holder != self.device() {
            return Ok(None);
        }
        let Ok(s) = self.policy.authenticate_packet(ask).await else {
            return Ok(None);
        };
        let Some(f) = self.facts(&a.version)? else {
            return Ok(None);
        };
        #[cfg(test)]
        self.held
            .judged
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if !self.holders(&f.p).await?.contains(&s.person) {
            return Ok(None);
        }
        let Some(octets) = self.held_whole(&a.version, &f).await else {
            return Ok(None);
        };
        self.objects.store().barrier().await?;
        let held = held_answer(&a.nonce, f.size, |i| Ok(chunk(&octets, i)))?;
        let data =
            DataBuilder::new((*i.name).clone(), &encode_held(&held)).freshness(Duration::ZERO);
        Ok(Some(self.signer.sign(data).await?))
    }

    /// HP5's first conditions for `v`: retention `Heads`; `v` a data version with its
    /// payload in pieces; no held version of the same object with the same payload an H1
    /// head. Else `FixRequest` 69. `heads` keeps each policy's H1 heads computed (one
    /// computation per policy for a whole sweep).
    async fn allowed(
        &self,
        v: &VersionName,
        heads: &mut HashMap<PolicyId, BTreeSet<Name>>,
    ) -> Result<Facts, Refused> {
        if self.objects.store().retention() != KeepPolicy::Heads {
            return Err(refusal::forget_not_allowed(
                "retention is not KeepPolicy::Heads; set it to forget by proofs",
            ));
        }
        let Some(f) = self.facts(v)? else {
            return Err(refusal::forget_not_allowed(format_args!(
                "{} is not a held data version with its payload in pieces; envelopes, inline \
                 values and pol, acl, key and cap versions are never forgotten",
                v.name()
            )));
        };
        for full in self.objects.store().held(&f.prefix) {
            let c = full.components();
            if c.len() != f.prefix.len() + 2 {
                continue;
            }
            let Ok(w) = VersionName::parse(Name::from_components(c[..c.len() - 1].iter().cloned()))
            else {
                continue;
            };
            let Some(env) = self.envelope_of(w.name())? else {
                continue;
            };
            if env.blob.map(|(_, d)| d) != Some(f.payload) {
                continue;
            }
            let Some(pw) = policy_of(&env) else {
                return Err(refusal::forget_not_allowed(format_args!(
                    "{} carries the payload and names no policy",
                    w.name()
                )));
            };
            if env.kind < KIND_DATA_MIN {
                return Err(refusal::forget_not_allowed(format_args!(
                    "{} carries the payload and is not a data version",
                    w.name()
                )));
            }
            if !heads.contains_key(&pw) {
                #[cfg(test)]
                self.held
                    .head_runs
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let hs = self
                    .data_heads(&pw)
                    .await?
                    .into_iter()
                    .map(|(h, _)| h.name().clone())
                    .collect();
                heads.insert(pw.clone(), hs);
            }
            if heads[&pw].contains(w.name()) {
                return Err(refusal::forget_not_allowed(format_args!(
                    "{} is a head and carries this payload; a head's payload is never forgotten",
                    w.name()
                )));
            }
        }
        Ok(f)
    }

    /// HP5: forget `v`'s payload (its pieces; the envelope stays and is served), when every
    /// in-force head of its policy is disposable, or when unexpired proofs, re-checked now,
    /// show `k` other persons all ranked below this device holding it (the rank rule).
    pub async fn forget(&self, v: &VersionName) -> Result<(), Refused> {
        let f = self.allowed(v, &mut HashMap::new()).await?;
        self.held
            .wholes_held
            .lock()
            .remove(&(f.prefix.clone(), f.payload));
        let keep = self.keep(&f.p).await?;
        let store = self.objects.store();
        if keep.disposable {
            return store.forget_value_held_by(v.name(), &[]);
        }
        let key = (f.prefix.clone(), f.payload);
        let now = self.now();
        let proofs = self
            .held
            .proofs
            .lock()
            .get(&key)
            .cloned()
            .unwrap_or_default();
        let holders = self.holders(&f.p).await?;
        let mut good = Vec::new();
        let mut dropped = Vec::new();
        for (proof, wire) in proofs {
            let passes = proof.until_ms >= now
                && holders.contains(&proof.person)
                && match self.policy.authenticate_packet(&wire).await {
                    Ok(s) => s.device == proof.holder && s.person == proof.person,
                    Err(e) if is(&e, NextStep::FixLocal, 1) => return Err(e),
                    Err(_) => false,
                };
            if passes {
                good.push(proof);
            } else {
                dropped.push(proof);
            }
        }
        if !dropped.is_empty()
            && let Some(list) = self.held.proofs.lock().get_mut(&key)
        {
            list.retain(|(p, _)| !dropped.contains(p));
        }
        let own = rank(&self.device(), &f.prefix, &f.payload);
        let me = self.person();
        let mut persons: BTreeMap<&Name, [u8; 32]> = BTreeMap::new();
        for p in good.iter().filter(|p| p.person != *me) {
            let r = rank(&p.holder, &f.prefix, &f.payload);
            persons
                .entry(&p.person)
                .and_modify(|x| *x = (*x).min(r))
                .or_insert(r);
        }
        let below: BTreeSet<&Name> = persons
            .into_iter()
            .filter(|(_, r)| *r < own)
            .map(|(p, _)| p)
            .collect();
        if below.len() < keep.k {
            return Err(refusal::few_proofs(format_args!(
                "{} of {} lower-ranked holder persons proved holding {}'s payload",
                below.len(),
                keep.k,
                v.name()
            )));
        }
        let proved: Vec<Name> = good
            .iter()
            .filter(|p| below.contains(&p.person))
            .map(|p| p.holder.clone())
            .collect();
        store.forget_value_held_by(v.name(), &proved)
    }

    /// The held data versions of `p` whose payload HP5's first conditions allow forgetting
    /// (for the retention sweep).
    pub async fn forgettable(&self, p: &PolicyId) -> Result<Vec<VersionName>, Refused> {
        let mut out = Vec::new();
        let mut heads = HashMap::new();
        for v in self.policy.held_data(p).await? {
            match self.allowed(&v, &mut heads).await {
                Ok(_) => out.push(v),
                Err(e) if is(&e, NextStep::FixRequest, 69) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}
