//! Revocation cuts and suspicion (spec §9).
//!
//! A key lost to a thief is revoked by the owner of its namespace, and the
//! revocation carries a *cut*: the entries of the key that still count. This
//! node can vouch for one, because it keeps, for every entry it verified, a
//! `verified/` marker with the digest of the public key that verified it and
//! the time it first saw it ([`crate::store::Marker`]).
//!
//! [`propose`] reads that and nothing else: it walks the entries held of the
//! key's device in every space the node holds ([`Log::each_held`]), takes the
//! ones whose packet names the key as its signer, and keeps those that are
//! applied (or held closed), first seen strictly before
//! [`CutBound::held_before`] and at or below [`CutBound::upto`] of their
//! space. The cut names `(<D>/32=log/<S>, seq)` runs and a manifest of the
//! implicit digest of every kept packet; the digest of the key that verified
//! them comes from the markers, never from verifying again. Everything the
//! bound leaves out, and every entry that verified but cannot be read, is
//! listed by its full name, for the owner to re-admit one by one.
//!
//! With [`CutBound::tips`] the cut names one tip per space instead
//! (`RevocationCut::add_tip`: the log's prefix, the seq and the signed-region digest of the
//! entry, which is the marker's `signed_digest`) and no runs and no manifest. The tip of a
//! space is the highest kept entry whose whole chain below it (`PREV`/`PREV_SEQ` through the
//! markers, as [`crate::log`] walks a removal cut's ancestry) this node holds and keeps; a kept
//! entry off the chain of the tip is listed like the ones the bound leaves out. The digest is
//! of the signed region, so a relay's high-S copy of an ECDSA entry, another packet by its
//! whole encoding, is the entry the tip names and is kept with it; a manifest of implicit
//! digests does not cover it. The validator accepts the key's packets below a tip by name; the
//! log binds the bytes by the chain of the tip (spec §9.5).
//!
//! The log names `<D>/32=log/<S>/seq=<n>` are under `<D>/32=log`, which is all
//! `ndn-cert` asks of a cut's names (`check_cut_names`): `ndn-fwd revoke` and
//! the cut file need no change.
//!
//! Suspicion is the node's mark on a key it fears is in a thief's hands
//! ([`Suspicion::mark`]): no new entry of it is taken, what is held stays. It
//! is one map for the device, shared by every space's log; the mark ends with
//! [`Suspicion::lift`], or once a revocation of the key is held
//! ([`Suspicion::lift_revoked`]), after which the cut decides.
//!
//! The cut functions are free and take the node's logs (the node locks one
//! per space and passes the guards) and its judge; they hold no state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_packet::Data;
use ndn_security::cert_name::key_name_of;
use ndn_security::{RevocationCut, cut_manifest, public_key_digest};
use ndn_sync::DataStore;
use parking_lot::Mutex;

use crate::error::{HeapError, Timestamp};
use crate::log::{Log, Standing};
use crate::store::{Kind, Marker};
use crate::trust::Judge;
use crate::wire::{device_of, implicit_digest, log_name, log_prefix};

/// What bounds the revocation cut a node vouches for (`propose`): its own
/// observation, never anything the revoked key signed. At least one is given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CutBound {
    /// Keep only entries this node first verified strictly before this time,
    /// by its own clock: when the device was lost (by default, when its key
    /// was marked suspected).
    pub held_before: Option<Timestamp>,
    /// Keep, per space, only entries at or below this seq. When given, a
    /// space it does not name keeps nothing. The key is by space
    /// (`<owner>/32=data/<name>`), not by log prefix: a key is one device's,
    /// so the space names the log `<D>/32=log/<S>`, and a space is what the
    /// owner knows.
    pub upto: BTreeMap<Name, u64>,
    /// Name one tip per space (`<D>/32=log/<S>`, seq, signed-region digest) instead of the
    /// seqs and a manifest of every entry kept: the tip is the highest kept entry whose whole
    /// chain (`PREV`/`PREV_SEQ`) below it this node holds and keeps. A relay's high-S copy of
    /// an ECDSA entry has the signed-region digest of the entry and is kept with it; the kept
    /// entries off the chain of the tip are listed like any the bound leaves out. Default
    /// false: the manifest form.
    pub tips: bool,
}

/// A revocation cut a node vouches for (`propose`).
#[derive(Clone, Debug)]
pub struct CutProposal {
    /// The cut, with the digest of the public key that verified its entries
    /// and the full name of its manifest's root. In the tips form
    /// ([`CutBound::tips`]) it names the tips ([`RevocationCut::tips`]: one per space, the
    /// space's log prefix, seq and signed-region digest) and no runs and no manifest; the tips
    /// are read from the cut itself, so the proposal carries no second copy of them.
    pub cut: RevocationCut,
    /// The manifest's packets, root first: self-certifying Data listing the
    /// implicit digest of every entry the cut's ranges accept, to be
    /// published beside the trust context. Empty when the cut keeps nothing,
    /// and in the tips form.
    pub manifest: Vec<Bytes>,
    /// The entries of the key held here that the bound leaves out, and the
    /// ones that verified but cannot be read, each by its full name ending in
    /// its implicit digest (sorted): the owner may re-admit them one by one.
    pub left_out: Vec<Name>,
}

/// What the node's trust contexts say of a key's cut: the namespace its
/// manifest is made under, and the public keys the node holds certificates of
/// for the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CutAuthority {
    /// The namespace of the context that governs the key.
    pub(crate) namespace: Name,
    /// The digests of the public keys the node holds a certificate or an
    /// anchor of for the key: what a cut that keeps nothing binds to, when
    /// there is exactly one.
    pub(crate) certified: BTreeSet<[u8; 32]>,
}

fn bad(why: String) -> HeapError {
    HeapError::BadRequest { why }
}

/// The key `name` names (a certificate name of it, or the key's own), if it
/// is a key `<device>/KEY/<id>`.
pub(crate) fn key_of(name: &Name) -> Result<Name, HeapError> {
    let key = key_name_of(name);
    if device_of(&key).is_none() {
        return Err(bad(format!(
            "{name} is no key name: a key is named <id>/KEY/<k> (or by one of its \
             certificates); give the lost device's key"
        )));
    }
    Ok(key)
}

/// The key a held packet names as its signer; `None` for a packet that does
/// not decode or names none.
fn signer_of(wire: &Bytes) -> Option<Name> {
    let data = Data::decode(wire.clone()).ok()?;
    let locator = data.sig_info()?.key_locator_name()?;
    Some(key_name_of(&locator))
}

/// What the node's contexts say of `key`'s cut. Refused when no context held
/// here governs the key: its namespace's trust context must be adopted first.
pub(crate) fn cut_authority(judge: &Judge, key: &Name) -> Result<CutAuthority, HeapError> {
    let key = key_of(key)?;
    let validator = &judge.validator;
    let ctx = validator.keyring().context_for(&key);
    if ctx.namespace().is_empty() {
        return Err(bad(format!(
            "no trust context held here governs the key {key}, so it cannot be revoked in \
             one; adopt its namespace's trust context first"
        )));
    }
    let mut certified: BTreeSet<[u8; 32]> = validator
        .cert_cache()
        .all(&key)
        .iter()
        .map(|c| public_key_digest(&c.public_key))
        .collect();
    certified.extend(
        ctx.anchor_for(&key)
            .map(|a| public_key_digest(&a.public_key)),
    );
    Ok(CutAuthority {
        namespace: ctx.namespace().clone(),
        certified,
    })
}

/// An entry held of the key's device, as a cut sees it.
struct Seen {
    seq: u64,
    /// What was kept when it was verified.
    marker: Option<Marker>,
    /// Whether the key may have signed it (a packet that names no signer, or is not held, may
    /// be the key's).
    mine: bool,
    /// Whether it is the key's work the cut keeps: applied or held closed, readable, first seen
    /// before and at or below the bound.
    kept: bool,
    /// The implicit digest of the packet held at its name, when the marker verified it.
    implicit: Option<[u8; 32]>,
    /// Whether a cut may keep it or must list it ([`Standing::Live`] or
    /// [`Standing::Unreadable`]).
    eligible: bool,
}

/// The tip of a log: its highest kept entry whose chain below is whole and kept, and the seqs
/// of that chain (the tip included). `None` when no entry kept is one.
fn tip_of(seen: &[Seen]) -> Option<(u64, BTreeSet<u64>)> {
    // Seen ascending by seq. An entry is on a sound chain when it links to the first entry
    // (zero digest, seq 0) or to a sound entry held as the bytes it names, and when it is not the
    // key's work that the cut leaves out. What it links to: `PREV_SEQ`, or none for the first.
    let mut sound: BTreeMap<u64, ([u8; 32], Option<u64>)> = BTreeMap::new();
    for s in seen {
        let Some(m) = s.marker else {
            continue;
        };
        let first = m.prev == [0; 32] && m.prev_seq == 0;
        let linked = first
            || sound
                .get(&m.prev_seq)
                .is_some_and(|(digest, _)| *digest == m.prev);
        if linked && (s.kept || !s.mine) {
            sound.insert(s.seq, (m.signed_digest, (!first).then_some(m.prev_seq)));
        }
    }
    let tip = seen
        .iter()
        .rev()
        .find(|s| s.kept && sound.contains_key(&s.seq))?
        .seq;
    let mut chain = BTreeSet::new();
    let mut at = Some(tip);
    while let Some(seq) = at {
        chain.insert(seq);
        at = sound.get(&seq).and_then(|(_, prev)| *prev);
    }
    Some((tip, chain))
}

/// The cut this node can vouch for if `key` (a key name `<id>/KEY/<k>`, or one
/// of its certificate names) is revoked now, over every space in `logs`,
/// bounded by `bound` (see the module docs).
///
/// Refused ([`HeapError::BadRequest`]) when neither bound is given (say when
/// the device was lost: `suspicion` says when its key was marked suspected),
/// when the entries it would keep were verified under two different public
/// keys, and when no public key of the key can be named.
pub(crate) fn propose(
    logs: &[&Log],
    suspicion: &Suspicion,
    authority: &CutAuthority,
    key: &Name,
    bound: &CutBound,
) -> Result<CutProposal, HeapError> {
    let key = key_of(key)?;
    if bound.held_before.is_none() && bound.upto.is_empty() {
        let since = suspicion.since(&key);
        return Err(bad(format!(
            "a revocation cut keeps what this node held of the key {key} before it was lost, \
             so say when that was: give held_before (the time the device was lost{}) or upto \
             (the last seq to keep per space); every entry first verified here later, or \
             above upto, is left out and listed, for the owner to re-admit one by one",
            match since {
                Some(t) => format!("; its key is marked suspected here since {}", t.0),
                None => String::new(),
            }
        )));
    }
    let device = device_of(&key).expect("key_of checked the key name");
    let mut entries: Vec<(Name, u64, [u8; 32])> = Vec::new();
    let mut tips: Vec<(Name, u64, [u8; 32])> = Vec::new();
    let mut left_out = Vec::new();
    let mut public: BTreeSet<[u8; 32]> = BTreeSet::new();
    for log in logs {
        let space = &log.space;
        let prefix = log_prefix(&device, space);
        let mut seen = Vec::new();
        log.each_held(&device, |held| {
            let eligible = matches!(held.standing, Standing::Live | Standing::Unreadable);
            let name = log_name(&device, space, held.seq);
            let Some(wire) = held.wire else {
                if eligible {
                    tracing::warn!(%name, "held without the packet its marker verified: left out of the cut");
                }
                seen.push(Seen {
                    seq: held.seq,
                    marker: held.marker,
                    mine: true,
                    kept: false,
                    implicit: None,
                    eligible,
                });
                return;
            };
            // A packet that names no signer may be the key's: it is listed.
            let signer = signer_of(&wire);
            let mine = signer.as_ref().is_none_or(|s| *s == key);
            let in_time = bound
                .held_before
                .is_none_or(|t| held.marker.is_some_and(|m| m.at < t.0));
            let in_seq = bound.upto.is_empty()
                || bound
                    .upto
                    .get(space)
                    .is_some_and(|upto| held.seq <= *upto);
            seen.push(Seen {
                seq: held.seq,
                marker: held.marker,
                mine,
                kept: eligible
                    && mine
                    && held.standing == Standing::Live
                    && held.marker.is_some()
                    && signer.is_some()
                    && in_time
                    && in_seq,
                implicit: Some(implicit_digest(&wire)),
                eligible,
            });
        });
        // What the cut keeps of this space: every entry kept (the runs and the manifest), or the
        // chain of the tip.
        let chain = if bound.tips { tip_of(&seen) } else { None };
        for s in &seen {
            let (Some(implicit), true, true) = (s.implicit, s.eligible, s.mine) else {
                continue;
            };
            let on_chain = match &chain {
                Some((_, chain)) => chain.contains(&s.seq),
                None => !bound.tips,
            };
            match s.marker {
                Some(m) if s.kept && on_chain => {
                    public.insert(m.key_digest);
                    if !bound.tips {
                        entries.push((prefix.clone(), s.seq, implicit));
                    }
                }
                _ => {
                    left_out.push(log_name(&device, space, s.seq).append_implicit_digest(implicit))
                }
            }
        }
        if let Some((tip, _)) = chain
            && let Some(m) = seen.iter().find(|s| s.seq == tip).and_then(|s| s.marker)
        {
            tips.push((prefix, tip, m.signed_digest));
        }
    }
    if public.len() > 1 {
        return Err(bad(format!(
            "the entries this node would keep of the key {key} were verified under two \
             different public keys certified under the key's name, so a cut cannot say which \
             one wrote the honest work; revoke the key without a cut, and have the CA's \
             operator find which certificate is genuine"
        )));
    }
    let key_digest = *public
        .first()
        .or_else(|| {
            let certified = &authority.certified;
            certified.first().filter(|_| certified.len() == 1)
        })
        .ok_or_else(|| {
            bad(format!(
                "no entry of {key} that this node would keep names the public key that \
                 verified it, and the certificates held of the key do not name exactly \
                 one public key; revoke the key without a cut"
            ))
        })?;
    let mut cut = RevocationCut::new(key.clone());
    for (prefix, seq, _) in &entries {
        cut.add_seq(prefix, *seq);
    }
    for (prefix, seq, digest) in &tips {
        cut.add_tip(prefix, *seq, *digest);
    }
    cut.set_key_digest(key_digest);
    let manifest = if entries.is_empty() {
        Vec::new()
    } else {
        let built = cut_manifest::build(&authority.namespace, &key, &entries).map_err(|e| {
            HeapError::local(format!("the cut's manifest of {key} is not made: {e}"))
        })?;
        cut.set_manifest(built.root).map_err(|e| {
            HeapError::local(format!("the cut's manifest of {key} is not named: {e}"))
        })?;
        built.packets
    };
    left_out.sort();
    Ok(CutProposal {
        cut,
        manifest,
        left_out,
    })
}

/// [`propose`] under the namespace of the context `judge` holds for the key.
/// The manifest made is handed to the validator, so this node judges its own
/// held entries by the cut once it is adopted, without fetching what it made.
pub(crate) fn revocation_cut(
    logs: &[&Log],
    judge: &Judge,
    suspicion: &Suspicion,
    key: &Name,
    bound: &CutBound,
) -> Result<CutProposal, HeapError> {
    let authority = cut_authority(judge, key)?;
    let proposal = propose(logs, suspicion, &authority, key, bound)?;
    for packet in &proposal.manifest {
        if let Ok(data) = Data::decode(packet.clone()) {
            let _ = judge.validator.cut_manifests().insert(&data);
        }
    }
    Ok(proposal)
}

/// The entries `key` (a key or certificate name) signed that this node holds
/// refused because its revocation does not accept them (withdrawn when the
/// revocation came after them), each by its full name ending in its implicit
/// digest, as the owner re-admits it (`ndn-fwd readmit`), sorted. An entry
/// refused as outside the removal cut of a person who no longer writes is not
/// listed: no re-admission of the key brings it back.
pub(crate) fn refused_by_revocation(logs: &[&Log], key: &Name) -> Vec<Name> {
    let Ok(key) = key_of(key) else {
        return Vec::new();
    };
    let Some(device) = device_of(&key) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for log in logs {
        let space = &log.space;
        log.each_held(&device, |held| {
            if held.standing != Standing::Revoked {
                return;
            }
            let Some(wire) = held.wire else {
                return;
            };
            if signer_of(&wire).is_some_and(|s| s == key) {
                out.push(
                    log_name(&device, space, held.seq)
                        .append_implicit_digest(implicit_digest(&wire)),
                );
            }
        });
    }
    out.sort();
    out
}

/// The most keys of one person this node marks suspected by itself (an equivocation, spec
/// §3.7), the host's own marks and the person's earlier ones counted. A person has a handful of
/// devices, and each mark of a reader's key owes the space an epoch (§9.8), so one who mints
/// keys and forks each of them may not grow the map, or the epochs, without bound: past the
/// allowance the equivocation is told (`Alert::Equivocation`) and nothing more is marked. A
/// revocation of a marked key ends its mark and frees its place; removing the person ends the
/// cause.
pub(crate) const SUSPECTS_PER_PERSON: usize = 16;

/// The keys this node marks suspected (see the module docs): one map for the
/// device, shared by every space's log, and kept at `suspected/<key>` so it
/// survives a restart. Each mark keeps the person it was made for: the
/// allowance counts marks by that person, never by a name prefix of the key.
pub(crate) struct Suspicion {
    marks: Mutex<BTreeMap<Name, Mark>>,
    store: Arc<dyn DataStore>,
    /// Moves after every mark made and every mark lifted: the trust generation counts it
    /// ([`Judge::generation`]), so what was judged by it is judged again.
    epoch: Arc<AtomicU64>,
}

/// One key's mark: since when, and the person whose allowance it counts against.
struct Mark {
    since: Timestamp,
    person: Name,
}

impl Mark {
    /// The stored value: `since` (ms, 8 octets big-endian), then the person's Name TLV.
    fn value(&self) -> Bytes {
        let mut v = self.since.0.to_be_bytes().to_vec();
        v.extend_from_slice(&self.person.encode_to_tlv());
        Bytes::from(v)
    }

    /// A stored value read back. A value whose person does not decode keeps its mark (a mark is
    /// never dropped by a read) and counts against `/`, the allowance of keys of no person.
    fn read(value: &Bytes) -> Mark {
        let since = value
            .get(..8)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u64::from_be_bytes);
        let person = (value.len() > 8)
            .then(|| Name::decode_from_tlv(value.slice(8..)).ok())
            .flatten()
            .unwrap_or_else(Name::root);
        Mark {
            since: Timestamp(since),
            person,
        }
    }
}

impl Suspicion {
    /// The marks the store holds.
    pub(crate) fn open(store: Arc<dyn DataStore>) -> Arc<Suspicion> {
        let marks = Kind::SUSPECTED
            .named(&*store)
            .into_iter()
            .map(|(key, value)| (key, Mark::read(&value)))
            .collect();
        Arc::new(Suspicion {
            marks: Mutex::new(marks),
            store,
            epoch: Arc::new(AtomicU64::new(0)),
        })
    }

    /// The counter that moves whenever a mark is made or lifted.
    pub(crate) fn epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.epoch)
    }

    /// Since when `key` (a key name, or one of its certificate names) is
    /// marked suspected. It is the default bound of the key's cut
    /// ([`CutBound::held_before`]).
    pub(crate) fn since(&self, key: &Name) -> Option<Timestamp> {
        self.marks.lock().get(&key_name_of(key)).map(|m| m.since)
    }

    /// The keys marked suspected here, sorted.
    pub(crate) fn keys(&self) -> Vec<Name> {
        self.marks.lock().keys().cloned().collect()
    }

    /// Mark `key` of `person` suspected since `since`, by this node's clock: from now on
    /// no new entry of it is taken in any space, and the entries held before stay. A key
    /// marked already takes the new `since` and keeps the person it was first marked for.
    /// Refused when `key` names no key, or when the marks kept for `person`, the log's own
    /// and the host's alike, are [`SUSPECTS_PER_PERSON`] already: the host lifts some first.
    pub(crate) fn mark(
        &self,
        key: &Name,
        person: &Name,
        since: Timestamp,
    ) -> Result<(), HeapError> {
        let key = key_of(key)?;
        let mut marks = self.marks.lock();
        let person = match marks.get(&key) {
            Some(was) => was.person.clone(),
            None if Self::full(&marks, person) => {
                return Err(bad(format!(
                    "{person} has {SUSPECTS_PER_PERSON} keys marked suspected here already, as \
                     many as one person may; lift some of them first (`unsuspect`), or revoke \
                     them"
                )));
            }
            None => person.clone(),
        };
        self.insert(&mut marks, key, Mark { since, person });
        Ok(())
    }

    /// [`Self::mark`] for a key the log verified of `person`, unless it is marked already
    /// (the first mark is the one that counts) or `person`'s allowance is spent, as `mark`
    /// counts it. Whether the key is marked now.
    pub(crate) fn mark_new(&self, key: &Name, person: &Name, since: Timestamp) -> bool {
        let mut marks = self.marks.lock();
        if marks.contains_key(key) {
            return true;
        }
        if Self::full(&marks, person) {
            return false;
        }
        let mark = Mark {
            since,
            person: person.clone(),
        };
        self.insert(&mut marks, key.clone(), mark);
        true
    }

    /// Whether the marks kept for `person` are [`SUSPECTS_PER_PERSON`] already.
    fn full(marks: &BTreeMap<Name, Mark>, person: &Name) -> bool {
        marks.values().filter(|m| m.person == *person).count() >= SUSPECTS_PER_PERSON
    }

    fn insert(&self, marks: &mut BTreeMap<Name, Mark>, key: Name, mark: Mark) {
        self.store.insert(Kind::SUSPECTED.of(&key), mark.value());
        marks.insert(key, mark);
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Lift the mark of `key`: new entries of it are taken again. Whether
    /// there was one.
    pub(crate) fn lift(&self, key: &Name) -> bool {
        let Ok(key) = key_of(key) else {
            return false;
        };
        let was = self.marks.lock().remove(&key).is_some();
        if was {
            self.store.remove(&Kind::SUSPECTED.of(&key));
            self.epoch.fetch_add(1, Ordering::SeqCst);
        }
        was
    }

    /// End the mark of every suspected key that `revoked` says a revocation
    /// held here now covers: its cut decides from then on. Returns the keys
    /// lifted, sorted. The node calls it whenever a context is adopted.
    pub(crate) fn lift_revoked(&self, revoked: impl Fn(&Name) -> bool) -> Vec<Name> {
        let lifted: Vec<Name> = self
            .marks
            .lock()
            .keys()
            .filter(|key| revoked(key))
            .cloned()
            .collect();
        for key in &lifted {
            self.lift(key);
        }
        lifted
    }
}

/// Whether the trust context `judge` holds for a key revokes it.
pub(crate) fn revoked_by(judge: &Judge) -> impl Fn(&Name) -> bool + '_ {
    move |key| judge.validator.keyring().context_for(key).is_revoked(key)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "revocation_tests.rs"]
mod tests;
