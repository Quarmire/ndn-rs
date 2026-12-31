//! Revocation sources (§4.4, K1–K6): a key's revocation for one writer's records, kept apart
//! per source; every revoking source must pass a version (step 6).

use std::collections::HashMap;
use std::sync::Arc;

use ndn_object::Objects;
use ndn_packet::Name;
use ndn_refusal::Refused;
use ndn_security::{Keyring, RecordBound, SignedTrustContext, SuspectMarks};
use parking_lot::Mutex;

use crate::cut::cuts_of;
use crate::trust::Signer;
use crate::wire::Cut;

/// What a source says of a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Revocation {
    NotRevoked,
    /// Revoked: a data version passes only in `exact` (full names) or through a cut naming
    /// its stream; no `pol`, `acl`, `key` or `cap` version passes (D3.9).
    Revoked {
        cuts: Vec<Cut>,
        exact: Vec<Name>,
    },
}

/// One source of key revocations.
pub trait RevocationSource: Send + Sync {
    /// The revocation of the key that verified a version of `w`, by key Name and digest,
    /// from records about `w` only (K1).
    fn revocation(&self, signer: &Signer, w: &Name) -> Result<Revocation, Refused>;
    /// Moves whenever the answer for that key may change (P7-5).
    fn generation(&self, key_digest: &[u8; 32]) -> u64;
    /// Per revoked key of `w`: its exact Names under `/<w>/32=pol/` (D3.9's manifest).
    fn manifest(&self, w: &Name) -> Result<Manifest, Refused>;
    /// Moves whenever `manifest`'s answer may change (D3.9's hold, A5).
    fn manifest_generation(&self) -> u64;
}

/// D3.9's manifest of `w`: per revoked key (by digest), its exact listed Names.
pub type Manifest = Vec<([u8; 32], Vec<Name>)>;

/// The context governing `w`, if it revokes the key of `signer`: by its Name, whatever public key
/// is certified under it. A revoked key's CA may go on, and a cut can name the wrong key.
fn context_revokes(
    keyring: &Keyring,
    signer: &Signer,
    w: &Name,
) -> Option<Arc<SignedTrustContext>> {
    let ctx = keyring.held_for(w)?;
    ctx.revocations().contains(&signer.key).then_some(ctx)
}

/// K2: stage 1c's suspect marks. A marked key is revoked with cuts built from its records'
/// held envelopes, unless the context governing `w` already revokes it (then that
/// context's `exact` alone decides).
pub struct MarkRevocations {
    marks: Arc<SuspectMarks>,
    keyring: Arc<Keyring>,
    objects: Arc<Objects>,
    /// Per key digest, its cuts as last built.
    built: Mutex<HashMap<[u8; 32], Built>>,
}

/// A marked key's revocation, and what it was built from: the marks' epoch, the keyring's
/// generation and the store's admission sequence.
type Built = ([u64; 3], Revocation);

impl MarkRevocations {
    pub fn new(marks: Arc<SuspectMarks>, keyring: Arc<Keyring>, objects: Arc<Objects>) -> Self {
        MarkRevocations {
            marks,
            keyring,
            objects,
            built: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for MarkRevocations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MarkRevocations").finish_non_exhaustive()
    }
}

impl RevocationSource for MarkRevocations {
    fn revocation(&self, signer: &Signer, w: &Name) -> Result<Revocation, Refused> {
        if self.marks.suspected(&signer.key).is_none()
            || context_revokes(&self.keyring, signer, w).is_some()
        {
            return Ok(Revocation::NotRevoked);
        }
        let from = [
            self.marks.epoch(),
            self.keyring.generation(),
            self.objects.admitted_since(u64::MAX).1,
        ];
        if let Some((at, r)) = self.built.lock().get(&signer.key_digest)
            && *at == from
        {
            return Ok(r.clone());
        }
        let cands = self
            .marks
            .cut_candidates(&signer.key, RecordBound::default())?;
        let (cuts, exact) = cuts_of(&self.objects, &cands, &signer.key_digest);
        let r = Revocation::Revoked { cuts, exact };
        self.built
            .lock()
            .insert(signer.key_digest, (from, r.clone()));
        Ok(r)
    }

    fn generation(&self, _key_digest: &[u8; 32]) -> u64 {
        // Whether a key is revoked depends only on the marks and the keyring. Its cuts read
        // held envelopes, but only of the stream a judged version lies on (C2), and every
        // envelope indexed into that stream moves the verdict's stream generation already.
        self.marks.epoch() + self.keyring.generation()
    }

    fn manifest(&self, _w: &Name) -> Result<Manifest, Refused> {
        Ok(Vec::new())
    }

    fn manifest_generation(&self) -> u64 {
        0
    }
}

/// K4: the trust context governing `w`, through the validator's keyring: a revoked key's
/// cut `exact` list (the log-keyed ranges and tips are not read, B12), for the public key the
/// cut names, if it names one.
pub struct ContextRevocations {
    keyring: Arc<Keyring>,
}

impl ContextRevocations {
    pub fn new(keyring: Arc<Keyring>) -> Self {
        ContextRevocations { keyring }
    }
}

impl std::fmt::Debug for ContextRevocations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextRevocations").finish_non_exhaustive()
    }
}

impl RevocationSource for ContextRevocations {
    fn revocation(&self, signer: &Signer, w: &Name) -> Result<Revocation, Refused> {
        Ok(match context_revokes(&self.keyring, signer, w) {
            None => Revocation::NotRevoked,
            Some(ctx) => Revocation::Revoked {
                cuts: Vec::new(),
                exact: ctx
                    .revocation_cut(&signer.key)
                    .filter(|c| c.key_digest().is_none_or(|d| *d == signer.key_digest))
                    .map(|c| c.exact().to_vec())
                    .unwrap_or_default(),
            },
        })
    }

    fn generation(&self, _key_digest: &[u8; 32]) -> u64 {
        self.keyring.generation()
    }

    fn manifest(&self, w: &Name) -> Result<Manifest, Refused> {
        let Some(ctx) = self.keyring.held_for(w) else {
            return Ok(Vec::new());
        };
        let pol = w
            .clone()
            .append_component(ndn_packet::NameComponent::keyword(
                bytes::Bytes::from_static(b"pol"),
            ));
        Ok(ctx
            .revocations()
            .iter()
            .filter_map(|k| {
                let cut = ctx.revocation_cut(k)?;
                let names: Vec<Name> = cut
                    .exact()
                    .iter()
                    .filter(|n| n.has_prefix(&pol))
                    .cloned()
                    .collect();
                Some((cut.key_digest().copied().unwrap_or([0; 32]), names))
            })
            .filter(|(_, n)| !n.is_empty())
            .collect())
    }

    fn manifest_generation(&self) -> u64 {
        self.keyring.generation()
    }
}
