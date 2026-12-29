//! Step 2 of §4.1: the authentic signer (`Trust`), over the validator's durable path.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{KIND_DATA_MIN, envelope};
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Data, Interest, Name, NameComponent, SignatureType};
use ndn_refusal::Refused;
use ndn_security::cert_name::key_name_of;
use ndn_security::{
    Candidate, Certificate, Ed25519Verifier, InterestValidationOutcome, KeyRole, RecordBound,
    SignedTrustContext, TrustError, ValidationResult, Validator, VerifyOutcome,
};
use ndn_signer::BoxFuture;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::refusal;

/// The key that verified a version, as step 2 found it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signer {
    /// The key Name (`<device>/KEY/<id>`).
    pub key: Name,
    /// SHA-256 of the raw Ed25519 key: the digest `O_WSEQ`, cuts and records name. Step 2
    /// verified the copy's signature under exactly this key (`Objects::admit_authenticated`
    /// relies on it).
    pub key_digest: [u8; 32],
    /// The device: the key Name before `KEY`.
    pub device: Name,
    /// The person: the namespace of the trust context that certifies the key.
    pub person: Name,
}

/// What step 2 came to.
#[derive(Clone, Debug)]
pub enum TrustVerdict {
    Ok(Signer),
    Refused(Refused),
    /// Refused (`AskOwner` 38) for its key's certificate alone, which another certificate of
    /// the key may mend: the last one ended, or its issuer is revoked. `ended`: the signer,
    /// checked as for `Ok`, and the last NotAfter (ms), when the end is all that refuses it
    /// (signature, chain, schema and issuers hold).
    Renewable {
        why: Refused,
        ended: Option<(Signer, u64)>,
    },
    /// Nothing authentic decided it: fetch these (the certificate its KeyLocator names).
    Unproven(Vec<Name>),
}

/// The authentic-signer check and what the policy layer reads of the trust state.
pub trait Trust: Send + Sync {
    /// Step 2 for one copy: signature under an anchored walk, the key certified by the
    /// context governing the writer, the schema, and the `O_WSEQ` signer digest. No
    /// revocation, no marks. `Ok(s)` only when the copy's signature verified under the
    /// key whose SHA-256 is `s.key_digest`: the policy hands that to
    /// `Objects::admit_authenticated`, which then does not verify it again.
    fn authenticate<'a>(&'a self, data: &'a Bytes) -> BoxFuture<'a, TrustVerdict>;
    /// [`authenticate`](Self::authenticate) again of a copy whose signature this device verified
    /// under the key of digest `key`, by its implicit digest: that one check may be left out,
    /// and no other.
    fn authenticate_again<'a>(
        &'a self,
        data: &'a Bytes,
        key: &'a [u8; 32],
    ) -> BoxFuture<'a, TrustVerdict> {
        let _ = key;
        self.authenticate(data)
    }
    /// The authentic signer of any packet that is not a version (hold proofs, HP1): a Data
    /// through the validator's durable path (no `OBJECT` reading, no `O_WSEQ`), or a signed
    /// Interest signed by an Ed25519 key whose chain walks, through certificates held, to
    /// an anchor of its person's held context (that context certifies the key), whose
    /// certificate is valid now and which that context does not revoke. No schema walk on
    /// the Interest's own Name: an Interest is signed under another device's name.
    fn authenticate_packet<'a>(&'a self, wire: &'a Bytes) -> BoxFuture<'a, TrustVerdict>;
    /// Whether a certificate held for the key Name `key`, vouched for or not, shows that `wire`
    /// isn't signed by the key of digest `key_digest`: none of them certifies that one, or the
    /// signature isn't its.
    fn contradicted(&self, wire: &Bytes, key: &Name, key_digest: &[u8; 32]) -> bool;
    /// Moves whenever step 2 may change for that key (its chain, its context; schema and
    /// anchor changes move all).
    fn generation(&self, key_digest: &[u8; 32]) -> u64;
    /// The clock (ms since the Unix epoch).
    fn now_ms(&self) -> u64;
    /// The next time the clock alone may change step 2 for this key (a future NotBefore, or
    /// a NotAfter not yet passed).
    fn recheck_at(&self, key_digest: &[u8; 32]) -> Option<u64>;
    /// Stage 1c's first-verified records of `key` under `bound` (data and authority), and
    /// the bound in ms they were cut at.
    fn recorded(&self, key: &Name, bound: RecordBound) -> Result<(Vec<Candidate>, u64), Refused>;
    /// As `recorded`, of the one public key with this digest: another under the same key Name
    /// doesn't refuse it.
    fn recorded_of(
        &self,
        key: &Name,
        key_digest: &[u8; 32],
        bound: RecordBound,
    ) -> Result<Vec<Candidate>, Refused>;
    /// Whether the key's authority record cap was reached.
    fn record_full(&self, key: &Name) -> bool;
    /// Whether this device is one of `owner`'s root devices: its own key Name has
    /// `KeyRole::ROOT_DEVICE` in the trust context held for `owner` (the root report, A2).
    /// Read from that signed context, never from whether the key is an anchor or from a
    /// certificate cache.
    fn root_device(&self, owner: &Name) -> bool;
    /// Whether the trust context held for `owner` lets this device's key sign `owner`'s `pol`
    /// versions: an admin or member device of theirs, which may have to restate what a lost
    /// one signed (A4).
    fn signs_rules(&self, owner: &Name) -> bool;
    /// Whether this device marked the key with this digest: a durable suspect mark lists
    /// the digest (D3.9's flow marks every key first).
    fn marked(&self, key_digest: &[u8; 32]) -> bool;
    /// Whether the trust context held for the signer's person revokes the key.
    fn revokes(&self, signer: &Signer) -> bool;
    /// The self-certifying person namespace (`/user/<0xA1: …>`) `name` lies in, when no
    /// held context covers it: it is adopted only by name, from its genesis.
    fn unheld_namespace(&self, name: &Name) -> Option<Name>;
    /// The version of the trust context held for `person`.
    fn context_version(&self, person: &Name) -> Option<u64>;
    /// Whether the context held for the signer's person lets the key sign that person's data
    /// versions (`/<person>/32=obj/…`): an admin or member device, never a guest or a node.
    fn may_announce(&self, signer: &Signer) -> bool;
    /// Whether the certificates vouched for of the key, and of its issuers up to an anchor of
    /// its person's context, are valid now and none of them revoked: until when (the first ms
    /// at which one has ended). Without an issuer's certificate that can't be told, and
    /// refuses as soon as the context revokes anything. The key's own revocation and role are
    /// not looked at.
    fn certified_until(&self, signer: &Signer) -> Result<u64, Refused>;
}

/// [`Trust`] over [`Validator::authenticate_durable`], with no fetcher: a missing
/// certificate is `Unproven`. It records `pol`, `acl`, `key` and `cap` versions as stage
/// 1c authority records (`Validator::record_verified`) when they pass, and data versions
/// among the data records if asked to ([`recording_data`](Self::recording_data)).
pub struct ValidatorTrust {
    validator: Arc<Validator>,
    /// This device's own key Name (the key its `Objects` signs with).
    own: Name,
    clock: fn() -> u64,
    records_data: bool,
    /// The key Name behind each digest step 2 passed: a marked key's certificate is never
    /// vouched for, so the cache does not find it by digest.
    keys: Mutex<HashMap<[u8; 32], Name>>,
}

impl ValidatorTrust {
    /// `own` is this device's key Name, the key its `Objects` signs with.
    pub fn new(validator: Arc<Validator>, own: Name, clock: fn() -> u64) -> Self {
        ValidatorTrust {
            validator,
            own,
            clock,
            records_data: false,
            keys: Mutex::default(),
        }
    }

    /// Record the data versions of watched persons too when they pass
    /// (`Validator::record_data`): what a lost key signed before the loss is told from what it
    /// signed afterwards, and [`Policy::torn`](crate::Policy::torn) finds it.
    pub fn recording_data(mut self) -> Self {
        self.records_data = true;
        self
    }

    /// The signer of a Data that is not a version: the durable path only.
    async fn packet_data(&self, wire: &Bytes) -> TrustVerdict {
        let Ok(data) = Data::decode(wire.clone()) else {
            return TrustVerdict::Refused(refusal::malformed("a Data that does not decode"));
        };
        let name = (*data.name).clone();
        if data.sig_info().map(|s| s.sig_type) != Some(SignatureType::SignatureEd25519) {
            return TrustVerdict::Refused(refusal::wrong_signer(
                &name,
                "it is not signed by an Ed25519 key",
            ));
        }
        let a = self.validator.authenticate_durable(&data).await;
        let safe = match (a.result, a.decided) {
            (ValidationResult::Valid(safe), _) => safe,
            (ValidationResult::Invalid(e), true) => {
                return TrustVerdict::Refused(map(&name, &e));
            }
            (ValidationResult::Pending, _) | (ValidationResult::Invalid(_), false) => {
                return unproven(&data, a.missing);
            }
        };
        let (Some(key), Some(digest)) = (safe.signer().cloned(), safe.signer_key_digest()) else {
            return TrustVerdict::Refused(refusal::wrong_signer(
                &name,
                "no key signs it (a digest or a local trust)",
            ));
        };
        match self.validator.keyring().held_for(&key) {
            Some(ctx) => TrustVerdict::Ok(Signer {
                device: device_of(&key),
                person: ctx.namespace().clone(),
                key,
                key_digest: digest,
            }),
            None => TrustVerdict::Refused(refusal::foreign_key(
                &name,
                "no held context certifies the key",
            )),
        }
    }

    /// The signer of a signed Interest: Ed25519 under the KeyLocator's key K, whose chain
    /// walks, through certificates held (never fetched), to an anchor of the held context
    /// governing K's device under that context's schema and certification rules (so the
    /// context certifies K, not merely a Name under its namespace, and an unverified
    /// certificate anyone may have served counts only once that walk vouches for it), valid
    /// now, and neither K nor its certificate revoked by that context.
    async fn packet_interest(&self, wire: &Bytes) -> TrustVerdict {
        let Ok(i) = Interest::decode(wire.clone()) else {
            return TrustVerdict::Refused(refusal::malformed("an Interest that does not decode"));
        };
        let name = (*i.name).clone();
        let Some(si) = i.sig_info() else {
            return TrustVerdict::Refused(refusal::bad_signature(&name, "it is not signed"));
        };
        if si.sig_type != SignatureType::SignatureEd25519 {
            return TrustVerdict::Refused(refusal::wrong_signer(
                &name,
                "it is not signed by an Ed25519 key",
            ));
        }
        let Some(key) = si.key_locator_name() else {
            return TrustVerdict::Refused(refusal::wrong_signer(
                &name,
                "its KeyLocator names no key",
            ));
        };
        let key = (*key).clone();
        let Some(ctx) = self.validator.keyring().held_for(&key) else {
            return TrustVerdict::Refused(refusal::foreign_key(
                &name,
                "no held context certifies the key",
            ));
        };
        if ctx.is_revoked(&key) {
            return TrustVerdict::Refused(refusal::revoked(&name));
        }
        let (Some(region), Some(sig)) = (i.signed_region(), i.sig_value()) else {
            return TrustVerdict::Refused(refusal::bad_signature(&name, "it is not signed"));
        };
        // A schema gives a device what lies below its name, and may leave out the bare name.
        let below =
            device_of(&key).append_component(NameComponent::keyword(Bytes::from_static(b"ask")));
        match self.validator.validate_interest_cached_as(&i, &below).await {
            (InterestValidationOutcome::Valid, _) => {}
            (InterestValidationOutcome::Pending, missing) => {
                return TrustVerdict::Unproven(vec![missing.map_or(key, |m| (*m).clone())]);
            }
            (InterestValidationOutcome::Invalid(e), _) => {
                return TrustVerdict::Refused(map(&name, &e));
            }
        }
        // The walk verified the signature under a certificate of K it vouched for; one
        // public key verifies it, so the first held certificate of K that does is that one.
        let now = self.now_ms().saturating_mul(1_000_000);
        let Some(cert) = self.validator.cert_cache().all(&key).into_iter().find(|c| {
            Ed25519Verifier.verify_sync(&region, sig, &c.public_key) == VerifyOutcome::Valid
        }) else {
            return TrustVerdict::Refused(refusal::bad_signature(
                &name,
                "the signature does not verify under the key's certificate",
            ));
        };
        if ctx.is_revoked(&cert.name) {
            return TrustVerdict::Refused(refusal::revoked(&name));
        }
        if !cert.is_valid_at(now) {
            return TrustVerdict::Refused(refusal::bad_signature(
                &name,
                "the key's certificate is not valid now",
            ));
        }
        TrustVerdict::Ok(Signer {
            device: device_of(&key),
            person: ctx.namespace().clone(),
            key,
            key_digest: Sha256::digest(&cert.public_key).into(),
        })
    }
}

impl std::fmt::Debug for ValidatorTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatorTrust").finish_non_exhaustive()
    }
}

/// The most certificates a chain has, the key's own included.
const CHAIN_HOPS: usize = 8;

/// What kept the chains above a key from showing that it may act.
#[derive(Default)]
struct Broken {
    missing: Option<Name>,
    ended: Option<Name>,
    revoked: Option<Name>,
}

/// The first whole ms at which a certificate valid until `until` (ns) no longer is.
fn end_of(until: u64) -> u64 {
    if until == u64::MAX {
        return u64::MAX;
    }
    until / 1_000_000 + 1
}

impl ValidatorTrust {
    /// When the longest lasting chain that begins with one of `certs`, of one key, ends.
    fn chain_ends(
        &self,
        ctx: &SignedTrustContext,
        mut certs: Vec<Certificate>,
        hops: usize,
        broken: &mut Broken,
    ) -> Option<u64> {
        let now = self.now_ms().saturating_mul(1_000_000);
        certs.sort_by_key(|c| std::cmp::Reverse(c.valid_until));
        let mut best = None;
        for c in certs {
            let end = end_of(c.valid_until);
            if best.is_some_and(|b| b >= end) {
                break;
            }
            if !c.is_valid_at(now) {
                broken.ended.get_or_insert_with(|| (*c.name).clone());
                continue;
            }
            let issuer = c.issuer.as_deref();
            if let Some(r) = [Some(&*c.name), issuer]
                .into_iter()
                .flatten()
                .find(|n| ctx.is_revoked(n))
            {
                broken.revoked.get_or_insert_with(|| r.clone());
                continue;
            }
            let above = match issuer {
                Some(i) if ctx.is_anchor(i) => Some(u64::MAX),
                Some(i) if hops > 1 && key_name_of(i) != c.key_name() => {
                    let of = self.validator.cert_cache().vouched(i);
                    if of.is_empty() {
                        None
                    } else {
                        match self.chain_ends(ctx, of, hops - 1, broken) {
                            None => continue,
                            until => until,
                        }
                    }
                }
                _ => None,
            };
            let above = match above {
                Some(until) => until,
                // Nothing to find while nothing is revoked.
                None if ctx.revocations().is_empty() => u64::MAX,
                None => {
                    let what = issuer.unwrap_or(&c.name);
                    broken.missing.get_or_insert_with(|| what.clone());
                    continue;
                }
            };
            best = best.max(Some(end.min(above)));
        }
        best
    }
}

impl ValidatorTrust {
    /// Whether the context held for `key` is `person`'s and lets it sign their versions under
    /// `keyword`.
    fn may_write(&self, person: &Name, keyword: &'static [u8], key: &Name) -> bool {
        let Some(ctx) = self.validator.keyring().held_for(key) else {
            return false;
        };
        if ctx.namespace() != person {
            return false;
        }
        // The schema judges the shape, not the ids.
        let version = person
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(keyword)))
            .append_component(NameComponent::generic(Bytes::from_static(&[0; 16])))
            .append_component(NameComponent::new(VERSION_DIGEST, vec![0; 32].into()));
        let cert = self.validator.cert_cache().get_vouched(key);
        ctx.authorizes_hop(&version, key, cert.as_ref().map(|c| &*c.name))
    }
}

fn no_marks() -> Refused {
    refusal::local("no suspect marks are attached to the validator, so no record exists")
}

/// `data` waits for the certificate its KeyLocator names, whatever its walk missed: who asks
/// for that one finds the issuers. A KeyLocator that is a digest names nothing to ask for.
fn unproven(data: &Data, missing: Option<Arc<Name>>) -> TrustVerdict {
    let named = data
        .sig_info()
        .and_then(|s| s.key_locator_name())
        .or(missing);
    match named {
        Some(n) => TrustVerdict::Unproven(vec![(*n).clone()]),
        None => TrustVerdict::Refused(refusal::wrong_signer(
            &data.name,
            "its KeyLocator names no key",
        )),
    }
}

/// The key Name before its `KEY` component.
pub(crate) fn device_of(key: &Name) -> Name {
    let c = key.components();
    let at = c
        .iter()
        .rposition(|c| c.value.as_ref() == b"KEY")
        .unwrap_or(c.len());
    Name::from_components(c[..at].iter().cloned())
}

/// Step 2's refusal for `e`. Only what a context this device does not yet hold may change
/// (no held context certifies the key, a namespace not adopted or without anchors, a
/// certificate not held, the schema) is `AskOwner` 33/34 and waits as lagging; everything
/// else is permanent.
pub(crate) fn map(name: &Name, e: &TrustError) -> Refused {
    match e {
        TrustError::InvalidSignature
        | TrustError::InvalidKey
        | TrustError::NotACertificate { .. }
        | TrustError::UntrustedSelfSigned { .. }
        | TrustError::ChainCycle { .. }
        | TrustError::ChainTooDeep { .. } => refusal::bad_signature(name, e),
        TrustError::UnsupportedSignatureType { .. } | TrustError::NotPublicKeySignature { .. } => {
            refusal::wrong_signer(name, format_args!("it is not Ed25519-signed ({e})"))
        }
        TrustError::NotASigningKey => refusal::wrong_signer(name, e),
        TrustError::SchemaMismatch | TrustError::CertNotAuthorized { .. } => {
            refusal::schema_refused(name, e)
        }
        TrustError::Revoked { .. } | TrustError::Lapsed { .. } | TrustError::Suspected { .. } => {
            refusal::refused(
                ndn_refusal::NextStep::AskOwner,
                38,
                format!("{name}: {e}; ask the owner whether it was theirs"),
            )
        }
        TrustError::CertNotFound { .. }
        | TrustError::NoTrustAnchors { .. }
        | TrustError::PersonalNamespaceNotHeld { .. }
        | TrustError::ExpectedContextRefused { .. } => refusal::foreign_key(name, e),
        TrustError::KeyStore(_)
        | TrustError::KeyStoreRefused(_)
        | TrustError::NoSigningIdentity { .. } => {
            refusal::local(format_args!("{name}: step 2 failed locally ({e})"))
        }
    }
}

impl ValidatorTrust {
    fn step2<'a>(
        &'a self,
        wire: &'a Bytes,
        known: Option<&'a [u8; 32]>,
    ) -> BoxFuture<'a, TrustVerdict> {
        Box::pin(async move {
            let env = match envelope(wire) {
                Ok(e) => e,
                Err(e) => return TrustVerdict::Refused(e),
            };
            let name = env.name.name().clone();
            let Ok(data) = Data::decode(wire.clone()) else {
                return TrustVerdict::Refused(refusal::bad_signature(&name, "not a Data"));
            };
            if data.sig_info().map(|s| s.sig_type) != Some(SignatureType::SignatureEd25519) {
                return TrustVerdict::Refused(refusal::wrong_signer(
                    &name,
                    "it is not signed by an Ed25519 key",
                ));
            }
            let a = match known {
                Some(key) => {
                    let again = self.validator.authenticate_durable_again(&data, *key);
                    again.await
                }
                None => self.validator.authenticate_durable(&data).await,
            };
            // The signer, checked against the version and the contexts held.
            let checked = |signer: Option<(Name, [u8; 32])>| {
                let Some((key, key_digest)) = signer else {
                    return Err(refusal::wrong_signer(
                        &name,
                        "no key signs it (a digest or a local trust)",
                    ));
                };
                if key_digest != env.signer {
                    return Err(refusal::wrong_signer(
                        &name,
                        "the signer digest in O_WSEQ is not the verifying key's",
                    ));
                }
                let Some(ctx) = self.validator.keyring().held_for(&key) else {
                    return Err(refusal::foreign_key(
                        &name,
                        "no held context certifies the key",
                    ));
                };
                Ok(Signer {
                    device: device_of(&key),
                    person: ctx.namespace().clone(),
                    key,
                    key_digest,
                })
            };
            let safe = match (a.result, a.decided) {
                (ValidationResult::Valid(safe), _) => safe,
                (ValidationResult::Invalid(e), true) => {
                    let why = map(&name, &e);
                    let ended = match e {
                        // Ended, not one that is not valid yet: the clock mends that.
                        TrustError::Lapsed { not_after, now, .. } if not_after <= now => {
                            match checked(a.signer) {
                                Ok(s) => Some((s, not_after)),
                                Err(e) => return TrustVerdict::Refused(e),
                            }
                        }
                        // An issuer: the signer's own revocation is not judged here.
                        TrustError::Revoked { .. } => None,
                        _ => return TrustVerdict::Refused(why),
                    };
                    return TrustVerdict::Renewable { why, ended };
                }
                // No certificate held decides it, whatever it caused.
                (ValidationResult::Pending, _) | (ValidationResult::Invalid(_), false) => {
                    return unproven(&data, a.missing);
                }
            };
            let signer = match checked(safe.signer().cloned().zip(safe.signer_key_digest())) {
                Ok(s) => s,
                Err(e) => return TrustVerdict::Refused(e),
            };
            if env.kind < KIND_DATA_MIN {
                // Stage 1c's authority record; a store failure keeps it for this run only.
                if let Err(e) = self.validator.record_verified(&safe) {
                    tracing::warn!(name = %name, why = %e.why, "authority record not written");
                }
            } else if self.records_data {
                self.validator.record_data(&safe);
            }
            self.keys
                .lock()
                .insert(signer.key_digest, signer.key.clone());
            TrustVerdict::Ok(signer)
        })
    }
}

impl Trust for ValidatorTrust {
    fn authenticate<'a>(&'a self, wire: &'a Bytes) -> BoxFuture<'a, TrustVerdict> {
        self.step2(wire, None)
    }

    fn authenticate_again<'a>(
        &'a self,
        wire: &'a Bytes,
        key: &'a [u8; 32],
    ) -> BoxFuture<'a, TrustVerdict> {
        self.step2(wire, Some(key))
    }

    fn authenticate_packet<'a>(&'a self, wire: &'a Bytes) -> BoxFuture<'a, TrustVerdict> {
        Box::pin(async move {
            match wire.first() {
                Some(&0x06) => self.packet_data(wire).await,
                Some(&0x05) => self.packet_interest(wire).await,
                _ => TrustVerdict::Refused(refusal::malformed(
                    "a packet to authenticate is neither a Data nor an Interest",
                )),
            }
        })
    }

    fn contradicted(&self, wire: &Bytes, key: &Name, key_digest: &[u8; 32]) -> bool {
        let certs = self.validator.cert_cache().all(key);
        if certs.is_empty() {
            return false;
        }
        let Ok(data) = Data::decode(wire.clone()) else {
            return true;
        };
        let (region, sig) = (data.signed_region(), data.sig_value());
        !certs.iter().any(|c| {
            <[u8; 32]>::from(Sha256::digest(&c.public_key)) == *key_digest
                && Ed25519Verifier.verify_sync(region, sig, &c.public_key) == VerifyOutcome::Valid
        })
    }

    fn generation(&self, key_digest: &[u8; 32]) -> u64 {
        self.validator.generation(key_digest)
    }

    fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    fn recheck_at(&self, key_digest: &[u8; 32]) -> Option<u64> {
        // Certificate validity is in ns and holds at NotAfter itself, the policy clock in ms:
        // each edge is the first whole ms past it, so a re-judge there sees the new state.
        let now = self.now_ms();
        let edge = |from: u64, until: u64| {
            let (from, end) = (from.div_ceil(1_000_000), until / 1_000_000 + 1);
            if now < from {
                Some(from)
            } else {
                (until != u64::MAX && now < end).then_some(end)
            }
        };
        let cache = self.validator.cert_cache();
        if let Some(c) = cache.get_by_key_digest(key_digest) {
            return edge(c.valid_from, c.valid_until);
        }
        let key = self.keys.lock().get(key_digest).cloned()?;
        (cache.all(&key).iter())
            .filter(|c| <[u8; 32]>::from(Sha256::digest(&c.public_key)) == *key_digest)
            .filter_map(|c| edge(c.valid_from, c.valid_until))
            .min()
    }

    fn recorded_of(
        &self,
        key: &Name,
        key_digest: &[u8; 32],
        bound: RecordBound,
    ) -> Result<Vec<Candidate>, Refused> {
        let marks = self.validator.suspect_marks().ok_or_else(no_marks)?;
        marks.cut_candidates_of(key, key_digest, bound)
    }

    fn recorded(&self, key: &Name, bound: RecordBound) -> Result<(Vec<Candidate>, u64), Refused> {
        let marks = self.validator.suspect_marks().ok_or_else(no_marks)?;
        let ms = bound
            .held_before_ms
            .or_else(|| marks.suspected(key))
            .unwrap_or(0);
        Ok((marks.cut_candidates(key, bound)?, ms))
    }

    fn record_full(&self, key: &Name) -> bool {
        self.validator
            .suspect_marks()
            .is_some_and(|m| m.authority_full(key))
    }

    fn root_device(&self, owner: &Name) -> bool {
        self.validator
            .keyring()
            .held_for(owner)
            .is_some_and(|ctx| ctx.has_key_role(&self.own, KeyRole::ROOT_DEVICE))
    }

    fn signs_rules(&self, owner: &Name) -> bool {
        self.may_write(owner, b"pol", &self.own)
    }

    fn marked(&self, key_digest: &[u8; 32]) -> bool {
        self.validator
            .suspect_marks()
            .is_some_and(|m| m.suspected_digest(key_digest).is_some())
    }

    fn revokes(&self, signer: &Signer) -> bool {
        let held = self.validator.keyring().held_for(&signer.person);
        held.is_some_and(|c| c.is_revoked(&signer.key))
    }

    fn unheld_namespace(&self, name: &Name) -> Option<Name> {
        self.validator.keyring().unheld_personal_namespace(name)
    }

    fn context_version(&self, person: &Name) -> Option<u64> {
        self.validator
            .keyring()
            .held_for(person)
            .map(|c| c.version())
    }

    fn may_announce(&self, signer: &Signer) -> bool {
        self.may_write(&signer.person, b"obj", &signer.key)
    }

    fn certified_until(&self, signer: &Signer) -> Result<u64, Refused> {
        let key = &signer.key;
        let Some(ctx) = self.validator.keyring().held_for(key) else {
            return Err(refusal::foreign_key(key, "no held context certifies it"));
        };
        if ctx.is_anchor(key) {
            return Ok(u64::MAX);
        }
        // Of this very public key: another may be certified under the same key Name.
        let mut own = self.validator.cert_cache().vouched(key);
        own.retain(|c| <[u8; 32]>::from(Sha256::digest(&c.public_key)) == signer.key_digest);
        let mut broken = Broken::default();
        if own.is_empty() {
            broken.missing = Some(key.clone());
        }
        if let Some(until) = self.chain_ends(&ctx, own, CHAIN_HOPS, &mut broken) {
            return Ok(until);
        }
        Err(match (broken.missing, broken.ended, broken.revoked) {
            (Some(n), _, _) => refusal::chain_unproven(key, &n),
            (_, Some(n), _) => refusal::certificate_ended(key, &n),
            (_, _, n) => refusal::issuer_revoked(key, n.as_ref().unwrap_or(key)),
        })
    }
}
