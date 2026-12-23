//! Step 2 of §4.1: the authentic signer (`Trust`), over the validator's durable path.

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{KIND_DATA_MIN, envelope};
use ndn_packet::{Data, Interest, Name, SignatureType};
use ndn_refusal::Refused;
use ndn_security::{
    Candidate, Ed25519Verifier, InterestValidationOutcome, KeyRole, RecordBound, TrustError,
    ValidationResult, Validator, VerifyOutcome,
};
use ndn_signer::BoxFuture;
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
    /// Fetch these (at most 4, on the version's KeyLocator chain or its writer's context).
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
    /// The authentic signer of any packet that is not a version (hold proofs, HP1): a Data
    /// through the validator's durable path (no `OBJECT` reading, no `O_WSEQ`), or a signed
    /// Interest signed by an Ed25519 key whose chain walks, through certificates held, to
    /// an anchor of its person's held context (that context certifies the key), whose
    /// certificate is valid now and which that context does not revoke. No schema walk on
    /// the Interest's own Name: an Interest is signed under another device's name.
    fn authenticate_packet<'a>(&'a self, wire: &'a Bytes) -> BoxFuture<'a, TrustVerdict>;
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
    /// Whether the key's authority record cap was reached.
    fn record_full(&self, key: &Name) -> bool;
    /// Whether this device is one of `owner`'s root devices: its own key Name has
    /// `KeyRole::ROOT_DEVICE` in the trust context held for `owner` (the root report and
    /// the bodies kept for `ratify`, A2/A4). Read from that signed context, never from
    /// whether the key is an anchor or from a certificate cache.
    fn root_device(&self, owner: &Name) -> bool;
    /// Whether this device marked the key with this digest: a durable suspect mark lists
    /// the digest (D3.9's flow marks every key first).
    fn marked(&self, key_digest: &[u8; 32]) -> bool;
    /// The self-certifying person namespace (`/user/<0xA1: …>`) `name` lies in, when no
    /// held context covers it: it is adopted only by name, from its genesis.
    fn unheld_namespace(&self, name: &Name) -> Option<Name>;
}

/// [`Trust`] over [`Validator::authenticate_durable`], with no fetcher: a missing
/// certificate is `Unproven`. It records `pol`, `acl`, `key` and `cap` versions as stage
/// 1c authority records (`Validator::record_verified`) when they pass.
pub struct ValidatorTrust {
    validator: Arc<Validator>,
    /// This device's own key Name (the key its `Objects` signs with).
    own: Name,
    clock: fn() -> u64,
}

impl ValidatorTrust {
    /// `own` is this device's key Name, the key its `Objects` signs with.
    pub fn new(validator: Arc<Validator>, own: Name, clock: fn() -> u64) -> Self {
        ValidatorTrust {
            validator,
            own,
            clock,
        }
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
        let (r, missing) = self.validator.authenticate_durable(&data).await;
        let safe = match r {
            ValidationResult::Valid(safe) => safe,
            ValidationResult::Pending => {
                return TrustVerdict::Unproven(
                    missing.map(|m| vec![(*m).clone()]).unwrap_or_default(),
                );
            }
            ValidationResult::Invalid(e) => return TrustVerdict::Refused(map(&name, &e)),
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
        match self
            .validator
            .validate_interest_cached_as(&i, &device_of(&key))
            .await
        {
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
/// (no held context certifies the key, a namespace not adopted, a certificate not held,
/// the schema) is `AskOwner` 33/34 and waits as lagging; everything else is permanent.
pub(crate) fn map(name: &Name, e: &TrustError) -> Refused {
    match e {
        TrustError::InvalidSignature
        | TrustError::InvalidKey
        | TrustError::UntrustedSelfSigned { .. }
        | TrustError::ChainCycle { .. }
        | TrustError::ChainTooDeep { .. }
        | TrustError::NoTrustAnchors { .. } => refusal::bad_signature(name, e),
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
        | TrustError::PersonalNamespaceNotHeld { .. }
        | TrustError::ExpectedContextRefused { .. } => refusal::foreign_key(name, e),
        TrustError::KeyStore(_)
        | TrustError::KeyStoreRefused(_)
        | TrustError::NoSigningIdentity { .. } => {
            refusal::local(format_args!("{name}: step 2 failed locally ({e})"))
        }
    }
}

impl Trust for ValidatorTrust {
    fn authenticate<'a>(&'a self, wire: &'a Bytes) -> BoxFuture<'a, TrustVerdict> {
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
            let (r, missing) = self.validator.authenticate_durable(&data).await;
            let safe = match r {
                ValidationResult::Valid(safe) => safe,
                ValidationResult::Pending => {
                    return TrustVerdict::Unproven(
                        missing.map(|m| vec![(*m).clone()]).unwrap_or_default(),
                    );
                }
                ValidationResult::Invalid(e) => return TrustVerdict::Refused(map(&name, &e)),
            };
            let (Some(key), Some(digest)) = (safe.signer().cloned(), safe.signer_key_digest())
            else {
                return TrustVerdict::Refused(refusal::wrong_signer(
                    &name,
                    "no key signs it (a digest or a local trust)",
                ));
            };
            if digest != env.signer {
                return TrustVerdict::Refused(refusal::wrong_signer(
                    &name,
                    "the signer digest in O_WSEQ is not the verifying key's",
                ));
            }
            let keyring = self.validator.keyring();
            let person = match keyring.held_for(&key) {
                Some(ctx) => ctx.namespace().clone(),
                None => {
                    return TrustVerdict::Refused(refusal::foreign_key(
                        &name,
                        "no held context certifies the key",
                    ));
                }
            };
            if env.kind < KIND_DATA_MIN {
                // Stage 1c's authority record; a store failure keeps it for this run only.
                if let Err(e) = self.validator.record_verified(&safe) {
                    tracing::warn!(name = %name, why = %e.why, "authority record not written");
                }
            }
            TrustVerdict::Ok(Signer {
                device: device_of(&key),
                key,
                key_digest: digest,
                person,
            })
        })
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

    fn generation(&self, key_digest: &[u8; 32]) -> u64 {
        self.validator.generation(key_digest)
    }

    fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    fn recheck_at(&self, key_digest: &[u8; 32]) -> Option<u64> {
        // Certificate validity is in ns, the policy clock in ms: an edge rounds up, so a
        // re-judge at it sees the certificate's state past the edge.
        let ms = |ns: u64| ns.div_ceil(1_000_000);
        let c = self.validator.cert_cache().get_by_key_digest(key_digest)?;
        let now = self.now_ms();
        if now < ms(c.valid_from) {
            Some(ms(c.valid_from))
        } else if c.valid_until != u64::MAX && now < ms(c.valid_until) {
            Some(ms(c.valid_until))
        } else {
            None
        }
    }

    fn recorded(&self, key: &Name, bound: RecordBound) -> Result<(Vec<Candidate>, u64), Refused> {
        let marks = self.validator.suspect_marks().ok_or_else(|| {
            refusal::local("no suspect marks are attached to the validator, so no record exists")
        })?;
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

    fn marked(&self, key_digest: &[u8; 32]) -> bool {
        self.validator
            .suspect_marks()
            .is_some_and(|m| m.suspected_digest(key_digest).is_some())
    }

    fn unheld_namespace(&self, name: &Name) -> Option<Name> {
        self.validator.keyring().unheld_personal_namespace(name)
    }
}
