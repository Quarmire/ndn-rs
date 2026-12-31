//! Expected-context admission: letting a device that holds no trust for a
//! namespace yet receive that namespace's signed trust context.
//!
//! A forwarder validates every Data it forwards. A device adopting a network
//! from a fingerprint-only anchor link fetches `<ns>/32=trust-context/v=<N>`,
//! signed by the network's root `<ns>/KEY/root`. The root is not an anchor the
//! device holds (that is what it is adopting), so the ordinary chain walk can
//! never succeed and the device's own forwarder drops the very Data it asked
//! for.
//!
//! While an adoption runs, the adopter registers a short-lived expectation
//! `{namespace, expected anchor fingerprint, deadline}`. A Data named
//! `<namespace>/32=trust-context/v=<N>` is then decided by the expectation
//! alone: admitted iff its content is a trust context for that namespace, it
//! is signed by an anchor that context lists, the signature verifies under
//! that anchor's key, and that anchor's key fingerprint equals the expected
//! one. Anything else at that name — a forged root, a digest signature, a
//! malformed context — is refused; a copy whose signature does not verify
//! is refused as forged (`InvalidSignature`), so its fetcher asks again
//! (trust-context.md §8.1). Names of any other shape, and every name while
//! no expectation is active, are validated exactly as before.
//!
//! The admitted result is kept with the expectation so the adopter can take
//! it ([`ContextExpectation::finish`]) instead of verifying the same Data a
//! second time. Expectations end when the adopter finishes or drops its guard,
//! or at their deadline, whichever comes first; an expired expectation admits
//! nothing.
//!
//! An **update** of a held context is expected the same way
//! ([`Validator::expect_context_update`]), with the fingerprints of the held
//! version's anchors instead of one from an invite: the update must be signed
//! by a root this node already trusts (continuity), never merely by an anchor
//! it lists itself.
//!
//! Whatever expects a context of one namespace stands beside the others: news
//! of a removal waits neither for somebody who only reads another line of the
//! person nor for another update.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::{Data, Name};
use web_time::Instant;

use crate::cert_cache::Certificate;
use crate::safe_data::TrustPath;
use crate::trust_context::{
    OpenContextError, SignedTrustContext, anchor_fingerprint, context_namespace_of,
};
use crate::{SafeData, TrustError};

use super::{ValidationResult, Validator, now_ns};

/// One active expectation, held by the validator.
pub(super) struct Expectation {
    /// Unique per registration, so a guard withdraws only its own.
    id: u64,
    namespace: Name,
    /// Fingerprints of the anchors whose signature admits a context.
    expected_fingerprints: Vec<[u8; 32]>,
    purpose: Purpose,
    deadline: Instant,
    outcome: ExpectationOutcome,
}

/// Why a context is expected; decides only how a refusal is worded.
#[derive(Clone, Copy)]
enum Purpose {
    /// First contact: the fingerprint comes from an invite/QR.
    Adoption,
    /// An update of a held context: the fingerprints are its anchors'.
    Update { held_version: u64 },
    /// Whatever its anchor is, for who asked to judge.
    Reading,
}

/// How many expectations of one namespace stand at once. Each belongs to work
/// of this node's own that waits for one packet: an adoption, a refresh or a
/// reading holds one while it fetches a version, for half a minute at most, so
/// their number is that of those that run. Beyond it something here begins them
/// without end, and the oldest goes, a reading first, be it the new one: its
/// fetch is then refused as anybody's.
const SIDE_BY_SIDE: usize = 32;

/// Source of [`Expectation::id`].
static NEXT_EXPECTATION_ID: AtomicU64 = AtomicU64::new(0);

/// What happened under an expectation, returned by
/// [`ContextExpectation::finish`].
#[derive(Clone, Debug, Default)]
pub struct ExpectationOutcome {
    /// The last context admitted (should several versions have passed).
    pub admitted: Option<AdmittedContext>,
    /// Why the last refused context Data at the expected name was refused —
    /// so the adopter can say *why* nothing arrived (a forged or foreign
    /// network) instead of reporting a bare timeout.
    pub refused: Option<String>,
}

/// A trust context the validator admitted under an expectation: decoded,
/// signature-verified, and signed by the anchor with the expected fingerprint.
#[derive(Clone, Debug)]
pub struct AdmittedContext {
    pub context: Arc<SignedTrustContext>,
    /// The anchor that signed it (its fingerprint is the expected one).
    pub anchor: Certificate,
    /// The admitted Data wire, to match it against what the adopter received.
    pub wire: Bytes,
}

/// Guard for an active expectation. Dropping it withdraws the expectation;
/// [`finish`](Self::finish) withdraws it and returns what was admitted.
#[must_use = "dropping the guard withdraws the expectation at once"]
pub struct ContextExpectation<'a> {
    validator: &'a Validator,
    namespace: Name,
    /// The registration this guard owns: withdrawing by it never removes a
    /// newer expectation registered for the same namespace (after `finish`,
    /// or after this one's ttl passed).
    id: u64,
}

impl ContextExpectation<'_> {
    /// The namespace this expectation is for.
    pub fn namespace(&self) -> &Name {
        &self.namespace
    }

    /// Withdraw the expectation and return what happened under it.
    pub fn finish(self) -> ExpectationOutcome {
        // Drop runs `withdraw` again, which then finds nothing of its own.
        self.validator.withdraw_expectation(self.id)
    }
}

impl Drop for ContextExpectation<'_> {
    fn drop(&mut self) {
        self.validator.withdraw_expectation(self.id);
    }
}

impl Validator {
    /// Expect the signed trust context of `namespace`, signed by the anchor
    /// whose key fingerprint is `expected_fingerprint`, for at most `ttl`.
    /// Until the returned guard is finished or dropped (or `ttl` passes), a
    /// Data named `<namespace>/32=trust-context/v=<N>` is admitted only if it
    /// meets that expectation and refused otherwise (see the module docs).
    ///
    /// Several of one namespace stand side by side: a Data that one of them
    /// admits comes to whoever asked for its name, so each caller checks what
    /// it fetched by its own rule, as where nothing is validated.
    pub fn expect_context(
        &self,
        namespace: Name,
        expected_fingerprint: [u8; 32],
        ttl: Duration,
    ) -> ContextExpectation<'_> {
        self.register_expectation(
            namespace,
            vec![expected_fingerprint],
            Purpose::Adoption,
            ttl,
        )
    }

    /// Expect an **update** of the held context `held`: while the guard
    /// lives, a Data named `<namespace>/32=trust-context/v=<N>` is admitted
    /// only if it is a self-consistent context of that namespace signed by a
    /// key that is an anchor of `held` (continuity: an update is authorized
    /// by the version it replaces, not by anchors it lists itself), and
    /// refused with a recorded reason otherwise. The version rule (strictly
    /// newer than `held`) is the updater's, which sees the fetched Data.
    ///
    /// Needed where this validator does not hold `held` itself (an app's
    /// embedded engine keeps contexts in its own keyring), and so that a
    /// refused update is reported with its reason rather than as a timeout.
    /// It stands beside others, as [`expect_context`](Self::expect_context).
    pub fn expect_context_update(
        &self,
        held: &SignedTrustContext,
        ttl: Duration,
    ) -> ContextExpectation<'_> {
        let mut fingerprints: Vec<[u8; 32]> = held
            .anchors()
            .iter()
            .map(|r| anchor_fingerprint(r.value()))
            .collect();
        for da in held.delegated_admins() {
            if !held.is_revoked(&da.name) && !held.is_revoked(&da.key_name()) {
                let fp = anchor_fingerprint(da);
                if !fingerprints.contains(&fp) {
                    fingerprints.push(fp);
                }
            }
        }
        self.register_expectation(
            held.namespace().clone(),
            fingerprints,
            Purpose::Update {
                held_version: held.version(),
            },
            ttl,
        )
    }

    /// Expect any trust context of `namespace` that is signed by an anchor it lists itself,
    /// for whoever asked to judge: what a device has whose root key isn't the one known
    /// here. That it is admitted says nothing of whose it is, as with every trust context.
    /// It stands beside others, as [`expect_context`](Self::expect_context).
    pub fn expect_any_context(&self, namespace: Name, ttl: Duration) -> ContextExpectation<'_> {
        self.register_expectation(namespace, Vec::new(), Purpose::Reading, ttl)
    }

    fn register_expectation(
        &self,
        namespace: Name,
        expected_fingerprints: Vec<[u8; 32]>,
        purpose: Purpose,
        ttl: Duration,
    ) -> ContextExpectation<'_> {
        let mut list = self
            .expectations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        list.retain(|e| e.deadline > now);
        let id = NEXT_EXPECTATION_ID.fetch_add(1, Ordering::Relaxed);
        let ours = || list.iter().filter(|e| e.namespace == namespace);
        if ours().count() >= SIDE_BY_SIDE {
            let reading = ours().filter(|e| matches!(e.purpose, Purpose::Reading));
            let oldest = reading.map(|e| e.id).min();
            if oldest.is_none() && matches!(purpose, Purpose::Reading) {
                return ContextExpectation {
                    validator: self,
                    namespace,
                    id,
                };
            }
            let oldest = oldest.or_else(|| ours().map(|e| e.id).min());
            list.retain(|e| Some(e.id) != oldest);
        }
        list.push(Expectation {
            id,
            namespace: namespace.clone(),
            expected_fingerprints,
            purpose,
            deadline: now + ttl,
            outcome: ExpectationOutcome::default(),
        });
        self.expecting.store(true, Ordering::Release);
        ContextExpectation {
            validator: self,
            namespace,
            id,
        }
    }

    fn withdraw_expectation(&self, id: u64) -> ExpectationOutcome {
        let mut list = self
            .expectations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let outcome = list
            .iter()
            .position(|e| e.id == id)
            .map(|i| list.swap_remove(i).outcome)
            .unwrap_or_default();
        self.expecting.store(!list.is_empty(), Ordering::Release);
        outcome
    }

    /// Record `f`'s change to the expectation `id`; `None` when it was
    /// withdrawn meanwhile.
    fn record(&self, id: u64, f: impl FnOnce(&mut ExpectationOutcome)) -> Option<()> {
        let mut list = self
            .expectations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = list.iter_mut().find(|e| e.id == id)?;
        f(&mut entry.outcome);
        Some(())
    }

    /// The expectation-based verdict for `data`, or `None` when no active
    /// expectation covers its name (validate as usual). What one of them
    /// admits is let through, and each is told what it says itself.
    pub(super) async fn admit_expected_context(&self, data: &Data) -> Option<ValidationResult> {
        if !self.expecting.load(Ordering::Acquire) {
            return None;
        }
        let namespace = context_namespace_of(&data.name)?;
        let live: Vec<(u64, Vec<[u8; 32]>, Purpose)> = {
            let mut list = self
                .expectations
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = Instant::now();
            list.retain(|e| e.deadline > now);
            self.expecting.store(!list.is_empty(), Ordering::Release);
            list.iter()
                .filter(|e| e.namespace == namespace)
                .map(|e| (e.id, e.expected_fingerprints.clone(), e.purpose))
                .collect()
        };
        if live.is_empty() {
            return None;
        }
        let refuse = |id: u64, reason: &str| {
            self.record(id, |o| o.refused = Some(reason.to_owned()));
        };
        let refused = |reason: String| {
            Some(ValidationResult::Invalid(
                TrustError::ExpectedContextRefused {
                    namespace: namespace.to_string(),
                    reason,
                },
            ))
        };
        let refused_by_all = |reason: String| {
            for (id, ..) in &live {
                refuse(*id, &reason);
            }
            refused(reason)
        };
        let (context, anchor) = match SignedTrustContext::open_received(data).await {
            Ok(opened) => opened,
            // A signature that does not verify says nothing of the context:
            // this copy was forged or altered on the way, and another may be
            // honest. Refused as forged (a forwarder answers `bad-signature`,
            // which its fetcher asks again for), its reason still recorded
            // for an adopter that never receives an honest copy.
            Err(e @ OpenContextError::BadSignature(_)) => {
                refused_by_all(e.to_string());
                return Some(ValidationResult::Invalid(TrustError::InvalidSignature));
            }
            Err(e) => return refused_by_all(e.to_string()),
        };
        let Ok(inner) = Data::decode(data.raw().clone()) else {
            return refused_by_all("Data does not re-decode".into());
        };
        let admitted = AdmittedContext {
            context: Arc::new(context),
            anchor: anchor.clone(),
            wire: data.raw().clone(),
        };
        let fingerprint = anchor_fingerprint(&anchor);
        let (mut why, mut let_in, mut only_read) = (None, false, true);
        for (id, expected, purpose) in &live {
            let known = expected.contains(&fingerprint);
            let reason = match purpose {
                Purpose::Adoption if !known => format!(
                    "it is signed by {}, whose fingerprint is not the expected fingerprint \
                     from the invite/QR",
                    anchor.name
                ),
                Purpose::Update { held_version } if !known => format!(
                    "it is signed by {}, which is not an anchor of the held version \
                     v{held_version} (an update must be signed by the root this node already \
                     trusts)",
                    anchor.name
                ),
                // One withdrawn meanwhile (the adopter gave up) admits nothing.
                _ => {
                    let admitted = admitted.clone();
                    if self.record(*id, |o| o.admitted = Some(admitted)).is_some() {
                        let_in = true;
                        only_read &= matches!(purpose, Purpose::Reading);
                    }
                    continue;
                }
            };
            refuse(*id, &reason);
            why.get_or_insert(reason);
        }
        if !let_in {
            return refused(why?);
        }
        Some(ValidationResult::Valid(Box::new(SafeData {
            inner,
            trust_path: match (only_read, anchor.name.as_ref().clone()) {
                (true, anchor) => TrustPath::ReadContext { anchor },
                (false, anchor) => TrustPath::ExpectedContext { anchor },
            },
            verified_at: now_ns(),
            signer_key: None,
            signer: None,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_schema::TrustSchema;

    /// A guard withdraws only its own expectation: finishing (or dropping)
    /// an expired one never removes a newer one for the same namespace.
    #[test]
    fn a_guard_never_withdraws_a_newer_expectation() {
        let v = Validator::new(TrustSchema::new());
        let ns: Name = "/home/bob".parse().unwrap();
        let old = v.expect_context(ns.clone(), [1; 32], Duration::ZERO);
        let new = v.expect_context(ns, [2; 32], Duration::from_secs(30));
        let live = || v.expectations.lock().unwrap().len();
        old.finish();
        assert_eq!(live(), 1, "the newer one stays");
        drop(new);
        assert_eq!(live(), 0);
    }

    /// So many stand at once and no more: a reading goes first, then the oldest, and its guard
    /// says that nothing came. Another person's are not counted.
    #[test]
    fn expectations_of_one_namespace_are_bounded() {
        let (v, ttl) = (Validator::new(TrustSchema::new()), Duration::from_secs(30));
        let n = |s: &str| s.parse::<Name>().unwrap();
        let other = v.expect_context(n("/home/ann"), [1; 32], ttl);
        let mut bobs = vec![v.expect_context(n("/home/bob"), [1; 32], ttl)];
        let reading = v.expect_any_context(n("/home/bob"), ttl);
        for _ in 0..SIDE_BY_SIDE {
            bobs.push(v.expect_context(n("/home/bob"), [1; 32], ttl));
        }
        let live = |id| v.expectations.lock().unwrap().iter().any(|e| e.id == id);
        assert_eq!(v.expectations.lock().unwrap().len(), SIDE_BY_SIDE + 1);
        assert!(live(other.id) && !live(reading.id) && !live(bobs[0].id));
        assert!(bobs[1..].iter().all(|e| live(e.id)));
        assert!(reading.finish().admitted.is_none());
        // With no reading among them, a new one is the first to go.
        let late = v.expect_any_context(n("/home/bob"), ttl);
        assert!(!live(late.id) && bobs[1..].iter().all(|e| live(e.id)));
    }

    /// The root `/home/bob/KEY/root` of `seed`, and version 1 of its context.
    async fn context_of(seed: u8) -> (Certificate, SignedTrustContext, Data) {
        let n = |s: &str| s.parse::<Name>().unwrap();
        let root = crate::signer::Ed25519Signer::from_seed(&[seed; 32], n("/home/bob/KEY/root"));
        let name = n("/home/bob/KEY/root/self/v=1");
        let public = root.public_key_bytes();
        let anchor = crate::manager::encode_cert_data(&name, &public, &root, 0, u64::MAX);
        let anchor = Certificate::decode(&Data::decode(anchor.await.unwrap()).unwrap()).unwrap();
        let ctx = SignedTrustContext::hierarchical(n("/home/bob")).with_version(1);
        assert!(ctx.add_anchor(anchor.clone()));
        let data = ctx.sign_into_data(&root).unwrap();
        (anchor, ctx, data)
    }

    /// Whoever expects a context of one namespace stands beside the others: each hears of its own
    /// what came, a reading what anybody signed, an update only what the held root signed. When
    /// the reading ends, what it alone let in is refused again.
    #[tokio::test]
    async fn expectations_of_one_namespace_stand_side_by_side() {
        let (_, held, hers) = context_of(6).await;
        let (stranger, _, theirs) = context_of(7).await;
        let ns = held.namespace().clone();
        let ttl = Duration::from_secs(30);
        let v = Validator::new(TrustSchema::new());
        let valid = async |data: &Data| {
            matches!(
                v.validate_chain_cached(data).await.0,
                ValidationResult::Valid(_)
            )
        };

        let reading = v.expect_any_context(ns.clone(), ttl);
        let update = v.expect_context_update(&held, ttl);
        let again = v.expect_context_update(&held, ttl);
        let adoption = v.expect_context(ns, anchor_fingerprint(&stranger), ttl);
        assert!(valid(&hers).await && valid(&theirs).await);
        let wire = |of: ExpectationOutcome| of.admitted.map(|a| a.wire);
        let read = reading.finish();
        assert!(read.refused.is_none());
        assert_eq!(wire(read).as_ref(), Some(theirs.raw()));
        for update in [update, again] {
            let of = update.finish();
            assert!(
                of.refused
                    .as_ref()
                    .unwrap()
                    .contains("not an anchor of the held version")
            );
            assert_eq!(wire(of).as_ref(), Some(hers.raw()));
        }
        assert!(valid(&theirs).await && !valid(&hers).await);
        let of = adoption.finish();
        assert!(of.refused.is_some());
        assert_eq!(wire(of).as_ref(), Some(theirs.raw()));
        assert!(!valid(&theirs).await);
    }

    /// A copy of the expected context whose signature does not verify (a
    /// byte of it flipped on the way) is refused as forged —
    /// `InvalidSignature`, which a forwarder answers `bad-signature`, so the
    /// adopter's fetch asks again: another copy may be honest — not as a
    /// context failing the expectation, which ends the adoption. The honest
    /// copy is then admitted.
    #[tokio::test]
    async fn a_forged_copy_of_the_expected_context_is_refused_as_forged() {
        use crate::signer::Ed25519Signer;
        let n = |s: &str| s.parse::<Name>().unwrap();
        let root = Ed25519Signer::from_seed(&[6; 32], n("/home/bob/KEY/root"));
        let anchor_wire = crate::manager::encode_cert_data(
            &n("/home/bob/KEY/root/self/v=1"),
            &root.public_key_bytes(),
            &root,
            0,
            u64::MAX,
        )
        .await
        .unwrap();
        let anchor = Certificate::decode(&Data::decode(anchor_wire).unwrap()).unwrap();
        let ctx = SignedTrustContext::hierarchical(n("/home/bob")).with_version(1);
        assert!(ctx.add_anchor(anchor.clone()));
        let honest = ctx.sign_into_data(&root).unwrap();
        // The SignatureValue is the packet's last element.
        let mut altered = honest.raw().to_vec();
        *altered.last_mut().unwrap() ^= 0x5a;
        let forged = Data::decode(Bytes::from(altered)).unwrap();

        let v = Validator::new(TrustSchema::new());
        let expectation = v.expect_context(
            n("/home/bob"),
            anchor_fingerprint(&anchor),
            Duration::from_secs(30),
        );
        let (verdict, _) = v.validate_chain_cached(&forged).await;
        assert!(
            matches!(
                verdict,
                ValidationResult::Invalid(TrustError::InvalidSignature)
            ),
            "a forged copy refused as not the expected context: {verdict:?}"
        );
        let (verdict, _) = v.validate_chain_cached(&honest).await;
        assert!(
            matches!(verdict, ValidationResult::Valid(_)),
            "got {verdict:?}"
        );
        assert!(expectation.finish().admitted.is_some());
    }
}
