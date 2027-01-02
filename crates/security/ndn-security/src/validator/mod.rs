mod chain;
mod durable;
mod expected;

pub use durable::{Authentication, chain_clear};
pub use expected::{AdmittedContext, ContextExpectation, ExpectationOutcome};

use portable_atomic::AtomicU64;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dashmap::DashMap;
use ndn_packet::{Data, Interest, Name};

use crate::cert_cache::Certificate;
use crate::cert_fetcher::CertFetcher;
use crate::keyring::{AdoptRefusal, Keyring};
use crate::trust_context::SignedTrustContext;
use crate::trust_schema::SchemaRule;
use crate::verifier::{DIGEST_NO_SIGNER, not_public_key, verify_by_sig_type, verify_digest};
use crate::{CertCache, SafeData, TrustError, TrustSchema, VerifyOutcome};

/// Structured trace returned by [`Validator::trace`].
#[derive(Debug, Clone)]
pub struct ChainTrace {
    pub target: Name,
    /// Chain steps, ordered from `target` upward toward an anchor; each
    /// step records the cert name, its signer, and whether the signer is
    /// in the trust-anchor set.
    pub steps: Vec<ChainTraceStep>,
    /// Schema rules evaluated against each hop, in encounter order.
    pub rules_applied: Vec<TraceRuleApplied>,
    /// `Some` if the chain didn't reach an anchor; `None` when the final
    /// step is an anchor.
    pub failure: Option<TraceFailure>,
}

#[derive(Debug, Clone)]
pub struct ChainTraceStep {
    pub name: Name,
    pub signed_by: Name,
    pub is_anchor: bool,
}

#[derive(Debug, Clone)]
pub struct TraceRuleApplied {
    pub data_pattern: String,
    pub key_pattern: String,
    pub matches: bool,
}

#[derive(Debug, Clone)]
pub enum TraceFailure {
    /// Intermediate cert isn't cached and no fetcher resolved it.
    CertNotFound { name: Name },
    /// Cert has no KeyLocator-name signing reference (e.g. `DigestSha256`
    /// in the middle of an identity chain).
    NoKeyLocator { name: Name },
    /// Chain terminates at a self-signed cert that isn't in the
    /// trust-anchor set.
    AnchorNotTrusted { name: Name },
    /// Chain exceeded `Validator::max_chain` hops without reaching an
    /// anchor.
    ChainTooDeep { limit: usize },
}

/// Result of a validation attempt.
#[derive(Debug)]
pub enum ValidationResult {
    /// Signature verified and trust schema satisfied.
    Valid(Box<SafeData>),
    /// Signature was cryptographically invalid or schema rejected.
    Invalid(TrustError),
    /// Certificate chain is not yet resolved; validation is async.
    Pending,
}

/// Result of a signed-Interest validation. Mirrors [`ValidationResult`]
/// but carries no [`SafeData`] — Interest validation only surfaces the
/// verdict.
#[derive(Debug)]
pub enum InterestValidationOutcome {
    /// Signature verified and trust schema satisfied.
    Valid,
    /// Signature was cryptographically invalid or schema rejected.
    Invalid(TrustError),
    /// Signing certificate is not yet resolved.
    Pending,
}

/// Validates Data packets against a [`Keyring`] of trust contexts and a
/// certificate chain.
///
/// Each packet is dispatched to the [`SignedTrustContext`] selected by its name's
/// namespace (longest-prefix match); the packet is validated against *that*
/// context's schema and anchors only — never "any anchor I hold." The default
/// policy is deny: validation fails unless the selected context authorizes the
/// pair and the signature and chain all check out.
///
/// The flat-anchor / single-schema API ([`new`](Self::new),
/// [`with_chain`](Self::with_chain), [`add_trust_anchor`](Self::add_trust_anchor),
/// [`set_schema`](Self::set_schema)) targets the keyring's ambient context, so
/// existing single-anchor callers keep working unchanged.
pub struct Validator {
    pub(super) keyring: Arc<Keyring>,
    pub(super) cert_cache: Arc<CertCache>,
    pub(super) max_chain: usize,
    /// Set-once so a fetcher can be attached after construction (e.g. the
    /// forwarder builds the localhop validator before its engine exists, then
    /// attaches an engine-backed fetcher via [`Self::set_cert_fetcher`]).
    pub(super) cert_fetcher: std::sync::OnceLock<Arc<CertFetcher>>,
    /// Whether a chain must reach a trust anchor (the default), or the
    /// packet's signature verified against its signer's certificate suffices
    /// ([`Self::accept_signed`]).
    pub(super) require_anchor: bool,
    /// Whether a packet that names a signer is refused at once while the
    /// trust context governing its name holds no trust anchor
    /// ([`Self::refuse_without_anchors`]).
    pub(super) refuse_without_anchors: bool,
    /// Certificate packets refused because their chain ends at a self-signed
    /// certificate that is no trust anchor, by the key each certifies, with
    /// the instant (ns) until which each answers for its key. A walk resolves
    /// a key from here before fetching it, so Data under such a chain is
    /// refused at once instead of waiting for a fetch whose answer this
    /// validator already refused.
    pub(super) refused_certs: DashMap<Name, (Certificate, u64)>,
    /// Certificates a walk dropped because they were revoked, or their
    /// issuer, after one had vouched for them, by the key each certifies.
    /// Each answers for its key while the fetcher knows that no other is to
    /// be had, so that what the key signed is refused as revoked, not left
    /// waiting; until a walk vouches for another certificate of the key.
    pub(super) outlived_certs: DashMap<Name, Certificate>,
    /// Certificate signatures a walk verified, by their whole input
    /// ([`SigMemo`]).
    pub(super) verified_sigs: SigMemo,
    /// Monotonic counters bumped on terminal `Valid` / `Invalid` results;
    /// `Pending` is not counted (re-validation bumps when the cert lands).
    pub(super) verified_total: AtomicU64,
    pub(super) rejected_total: AtomicU64,
    /// Expected-context admissions in progress ([`Self::expect_context`]).
    /// `expecting` is the lock-free "any at all?" check on the hot path.
    expectations: std::sync::Mutex<Vec<expected::Expectation>>,
    expecting: std::sync::atomic::AtomicBool,
    /// The suspect marks this validator's gates judge by (set once,
    /// [`Self::attach_suspect_marks`]); never carried to a
    /// [`scoped_view`](Self::scoped_view).
    suspects: std::sync::OnceLock<Arc<crate::suspect::SuspectMarks>>,
}

/// Certificate signatures that verified, each by the SHA-256 of its whole
/// input (signature type, public key, signature value, signed region): a
/// pure function of the signed bytes and the key, so an entry never goes
/// stale and needs no generation. Only `Valid` outcomes are kept; at
/// [`Self::MAX`] entries the set is cleared whole.
#[derive(Default)]
pub(super) struct SigMemo(std::sync::Mutex<std::collections::HashSet<[u8; 32]>>);

impl SigMemo {
    /// Bound on the memoised signatures.
    pub(super) const MAX: usize = 512;

    fn key(sig_type: u64, region: &[u8], sig_value: &[u8], public_key: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for part in [&sig_type.to_be_bytes()[..], public_key, sig_value] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        h.update(region);
        h.finalize().into()
    }

    /// `verify_by_sig_type`, answered from the memo when this exact
    /// signature verified before.
    pub(super) async fn verify(
        &self,
        sig_type: ndn_packet::SignatureType,
        region: &[u8],
        sig_value: &[u8],
        public_key: &[u8],
    ) -> Result<crate::verifier::VerifyOutcome, crate::TrustError> {
        let key = Self::key(sig_type.code(), region, sig_value, public_key);
        if self.lock().contains(&key) {
            return Ok(crate::verifier::VerifyOutcome::Valid);
        }
        let r = crate::verifier::verify_by_sig_type(sig_type, region, sig_value, public_key).await;
        if matches!(r, Ok(crate::verifier::VerifyOutcome::Valid)) {
            let mut set = self.lock();
            if set.len() >= Self::MAX {
                set.clear();
            }
            set.insert(key);
        }
        r
    }

    /// Whether this signature verifies (`verify_public_key_signature`),
    /// answered from the memo when it verified before; kept when it does.
    pub(super) fn verifies(
        &self,
        sig_type: ndn_packet::SignatureType,
        region: &[u8],
        sig_value: &[u8],
        public_key: &[u8],
    ) -> bool {
        let key = Self::key(sig_type.code(), region, sig_value, public_key);
        if self.lock().contains(&key) {
            return true;
        }
        let valid = matches!(
            crate::verifier::verify_public_key_signature(sig_type, region, sig_value, public_key),
            Ok(crate::verifier::VerifyOutcome::Valid)
        );
        if valid {
            let mut set = self.lock();
            if set.len() >= Self::MAX {
                set.clear();
            }
            set.insert(key);
        }
        valid
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::HashSet<[u8; 32]>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Entries held (tests).
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().len()
    }
}

impl Validator {
    /// Create a validator with a private cert cache (no chain walking). The
    /// `schema` backs the ambient context.
    pub fn new(schema: TrustSchema) -> Self {
        let ambient = Arc::new(SignedTrustContext::ambient(
            schema,
            Arc::new(DashMap::new()),
        ));
        let keyring = Arc::new(Keyring::with_ambient(ambient));
        let cert_cache = Arc::new(CertCache::new());
        keyring.tells(&cert_cache);
        Self {
            keyring,
            cert_cache,
            max_chain: 5,
            cert_fetcher: std::sync::OnceLock::new(),
            verified_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
            expectations: Default::default(),
            expecting: Default::default(),
            require_anchor: true,
            refuse_without_anchors: false,
            refused_certs: DashMap::new(),
            outlived_certs: DashMap::new(),
            verified_sigs: SigMemo::default(),
            suspects: std::sync::OnceLock::new(),
        }
    }

    /// Create a validator wired to shared infrastructure for chain walking.
    /// `schema` and `trust_anchors` back the ambient context; the
    /// `trust_anchors` handle is shared as-is so anchors inserted elsewhere
    /// (e.g. by a CA) stay visible.
    pub fn with_chain(
        schema: TrustSchema,
        cert_cache: Arc<CertCache>,
        trust_anchors: Arc<DashMap<Arc<Name>, Certificate>>,
        cert_fetcher: Option<Arc<CertFetcher>>,
        max_chain: usize,
    ) -> Self {
        let ambient = Arc::new(SignedTrustContext::ambient(schema, trust_anchors));
        let keyring = Arc::new(Keyring::with_ambient(ambient));
        keyring.tells(&cert_cache);
        Self {
            keyring,
            cert_cache,
            max_chain,
            cert_fetcher: {
                let cell = std::sync::OnceLock::new();
                if let Some(f) = cert_fetcher {
                    let _ = cell.set(f);
                }
                cell
            },
            verified_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
            expectations: Default::default(),
            expecting: Default::default(),
            require_anchor: true,
            refuse_without_anchors: false,
            refused_certs: DashMap::new(),
            outlived_certs: DashMap::new(),
            verified_sigs: SigMemo::default(),
            suspects: std::sync::OnceLock::new(),
        }
    }

    /// Build a validator over an existing [`Keyring`]. Use this to seed a
    /// validator that already holds named contexts (the onboarding path).
    pub fn with_keyring(
        keyring: Arc<Keyring>,
        cert_cache: Arc<CertCache>,
        cert_fetcher: Option<Arc<CertFetcher>>,
        max_chain: usize,
    ) -> Self {
        keyring.tells(&cert_cache);
        Self {
            keyring,
            cert_cache,
            max_chain,
            cert_fetcher: {
                let cell = std::sync::OnceLock::new();
                if let Some(f) = cert_fetcher {
                    let _ = cell.set(f);
                }
                cell
            },
            verified_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
            expectations: Default::default(),
            expecting: Default::default(),
            require_anchor: true,
            refuse_without_anchors: false,
            refused_certs: DashMap::new(),
            outlived_certs: DashMap::new(),
            verified_sigs: SigMemo::default(),
            suspects: std::sync::OnceLock::new(),
        }
    }

    /// A validator that judges as this one does — the same certificate
    /// cache, fetcher, chain depth and refusals, over a live view of the
    /// same keyring — and also judges the names of `scoped`'s person's
    /// namespace by `scoped`'s context wherever this keyring holds none
    /// ([`Keyring::with_scoped_view`]): for one scope of its holder's
    /// (heap.md §9.4). This validator itself, and every other user of
    /// its keyring (a forwarder's validation stage), keep refusing that
    /// namespace as one not held. Expected-context admissions are this
    /// validator's own and are not carried over.
    ///
    /// A view walks every chain to the anchors of the context judging the
    /// packet, whatever this validator's posture: made from an
    /// [`accept_signed`](Self::accept_signed) validator (a forwarder's, which
    /// an embedded data layer verifies with), it still requires the anchors,
    /// since the scoped writer's genesis is all that vouches for its keys
    /// (trust-context.md §4.5.7). A certificate the view fetches vouches for
    /// nothing by itself.
    pub fn scoped_view(&self, scoped: &crate::keyring::ScopedContext) -> Validator {
        Self {
            keyring: Arc::new(self.keyring.with_scoped_view(scoped)),
            cert_cache: Arc::clone(&self.cert_cache),
            max_chain: self.max_chain,
            cert_fetcher: {
                let cell = std::sync::OnceLock::new();
                if let Some(f) = self.cert_fetcher.get() {
                    let _ = cell.set(Arc::clone(f));
                }
                cell
            },
            verified_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
            expectations: Default::default(),
            expecting: Default::default(),
            require_anchor: true,
            refuse_without_anchors: self.refuse_without_anchors,
            refused_certs: DashMap::new(),
            outlived_certs: DashMap::new(),
            verified_sigs: SigMemo::default(),
            suspects: std::sync::OnceLock::new(),
        }
    }

    /// Verify each packet's signature against its signer's certificate —
    /// resolved from the cache or fetched, a self-signed certificate
    /// included — without walking the chain on to a trust anchor: the
    /// [`SecurityProfile::AcceptSigned`](crate::SecurityProfile::AcceptSigned)
    /// posture. A signer that is a trust anchor is still verified against the
    /// anchor, and revocations and the governing context's schema still apply.
    ///
    /// The signer's certificate is trusted as resolved: on a forwarder it is
    /// itself a packet the engine validated this way (against its own
    /// signer) before the certificate fetch received it.
    ///
    /// A person's names (`/user/<h>`, held or judged through a scoped view)
    /// are the exception: every walk for one ends at the anchors of the
    /// namespace's context, as under the default posture, since nothing but
    /// the namespace's genesis vouches for its keys (trust-context.md
    /// §4.5.6 note 4).
    pub fn accept_signed(mut self) -> Self {
        self.require_anchor = false;
        self
    }

    /// Whether a walk for a packet named `name` must end at a trust anchor:
    /// always but under [`Self::accept_signed`], and under it too for a name
    /// in a person's self-certifying namespace.
    pub fn anchor_required(&self, name: &Name) -> bool {
        self.require_anchor || crate::self_certifying::in_personal_namespace(name)
    }

    /// Refuse every packet that names a signer — with
    /// [`TrustError::NoTrustAnchors`], a final verdict, before any
    /// certificate is looked up or fetched — while the trust context
    /// governing its name holds no trust anchor: no chain could end at one,
    /// so waiting for certificates could only end in the same refusal later.
    /// DigestSha256 Data still validates (integrity only, no signer).
    ///
    /// This is [`SecurityProfile::Default`](crate::SecurityProfile::Default)
    /// without a `SecurityManager`: it fails closed. Once anchors are added
    /// to (or a context is adopted into) this validator's keyring, the names
    /// they govern are validated in full.
    pub fn refuse_without_anchors(mut self) -> Self {
        self.refuse_without_anchors = true;
        self
    }

    /// Under [`Self::refuse_without_anchors`], the refusal of a packet named
    /// `name` that names a signer, if the context governing `name` holds no
    /// trust anchor.
    pub(super) fn unanchored(&self, name: &Name) -> Option<TrustError> {
        if !self.refuse_without_anchors || !self.anchor_required(name) {
            return None;
        }
        let ctx = self.keyring.context_for(name);
        ctx.anchors()
            .is_empty()
            .then(|| TrustError::NoTrustAnchors {
                namespace: ctx.namespace().to_string(),
            })
    }

    /// The refusal of every signed packet named `name` while it lies in a
    /// person's self-certifying namespace this validator's keyring does not
    /// hold ([`Keyring::unheld_personal_namespace`]): no ambient anchor, held
    /// `/user` or `/` context or signature-only posture vouches for a
    /// person's names (trust-context.md §4.5.6).
    ///
    /// A `digest` (DigestSha256) packet is not refused here: it names no
    /// signer and vouches for nothing, so it passes on its digest alone,
    /// labelled integrity-only, as under every other name. An introduction's
    /// answer to an ask (how a stranger to the namespace learns whether it was
    /// admitted before it trusts the inviter) and the namespace's RDR metadata
    /// pointer are such packets; their consumers check what they carry. The
    /// context versions themselves are signed: they are taken only under an
    /// expectation ([`Self::expect_context`]), which is decided before this.
    pub(super) fn unheld_person(&self, name: &Name, digest: bool) -> Option<TrustError> {
        if digest {
            return None;
        }
        let namespace = self.keyring.unheld_personal_namespace(name)?;
        Some(TrustError::PersonalNamespaceNotHeld {
            name: name.to_string(),
            namespace: namespace.to_string(),
        })
    }

    /// The keyring this validator dispatches against.
    pub fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }

    /// Attach the suspect marks this validator's gates judge by; set once
    /// (the marks already attached are returned as the error).
    pub fn attach_suspect_marks(
        &self,
        m: Arc<crate::suspect::SuspectMarks>,
    ) -> Result<(), Arc<crate::suspect::SuspectMarks>> {
        self.suspects.set(m)
    }

    /// The suspect marks attached, if any.
    pub fn suspect_marks(&self) -> Option<&Arc<crate::suspect::SuspectMarks>> {
        self.suspects.get()
    }

    /// Mark `key` (a key or certificate name) suspected since `since_ms`
    /// ([`SuspectMarks::suspect`](crate::SuspectMarks::suspect)), with the
    /// public-key digest of every certificate of the key the cache holds
    /// **vouched for**, so the key is refused under any name or locator
    /// form. An unverified copy (anyone asked may have served it) lists
    /// nothing, and a digest equal to a trust anchor's public key is never
    /// listed: the mark would refuse every chain under the anchor. (Only
    /// here: [`SuspectMarks`](crate::SuspectMarks) does not see the anchors.)
    ///
    /// Refusals: no key or certificate name, `FixRequest` 3 (before
    /// anything else); an anchor's key, `FixRequest` 5 (a root is replaced
    /// by a new context version); no marks attached, `FixLocal` 4.
    pub fn suspect(&self, key: &Name, since_ms: u64) -> Result<(), ndn_refusal::Refused> {
        self.suspect_with(key, since_ms, None)
    }

    /// As [`suspect`](Self::suspect), and `public_key` is a digest of the key too: whoever marks
    /// it knows that, and no certificate of it need be held here.
    pub fn suspect_with(
        &self,
        key: &Name,
        since_ms: u64,
        public_key: Option<[u8; 32]>,
    ) -> Result<(), ndn_refusal::Refused> {
        use crate::cert_name::{is_cert_name, is_key_name, key_name_of};
        use ndn_refusal::NextStep;
        if !is_key_name(key) && !is_cert_name(key) {
            return Err(crate::suspect::refusal(
                NextStep::FixRequest,
                3,
                format!(
                    "{key} is not a key name (`<identity>/KEY/<id>`) or a certificate name: \
                     name the lost device's key"
                ),
            ));
        }
        let Some(marks) = self.suspects.get() else {
            return Err(crate::suspect::refusal(
                NextStep::FixLocal,
                4,
                format!(
                    "{key} cannot be marked: no suspect store attached to this validator; the \
                     host attaches one at start"
                ),
            ));
        };
        let key_name = key_name_of(key);
        if self.keyring.is_anchor(&key_name) {
            return Err(crate::suspect::refusal(
                NextStep::FixRequest,
                5,
                format!(
                    "{key_name} is a trust anchor's key, which a mark does not end: a root is \
                     replaced by a new context version (recover the namespace with a kit)"
                ),
            ));
        }
        let anchor_keys: std::collections::HashSet<[u8; 32]> =
            std::iter::once(Arc::clone(self.keyring.ambient()))
                .chain(self.keyring.contexts())
                .flat_map(|ctx| {
                    ctx.anchors()
                        .iter()
                        .map(|a| crate::public_key_digest(&a.value().public_key))
                        .collect::<Vec<_>>()
                })
                .collect();
        let public_keys = self
            .cert_cache
            .all_by_kind(&key_name)
            .0
            .iter()
            .map(|c| crate::public_key_digest(&c.public_key))
            .chain(public_key)
            .filter(|d| !anchor_keys.contains(d))
            .collect();
        marks.suspect(key, since_ms, public_keys)
    }

    /// The epoch a verdict is stamped with: the keyring's
    /// [`revocation_epoch`](Keyring::revocation_epoch) plus the attached
    /// marks' [`epoch`](crate::SuspectMarks::epoch). It moves on every
    /// revoking adoption, mark and lift; a verdict stamped with an older one
    /// is judged again before it is relied on.
    pub fn trust_epoch(&self) -> u64 {
        self.keyring.revocation_epoch() + self.suspects.get().map_or(0, |m| m.epoch())
    }

    /// The generation of what authenticates a key with
    /// [`public_key_digest`](crate::public_key_digest) `key_digest`
    /// ([`Self::authenticate_durable`]): it moves on every certificate of
    /// that public key vouched for, or a vouched one dropped
    /// ([`CertCache::key_generation`]), every vouched certificate of any key
    /// dropped or displaced under its name by another copy (an issuer on
    /// the chain, [`CertCache::dropped`]), every change of the keyring
    /// ([`Keyring::generation`]: an adoption, an update with its revocations
    /// and exact lists, a forget, a schema or anchor edit), and every mark
    /// or lift ([`SuspectMarks::epoch`](crate::SuspectMarks::epoch)) —
    /// never on a certificate of another public key vouched for, and never on
    /// an unverified one, which anyone may serve: whoever fetched one judges
    /// what waits for it. Only ever moves up. A verdict about that key's
    /// packets stamped with the generation read before judging is stale once
    /// it moved.
    pub fn generation(&self, key_digest: &[u8; 32]) -> u64 {
        self.keyring.generation()
            + self.cert_cache.key_generation(key_digest)
            + self.cert_cache.dropped()
            + self.suspects.get().map_or(0, |m| m.epoch())
    }

    /// Record `safe`, a packet this validator authenticated, as first
    /// verified now in the attached marks' first-verified record, among its
    /// signer's **authority records**: kept apart from the records the
    /// suspect gate makes of Data, under their own cap of
    /// [`AUTHORITY_RECORDS_PER_KEY`](crate::SuspectMarks::AUTHORITY_RECORDS_PER_KEY)
    /// per key, and listed by
    /// [`cut_candidates`](crate::SuspectMarks::cut_candidates) with them. For
    /// a policy layer's own versions (`pol`, `acl`, `key`, `cap`), which a
    /// data flood of the key must not crowd out. [`Recorded`] says whether
    /// it was recorded; a full cap stays told by
    /// [`authority_full`](crate::SuspectMarks::authority_full).
    ///
    /// Refusals: no marks attached, `FixLocal` 4; a packet with no signer
    /// (a digest, or trusted locally), `FixRequest` 13; the store failed,
    /// `FixLocal` 3 (recorded for this run only).
    ///
    /// [`Recorded`]: crate::Recorded
    pub fn record_verified(
        &self,
        safe: &crate::SafeData,
    ) -> Result<crate::Recorded, ndn_refusal::Refused> {
        use ndn_refusal::NextStep;
        let name = &safe.data().name;
        let Some(marks) = self.suspects.get() else {
            return Err(crate::suspect::refusal(
                NextStep::FixLocal,
                4,
                format!(
                    "{name} cannot be recorded: no suspect store attached to this validator; the \
                     host attaches one at start"
                ),
            ));
        };
        let (Some(key), Some(key_digest)) = (safe.signer(), safe.signer_key_digest()) else {
            return Err(crate::suspect::refusal(
                NextStep::FixRequest,
                13,
                format!(
                    "{name} names no signer whose key verified it (a digest, or trusted \
                     locally): only a packet authenticated under a key is recorded"
                ),
            ));
        };
        if !self.anchor_required(name) {
            return Ok(crate::Recorded::Unanchored);
        }
        marks.record_authority(key, key_digest, safe.data())
    }

    /// Record `safe`, a data version whose signature a policy layer just checked, as first
    /// verified now, among the data records the suspect gate makes: what its key signed before a
    /// loss is told by them from what it signed after. Nothing for a key that is marked or under
    /// no watched prefix, nor past the caps ([`record_full`](crate::SuspectMarks::record_full)).
    pub fn record_data(&self, safe: &crate::SafeData) {
        if let (Some(key), Some(digest)) = (safe.signer(), safe.signer_key_digest()) {
            // A marked key's is refused here; whoever judges it asks the marks itself.
            let _ = self.gate_data(safe.data(), &[(key.clone(), Some(digest))], true);
        }
    }

    /// The suspect gate on a `Valid` Data result: `keys` are the signer
    /// (the key of the certificate or anchor that verified it) then the keys
    /// above it, each with its public-key digest; `record`: the walk reached
    /// an anchor. No marks attached: nothing to judge.
    pub(super) fn gate_data(
        &self,
        data: &Data,
        keys: &[(Name, Option<[u8; 32]>)],
        record: bool,
    ) -> Result<(), TrustError> {
        let Some(marks) = self.suspects.get() else {
            return Ok(());
        };
        let Some(((signer, digest), issuers)) = keys.split_first() else {
            return Ok(());
        };
        let ctx = self.keyring.context_for(&data.name);
        let revoked = ctx.is_revoked(signer)
            || data
                .sig_info()
                .and_then(|s| s.key_locator_name())
                .is_some_and(|k| ctx.is_revoked(&k));
        marks.gate(
            crate::suspect::Signer {
                key: signer,
                digest: digest.as_ref(),
            },
            issuers,
            crate::suspect::Gated::Data {
                data,
                revoked,
                record,
            },
        )
    }

    /// The suspect gate on a `Valid` signed-Interest result (see
    /// [`Self::gate_data`]): a marked signer or issuer refuses it.
    pub(super) fn gate_interest(
        &self,
        keys: &[(Name, Option<[u8; 32]>)],
    ) -> Result<(), TrustError> {
        let Some(marks) = self.suspects.get() else {
            return Ok(());
        };
        let Some(((signer, digest), issuers)) = keys.split_first() else {
            return Ok(());
        };
        marks.gate(
            crate::suspect::Signer {
                key: signer,
                digest: digest.as_ref(),
            },
            issuers,
            crate::suspect::Gated::Interest,
        )
    }

    /// `cert`'s key and, one hop up, its issuer's (resolved through the
    /// anchors of `ctx` or the cache; by name alone when neither holds it),
    /// for the gate of a walk that ends at the signer.
    pub(super) fn signer_and_issuer(
        &self,
        ctx: &SignedTrustContext,
        cert: &Certificate,
    ) -> Vec<(Name, Option<[u8; 32]>)> {
        let key = cert.key_name();
        let mut keys = vec![(
            key.clone(),
            Some(crate::public_key_digest(&cert.public_key)),
        )];
        if let Some(issuer) = &cert.issuer
            && crate::cert_name::key_name_of(issuer) != key
        {
            let resolved = ctx
                .anchor_for(issuer)
                .or_else(|| self.cert_cache.resolve(issuer).map(|(c, _)| c));
            keys.push(match resolved {
                Some(c) => (c.key_name(), Some(crate::public_key_digest(&c.public_key))),
                None => (crate::cert_name::key_name_of(issuer), None),
            });
        }
        keys
    }

    /// Whether this validator can fetch missing certificates over NDN. Command
    /// authorisation uses this to pick the fetch-enabled chain walk
    /// ([`Self::validate_interest_chain`]) over the cache-only
    /// [`Self::validate_interest`].
    pub fn has_cert_fetcher(&self) -> bool {
        self.cert_fetcher.get().is_some()
    }

    /// The attached certificate fetcher, if any. The forwarder's validation
    /// stage reads it to fetch a missing cert off the pipeline hot path.
    pub fn cert_fetcher(&self) -> Option<&Arc<CertFetcher>> {
        self.cert_fetcher.get()
    }

    /// Attach a certificate fetcher after construction (set-once). Returns
    /// `Err` if a fetcher was already set. Engines and the forwarder's localhop
    /// validator are built before the engine that backs the fetch exists; the
    /// engine-backed fetcher is attached once it is up (see
    /// `ndn_app::install_engine_cert_fetcher`).
    pub fn set_cert_fetcher(&self, fetcher: Arc<CertFetcher>) -> Result<(), Arc<CertFetcher>> {
        self.cert_fetcher.set(fetcher)
    }

    /// Adopt a named [`SignedTrustContext`] of a namespace not held into the
    /// keyring ([`Keyring::adopt`]). Data under its namespace is thereafter
    /// validated against its schema and anchors. `Ok` when adopted or
    /// already held as is; refused ([`AdoptRefusal`]) when the namespace is
    /// held with another version — which only a version checked under the
    /// held anchors replaces ([`Keyring::adopt_update_from`]) — or is a
    /// self-certifying namespace not held, taken only from its checked
    /// genesis ([`Keyring::adopt_genesis`]). The refusal says why and what
    /// to do.
    pub fn adopt_context(&self, ctx: Arc<SignedTrustContext>) -> Result<(), AdoptRefusal> {
        self.keyring.adopt(ctx)
    }

    /// Snapshot `(verified_total, rejected_total)` since construction.
    /// `Pending` results don't bump these counters.
    pub fn counters(&self) -> (u64, u64) {
        (
            self.verified_total.load(Ordering::Relaxed),
            self.rejected_total.load(Ordering::Relaxed),
        )
    }

    pub(super) fn bump_verified(&self) {
        self.verified_total.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn bump_rejected(&self) {
        self.rejected_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn cert_cache(&self) -> &CertCache {
        &self.cert_cache
    }

    /// The shared cert cache handle — pass to a `CertFetcher` so fetched certs
    /// populate the same cache this validator reads.
    pub fn cert_cache_arc(&self) -> Arc<CertCache> {
        Arc::clone(&self.cert_cache)
    }

    /// The cut-manifest packets this validator holds
    /// ([`CertCache::cut_manifests`]).
    pub fn cut_manifests(&self) -> &crate::cut_manifest::CutManifests {
        self.cert_cache.cut_manifests()
    }

    /// Add an anchor to the ambient context (the flat-anchor compatibility
    /// path). Anchors for a *named* namespace belong on that context — see
    /// [`adopt_context`](Self::adopt_context) / [`SignedTrustContext::add_anchor`].
    pub fn add_trust_anchor(&self, cert: Certificate) -> bool {
        if !cert.is_valid_now() {
            return false;
        }
        self.cert_cache.insert(cert.clone());
        self.keyring.ambient().add_anchor(cert)
    }

    /// Bootstrap a trust anchor directly from a resolved `DidDocument`
    /// (NDF F1 Tier 3): reconstruct the anchor [`Certificate`] from the
    /// document's Ed25519 verification key and adopt it into the ambient
    /// context, so a cross-stack consumer can root trust from a `did:ndn:*`
    /// document without first fetching an NDN certificate. The anchor name is
    /// derived from the document's `id`. Returns `false` if the `id` is not a
    /// valid `did:ndn` or the document carries no recognised Ed25519 key.
    ///
    /// The caller resolves the document (e.g. via
    /// [`UniversalResolver`](crate::did::UniversalResolver)); this method does
    /// the document → anchor step so the Validator needs no resolver/async.
    pub fn add_trust_anchor_from_did(&self, doc: &crate::did::DidDocument) -> bool {
        let Ok(name) = crate::did::did_to_name(&doc.id) else {
            return false;
        };
        match crate::did::did_document_to_trust_anchor(doc, Arc::new(name)) {
            Some(cert) => self.add_trust_anchor(cert),
            None => false,
        }
    }

    /// Whether `name` is an anchor in any held context (ambient included).
    pub fn is_trust_anchor(&self, name: &Name) -> bool {
        self.keyring.is_anchor(name)
    }

    /// Replace the ambient context's schema; takes effect on the next
    /// validation. Named contexts are unaffected.
    pub fn set_schema(&self, schema: TrustSchema) {
        self.keyring.ambient().set_schema(schema);
    }

    pub fn add_schema_rule(&self, rule: SchemaRule) {
        self.keyring.ambient().with_schema_mut(|s| s.add_rule(rule));
    }

    /// Remove the rule at `index` from the ambient schema; `None` if out of bounds.
    pub fn remove_schema_rule(&self, index: usize) -> Option<SchemaRule> {
        self.keyring.ambient().with_schema_mut(|s| {
            if index < s.rules().len() {
                Some(s.remove_rule(index))
            } else {
                None
            }
        })
    }

    /// Snapshot the ambient schema's rules as `(data_pattern, key_pattern)` text pairs.
    pub fn schema_rules_text(&self) -> Vec<(String, String)> {
        self.keyring
            .ambient()
            .schema_snapshot()
            .rules()
            .iter()
            .map(|r| (r.data_pattern.to_string(), r.key_pattern.to_string()))
            .collect()
    }

    /// Snapshot the ambient context's schema.
    pub fn schema_snapshot(&self) -> TrustSchema {
        self.keyring.ambient().schema_snapshot()
    }

    /// Validate a Data packet (single-hop; returns `Pending` if the cert is
    /// missing). For chain walking with async cert fetching, use
    /// [`validate_chain`](Self::validate_chain).
    ///
    /// The signer's certificate is taken from the cache. One held vouched for
    /// is taken as it is. An unverified one
    /// ([`CertCache::insert_unverified`]) is whatever someone served: it is
    /// walked to a trust anchor through the certificates held, and answers for
    /// the packet only if it gets there ([`Self::accept_signed`], which reaches
    /// for no anchor, takes it as resolved, as it does every signer's).
    pub async fn validate(&self, data: &Data) -> ValidationResult {
        let result = self.validate_inner(data).await;
        match &result {
            ValidationResult::Valid(_) => self.bump_verified(),
            ValidationResult::Invalid(_) => self.bump_rejected(),
            ValidationResult::Pending => {}
        }
        result
    }

    async fn validate_inner(&self, data: &Data) -> ValidationResult {
        if let Some(result) = self.admit_expected_context(data).await {
            return result;
        }
        let digest = data
            .sig_info()
            .is_some_and(|s| s.sig_type == ndn_packet::SignatureType::DigestSha256);
        if let Some(refused) = self.unheld_person(&data.name, digest) {
            return ValidationResult::Invalid(refused);
        }
        let Some(sig_info) = data.sig_info() else {
            return ValidationResult::Invalid(TrustError::InvalidSignature);
        };

        // DigestSha256 carries no KeyLocator; verify sig_value ==
        // SHA256(region). Integrity only: labelled `TrustPath::DigestSha256`
        // for the consumer to decide (it authenticates no signer).
        if sig_info.sig_type == ndn_packet::SignatureType::DigestSha256 {
            return match verify_digest(sig_info.sig_type, data.signed_region(), data.sig_value()) {
                Ok(VerifyOutcome::Valid) => {
                    // Re-decode of already-validated bytes is infallible; treat the
                    // impossible failure as invalid rather than panicking in the
                    // security hot path (audit N-2). Data isn't Clone (OnceLock
                    // fields), so it is rebuilt from its raw bytes.
                    let Ok(inner) = Data::decode(data.raw().clone()) else {
                        return ValidationResult::Invalid(TrustError::InvalidSignature);
                    };
                    let safe = SafeData {
                        inner,
                        trust_path: crate::safe_data::TrustPath::DigestSha256,
                        verified_at: now_ns(),
                        signer_key: None,
                        signer: None,
                    };
                    ValidationResult::Valid(Box::new(safe))
                }
                Ok(VerifyOutcome::Invalid) => {
                    ValidationResult::Invalid(TrustError::InvalidSignature)
                }
                Err(e) => ValidationResult::Invalid(e),
            };
        }
        if let Some(refused) = self.unanchored(&data.name) {
            return ValidationResult::Invalid(refused);
        }

        // KeyDigest-form requires chain walking via validate_chain().
        let key_name: std::sync::Arc<Name> = match &sig_info.key_locator {
            Some(ndn_packet::KeyLocator::Name(n)) => std::sync::Arc::new((**n).clone()),
            Some(ndn_packet::KeyLocator::KeyDigest(digest)) => {
                match self.cert_cache.get_by_key_digest(digest) {
                    Some(cert) => std::sync::Arc::clone(&cert.name),
                    None => return ValidationResult::Pending,
                }
            }
            None => return ValidationResult::Invalid(TrustError::InvalidSignature),
        };

        // The signer as its KeyLocator names it, as the certificate that
        // resolves to, or as its key (`SignedTrustContext::authorizes_hop`).
        // A self-signed certificate Data carries its own verifying key.
        let ctx = self.keyring.context_for(&data.name);
        let cert = match self.cert_cache.get_any(&key_name) {
            Some((_, false)) => {
                return self
                    .validate_chain_inner(data, false, durable::Rule::Live)
                    .await
                    .0;
            }
            Some((cert, true)) if !self.cached_chain_valid_under(&ctx, &cert) => {
                return self
                    .validate_chain_inner(data, false, durable::Rule::Live)
                    .await
                    .0;
            }
            Some((cert, true)) => Some(cert),
            None => own_certificate(data, &key_name),
        };
        if !ctx.authorizes_hop(
            &data.name,
            &key_name,
            cert.as_ref().map(|c| c.name.as_ref()),
        ) {
            return ValidationResult::Invalid(TrustError::SchemaMismatch);
        }
        // A revoked key (or certificate) signs nothing, cached or not.
        if let Some(revoked) = revoked_signer(&ctx, &key_name, cert.as_ref()) {
            return ValidationResult::Invalid(revoked);
        }

        let Some(cert) = cert else {
            return ValidationResult::Pending;
        };

        if !cert.is_valid_at(now_ns()) {
            return ValidationResult::Invalid(TrustError::CertNotFound {
                name: format!("expired or not-yet-valid: {}", key_name),
            });
        }

        match verify_by_sig_type(
            sig_info.sig_type,
            data.signed_region(),
            data.sig_value(),
            &cert.public_key,
        )
        .await
        {
            Ok(VerifyOutcome::Valid) => {
                // Single hop: never recorded (no anchor reached).
                let keys = self.signer_and_issuer(&ctx, &cert);
                if let Err(refused) = self.gate_data(data, &keys, false) {
                    return ValidationResult::Invalid(refused);
                }
                let Ok(inner) = Data::decode(data.raw().clone()) else {
                    return ValidationResult::Invalid(TrustError::InvalidSignature);
                };
                let safe = SafeData {
                    inner,
                    trust_path: crate::safe_data::TrustPath::CertChain(vec![
                        key_name.as_ref().clone(),
                    ]),
                    verified_at: now_ns(),
                    signer_key: Some(crate::public_key_digest(&cert.public_key)),
                    signer: Some(cert.key_name()),
                };
                ValidationResult::Valid(Box::new(safe))
            }
            Ok(VerifyOutcome::Invalid) => ValidationResult::Invalid(TrustError::InvalidSignature),
            Err(e) => ValidationResult::Invalid(e),
        }
    }

    /// Whether a previously vouched leaf `cert` still has an unrevoked issuer
    /// chain reaching an anchor of `ctx` (or is itself an anchor / valid under
    /// an unconfigured open context). Returns `false` when a CA/delegated-CA in
    /// the chain was revoked or when a recovery rotated the namespace's anchors,
    /// forcing `validate_data` to re-walk under the updated `ctx`.
    fn cached_chain_valid_under(
        &self,
        ctx: &crate::SignedTrustContext,
        cert: &Certificate,
    ) -> bool {
        if ctx.is_revoked(&cert.name) {
            return false;
        }
        // Open / anchorless contexts (e.g. unit tests with manually inserted
        // certs and no trust context anchors) accept vouched certs directly.
        if ctx.anchors().is_empty() || ctx.is_anchor(&cert.name) {
            return true;
        }
        let mut stack: Vec<Name> = cert.issuer.as_deref().cloned().into_iter().collect();
        let mut depth = 0usize;
        while let Some(iss) = stack.pop() {
            if ctx.is_revoked(&iss) {
                continue;
            }
            if ctx.is_anchor(&iss) {
                return true;
            }
            depth += 1;
            if depth > 16 {
                return false;
            }
            for parent in self.cert_cache.vouched(&iss) {
                if ctx.is_revoked(&parent.name) {
                    continue;
                }
                if ctx.is_anchor(&parent.name) {
                    return true;
                }
                if let Some(next) = parent.issuer.as_deref()
                    && next != &iss
                {
                    stack.push(next.clone());
                }
            }
        }
        false
    }

    /// Validate a signed Interest per NDN Packet Format v0.3 §5.4.
    ///
    /// The signed region is `Interest::signed_region()` (Name without the
    /// trailing PSDC ‖ ApplicationParameters ‖ InterestSignatureInfo);
    /// `sig_value` is `InterestSignatureValue` (TLV-TYPE 0x2E). Trust
    /// establishment matches the Data path. `Valid` means a key the trust
    /// schema accepts signed it: a `DigestSha256` Interest names no signer
    /// and is `Invalid` ([`TrustError::NotPublicKeySignature`]) — the outcome
    /// carries no trust path to tell integrity from authentication, so a
    /// caller content with integrity checks the digest itself
    /// ([`verify_digest`]).
    ///
    /// One hop, and no fetch; which certificate answers for the signer is as
    /// [`validate`](Self::validate) says.
    pub async fn validate_interest(&self, interest: &Interest) -> InterestValidationOutcome {
        if let Some(refused) = self.unheld_person(&interest.name, false) {
            return InterestValidationOutcome::Invalid(refused);
        }
        let Some(sig_info) = interest.sig_info() else {
            return InterestValidationOutcome::Invalid(TrustError::InvalidSignature);
        };
        let Some(signed_region) = interest.signed_region() else {
            return InterestValidationOutcome::Invalid(TrustError::InvalidSignature);
        };
        let Some(sig_value) = interest.sig_value() else {
            return InterestValidationOutcome::Invalid(TrustError::InvalidSignature);
        };

        if sig_info.sig_type == ndn_packet::SignatureType::DigestSha256 {
            return InterestValidationOutcome::Invalid(not_public_key(
                "DigestSha256 (0)",
                DIGEST_NO_SIGNER,
            ));
        }
        if let Some(refused) = self.unanchored(&interest.name) {
            return InterestValidationOutcome::Invalid(refused);
        }

        let key_name: std::sync::Arc<Name> = match &sig_info.key_locator {
            Some(ndn_packet::KeyLocator::Name(n)) => std::sync::Arc::new((**n).clone()),
            Some(ndn_packet::KeyLocator::KeyDigest(digest)) => {
                match self.cert_cache.get_by_key_digest(digest) {
                    Some(cert) => std::sync::Arc::clone(&cert.name),
                    None => return InterestValidationOutcome::Pending,
                }
            }
            None => return InterestValidationOutcome::Invalid(TrustError::InvalidSignature),
        };

        let ctx = self.keyring.context_for(&interest.name);
        let cert = match self.cert_cache.get_any(&key_name) {
            Some((_, false)) => return self.walk_interest(interest, false).await,
            held => held.map(|(cert, _)| cert),
        };
        if !ctx.authorizes_hop(
            &interest.name,
            &key_name,
            cert.as_ref().map(|c| c.name.as_ref()),
        ) {
            return InterestValidationOutcome::Invalid(TrustError::SchemaMismatch);
        }
        if let Some(revoked) = revoked_signer(&ctx, &key_name, cert.as_ref()) {
            return InterestValidationOutcome::Invalid(revoked);
        }

        let Some(cert) = cert else {
            return InterestValidationOutcome::Pending;
        };

        if !cert.is_valid_at(now_ns()) {
            return InterestValidationOutcome::Invalid(TrustError::CertNotFound {
                name: format!("expired or not-yet-valid: {}", key_name),
            });
        }

        match verify_by_sig_type(
            sig_info.sig_type,
            &signed_region,
            sig_value,
            &cert.public_key,
        )
        .await
        {
            Ok(VerifyOutcome::Valid) => {
                match self.gate_interest(&self.signer_and_issuer(&ctx, &cert)) {
                    Ok(()) => InterestValidationOutcome::Valid,
                    Err(refused) => InterestValidationOutcome::Invalid(refused),
                }
            }
            Ok(VerifyOutcome::Invalid) => {
                InterestValidationOutcome::Invalid(TrustError::InvalidSignature)
            }
            Err(e) => InterestValidationOutcome::Invalid(e),
        }
    }
}

/// The refusal for a signer `ctx` revokes: its KeyLocator `key_name`, or the
/// certificate `cert` that resolved to (as the chain walk checks each hop).
fn revoked_signer(
    ctx: &SignedTrustContext,
    key_name: &Name,
    cert: Option<&Certificate>,
) -> Option<TrustError> {
    std::iter::once(key_name)
        .chain(cert.map(|c| c.name.as_ref()))
        .find(|n| ctx.is_revoked(n))
        .map(|n| TrustError::Revoked {
            name: n.to_string(),
            why: TrustError::REVOKED,
        })
}

/// The certificate a **self-signed** certificate Data carries for its own
/// signature: its KeyLocator resolves to the packet itself (it names the
/// certificate or its key) and its Content is the verifying key. Resolving
/// that key through the cert cache or a fetch would wait on the very packet
/// being validated -- a forwarder that fetched a root certificate while
/// resolving a chain parked it in its pending queue behind its own fetch until
/// both timed out. Trust in the key is a separate question: the chain walk
/// still rejects a self-signed certificate that is not an anchor (it signs
/// itself: a cycle).
pub(super) fn own_certificate(data: &Data, key_name: &Name) -> Option<Certificate> {
    if !crate::cert_cache::resolves_to(key_name, &data.name) {
        return None;
    }
    Certificate::decode(data).ok()
}

pub(crate) fn now_ns() -> u64 {
    use web_time::{SystemTime, UNIX_EPOCH};
    #[cfg(feature = "test-kit")]
    if let Some(now) = crate::test_kit::now_ns() {
        return now;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert_cache::Certificate;
    use crate::signer::{Ed25519Signer, Signer};
    use crate::trust_schema::{NamePattern, PatternComponent, SchemaRule};
    use bytes::Bytes;
    use ndn_packet::{Name, NameComponent};
    use std::sync::Arc;

    fn comp(s: &'static str) -> NameComponent {
        NameComponent::generic(Bytes::from_static(s.as_bytes()))
    }
    fn name1(c: &'static str) -> Name {
        Name::from_components([comp(c)])
    }

    async fn make_signed_data(
        signer: &Ed25519Signer,
        data_comp: &'static str,
        key_comp: &'static str,
    ) -> Bytes {
        use ndn_tlv::TlvWriter;

        let nc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, data_comp.as_bytes());
            w.finish()
        };
        let name_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &nc);
            w.finish()
        };

        let knc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, key_comp.as_bytes());
            w.finish()
        };
        let kname_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &knc);
            w.finish()
        };
        let kloc_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x1c, &kname_tlv);
            w.finish()
        };
        let stype_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x1b, &[5u8]); // SignatureSha256WithEd25519
            w.finish()
        };
        let sinfo_inner: Vec<u8> = stype_tlv.iter().chain(kloc_tlv.iter()).copied().collect();
        let sinfo_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x16, &sinfo_inner);
            w.finish()
        };

        let signed_region: Vec<u8> = name_tlv.iter().chain(sinfo_tlv.iter()).copied().collect();
        let sig = signer.sign(&signed_region).await.unwrap();

        let sval_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x17, &sig);
            w.finish()
        };
        let inner: Vec<u8> = signed_region
            .iter()
            .chain(sval_tlv.iter())
            .copied()
            .collect();
        let mut w = TlvWriter::new();
        w.write_tlv(0x06, &inner);
        w.finish()
    }

    fn open_schema(data_comp: &'static str, key_comp: &'static str) -> TrustSchema {
        let mut schema = TrustSchema::new();
        schema.add_rule(SchemaRule {
            data_pattern: NamePattern(vec![PatternComponent::Literal(comp(data_comp))]),
            key_pattern: NamePattern(vec![PatternComponent::Literal(comp(key_comp))]),
        });
        schema
    }

    #[tokio::test]
    async fn no_sig_info_returns_invalid() {
        // A Data with no SignatureInfo (just name + content)
        use ndn_tlv::TlvWriter;
        let nc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, b"test");
            w.finish()
        };
        let name_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &nc);
            w.finish()
        };
        let inner: Vec<u8> = name_tlv.to_vec();
        let data_bytes = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x06, &inner);
            w.finish()
        };
        let data = Data::decode(data_bytes).unwrap();

        let validator = Validator::new(TrustSchema::new());
        assert!(matches!(
            validator.validate(&data).await,
            ValidationResult::Invalid(_)
        ));
    }

    #[tokio::test]
    async fn schema_mismatch_returns_invalid() {
        let seed = [10u8; 32];
        let key_name = name1("key");
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let data_bytes = make_signed_data(&signer, "data", "key").await;
        let data = Data::decode(data_bytes).unwrap();

        // Schema only allows /other → /key, not /data → /key
        let mut schema = TrustSchema::new();
        schema.add_rule(SchemaRule {
            data_pattern: NamePattern(vec![PatternComponent::Literal(comp("other"))]),
            key_pattern: NamePattern(vec![PatternComponent::Literal(comp("key"))]),
        });

        let validator = Validator::new(schema);
        assert!(matches!(
            validator.validate(&data).await,
            ValidationResult::Invalid(_)
        ));
    }

    #[tokio::test]
    async fn no_cert_returns_pending() {
        let seed = [11u8; 32];
        let key_name = name1("key");
        let signer = Ed25519Signer::from_seed(&seed, key_name);
        let data_bytes = make_signed_data(&signer, "data", "key").await;
        let data = Data::decode(data_bytes).unwrap();

        let validator = Validator::new(open_schema("data", "key"));
        assert!(matches!(
            validator.validate(&data).await,
            ValidationResult::Pending
        ));
    }

    #[tokio::test]
    async fn valid_signature_returns_valid() {
        let seed = [12u8; 32];
        let key_name = name1("key");
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let data_bytes = make_signed_data(&signer, "data", "key").await;
        let data = Data::decode(data_bytes).unwrap();

        let vk_bytes = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let cert = Certificate {
            name: Arc::new(key_name),
            public_key: Bytes::copy_from_slice(&vk_bytes),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        let validator = Validator::new(open_schema("data", "key"));
        validator.cert_cache().insert(cert);

        assert!(matches!(
            validator.validate(&data).await,
            ValidationResult::Valid(_)
        ));
    }

    /// A key the context revokes signs nothing, even with its certificate
    /// still cached: single-hop validation judges the context's revocations
    /// as the chain walk does.
    #[tokio::test]
    async fn revoked_key_is_refused_with_cached_certificate() {
        let seed = [13u8; 32];
        let key_name = name1("key");
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let data = Data::decode(make_signed_data(&signer, "data", "key").await).unwrap();
        let vk_bytes = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let validator = Validator::new(open_schema("data", "key"));
        validator.cert_cache().insert(Certificate {
            name: Arc::new(key_name.clone()),
            public_key: Bytes::copy_from_slice(&vk_bytes),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });
        validator
            .adopt_context(Arc::new(
                SignedTrustContext::accept_all(name1("data")).with_revocation(key_name),
            ))
            .unwrap();

        assert!(matches!(
            validator.validate(&data).await,
            ValidationResult::Invalid(TrustError::Revoked { .. })
        ));
    }

    #[tokio::test]
    async fn expired_cert_returns_invalid() {
        let seed = [15u8; 32];
        let key_name = name1("key");
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let data_bytes = make_signed_data(&signer, "data", "key").await;
        let data = Data::decode(data_bytes).unwrap();

        let vk_bytes = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let cert = Certificate {
            name: Arc::new(key_name),
            public_key: Bytes::copy_from_slice(&vk_bytes),
            valid_from: 0,
            valid_until: 1, // expired in 1970
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        let validator = Validator::new(open_schema("data", "key"));
        validator.cert_cache().insert(cert);

        assert!(matches!(
            validator.validate(&data).await,
            ValidationResult::Invalid(_)
        ));
    }

    #[test]
    fn add_trust_anchor_from_did_bootstraps_anchor() {
        use crate::did::{cert_to_did_document, did_to_name};
        let key_name: Name = "/com/acme/alice/KEY/v=1/self".parse().unwrap();
        let cert = Certificate {
            name: Arc::new(key_name),
            public_key: Bytes::from(vec![7u8; 32]),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        let doc = cert_to_did_document(&cert, None);

        // Positive: the document's Ed25519 key becomes an ambient anchor.
        let validator = Validator::new(open_schema("data", "key"));
        assert!(validator.add_trust_anchor_from_did(&doc));
        let anchor_name = did_to_name(&doc.id).expect("doc.id is a did:ndn");
        assert!(validator.is_trust_anchor(&anchor_name));

        // Negative: a non-did:ndn id is rejected (no anchor installed).
        let mut foreign = doc.clone();
        foreign.id = "did:web:example.com".to_string();
        let v2 = Validator::new(open_schema("data", "key"));
        assert!(!v2.add_trust_anchor_from_did(&foreign));
    }

    #[test]
    fn n14_add_trust_anchor_rejects_invalid_validity_window() {
        let valid_key = name1("valid-anchor");
        let expired_key = name1("expired-anchor");
        let future_key = name1("future-anchor");
        let validator = Validator::new(open_schema("data", "key"));

        let valid = Certificate {
            name: Arc::new(valid_key.clone()),
            public_key: Bytes::from_static(&[1u8; 32]),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        assert!(validator.add_trust_anchor(valid));
        assert!(validator.is_trust_anchor(&valid_key));
        assert!(validator.cert_cache().get(&Arc::new(valid_key)).is_some());

        let expired = Certificate {
            name: Arc::new(expired_key.clone()),
            public_key: Bytes::from_static(&[2u8; 32]),
            valid_from: 0,
            valid_until: 1,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        assert!(!validator.add_trust_anchor(expired));
        assert!(!validator.is_trust_anchor(&expired_key));
        assert!(validator.cert_cache().get(&Arc::new(expired_key)).is_none());

        let future = Certificate {
            name: Arc::new(future_key.clone()),
            public_key: Bytes::from_static(&[3u8; 32]),
            valid_from: u64::MAX - 1,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        assert!(!validator.add_trust_anchor(future));
        assert!(!validator.is_trust_anchor(&future_key));
        assert!(validator.cert_cache().get(&Arc::new(future_key)).is_none());
    }

    /// Build a Data wire signed by `signer` with an explicit
    /// `SignatureType` code in the SignatureInfo.
    async fn make_signed_data_with_sig_type(
        signer: &dyn Signer,
        sig_type_code: u8,
        data_comp: &'static str,
        key_comp: &'static str,
    ) -> Bytes {
        use ndn_tlv::TlvWriter;
        let nc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, data_comp.as_bytes());
            w.finish()
        };
        let name_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &nc);
            w.finish()
        };
        let knc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, key_comp.as_bytes());
            w.finish()
        };
        let kname_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &knc);
            w.finish()
        };
        let kloc_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x1c, &kname_tlv);
            w.finish()
        };
        let stype_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x1b, &[sig_type_code]);
            w.finish()
        };
        let sinfo_inner: Vec<u8> = stype_tlv.iter().chain(kloc_tlv.iter()).copied().collect();
        let sinfo_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x16, &sinfo_inner);
            w.finish()
        };
        let signed_region: Vec<u8> = name_tlv.iter().chain(sinfo_tlv.iter()).copied().collect();
        let sig = signer.sign(&signed_region).await.unwrap();
        let sval_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x17, &sig);
            w.finish()
        };
        let inner: Vec<u8> = signed_region
            .iter()
            .chain(sval_tlv.iter())
            .copied()
            .collect();
        let mut w = TlvWriter::new();
        w.write_tlv(0x06, &inner);
        w.finish()
    }

    /// A certificate's key is public, so a symmetric MAC (HMAC-SHA-256 = 4,
    /// BLAKE3-keyed = 7) keyed with it proves nothing — anyone could compute
    /// it: refused as no public-key signature, never verified.
    #[tokio::test]
    async fn c02_mac_keyed_with_a_certificate_key_is_refused() {
        let key_bytes = [0x42u8; 32];
        let key_name = name1("mac-key");
        let hmac = crate::signer::HmacSha256Signer::new(&key_bytes, key_name.clone());
        let blake3 = crate::signer::Blake3KeyedSigner::new(key_bytes, key_name.clone());

        let validator = Validator::new(open_schema("data", "mac-key"));
        validator.cert_cache().insert(Certificate {
            name: Arc::new(key_name),
            public_key: Bytes::copy_from_slice(&key_bytes),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        for (signer, code) in [(&hmac as &dyn Signer, 4u8), (&blake3, 7)] {
            let data_bytes = make_signed_data_with_sig_type(signer, code, "data", "mac-key").await;
            let data = Data::decode(data_bytes).unwrap();
            match validator.validate(&data).await {
                ValidationResult::Invalid(TrustError::NotPublicKeySignature { .. }) => {}
                other => panic!("sig type {code}: a MAC must be refused, got: {other:?}"),
            }
        }
    }

    /// DigestSha256 reachable from `Validator::validate` (non-chain path).
    #[tokio::test]
    async fn c03_digest_sha256_data_validates_through_dispatch() {
        use ndn_tlv::TlvWriter;
        use sha2::{Digest, Sha256};

        let nc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, b"data");
            w.finish()
        };
        let name_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &nc);
            w.finish()
        };
        let stype_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x1b, &[0u8]); // SignatureType::DigestSha256
            w.finish()
        };
        let sinfo_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x16, &stype_tlv);
            w.finish()
        };
        let signed_region: Vec<u8> = name_tlv.iter().chain(sinfo_tlv.iter()).copied().collect();
        let digest = Sha256::digest(&signed_region);
        let sval_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x17, digest.as_slice());
            w.finish()
        };
        let inner: Vec<u8> = signed_region
            .iter()
            .chain(sval_tlv.iter())
            .copied()
            .collect();
        let mut w = TlvWriter::new();
        w.write_tlv(0x06, &inner);
        let data_bytes = w.finish();
        let data = Data::decode(data_bytes).unwrap();

        let validator = Validator::new(TrustSchema::new());
        match validator.validate(&data).await {
            ValidationResult::Valid(_) => {}
            other => {
                panic!("DigestSha256 not reachable on basic validate path; got: {other:?}")
            }
        }
    }

    /// Signed-Interest validation path returns `Valid` for a good signature.
    #[tokio::test]
    async fn c11_validate_signed_interest_returns_valid() {
        use ndn_packet::Interest;
        use ndn_packet::encode::InterestBuilder;

        let seed = [42u8; 32];
        let key_name = name1("ki");
        let pubkey = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();

        let cmd_name: Name = "/audit/c11/cmd".parse().unwrap();
        let app_params = bytes::Bytes::from_static(b"params");
        let wire = InterestBuilder::new(cmd_name)
            .app_parameters(app_params)
            .sign_sync(
                ndn_packet::SignatureType::SignatureEd25519,
                Some(&key_name),
                |region| {
                    use ed25519_dalek::Signer as _;
                    let sig = ed25519_dalek::SigningKey::from_bytes(&seed).sign(region);
                    bytes::Bytes::copy_from_slice(&sig.to_bytes())
                },
            );
        let interest = Interest::decode(wire).expect("signed Interest must decode");

        let mut schema = TrustSchema::new();
        schema.add_rule(SchemaRule {
            data_pattern: NamePattern(vec![PatternComponent::MultiCapture("_".into())]),
            key_pattern: NamePattern(vec![PatternComponent::MultiCapture("_".into())]),
        });
        let validator = Validator::new(schema);
        validator.cert_cache().insert(Certificate {
            name: Arc::new(key_name),
            public_key: bytes::Bytes::copy_from_slice(&pubkey),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        match validator.validate_interest(&interest).await {
            InterestValidationOutcome::Valid => {}
            other => panic!("signed Interest must validate; got: {other:?}"),
        }
    }

    /// Unsigned Interest must surface as `Invalid`, not bypass validation.
    #[tokio::test]
    async fn c11_unsigned_interest_returns_invalid() {
        use ndn_packet::Interest;
        use ndn_packet::encode::encode_interest;

        let cmd_name: Name = "/audit/c11/unsigned".parse().unwrap();
        let wire = encode_interest(&cmd_name, None);
        let interest = Interest::decode(wire).expect("plain Interest must decode");

        let validator = Validator::new(TrustSchema::new());
        match validator.validate_interest(&interest).await {
            InterestValidationOutcome::Invalid(_) => {}
            other => panic!("unsigned Interest must be Invalid; got: {other:?}"),
        }
    }

    /// Advertising sig type 1 (RSA) / 3 (ECDSA) with raw Ed25519 key
    /// bytes must surface as `InvalidKey` — the verifier is reached and
    /// rejects the malformed key, not silently dropped as unsupported.
    #[tokio::test]
    async fn c01_rsa_and_ecdsa_verifiers_are_wired() {
        let signer = Ed25519Signer::from_seed(&[0xFFu8; 32], name1("k"));
        let key_bytes = signer.public_key_bytes();

        let key_name = name1("k");
        let cert = Certificate {
            name: Arc::new(key_name.clone()),
            public_key: Bytes::copy_from_slice(&key_bytes),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureSha256WithRsa,
        };
        let validator = Validator::new(open_schema("data", "k"));
        validator.cert_cache().insert(cert);

        for sig_type_code in [1u8, 3u8] {
            let data_bytes =
                make_signed_data_with_sig_type(&signer, sig_type_code, "data", "k").await;
            let data = Data::decode(data_bytes).unwrap();
            match validator.validate(&data).await {
                ValidationResult::Invalid(TrustError::InvalidKey) => {}
                other => panic!(
                    "sig type {sig_type_code} with non-DER key must yield InvalidKey, got: {other:?}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn invalid_signature_returns_invalid() {
        // Sign with seed A but put seed B's public key in the cert cache
        let seed_a = [13u8; 32];
        let seed_b = [14u8; 32];
        let key_name = name1("key");
        let signer = Ed25519Signer::from_seed(&seed_a, key_name.clone());
        let data_bytes = make_signed_data(&signer, "data", "key").await;
        let data = Data::decode(data_bytes).unwrap();

        let wrong_pk = ed25519_dalek::SigningKey::from_bytes(&seed_b)
            .verifying_key()
            .to_bytes();
        let cert = Certificate {
            name: Arc::new(key_name),
            public_key: Bytes::copy_from_slice(&wrong_pk),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        };
        let validator = Validator::new(open_schema("data", "key"));
        validator.cert_cache().insert(cert);

        assert!(matches!(
            validator.validate(&data).await,
            ValidationResult::Invalid(_)
        ));
    }

    /// The memo answers only for the exact input that verified: other bytes,
    /// another key or another signature verify again (and fail); a failure
    /// is never kept; the set stays within its bound.
    #[tokio::test]
    async fn sig_memo_is_keyed_by_the_whole_input_and_bounded() {
        use crate::verifier::VerifyOutcome;
        let s = Ed25519Signer::from_seed(&[7; 32], name1("k"));
        let other = Ed25519Signer::from_seed(&[8; 32], name1("o"));
        let ty = ndn_packet::SignatureType::SignatureEd25519;
        let region = b"signed region".to_vec();
        let sig = s.sign(&region).await.unwrap();
        let pk = s.public_key_bytes();
        let memo = SigMemo::default();
        assert!(matches!(
            memo.verify(ty, &region, &sig, &pk).await,
            Ok(VerifyOutcome::Valid)
        ));
        assert_eq!(memo.len(), 1);
        assert!(matches!(
            memo.verify(ty, &region, &sig, &pk).await,
            Ok(VerifyOutcome::Valid)
        ));
        let mut altered = region.clone();
        altered[0] ^= 1;
        assert!(matches!(
            memo.verify(ty, &altered, &sig, &pk).await,
            Ok(VerifyOutcome::Invalid)
        ));
        assert!(!matches!(
            memo.verify(ty, &region, &sig, &other.public_key_bytes())
                .await,
            Ok(VerifyOutcome::Valid)
        ));
        let mut bad = sig.to_vec();
        bad[0] ^= 1;
        assert!(!matches!(
            memo.verify(ty, &region, &bad, &pk).await,
            Ok(VerifyOutcome::Valid)
        ));
        assert_eq!(memo.len(), 1, "no failure is kept");
        for i in 0..SigMemo::MAX + 3 {
            let r = i.to_be_bytes();
            let sig = s.sign(&r).await.unwrap();
            memo.verify(ty, &r, &sig, &pk).await.unwrap();
            assert!(memo.len() <= SigMemo::MAX);
        }
    }
}
