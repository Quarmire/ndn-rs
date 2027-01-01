use portable_atomic::AtomicU64;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ndn_runtime::Runtime;
use smallvec::SmallVec;
use tokio::sync::Mutex;
// `web_time::Instant` proxies to `performance.now()` on wasm; the tokio
// timer wheel panics on `wasm32-unknown-unknown`.
use tracing::{Instrument, debug, field, trace, warn};
use web_time::Instant;

/// Running counts of Data-validation outcomes — the security "status" signal a
/// dashboard or `/status` endpoint reads. Cheap atomics; read via
/// [`ValidationStage::stats`].
#[derive(Default, Debug)]
pub struct ValidationStats {
    pub valid: AtomicU64,
    pub invalid: AtomicU64,
    pub pending: AtomicU64,
    pub dropped_timeout: AtomicU64,
}

use crate::observability::targets as t;

use crate::pipeline::{Action, DecodedPacket, DropReason, PacketContext};
use crate::stages::decode::ReadOnlyTag;
use ndn_packet::{Name, Refusal};
use ndn_security::safe_data::TrustPath;
use ndn_security::{TrustError, ValidationResult, Validator};
use ndn_transport::FaceId;

/// What one Data's certificates cost so far. It ends without a clock: they may come at once.
#[derive(Default)]
struct Asked {
    /// Those of which this Data's own walk refused a copy. Each is fetched once more, as a
    /// fetching walk does (trust-context.md §6.5 rule 5): it may have been altered on the way.
    /// A copy that another Data's walk threw away counts against that one only.
    refused: SmallVec<[Arc<Name>; 1]>,
    fetches: u32,
}

/// The fetches for one Data. A chain is some hops long; more are for those whose certificate
/// others' forged Data threw away before their turn.
const FETCHES_AT_MOST: u32 = 32;

impl Asked {
    /// A walk names `missing`, a copy of which it `refused` itself or not. Whether to fetch it.
    fn again(&mut self, missing: &Arc<Name>, refused: bool) -> bool {
        if refused {
            if self.refused.contains(missing) {
                return false;
            }
            self.refused.push(Arc::clone(missing));
        }
        self.fetches += 1;
        self.fetches <= FETCHES_AT_MOST
    }
}

struct PendingEntry {
    ctx: PacketContext,
    needed_cert: Arc<Name>,
    asked: Asked,
    deadline: Instant,
    byte_size: usize,
    /// The fetch of `needed_cert` asked when it was parked (none is when the
    /// validator has no fetcher): set once it brought it.
    fetched: Option<Arc<AtomicBool>>,
}

enum DrainResult {
    /// The awaited cert landed; re-validate. Carries the entry's original
    /// deadline, and what was asked, so a re-queue (next missing hop) extends
    /// neither.
    Ready(Box<PacketContext>, Instant, Asked),
    /// The awaited cert is known absent where it was fetched: a final
    /// verdict on the Data.
    Absent(Box<PacketContext>, Arc<Name>),
    /// The entry's deadline passed with the awaited cert (the second name)
    /// still missing: the Data (the first) is dropped. `true`: a fetch of
    /// the cert was asked.
    Timeout(Arc<Name>, Arc<Name>, bool),
}

struct PendingQueue {
    entries: VecDeque<PendingEntry>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    default_timeout: Duration,
}

pub struct PendingQueueConfig {
    pub max_entries: usize,
    pub max_bytes: usize,
    pub timeout: Duration,
}

impl Default for PendingQueueConfig {
    fn default() -> Self {
        Self {
            max_entries: 256,
            max_bytes: 4 * 1024 * 1024,
            timeout: Duration::from_secs(4),
        }
    }
}

impl PendingQueue {
    fn new(config: &PendingQueueConfig) -> Self {
        Self {
            entries: VecDeque::new(),
            total_bytes: 0,
            max_entries: config.max_entries,
            max_bytes: config.max_bytes,
            default_timeout: config.timeout,
        }
    }

    fn deadline_from(&self, now: Instant) -> Instant {
        // Monotonic deadline anchored to the runtime clock (deterministic under a
        // virtual runtime). (ndn-lab slice 0c.)
        now + self.default_timeout
    }

    fn push(
        &mut self,
        ctx: PacketContext,
        asked: Asked,
        needed_cert: Arc<Name>,
        deadline: Instant,
        fetched: Option<Arc<AtomicBool>>,
    ) {
        let byte_size = ctx.raw_bytes.len();

        while self.entries.len() >= self.max_entries
            || (self.total_bytes + byte_size > self.max_bytes && !self.entries.is_empty())
        {
            if let Some(evicted) = self.entries.pop_front() {
                self.total_bytes -= evicted.byte_size;
                debug!(target: t::SECURITY, "validation pending queue: evicted oldest entry");
            }
        }

        self.total_bytes += byte_size;
        self.entries.push_back(PendingEntry {
            ctx,
            needed_cert,
            asked,
            deadline,
            fetched,
            byte_size,
        });
    }

    fn drain_ready(&mut self, validator: &Validator, now: Instant) -> Vec<DrainResult> {
        let mut results = Vec::new();
        let mut i = 0;

        while i < self.entries.len() {
            let entry = &self.entries[i];

            if now >= entry.deadline {
                let entry = self.entries.remove(i).unwrap();
                self.total_bytes -= entry.byte_size;
                debug!(target: t::SECURITY, "validation pending queue: timeout");
                let name = match &entry.ctx.packet {
                    DecodedPacket::Data(d) => Arc::clone(&d.name),
                    _ => Arc::new(Name::root()),
                };
                let asked = entry.fetched.is_some();
                results.push(DrainResult::Timeout(name, entry.needed_cert, asked));
                continue;
            }

            // The KeyLocator names a key: the Data is ready once a
            // certificate of it is cached — of any validity, as the durable
            // walk takes it (`Validator::validate_durable_cached`) — or once
            // the validator refused the certificate that answered the fetch
            // (re-validating then yields that verdict, not a timeout). So it
            // is if the fetch brought it and it is gone again, thrown away by
            // the walk of other Data: nobody fetches it, and validating asks
            // for it anew.
            let came = |fetched: &Arc<AtomicBool>| fetched.load(Ordering::Acquire);
            if validator.can_resolve_durable(&entry.needed_cert)
                || entry.fetched.as_ref().is_some_and(came)
            {
                let entry = self.entries.remove(i).unwrap();
                self.total_bytes -= entry.byte_size;
                let ctx = Box::new(entry.ctx);
                results.push(DrainResult::Ready(ctx, entry.deadline, entry.asked));
                continue;
            }

            // Every source the cert's fetch asked answered that it is not to
            // be had there (a NoRoute Nack, or a refusal of what it served):
            // the Data cannot be verified now, so it is refused
            // `unverifiable` — not final, the consumer asks again after the
            // back-off — instead of waiting out its deadline. A fetch that
            // timed out never says so; the network may only be slow.
            if validator
                .cert_fetcher()
                .is_some_and(|f| f.known_absent(&entry.needed_cert, Some(entry.ctx.face_id.0)))
            {
                let entry = self.entries.remove(i).unwrap();
                self.total_bytes -= entry.byte_size;
                results.push(DrainResult::Absent(Box::new(entry.ctx), entry.needed_cert));
                continue;
            }

            i += 1;
        }

        results
    }
}

/// Validates inbound Data against the engine [`Validator`].
///
/// Data is judged by the **durable** rule
/// ([`Validator::validate_durable_cached`]): its verdict never depends on a
/// clock — an expired certificate or anchor does not refuse it (unless the
/// key's role is listed in DataRequiresCut); a key's authority ends by a
/// revocation in the trust context, and a key revoked with a cut keeps the
/// packets its cut accepts (bound to its public key and, with a manifest,
/// to the listed bytes; with tips, accepted by name below a tip and the tip
/// entry by its signed-region digest — what lies below a tip is bound by
/// the data layer's chain test, not here). (Signed Interests and commands
/// stay live: they are judged elsewhere, against now.)
///
/// A cut-manifest packet the verdict needs is handled exactly as a missing
/// certificate: the walk names it (its full name), the Data is parked and
/// the packet fetched by full name.
///
/// Validation on the pipeline is **cache-only**: awaiting a network cert
/// fetch inline would stall the very pipeline that
/// must deliver the cert's Data. A missing cert instead parks the Data in a
/// bounded pending queue and spawns a fetch through the validator's
/// [`CertFetcher`](ndn_security::CertFetcher) (attached after engine build, see
/// `ndn_app::install_engine_cert_fetcher`); the drain task re-validates once
/// the cert is cached, walking one missing hop at a time, refuses the Data as
/// `unverifiable` (refused for now, not final: see
/// [`Refusal::is_final`](ndn_packet::Refusal::is_final)) once the fetcher
/// knows the cert absent everywhere it asked
/// ([`CertFetcher::known_absent`](ndn_security::CertFetcher::known_absent)),
/// and drops it when its original deadline passes. The fetcher dedups
/// concurrent requests and backs off after a failure, every re-queue keeps the
/// original deadline, and one refused twice by the Data's own walk is not asked
/// for again, so neither a missing cert nor one refused each time it comes can
/// loop or amplify.
/// A name no certificate is fetched by
/// ([`check_fetchable`](ndn_security::check_fetchable): one under
/// `/localhost` or `/localhop`, or that is no key's, certificate's or full
/// name) is never asked for: the Data naming it is refused `unverifiable` at
/// once.
///
/// A cached certificate copy whose own signature its issuer's key does not
/// verify (altered on the way, e.g. fetched through a transit namespace) is
/// evicted by the walk and named missing, never left to refuse the genuine
/// Data its key signed: that Data is parked and the certificate fetched
/// again, as above (trust-context.md §6.5), and refused `unverifiable` if that
/// copy is refused too. Data this stage refuses is never
/// cached: [`CsInsertStage`](crate::stages::CsInsertStage) admits only Data
/// it verified.
pub struct ValidationStage {
    pub validator: Option<Arc<Validator>>,
    pending: Arc<Mutex<PendingQueue>>,
    /// Told when Data was queued (after it is in the queue).
    queued: tokio::sync::Notify,
    /// Told when a certificate's fetch ended, well or not.
    fetched: Arc<tokio::sync::Notify>,
    pub runtime: Arc<dyn Runtime>,
    stats: Arc<ValidationStats>,
    /// Namespaces carried in transit, unvalidated (see [`crate::transit`]).
    transit: Arc<crate::transit::TransitPrefixes>,
    /// The missing fetcher was warned of (once per stage: each parked Data
    /// says so at debug).
    unfetched_said: AtomicBool,
}

impl ValidationStage {
    pub fn new(
        validator: Option<Arc<Validator>>,
        config: PendingQueueConfig,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        Self {
            validator,
            pending: Arc::new(Mutex::new(PendingQueue::new(&config))),
            queued: tokio::sync::Notify::new(),
            fetched: Arc::default(),
            runtime,
            stats: Arc::new(ValidationStats::default()),
            transit: Arc::default(),
            unfetched_said: AtomicBool::new(false),
        }
    }

    /// Carry the namespaces in `transit` unvalidated.
    pub fn with_transit(mut self, transit: Arc<crate::transit::TransitPrefixes>) -> Self {
        self.transit = transit;
        self
    }

    pub fn disabled() -> Self {
        Self {
            validator: None,
            pending: Arc::new(Mutex::new(
                PendingQueue::new(&PendingQueueConfig::default()),
            )),
            queued: tokio::sync::Notify::new(),
            fetched: Arc::default(),
            runtime: ndn_runtime::default_runtime(),
            stats: Arc::new(ValidationStats::default()),
            transit: Arc::default(),
            unfetched_said: AtomicBool::new(false),
        }
    }

    /// Kick off a background fetch of what a walk named missing — a
    /// certificate, or a cut-manifest packet by its full name
    /// ([`CertFetcher::fetch_missing`](ndn_security::CertFetcher::fetch_missing)) —
    /// through the validator's fetcher, if one is attached: routed by the
    /// FIB and, where the fetcher can, also asked of `in_face`, the
    /// neighbour that delivered the Data waiting on it (a producer serves its
    /// own issuer chain). Never awaited on the pipeline.
    ///
    /// The fetch asked, if any, set once it brought what is missing; an error
    /// says why the fetcher never asks for that name
    /// ([`check_fetchable`](ndn_security::check_fetchable)), so nothing is
    /// gained by waiting.
    pub(crate) fn request_cert(
        &self,
        validator: &Validator,
        cert_name: &Arc<Name>,
        in_face: FaceId,
    ) -> Result<Option<Arc<AtomicBool>>, TrustError> {
        if let Some(fetcher) = validator.cert_fetcher() {
            ndn_security::check_fetchable(cert_name)?;
            let fetcher = Arc::clone(fetcher);
            let cn = Arc::clone(cert_name);
            let fetched = Arc::clone(&self.fetched);
            let came = Arc::new(AtomicBool::new(false));
            let brought = Arc::clone(&came);
            self.runtime.spawn(Box::pin(async move {
                if fetcher.fetch_missing(&cn, Some(in_face.0)).await.is_ok() {
                    brought.store(true, Ordering::Release);
                }
                fetched.notify_one();
            }));
            return Ok(Some(came));
        }
        if !self.unfetched_said.swap(true, Ordering::Relaxed) {
            warn!(target: t::SECURITY, cert=%cert_name, "validation: a certificate is not cached and nothing fetches it: this forwarder's validator has no certificate fetcher, so no Interest for a missing certificate is sent, and Data waiting on one is dropped at its deadline unless the certificate arrives another way. The host attaches a fetcher once it has built the engine (ndn_app::install_engine_cert_fetcher)");
        } else {
            debug!(target: t::SECURITY, cert=%cert_name, "validation: not cached, and nothing fetches it (no certificate fetcher)");
        }
        Ok(None)
    }

    /// Refuse Data whose signer is named by a name nothing is fetched by.
    fn refuse_unfetchable(&self, ctx: PacketContext, why: &TrustError) -> Action {
        self.stats.invalid.fetch_add(1, Ordering::Relaxed);
        warn!(target: t::SECURITY, name=ctx.name.as_deref().map(field::display), error=%why, "validation: REFUSED — unverifiable: the certificate its signature or chain names can never be fetched");
        Action::Refuse(ctx, Refusal::Unverifiable)
    }

    /// The running validation counters (security status / audit dashboard signal).
    pub fn stats(&self) -> Arc<ValidationStats> {
        Arc::clone(&self.stats)
    }

    pub async fn process(&self, mut ctx: PacketContext) -> Action {
        let Some(validator) = &self.validator else {
            // No validator configured: this Data was never SUBJECT to
            // validation, which is not the same as having failed it. Say so
            // explicitly so downstream stages can tell the two apart.
            //
            // `verified` stays false -- nothing checked the signature -- but
            // `CsInsertStage` may still admit, matching NFD: a forwarder does
            // not validate, and the consumer validates for itself (which is
            // exactly what the previous comment here argued, while the code
            // did the opposite). Treating the two as one silently disabled the
            // Content Store whenever `[security] profile = "disabled"`.
            ctx.validation_not_configured = true;
            return Action::Satisfy(ctx);
        };

        let data = match &ctx.packet {
            DecodedPacket::Data(d) => d,
            _ => return Action::Satisfy(ctx),
        };

        // A namespace in transit (served for devices of a namespace this
        // forwarder does not hold) is forwarded unvalidated: `verified`
        // stays false, so it is never cached; its consumers validate it. A
        // namespace held here is validated whatever the transit marks say.
        if self.transit.covers(&data.name)
            && validator
                .keyring()
                .context_for(&data.name)
                .namespace()
                .is_empty()
        {
            trace!(target: t::SECURITY, name=%data.name, "validation: in transit (a served namespace not held here), forwarded unvalidated");
            return Action::Satisfy(ctx);
        }

        // The `validate` span: inputs (name / signature type / signing key) and the
        // verdict + reason + latency. Zero-cost without a subscriber; under the
        // NDN-native OTLP layer it becomes an Interest-able, signed, cached span —
        // both a security trace and a tamper-evident audit record.
        let started = Instant::now();
        let name = data.name.clone();
        let sig_type = data.sig_info().map(|si| si.sig_type);
        let key: Option<Arc<Name>> = data.sig_info().and_then(|si| si.key_locator_name());
        let span = tracing::info_span!(
            target: t::SECURITY, "validate",
            name = %name,
            sig_type = ?sig_type,
            key = ?key.as_deref(),
            outcome = field::Empty,
            reason = field::Empty,
            elapsed_us = field::Empty,
        );

        // ndn-rs validates everything, including /localhost mgmt responses
        // (signed with DigestSha256). NFD reaches the same effect via an
        // explicit `m_localhostValidator` allowlist.
        //
        // The trust epoch (revocations, suspect marks) is read BEFORE the
        // context is consulted, so a revoking update or mark that the check
        // below did not see moves it.
        let epoch = validator.trust_epoch();
        let (result, missing, refused) = validator
            .validate_durable_cached_told(data)
            .instrument(span.clone())
            .await;
        span.record("elapsed_us", started.elapsed().as_micros() as u64);
        match (result, missing) {
            (ValidationResult::Valid(safe), _) => {
                span.record("outcome", "valid");
                self.stats.valid.fetch_add(1, Ordering::Relaxed);
                trace!(target: t::SECURITY, name=%name, "validation: valid");
                if matches!(safe.trust_path(), TrustPath::ReadContext { .. }) {
                    ctx.tags.insert(ReadOnlyTag);
                }
                ctx.verified = true;
                ctx.revocation_epoch = Some(epoch);
                Action::Satisfy(ctx)
            }
            (ValidationResult::Pending, Some(cert_name)) => {
                let fetched = match self.request_cert(validator, &cert_name, ctx.face_id) {
                    Ok(fetched) => fetched,
                    Err(why) => {
                        span.record("outcome", "invalid");
                        span.record("reason", Refusal::Unverifiable.as_str());
                        return self.refuse_unfetchable(ctx, &why);
                    }
                };
                span.record("outcome", "pending");
                span.record("reason", "awaiting-cert");
                self.stats.pending.fetch_add(1, Ordering::Relaxed);
                debug!(target: t::SECURITY, name=%name, cert=%cert_name, "validation: pending, awaiting certificate (queued)");

                let now = self.runtime.now();
                let mut pending = self.pending.lock().await;
                let deadline = pending.deadline_from(now);
                let mut asked = Asked::default();
                asked.again(&cert_name, refused);
                pending.push(ctx, asked, cert_name, deadline, fetched);
                self.queued.notify_one();
                Action::Drop(DropReason::ValidationPending)
            }
            // `validate_durable_cached` names the missing certificate of every
            // pending walk, so this never happens; were it to, the Data has
            // no verdict, and Data without a verdict is refused to nobody.
            (ValidationResult::Pending, None) => Action::Drop(DropReason::ValidationFailed),
            (ValidationResult::Invalid(e), _) => {
                let (refusal, what) = invalid_reason(&e);
                span.record("outcome", "invalid");
                span.record("reason", refusal.as_str());
                self.stats.invalid.fetch_add(1, Ordering::Relaxed);
                warn!(target: t::SECURITY, name=%name, error=%e, "validation: {what}");
                Action::Refuse(ctx, refusal)
            }
        }
    }

    /// Resolves once Data waits for a certificate, at once if some does (one
    /// waiter: the drain task). The notice comes after the Data is queued and is
    /// kept, so one of the two is seen.
    pub(crate) async fn data_waits(&self) {
        while self.pending.lock().await.entries.is_empty() {
            self.queued.notified().await;
        }
    }

    /// Resolves once the fetch of a certificate has ended since the last time it
    /// resolved: what waits for it is looked at now.
    pub(crate) async fn fetch_ended(&self) {
        self.fetched.notified().await;
    }

    pub async fn drain_pending(&self) -> Vec<Action> {
        let Some(validator) = &self.validator else {
            return Vec::new();
        };

        let now = self.runtime.now();
        let results = self.pending.lock().await.drain_ready(validator, now);
        let mut actions = Vec::with_capacity(results.len());

        for result in results {
            match result {
                DrainResult::Timeout(name, cert, fetched) => {
                    self.stats.dropped_timeout.fetch_add(1, Ordering::Relaxed);
                    if fetched {
                        warn!(target: t::SECURITY, name=%name, cert=%cert, "validation: DROPPED — cert fetch timed out: no source answered for the certificate before the Data's deadline");
                    } else {
                        warn!(target: t::SECURITY, name=%name, cert=%cert, "validation: DROPPED — the certificate never came, and nothing fetched it: this forwarder's validator had no certificate fetcher (the host attaches one with ndn_app::install_engine_cert_fetcher)");
                    }
                    actions.push(Action::Drop(DropReason::ValidationTimeout));
                }
                DrainResult::Absent(ctx, cert) => {
                    self.stats.invalid.fetch_add(1, Ordering::Relaxed);
                    warn!(target: t::SECURITY, cert=%cert, "validation: REFUSED for now — unverifiable: every source asked for the signing certificate had none (or served one refused); the consumer may retry after the fetch back-off");
                    actions.push(Action::Refuse(*ctx, Refusal::Unverifiable));
                }
                DrainResult::Ready(ctx, deadline, mut asked) => {
                    let mut ctx = *ctx;
                    let data = match &ctx.packet {
                        DecodedPacket::Data(d) => d,
                        _ => {
                            actions.push(Action::Satisfy(ctx));
                            continue;
                        }
                    };
                    let epoch = validator.trust_epoch();
                    let (result, missing, refused) =
                        validator.validate_durable_cached_told(data).await;
                    match (result, missing) {
                        (ValidationResult::Valid(safe), _) => {
                            if matches!(safe.trust_path(), TrustPath::ReadContext { .. }) {
                                ctx.tags.insert(ReadOnlyTag);
                            }
                            self.stats.valid.fetch_add(1, Ordering::Relaxed);
                            trace!(target: t::SECURITY, name=%data.name, "validation: re-validated after cert fetch");
                            ctx.verified = true;
                            ctx.revocation_epoch = Some(epoch);
                            actions.push(Action::Satisfy(ctx));
                        }
                        // The next hop up the chain is missing: fetch it and wait
                        // again, under the entry's ORIGINAL deadline (the walk is
                        // bounded by the validator's max chain depth, and the
                        // deadline bounds the whole resolution).
                        (ValidationResult::Pending, Some(next)) if !asked.again(&next, refused) => {
                            self.stats.invalid.fetch_add(1, Ordering::Relaxed);
                            let fetches = asked.fetches;
                            warn!(target: t::SECURITY, name=%data.name, cert=%next, fetches, "validation: REFUSED for now — unverifiable: its signature, or the certificate's own, did not verify by either copy of the certificate, or others' forged Data had it thrown away each time");
                            actions.push(Action::Refuse(ctx, Refusal::Unverifiable));
                        }
                        (ValidationResult::Pending, Some(next)) if now < deadline => {
                            debug!(target: t::SECURITY, name=%data.name, cert=%next, "validation: next cert in chain missing, re-queuing");
                            match self.request_cert(validator, &next, ctx.face_id) {
                                Ok(fetched) => {
                                    let mut pending = self.pending.lock().await;
                                    pending.push(ctx, asked, next, deadline, fetched);
                                }
                                Err(why) => actions.push(self.refuse_unfetchable(ctx, &why)),
                            }
                        }
                        (ValidationResult::Pending, _) => {
                            self.stats.dropped_timeout.fetch_add(1, Ordering::Relaxed);
                            warn!(target: t::SECURITY, name=%data.name, "validation: DROPPED — still no cert after fetch");
                            actions.push(Action::Drop(DropReason::ValidationFailed));
                        }
                        (ValidationResult::Invalid(e), _) => {
                            let (refusal, what) = invalid_reason(&e);
                            self.stats.invalid.fetch_add(1, Ordering::Relaxed);
                            warn!(target: t::SECURITY, name=%data.name, error=%e, "validation: {what} (after cert fetch)");
                            actions.push(Action::Refuse(ctx, refusal));
                        }
                    }
                }
            }
        }

        actions
    }
}

/// An `Invalid` verdict as the refusal the local downstreams are told (also
/// the span's `reason`) and the log line's wording: a revoked key or a
/// schema refusal is not a forged signature.
pub(crate) fn invalid_reason(e: &TrustError) -> (Refusal, &'static str) {
    match e {
        TrustError::Revoked { .. } => (
            Refusal::Revoked,
            "REFUSED — certificate revoked in trust context",
        ),
        TrustError::Lapsed { .. } => (
            Refusal::Revoked,
            "REFUSED — certificate expired by this node's clock and its role needs a cut \
             (DataRequiresCut)",
        ),
        TrustError::Suspected { .. } => (
            Refusal::Revoked,
            "REFUSED — signing key (or an issuer on its chain) is marked suspected (lost) on this \
             node, and the Data was not first verified here before the mark",
        ),
        TrustError::InvalidSignature
        | TrustError::InvalidKey
        | TrustError::NotPublicKeySignature { .. } => {
            (Refusal::BadSignature, "FAILED — forged/invalid signature")
        }
        TrustError::SchemaMismatch | TrustError::CertNotAuthorized { .. } => (
            Refusal::Schema,
            "REFUSED — not authorized by the trust schema",
        ),
        TrustError::UntrustedSelfSigned { .. } => (
            Refusal::UntrustedRoot,
            "REFUSED — chain ends at a self-signed certificate that is not a trust anchor",
        ),
        TrustError::NoTrustAnchors { .. } => (
            Refusal::UntrustedRoot,
            "REFUSED — no trust anchor configured (profile \"default\" without a security manager \
             fails closed): configure trust anchors, or choose profile \"accept-signed\" or \
             \"disabled\" explicitly",
        ),
        TrustError::PersonalNamespaceNotHeld { .. } => (
            Refusal::UntrustedRoot,
            "REFUSED — in a person's self-certifying namespace (/user/<0xA1>) this forwarder does \
             not hold: only that namespace's own trust context vouches for its names; adopt it \
             by name (its anchor link) first",
        ),
        TrustError::ExpectedContextRefused { .. } => (
            Refusal::Context,
            "REFUSED — trust context does not meet the adoption/update expectation",
        ),
        _ => (Refusal::Chain, "FAILED — certificate chain rejected"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use ndn_packet::{Data, SignatureType, encode::DataBuilder};
    use ndn_security::{TrustSchema, Validator};
    use ndn_transport::FaceId;

    use super::*;

    #[tokio::test]
    async fn d13_localhost_data_with_bogus_digest_is_dropped() {
        let validator = Arc::new(Validator::new(TrustSchema::accept_all()));
        let validation = ValidationStage::new(
            Some(validator),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );

        let wire = DataBuilder::new(
            ndn_packet::name!("/localhost/nfd/status/general"),
            b"forged",
        )
        .sign_sync(SignatureType::DigestSha256, None, |_| {
            Bytes::from_static(&[0u8; 32])
        });
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(1), 0);
        ctx.name = Some(Arc::clone(&data.name));
        ctx.packet = DecodedPacket::Data(Box::new(data));

        let action = validation.process(ctx).await;
        assert!(
            matches!(action, Action::Refuse(_, Refusal::BadSignature)),
            "/localhost Data must go through validation instead of bypassing it"
        );
    }

    /// A Data whose signature names no usable signing key — here a
    /// KeyDigest locator no cached certificate answers (a Data with no
    /// KeyLocator at all does not even decode) — can never be verified: it
    /// is refused `bad-signature` (172), a final verdict, never
    /// `unverifiable` (176), which would have consumers retry it.
    #[tokio::test]
    async fn data_naming_no_usable_signing_key_is_refused_bad_signature() {
        use ndn_packet::tlv_type as tt;

        let validator = Arc::new(Validator::new(TrustSchema::accept_all()));
        let validation = ValidationStage::new(
            Some(validator),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_nested(tt::DATA, |w| {
            w.write_nested(tt::NAME, |w| w.write_tlv(tt::NAME_COMPONENT, b"doc"));
            w.write_tlv(tt::CONTENT, b"x");
            w.write_nested(tt::SIGNATURE_INFO, |w| {
                w.write_tlv(tt::SIGNATURE_TYPE, &[5]);
                w.write_nested(tt::KEY_LOCATOR, |w| w.write_tlv(tt::KEY_DIGEST, &[9u8; 32]));
            });
            w.write_tlv(tt::SIGNATURE_VALUE, &[0u8; 64]);
        });
        let wire = w.finish();
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(1), 0);
        ctx.name = Some(Arc::clone(&data.name));
        ctx.packet = DecodedPacket::Data(Box::new(data));

        let action = validation.process(ctx).await;
        assert!(matches!(action, Action::Refuse(_, Refusal::BadSignature)));
    }

    use ndn_packet::Name;
    use ndn_security::{CertFetcher, Certificate, Ed25519Signer, FetchFn, Signer};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn ctx_for(wire: Bytes) -> PacketContext {
        let data = Data::decode(wire.clone()).unwrap();
        let mut ctx = PacketContext::new(wire, FaceId(1), 0);
        ctx.name = Some(Arc::clone(&data.name));
        ctx.packet = DecodedPacket::Data(Box::new(data));
        ctx
    }

    fn signed_data(name: &str, signer: &Ed25519Signer) -> Bytes {
        DataBuilder::new(n(name), b"payload").sign_sync(
            SignatureType::SignatureEd25519,
            Some(signer.key_name()),
            |region| signer.sign_sync(region).unwrap(),
        )
    }

    /// Validator anchored at `root`, with a fetcher answering from `served`
    /// (name → cert Data wire), `unserved` for any other name, and counting
    /// every fetch attempt.
    fn validator_with_fetcher(
        root: &Ed25519Signer,
        served: HashMap<Name, Bytes>,
        unserved: ndn_security::FetchMiss,
    ) -> (Arc<Validator>, Arc<AtomicUsize>) {
        let validator = Arc::new(Validator::new(TrustSchema::accept_all()));
        validator.add_trust_anchor(Certificate {
            name: Arc::new(root.key_name().clone()),
            public_key: Bytes::copy_from_slice(&root.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        });
        let fetches = Arc::new(AtomicUsize::new(0));
        let f = Arc::clone(&fetches);
        let fetch_fn: FetchFn = Arc::new(move |name: Name| {
            f.fetch_add(1, Ordering::Relaxed);
            let data = served.get(&name).map(|w| Data::decode(w.clone()).unwrap());
            Box::pin(async move { data.ok_or(unserved) })
        });
        let fetcher = Arc::new(CertFetcher::new(
            validator.cert_cache_arc(),
            fetch_fn,
            Duration::from_secs(1),
        ));
        assert!(validator.set_cert_fetcher(fetcher).is_ok());
        (validator, fetches)
    }

    async fn wait_cached(validator: &Validator, name: &Name) {
        let name = Arc::new(name.clone());
        for _ in 0..200 {
            if validator.cert_cache().get(&name).is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("cert {name} never fetched");
    }

    /// What is logged at `warn` while the guard lives.
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Capture {
        fn warnings() -> (Self, tracing::subscriber::DefaultGuard) {
            let capture = Self::default();
            let writer = capture.clone();
            let guard = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_writer(move || writer.clone())
                    .with_ansi(false)
                    .with_max_level(tracing::Level::WARN)
                    .finish(),
            );
            (capture, guard)
        }

        fn said(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Data → leaf cert → mid cert → anchor, with neither cert cached: the
    /// stage fetches the leaf off the hot path, re-queues for the mid cert
    /// (next hop) under the same deadline, then validates — one fetch per cert.
    #[tokio::test]
    async fn pending_data_validates_after_fetching_each_missing_hop() {
        let root = Ed25519Signer::from_seed(&[1; 32], n("/t/KEY/root"));
        let mid = Ed25519Signer::from_seed(&[2; 32], n("/t/mid/KEY/m/root/v1"));
        let leaf = Ed25519Signer::from_seed(&[3; 32], n("/t/leaf/KEY/l/mid/v1"));
        let mid_cert = ndn_security::encode_cert_data(
            mid.key_name(),
            &mid.public_key_bytes(),
            &root,
            0,
            u64::MAX,
        )
        .await
        .unwrap();
        let leaf_cert = ndn_security::encode_cert_data(
            leaf.key_name(),
            &leaf.public_key_bytes(),
            &mid,
            0,
            u64::MAX,
        )
        .await
        .unwrap();
        let served = HashMap::from([
            (mid.key_name().clone(), mid_cert),
            (leaf.key_name().clone(), leaf_cert),
        ]);
        let (validator, fetches) =
            validator_with_fetcher(&root, served, ndn_security::FetchMiss::Unanswered);
        let stage = ValidationStage::new(
            Some(Arc::clone(&validator)),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );

        let action = stage
            .process(ctx_for(signed_data("/t/leaf/photo", &leaf)))
            .await;
        assert!(matches!(
            action,
            Action::Drop(DropReason::ValidationPending)
        ));

        wait_cached(&validator, leaf.key_name()).await;
        assert!(
            stage.drain_pending().await.is_empty(),
            "mid cert still missing: re-queued, not resolved"
        );
        wait_cached(&validator, mid.key_name()).await;
        let actions = stage.drain_pending().await;
        assert!(
            matches!(actions.as_slice(), [Action::Satisfy(ctx)] if ctx.verified),
            "Data must validate once its whole chain is fetched"
        );
        assert_eq!(fetches.load(Ordering::Relaxed), 2);
    }

    /// A cert nobody answers for (no answer in time, which says nothing
    /// about whether it exists): every Data naming it is parked, ONE fetch
    /// goes out (dedup + negative cache — no per-packet retry storm), and each
    /// Data is dropped by timeout once its deadline passes, refused to nobody.
    #[tokio::test]
    async fn missing_cert_times_out_without_retry_storm() {
        let root = Ed25519Signer::from_seed(&[1; 32], n("/t/KEY/root"));
        let ghost = Ed25519Signer::from_seed(&[9; 32], n("/t/ghost/KEY/g/root/v1"));
        let (validator, fetches) =
            validator_with_fetcher(&root, HashMap::new(), ndn_security::FetchMiss::Unanswered);
        let stage = ValidationStage::new(
            Some(validator),
            PendingQueueConfig {
                timeout: Duration::from_millis(400),
                ..PendingQueueConfig::default()
            },
            ndn_runtime::default_runtime(),
        );

        for i in 0..20 {
            let action = stage
                .process(ctx_for(signed_data(&format!("/t/ghost/{i}"), &ghost)))
                .await;
            assert!(matches!(
                action,
                Action::Drop(DropReason::ValidationPending)
            ));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(stage.drain_pending().await.is_empty(), "nothing ready yet");

        tokio::time::sleep(Duration::from_millis(450)).await;
        let actions = stage.drain_pending().await;
        assert_eq!(actions.len(), 20);
        assert!(
            actions
                .iter()
                .all(|a| matches!(a, Action::Drop(DropReason::ValidationTimeout)))
        );
        assert_eq!(stage.stats().dropped_timeout.load(Ordering::Relaxed), 20);
        assert!(
            stage.drain_pending().await.is_empty(),
            "no retry after drop"
        );
        assert_eq!(
            fetches.load(Ordering::Relaxed),
            1,
            "20 Data naming one missing cert must cost one fetch"
        );
    }

    /// R54: a validating forwarder its host gave no certificate fetcher sends
    /// no Interest for a signer's certificate it does not hold. The stage
    /// warns of it once (not per parked Data: whoever answers this node's
    /// Interests chooses how many), and each drop names the certificate that
    /// never came and why: never "cert fetch timed out", which sent the
    /// search for the missing answer to the node that was never asked.
    #[tokio::test]
    async fn a_validator_without_a_fetcher_says_nothing_fetches_the_missing_certificate() {
        let (capture, _guard) = Capture::warnings();

        let ghost = Ed25519Signer::from_seed(&[9; 32], n("/t/ghost/KEY/g/root/v1"));
        let validator = Arc::new(Validator::new(TrustSchema::accept_all()));
        let stage = ValidationStage::new(
            Some(validator),
            PendingQueueConfig {
                timeout: Duration::from_millis(100),
                ..PendingQueueConfig::default()
            },
            ndn_runtime::default_runtime(),
        );
        for i in 0..3 {
            let action = stage
                .process(ctx_for(signed_data(&format!("/t/ghost/{i}"), &ghost)))
                .await;
            assert!(matches!(
                action,
                Action::Drop(DropReason::ValidationPending)
            ));
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        let actions = stage.drain_pending().await;
        assert_eq!(actions.len(), 3);
        assert!(
            actions
                .iter()
                .all(|a| matches!(a, Action::Drop(DropReason::ValidationTimeout)))
        );

        let said = capture.said();
        let cert = format!("cert={}", ghost.key_name());
        let warned: Vec<&str> = said
            .lines()
            .filter(|l| l.contains("is not cached and nothing fetches it"))
            .collect();
        assert!(
            warned.len() == 1
                && warned[0].contains(&cert)
                && warned[0].contains("install_engine_cert_fetcher"),
            "warned once, naming the certificate and the fix: {said}"
        );
        let dropped = said
            .lines()
            .filter(|l| l.contains("never came, and nothing fetched it") && l.contains(&cert))
            .count();
        assert_eq!(
            dropped, 3,
            "each drop names the certificate and why: {said}"
        );
        assert!(!said.contains("cert fetch timed out"), "{said}");
    }

    /// A KeyLocator is whatever the Data's sender wrote: Data naming its
    /// signer under `/localhost` or `/localhop`, or by a name that is no
    /// key's, certificate's or full name, asks for nothing and waits for
    /// nothing. It is refused `unverifiable` at once, and the log says why.
    #[tokio::test]
    async fn data_naming_a_signer_no_certificate_is_fetched_by_is_refused_at_once() {
        let (capture, _guard) = Capture::warnings();
        let root = Ed25519Signer::from_seed(&[1; 32], n("/t/KEY/root"));
        let (validator, fetches) =
            validator_with_fetcher(&root, HashMap::new(), ndn_security::FetchMiss::Unanswered);
        let stage = ValidationStage::new(
            Some(validator),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );
        for (locator, why) in [
            ("/localhost/nfd/status/shutdown", "/localhost"),
            ("/localhost/nfd/status/shutdown/KEY/k1", "/localhost"),
            ("/localhop/nfd/rib/register/KEY/k1", "/localhop"),
            ("/t/member/photo", "neither a key name"),
        ] {
            let signer = Ed25519Signer::from_seed(&[9; 32], n(locator));
            let action = stage.process(ctx_for(signed_data("/t/doc", &signer))).await;
            assert!(
                matches!(action, Action::Refuse(_, Refusal::Unverifiable)),
                "{locator}"
            );
            let said = capture.said();
            let line = said.lines().last().unwrap_or_default();
            assert!(
                line.contains(locator) && line.contains(why) && line.contains("unverifiable"),
                "{locator}: {said}"
            );
        }
        assert!(stage.drain_pending().await.is_empty(), "nothing waits");
        assert_eq!(stage.stats().invalid.load(Ordering::Relaxed), 4);
        assert_eq!(stage.stats().pending.load(Ordering::Relaxed), 0);
        assert_eq!(fetches.load(Ordering::Relaxed), 0, "nothing was asked for");
    }

    /// The same rule at the next hop up: a fetched certificate that names its
    /// issuer under `/localhost` ends the wait of the Data below it.
    #[tokio::test]
    async fn a_fetched_certificate_naming_such_an_issuer_ends_the_wait() {
        let root = Ed25519Signer::from_seed(&[1; 32], n("/t/KEY/root"));
        let deputy = Ed25519Signer::from_seed(&[2; 32], n("/localhost/nfd/status/shutdown/KEY/k"));
        let leaf = Ed25519Signer::from_seed(&[3; 32], n("/t/leaf/KEY/l/mid/v1"));
        let leaf_cert = ndn_security::encode_cert_data(
            leaf.key_name(),
            &leaf.public_key_bytes(),
            &deputy,
            0,
            u64::MAX,
        )
        .await
        .unwrap();
        let served = HashMap::from([(leaf.key_name().clone(), leaf_cert)]);
        let (validator, fetches) =
            validator_with_fetcher(&root, served, ndn_security::FetchMiss::Unanswered);
        let stage = ValidationStage::new(
            Some(Arc::clone(&validator)),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );
        let action = stage
            .process(ctx_for(signed_data("/t/leaf/photo", &leaf)))
            .await;
        assert!(matches!(
            action,
            Action::Drop(DropReason::ValidationPending)
        ));
        wait_cached(&validator, leaf.key_name()).await;
        let actions = stage.drain_pending().await;
        assert!(matches!(
            actions.as_slice(),
            [Action::Refuse(_, Refusal::Unverifiable)]
        ));
        assert_eq!(fetches.load(Ordering::Relaxed), 1, "the leaf's alone");
    }

    /// A cert whose fetch was answered that none is to be had where it was
    /// asked (a NoRoute Nack): the Data waiting on it can never be verified
    /// from there, and is refused `unverifiable` at the next drain rather
    /// than dropped at its deadline.
    #[tokio::test]
    async fn data_whose_certificate_is_known_absent_is_refused_unverifiable() {
        let root = Ed25519Signer::from_seed(&[1; 32], n("/t/KEY/root"));
        let ghost = Ed25519Signer::from_seed(&[9; 32], n("/t/ghost/KEY/g/root/v1"));
        let (validator, fetches) =
            validator_with_fetcher(&root, HashMap::new(), ndn_security::FetchMiss::Absent);
        let stage = ValidationStage::new(
            Some(validator),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );

        let action = stage
            .process(ctx_for(signed_data("/t/ghost/doc", &ghost)))
            .await;
        assert!(matches!(
            action,
            Action::Drop(DropReason::ValidationPending)
        ));
        let mut actions = Vec::new();
        for _ in 0..200 {
            actions = stage.drain_pending().await;
            if !actions.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            matches!(
                actions.as_slice(),
                [Action::Refuse(_, Refusal::Unverifiable)]
            ),
            "the Data is refused unverifiable, well before its deadline"
        );
        assert_eq!(stage.stats().invalid.load(Ordering::Relaxed), 1);
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
    }

    /// A key revoked with a cut bound to a manifest: in-range Data is parked
    /// while the manifest is not held, the manifest is fetched by its full
    /// name like a missing certificate, and the Data then validates; other
    /// bytes at the same in-range name are refused as revoked.
    #[tokio::test]
    async fn in_cut_data_waits_for_the_cut_manifest_like_a_certificate() {
        use ndn_security::{CertCache, Keyring, RevocationCut, SignedTrustContext};
        let root = Ed25519Signer::from_seed(&[1; 32], n("/t/KEY/root"));
        let leaf = Ed25519Signer::from_seed(&[3; 32], n("/t/leaf/KEY/l"));
        let leaf_cert = ndn_security::encode_cert_data(
            &n("/t/leaf/KEY/l/root/v=1"),
            &leaf.public_key_bytes(),
            &root,
            0,
            u64::MAX,
        )
        .await
        .unwrap();
        let honest = signed_data("/t/leaf/log/seq=2", &leaf);
        let honest_data = Data::decode(honest.clone()).unwrap();
        let manifest = ndn_security::cut_manifest::build(
            &n("/t"),
            leaf.key_name(),
            &[(n("/t/leaf/log"), 2, honest_data.implicit_digest())],
        )
        .unwrap();
        let mut cut = RevocationCut::new(leaf.key_name().clone());
        cut.add_run(&n("/t/leaf/log"), 1, 3);
        cut.set_manifest(manifest.root.clone()).unwrap();
        let ctx = SignedTrustContext::accept_all(n("/t"))
            .with_version(1)
            .with_revocation(leaf.key_name().clone())
            .with_revocation_cut(cut);
        assert!(ctx.add_anchor(Certificate {
            name: Arc::new(root.key_name().clone()),
            public_key: Bytes::copy_from_slice(&root.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }));
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(ctx)).unwrap();
        let cache = Arc::new(CertCache::new());
        cache.insert(Certificate::decode(&Data::decode(leaf_cert).unwrap()).unwrap());
        let served = HashMap::from([(manifest.root.clone(), manifest.packets[0].clone())]);
        let fetch_fn: FetchFn = Arc::new(move |name: Name| {
            let data = served.get(&name).map(|w| Data::decode(w.clone()).unwrap());
            Box::pin(async move { data.ok_or(ndn_security::FetchMiss::Unanswered) })
        });
        let fetcher = Arc::new(CertFetcher::new(
            Arc::clone(&cache),
            fetch_fn,
            Duration::from_secs(1),
        ));
        let validator = Arc::new(Validator::with_keyring(keyring, cache, Some(fetcher), 5));
        let stage = ValidationStage::new(
            Some(Arc::clone(&validator)),
            PendingQueueConfig::default(),
            ndn_runtime::default_runtime(),
        );

        assert!(matches!(
            stage.process(ctx_for(honest)).await,
            Action::Drop(DropReason::ValidationPending)
        ));
        let mut actions = Vec::new();
        for _ in 0..200 {
            actions = stage.drain_pending().await;
            if !actions.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            matches!(actions.as_slice(), [Action::Satisfy(ctx)] if ctx.verified),
            "the in-cut Data validates once the manifest is held"
        );
        let thief = DataBuilder::new(n("/t/leaf/log/seq=2"), b"other bytes").sign_sync(
            SignatureType::SignatureEd25519,
            Some(leaf.key_name()),
            |region| leaf.sign_sync(region).unwrap(),
        );
        assert!(matches!(
            stage.process(ctx_for(thief)).await,
            Action::Refuse(_, Refusal::Revoked)
        ));
    }
}
