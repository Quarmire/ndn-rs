//! `ForwarderEngine` and its inner state.
//!
//! `ForwarderEngine` is a `Clone`-able handle wrapping `Arc<EngineInner>`.
//! Every long-lived subsystem (FIB, RIB, PIT, ContentStore, FaceTable, …)
//! is independently `Arc`-shared so pipeline stages, mgmt handlers, and
//! embedders can hold references without coordinating.
//!
//! New subsystems that need to call back into the engine must hold
//! `Weak<EngineInner>` and upgrade on each call (see `EngineDiscoveryContext`
//! for the canonical pattern). Storing `Arc<ForwarderEngine>` on a long-lived
//! subsystem creates a reference cycle that leaks at shutdown.
//!
//! `ShutdownHandle::shutdown().await` cancels the root `CancellationToken`
//! and awaits the `TaskTracker`. `Drop for RoutingManager` cancels but
//! cannot await, so embedders should always call `shutdown()` explicitly.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use web_time::SystemTime;
use web_time::UNIX_EPOCH;

use dashmap::DashMap;
use ndn_discovery_core::{DiscoveryProtocol, NeighborTable};
use ndn_runtime::Runtime;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use ndn_packet::{Interest, Name};
#[cfg(not(target_arch = "wasm32"))]
use ndn_security::SecurityManager;
use ndn_security::Validator;
use ndn_store::{ErasedContentStore, Pit, PitToken, StrategyTable};
use ndn_strategy::{MeasurementsTable, SignalsTable};
use ndn_transport::{
    BIT_CONGESTION_MARKING, BIT_LOCAL_FIELDS, BIT_LP_RELIABILITY, FACE_FLAG_BITS, FaceId,
    FacePersistency, FaceTable,
};

use crate::discovery_context::EngineDiscoveryContext;

use crate::observability::targets as t;
use crate::stages::ErasedStrategy;

use crate::Fib;
use crate::dispatcher::{InboundPacket, Inbox};
use crate::rib::Rib;
use crate::routing::RoutingManager;

/// Outbound send queue capacity per face. Must absorb bursts from
/// parallel pipeline tasks dispatching to the same face simultaneously. When
/// full, the packet is dropped, whatever the face: nothing waits for one that
/// does not take its packets. With NDNLPv2 fragmentation a single
/// Data packet may expand to ~6 fragments; 2048 slots ≈ ~340 Data packets.
pub const DEFAULT_SEND_QUEUE_CAP: usize = 2048;

#[derive(Default)]
pub struct FaceCounters {
    pub in_interests: AtomicU64,
    pub in_data: AtomicU64,
    pub out_interests: AtomicU64,
    pub out_data: AtomicU64,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    /// Packets dropped because the outbound queue was full.
    pub out_drops: AtomicU64,
    /// Inbound packets dropped because as many waited to be forwarded as may,
    /// and this face had the most. The counterpart to `out_drops`, which existed while this did
    /// not: a saturated pipeline silently discarded received packets behind
    /// nothing but a debug log, so the loss was indistinguishable from radio
    /// loss. NFD has no analogue because it forwards inline with no inbound
    /// queue — the queue is ours, so the accounting has to be too.
    pub in_drops: AtomicU64,
    /// NFD `NSatisfiedInterests`: Interests on this face that returned Data.
    pub in_satisfied_interests: AtomicU64,
    /// NFD `NUnsatisfiedInterests`: Interests on this face whose PIT entry
    /// expired without a matching Data.
    pub in_unsatisfied_interests: AtomicU64,
    /// NFD `NInNacks`: Nacks received on this face.
    pub in_nacks: AtomicU64,
    /// NFD `NOutNacks`: Nacks sent on this face.
    pub out_nacks: AtomicU64,
    /// Side frames (first octet [`ndn_transport::SIDE_MARKER`]) received on
    /// this face. The face reader peels them before the NDN pipeline, so they
    /// are in no other counter: not `in_drops`, not a malformed packet, not
    /// a PIT entry.
    pub in_side_frames: AtomicU64,
    /// Octets of the side frames counted in `in_side_frames`.
    pub in_side_bytes: AtomicU64,
}

/// NDNLPv2 framing intent for one outbound packet. Produced by the
/// forwarding pipeline (which no longer frames the wire itself) and applied
/// once, downstream, by [`frame_with_intent`] in the per-face send loop —
/// the single egress-framing authority. This is what lets the reliability
/// layer frame *bare* packets canonically (it sees them before LP-wrap).
#[derive(Debug, Clone, Default)]
pub struct EgressIntent {
    /// LP headers to attach (PitToken, IncomingFaceId, …). All-`None` for a
    /// plain wrap.
    pub headers: ndn_packet::lp::LpHeaders,
    /// When set, the payload is the Interest a Nack wraps (not a fragment).
    pub nack: Option<ndn_packet::NackReason>,
    /// The answer token of an Interest sent to an in-process face: it goes
    /// beside the bytes ([`ndn_transport::Face::send_interest_with_token`]),
    /// never in `headers`. Set only by [`issue_answer_token`].
    pub answer_token: Option<ndn_transport::AnswerToken>,
}

/// The one place an Interest send gets its answer token
/// (`docs/specs/answers-to-asker.md`): every path that sends an Interest
/// (the strategy's `Send`, the Nack-failover resend, `ForwardAfter`) builds
/// its [`EgressIntent`] through this. A face that answers its own Interests
/// gets a token naming PIT entry `pit_key` and the in-record with `nonce`:
/// an in-process face beside the bytes, a local stream face with
/// `ANSWER_TOKENS` as the LP `PitToken`. Any other face gets nothing.
pub fn issue_answer_token(
    face: &ndn_transport::Face,
    pit_key: Option<ndn_store::PitToken>,
    nonce: Option<u32>,
    intent: &mut EgressIntent,
) {
    if !face.receives_answer_tokens() {
        return;
    }
    let (Some(key), Some(nonce)) = (pit_key, nonce) else {
        tracing::warn!(target: crate::observability::targets::FWD_PIPELINE, face=%face.id(),
            "Interest sent without an answer token: it has no PIT entry or nonce; \
             the producer on this face cannot answer it privately");
        return;
    };
    let token = ndn_transport::AnswerToken::new(key.0, nonce);
    if face.takes_answer_tokens() {
        intent.answer_token = Some(token);
    } else {
        intent.headers.pit_token = Some(bytes::Bytes::copy_from_slice(token.as_bytes()));
    }
}

/// Send one packet on `face` now, as the send loop would: an Interest with
/// an in-process answer token beside its bytes, anything else framed by
/// [`frame_with_intent`].
pub async fn send_with_intent(
    face: &ndn_transport::Face,
    payload: bytes::Bytes,
    source: FaceId,
    intent: &EgressIntent,
) -> Result<(), ndn_transport::FaceError> {
    match intent.answer_token {
        Some(token) => face.send_interest_with_token(payload, source, token).await,
        None => {
            let wire = frame_bytes_with_intent(&payload, intent, face.kind().uses_lp_framing());
            face.send_bytes_with_source(wire, source).await
        }
    }
}

/// Per-egress-packet queue item: **bare** network payload, the originating
/// face id ([`FaceId::INVALID`] = locally produced — Nacks, beacons), and the
/// LP framing intent. Framing happens once in the send loop, not the pipeline.
pub type EgressItem = (bytes::Bytes, FaceId, EgressIntent);

/// Zero-copy counterpart of [`frame_with_intent`] for an owned [`bytes::Bytes`]:
/// bare-IPC packets and already-LP packets return `payload.clone()` (refcount
/// bump only, no heap allocation or memcpy).
pub fn frame_bytes_with_intent(
    payload: &bytes::Bytes,
    intent: &EgressIntent,
    uses_lp: bool,
) -> bytes::Bytes {
    use ndn_packet::lp::{
        encode_lp_nack_with_pit_token, encode_lp_packet_bytes, encode_lp_with_headers, is_lp_packet,
    };
    use ndn_packet::wire::encode_nack;
    if let Some(reason) = intent.nack {
        return match intent.headers.pit_token.as_deref() {
            Some(token) => encode_lp_nack_with_pit_token(reason, payload, Some(token)),
            None => encode_nack(reason, payload),
        };
    }
    if is_lp_packet(payload) {
        // Already framed (e.g. a reliability retransmission) — zero-copy passthrough.
        return encode_lp_packet_bytes(payload);
    }
    if uses_lp
        || intent.headers.pit_token.is_some()
        || intent.headers.prefix_announcement.is_some()
        || intent.headers.side_route.is_some()
        || intent.headers.cache_policy.is_some()
    {
        encode_lp_with_headers(payload, &intent.headers)
    } else {
        payload.clone()
    }
}

/// Turn a bare network packet + [`EgressIntent`] into wire bytes — the one
/// place egress LP framing happens. Reproduces, byte-for-byte, what the
/// dispatcher used to encode inline:
/// - a Nack wraps the Interest (`encode_lp_nack_with_pit_token` / `encode_nack`);
/// - an LP-framed face wraps the payload, attaching any headers;
/// - an IPC (bare-TLV) face stays bare unless a PitToken, a `SideRoute` or a `NoCache` forces an
///   LP frame (a session Data's side header and its `NoCache` must reach the next forwarder or
///   the receiving heap, wherever the face is);
/// - already-LP input (a retransmission) passes through untouched.
pub fn frame_with_intent(payload: &[u8], intent: &EgressIntent, uses_lp: bool) -> bytes::Bytes {
    use ndn_packet::lp::{
        encode_lp_nack_with_pit_token, encode_lp_packet, encode_lp_with_headers, is_lp_packet,
    };
    use ndn_packet::wire::encode_nack;
    if let Some(reason) = intent.nack {
        return match intent.headers.pit_token.as_deref() {
            Some(token) => encode_lp_nack_with_pit_token(reason, payload, Some(token)),
            None => encode_nack(reason, payload),
        };
    }
    if is_lp_packet(payload) {
        // Already framed (e.g. a reliability retransmission) — never re-wrap.
        return encode_lp_packet(payload);
    }
    if uses_lp
        || intent.headers.pit_token.is_some()
        || intent.headers.prefix_announcement.is_some()
        || intent.headers.side_route.is_some()
        || intent.headers.cache_policy.is_some()
    {
        encode_lp_with_headers(payload, &intent.headers)
    } else {
        bytes::Bytes::copy_from_slice(payload)
    }
}

/// Minimum interval between attaching a `PrefixAnnouncement` for the same
/// `(out_face, announced_prefix)`: packet 1 always attaches immediately, while
/// high-rate Data streams and relay hops avoid per-packet LP PA amplification.
const PA_ATTACH_COOLDOWN: Duration = Duration::from_secs(1);
/// Maximum wire size (bytes) accepted for any `PrefixAnnouncement` Data object
/// (both inbound in `try_self_learn` and local in `PrefixAnnouncementTable::set`),
/// preventing padded-PA validation-cache bypasses.
pub(crate) const MAX_PA_WIRE_BYTES: usize = 2048;
/// Maximum entries retained in the per-face PA validation cache.
const MAX_PA_VALIDATION_CACHE: usize = 1024;
/// Positive PA validation cache TTL (short so revocations/suspect marks take effect quickly).
const PA_POS_CACHE_TTL: Duration = Duration::from_secs(2);
/// Negative PA validation cache TTL (absorbs forged-PA verification floods).
const PA_NEG_CACHE_TTL: Duration = Duration::from_secs(5);

/// Public metadata summary of a local signed `PrefixAnnouncement` held by the
/// forwarder (for read-only diagnostics / `status/diagnostics`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixAnnouncementInfo {
    pub announced_prefix: Name,
    pub expiration_secs: u64,
    pub validity: Option<(u64, u64)>,
}

/// Local signed `PrefixAnnouncement` table, egress cooldowns, and inbound PA
/// validation cache owned by a [`ForwarderEngine`].
#[derive(Default)]
pub struct PrefixAnnouncementTable {
    entries: DashMap<Name, (bytes::Bytes, PrefixAnnouncementInfo)>,
    last_sent: DashMap<(FaceId, Name), web_time::Instant>,
    /// Bounded `(in_face, raw_pa_bytes) -> (valid, trust_epoch, expires_at)`
    /// cache to defeat per-packet Ed25519 verification DoS while invalidating
    /// immediately whenever `validator.trust_epoch()` advances (revocation,
    /// suspect mark, or context update).
    validation_cache: DashMap<(FaceId, bytes::Bytes), (bool, u64, web_time::Instant)>,
}

impl PrefixAnnouncementTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a signed `PrefixAnnouncement` Data wire packet keyed by its
    /// `announced_prefix`. Refuses malformed, host-scoped (`/localhost`,
    /// `/localhop`), or root (`/`) announcements.
    pub fn set(&self, pa_wire: bytes::Bytes) -> Result<Name, ndn_packet::PacketError> {
        if pa_wire.len() > MAX_PA_WIRE_BYTES {
            return Err(ndn_packet::PacketError::MalformedPacket(
                "PrefixAnnouncement: wire size exceeds maximum".into(),
            ));
        }
        let pa = ndn_packet::PrefixAnnouncement::decode(pa_wire.clone())?;
        if pa.announced_prefix.is_empty() || pa.announced_prefix.is_host_scoped() {
            return Err(ndn_packet::PacketError::MalformedPacket(
                "PrefixAnnouncement: announced prefix must be non-root and not host-scoped".into(),
            ));
        }
        let info = PrefixAnnouncementInfo {
            announced_prefix: pa.announced_prefix.clone(),
            expiration_secs: pa.expiration.as_secs(),
            validity: pa.validity,
        };
        let prefix = pa.announced_prefix;
        self.entries.insert(prefix.clone(), (pa_wire, info));
        self.last_sent.retain(|(_, p), _| p != &prefix);
        Ok(prefix)
    }

    /// Remove any local `PrefixAnnouncement` for `prefix`.
    pub fn remove(&self, prefix: &Name) {
        self.entries.remove(prefix);
        self.last_sent.retain(|(_, p), _| p != prefix);
    }

    /// Prune cooldown and validation-cache entries owned by a removed face.
    pub(crate) fn remove_face(&self, face_id: FaceId) {
        self.last_sent.retain(|(f, _), _| *f != face_id);
        self.validation_cache.retain(|(f, _), _| *f != face_id);
    }

    /// Currently registered announced prefixes (introspection / tests).
    pub fn prefixes(&self) -> Vec<Name> {
        self.entries.iter().map(|e| e.key().clone()).collect()
    }

    /// Detailed metadata for every locally registered `PrefixAnnouncement`,
    /// sorted by announced prefix (cached at `set()` time, zero TLV re-decode).
    pub fn detailed(&self) -> Vec<PrefixAnnouncementInfo> {
        let mut out: Vec<PrefixAnnouncementInfo> =
            self.entries.iter().map(|e| e.value().1.clone()).collect();
        out.sort_by(|a, b| a.announced_prefix.cmp(&b.announced_prefix));
        out
    }

    /// Check and record the per-`(out_face, announced_prefix)` egress cooldown
    /// (shared by both local PAs and hop-by-hop propagated `validated_pa`).
    pub(crate) fn allow_egress(
        &self,
        out_face: FaceId,
        prefix: &Name,
        now: web_time::Instant,
    ) -> bool {
        let key = (out_face, prefix.clone());
        if let Some(prev) = self.last_sent.get(&key)
            && now.saturating_duration_since(*prev) < PA_ATTACH_COOLDOWN
        {
            return false;
        }
        if self.last_sent.len() >= 4096 {
            self.last_sent
                .retain(|_, ts| now.saturating_duration_since(*ts) < PA_ATTACH_COOLDOWN);
            if self.last_sent.len() >= 4096 {
                return false;
            }
        }
        self.last_sent.insert(key, now);
        true
    }

    /// Zero-allocation longest-prefix lookup of a local PA covering `data_name`,
    /// returning the PA wire bytes if the `(out_face, announced_prefix)`
    /// cooldown has elapsed.
    pub(crate) fn take_for_egress(
        &self,
        data_name: &Name,
        out_face: FaceId,
        now: web_time::Instant,
    ) -> Option<bytes::Bytes> {
        if self.entries.is_empty() || data_name.is_empty() || data_name.is_host_scoped() {
            return None;
        }
        let mut best_len = 0usize;
        let mut best: Option<(Name, bytes::Bytes)> = None;
        for entry in self.entries.iter() {
            let p = entry.key();
            if p.len() > best_len && data_name.has_prefix(p) {
                best_len = p.len();
                best = Some((p.clone(), entry.value().0.clone()));
            }
        }
        let (prefix, wire) = best?;
        self.allow_egress(out_face, &prefix, now).then_some(wire)
    }

    /// Look up a recent `(in_face, pa_raw)` validation outcome at `trust_epoch`
    /// (`Some(true)` = recently validated, `Some(false)` = recently rejected).
    /// Positive verdicts are invalidated immediately if `trust_epoch` changed.
    pub(crate) fn cached_validation(
        &self,
        in_face: FaceId,
        pa_raw: &bytes::Bytes,
        trust_epoch: u64,
        now: web_time::Instant,
    ) -> Option<bool> {
        if pa_raw.len() > MAX_PA_WIRE_BYTES {
            return None;
        }
        let key = (in_face, pa_raw.clone());
        let entry = self.validation_cache.get(&key)?;
        let (valid, cached_epoch, exp) = *entry;
        if now < exp && (!valid || cached_epoch == trust_epoch) {
            Some(valid)
        } else {
            drop(entry);
            self.validation_cache.remove(&key);
            None
        }
    }

    /// Record a `(in_face, pa_raw)` validation verdict (`valid`: 2s TTL bound
    /// to `trust_epoch`, `invalid`: 5s TTL) with bounded eviction.
    pub(crate) fn record_validation(
        &self,
        in_face: FaceId,
        pa_raw: bytes::Bytes,
        valid: bool,
        trust_epoch: u64,
        now: web_time::Instant,
    ) {
        if pa_raw.len() > MAX_PA_WIRE_BYTES {
            return;
        }
        let ttl = if valid {
            PA_POS_CACHE_TTL
        } else {
            PA_NEG_CACHE_TTL
        };
        let Some(until) = now.checked_add(ttl) else {
            return;
        };
        if self.validation_cache.len() >= MAX_PA_VALIDATION_CACHE {
            self.validation_cache.retain(|_, (_, _, exp)| now < *exp);
            if self.validation_cache.len() >= MAX_PA_VALIDATION_CACHE {
                return;
            }
        }
        self.validation_cache
            .insert((in_face, pa_raw), (valid, trust_epoch, until));
    }
}

pub struct FaceState {
    pub cancel: CancellationToken,
    pub persistency: FacePersistency,
    /// Last packet activity (nanoseconds since Unix epoch).
    /// Updated on recv and send; used for idle-timeout of on-demand faces.
    pub last_activity: AtomicU64,
    pub counters: FaceCounters,
    /// Outbound send queue. Decouples pipeline processing from I/O and preserves
    /// per-face ordering (critical for TCP framing). Nobody waits for room in it:
    /// a packet it has none for is lost, counted `out_drops`.
    pub send_tx: mpsc::Sender<EgressItem>,
    /// G4 egress scheduler (opt-in QoS). `None` ⇒ the FIFO default: enqueue goes straight
    /// to `send_tx` and the send loop drains it, today's behavior. `Some` ⇒ enqueue
    /// classifies into the scheduler and the send loop drains *it* in priority order.
    pub scheduler: Option<Arc<dyn crate::egress::EgressScheduler>>,
    /// Set when the remote peer sends LP-wrapped packets (type 0x64). LP
    /// encoding is a per-link property determined by what the peer sends.
    pub uses_lp: AtomicBool,
    /// Require cryptographic Data validation on this face even though it is a
    /// program face ([`ndn_transport::FaceTrust::Program`]). Default `false`:
    /// program faces (in-process app faces, shared memory, Unix sockets of
    /// the daemon's user, root or a `[security] program_groups` member) skip
    /// verification (the fast path). Set `true` for a
    /// multi-tenant host where mutually-distrusting local apps share one
    /// forwarder, so forged Data cannot poison the CS or spoof another app's
    /// namespace. Fail-closed: with no validator configured, required-validation
    /// Data is dropped. Every other face is validated regardless of this flag,
    /// whatever its scope or its peer's address.
    pub require_data_validation: AtomicBool,
    /// The consumer on this face judges what it asked for itself: see
    /// [`ForwarderEngine::set_consumer_validates`].
    consumer_validates: AtomicBool,
    /// The consumer on this face asks everybody but this node, and but this
    /// face: see [`ForwarderEngine::set_asks_past`].
    asks_past: std::sync::OnceLock<Option<FaceId>>,
    /// NFD `FaceFlags` bitmap (`FaceStatus.Flags`, TLV 0x6C), mutable via
    /// `faces/update` with `Flags`+`Mask`. External callers go through the
    /// named accessors on this struct.
    pub(crate) flags: AtomicU64,
}

impl FaceState {
    /// Create face state stamped with `now_ns`, the current time in Unix
    /// nanoseconds. Callers **must** source this from the engine runtime
    /// (`runtime.unix_nanos()`), not the system clock directly: `last_activity`
    /// is compared against `runtime.unix_nanos()` by the idle-face reaper
    /// (`expiry.rs`), so under a virtual/simulation runtime a wall-clock stamp
    /// here would make face expiry non-deterministic. This is the last
    /// forwarding-path clock read that was routed through the seam (ndn-lab).
    pub fn new(
        cancel: CancellationToken,
        persistency: FacePersistency,
        send_tx: mpsc::Sender<EgressItem>,
        now_ns: u64,
    ) -> Self {
        Self {
            cancel,
            persistency,
            last_activity: AtomicU64::new(now_ns),
            counters: FaceCounters::default(),
            send_tx,
            scheduler: None,
            uses_lp: AtomicBool::new(false),
            require_data_validation: AtomicBool::new(false),
            consumer_validates: AtomicBool::new(false),
            asks_past: std::sync::OnceLock::new(),
            flags: AtomicU64::new(0),
        }
    }

    /// Whether this face requires Data validation although it is a program face.
    pub fn require_data_validation(&self) -> bool {
        self.require_data_validation.load(Ordering::Relaxed)
    }

    /// Set the [`require_data_validation`](Self::require_data_validation) policy.
    pub fn set_require_data_validation(&self, enabled: bool) {
        self.require_data_validation
            .store(enabled, Ordering::Relaxed);
    }

    /// Whether the consumer on this face judges its Data itself.
    pub fn consumer_validates(&self) -> bool {
        self.consumer_validates.load(Ordering::Relaxed)
    }

    /// Whom the Interests of this face ask past, if they are asked past this node.
    pub(crate) fn asks_past(&self) -> Option<Option<FaceId>> {
        self.asks_past.get().copied()
    }

    /// Raw NFD face-flags bitmap. Prefer the named accessors below.
    pub fn face_flags_raw(&self) -> u64 {
        self.flags.load(Ordering::Relaxed)
    }

    /// Read-modify-write with the NFD `Flags`+`Mask` shape: bits set in
    /// `mask` take their value from `flags`, others are preserved. Bits
    /// outside [`FACE_FLAG_BITS`] are silently masked off. Returns the
    /// post-update bitmap. (`BIT_ANSWER_TOKENS` is recorded here for
    /// `faces/list`; the forwarder reads it from the face's link service.)
    pub fn apply_face_flags_mask(&self, flags: u64, mask: u64) -> u64 {
        let allowed = mask & FACE_FLAG_BITS;
        let current = self.flags.load(Ordering::Relaxed);
        let updated = (current & !allowed) | (flags & allowed);
        self.flags.store(updated, Ordering::Relaxed);
        updated
    }

    pub fn set_local_fields_bit(&self, enabled: bool) {
        if enabled {
            self.flags.fetch_or(BIT_LOCAL_FIELDS, Ordering::Relaxed);
        } else {
            self.flags.fetch_and(!BIT_LOCAL_FIELDS, Ordering::Relaxed);
        }
    }

    pub fn local_fields_enabled(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & BIT_LOCAL_FIELDS != 0
    }

    pub fn lp_reliability_enabled(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & BIT_LP_RELIABILITY != 0
    }

    pub fn congestion_marking_enabled(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & BIT_CONGESTION_MARKING != 0
    }

    /// Record activity on this face at `now_ns` (Unix nanoseconds), refreshing
    /// its idle-expiry deadline. As with [`FaceState::new`], `now_ns` must come
    /// from `runtime.unix_nanos()` so the reaper's comparison stays on one
    /// clock.
    pub fn touch(&self, now_ns: u64) {
        self.last_activity.store(now_ns, Ordering::Relaxed);
    }
}

pub struct EngineInner {
    pub start_timestamp_ms: u64,
    pub fib: Arc<Fib>,
    pub rib: Arc<Rib>,
    pub routing: Arc<RoutingManager>,
    pub pit: Arc<Pit>,
    pub dead_nonce_list: Arc<ndn_store::DeadNonceList>,
    pub cs: Arc<dyn ErasedContentStore>,
    pub face_table: Arc<FaceTable>,
    pub measurements: Arc<MeasurementsTable>,
    pub signals: Arc<SignalsTable>,
    pub strategy_table: Arc<StrategyTable<dyn ErasedStrategy>>,
    #[cfg(not(target_arch = "wasm32"))]
    pub security: Option<Arc<SecurityManager>>,
    /// Schema inside the validator is behind a `RwLock`, allowing runtime
    /// modification via `/localhost/nfd/security/schema-*` commands.
    pub validator: Option<Arc<Validator>>,
    /// Pre-PIT replay guard. `Some` for production-shaped engines (default);
    /// `None` only when explicitly disabled via the builder escape hatch.
    /// Active on both native and wasm — wasm engines forward signed Interests
    /// (NDNCERT in-browser, dashboard mgmt) and need the same integrity floor.
    pub replay_guard: Option<Arc<ndn_security::ReplayGuard>>,
    /// What waits to be forwarded. `OnceLock` because it is made by
    /// `PacketDispatcher::spawn` after `Arc<EngineInner>` exists.
    pub(crate) inbox: OnceLock<Arc<Inbox>>,
    /// Force Data validation on program faces as they are added (see
    /// `EngineConfig::require_local_validation`).
    pub(crate) require_local_validation: bool,
    /// G4 egress QoS (opt-in): the per-face scheduler factory (strict-priority or DRR).
    /// `None` ⇒ the FIFO default on every face. The matching classifier lives on the
    /// dispatcher (`name_classifier`), which is where outbound packets are classified.
    pub(crate) egress_factory: Option<crate::egress::EgressSchedulerFactory>,
    /// Shared handle to the decode stage's per-face reassembly table, so
    /// `faces/list` can report multi-fragment delivery counters and the
    /// sweeper can expire stale groups on a timer.
    pub(crate) reassembly: Arc<DashMap<FaceId, ndn_packet::fragment::ReassemblyBuffer>>,
    pub(crate) face_states: Arc<DashMap<FaceId, FaceState>>,
    pub discovery: Arc<dyn DiscoveryProtocol>,
    pub neighbors: Arc<NeighborTable>,
    /// Reflexive-forwarding reverse routes (temporary, reverse-path routes
    /// installed from `REFLEXIVE_NAME` Interests).
    pub reflexive: Arc<crate::reflexive::ReflexiveTable>,
    /// Namespaces whose Data is forwarded without validation (served for
    /// devices of a namespace this forwarder does not hold).
    pub transit: Arc<crate::transit::TransitPrefixes>,
    /// Fan-out table for side (channel) frames.
    pub side: Arc<crate::side::SideTable>,
    /// Local signed `PrefixAnnouncement`s attached onto outbound NonLocal Data.
    pub prefix_announcements: Arc<PrefixAnnouncementTable>,
    /// When true, learn routes from validated `32=PA` prefix announcements even
    /// under non-learning root strategies (e.g. mobile `MulticastStrategy`).
    pub(crate) learn_prefix_announcements: Arc<AtomicBool>,
    /// `OnceLock` breaks the `EngineInner -> Arc<ctx> -> Weak<EngineInner>` cycle.
    pub(crate) discovery_ctx: OnceLock<Arc<EngineDiscoveryContext>>,
    pub(crate) runtime: Arc<dyn Runtime>,
    /// Optional sink observing per-face `Up` / `Down` transitions. Installed
    /// by `mount_management` after engine build (mgmt owns the notification
    /// stream lifecycle).
    pub(crate) face_lifecycle_sink: OnceLock<Arc<dyn ndn_transport::FaceLifecycleSink>>,
    /// Producer regions and own names for NDNLPv2 ForwardingHint stripping
    /// (shared with the strategy stage). Mutable at runtime via
    /// [`ForwarderEngine::network_region`] so a node can declare its region
    /// or its own names after build.
    pub(crate) network_region: Arc<crate::stages::strategy::NetworkRegionTable>,
    /// Registered [`FaceFactory`](ndn_transport::FaceFactory)s for data-driven
    /// face construction (see [`ForwarderEngine::add_face_of_kind`]). Looked up
    /// by [`FaceKind`](ndn_transport::FaceKind) at add time; empty unless the
    /// builder registered any.
    pub(crate) face_factories: Vec<Arc<dyn ndn_transport::FaceFactory>>,
}

/// Handle to a running NDN forwarding plane.
///
/// Owns the FIB, PIT, Content Store, face table, and the Tokio task set that
/// drives packet processing. Built via [`EngineBuilder`](crate::EngineBuilder).
/// Cheap to clone: every
/// clone is another reference-counted handle to the *same* running engine, not
/// a new instance — so all clones observe one shared set of tables and tasks.
#[derive(Clone)]
pub struct ForwarderEngine {
    pub(crate) inner: Arc<EngineInner>,
}

impl EngineInner {
    /// The face `face_id` and its routes are gone: what waits on it alone is asked of others. Its
    /// reader does the same as it ends, but a face whose connection ended before it was removed
    /// was sent Interests until its routes went, and there may have been nobody else then.
    pub(crate) fn ask_again_after(&self, face_id: FaceId) {
        if let Some(inbox) = self.inbox.get() {
            inbox.ask_again(self.pit.remove_face(face_id.0).stranded, face_id);
        }
    }
}

impl ForwarderEngine {
    /// Unix timestamp, in milliseconds, when this engine handle was built.
    pub fn start_timestamp_ms(&self) -> u64 {
        self.inner.start_timestamp_ms
    }

    /// The portable task runtime (Tokio on native, `wasm-bindgen-futures` on
    /// wasm). In-engine components that spawn background tasks must use this —
    /// raw `tokio::spawn` panics in the browser.
    pub fn runtime(&self) -> Arc<dyn Runtime> {
        Arc::clone(&self.inner.runtime)
    }

    /// Instrument-tier surface — direct table access. Stable for in-tree
    /// consumers; hidden from default docs behind `experimental-instrument`.
    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn fib(&self) -> Arc<Fib> {
        Arc::clone(&self.inner.fib)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn rib(&self) -> Arc<Rib> {
        Arc::clone(&self.inner.rib)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn routing(&self) -> Arc<RoutingManager> {
        Arc::clone(&self.inner.routing)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn faces(&self) -> Arc<FaceTable> {
        Arc::clone(&self.inner.face_table)
    }

    /// Whether `face` is one of this engine's whose far end can be told of
    /// an app's state: a link, a tunnel, a radio — a kind whose scope is
    /// not always local. A local application's face and a management
    /// socket are not, and neither is a face this engine does not hold
    /// (gone). The one filter of the routes that tell a face coming up
    /// ([`Rib::route_events`]), whoever hands them on: an embedded app's
    /// connection, the daemon's `/localhost/nfd/rib/notifications`.
    pub fn face_reaches_off_host(&self, face: FaceId) -> bool {
        self.inner.face_table.get(face).is_some_and(|f| {
            f.kind().scope_policy() != ndn_transport::face::ScopePolicy::AlwaysLocal
        })
    }

    /// Whether `face` carries side frames of `class`
    /// ([`Face::side_carries`](ndn_transport::Face::side_carries)): what the face's
    /// medium can do, not whether its queue has room. `false` for a face this engine does not
    /// hold (gone). The engine learns nothing of what the frames mean; a sender that routes
    /// frames through the side table asks this of the first hop toward its receiver.
    pub fn face_carries_side(&self, face: FaceId, class: ndn_transport::SideClass) -> bool {
        self.inner
            .face_table
            .get(face)
            .is_some_and(|f| f.side_carries(class))
    }

    /// The largest datagram frame the live sinks of side route `id` take now
    /// ([`SideTable::datagram_limit`](crate::side::SideTable::datagram_limit)), without taking
    /// a reference to the table or the face table: a sender reads it for each frame.
    pub fn side_datagram_limit(&self, id: u64) -> Option<usize> {
        self.inner
            .side
            .datagram_limit(crate::side::SideId(id), &self.inner.face_table)
    }

    /// Hand the side table a frame the application of `face` sends itself, without the face
    /// reader's queue between ([`SideTable::send_local`](crate::side::SideTable::send_local)):
    /// the same peel and the same counters (`in_side_frames`, `in_side_bytes` of the face), but a
    /// datagram frame that no live sink has room for is **refused `Full` and not lost**, so
    /// the application keeps it and offers it when [`side_room`](Self::side_room) says there is
    /// room. Never blocks.
    pub fn side_send_local(
        &self,
        face: FaceId,
        frame: bytes::Bytes,
    ) -> Result<(), ndn_transport::SideRefused> {
        let octets = frame.len() as u64;
        self.inner
            .side
            .send_local(face, frame, &self.inner.face_table)?;
        self.count_side(face, octets);
        Ok(())
    }

    /// Hand the side table a frame of the ordered stream that the application of `face` sends
    /// itself, once **every** reader of its route that is waited for has room for it: a sender inside
    /// this process waits as one at a socket or a link does, and gives up a reader that costs the
    /// others too much by the same rule (docs/specs/channel.md §14.4). `Closed` once `face` is gone.
    pub async fn side_send_stream(
        &self,
        face: FaceId,
        frame: bytes::Bytes,
    ) -> Result<(), ndn_transport::SideRefused> {
        let octets = frame.len() as u64;
        let (faces, runtime) = (&self.inner.face_table, self.inner.runtime.as_ref());
        self.inner
            .side
            .send_stream(face, frame, faces, runtime)
            .await?;
        self.count_side(face, octets);
        Ok(())
    }

    fn count_side(&self, face: FaceId, octets: u64) {
        if let Some(state) = self.inner.face_states.get(&face) {
            state
                .counters
                .in_side_frames
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state
                .counters
                .in_side_bytes
                .fetch_add(octets, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Whether `frame` (a side frame, offered again by a sender told `Full` for it) would find
    /// room at a sink of its route now ([`SideTable::room`](crate::side::SideTable::room)): what
    /// a sender told `Full` by [`side_send_local`](Self::side_send_local) waits for. It is the
    /// answer for this frame, so a face that sends a frame on only some of its queues (a radio
    /// whose policy picks the phys by frame) is not waited on for a queue the frame does not
    /// use. A hint, never a reservation.
    pub fn side_room(&self, frame: &bytes::Bytes) -> bool {
        self.inner.side.room(frame, &self.inner.face_table)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn pit(&self) -> Arc<Pit> {
        Arc::clone(&self.inner.pit)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn dead_nonce_list(&self) -> Arc<ndn_store::DeadNonceList> {
        Arc::clone(&self.inner.dead_nonce_list)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn cs(&self) -> Arc<dyn ErasedContentStore> {
        Arc::clone(&self.inner.cs)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn security(&self) -> Option<Arc<SecurityManager>> {
        self.inner.security.as_ref().map(Arc::clone)
    }

    pub fn validator(&self) -> Option<Arc<Validator>> {
        self.inner.validator.as_ref().map(Arc::clone)
    }

    /// The validator's [`Keyring`](ndn_security::Keyring) — the set of trust
    /// contexts this engine dispatches validation against. Adopting a context
    /// here makes Data under its namespace verifiable without rebuilding the
    /// engine. `None` when no validator is configured.
    pub fn keyring(&self) -> Option<Arc<ndn_security::Keyring>> {
        self.inner
            .validator
            .as_ref()
            .map(|v| Arc::clone(v.keyring()))
    }

    /// Reflexive-forwarding reverse-route table.
    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn reflexive(&self) -> Arc<crate::reflexive::ReflexiveTable> {
        Arc::clone(&self.inner.reflexive)
    }

    /// Namespaces carried in transit: their Data is forwarded unvalidated
    /// and never cached (see [`crate::transit`]).
    pub fn transit(&self) -> Arc<crate::transit::TransitPrefixes> {
        Arc::clone(&self.inner.transit)
    }

    /// The fan-out table for side (channel) frames: routes installed by a
    /// Data's `SideRoute` header, `UP` keep-alives, quarantine, counters. See
    /// [`crate::side`].
    pub fn side(&self) -> Arc<crate::side::SideTable> {
        Arc::clone(&self.inner.side)
    }

    /// Register a local signed `PrefixAnnouncement` (Data wire bytes) to attach
    /// onto matching outbound Data leaving for `NonLocal` faces.
    pub fn set_prefix_announcement(
        &self,
        pa_wire: bytes::Bytes,
    ) -> Result<Name, ndn_packet::PacketError> {
        self.inner.prefix_announcements.set(pa_wire)
    }

    /// Withdraw a previously registered local `PrefixAnnouncement`.
    pub fn remove_prefix_announcement(&self, prefix: &Name) {
        self.inner.prefix_announcements.remove(prefix);
    }

    /// Prefixes currently carrying a local `PrefixAnnouncement` on this engine.
    pub fn prefix_announcements(&self) -> Vec<Name> {
        self.inner.prefix_announcements.prefixes()
    }

    /// Detailed metadata for every locally registered `PrefixAnnouncement`
    /// (for read-only diagnostics).
    pub fn prefix_announcements_detailed(&self) -> Vec<PrefixAnnouncementInfo> {
        self.inner.prefix_announcements.detailed()
    }

    /// Pre-PIT replay guard. `Some` for production-shaped engines; `None`
    /// only when explicitly disabled via the builder escape hatch.
    pub fn replay_guard(&self) -> Option<Arc<ndn_security::ReplayGuard>> {
        self.inner.replay_guard.as_ref().map(Arc::clone)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn strategy_table(&self) -> Arc<StrategyTable<dyn ErasedStrategy>> {
        Arc::clone(&self.inner.strategy_table)
    }

    /// The NDNLPv2 ForwardingHint table (NFD `NetworkRegionTable`, plus the
    /// node's own names). A node adds the names it signs as here
    /// ([`NetworkRegionTable::add_own_name`]) so a hinted Interest naming it
    /// is stripped and forwarded by name to the local producer, while one
    /// hinted toward an ancestor namespace keeps going toward it; a region
    /// it is in goes in with [`NetworkRegionTable::add_region`].
    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn network_region(&self) -> Arc<crate::stages::strategy::NetworkRegionTable> {
        Arc::clone(&self.inner.network_region)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn neighbors(&self) -> Arc<NeighborTable> {
        Arc::clone(&self.inner.neighbors)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn measurements(&self) -> Arc<MeasurementsTable> {
        Arc::clone(&self.inner.measurements)
    }

    /// The cross-layer signal store. Signal sources push readings here; the
    /// strategy stage reads it via `StrategyContext::signals`.
    pub fn signals(&self) -> Arc<SignalsTable> {
        Arc::clone(&self.inner.signals)
    }

    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn discovery(&self) -> Arc<dyn DiscoveryProtocol> {
        Arc::clone(&self.inner.discovery)
    }

    /// Install a per-face lifecycle sink. May be called at most once;
    /// subsequent calls are silently ignored. Without a sink the engine
    /// fires no `Up` / `Down` events on `/localhost/nfd/faces/notifications`.
    pub fn set_face_lifecycle_sink(&self, sink: Arc<dyn ndn_transport::FaceLifecycleSink>) {
        let _ = self.inner.face_lifecycle_sink.set(sink);
    }

    pub(crate) fn face_lifecycle_sink(&self) -> Option<Arc<dyn ndn_transport::FaceLifecycleSink>> {
        self.inner.face_lifecycle_sink.get().cloned()
    }

    /// Panics if called before `build()` completes.
    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn discovery_ctx(&self) -> Arc<EngineDiscoveryContext> {
        self.inner
            .discovery_ctx
            .get()
            .expect("discovery_ctx not initialized")
            .clone()
    }

    pub fn source_face_id(&self, interest: &Interest) -> Option<FaceId> {
        let fh = interest.forwarding_hint();
        let probe = |name: &ndn_packet::Name| {
            let token = PitToken::from_interest_full(name, fh);
            self.inner
                .pit
                .with_entry(&token, |entry| {
                    entry.in_records.first().map(|r| FaceId(r.face_id))
                })
                .flatten()
        };
        if let Some(face) = probe(&interest.name) {
            return Some(face);
        }
        // PitCheckStage keys AppParameters Interests at the PSDC-stripped
        // name. Re-try with the trailing PSDC stripped so mgmt handlers can
        // recover the requesting face for signed / param-carrying commands.
        use ndn_packet::tlv_type::PARAMETERS_SHA256;
        let comps = interest.name.components();
        if comps.last().map(|c| c.typ) == Some(PARAMETERS_SHA256) && comps.len() > 1 {
            let stripped =
                ndn_packet::Name::from_components(comps[..comps.len() - 1].iter().cloned());
            return probe(&stripped);
        }
        None
    }

    pub fn add_face<F: ndn_transport::Transport + 'static>(
        &self,
        face: F,
        cancel: CancellationToken,
    ) {
        self.add_face_with_persistency(face, cancel, FacePersistency::OnDemand);
    }

    /// Remove a face and all routing that points at it: cancel its I/O task,
    /// tear down RIB/FIB nexthops on it, and drop it from the face table. The
    /// counterpart to [`Self::add_face`] for faces that come and go at runtime
    /// (e.g. a Wi-Fi Aware NDP that the platform tears down). Idempotent.
    #[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
    pub fn remove_face(&self, face_id: FaceId) {
        if let Some((_, state)) = self.inner.face_states.remove(&face_id) {
            state.cancel.cancel();
        }
        self.inner.rib.handle_face_down(face_id, &self.inner.fib);
        self.inner.fib.remove_face(face_id);
        // Out of the face table first: the side table checks a face's liveness under its own
        // lock (`SideTable::install_live`), so an install in flight either sees the face gone
        // or has its sink removed by the call below.
        self.inner.face_table.remove(face_id);
        self.inner.side.remove_face(face_id);
        self.inner.prefix_announcements.remove_face(face_id);
        self.inner.measurements.remove_face(face_id);
        self.inner.ask_again_after(face_id);
    }

    /// Remove every route of a restricted face (`Face::restricted`) whose name
    /// its rights no longer allow it to register (`FaceRights::may_register`,
    /// asked now), so Interests under a withdrawn prefix stop reaching it at
    /// once, and drop the restricted faces' reflexive routes (each comes back
    /// with the face's next Interest that its rights allow). Call it after
    /// whatever a `FaceRegister` reads has narrowed: a registration checked
    /// before that is either added before this runs (and removed by it) or
    /// checked again and refused. Returns how many RIB routes were removed.
    pub fn prune_routes_beyond_rights(&self) -> usize {
        self.inner.rib.prune(
            &self.inner.fib,
            |prefix, face| !self.face_may_be_routed(face, prefix),
            || {
                for face in self.inner.face_table.face_ids() {
                    if self
                        .inner
                        .face_table
                        .get(face)
                        .is_some_and(|f| f.rights().is_some())
                    {
                        self.inner.reflexive.remove_face(face);
                    }
                }
                // Nexthops written straight to the FIB (not through the RIB).
                for (prefix, entry) in self.inner.fib.dump() {
                    for hop in &entry.nexthops {
                        let restricted = self
                            .inner
                            .face_table
                            .get(hop.face_id)
                            .is_some_and(|f| f.rights().is_some());
                        if restricted && !self.face_may_register(hop.face_id, &prefix) {
                            self.inner.fib.remove_nexthop(&prefix, hop.face_id);
                        }
                    }
                }
            },
        )
    }

    /// Whether `face` may hold a route at `name`: an existing face without
    /// rights always; a restricted face where its rights allow the name now;
    /// an absent face never (a route to it would wait for whoever gets its id).
    pub fn face_may_register(&self, face: FaceId, name: &ndn_packet::Name) -> bool {
        self.inner
            .face_table
            .get(face)
            .is_some_and(|f| f.rights().is_none_or(|r| r.may_register(name)))
    }

    /// Whether the face a request arrived on may read this forwarder's own
    /// state (`FaceRights::reads`), asked by whatever serves it under
    /// `/localhost/nfd`: this node's own requests (`None`) and a face without
    /// rights always, a restricted face where its rights say so, a face gone
    /// by now never (it may have been a restricted one).
    pub fn face_may_read(&self, source: Option<FaceId>) -> bool {
        source.is_none_or(|face| {
            self.inner
                .face_table
                .get(face)
                .is_some_and(|f| f.rights().is_none_or(|r| r.reads))
        })
    }

    /// Whether a management command that arrived on `source` may route `name`
    /// toward `face`: a face's own registration as [`Self::face_may_register`]
    /// (so one arriving after its face closed adds nothing); a route toward
    /// another face where `face_may_be_routed`: a restricted face where its
    /// rights allow the name now, any other face, present or not, as before
    /// face rights.
    pub fn command_may_route(
        &self,
        face: FaceId,
        name: &ndn_packet::Name,
        source: Option<FaceId>,
    ) -> bool {
        if source == Some(face) {
            self.face_may_register(face, name)
        } else {
            self.face_may_be_routed(face, name)
        }
    }

    /// Whether a route at `name` toward `face` is within face rights: a
    /// restricted face where its rights allow the name now; any other face,
    /// present or not, as before face rights (a restricted face that later
    /// takes an id keeps none of its routes beyond its rights: see
    /// `insert_face`).
    fn face_may_be_routed(&self, face: FaceId, name: &ndn_packet::Name) -> bool {
        self.inner
            .face_table
            .get(face)
            .is_none_or(|f| f.rights().is_none_or(|r| r.may_register(name)))
    }

    /// Insert `face` into the face table. A restricted face is inserted under
    /// the RIB's rights gate after removing the routes already toward its id
    /// (RIB, FIB-direct, reflexive) that its rights do not allow, so no route
    /// put toward the id before the face arrived reaches it beyond them.
    fn insert_face(&self, face: Arc<ndn_transport::Face>) -> FaceId {
        let Some(rights) = face.rights().cloned() else {
            return self.inner.face_table.insert_arc(face);
        };
        let id = face.id();
        let mut inserted = id;
        self.inner.rib.prune(
            &self.inner.fib,
            |prefix, f| f == id && !rights.may_register(prefix),
            || {
                for (prefix, entry) in self.inner.fib.dump() {
                    if entry.nexthops.iter().any(|h| h.face_id == id)
                        && !rights.may_register(&prefix)
                    {
                        self.inner.fib.remove_nexthop(&prefix, id);
                    }
                }
                self.inner.reflexive.remove_face(id);
                inserted = self.inner.face_table.insert_arc(face);
            },
        );
        inserted
    }

    /// Build and add a face from a **data record**: look up the registered
    /// [`FaceFactory`](ndn_transport::FaceFactory) for `kind`, have it construct
    /// the face from `params`, and wire it into the running plane. Returns the
    /// new [`FaceId`].
    ///
    /// This is the data-driven counterpart to [`add_face`](Self::add_face)
    /// (which takes an already-built transport): a connectivity resolver holding
    /// `(record.kind, record.params)` calls `add_face_of_kind(kind, &params, ..)`
    /// with no per-kind `match` and no coupling to bearer crates. Register the
    /// factories via [`EngineBuilder::face_factory`](crate::EngineBuilder::face_factory).
    ///
    /// Errors: `FaceError::NoFactory(kind)` when no factory is
    /// registered for `kind`; otherwise whatever the factory returns for
    /// malformed params or a bind/dial failure. The face is added with
    /// [`FacePersistency::OnDemand`].
    pub async fn add_face_of_kind(
        &self,
        kind: ndn_transport::FaceKind,
        params: &ndn_transport::FaceParams,
        cancel: CancellationToken,
    ) -> Result<FaceId, ndn_transport::FaceError> {
        // Last registration for a kind wins: search newest-first.
        let factory = self
            .inner
            .face_factories
            .iter()
            .rev()
            .find(|f| f.kind() == kind)
            .ok_or(ndn_transport::FaceError::NoFactory(kind))?;

        // Engine owns id allocation (monotonic, never recycled) — the factory
        // receives the id rather than minting its own.
        let id = self.inner.face_table.alloc_id();
        let transport = factory.create(id, params).await?;

        let erased: Arc<dyn ndn_transport::ErasedTransport> = Arc::from(transport);
        let link_service = ndn_transport::default_link_service_for_kind(kind);
        let face = ndn_transport::Face::from_parts(erased, link_service);
        let face_id = self.inner.face_table.insert_arc(Arc::new(face));
        let wired = self
            .inner
            .face_table
            .get(face_id)
            .expect("face was just inserted");
        self.wire_face(wired, cancel, FacePersistency::OnDemand, false);
        Ok(face_id)
    }

    /// Add an **already-composed** [`Face`](ndn_transport::Face) — a transport paired
    /// with an explicit link service, e.g. an `LpLinkService` carrying an extra
    /// `LinkServiceFeature`. The public [`add_face`](Self::add_face) wraps a bare
    /// transport with the *default* link service for its kind, so a caller that needs a
    /// custom feature (like the named-radio cognition observing forwarding events)
    /// composes the face itself and adds it here. Returns the assigned [`FaceId`].
    pub fn add_composed_face(
        &self,
        face: ndn_transport::Face,
        cancel: CancellationToken,
        persistency: FacePersistency,
    ) -> FaceId {
        let face_id = self.insert_face(Arc::new(face));
        let wired = self
            .inner
            .face_table
            .get(face_id)
            .expect("face was just inserted");
        self.wire_face(wired, cancel, persistency, false);
        face_id
    }

    pub fn add_face_with_persistency<F: ndn_transport::Transport + 'static>(
        &self,
        face: F,
        cancel: CancellationToken,
        persistency: FacePersistency,
    ) {
        let face_id = face.id();
        self.inner.face_table.insert(face);
        let erased = self
            .inner
            .face_table
            .get(face_id)
            .expect("face was just inserted");
        self.wire_face(erased, cancel, persistency, false);
    }

    /// Add a face that serves `from`'s client — a face the forwarder opens *for
    /// a requester* (a shared-memory face provisioned for an app, say) — with
    /// no more trust than the requester has. The new face takes `from`'s
    /// [`FaceTrust`](ndn_transport::FaceTrust) at most (a validated requester
    /// gets a validated face, however trusted the transport it asked for) and
    /// `from`'s [`require_data_validation`](FaceState::require_data_validation)
    /// flag. When `from` is gone the requester can no longer be vouched for:
    /// the face is validated, with the flag set. Returns the assigned
    /// [`FaceId`].
    ///
    /// Without this a validated peer could ask for a face of a trusted kind
    /// and so launder its forged Data into the content store.
    pub fn add_face_inheriting<F: ndn_transport::Transport + 'static>(
        &self,
        face: F,
        cancel: CancellationToken,
        persistency: FacePersistency,
        from: FaceId,
    ) -> FaceId {
        let (trust, require) = match self.inner.face_table.get(from) {
            Some(source) => (
                source.trust(),
                self.inner
                    .face_states
                    .get(&from)
                    .is_some_and(|s| s.require_data_validation()),
            ),
            None => (ndn_transport::FaceTrust::Validated, true),
        };
        // A face opened for a restricted face is held to the same rights.
        let rights = self
            .inner
            .face_table
            .get(from)
            .and_then(|f| f.rights().cloned());
        let mut composed = ndn_transport::Face::from_transport(face).with_trust_at_most(trust);
        if let Some(rights) = rights {
            composed = composed.restricted(rights);
        }
        let face_id = self.insert_face(Arc::new(composed));
        let wired = self
            .inner
            .face_table
            .get(face_id)
            .expect("face was just inserted");
        self.wire_face(wired, cancel, persistency, require);
        face_id
    }

    /// Wire an already-composed, table-resident face: register its `FaceState`
    /// and spawn its sender + reader tasks on the engine runtime. Shared by
    /// [`Self::add_face_with_persistency`] (after it wraps a transport into a
    /// `Face`) and `WasmEngineBuilder`, which inserts pre-composed `Arc<Face>`s
    /// and must wire them the same way — without this, a builder-added face
    /// (e.g. the dioxus upstream WebTransport face) sits in the table but can
    /// neither send nor receive.
    pub(crate) fn wire_face(
        &self,
        erased: Arc<ndn_transport::Face>,
        cancel: CancellationToken,
        persistency: FacePersistency,
        require_data_validation: bool,
    ) {
        let face_id = erased.id();
        self.inner.side.configure_face(face_id, erased.kind());
        // The face's own token, a child of the caller's: removing the face
        // (its connection closed, `remove_face`, `faces/destroy`) cancels this
        // face's tasks only, never a token the caller shares with other faces
        // or tasks; cancelling the caller's token still stops the face.
        let cancel = cancel.child_token();
        let trust = erased.trust();
        let (send_tx, send_rx) = mpsc::channel(DEFAULT_SEND_QUEUE_CAP);
        let mut state = FaceState::new(
            cancel.clone(),
            persistency,
            send_tx.clone(),
            self.inner.runtime.unix_nanos(),
        );
        // Set before the reader task starts, so no Data of this face is ever
        // judged under a weaker policy than the one it was added with.
        if require_data_validation
            || (self.inner.require_local_validation && trust == ndn_transport::FaceTrust::Program)
        {
            state.set_require_data_validation(true);
        }
        // G4: install a per-face egress scheduler when QoS is configured (the factory
        // chooses strict-priority or DRR). The send loop (run_face_sender) reads
        // `state.scheduler` and drains it instead of `send_rx`.
        let scheduler: Option<Arc<dyn crate::egress::EgressScheduler>> =
            self.inner.egress_factory.as_ref().map(|f| f());
        state.scheduler = scheduler.clone();
        self.inner.face_states.insert(face_id, state);

        // Inject the egress queue-depth closure into the LinkService's
        // CongestionMarkingFeature (no-op for PassthroughLinkService). With a scheduler
        // installed the backlog lives entirely in it — enqueue admits into the scheduler
        // and the send loop drains it, so `send_tx`/`send_rx` are bypassed on the data
        // path (not a 1-deep handoff) — so read the scheduler's depth; otherwise read the
        // mpsc's fill level.
        {
            let depth_tx = send_tx.clone();
            let sched = scheduler.clone();
            let queue_depth_fn: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(move || {
                if let Some(s) = &sched {
                    return s.depth().0;
                }
                let max = depth_tx.max_capacity() as u64;
                let avail = depth_tx.capacity() as u64;
                max.saturating_sub(avail)
            });
            erased.link_service.wire_queue_depth_fn(queue_depth_fn);
        }

        let discovery = Arc::clone(&self.inner.discovery);
        let discovery_ctx = self.discovery_ctx();

        self.inner.runtime.spawn(Box::pin(
            run_face_sender(
                Arc::clone(&erased),
                send_rx,
                persistency,
                crate::dispatcher::FaceRunnerCtx {
                    face_id,
                    cancel: cancel.clone(),
                    face_table: Arc::clone(&self.inner.face_table),
                    fib: Arc::clone(&self.inner.fib),
                    rib: Arc::clone(&self.inner.rib),
                    face_states: Arc::clone(&self.inner.face_states),
                    discovery: Arc::clone(&discovery),
                    discovery_ctx: Arc::clone(&discovery_ctx),
                    runtime: Arc::clone(&self.inner.runtime),
                    face_lifecycle_sink: self.face_lifecycle_sink(),
                    side: Arc::clone(&self.inner.side),
                },
            )
            .instrument(tracing::info_span!(
                target: t::FACE_SYSTEM,
                "face_write",
                face_id = face_id.0,
            )),
        ));

        self.inner.runtime.spawn(Box::pin(
            crate::dispatcher::run_face_reader(
                erased,
                Arc::clone(self.inner.inbox.get().expect("the pipeline runs")),
                Arc::clone(&self.inner.pit),
                crate::dispatcher::FaceRunnerCtx {
                    face_id,
                    cancel,
                    face_table: Arc::clone(&self.inner.face_table),
                    fib: Arc::clone(&self.inner.fib),
                    rib: Arc::clone(&self.inner.rib),
                    face_states: Arc::clone(&self.inner.face_states),
                    discovery: Arc::clone(&discovery),
                    discovery_ctx,
                    runtime: Arc::clone(&self.inner.runtime),
                    face_lifecycle_sink: self.face_lifecycle_sink(),
                    side: Arc::clone(&self.inner.side),
                },
            )
            .instrument(tracing::info_span!(
                target: t::FACE_SYSTEM,
                "face_read",
                face_id = face_id.0,
            )),
        ));

        let ctx = self.discovery_ctx();
        discovery.on_face_up(face_id, &*ctx);

        if let Some(sink) = self.face_lifecycle_sink() {
            sink.on_up(face_id);
        }
    }

    /// Register a send-only face (no recv loop spawned).
    ///
    /// For faces created by a listener that handles inbound packets itself
    /// via `inject_packet`.
    pub fn add_face_send_only<F: ndn_transport::Transport + 'static>(
        &self,
        face: F,
        cancel: CancellationToken,
    ) {
        let face_id = face.id();
        let kind = face.kind();
        // Its own token, a child of the caller's (see `wire_face`).
        let cancel = cancel.child_token();
        let (send_tx, send_rx) = mpsc::channel(DEFAULT_SEND_QUEUE_CAP);
        let state = FaceState::new(
            cancel.clone(),
            FacePersistency::OnDemand,
            send_tx,
            self.inner.runtime.unix_nanos(),
        );
        self.inner.face_states.insert(face_id, state);
        self.inner.face_table.insert(face);
        self.inner.side.configure_face(face_id, kind);

        let erased = self
            .inner
            .face_table
            .get(face_id)
            .expect("face was just inserted");
        let discovery = Arc::clone(&self.inner.discovery);
        let discovery_ctx = self.discovery_ctx();
        self.inner.runtime.spawn(Box::pin(
            run_face_sender(
                erased,
                send_rx,
                FacePersistency::OnDemand,
                crate::dispatcher::FaceRunnerCtx {
                    face_id,
                    cancel,
                    face_table: Arc::clone(&self.inner.face_table),
                    fib: Arc::clone(&self.inner.fib),
                    rib: Arc::clone(&self.inner.rib),
                    face_states: Arc::clone(&self.inner.face_states),
                    discovery: Arc::clone(&discovery),
                    discovery_ctx: Arc::clone(&discovery_ctx),
                    runtime: Arc::clone(&self.inner.runtime),
                    face_lifecycle_sink: self.face_lifecycle_sink(),
                    side: Arc::clone(&self.inner.side),
                },
            )
            .instrument(tracing::info_span!(
                target: t::FACE_SYSTEM,
                "face_write",
                face_id = face_id.0,
            )),
        ));

        discovery.on_face_up(face_id, &*discovery_ctx);
    }

    /// Inject a raw packet into the pipeline as if it arrived from `face_id`. It never waits for
    /// room: a packet there is none for is lost, as one a face's reader brings, counted
    /// `in_drops` at the face that lost it.
    ///
    /// Returns `Err(())` once the pipeline has ended.
    pub async fn inject_packet(
        &self,
        raw: bytes::Bytes,
        face_id: FaceId,
        arrival: u64,
        meta: ndn_discovery_core::InboundMeta,
    ) -> Result<(), ()> {
        // Discovery's recv path bypasses the LinkService feature pipeline, so
        // feed inbound bytes to the reliability feature here (peer Acks clear
        // tracked frames; received reliable frames queue an Ack). Socket faces
        // drive the same state via `LinkServiceFeature::on_ingress`.
        if let Some(face) = self.inner.face_table.get(face_id)
            && let Some(feature) = face.link_service.reliability_feature_handle()
        {
            feature.note_receive(&raw);
        }

        let inbox = self.inner.inbox.get().ok_or(())?;
        let packet = InboundPacket {
            raw,
            face_id,
            arrival,
            meta,
        };
        match inbox.bring(packet, &self.inner.face_states) {
            true => Ok(()),
            false => Err(()),
        }
    }

    pub fn face_token(&self, face_id: FaceId) -> Option<CancellationToken> {
        self.inner
            .face_states
            .get(&face_id)
            .map(|r| r.cancel.clone())
    }

    /// Per-face NDNLPv2 reassembly counters, for `faces/list`.
    ///
    /// Multi-fragment delivery is all-or-nothing: a packet needing N fragments
    /// only completes when every index arrives, so on a lossy link completion
    /// falls as (1-p)^N while single-fragment traffic is barely touched. That
    /// asymmetry is invisible in the byte/packet counters, which is why these
    /// are surfaced separately.
    pub fn reassembly_stats(
        &self,
        face_id: FaceId,
    ) -> Option<ndn_packet::fragment::ReassemblyStats> {
        self.inner.reassembly.get(&face_id).map(|b| b.stats())
    }

    /// Expire reassembly groups past their timeout across every face.
    ///
    /// Returns the number of groups discarded. `ReassemblyBuffer::process`
    /// only purges when the per-face table is FULL
    /// (`MAX_PENDING_PACKETS`), so without a periodic sweep the timeout is
    /// effectively inert: abandoned groups from lost fragments sit until the
    /// table fills, and the `timed_out` / `fragments_wasted` counters stay at
    /// zero however much traffic is actually being abandoned.
    pub fn purge_expired_reassembly(&self) -> u64 {
        let mut purged = 0u64;
        for mut entry in self.inner.reassembly.iter_mut() {
            let before = entry.stats().timed_out;
            entry.purge_expired();
            purged += entry.stats().timed_out - before;
        }
        purged
    }

    pub fn face_states(&self) -> Arc<DashMap<FaceId, FaceState>> {
        Arc::clone(&self.inner.face_states)
    }

    /// Enable or disable learning routes from validated `32=PA` prefix
    /// announcements even when the active strategy is not `self-learning` or
    /// `auto` (e.g. multi-bearer mobile nodes running `MulticastStrategy` on `/`).
    pub fn set_learn_prefix_announcements(&self, enabled: bool) {
        self.inner
            .learn_prefix_announcements
            .store(enabled, Ordering::Relaxed);
    }

    /// Toggle the NFD `LocalFieldsEnabled` flag on `face_id` (bit 0 of
    /// `FaceStatus.Flags`). When enabled, the dispatcher attaches the NDNLPv2
    /// `IncomingFaceId` header to that face's LP-framed egress — the ingress
    /// face of the forwarded Interest/Data — matching NFD's
    /// `GenericLinkService::encodeLpFields` gate on `allowLocalFields`.
    /// Off by default. (In-process source-face provenance for mgmt rides the
    /// tag-bag separately; see `InProcHandle::recv_tagged`.)
    pub fn set_local_fields(&self, face_id: FaceId, enabled: bool) {
        if let Some(state) = self.inner.face_states.get(&face_id) {
            state.set_local_fields_bit(enabled);
        }
    }

    /// Require cryptographic Data validation on `face_id` even though it is a
    /// program face. Off by default (program faces are trusted by OS access
    /// control or by being in-process, and skip verification; every other face
    /// is always validated). Enable on a multi-tenant host so a
    /// malicious/buggy local app cannot inject forged Data into the shared CS
    /// or satisfy another app's Interests. Fail-closed: with no validator
    /// configured, Data on a required-validation face is dropped. See
    /// `data_pipeline`.
    pub fn set_require_data_validation(&self, face_id: FaceId, enabled: bool) {
        if let Some(state) = self.inner.face_states.get(&face_id) {
            state.set_require_data_validation(enabled);
        }
    }

    /// Leave the Data the consumer on `face_id` asks for to that consumer to
    /// judge (one that verifies by rules of its own, such as a routing
    /// protocol). Off by default. Data that answers its Interest is handed to
    /// it as it arrives, unvalidated, and for its sake neither cached nor
    /// held back for a certificate; other downstreams of the same Data get it
    /// validated as ever. Its Interests are not answered from the Content
    /// Store, where a forgery this forwarder took for valid would outlast
    /// every retry.
    pub fn set_consumer_validates(&self, face_id: FaceId, enabled: bool) {
        if let Some(state) = self.inner.face_states.get(&face_id) {
            state.consumer_validates.store(enabled, Ordering::Relaxed);
        }
    }

    /// The Interests of the consumer on `face_id` ask what others have, not
    /// what this node holds already: no answer comes from the Content Store
    /// or from the face `own` (a producer that serves this node's copies).
    /// Nobody else's Interest is touched by it: at the same name and time
    /// `own` and the Content Store answer it as ever. For as long as the
    /// face lives.
    pub fn set_asks_past(&self, face_id: FaceId, own: Option<FaceId>) {
        if let Some(state) = self.inner.face_states.get(&face_id) {
            let _ = state.asks_past.set(own);
        }
    }
}

pub(crate) fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Tracks fire-and-forget tasks spawned via the runtime abstraction so the
/// same path works on native (Tokio) and wasm32 (wasm-bindgen-futures), where
/// no `JoinHandle` equivalent exists. Each task drops a oneshot sender on
/// exit; `join_all` awaits the corresponding receivers.
pub(crate) struct TaskTracker {
    runtime: Arc<dyn Runtime>,
    drains: Vec<oneshot::Receiver<()>>,
}

impl TaskTracker {
    pub(crate) fn new(runtime: Arc<dyn Runtime>) -> Self {
        Self {
            runtime,
            drains: Vec::new(),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn spawn<F>(&mut self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        self.drains.push(rx);
        self.runtime.spawn(Box::pin(async move {
            fut.await;
            let _ = tx.send(());
        }));
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn spawn<F>(&mut self, fut: F)
    where
        F: std::future::Future<Output = ()> + 'static,
    {
        let (tx, rx) = oneshot::channel();
        self.drains.push(rx);
        self.runtime.spawn(Box::pin(async move {
            fut.await;
            let _ = tx.send(());
        }));
    }

    pub(crate) async fn join_all(self) {
        for rx in self.drains {
            let _ = rx.await;
        }
    }
}

/// Cooperative shutdown control for a running [`ForwarderEngine`].
///
/// Signals the engine's cancellation token and then waits on its task tracker
/// so every pipeline, face, and background task drains before returning — an
/// ordered teardown rather than an abrupt drop that could leave sockets or
/// store writes half-finished.
pub struct ShutdownHandle {
    pub(crate) cancel: CancellationToken,
    pub(crate) tracker: TaskTracker,
}

impl ShutdownHandle {
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.tracker.join_all().await;
    }

    /// Run the engine for the rest of the process's life: consume the handle, giving up
    /// cooperative shutdown. The named replacement for the `std::mem::forget(shutdown)` idiom —
    /// same effect, but it reads as intent instead of a leak workaround. Teardown then happens
    /// at process exit (sockets close abruptly), which is exactly what a daemon or demo that
    /// never shuts down early wants.
    pub fn detach(self) {
        // Deliberate: the cancellation token and task-drain receivers must outlive every
        // engine task, i.e. the whole process. (Dropping them is inert today — tokens don't
        // cancel on drop — but `detach()` pins the contract, not the implementation detail.)
        std::mem::forget(self);
    }
}

/// Per-face outbound send task, preserving per-face ordering (critical for
/// TCP TLV framing). It also sends the Acks owed, the retransmissions and the
/// idle beacon, each at its deadline; with none of them owed it sleeps.
pub(crate) async fn run_face_sender(
    face: Arc<ndn_transport::Face>,
    mut rx: mpsc::Receiver<EgressItem>,
    persistency: FacePersistency,
    ctx: crate::dispatcher::FaceRunnerCtx,
) {
    let crate::dispatcher::FaceRunnerCtx {
        face_id,
        cancel,
        face_table,
        fib,
        rib,
        face_states,
        discovery,
        discovery_ctx,
        runtime,
        face_lifecycle_sink,
        side,
    } = ctx;
    // G4: if this face has an egress scheduler installed, the send loop drains *it* (in
    // priority order) instead of the raw `rx`. `None` ⇒ the FIFO default (drain `rx`).
    let scheduler = face_states.get(&face_id).and_then(|s| s.scheduler.clone());
    // LP reliability (RTT samples, RTO expiry, duplicate window) and congestion
    // marking time themselves on the engine's runtime, like everything else in
    // the engine. The timers below already sleep on the runtime; with the
    // features on the host clock, a simulated link's RTO elapsed in however
    // much wall time the simulator took, not in virtual time.
    face.link_service
        .wire_clock(Arc::clone(&runtime) as Arc<dyn ndn_runtime::Now>);
    // NDNLPv2 reliability lives entirely in the per-face `ReliabilityFeature`
    // (runtime-mutable via `faces/update` / discovery enablement). The send arm
    // frames through it when enabled; the timers below pump its retransmissions
    // and Acks, and run only while it owes any.
    let lp_reliability_feature = face.link_service.reliability_feature_handle();
    // Fragment below the path MTU on DATAGRAM faces only.
    //
    // A UDP face that hands an 8800-byte frame to IP makes IP fragment it, and
    // losing any one fragment destroys the whole Data — LpReliability cannot
    // retransmit the missing piece because it never owned the split. Measured
    // on a Wi-Fi fleet carrying video: 210705 reassemblies required / 51444 ok
    // = 76% IP-reassembly FAILURE, 868k fragments; telemetry (one datagram)
    // was fine while video (~6.7 KB Data) collapsed. On a LOSSLESS link the
    // same IP fragmentation is harmless, which is why a veth reproducer showed
    // 10 fps and the radio link showed 0.1 fps.
    //
    // Stream faces (Unix/TCP) must NOT be fragmented here: the kernel already
    // segments them, and fragmenting corrupted application framing — every
    // agent crash-looped on "Expecting LpPacket element, but TLV has type 140"
    // when this was applied globally.
    if let Some(feature) = lp_reliability_feature.as_ref() {
        const DATAGRAM_FRAGMENT_MTU: usize = 1452; // matches NFD's peer faces
        if face.kind().uses_udp_datagram_reliability() {
            // Never above what the transport itself sends (`UdpFace` advertises
            // 1400). A reliable frame of 1401-1452 B otherwise hit
            // `LpLinkService::send`'s re-fragment branch, which re-framed its
            // payload under fresh TxSequences and left the original TxSequence
            // tracked but never on the wire: RTO "retransmitted" it by
            // re-fragmenting again (whole extra copies of the packet, invisible
            // to LP dedup) and then gave it up. NFD's GenericLinkService
            // fragments at `Transport::getMtu()`, so the two never disagree.
            let mtu = face
                .transport
                .send_mtu()
                .map_or(DATAGRAM_FRAGMENT_MTU, |m| m.min(DATAGRAM_FRAGMENT_MTU));
            feature.set_mtu(mtu);
            // A fragmenting datagram face needs the lossy-link retry profile.
            // `LpLinkService::new()` hands every face
            // `ReliabilityConfig::default()` — max_retries 1 — so the tuned
            // `wifi()` profile (retries 3, unacked 512, retx/tick 16) was
            // dead code, referenced only from a unit test. NFD's LpReliability
            // defaults to 3 retries; giving up after one on a link that
            // fragments every multi-KB packet means a single unlucky fragment
            // kills its whole group with no second chance.
            feature.apply_config(ndn_transport::reliability::ReliabilityConfig::wifi());
        }
    }
    // A-LAL idle-fallback beacon (CCLF): emitted on a face that has been silent
    // for the configured interval. No timer runs unless a beacon is installed.
    let a_lal_feature = face.link_service.a_lal_feature_handle();

    // How long a standalone Ack waits, and how far apart retransmissions are at
    // least. A late Ack inflates the peer's RTT sample, which inflates its RTO,
    // so an oversized delay feeds back into slower recovery.
    //
    // NFD flushes pending Acks on `idleAckTimerPeriod` = 5 ms and runs
    // retransmission off the per-fragment RTO. We had BOTH bound to this one
    // 50 ms tick, so an Ack could sit 10x longer than NFD's before going out.
    //
    // That delay is what manufactures the retransmit storm. Acks accumulate
    // while they wait and up to MAX_PIGGYBACKED_ACKS=16 then ride a single
    // frame, and the receiver's loss detector adds +1 per acked TxSequence --
    // so ONE late-arriving batch adds +16 to a frame that merely arrived out
    // of order and blows past seqNumLossThreshold=3 instantly, while that
    // frame's own Ack is still queued behind the others.
    //
    // Measured on the fleet before this change: acks deliver at 99.8%, yet
    // ~20% of fragments were fast-retransmitted and ~46% of those were
    // spurious (the GCS logged 6795 duplicates against 14850 retransmits in
    // 120 s). So the acks were not being LOST, they were being BATCHED.
    //
    // An Ack no frame has piggybacked within NFD's 5 ms goes out alone. Frames
    // past their RTO are retransmitted a batch each 50 ms, the first 50 ms after
    // there was a frame in flight: on a local radio the RTO is a few ms, and an
    // Ack held back at the peer or behind other traffic takes as long.
    const ACK_DELAY: std::time::Duration = std::time::Duration::from_millis(5);
    const RETX_APART: std::time::Duration = std::time::Duration::from_millis(50);

    let handle_send_error = |e: ndn_transport::FaceError| -> bool {
        // ICMP-derived errors say "the peer is unreachable right now", not
        // "this face is broken". A connected UDP socket surfaces
        // ECONNREFUSED for as long as the peer's port is closed — which is
        // exactly what a neighbour restarting its forwarder looks like — and
        // the socket recovers by itself the moment the peer returns (verified
        // on Linux aarch64 and macOS: the error alternates one-shot per ICMP
        // and the same socket keeps working afterwards).
        //
        // Tearing the face down here would turn every peer restart into a lost
        // route, which is why a connected socket previously looked unusable.
        if let ndn_transport::FaceError::Io(io) = &e {
            use std::io::ErrorKind::*;
            if matches!(
                io.kind(),
                ConnectionRefused | HostUnreachable | NetworkUnreachable | NetworkDown
            ) {
                tracing::debug!(
                    target: t::FACE_SYSTEM, face=%face_id, error=%e,
                    "transient unreachability on send, keeping the face"
                );
                return false;
            }
        }
        match persistency {
            FacePersistency::Permanent => {
                tracing::warn!(target: t::FACE_SYSTEM, face=%face_id, error=%e, "send error on permanent face, continuing");
                false
            }
            _ => {
                tracing::warn!(target: t::FACE_SYSTEM, face=%face_id, error=%e, "send error, closing face");
                if persistency == FacePersistency::OnDemand {
                    discovery.on_face_down(face_id, &*discovery_ctx);
                    // Publish Down BEFORE removing the face so subscribers
                    // see the transition with the right face_id even when a
                    // faces/list poller races the cleanup.
                    if let Some(sink) = face_lifecycle_sink.as_ref() {
                        sink.on_down(face_id);
                    }
                    if let Some((_, state)) = face_states.remove(&face_id) {
                        state.cancel.cancel();
                    }
                    rib.handle_face_down(face_id, &fib);
                    fib.remove_face(face_id);
                    face_table.remove(face_id);
                    side.remove_face(face_id);
                    if let Some(inner) = discovery_ctx.inner.upgrade() {
                        inner.measurements.remove_face(face_id);
                    }
                }
                true
            }
        }
    };

    // Fixed deadlines, looked at before each egress item, NOT a fresh timer per
    // iteration.
    //
    // `select!` is `biased` with egress polled before the timer, so recreating
    // the sleep each pass let any packet reset it: it then fired only in an
    // idle gap and was starved exactly when the link was
    // busy — i.e. when recovery matters. Measured consequence on the fleet:
    // Acks flushed only in lulls, so RTT samples were too sparse for the RTO to
    // converge (faces sat at the 1 s initial value), and retransmission latency
    // was not RTO-bounded but "time until the next lull" — multi-second stalls
    // that an in-order stream turns into bursts. NFD has no such coupling: its
    // LpReliability timers are scheduled independently of egress activity.
    //
    // Absolute deadlines are met no matter how busy egress is. A deadline is
    // `None` while nothing is owed; the feature then tells of what comes to be
    // owed, and keeps the notice while this loop is elsewhere.
    let reliability = lp_reliability_feature.as_deref();
    let a_lal = a_lal_feature.as_deref();
    let mut acks_at = None;
    let mut retx_at = None;
    let mut beacon_at = a_lal
        .and_then(|a| a.beacon_in())
        .map(|wait| runtime.now() + wait);
    // The notices, waited for across packets and not taken up anew for every one. One that comes
    // while a packet is sent stays with its future until the next pass.
    let owes = || async {
        match reliability {
            Some(feature) => feature.owed().await,
            None => std::future::pending().await,
        }
    };
    let beacon_changes = || async {
        match a_lal {
            Some(a) => a.beacon_set().await,
            None => std::future::pending().await,
        }
    };
    let mut owed = std::pin::pin!(owes());
    let mut beacon_set = std::pin::pin!(beacon_changes());
    // The timer that runs, and until when: kept while that stays the next deadline.
    let mut timer: Option<(ndn_runtime::Instant, ndn_runtime::BoxFuture)> = None;
    loop {
        if let Some(feature) = reliability {
            if acks_at.is_none() && feature.acks_wait() {
                acks_at = Some(runtime.now() + ACK_DELAY);
            }
            if feature.retransmit_moved() {
                let left = feature.retransmit_in();
                retx_at = left.map(|wait| runtime.now() + wait.max(RETX_APART));
            }
        }
        let next = [acks_at, retx_at, beacon_at].into_iter().flatten().min();
        let wait = next.map(|at| at.saturating_duration_since(runtime.now()));
        if wait.is_some_and(|wait| wait.is_zero()) {
            let now = runtime.now();
            let due = |at: Option<ndn_runtime::Instant>| at.is_some_and(|at| at <= now);
            if let Some(feature) = reliability {
                if due(retx_at) {
                    // The limit is read now, not at framing: a path's frame
                    // size can fall between the two (a QUIC link's datagram
                    // size does), and a retransmission goes out as it is.
                    for wire in feature.take_retransmissions(face.transport.send_mtu()) {
                        let res = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            r = face.send_bytes(wire) => r,
                        };
                        if let Err(e) = res
                            && handle_send_error(e)
                        {
                            return;
                        }
                    }
                    let left = feature.retransmit_in();
                    retx_at = left.map(|wait| now + wait.max(RETX_APART));
                }
                if due(acks_at) {
                    acks_at = None;
                    // Before they are taken: one that comes meanwhile is told of.
                    feature.acks_go();
                    // Acks no outgoing frame has piggybacked go out, all of them
                    // batched into as few packets as the MTU allows -- normally
                    // one. The recv path does not Ack per frame; this and
                    // `on_send`'s piggybacking are the only Ack emitters.
                    while let Some(ack) = feature.take_acks(face.transport.send_mtu()) {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            _ = face.send_bytes(ack) => {}
                        }
                    }
                }
            }
            if let Some(a) = a_lal
                && due(beacon_at)
            {
                // Egress since the timer was set put the beacon off.
                if let Some(beacon) = a.due_beacon() {
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        r = face.send_bytes(beacon) => r,
                    };
                    if let Err(e) = res
                        && handle_send_error(e)
                    {
                        return;
                    }
                }
                // Still due: its source had none. It is asked again an interval on.
                beacon_at = a.beacon_in().map(|wait| {
                    let wait = Some(wait).filter(|wait| !wait.is_zero());
                    runtime.now() + wait.or(a.beacon_interval()).unwrap_or_default()
                });
            }
            continue;
        }
        if timer.as_ref().map(|(at, _)| *at) != next {
            timer = next.zip(wait).map(|(at, wait)| (at, runtime.sleep(wait)));
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            item = async {
                match scheduler.as_ref() {
                    Some(s) => s.dequeue().await,
                    None => rx.recv().await,
                }
            } => {
                let first = match item {
                    Some(p) => p,
                    None => break,
                };

                let bump = |wires: &[bytes::Bytes]| {
                    if let Some(state) = face_states.get(&face_id) {
                        let total: u64 = wires.iter().map(|w| w.len() as u64).sum();
                        state.counters.out_bytes.fetch_add(total, Ordering::Relaxed);
                    }
                };

                // An Interest with an in-process answer token goes beside its
                // bytes, never framed, batched or reliability-tracked.
                if let Some(token) = first.2.answer_token {
                    bump(std::slice::from_ref(&first.0));
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        r = face.send_interest_with_token(first.0, first.1, token) => r,
                    };
                    if let Err(e) = res
                        && handle_send_error(e)
                    {
                        return;
                    }
                    continue;
                }

                // Reliability frames canonically per packet (TxSequence +
                // piggybacked Acks + retx tracking) and is low-volume, so it
                // bypasses cross-item batching. It frames a *bare* packet: an
                // item whose intent is a Nack or carries LP headers is framed
                // as the intent says and goes out as it is, with no TxSequence
                // (a Nack lost is an Interest asked again; reframed through
                // `frame` it would leave as the Interest it wraps).
                if lp_reliability_feature.as_ref().is_some_and(|f| f.is_enabled()) {
                    let h = &first.2.headers;
                    let plain = first.2.nack.is_none()
                        && h.pit_token.is_none()
                        && h.congestion_mark.is_none()
                        && h.incoming_face_id.is_none()
                        && h.next_hop_face_id.is_none()
                        && h.cache_policy.is_none()
                        && h.side_route.is_none();
                    let wires = if plain {
                        lp_reliability_feature
                            .as_ref()
                            .unwrap()
                            .frame(&first.0, face.transport.send_mtu())
                    } else {
                        vec![frame_bytes_with_intent(
                            &first.0,
                            &first.2,
                            face.kind().uses_lp_framing(),
                        )]
                    };
                    bump(&wires);
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return,
                        r = face.send_batch(&wires, Some(first.1)) => r,
                    };
                    if let Err(e) = res
                        && handle_send_error(e)
                    {
                        return;
                    }
                } else {
                    // Opportunistic egress batching: drain whatever is already
                    // queued (non-blocking — no added latency at low load) and
                    // coalesce same-`source` runs into one `send_batch`, i.e. a
                    // single `sendmmsg` on UDP, one ring tail advance on SHM, or
                    // one flushed write on Unix/TCP. Source grouping keeps the
                    // egress feature context (e.g. IncomingFaceId) correct.
                    //
                    // Drain from whichever queue `first` came from: the scheduler when QoS
                    // is installed (the raw `rx` is bypassed in that mode — enqueue feeds
                    // the scheduler, not the channel — so draining `rx` here would always
                    // be empty and silently collapse batching to one packet per syscall),
                    // else the raw channel.
                    const MAX_DRAIN: usize = 64;
                    let lp = face.kind().uses_lp_framing();
                    let mut items = vec![first];
                    while items.len() < MAX_DRAIN {
                        let next = match scheduler.as_ref() {
                            Some(s) => s.try_dequeue(),
                            None => rx.try_recv().ok(),
                        };
                        match next {
                            Some(i) => items.push(i),
                            None => break,
                        }
                    }
                    let mut idx = 0;
                    while idx < items.len() {
                        let src = items[idx].1;
                        if let Some(token) = items[idx].2.answer_token {
                            let payload = items[idx].0.clone();
                            idx += 1;
                            bump(std::slice::from_ref(&payload));
                            let res = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return,
                                r = face.send_interest_with_token(payload, src, token) => r,
                            };
                            if let Err(e) = res
                                && handle_send_error(e)
                            {
                                return;
                            }
                            continue;
                        }
                        let mut wires = Vec::new();
                        while idx < items.len()
                            && items[idx].1 == src
                            && items[idx].2.answer_token.is_none()
                        {
                            wires.push(frame_bytes_with_intent(&items[idx].0, &items[idx].2, lp));
                            idx += 1;
                        }
                        bump(&wires);
                        let res = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            r = face.send_batch(&wires, Some(src)) => r,
                        };
                        if let Err(e) = res
                            && handle_send_error(e)
                        {
                            return;
                        }
                    }
                }
            },
            // An Ack or a frame in flight came to be owed: its deadline is set above.
            () = &mut owed => owed.set(owes()),
            () = &mut beacon_set => {
                beacon_set.set(beacon_changes());
                beacon_at = a_lal
                    .and_then(|a| a.beacon_in())
                    .map(|wait| runtime.now() + wait);
            }
            () = async {
                match timer.as_mut() {
                    Some((_, sleep)) => sleep.await,
                    None => std::future::pending().await,
                }
            } => timer = None,
        }
    }
}

/// Lets an external face provisioner (interface enumeration, auto-multicast,
/// hotplug — see `ndn_transport::FaceSink`) install and tear down faces on the
/// engine. Implemented here so the provisioner stays decoupled from the engine
/// and is reusable by any engine that embeds a `ForwarderEngine`.
impl ndn_transport::FaceSink for ForwarderEngine {
    fn alloc_face_id(&self) -> FaceId {
        self.faces().alloc_id()
    }

    fn install_transport<T: ndn_transport::Transport + 'static>(
        &self,
        face: T,
        cancel: CancellationToken,
        persistency: FacePersistency,
    ) {
        self.add_face_with_persistency(face, cancel, persistency);
    }

    fn installed_face_ids(&self) -> Vec<FaceId> {
        self.faces().face_ids()
    }

    fn face_local_uri(&self, id: FaceId) -> Option<String> {
        self.faces().get(id).and_then(|f| f.local_uri())
    }

    fn cancel_face(&self, id: FaceId) {
        if let Some(tok) = self.face_token(id) {
            tok.cancel();
        }
    }
}
