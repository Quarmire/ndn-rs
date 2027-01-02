use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(target_arch = "wasm32"))]
use dashmap::DashMap;
use smallvec::SmallVec;
use tokio::sync::Notify;

use ndn_packet::lp::TraceId;
use ndn_packet::{Name, NameComponent, Selector};

/// Pre-computed cumulative name-prefix hashes, hashed once at TLV decode and
/// reused across PIT check/match/nack without re-hashing components.
///
/// Ref: Shi et al., "NDN-DPDK: NDN Forwarding at 100 Gbps on Commodity
/// Hardware" (ACM ICN 2020), §3.1.
#[derive(Clone, Debug)]
pub struct NameHashes {
    pub prefix_hashes: SmallVec<[u64; 8]>,
}

const HASH_MIX: u64 = 0x517cc1b727220a95;

impl NameHashes {
    pub fn compute(name: &Name) -> Self {
        Self::from_components(name.components())
    }

    pub fn from_components(components: &[NameComponent]) -> Self {
        let mut prefix_hashes = SmallVec::with_capacity(components.len());
        let mut state: u64 = 0;
        for comp in components {
            state = Self::accumulate(state, comp);
            prefix_hashes.push(state);
        }
        Self { prefix_hashes }
    }

    pub fn full_hash(&self) -> u64 {
        self.prefix_hashes.last().copied().unwrap_or(0)
    }

    pub fn prefix_hash(&self, n: usize) -> u64 {
        if n == 0 { 0 } else { self.prefix_hashes[n - 1] }
    }

    pub fn len(&self) -> usize {
        self.prefix_hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prefix_hashes.is_empty()
    }

    pub fn full_name_hash(name: &Name) -> u64 {
        let mut state: u64 = 0;
        for comp in name.components() {
            state = Self::accumulate(state, comp);
        }
        state
    }

    fn accumulate(state: u64, comp: &NameComponent) -> u64 {
        let mut h = DefaultHasher::new();
        comp.hash(&mut h);
        let comp_hash = h.finish();
        state.wrapping_mul(HASH_MIX).wrapping_add(comp_hash)
    }
}

/// A stable, cheaply-copyable reference to a PIT entry.
///
/// Hash of `(Name, discriminator)`. The **ForwardingHint is deliberately NOT in
/// the key**: returning Data carries no hint, so it is matched by name alone —
/// keying the entry on the hint would orphan a hinted Interest's Data at the
/// node that strips the hint in its producer region (the Data, hint-less, would
/// never find the hint-keyed entry). The hint is a forwarding-decision input
/// (consulted from the Interest packet in the strategy stage), not an
/// aggregation key. Selectors are also *not* part of the key — they live on each
/// [`InRecord`] so heterogeneous downstreams aggregate into a single entry.
/// Mirrors NFD `daemon/table/pit-entry.cpp` (keyed by name, not hint).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PitToken(pub u64);

/// Discriminator that keeps marker-bearing (persistent-attach) Interests in a
/// separate PIT entry from classical Interests at the same logical name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum PitKeyDiscriminator {
    #[default]
    Classical,
    PersistentAttach,
    /// An Interest that wants no answer of this face, asked of everybody else: kept apart from
    /// the others at its name, which that face may answer ([`Pit::note_past`]).
    Past(u64),
}

impl PitToken {
    pub fn from_interest(name: &Name) -> Self {
        Self::from_interest_full(name, None)
    }

    pub fn from_interest_full(name: &Name, forwarding_hint: Option<&[Arc<Name>]>) -> Self {
        let name_hash = NameHashes::full_name_hash(name);
        Self::from_name_hash(name_hash, forwarding_hint)
    }

    pub fn from_name_hash(name_hash: u64, forwarding_hint: Option<&[Arc<Name>]>) -> Self {
        Self::from_name_hash_keyed(name_hash, forwarding_hint, PitKeyDiscriminator::Classical)
    }

    pub fn from_name_hash_keyed(
        name_hash: u64,
        forwarding_hint: Option<&[Arc<Name>]>,
        disc: PitKeyDiscriminator,
    ) -> Self {
        // The ForwardingHint is intentionally excluded from the key — see the
        // `PitToken` doc comment. Returning Data has no hint, so it must match by
        // name; including the hint here would drop a hinted Interest's Data at the
        // hint-stripping (producer-region) node.
        let _ = forwarding_hint;
        let mut h = DefaultHasher::new();
        name_hash.hash(&mut h);
        disc.hash(&mut h);
        PitToken(h.finish())
    }

    pub fn persistent_attach(name: &Name) -> Self {
        Self::from_name_hash_keyed(
            NameHashes::full_name_hash(name),
            None,
            PitKeyDiscriminator::PersistentAttach,
        )
    }

    pub fn persistent_attach_full(name: &Name, forwarding_hint: Option<&[Arc<Name>]>) -> Self {
        Self::from_name_hash_keyed(
            NameHashes::full_name_hash(name),
            forwarding_hint,
            PitKeyDiscriminator::PersistentAttach,
        )
    }
}

/// State for a persistent PIT in-record (one that survives multiple Data
/// matches). Per-in-record credit lets multiple persistent-attach subscribers
/// aggregate into one entry while owning independent ACL, expiry, and credit.
#[derive(Clone, Debug)]
pub struct PersistentState {
    /// Remaining Data packets before the in-record is reaped.
    pub data_count_remaining: u32,
    /// Absolute deadline (nanoseconds since UNIX_EPOCH).
    pub reap_at: u64,
    /// Stable correlation handle (F15). When set, the surviving budget is
    /// parked in the [`Pit`] orphan index if the in-record's face is torn
    /// down, and spliced back when the subscription is re-expressed on a new
    /// face carrying the same id. `None` → no survival (dies with the face).
    pub subscription_id: Option<bytes::Bytes>,
}

/// Budget/deadline parked when a persistent in-record's face is removed, keyed
/// by its [`PersistentState::subscription_id`]. A re-expression with the same
/// id reclaims it via [`Pit::take_orphan`], so a face flap doesn't reset the
/// subscription's credit. Bounded in time by `reap_at` (the reaper evicts
/// expired orphans).
#[derive(Clone, Debug)]
pub struct OrphanedSubscription {
    pub data_count_remaining: u32,
    pub reap_at: u64,
}

#[derive(Clone, Debug)]
pub struct InRecord {
    pub face_id: u64,
    pub nonce: u32,
    pub expires_at: u64,
    /// NDNLPv2 PIT token from the LP header; must be echoed back in Data/Nack.
    pub lp_pit_token: Option<bytes::Bytes>,
    /// Originator's selectors. Stored per-in-record so the match stage can
    /// filter per-downstream (e.g. apply `MustBeFresh` only to the in-records
    /// that asked for it). Mirrors NFD `pit-in-record.hpp` `m_lastInterest`.
    pub selector: Selector,
    /// `Some` when this in-record came in via a validated substrate-marker
    /// Interest.
    pub persistent: Option<PersistentState>,
    /// Trace IDs observed on this in-record's Interest; emitted as one span
    /// per aggregated consumer on Data fan-out.
    pub trace_ids: SmallVec<[TraceId; 1]>,
    /// The downstream's `ApplicationParameters` and the elements after it
    /// (`Interest::parameters_portion`), for a parameterized Interest: a
    /// Nack to this downstream encloses its Interest rebuilt with them, so
    /// the name's `ParametersSha256DigestComponent` still covers what the
    /// Nack carries. A slice of the received packet, held until the entry
    /// is consumed.
    pub parameters: Option<bytes::Bytes>,
    /// Its hint and hop limit, as this forwarder sends them on: for the
    /// Interest sent again to another upstream.
    pub forwarding: ndn_packet::interest::ForwardingFields,
    /// It is for a face named by the asker or by a reverse route, not by the
    /// FIB: when that one refuses, or is gone, no other is asked in its place.
    pub pinned: bool,
}

/// NFD `RetxSuppressionExponential` defaults
/// (`daemon/fw/retx-suppression-exponential.hpp`).
pub const RETX_SUPPRESS_INITIAL_NS: u64 = 10_000_000; // 10 ms
pub const RETX_SUPPRESS_MAX_NS: u64 = 250_000_000; // 250 ms
pub const RETX_SUPPRESS_MULTIPLIER: u64 = 2;

#[derive(Clone, Debug)]
pub struct OutRecord {
    pub face_id: u64,
    pub last_nonce: u32,
    pub sent_at: u64,
    /// The reason this upstream's Nack for the Interest gave (NFD `OutRecord::setIncomingNack`);
    /// `None` while it has not Nacked. Sending the Interest to the upstream again clears it.
    pub nacked: Option<ndn_packet::NackReason>,
    /// Whether this upstream answers its own Interests: it is asked once per
    /// downstream, each with that downstream's nonce ([`PitEntry::add_ask`]).
    pub answers_own: bool,
    /// For an upstream that answers its own Interests, the last ask sent to it
    /// for each downstream face, as (downstream face, nonce): its Nack answers
    /// that one ask ([`Pit::take_nacked_ask`]). Bounded by the downstream
    /// faces; empty for any other upstream.
    pub asks: SmallVec<[(u64, u32); 2]>,
}

/// What a Nack for one ask did ([`Pit::take_nacked_ask`]).
#[derive(Debug)]
pub enum NackedAsk {
    /// Another ask to the upstream is still pending and no other upstream
    /// serves this one: the Nack answered it alone, and its in-record (of the
    /// entry named) was taken out.
    Taken(Arc<Name>, InRecord),
    /// Another ask to the upstream is still pending, and another upstream
    /// that has not Nacked still serves this one: the ask waits on it.
    Held,
    /// It was the last pending ask: the upstream's out-record is Nacked and
    /// the entry is left whole.
    Last,
}

pub struct PitEntry {
    pub name: Arc<Name>,
    /// Per-entry retransmission-suppression window (NFD
    /// `decidePerPitEntry`): grows x`RETX_SUPPRESS_MULTIPLIER` on each
    /// forward, capped at `RETX_SUPPRESS_MAX_NS`. 0 = not yet set, treated as
    /// `RETX_SUPPRESS_INITIAL_NS`.
    pub retx_suppress_interval_ns: u64,
    pub in_records: Vec<InRecord>,
    pub out_records: Vec<OutRecord>,
    pub nonces_seen: SmallVec<[u32; 4]>,
    pub is_satisfied: bool,
    pub created_at: u64,
    pub expires_at: u64,
    /// Entry-level persistent state. New code installs persistent state on
    /// each in-record (see [`InRecord::persistent`]); the match stage falls
    /// back to this only when no in-record carries one.
    pub persistent: Option<PersistentState>,
    /// Overhear-cancel flag for a *scheduled* forward (CCLF election). Set when
    /// a neighbor is observed forwarding the same Interest instance (duplicate
    /// nonce) while this node has a `ForwardAfter` pending; the timer task
    /// checks it on wake and skips the redundant transmission. Inert for
    /// strategies that forward immediately.
    pub forward_cancelled: bool,
    /// Set when an out-record was pruned because its upstream face was torn
    /// down (F15 B2), until the Interest is sent again. An Interest repeated
    /// into such an entry with no out-record left, and a persistent
    /// subscription re-expressed into it, re-forwards (re-establishes the
    /// upstream leg) instead of aggregate-suppressing. Distinguishes a
    /// *lost* upstream leg from one that simply hasn't forwarded yet. It is
    /// the face lost last.
    pub upstream_lost: Option<u64>,
    /// Set while a strategy's `ForwardAfter` timer is pending for this entry
    /// so a second arrival aggregates instead of spawning a duplicate pass
    /// (decision 018). Cleared as soon as the scheduled task wakes.
    pub forward_scheduled: bool,
    /// Highest HopLimit this forwarder has already relayed upstream for this
    /// pending entry (`NDR-MAC-011`). A fresh-nonce Interest arriving with a
    /// strictly larger decremented HopLimit bypasses aggregation so expanding-
    /// ring searches pass relays that forwarded a narrower ring.
    pub last_relayed_hop_limit: Option<u8>,
    /// Number of `NDR-MAC-011` HopLimit-escalation bypasses granted for this
    /// entry (capped so a peer cannot force unbounded re-relays).
    pub hop_limit_escalations: u8,
}

/// What [`Pit::remove_face`] did.
#[derive(Debug, Default)]
pub struct FaceRemoved {
    /// Entries dropped: nobody else waited on them.
    pub dropped: usize,
    /// Entries somebody still waits on that were sent to this face and to no
    /// other that is left: nobody can answer them until they are sent again.
    /// Told again if the face is removed again and they were not sent since
    /// (it ended before another was there to be asked).
    /// Not among them are persistent subscriptions, which their subscriber
    /// re-expresses, and those that only [pinned](PitEntry::is_pinned)
    /// Interests wait on.
    pub stranded: Vec<PitToken>,
}

/// The instant, in nanoseconds, `ms` milliseconds after `now_ns`. Saturates:
/// a lifetime or freshness is a sender's number, and one past the clock's
/// range means "never" — not a panic in debug nor a deadline wrapped into the
/// past in release.
pub fn deadline_after_ms(now_ns: u64, ms: u64) -> u64 {
    now_ns.saturating_add(ms.saturating_mul(1_000_000))
}

impl PitEntry {
    pub fn new(name: Arc<Name>, now: u64, lifetime_ms: u64) -> Self {
        Self {
            name,
            retx_suppress_interval_ns: 0,
            in_records: Vec::new(),
            out_records: Vec::new(),
            nonces_seen: SmallVec::new(),
            is_satisfied: false,
            created_at: now,
            expires_at: deadline_after_ms(now, lifetime_ms),
            persistent: None,
            forward_cancelled: false,
            upstream_lost: None,
            forward_scheduled: false,
            last_relayed_hop_limit: None,
            hop_limit_escalations: 0,
        }
    }

    pub fn add_in_record(
        &mut self,
        face_id: u64,
        nonce: u32,
        expires_at: u64,
        lp_pit_token: Option<bytes::Bytes>,
        selector: Selector,
    ) {
        self.add_in_record_with_persistent(
            face_id,
            nonce,
            expires_at,
            lp_pit_token,
            selector,
            None,
            None,
        );
    }

    /// Add an in-record with optional persistent state and the Interest's
    /// parameters portion ([`InRecord::parameters`]). When `persistent` is
    /// `Some`, the entry survives until every persistent in-record exhausts
    /// its credit or the reaper fires. The record made, for what else is known
    /// of the Interest.
    #[allow(clippy::too_many_arguments)]
    pub fn add_in_record_with_persistent(
        &mut self,
        face_id: u64,
        nonce: u32,
        expires_at: u64,
        lp_pit_token: Option<bytes::Bytes>,
        selector: Selector,
        persistent: Option<PersistentState>,
        parameters: Option<bytes::Bytes>,
    ) -> &mut InRecord {
        self.add_in_record_inner(
            face_id,
            nonce,
            expires_at,
            lp_pit_token,
            selector,
            persistent,
            SmallVec::new(),
            parameters,
        )
    }

    /// Add an in-record carrying the trace IDs of its originating Interest;
    /// emitted as one OTel span per in-record on Data fan-out.
    #[allow(clippy::too_many_arguments)]
    pub fn add_in_record_with_trace_ids(
        &mut self,
        face_id: u64,
        nonce: u32,
        expires_at: u64,
        lp_pit_token: Option<bytes::Bytes>,
        selector: Selector,
        persistent: Option<PersistentState>,
        trace_ids: SmallVec<[TraceId; 1]>,
    ) {
        self.add_in_record_inner(
            face_id,
            nonce,
            expires_at,
            lp_pit_token,
            selector,
            persistent,
            trace_ids,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn add_in_record_inner(
        &mut self,
        face_id: u64,
        nonce: u32,
        expires_at: u64,
        lp_pit_token: Option<bytes::Bytes>,
        selector: Selector,
        persistent: Option<PersistentState>,
        trace_ids: SmallVec<[TraceId; 1]>,
        parameters: Option<bytes::Bytes>,
    ) -> &mut InRecord {
        if !self.nonces_seen.contains(&nonce) {
            self.nonces_seen.push(nonce);
        }
        self.in_records.push(InRecord {
            face_id,
            nonce,
            expires_at,
            lp_pit_token,
            selector,
            persistent,
            trace_ids,
            parameters,
            forwarding: Default::default(),
            pinned: false,
        });
        self.in_records.last_mut().expect("just pushed")
    }

    /// Whether everybody who still waits on it asked for one face
    /// ([`InRecord::pinned`]): no other is asked for them.
    pub fn is_pinned(&self) -> bool {
        !self.in_records.is_empty() && self.in_records.iter().all(|r| r.pinned)
    }

    pub fn is_persistent(&self) -> bool {
        self.persistent.is_some() || self.in_records.iter().any(|r| r.persistent.is_some())
    }

    /// Insert or RENEW the out-record for `face_id` (NFD
    /// `pit::Entry::insertOrUpdateOutRecord`).
    ///
    /// Does NOT touch the suppression window -- that is per forwarding
    /// DECISION, see [`Self::note_forward_decision`].
    ///
    /// Previously this always pushed, so every retransmission to the same
    /// upstream appended another record: the vector grew without bound on a
    /// retransmitting flow, `tried_faces` reported duplicates, and there was no
    /// single "last renewed" time per upstream for suppression to read.
    pub fn add_out_record(&mut self, face_id: u64, nonce: u32, sent_at: u64) {
        self.upstream_lost = None;
        match self.out_records.iter_mut().find(|r| r.face_id == face_id) {
            Some(existing) => {
                existing.last_nonce = nonce;
                existing.sent_at = sent_at;
                existing.nacked = None;
            }
            None => self.out_records.push(OutRecord {
                face_id,
                last_nonce: nonce,
                sent_at,
                nacked: None,
                answers_own: false,
                asks: SmallVec::new(),
            }),
        }
    }

    /// [`Self::add_out_record`] for an upstream that answers its own
    /// Interests, asked with `nonce` for the in-record from `downstream`: the
    /// ask replaces that downstream's previous one ([`OutRecord::asks`]).
    pub fn add_ask(&mut self, face_id: u64, downstream: u64, nonce: u32, sent_at: u64) {
        self.add_out_record(face_id, nonce, sent_at);
        if let Some(out) = self.out_records.iter_mut().find(|r| r.face_id == face_id) {
            out.answers_own = true;
            out.asks.retain(|(d, _)| *d != downstream);
            out.asks.push((downstream, nonce));
        }
    }

    /// Grow the per-entry suppression window by one FORWARD verdict (NFD
    /// `decidePerPitEntry`'s `pi->suppressionInterval *= m_multiplier`).
    ///
    /// Call this ONCE per forwarding decision, not once per upstream. NFD grows
    /// on the decision because `decidePerPitEntry` takes the PIT entry, not a
    /// face. Growing it inside `add_out_record` instead -- which multicast calls
    /// per nexthop -- made a 3-nexthop fan-out grow the window 2^3 per Interest
    /// rather than 2x, pinning it at the 250 ms cap after two Interests and
    /// suppressing retransmissions that NFD would have forwarded.
    pub fn note_forward_decision(&mut self) {
        let cur = if self.retx_suppress_interval_ns == 0 {
            RETX_SUPPRESS_INITIAL_NS
        } else {
            self.retx_suppress_interval_ns
        };
        self.retx_suppress_interval_ns = cur
            .saturating_mul(RETX_SUPPRESS_MULTIPLIER)
            .min(RETX_SUPPRESS_MAX_NS);
    }

    /// Upstreams whose last transmission is inside the per-upstream
    /// suppression window (NFD `decidePerUpstream`, used by `multicast`).
    ///
    /// Fixed `RETX_SUPPRESS_INITIAL_NS` window: NFD inserts the interval on the
    /// out-record but never grows it on this path — only `decidePerPitEntry`
    /// grows. An upstream with no out-record is NEW and never suppressed.
    ///
    /// The entry is judged as it stood at `now_ns`: an out-record sent later
    /// (`sent_at` is the forwarded Interest's arrival; a parallel pipeline can
    /// forward a later Interest first) did not exist then.
    pub fn suppressed_upstreams(&self, now_ns: u64) -> SmallVec<[u64; 4]> {
        self.out_records
            .iter()
            .filter(|r| r.sent_at <= now_ns && now_ns - r.sent_at < RETX_SUPPRESS_INITIAL_NS)
            .map(|r| r.face_id)
            .collect()
    }

    /// Whether this whole entry is inside its suppression window (NFD
    /// `decidePerPitEntry`, used by `best-route`). Read-only: the window grows
    /// in [`Self::note_forward_decision`], once per forward.
    ///
    /// An entry with no out-records is NEW and never suppressed. As in
    /// [`Self::suppressed_upstreams`], out-records sent after `now_ns` are
    /// not counted.
    pub fn entry_retx_suppressed(&self, now_ns: u64) -> bool {
        let Some(last_out) = self
            .out_records
            .iter()
            .map(|r| r.sent_at)
            .filter(|&sent_at| sent_at <= now_ns)
            .max()
        else {
            return false;
        };
        let interval = if self.retx_suppress_interval_ns == 0 {
            RETX_SUPPRESS_INITIAL_NS
        } else {
            self.retx_suppress_interval_ns
        };
        now_ns - last_out < interval
    }

    pub fn in_record_faces(&self) -> impl Iterator<Item = u64> + '_ {
        self.in_records.iter().map(|r| r.face_id)
    }

    /// Take out the records of a face that is gone. Whether that leaves the
    /// entry [stranded](FaceRemoved::stranded).
    fn prune_face(&mut self, face_id: u64) -> bool {
        self.in_records.retain(|r| r.face_id != face_id);
        let sent_to = self.out_records.len();
        self.out_records.retain(|r| r.face_id != face_id);
        if self.out_records.len() != sent_to {
            self.upstream_lost = Some(face_id);
        }
        self.upstream_lost == Some(face_id)
            && self.out_records.is_empty()
            && !self.in_records.is_empty()
            && !self.is_pinned()
            && !self.is_persistent()
    }
}

/// The Pending Interest Table.
///
/// Backed by `DashMap` on native (sharded — no global lock on the hot path)
/// and `Mutex<HashMap>` on `wasm32` (single-threaded).
///
/// **Capacity (audit D-2):** the PIT is intentionally *not* hard-capped, matching
/// NFD — a fixed ceiling would have to drop or evict pending Interests, which
/// breaks in-flight fetches and changes forwarding semantics. Reaping is purely
/// time-based (`drain_expired`, keyed on `expires_at`), so under a spoofed-name
/// Interest flood the table grows to roughly `rate × InterestLifetime`. **Flood
/// protection is therefore a deployment responsibility:** install the
/// (opt-in) `ndn-ratelimit` inbound hook for per-face/per-prefix admission
/// control. Without it there is no PIT-exhaustion defence — the same posture as
/// a bare NFD without face/strategy limits. The `orphans` map grows only from
/// *validated* persistent-subscription Interests (lower risk) and is time-reaped.
/// See also the `InterestLifetime` clamp, which bounds a single entry's lifetime.
/// Receives PIT lifecycle events, so a pre-parse name filter can mirror the PIT.
///
/// Mirrors [`crate::observable_cs::CsObserver`] in shape and in contract: **implementations must be
/// non-blocking**, because this is invoked inline on the forwarding path.
///
/// The consumer is `ndn-ext`'s Tier-1 BF-PIT (#92). A mirror that drifts from the real PIT does not
/// merely lose efficiency — a stale BF-PIT **drops Data the node is waiting for**, which presents as
/// packet loss and a retransmission rather than as a bug. That is why the hook is here, on the table
/// itself, rather than left to callers to remember at each mutation site.
pub trait PitObserver: Send + Sync + 'static {
    /// An entry was created. Called **before** the entry is stored: the Data can be in flight
    /// already, and a filter that learns of the entry after it is live has a window in which it
    /// rejects the very reply the PIT is waiting for.
    fn on_pit_insert(&self, name: &Name);
    /// An entry left the table — satisfied, expired, discarded, or dropped with its face.
    fn on_pit_remove(&self, name: &Name);
}

pub struct Pit {
    /// Optional mirror feed (#92). `None` on every node that does not run a pre-parse name filter,
    /// which is the default.
    observer: Option<std::sync::Arc<dyn PitObserver>>,
    #[cfg(not(target_arch = "wasm32"))]
    entries: DashMap<PitToken, PitEntry>,
    #[cfg(target_arch = "wasm32")]
    entries: std::sync::Mutex<std::collections::HashMap<PitToken, PitEntry>>,
    /// Surviving persistent-subscription budgets, parked when their face is
    /// removed and reclaimed on re-expression (F15). Keyed by SubscriptionId.
    #[cfg(not(target_arch = "wasm32"))]
    orphans: DashMap<bytes::Bytes, OrphanedSubscription>,
    #[cfg(target_arch = "wasm32")]
    orphans: std::sync::Mutex<std::collections::HashMap<bytes::Bytes, OrphanedSubscription>>,
    /// No entry expires before this (epoch ns; `u64::MAX`: none). It may be early (the entry it
    /// was set for was satisfied, or its deadline moved later), never late: an insert lowers it,
    /// and a drain sets it to the soonest of the entries it leaves. A deadline changed in place
    /// (`with_entry_mut`, `on_existing`) may only move later.
    next_expiry: AtomicU64,
    /// Woken when an insert lowers `next_expiry`.
    expiry_moved: Notify,
    /// Entries found expired where they were looked up ([`Self::lapse`]), for
    /// the next drain.
    lapsed: std::sync::Mutex<Vec<(PitToken, PitEntry)>>,
    /// The latest deadline (ns, the arrival clock) of any Interest by full
    /// name (`<N>/sha256digest=<d>`) admitted into this table, so Data is
    /// hashed for its full name only while such an entry may be live
    /// ([`Self::full_name_interests_may_be_pending`]). Only ever raised: it
    /// over-approximates, never under-approximates.
    full_name_until: AtomicU64,
    /// The faces Interests are asked past ([`PitKeyDiscriminator::Past`]), each with the latest
    /// deadline (ns, the arrival clock) of such an Interest.
    past: std::sync::RwLock<SmallVec<[(u64, u64); 1]>>,
    /// The latest of those deadlines: a packet looks for such an entry only until then.
    past_until: AtomicU64,
}

impl Pit {
    pub fn new() -> Self {
        Self {
            observer: None,
            #[cfg(not(target_arch = "wasm32"))]
            entries: DashMap::new(),
            #[cfg(target_arch = "wasm32")]
            entries: std::sync::Mutex::new(std::collections::HashMap::new()),
            #[cfg(not(target_arch = "wasm32"))]
            orphans: DashMap::new(),
            #[cfg(target_arch = "wasm32")]
            orphans: std::sync::Mutex::new(std::collections::HashMap::new()),
            next_expiry: AtomicU64::new(u64::MAX),
            expiry_moved: Notify::new(),
            lapsed: Default::default(),
            full_name_until: AtomicU64::new(0),
            past: Default::default(),
            past_until: AtomicU64::new(0),
        }
    }

    pub fn clear(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.entries.clear();
            self.orphans.clear();
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.entries.lock().unwrap().clear();
            self.orphans.lock().unwrap().clear();
        }
    }

    /// Attach a [`PitObserver`]. Takes `&mut self` so it can only be set during construction, before
    /// the table is shared — an observer swapped in mid-flight would miss the entries already present
    /// and then under-report their removals, corrupting a counting filter.
    pub fn set_observer(&mut self, observer: std::sync::Arc<dyn PitObserver>) {
        self.observer = Some(observer);
    }

    fn notify_insert(&self, entry: &PitEntry) {
        if let Some(o) = self.observer.as_ref() {
            o.on_pit_insert(&entry.name);
        }
    }

    fn notify_remove(&self, entry: &PitEntry) {
        if let Some(o) = self.observer.as_ref() {
            o.on_pit_remove(&entry.name);
        }
    }

    /// An entry expiring at `at` is in: the expiry task is told if it sleeps past that.
    fn note_expiry(&self, at: u64) {
        if self.next_expiry.fetch_min(at, Ordering::SeqCst) > at {
            self.expiry_moved.notify_one();
        }
    }

    /// No entry expires before this (epoch ns; `u64::MAX` when none): the expiry task sleeps
    /// until then. It may be early, never late.
    pub fn next_expiry(&self) -> u64 {
        self.next_expiry.load(Ordering::SeqCst)
    }

    /// An Interest by full name was admitted into this table, its entry
    /// expiring at `deadline` (ns). The caller bounds `deadline` by the
    /// forwarder's maximum InterestLifetime.
    pub fn note_full_name_interest(&self, deadline: u64) {
        self.full_name_until.fetch_max(deadline, Ordering::Relaxed);
    }

    /// Whether an Interest by full name admitted into this table may still
    /// be pending at `at` (ns): the Data arriving then is matched by its
    /// computed full name only while this holds.
    pub fn full_name_interests_may_be_pending(&self, at: u64) -> bool {
        at <= self.full_name_until.load(Ordering::Relaxed)
    }

    /// An Interest asked past `face` is about to be admitted at `now` (ns), its entry expiring
    /// at `deadline`.
    pub fn note_past(&self, face: u64, now: u64, deadline: u64) {
        let mut past = self.past.write().unwrap_or_else(|e| e.into_inner());
        past.retain(|(f, until)| *f == face || *until >= now);
        match past.iter_mut().find(|(f, _)| *f == face) {
            Some((_, until)) => *until = deadline.max(*until),
            None => past.push((face, deadline)),
        }
        self.past_until.fetch_max(deadline, Ordering::Release);
    }

    /// The faces an Interest pending at `at` (ns) may be asked past.
    pub fn past(&self, at: u64) -> SmallVec<[u64; 1]> {
        if at > self.past_until.load(Ordering::Acquire) {
            return SmallVec::new();
        }
        let past = self.past.read().unwrap_or_else(|e| e.into_inner());
        let live = past.iter().filter(|(_, until)| *until >= at);
        live.map(|(face, _)| *face).collect()
    }

    /// Resolves once an insert has lowered [`Self::next_expiry`] since the last time it did
    /// (one waiter: the expiry task).
    pub async fn expiry_moved(&self) {
        self.expiry_moved.notified().await;
    }

    /// Before the entry at `token` is used at `now_ns`: one that expired is
    /// absent, whether or not the expiry task came by (its timer stands still
    /// while the device sleeps, the deadlines do not). It is taken out here,
    /// and the task is woken to do the rest as for any other; a lookup that
    /// finds none expired wakes nobody.
    pub fn lapse(&self, token: &PitToken, now_ns: u64) {
        if self.next_expiry() > now_ns {
            return;
        }
        if let Some(entry) = self.remove_if(token, |e| e.expires_at <= now_ns) {
            let at = entry.expires_at;
            let mut lapsed = self.lapsed.lock().unwrap_or_else(|e| e.into_inner());
            lapsed.push((*token, entry));
            drop(lapsed);
            // After the push: a drain in between left `next_expiry` past it.
            self.note_expiry(at);
            self.expiry_moved.notify_one();
        }
    }

    pub fn insert(&self, token: PitToken, entry: PitEntry) {
        // Notify BEFORE storing: see `PitObserver::on_pit_insert`.
        self.notify_insert(&entry);
        let at = entry.expires_at;
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.entries.insert(token, entry);
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.entries.lock().unwrap().insert(token, entry);
        }
        self.note_expiry(at);
    }

    pub fn contains(&self, token: &PitToken) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        return self.entries.contains_key(token);
        #[cfg(target_arch = "wasm32")]
        return self.entries.lock().unwrap().contains_key(token);
    }

    pub fn with_entry<R, F: FnOnce(&PitEntry) -> R>(&self, token: &PitToken, f: F) -> Option<R> {
        #[cfg(not(target_arch = "wasm32"))]
        return self.entries.get(token).map(|e| f(&e));
        #[cfg(target_arch = "wasm32")]
        return self.entries.lock().unwrap().get(token).map(f);
    }

    pub fn with_entry_mut<R, F: FnOnce(&mut PitEntry) -> R>(
        &self,
        token: &PitToken,
        f: F,
    ) -> Option<R> {
        #[cfg(not(target_arch = "wasm32"))]
        return self.entries.get_mut(token).map(|mut e| f(&mut e));
        #[cfg(target_arch = "wasm32")]
        return self.entries.lock().unwrap().get_mut(token).map(f);
    }

    /// Look up the PIT entry at `name` under `disc` and call `f` on it.
    pub fn with_named_entry<R, F: FnOnce(&PitEntry) -> R>(
        &self,
        name: &Name,
        disc: PitKeyDiscriminator,
        f: F,
    ) -> Option<R> {
        let token = PitToken::from_name_hash_keyed(NameHashes::full_name_hash(name), None, disc);
        self.with_entry(&token, f)
    }

    /// Atomic check-and-insert under the per-shard write lock. Use this in
    /// any check-then-act pattern reachable from the parallel pipeline.
    pub fn with_entry_or_insert<R, FOcc, FNew>(
        &self,
        token: PitToken,
        on_existing: FOcc,
        on_new: FNew,
    ) -> R
    where
        FOcc: FnOnce(&mut PitEntry) -> R,
        FNew: FnOnce() -> (PitEntry, R),
    {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use dashmap::mapref::entry::Entry;
            match self.entries.entry(token) {
                Entry::Occupied(mut e) => on_existing(e.get_mut()),
                Entry::Vacant(v) => {
                    let (entry, ret) = on_new();
                    let at = entry.expires_at;
                    v.insert(entry);
                    self.note_expiry(at);
                    ret
                }
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            use std::collections::hash_map::Entry;
            let mut guard = self.entries.lock().unwrap();
            match guard.entry(token) {
                Entry::Occupied(mut e) => on_existing(e.get_mut()),
                Entry::Vacant(v) => {
                    let (entry, ret) = on_new();
                    let at = entry.expires_at;
                    v.insert(entry);
                    self.note_expiry(at);
                    ret
                }
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn get(
        &self,
        token: &PitToken,
    ) -> Option<dashmap::mapref::one::Ref<'_, PitToken, PitEntry>> {
        self.entries.get(token)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn get_mut(
        &self,
        token: &PitToken,
    ) -> Option<dashmap::mapref::one::RefMut<'_, PitToken, PitEntry>> {
        self.entries.get_mut(token)
    }

    pub fn remove(&self, token: &PitToken) -> Option<(PitToken, PitEntry)> {
        #[cfg(not(target_arch = "wasm32"))]
        let out = self.entries.remove(token);
        #[cfg(target_arch = "wasm32")]
        let out = self
            .entries
            .lock()
            .unwrap()
            .remove(token)
            .map(|v| (*token, v));
        // Only report a removal that actually removed. Decrementing a counting Bloom filter for an
        // entry that was never inserted underflows a counter, and a CBF cannot detect or recover
        // from that — the bit is wrong from then on.
        if let Some((_, e)) = out.as_ref() {
            self.notify_remove(e);
        }
        out
    }

    /// Drop `face_id`'s in-record from the entry at `token`, and the entry
    /// itself if no in-record remains, under one shard lock. A separate
    /// mutate-then-remove would race an Interest from another face that
    /// aggregates into the entry in between: that in-record would be removed
    /// with the entry and its Interest never answered. Returns the removed
    /// entry (the observer is told), or `None` if the entry stays or is absent.
    pub fn release_in_record(&self, token: &PitToken, face_id: u64) -> Option<PitEntry> {
        let release = |e: &mut PitEntry| {
            e.in_records.retain(|r| r.face_id != face_id);
            e.in_records.is_empty()
        };
        #[cfg(not(target_arch = "wasm32"))]
        let out = self
            .entries
            .remove_if_mut(token, |_, e| release(e))
            .map(|(_, e)| e);
        #[cfg(target_arch = "wasm32")]
        let out = {
            let mut entries = self.entries.lock().unwrap();
            let emptied = entries.get_mut(token).is_some_and(release);
            if emptied { entries.remove(token) } else { None }
        };
        if let Some(e) = out.as_ref() {
            self.notify_remove(e);
        }
        out
    }

    /// Remove the entry at `token` if `pred` holds for it, under one shard
    /// lock: a check then a separate remove would race a new entry inserted
    /// at the same key in between, and remove that one. Returns the removed
    /// entry (the observer is told).
    pub fn remove_if(
        &self,
        token: &PitToken,
        pred: impl FnOnce(&PitEntry) -> bool,
    ) -> Option<PitEntry> {
        #[cfg(not(target_arch = "wasm32"))]
        let out = self
            .entries
            .remove_if(token, |_, e| pred(e))
            .map(|(_, e)| e);
        #[cfg(target_arch = "wasm32")]
        let out = {
            let mut entries = self.entries.lock().unwrap();
            if entries.get(token).is_some_and(pred) {
                entries.remove(token)
            } else {
                None
            }
        };
        if let Some(e) = out.as_ref() {
            self.notify_remove(e);
        }
        out
    }

    /// Change the entry at `token` with `f`, and remove it if `f` says that it
    /// is done with, under one shard lock: an Interest that joined between the
    /// two would be removed with the entry and never answered. Returns what
    /// `f` does beside that (`None` when no entry is there) and the entry, if
    /// it went (the observer is told).
    pub fn change_or_remove<R>(
        &self,
        token: &PitToken,
        f: impl FnOnce(&mut PitEntry) -> (R, bool),
    ) -> (Option<R>, Option<PitEntry>) {
        let mut result = None;
        let take = |e: &mut PitEntry| {
            let (r, done) = f(e);
            result = Some(r);
            done
        };
        #[cfg(not(target_arch = "wasm32"))]
        let out = self
            .entries
            .remove_if_mut(token, |_, e| take(e))
            .map(|(_, e)| e);
        #[cfg(target_arch = "wasm32")]
        let out = {
            let mut entries = self.entries.lock().unwrap();
            let emptied = entries.get_mut(token).is_some_and(take);
            if emptied { entries.remove(token) } else { None }
        };
        if let Some(e) = out.as_ref() {
            self.notify_remove(e);
        }
        (result, out)
    }

    /// Take the in-record of the Interest from `face_id` with `nonce` out of
    /// the entry at `token`, under one shard lock: `face_id`'s in-records go,
    /// and the entry with them if no in-record remains (the observer is told).
    /// Returns whether that in-record was there; when it is not (a PIT match
    /// already answered it, or the entry at `token` is another Interest's) the
    /// entry is left as it is.
    pub fn take_in_record(&self, token: &PitToken, face_id: u64, nonce: u32) -> bool {
        let mut present = false;
        let mut take = |e: &mut PitEntry| {
            present = e
                .in_records
                .iter()
                .any(|r| r.face_id == face_id && r.nonce == nonce);
            if present {
                e.in_records.retain(|r| r.face_id != face_id);
            }
            present && e.in_records.is_empty()
        };
        #[cfg(not(target_arch = "wasm32"))]
        let out = self
            .entries
            .remove_if_mut(token, |_, e| take(e))
            .map(|(_, e)| e);
        #[cfg(target_arch = "wasm32")]
        let out = {
            let mut entries = self.entries.lock().unwrap();
            let emptied = entries.get_mut(token).is_some_and(&mut take);
            if emptied { entries.remove(token) } else { None }
        };
        if let Some(e) = out.as_ref() {
            self.notify_remove(e);
        }
        present
    }

    /// A Nack from `upstream`, a face that answers its own Interests, for the
    /// ask it was sent with `nonce`, under one shard lock. The ask is dropped.
    /// For the last pending ask to `upstream` the upstream has answered the
    /// entry: its out-record is marked Nacked with `reason` and nothing is
    /// taken ([`NackedAsk::Last`]). While another ask to it is pending, the
    /// Nack answers this ask alone: if another upstream that has not Nacked
    /// still serves it (one that answers its own Interests and was asked for
    /// it, or any other) it waits on that one ([`NackedAsk::Held`]);
    /// otherwise its in-record is taken out ([`NackedAsk::Taken`]), and the
    /// entry with it if no in-record remains (the observer is told). `None`,
    /// leaving the entry as it is, when `nonce` names no pending in-record
    /// asked of `upstream`.
    pub fn take_nacked_ask(
        &self,
        token: &PitToken,
        upstream: u64,
        nonce: u32,
        reason: ndn_packet::NackReason,
    ) -> Option<NackedAsk> {
        let mut outcome = None;
        let mut take = |e: &mut PitEntry| {
            let Some(i) = e.in_records.iter().position(|r| r.nonce == nonce) else {
                return false;
            };
            let Some(out) = e
                .out_records
                .iter_mut()
                .find(|r| r.face_id == upstream && r.asks.iter().any(|(_, n)| *n == nonce))
            else {
                return false;
            };
            out.asks.retain(|(_, n)| *n != nonce);
            let in_records = &e.in_records;
            let others_pending = out
                .asks
                .iter()
                .any(|(_, n)| in_records.iter().any(|r| r.nonce == *n));
            if !others_pending {
                out.nacked = Some(reason);
                outcome = Some(NackedAsk::Last);
                return false;
            }
            let served = e.out_records.iter().any(|o| {
                o.face_id != upstream
                    && o.nacked.is_none()
                    && (!o.answers_own || o.asks.iter().any(|(_, n)| *n == nonce))
            });
            if served {
                outcome = Some(NackedAsk::Held);
                return false;
            }
            let record = e.in_records.remove(i);
            outcome = Some(NackedAsk::Taken(Arc::clone(&e.name), record));
            e.in_records.is_empty()
        };
        #[cfg(not(target_arch = "wasm32"))]
        let out = self
            .entries
            .remove_if_mut(token, |_, e| take(e))
            .map(|(_, e)| e);
        #[cfg(target_arch = "wasm32")]
        let out = {
            let mut entries = self.entries.lock().unwrap();
            let emptied = entries.get_mut(token).is_some_and(&mut take);
            if emptied { entries.remove(token) } else { None }
        };
        if let Some(e) = out.as_ref() {
            self.notify_remove(e);
        }
        outcome
    }

    /// Drain expired PIT entries with their full entry state. Forwarders use
    /// this when erasure needs more than the in-record face IDs, such as
    /// populating the Dead Nonce List. [`Self::next_expiry`] becomes the
    /// soonest deadline of the entries left.
    pub fn drain_expired_entries(&self, now_ns: u64) -> Vec<(PitToken, PitEntry)> {
        // Reset before the scan: an entry inserted during it lowers the value
        // again itself, whether or not the scan sees it.
        self.next_expiry.store(u64::MAX, Ordering::SeqCst);
        let mut lapsed =
            std::mem::take(&mut *self.lapsed.lock().unwrap_or_else(|e| e.into_inner()));
        let mut soonest = u64::MAX;
        let mut expiring = |expires_at: u64| {
            if expires_at > now_ns {
                soonest = soonest.min(expires_at);
            }
            expires_at <= now_ns
        };
        #[cfg(not(target_arch = "wasm32"))]
        let out = {
            let expired: Vec<PitToken> = self
                .entries
                .iter()
                .filter(|r| expiring(r.expires_at))
                .map(|r| *r.key())
                .collect();
            let mut out: Vec<(PitToken, PitEntry)> = Vec::with_capacity(expired.len());
            for token in &expired {
                if let Some((_, entry)) = self.entries.remove(token) {
                    // Expiry is a removal like any other. Missing it here would leave the mirror
                    // claiming entries that timed out — a slow leak that only shows up as a rising
                    // false-positive rate, never as an error.
                    self.notify_remove(&entry);
                    out.push((*token, entry));
                }
            }
            out
        };
        #[cfg(target_arch = "wasm32")]
        let out = {
            let mut entries = self.entries.lock().unwrap();
            let expired: Vec<PitToken> = entries
                .iter()
                .filter(|(_, e)| expiring(e.expires_at))
                .map(|(k, _)| *k)
                .collect();
            let mut out: Vec<(PitToken, PitEntry)> = Vec::with_capacity(expired.len());
            for token in &expired {
                if let Some(entry) = entries.remove(token) {
                    // Same notification as the native path — the mirror must not drift by target.
                    self.notify_remove(&entry);
                    out.push((*token, entry));
                }
            }
            out
        };
        self.next_expiry.fetch_min(soonest, Ordering::SeqCst);
        lapsed.extend(out);
        lapsed
    }

    pub fn len(&self) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        return self.entries.len();
        #[cfg(target_arch = "wasm32")]
        return self.entries.lock().unwrap().len();
    }

    pub fn is_empty(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        return self.entries.is_empty();
        #[cfg(target_arch = "wasm32")]
        return self.entries.lock().unwrap().is_empty();
    }

    /// Drain expired PIT entries; returns each entry's token paired with the
    /// list of in-record face IDs so the expiry task can credit
    /// `NUnsatisfiedInterests` per upstream face.
    pub fn drain_expired(&self, now_ns: u64) -> Vec<(PitToken, smallvec::SmallVec<[u64; 4]>)> {
        self.drain_expired_entries(now_ns)
            .into_iter()
            .map(|(token, entry)| {
                let faces: smallvec::SmallVec<[u64; 4]> =
                    entry.in_records.iter().map(|r| r.face_id).collect();
                (token, faces)
            })
            .collect()
    }

    /// Remove PIT entries whose only in-record face is `face_id`. Entries
    /// with other in-records are kept with the dead face's records pruned,
    /// so a disconnect doesn't suppress Interests from other consumers.
    ///
    /// Before dropping any in-record on the dead face, a persistent one that
    /// carries a SubscriptionId has its surviving budget **parked** in the
    /// orphan index (F15), so a re-expression on a new face reclaims it rather
    /// than restarting from the full credit.
    ///
    /// The dead face's **out**-records are also pruned from surviving entries
    /// (F15 B2): a lingering out-record on a torn-down upstream face makes a
    /// persistent entry look "already forwarded", so a re-expressed
    /// subscription would aggregate-suppress instead of re-establishing the
    /// upstream leg. Pruning it lets the re-express re-forward.
    pub fn remove_face(&self, face_id: u64) -> FaceRemoved {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut to_remove = Vec::new();
            let mut to_prune = Vec::new();

            for entry in self.entries.iter() {
                let any_in = entry.in_records.iter().any(|r| r.face_id == face_id);
                let any_out = entry.upstream_lost == Some(face_id)
                    || entry.out_records.iter().any(|r| r.face_id == face_id);

                if any_in {
                    self.park_dying_records(entry.value(), face_id);
                }
                let all_in_on_face = !entry.in_records.is_empty()
                    && entry.in_records.iter().all(|r| r.face_id == face_id);
                if all_in_on_face {
                    to_remove.push(*entry.key());
                } else if any_in || any_out {
                    to_prune.push(*entry.key());
                }
            }

            for token in &to_remove {
                if let Some((_, entry)) = self.entries.remove(token) {
                    self.notify_remove(&entry);
                }
            }

            to_prune.retain(|token| {
                self.entries
                    .get_mut(token)
                    .is_some_and(|mut e| e.prune_face(face_id))
            });
            FaceRemoved {
                dropped: to_remove.len(),
                stranded: to_prune,
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let mut entries = self.entries.lock().unwrap();
            let mut to_remove = Vec::new();
            let mut to_prune = Vec::new();

            for (token, entry) in entries.iter() {
                let any_in = entry.in_records.iter().any(|r| r.face_id == face_id);
                let any_out = entry.upstream_lost == Some(face_id)
                    || entry.out_records.iter().any(|r| r.face_id == face_id);

                if any_in {
                    self.park_dying_records(entry, face_id);
                }
                let all_in_on_face = !entry.in_records.is_empty()
                    && entry.in_records.iter().all(|r| r.face_id == face_id);
                if all_in_on_face {
                    to_remove.push(*token);
                } else if any_in || any_out {
                    to_prune.push(*token);
                }
            }

            for token in &to_remove {
                if let Some(entry) = entries.remove(token) {
                    self.notify_remove(&entry);
                }
            }

            to_prune.retain(|token| {
                entries
                    .get_mut(token)
                    .is_some_and(|e| e.prune_face(face_id))
            });
            FaceRemoved {
                dropped: to_remove.len(),
                stranded: to_prune,
            }
        }
    }

    /// Park the surviving budget of any persistent, id-bearing in-record on
    /// `face_id` into the orphan index (F15 re-attach).
    fn park_dying_records(&self, entry: &PitEntry, face_id: u64) {
        for r in &entry.in_records {
            if r.face_id != face_id {
                continue;
            }
            if let Some(ps) = &r.persistent
                && let Some(id) = &ps.subscription_id
            {
                self.park_orphan(id.clone(), ps.data_count_remaining, ps.reap_at);
            }
        }
    }

    /// Park a surviving subscription budget under `id`. If an orphan already
    /// exists for `id` (e.g. the same subscription aggregated on two now-dead
    /// faces), keep the larger budget and the later deadline.
    pub fn park_orphan(&self, id: bytes::Bytes, data_count_remaining: u32, reap_at: u64) {
        if data_count_remaining == 0 {
            return;
        }
        let merge = |existing: Option<&OrphanedSubscription>| OrphanedSubscription {
            data_count_remaining: existing
                .map(|e| e.data_count_remaining.max(data_count_remaining))
                .unwrap_or(data_count_remaining),
            reap_at: existing.map(|e| e.reap_at.max(reap_at)).unwrap_or(reap_at),
        };
        #[cfg(not(target_arch = "wasm32"))]
        {
            let merged = merge(self.orphans.get(&id).as_deref());
            self.orphans.insert(id, merged);
        }
        #[cfg(target_arch = "wasm32")]
        {
            let mut g = self.orphans.lock().unwrap();
            let merged = merge(g.get(&id));
            g.insert(id, merged);
        }
    }

    /// Reclaim a parked subscription budget for `id`, if one exists and has not
    /// passed its deadline. Removes it from the index (a budget is spliced onto
    /// exactly one re-expression). Expired orphans are dropped, returning `None`.
    pub fn take_orphan(&self, id: &bytes::Bytes, now_ns: u64) -> Option<OrphanedSubscription> {
        #[cfg(not(target_arch = "wasm32"))]
        let parked = self.orphans.remove(id).map(|(_, v)| v);
        #[cfg(target_arch = "wasm32")]
        let parked = self.orphans.lock().unwrap().remove(id);
        parked.filter(|o| o.reap_at > now_ns)
    }

    /// Evict orphaned budgets whose deadline has passed. Returns the count
    /// removed. Called from the periodic PIT reaper.
    pub fn reap_orphans(&self, now_ns: u64) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let before = self.orphans.len();
            self.orphans.retain(|_, o| o.reap_at > now_ns);
            before - self.orphans.len()
        }
        #[cfg(target_arch = "wasm32")]
        {
            let mut g = self.orphans.lock().unwrap();
            let before = g.len();
            g.retain(|_, o| o.reap_at > now_ns);
            before - g.len()
        }
    }

    /// Number of parked orphan budgets (diagnostics/tests).
    pub fn orphan_count(&self) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        return self.orphans.len();
        #[cfg(target_arch = "wasm32")]
        return self.orphans.lock().unwrap().len();
    }
}

impl Default for Pit {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ndn_packet::encode::{encode_data_unsigned, encode_interest};
    use ndn_packet::{Data, Interest, NameComponent, Selector};

    fn make_name(comps: &[&str]) -> Name {
        Name::from_components(
            comps
                .iter()
                .map(|s| NameComponent::generic(Bytes::copy_from_slice(s.as_bytes()))),
        )
    }

    #[test]
    fn pit_token_iperf_interest_data_match() {
        let name = make_name(&["iperf", "0"]);

        let interest_wire = encode_interest(&name, None);
        let interest = Interest::decode(interest_wire.clone()).unwrap();

        let check_token = PitToken::from_interest_full(&interest.name, interest.forwarding_hint());

        let data_wire = encode_data_unsigned(&interest.name, &[0xAAu8; 100]);
        let data = Data::decode(data_wire).unwrap();
        let match_token = PitToken::from_interest(&data.name);

        assert_eq!(
            check_token, match_token,
            "PitMatchStage's name-only lookup must match PitCheckStage's token"
        );
    }

    #[test]
    fn pit_token_management_interest_source_face() {
        let name = make_name(&["localhost", "nfd", "rib", "register", "params"]);
        let interest_wire = encode_interest(&name, None);
        let interest = Interest::decode(interest_wire.clone()).unwrap();

        let check_token = PitToken::from_interest_full(&interest.name, interest.forwarding_hint());

        let mgmt_interest = Interest::decode(interest_wire).unwrap();
        let source_token =
            PitToken::from_interest_full(&mgmt_interest.name, mgmt_interest.forwarding_hint());

        assert_eq!(
            check_token, source_token,
            "source_face_id must match PitCheck token"
        );
    }

    /// PIT token must not factor selectors: two Interests for the same Name
    /// (one with `MustBeFresh`, one without) hash to the same token and
    /// aggregate into one entry. Mirrors NFD `daemon/table/pit-entry.cpp`.
    #[test]
    fn pit_token_does_not_factor_selector() {
        let name = make_name(&["foo", "bar"]);
        let token_a = PitToken::from_interest(&name);
        let token_b = PitToken::from_interest(&name);
        assert_eq!(token_a, token_b);
    }

    #[test]
    fn in_record_carries_originator_selector() {
        let name = Arc::new(make_name(&["foo"]));
        let mut entry = PitEntry::new(Arc::clone(&name), 0, 4000);
        let must_be_fresh = Selector {
            can_be_prefix: false,
            must_be_fresh: true,
        };
        entry.add_in_record(1, 100, 999, None, must_be_fresh.clone());
        entry.add_in_record(2, 101, 999, None, Selector::default());
        assert_eq!(entry.in_records[0].selector, must_be_fresh);
        assert_eq!(entry.in_records[1].selector, Selector::default());
    }

    /// Aggregation invariant: two Interests for the same Name from different
    /// consumers (different selectors) land in a single PIT entry with two
    /// in-records.
    #[test]
    fn aggregation_same_name_different_selectors() {
        let pit = Pit::new();
        let name = Arc::new(make_name(&["aggregate"]));

        let token_a = PitToken::from_interest(&name);
        let mut entry_a = PitEntry::new(Arc::clone(&name), 0, 4000);
        entry_a.add_in_record(
            1,
            10,
            999,
            None,
            Selector {
                can_be_prefix: false,
                must_be_fresh: true,
            },
        );
        pit.insert(token_a, entry_a);

        let token_b = PitToken::from_interest(&name);
        assert_eq!(token_a, token_b, "PIT tokens for same Name must match");
        pit.with_entry_mut(&token_b, |e| {
            e.add_in_record(2, 20, 999, None, Selector::default());
        })
        .expect("entry must exist after first insert");

        assert_eq!(
            pit.len(),
            1,
            "two same-Name Interests must aggregate into one entry"
        );
        pit.with_entry(&token_a, |e| {
            assert_eq!(e.in_records.len(), 2, "both in-records must be present");
        })
        .expect("entry must exist");
    }

    #[test]
    fn pit_insert_and_remove_basic() {
        let pit = Pit::new();
        let name = Arc::new(make_name(&["test"]));
        let token = PitToken::from_interest(&name);
        let entry = PitEntry::new(name, 0, 4000);
        pit.insert(token, entry);
        assert_eq!(pit.len(), 1);
        assert!(pit.remove(&token).is_some());
        assert!(pit.is_empty());
    }

    #[test]
    fn remove_face_drains_sole_consumer() {
        let pit = Pit::new();

        let name1 = Arc::new(make_name(&["a"]));
        let token1 = PitToken::from_interest(&name1);
        let mut entry1 = PitEntry::new(name1, 0, 4000);
        entry1.add_in_record(1, 100, 999, None, Selector::default());
        pit.insert(token1, entry1);

        let name2 = Arc::new(make_name(&["b"]));
        let token2 = PitToken::from_interest(&name2);
        let mut entry2 = PitEntry::new(name2, 0, 4000);
        entry2.add_in_record(1, 200, 999, None, Selector::default());
        entry2.add_in_record(2, 201, 999, None, Selector::default());
        pit.insert(token2, entry2);

        let name3 = Arc::new(make_name(&["c"]));
        let token3 = PitToken::from_interest(&name3);
        let mut entry3 = PitEntry::new(name3, 0, 4000);
        entry3.add_in_record(3, 300, 999, None, Selector::default());
        pit.insert(token3, entry3);

        assert_eq!(pit.len(), 3);

        let removed = pit.remove_face(1);
        assert_eq!(removed.dropped, 1);
        assert_eq!(pit.len(), 2);

        pit.with_entry(&token2, |entry2| {
            assert_eq!(entry2.in_records.len(), 1);
            assert_eq!(entry2.in_records[0].face_id, 2);
        })
        .expect("entry2 should exist");

        assert!(pit.contains(&token3));
    }

    /// Whoever waits on it after the pinned askers are gone isn't bound by them.
    #[test]
    fn an_entry_is_pinned_while_only_pinned_interests_wait_on_it() {
        let name: Arc<Name> = Arc::new("/p".parse().unwrap());
        // The pinned asker is on face 1, the other on face 2, the upstream is face 9.
        let shared = || {
            let mut e = PitEntry::new(name.clone(), 0, 4000);
            for face in [1, 2] {
                e.add_in_record(face, face as u32, u64::MAX, None, Selector::default());
            }
            e.in_records[0].pinned = true;
            e.add_out_record(9, 1, 0);
            e
        };
        let mut both = shared();
        assert!(!both.is_pinned());
        assert!(both.prune_face(9), "the other asker's is sent again");
        let mut pinned_only = shared();
        pinned_only.prune_face(2);
        assert!(pinned_only.is_pinned());
        assert!(!pinned_only.prune_face(9), "it was for that face");
        let mut other_only = shared();
        other_only.prune_face(1);
        assert!(!other_only.is_pinned());
        assert!(other_only.prune_face(9));
    }

    /// Releasing a Nacked downstream must not take another face's in-record
    /// (aggregated after the Nack) down with the entry.
    #[test]
    fn release_keeps_entry_with_other_in_records() {
        let mut pit = Pit::new();
        let removed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct Count(Arc<std::sync::atomic::AtomicUsize>);
        impl PitObserver for Count {
            fn on_pit_insert(&self, _: &Name) {}
            fn on_pit_remove(&self, _: &Name) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        pit.set_observer(Arc::new(Count(Arc::clone(&removed))));
        let token = PitToken(0xCD);
        let mut entry = PitEntry::new(Arc::new(make_name(&["nacked"])), 0, 4000);
        entry.add_in_record(1, 1, 999, None, Selector::default());
        entry.add_in_record(2, 2, 999, None, Selector::default());
        pit.insert(token, entry);

        assert!(pit.release_in_record(&token, 1).is_none());
        assert_eq!(removed.load(Ordering::SeqCst), 0);
        let faces: Vec<u64> = pit
            .with_entry(&token, |e| e.in_record_faces().collect())
            .expect("entry with another in-record stays");
        assert_eq!(faces, vec![2]);

        // The last in-record goes: so does the entry, and the observer hears.
        assert!(pit.release_in_record(&token, 2).is_some());
        assert!(!pit.contains(&token));
        assert_eq!(removed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn drain_expired_reports_in_record_faces() {
        let pit = Pit::new();
        let token = PitToken(0xAB);
        let name = std::sync::Arc::new(make_name(&["e08"]));
        let mut entry = PitEntry::new(name, 0, 0);
        entry.add_in_record(11, 1, 100, None, Selector::default());
        entry.add_in_record(22, 2, 100, None, Selector::default());
        pit.insert(token, entry);

        let expired = pit.drain_expired(u64::MAX);
        assert_eq!(expired.len(), 1);
        let (drained_token, faces) = &expired[0];
        assert_eq!(*drained_token, token);
        let mut got: Vec<u64> = faces.iter().copied().collect();
        got.sort();
        assert_eq!(got, vec![11u64, 22]);
        assert!(!pit.contains(&token));
    }

    #[test]
    fn trace_ids_single_in_record_stores_one() {
        let name = std::sync::Arc::new(make_name(&["agg", "single"]));
        let mut entry = PitEntry::new(name, 0, 0);
        let id = TraceId([1; 16]);
        let mut ids = SmallVec::new();
        ids.push(id);
        entry.add_in_record_with_trace_ids(1, 42, 100, None, Selector::default(), None, ids);
        assert_eq!(entry.in_records.len(), 1);
        assert_eq!(entry.in_records[0].trace_ids.as_slice(), &[id]);
    }

    #[test]
    fn trace_ids_aggregate_two_consumers() {
        let name = std::sync::Arc::new(make_name(&["agg", "two"]));
        let mut entry = PitEntry::new(name, 0, 0);

        let id_a = TraceId([0xAA; 16]);
        let id_b = TraceId([0xBB; 16]);

        let mut ids_a = SmallVec::new();
        ids_a.push(id_a);
        entry.add_in_record_with_trace_ids(10, 1, 100, None, Selector::default(), None, ids_a);

        let mut ids_b = SmallVec::new();
        ids_b.push(id_b);
        entry.add_in_record_with_trace_ids(20, 2, 100, None, Selector::default(), None, ids_b);

        assert_eq!(entry.in_records.len(), 2);
        assert_eq!(entry.in_records[0].trace_ids.as_slice(), &[id_a]);
        assert_eq!(entry.in_records[1].trace_ids.as_slice(), &[id_b]);
    }

    #[test]
    fn trace_ids_default_path_leaves_empty() {
        let name = std::sync::Arc::new(make_name(&["agg", "default"]));
        let mut entry = PitEntry::new(name, 0, 0);
        entry.add_in_record(1, 1, 100, None, Selector::default());
        assert!(entry.in_records[0].trace_ids.is_empty());
    }

    /// Overhear-cancel (CCLF): a fresh entry is not cancelled, and the flag can
    /// be set via `with_entry_or_insert`'s on-existing path — the exact seam the
    /// engine's PIT stage uses on a duplicate-nonce (overheard) Interest.
    #[test]
    fn forward_cancelled_defaults_false_and_sets_on_existing() {
        let pit = Pit::new();
        let name = std::sync::Arc::new(make_name(&["cclf", "overhear"]));
        let token = PitToken(0x0CCF);
        let entry = PitEntry::new(name, 0, 1000);
        assert!(!entry.forward_cancelled, "new entry must not be cancelled");
        pit.insert(token, entry);

        // Simulate the duplicate-nonce path setting the cancel flag.
        pit.with_entry_or_insert(
            token,
            |e| {
                e.forward_cancelled = true;
            },
            || unreachable!("entry exists"),
        );
        assert_eq!(
            pit.with_entry(&token, |e| e.forward_cancelled),
            Some(true),
            "overhear must set the cancel flag the ForwardAfter task reads"
        );
    }
}

#[cfg(test)]
mod retx_suppression_tests {
    use super::*;

    fn entry() -> PitEntry {
        PitEntry::new(
            Arc::new(Name::from_components(Vec::<NameComponent>::new())),
            0,
            4000,
        )
    }

    /// An upstream never sent this Interest is NEW — never suppressed.
    #[test]
    fn a_new_upstream_is_never_suppressed() {
        let e = entry();
        assert!(e.suppressed_upstreams(0).is_empty());
        assert!(
            !e.entry_retx_suppressed(0),
            "an entry with no out-records is NEW"
        );
    }

    /// Per-upstream (NFD `decidePerUpstream`, used by multicast) is a FIXED
    /// window — NFD inserts the interval on the out-record but never grows it
    /// there, so repeated retransmissions keep the same 10 ms gate.
    #[test]
    fn per_upstream_window_is_fixed_not_exponential() {
        let mut e = entry();
        e.add_out_record(7, 1, 0);
        assert_eq!(
            e.suppressed_upstreams(0).as_slice(),
            &[7],
            "inside the window"
        );
        assert!(
            e.suppressed_upstreams(RETX_SUPPRESS_INITIAL_NS).is_empty(),
            "at the window edge it is forwardable again"
        );

        // A second forward must not widen the per-upstream gate.
        e.add_out_record(7, 2, RETX_SUPPRESS_INITIAL_NS);
        e.note_forward_decision();
        assert!(
            e.suppressed_upstreams(RETX_SUPPRESS_INITIAL_NS * 2)
                .is_empty(),
            "per-upstream window must stay at the initial interval"
        );
    }

    /// Per-entry (NFD `decidePerPitEntry`, used by best-route) grows x2 per
    /// forward, capped at the max.
    #[test]
    fn per_entry_window_grows_exponentially_and_caps() {
        let mut e = entry();
        e.add_out_record(1, 1, 0);
        e.note_forward_decision();
        assert_eq!(e.retx_suppress_interval_ns, RETX_SUPPRESS_INITIAL_NS * 2);
        assert!(e.entry_retx_suppressed(RETX_SUPPRESS_INITIAL_NS));

        for _ in 0..20 {
            e.note_forward_decision();
        }
        assert_eq!(
            e.retx_suppress_interval_ns, RETX_SUPPRESS_MAX_NS,
            "growth must cap at NFD's max interval"
        );
        assert!(!e.entry_retx_suppressed(RETX_SUPPRESS_MAX_NS));
    }

    /// Fanning out to N upstreams is ONE forward decision, not N.
    ///
    /// NFD's `decidePerPitEntry` takes the PIT entry and grows the window once
    /// per decision. Growing per upstream instead made a 3-nexthop multicast
    /// fan-out grow it 2^3 per Interest, so it hit the 250 ms cap after two
    /// Interests and suppressed retransmissions NFD would have forwarded.
    #[test]
    fn fan_out_to_many_upstreams_is_one_window_growth() {
        let mut e = entry();
        for face in 1..=3 {
            e.add_out_record(face, 1, 0);
        }
        e.note_forward_decision();
        assert_eq!(
            e.retx_suppress_interval_ns,
            RETX_SUPPRESS_INITIAL_NS * 2,
            "three upstreams, one decision, one doubling"
        );
    }

    /// `add_out_record` RENEWS rather than appending.
    ///
    /// It previously always pushed, so a retransmitting flow grew the vector
    /// without bound, `tried_faces` reported the same upstream repeatedly, and
    /// there was no single "last renewed" per upstream for suppression to read.
    #[test]
    fn add_out_record_renews_in_place() {
        let mut e = entry();
        e.add_out_record(3, 10, 100);
        e.add_out_record(3, 11, 500);
        e.add_out_record(4, 12, 600);
        assert_eq!(e.out_records.len(), 2, "one record per upstream, renewed");
        let r3 = e.out_records.iter().find(|r| r.face_id == 3).unwrap();
        assert_eq!((r3.last_nonce, r3.sent_at), (11, 500), "renewed, not stale");
    }

    /// An upstream that answers its own Interests keeps one ask per downstream face: a
    /// downstream asking again with a new nonce replaces its previous ask.
    #[test]
    fn asks_are_one_per_downstream_face() {
        let mut e = entry();
        for nonce in 0..8 {
            e.add_ask(3, 1, nonce, 100);
        }
        e.add_ask(3, 2, 99, 100);
        assert_eq!(e.out_records[0].asks.to_vec(), vec![(1, 7), (2, 99)]);
    }

    /// Asks are kept for an upstream that answers its own Interests only: a send to any
    /// other upstream stays O(1), however many in-records the entry holds.
    #[test]
    fn an_upstream_without_answer_tokens_keeps_no_asks() {
        let mut e = entry();
        for nonce in 0..8 {
            e.add_in_record(1, nonce, u64::MAX, None, Selector::default());
            e.add_out_record(3, nonce, 100);
        }
        assert!(
            e.out_records[0].asks.is_empty(),
            "asks kept for a non-token upstream"
        );
    }

    /// An upstream that Nacked and is sent the Interest again has not Nacked this one: were its
    /// old Nack kept, a Nack from another upstream would find "every upstream Nacked" true and
    /// end the entry while the one asked again could still answer.
    #[test]
    fn sending_again_to_a_nacking_upstream_clears_its_nack() {
        let mut e = entry();
        e.add_out_record(3, 10, 100);
        e.out_records[0].nacked = Some(ndn_packet::NackReason::Congestion);
        e.add_out_record(3, 11, 500);
        assert_eq!(e.out_records[0].nacked, None, "a new send is not a Nack");
    }

    /// The lifetime is the sender's: an entry made for an enormous one has a
    /// deadline that saturates (a panic in debug, a deadline wrapped into the
    /// past in release, which expired the entry at once).
    #[test]
    fn an_enormous_lifetime_saturates_the_deadline() {
        let e = PitEntry::new(
            Arc::new(Name::from_components(Vec::<NameComponent>::new())),
            5,
            u64::MAX,
        );
        assert_eq!(e.expires_at, u64::MAX);
    }
}
