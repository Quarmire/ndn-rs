//! `LinkService` — the framing/policy half of a face. Owns NDNLPv2 framing,
//! per-face reliability, congestion marks, and IncomingFaceId tagging that
//! NFD's `GenericLinkService` consolidates. The transport ships raw bytes.
//!
//! [`default_link_service_for_kind`] picks [`PassthroughLinkService`] for
//! `FaceScope::Local` kinds and [`LpLinkService`] for
//! `FaceScope::NonLocal` kinds.
//!
//! ndn-rs adds [`LinkServiceFeature`] as the per-frame extension seam
//! (fragmentation, reliability, congestion-marking, IncomingFaceId,
//! NACK, LocalFields, trace-context); NFD inlines these in
//! `GenericLinkService`.

use bytes::Bytes;
use portable_atomic::AtomicU64;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::face::{FaceAddr, FaceError, FaceId, FaceKind};
use crate::face_options::{FaceOption, FaceOptionError, FaceOptions};
use crate::reliability::ReliabilityConfig;
use crate::transport::ErasedTransport;

pub mod feature;
pub mod features;

pub use feature::{
    EgressCtx, InboundLpFrame, IngressCtx, LinkServiceFeature, OutboundLpFrame, TickCtx,
};
pub use features::{
    CongestionMarkingFeature, FragmentationFeature, IncomingFaceIdFeature, LocalFieldsFeature,
    NackFeature, NetworkFeatureSet, ReassemblyFeature, ReliabilityFeature, TraceContextFeature,
};

/// One frame surfaced by a [`LinkService::recv`]: wire payload plus any
/// LP fields the link service extracted.
#[derive(Debug, Clone)]
pub struct LinkServiceFrame {
    pub wire: Bytes,
    /// Link-layer sender, from multicast/broadcast transports.
    pub addr: Option<FaceAddr>,
    /// In-process originator id, populated by [`PassthroughLinkService`].
    pub source_face_tag: Option<FaceId>,
    pub congestion_mark: Option<u64>,
    pub prefix_announcement: Option<Bytes>,
}

impl LinkServiceFrame {
    pub fn bare(wire: Bytes) -> Self {
        Self {
            wire,
            addr: None,
            source_face_tag: None,
            congestion_mark: None,
            prefix_announcement: None,
        }
    }

    pub fn with_addr(wire: Bytes, addr: Option<FaceAddr>) -> Self {
        Self {
            wire,
            addr,
            source_face_tag: None,
            congestion_mark: None,
            prefix_announcement: None,
        }
    }
}

/// Per-face NDNLPv2 reliability counters, as `faces/list` reports them.
///
/// Named fields, not a tuple: eight same-typed `u64`s transposed positionally
/// would still compile and would silently put e.g. acks where retransmissions
/// belong in an operator's view of a link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReliabilityCounters {
    /// LP frames re-emitted (RTO and fast retransmit).
    pub resent_packets: u64,
    /// Current retransmission timeout.
    pub rto_micros: u64,
    /// Frames given up on after `max_retries`.
    pub rto_expirations: u64,
    /// Frames evicted from the unacked map by its cap.
    pub unacked_evictions: u64,
    /// Frames resent by ack-ordering loss detection.
    pub fast_retx: u64,
    /// Inbound frames dropped as peer retransmissions of a frame already received.
    pub duplicate_frames: u64,
    /// Ack entries handed to the wire.
    pub acks_sent: u64,
    /// Ack entries extracted from inbound frames.
    pub acks_received: u64,
}

/// Object-safe (no generics, no RPIT). The face table holds
/// `Arc<dyn LinkService>` paired with `Arc<dyn ErasedTransport>`.
pub trait LinkService: Send + Sync + 'static {
    /// Send a packet through the underlying transport, applying any LP
    /// framing this service advertises.
    fn send<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
        packet: Bytes,
        source: Option<FaceId>,
    ) -> Pin<Box<dyn Future<Output = Result<(), FaceError>> + Send + 'a>>;

    /// Send a burst of already-framed wires (the NDNLPv2 fragments of one
    /// packet) sharing one `source`. The default ships them through `send`
    /// one at a time; a framing link service may override to apply the egress
    /// feature pipeline per frame and then hand the whole burst to
    /// [`ErasedTransport::send_batch`] for a single batched syscall.
    ///
    /// `send`: LinkService::send
    fn send_batch<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
        wires: &'a [Bytes],
        source: Option<FaceId>,
    ) -> Pin<Box<dyn Future<Output = Result<(), FaceError>> + Send + 'a>> {
        Box::pin(async move {
            for wire in wires {
                self.send(transport, wire.clone(), source).await?;
            }
            Ok(())
        })
    }

    fn recv<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
    ) -> Pin<Box<dyn Future<Output = Result<LinkServiceFrame, FaceError>> + Send + 'a>>;

    /// Whether this link service applies NDNLPv2 framing on egress. The
    /// engine consults this to decide whether to attach LP-only fields
    /// (IncomingFaceId, CongestionMark, NextHopFaceId).
    fn lp_encodes(&self) -> bool;

    fn reliability_enabled(&self) -> bool {
        false
    }

    /// Apply a typed [`FaceOption`] at runtime. Default errors with
    /// `NotSupportedByTransport`.
    fn apply(&self, opt: FaceOption) -> Result<(), FaceOptionError> {
        Err(FaceOptionError::NotSupportedByTransport { option: opt.name() })
    }

    /// Whether the `ANSWER_TOKENS` option is on: the forwarder issues this
    /// face per-Interest answer tokens LP-framed as `PitToken`. Only the
    /// passthrough service of a local stream face takes the option.
    fn answer_tokens_enabled(&self) -> bool {
        false
    }

    /// Typed snapshot for the `faces/list` writer.
    fn snapshot(&self) -> FaceOptions {
        FaceOptions::default()
    }

    /// Kebab-case names of per-frame features active on this link service,
    /// in registration order. Surfaced on `faces/list` via `FeatureSet`.
    fn feature_names(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// Per-face NDNLPv2 reliability counters, if a `ReliabilityFeature` is present.
    fn reliability_counters(&self) -> Option<ReliabilityCounters> {
        None
    }

    /// `(n_marks_sent, n_marks_received)` if a `CongestionMarkingFeature`
    /// is present.
    fn congestion_counters(&self) -> Option<(u64, u64)> {
        None
    }

    /// Engine wires a closure returning the current egress queue depth so
    /// the CongestionMarking feature's CoDel can observe it.
    fn wire_queue_depth_fn(&self, _queue_depth_fn: Arc<dyn Fn() -> u64 + Send + Sync>) {}

    /// Engine wires its runtime clock so the time-driven features (LP
    /// reliability RTT/RTO/duplicate window, congestion-marking interval) run
    /// on the engine's clock — virtual time under a simulated runtime. Until
    /// then they read the system clock, which is what production runtimes
    /// return anyway.
    fn wire_clock(&self, _clock: Arc<dyn ndn_runtime::Now>) {}

    /// Handle for the face's sender to pump retransmissions.
    fn reliability_feature_handle(&self) -> Option<Arc<features::ReliabilityFeature>> {
        None
    }

    /// Handle for the face's sender to emit A-LAL idle beacons (CCLF).
    fn a_lal_feature_handle(&self) -> Option<Arc<features::AlalFeature>> {
        None
    }
}

/// LinkService for local (same-host IPC) faces. Skips LP framing in both
/// directions and forwards `source` provenance via
/// `Transport::send_bytes_with_source` — the in-process counterpart to
/// NDNLPv2 `IncomingFaceId`.
///
/// Its one option is `ANSWER_TOKENS` ([`FaceOption::AnswerTokens`]): with it
/// on, the forwarder issues every Interest it sends here an answer token
/// (LP-framed as `PitToken` 0x62) and narrows a marked answer from here to
/// its asker. See `docs/specs/answers-to-asker.md`.
#[derive(Debug, Default)]
pub struct PassthroughLinkService {
    answer_tokens: std::sync::atomic::AtomicBool,
}

impl LinkService for PassthroughLinkService {
    fn send<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
        packet: Bytes,
        source: Option<FaceId>,
    ) -> Pin<Box<dyn Future<Output = Result<(), FaceError>> + Send + 'a>> {
        Box::pin(async move {
            match source {
                Some(src) => transport.send_bytes_with_source(packet, src).await,
                None => transport.send_bytes(packet).await,
            }
        })
    }

    fn send_batch<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
        wires: &'a [Bytes],
        source: Option<FaceId>,
    ) -> Pin<Box<dyn Future<Output = Result<(), FaceError>> + Send + 'a>> {
        Box::pin(async move {
            if wires.is_empty() {
                return Ok(());
            }
            match source {
                Some(src) => transport.send_batch_with_source(wires, src).await,
                None => transport.send_batch(wires).await,
            }
        })
    }

    fn recv<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
    ) -> Pin<Box<dyn Future<Output = Result<LinkServiceFrame, FaceError>> + Send + 'a>> {
        Box::pin(async move {
            let (wire, addr) = transport.recv_bytes_with_addr().await?;
            Ok(LinkServiceFrame::with_addr(wire, addr))
        })
    }

    fn lp_encodes(&self) -> bool {
        false
    }

    /// The one option a local stream face takes: `ANSWER_TOKENS`. It grants
    /// nothing else (no `NextHopFaceId`, no `IncomingFaceId`). Every other
    /// option is refused.
    fn apply(&self, opt: FaceOption) -> Result<(), FaceOptionError> {
        match opt {
            FaceOption::AnswerTokens(on) => {
                self.answer_tokens
                    .store(on, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
            _ => Err(FaceOptionError::NotSupportedByTransport { option: opt.name() }),
        }
    }

    fn answer_tokens_enabled(&self) -> bool {
        self.answer_tokens
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// LinkService for non-local (network) faces. Owns NDNLPv2 framing,
/// fragmentation, and the per-frame feature pipeline.
pub struct LpLinkService {
    pub reliability: Option<ReliabilityConfig>,
    // NDNLPv2 LocalFields (IncomingFaceId) live in the engine layer
    // (`FaceState.flags`, read by the dispatcher), not here — there is no
    // link-service-side `local_fields_enabled` flag.
    /// Monotonic fragmentation sequence; each oversized packet claims one
    /// sequence and emits N consecutive LP fragments under it.
    fragment_seq: AtomicU64,
    /// Per-LP-frame feature pipeline. Features run after fragmentation/LP-wrap
    /// on egress and before reassembly on ingress, in registration order.
    features: Vec<Arc<dyn LinkServiceFeature>>,
    /// Typed handle into `features` so `apply()` can flip the switch directly.
    reliability_feature: Arc<ReliabilityFeature>,
    congestion_marking_feature: Arc<CongestionMarkingFeature>,
    a_lal_feature: Arc<features::AlalFeature>,
}

/// The most an LpPacket wrap of a bare network packet adds: the LpPacket
/// header (type, up to a 3-byte length) and the Fragment header (the same).
const LP_WRAP_OVERHEAD: usize = 8;

impl LpLinkService {
    /// Run the egress feature pipeline over one framed `wire`.
    ///
    /// The features add link-local fields (a congestion mark, trace context, a
    /// presence name) AFTER the frame was sized to `mtu`. A frame they would
    /// push over the transport's limit goes out without them: those fields
    /// are advisory, while a datagram transport cannot send an oversize frame
    /// at all.
    fn run_egress(&self, wire: Bytes, ctx: &EgressCtx, mtu: Option<usize>) -> Bytes {
        let mut frame = OutboundLpFrame::new(wire.clone(), true);
        for feature in &self.features {
            feature.on_egress(&mut frame, ctx);
        }
        match mtu {
            Some(mtu) if frame.wire.len() > mtu && wire.len() <= mtu => wire,
            _ => frame.wire,
        }
    }

    /// Reserve the sequence numbers one fragmented packet will consume, returning
    /// its `base_seq`.
    ///
    /// [`fragment_packet`](ndn_packet::fragment::fragment_packet) stamps
    /// `base_seq + i` on fragment `i`, so an `n`-fragment packet uses `n`
    /// sequences — not one. Advancing the counter by 1 per packet (which this did
    /// until 2026-07-16) makes the next packet reuse the sequences the previous
    /// one is still using: fragment `i` of packet A and fragment `0` of packet B
    /// both go out stamped `base+i`.
    ///
    /// NDNLPv2 §3.2 requires `Sequence` to be unique per link, and `LpReliability`
    /// Acks/TxSequence *are* those numbers — duplicates make an ack ambiguous
    /// about which fragment it acknowledges. Reassembly-by-base happens to
    /// separate the groups anyway, which is why this stayed latent and unnoticed;
    /// a receiver keying on the raw sequence instead silently stitches the two
    /// packets into one that still decodes. See
    /// `ndn-packet/tests/reassembly_key.rs`.
    fn reserve_fragment_seqs(&self, packet_len: usize, mtu: usize) -> u64 {
        let payload_cap = mtu
            .saturating_sub(ndn_packet::fragment::FRAG_OVERHEAD)
            .max(1);
        let n = packet_len.div_ceil(payload_cap).max(1) as u64;
        self.fragment_seq.fetch_add(n, Ordering::Relaxed)
    }

    pub fn new() -> Self {
        let set = features::default_features_for_network_face();
        Self {
            reliability: None,
            fragment_seq: AtomicU64::new(0),
            features: set.features,
            reliability_feature: set.reliability,
            congestion_marking_feature: set.congestion_marking,
            a_lal_feature: set.a_lal,
        }
    }

    /// Fragment `payload` to `mtu` for egress, giving every fragment a
    /// `TxSequence` so a lost fragment is retransmitted.
    ///
    /// An N-fragment packet dies if ANY fragment is lost and no layer below can
    /// repair it, so unprotected fragmentation amplifies loss: p per-frame
    /// becomes 1-(1-p)^N per-packet, unrecoverable. This previously used bare
    /// `fragment_packet`, which stamps Sequence/FragIndex/FragCount but no
    /// `TxSequence` -- the receiver could reassemble but the sender had nothing
    /// to retransmit. Measured on Wi-Fi: 5% frame loss -> 26% packet loss, 0%
    /// recovered, which stalled NDNSF stream mapping blocks and collapsed live
    /// video to 1.5 fps against NFD's 9.6.
    ///
    /// Falls back to unprotected fragments only when the face has no
    /// reliability feature at all.
    fn fragment_for_egress(
        &self,
        payload: &[u8],
        mtu: usize,
        egress_ctx: &EgressCtx,
    ) -> Vec<Bytes> {
        let wires = self.reliability_feature.frame_fragments(payload, mtu);
        if !wires.is_empty() {
            return wires;
        }
        // No reliability state produced frames (empty payload): preserve the
        // original unprotected path so behaviour is unchanged.
        let seq = self.reserve_fragment_seqs(payload.len(), mtu);
        ndn_packet::fragment::fragment_packet(payload, mtu, seq)
            .into_iter()
            .map(|frag| self.run_egress(frag, egress_ctx, Some(mtu)))
            .collect()
    }

    pub fn with_reliability(reliability: ReliabilityConfig) -> Self {
        let set = features::default_features_for_network_face();
        let reliability_feature = Arc::new(ReliabilityFeature::with_config(reliability.clone()));
        reliability_feature.set_enabled(true);
        let mut features = set.features;
        // Point the pipeline at the same pre-armed instance the typed
        // handle holds, so flips through `apply()` and the composer see
        // the same state.
        if let Some(slot) = features.iter_mut().find(|f| f.name() == "reliability") {
            *slot = Arc::clone(&reliability_feature) as Arc<dyn LinkServiceFeature>;
        }
        Self {
            reliability: Some(reliability),
            fragment_seq: AtomicU64::new(0),
            features,
            reliability_feature,
            congestion_marking_feature: set.congestion_marking,
            a_lal_feature: set.a_lal,
        }
    }

    pub fn features(&self) -> &[Arc<dyn LinkServiceFeature>] {
        &self.features
    }

    /// Register a custom per-LP-frame feature on this link service (e.g. the
    /// named-radio control plane). It runs in the egress/ingress pipeline and is
    /// pumped by the engine's per-face tick alongside the built-in features.
    pub fn with_extra_feature(mut self, feature: Arc<dyn LinkServiceFeature>) -> Self {
        self.features.push(feature);
        self
    }

    pub fn reliability_feature(&self) -> &Arc<ReliabilityFeature> {
        &self.reliability_feature
    }

    pub fn congestion_marking_feature(&self) -> &Arc<CongestionMarkingFeature> {
        &self.congestion_marking_feature
    }

    pub fn a_lal_feature(&self) -> &Arc<features::AlalFeature> {
        &self.a_lal_feature
    }
}

impl Default for LpLinkService {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkService for LpLinkService {
    /// Encodes Interest/Data in an `LpPacket`, fragmenting to the
    /// transport's MTU. Already-LP input passes through unchanged unless it is a
    /// *complete* packet that overruns the MTU, in which case its inner network
    /// packet is re-fragmented to fit (dropping link-local headers).
    /// `source` is unused here: the in-proc tag-bag carries it for IPC faces,
    /// and the dispatcher attaches NDNLPv2 `IncomingFaceId` on LP egress when
    /// the face has LocalFields enabled (`FaceState.flags`).
    fn send<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
        packet: Bytes,
        source: Option<FaceId>,
    ) -> Pin<Box<dyn Future<Output = Result<(), FaceError>> + Send + 'a>> {
        Box::pin(async move {
            let egress_ctx = EgressCtx::new(FaceId(transport.id().0), source);

            // Fragment / LP-wrap, then run the feature pipeline on each
            // frame, then send.
            if ndn_packet::lp::is_lp_packet(&packet) {
                // Re-fragment an already-LP-framed packet that exceeds the MTU.
                // A dispatcher may hand us a *complete* LP packet (the network
                // packet wrapped with link-local fields, e.g. IncomingFaceId);
                // sending that whole past a small-frame radio (Wi-Fi Aware
                // follow-up ~200 B, BLE advert ~245 B) overruns the frame and the
                // radio silently drops it — exactly what stalled the offer-board
                // fetch (a signed segment arrives framed and oversized). Split its
                // inner network packet to the MTU instead. We re-fragment only a
                // complete packet (not one that is already a fragment) and drop the
                // link-local headers — the receiver re-derives them from the actual
                // arrival face.
                if let Some(mtu) = transport.send_mtu()
                    && packet.len() > mtu
                    && mtu > ndn_packet::fragment::FRAG_OVERHEAD
                    && let Ok(lp) = ndn_packet::lp::LpPacket::decode(packet.clone())
                    && lp.frag_count.unwrap_or(1) <= 1
                    && let Some(inner) = lp.fragment.as_ref()
                {
                    for wire in self.fragment_for_egress(inner, mtu, &egress_ctx) {
                        transport.send_bytes(wire).await?;
                    }
                    return Ok(());
                }
                let wire = self.run_egress(packet, &egress_ctx, transport.send_mtu());
                return transport.send_bytes(wire).await;
            }
            let mtu = transport.send_mtu();
            match mtu {
                Some(mtu) if packet.len() + LP_WRAP_OVERHEAD > mtu => {
                    for wire in self.fragment_for_egress(&packet, mtu, &egress_ctx) {
                        transport.send_bytes(wire).await?;
                    }
                    Ok(())
                }
                _ => {
                    let wire = ndn_packet::lp::encode_lp_packet(&packet);
                    let wire = self.run_egress(wire, &egress_ctx, mtu);
                    transport.send_bytes(wire).await
                }
            }
        })
    }

    /// Batched counterpart to `send`(LpLinkService::send). The engine hands
    /// us a packet's already-LP-framed fragments; we run the egress feature
    /// pipeline on each (exactly as the `is_lp_packet` branch of `send` does)
    /// and ship the whole burst with one [`ErasedTransport::send_batch`]. Falls
    /// back to the per-wire path if any wire is not already LP-framed.
    fn send_batch<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
        wires: &'a [Bytes],
        source: Option<FaceId>,
    ) -> Pin<Box<dyn Future<Output = Result<(), FaceError>> + Send + 'a>> {
        Box::pin(async move {
            if wires.is_empty() {
                return Ok(());
            }
            if !wires.iter().all(|w| ndn_packet::lp::is_lp_packet(w)) {
                for wire in wires {
                    self.send(transport, wire.clone(), source).await?;
                }
                return Ok(());
            }
            // If any wire overruns the transport MTU, route the whole burst
            // through the per-wire `send` path, which re-fragments an oversize
            // already-LP packet to fit (the batch fast-path below assumes every
            // wire already fits one frame). Without this, an LP-framed packet
            // larger than a small-frame radio's MTU — e.g. a signed offer-board
            // segment over a Wi-Fi Aware follow-up — is shipped whole and the
            // radio rejects it ("Message length longer than supported"). This is
            // the egress path the engine actually uses (opportunistic batching),
            // so the `send`-only fix did not cover it.
            if let Some(mtu) = transport.send_mtu()
                && wires.iter().any(|w| w.len() > mtu)
            {
                for wire in wires {
                    self.send(transport, wire.clone(), source).await?;
                }
                return Ok(());
            }
            let egress_ctx = EgressCtx::new(FaceId(transport.id().0), source);
            let mtu = transport.send_mtu();
            let mut out = Vec::with_capacity(wires.len());
            for wire in wires {
                out.push(self.run_egress(wire.clone(), &egress_ctx, mtu));
            }
            transport.send_batch(&out).await
        })
    }

    fn recv<'a>(
        &'a self,
        transport: &'a dyn ErasedTransport,
    ) -> Pin<Box<dyn Future<Output = Result<LinkServiceFrame, FaceError>> + Send + 'a>> {
        Box::pin(async move {
            // Loops so a duplicate frame is consumed and the next real one is
            // awaited, rather than surfacing a frame the caller must re-drop.
            let (wire, addr) = loop {
                let (wire, addr, radio_id) = transport.recv_bytes_with_meta().await?;
                // A side frame (`crate::side`) is not an NDN packet: it carries no
                // LP header, so it has no TxSequence to ack, no fragment to
                // reassemble and nothing a feature could read. It goes up
                // unchanged, before any reliability bookkeeping.
                if wire.first() == Some(&crate::side::SIDE_MARKER) {
                    break (wire, addr);
                }
                let ingress_ctx = IngressCtx::new(FaceId(transport.id().0));
                let inbound = InboundLpFrame::with_meta(wire.clone(), addr.clone(), radio_id);
                // Driven here, not via the feature pipeline, because the duplicate
                // verdict decides whether this frame may continue at all.
                let is_duplicate = self.reliability_feature.note_receive(&wire);
                for feature in &self.features {
                    feature.on_ingress(&inbound, &ingress_ctx);
                }
                // Do NOT Ack here. `note_receive` queued the Ack; it rides the
                // next outgoing frame to this peer (`LpReliability::on_send`
                // piggybacks it) or, failing one, goes out with every other
                // pending Ack in one standalone packet on the engine's 5 ms
                // idle-Ack tick -- NFD's `idleAckTimerPeriod`.
                //
                // This used to flush on every received frame, to take the old
                // 50 ms pump's ~25 ms average delay out of the peer's RTT sample
                // (and so out of its RTO). But a frame-at-a-time receive loop
                // means `pending_acks` never holds more than one entry: every
                // Ack left alone in its own datagram and nothing was left to
                // piggyback. Measured on the miniMUAS fleet (3x640p20 video,
                // 40 s, GCS capture): ndn-rs sent 35523 Ack-only packets
                // carrying 1.00 Ack each and piggybacked 23; NFD sent 2573
                // carrying 5.08 each and piggybacked 4719 (4.45 each). GCS->
                // vehicle datagrams ran 3.6x NFD's, total airtime 2489 vs 1595
                // datagrams/s, and the contention pushed vehicle->GCS loss to
                // 7.2% (NFD 1.2%) -- 139 telemetry items needed an LP
                // retransmission (NFD 17), each costing ~200-260 ms of RTO.
                //
                // The 5 ms tick keeps the RTT floor the per-receive flush was
                // removing small: an un-piggybacked Ack waits at most 5 ms
                // (~2.5 ms mean), against the 50 ms pump that motivated it, and
                // a piggybacked one waits for nothing.
                //
                // Fast retransmit: the Acks this frame carried may have revealed,
                // by arriving ahead of older TxSequences, that an earlier frame is
                // gone. Send those repairs from here rather than leaving them for
                // the retransmit tick, so recovery costs roughly an RTT instead
                // of an RTO -- the RFC 6298 floor alone is 200 ms. NFD repairs on
                // this same path.
                for wire in self
                    .reliability_feature
                    .take_fast_retransmits(transport.send_mtu())
                {
                    let _ = transport.send_bytes(wire).await;
                }
                // Duplicate: its Ack is still queued (the peer retransmitted
                // because it never got the first one), but the frame must NOT
                // reach reassembly or forwarding — upstream the PIT would see an
                // Interest whose nonce it already holds and misread this
                // link-layer retransmission as a forwarding loop.
                if is_duplicate {
                    continue;
                }
                break (wire, addr);
            };
            Ok(LinkServiceFrame::with_addr(wire, addr))
        })
    }

    fn lp_encodes(&self) -> bool {
        true
    }

    fn reliability_enabled(&self) -> bool {
        self.reliability.is_some()
    }

    /// Typed options flip the matching `LinkServiceFeature` at runtime.
    /// MTU and persistency are rejected here — they belong to the
    /// [`crate::transport::Transport`] surface.
    fn apply(&self, opt: FaceOption) -> Result<(), FaceOptionError> {
        match opt {
            FaceOption::LocalFields(_) => Ok(()),
            FaceOption::LpReliability(on) => {
                self.reliability_feature.set_enabled(on);
                Ok(())
            }
            FaceOption::CongestionMarking(on) => {
                self.congestion_marking_feature.set_enabled(on);
                Ok(())
            }
            FaceOption::BaseCongestionMarkingInterval(d) => {
                self.congestion_marking_feature.set_base_cong_interval(d);
                Ok(())
            }
            FaceOption::DefaultCongestionThreshold(t) => {
                self.congestion_marking_feature.set_def_cong_threshold(t);
                Ok(())
            }
            _ => Err(FaceOptionError::NotSupportedByTransport { option: opt.name() }),
        }
    }

    fn snapshot(&self) -> FaceOptions {
        FaceOptions {
            lp_reliability: self.reliability_feature.is_enabled(),
            congestion_marking: self.congestion_marking_feature.is_enabled(),
            // local_fields is engine-layer state (FaceState.flags); the
            // link service does not track it. Left at default (false) here —
            // faces/list reports the truth from the FaceState flags bitmap.
            base_congestion_marking_interval: Some(
                self.congestion_marking_feature.base_cong_interval(),
            ),
            default_congestion_threshold: Some(
                self.congestion_marking_feature.def_cong_threshold(),
            ),
            ..FaceOptions::default()
        }
    }

    fn feature_names(&self) -> Vec<&'static str> {
        self.features.iter().map(|f| f.name()).collect()
    }

    fn reliability_counters(&self) -> Option<ReliabilityCounters> {
        let f = &self.reliability_feature;
        Some(ReliabilityCounters {
            resent_packets: f.n_lp_resent_packets(),
            rto_micros: f.rto_micros(),
            rto_expirations: f.n_lp_rto_expirations(),
            unacked_evictions: f.n_lp_unacked_evictions(),
            fast_retx: f.n_lp_fast_retx(),
            // Duplicates are how SPURIOUS retransmission becomes visible: a
            // resend whose original had already arrived repaired nothing and
            // only consumed airtime. Without it, fast-retx alone cannot
            // distinguish a lossy link from a too-eager loss detector.
            duplicate_frames: f.n_lp_duplicate_frames(),
            acks_sent: f.n_lp_acks_sent(),
            acks_received: f.n_lp_acks_received(),
        })
    }

    fn congestion_counters(&self) -> Option<(u64, u64)> {
        // Egress count = marks stamped on outbound frames; ingress count
        // requires the tag-bag pass that lands with the queue-depth wiring.
        Some((self.congestion_marking_feature.n_lp_congestion_marked(), 0))
    }

    fn wire_queue_depth_fn(&self, queue_depth_fn: Arc<dyn Fn() -> u64 + Send + Sync>) {
        self.congestion_marking_feature
            .set_queue_depth_fn(queue_depth_fn);
    }

    fn wire_clock(&self, clock: Arc<dyn ndn_runtime::Now>) {
        self.reliability_feature.set_clock(Arc::clone(&clock));
        self.a_lal_feature.set_clock(Arc::clone(&clock));
        self.congestion_marking_feature.set_clock(clock);
    }

    fn reliability_feature_handle(&self) -> Option<Arc<features::ReliabilityFeature>> {
        Some(Arc::clone(&self.reliability_feature))
    }

    fn a_lal_feature_handle(&self) -> Option<Arc<features::AlalFeature>> {
        Some(Arc::clone(&self.a_lal_feature))
    }
}

/// IPC kinds (bare TLV) get [`PassthroughLinkService`]; wire kinds get
/// [`LpLinkService`] (NDNLPv2 framing) with reliability disabled. Keyed on the
/// *framing* axis ([`FaceKind::uses_lp_framing`]), not `FaceScope`: a loopback
/// UDP/WebTransport face is `Local` scope yet still LP-framed.
pub fn default_link_service_for_kind(kind: FaceKind) -> std::sync::Arc<dyn LinkService> {
    if kind.uses_lp_framing() {
        std::sync::Arc::new(LpLinkService::new())
    } else {
        std::sync::Arc::new(PassthroughLinkService::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::face::LinkType;
    use crate::transport::Transport;
    use std::sync::{Arc, Mutex};

    struct CaptureTransport {
        id: FaceId,
        kind: FaceKind,
        mtu: Option<usize>,
        sent: Arc<Mutex<Vec<Bytes>>>,
    }
    impl Transport for CaptureTransport {
        fn id(&self) -> FaceId {
            self.id
        }
        fn kind(&self) -> FaceKind {
            self.kind
        }
        fn link_type(&self) -> LinkType {
            LinkType::PointToPoint
        }
        fn send_mtu(&self) -> Option<usize> {
            self.mtu
        }
        async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError> {
            self.sent.lock().unwrap().push(wire);
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
            Err(FaceError::Closed)
        }
    }

    fn test_interest() -> Bytes {
        use ndn_tlv::TlvWriter;
        let mut w = TlvWriter::new();
        w.write_tlv(0x05, &[0xAB]);
        w.finish()
    }

    #[test]
    fn passthrough_does_not_lp_encode() {
        assert!(!PassthroughLinkService::default().lp_encodes());
    }

    #[test]
    fn lp_link_service_lp_encodes() {
        assert!(LpLinkService::new().lp_encodes());
    }

    /// `ANSWER_TOKENS` is the one option the passthrough service takes; the
    /// LP service of a network face refuses it, and taking it grants nothing
    /// else on the passthrough service (LocalFields stays refused).
    #[test]
    fn only_the_passthrough_service_takes_answer_tokens() {
        let ls = PassthroughLinkService::default();
        assert!(!ls.answer_tokens_enabled(), "off by default");
        assert_eq!(ls.apply(FaceOption::AnswerTokens(true)), Ok(()));
        assert!(ls.answer_tokens_enabled());
        assert!(ls.apply(FaceOption::LocalFields(true)).is_err());
        assert_eq!(ls.apply(FaceOption::AnswerTokens(false)), Ok(()));
        assert!(!ls.answer_tokens_enabled());
        let lp = LpLinkService::new();
        assert_eq!(
            lp.apply(FaceOption::AnswerTokens(true)),
            Err(FaceOptionError::NotSupportedByTransport {
                option: "answer-tokens"
            })
        );
        assert!(!lp.answer_tokens_enabled());
    }

    #[tokio::test]
    async fn passthrough_writes_raw_lp_writes_wrapped() {
        let pkt = test_interest();
        let raw_capture = Arc::new(Mutex::new(Vec::new()));
        let lp_capture = Arc::new(Mutex::new(Vec::new()));

        let raw_tx = CaptureTransport {
            id: FaceId(1),
            kind: FaceKind::App,
            mtu: None,
            sent: Arc::clone(&raw_capture),
        };
        let lp_tx = CaptureTransport {
            id: FaceId(2),
            kind: FaceKind::Udp,
            mtu: None,
            sent: Arc::clone(&lp_capture),
        };

        PassthroughLinkService::default()
            .send(&raw_tx, pkt.clone(), None)
            .await
            .unwrap();
        LpLinkService::new()
            .send(&lp_tx, pkt.clone(), None)
            .await
            .unwrap();

        let raw_sent = raw_capture.lock().unwrap();
        let lp_sent = lp_capture.lock().unwrap();
        assert_eq!(raw_sent.len(), 1);
        assert_eq!(raw_sent[0], pkt, "Passthrough must write raw bytes");
        assert_eq!(lp_sent.len(), 1);
        assert_eq!(
            lp_sent[0],
            ndn_packet::lp::encode_lp_packet(&pkt),
            "LpLinkService must LP-wrap before write"
        );
        assert!(ndn_packet::lp::is_lp_packet(&lp_sent[0]));
        assert!(!ndn_packet::lp::is_lp_packet(&raw_sent[0]));
    }

    #[tokio::test]
    async fn lp_link_service_fragments_at_mtu() {
        let payload = vec![0u8; 4096];
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_tlv(0x05, &payload);
        let big = w.finish();

        let capture = Arc::new(Mutex::new(Vec::new()));
        let tx = CaptureTransport {
            id: FaceId(3),
            kind: FaceKind::Udp,
            mtu: Some(1400),
            sent: Arc::clone(&capture),
        };
        LpLinkService::new()
            .send(&tx, big.clone(), None)
            .await
            .unwrap();

        let sent = capture.lock().unwrap();
        assert!(
            sent.len() > 1,
            "oversize packet must produce multiple fragments"
        );
        for frag in sent.iter() {
            assert!(frag.len() <= 1400, "fragment exceeds MTU");
            assert!(ndn_packet::lp::is_lp_packet(frag));
        }
    }

    #[tokio::test]
    async fn lp_link_service_passes_through_already_lp() {
        let wrapped = ndn_packet::lp::encode_lp_packet(&test_interest());
        let capture = Arc::new(Mutex::new(Vec::new()));
        let tx = CaptureTransport {
            id: FaceId(4),
            kind: FaceKind::Udp,
            mtu: None,
            sent: Arc::clone(&capture),
        };
        LpLinkService::new()
            .send(&tx, wrapped.clone(), None)
            .await
            .unwrap();
        let sent = capture.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0], wrapped);
    }

    #[tokio::test]
    async fn lp_link_service_refragments_oversize_already_lp() {
        // A *complete* LP packet (network packet wrapped with link-local fields)
        // bigger than the MTU must be re-fragmented, not sent whole — otherwise a
        // small-frame radio silently drops the oversize frame.
        let payload = vec![0u8; 4096];
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_tlv(0x05, &payload);
        let big = w.finish();
        let wrapped = ndn_packet::lp::encode_lp_packet(&big);
        assert!(ndn_packet::lp::is_lp_packet(&wrapped));
        assert!(
            wrapped.len() > 1400,
            "wrapped packet should exceed the test MTU"
        );

        let capture = Arc::new(Mutex::new(Vec::new()));
        let tx = CaptureTransport {
            id: FaceId(5),
            kind: FaceKind::Udp,
            mtu: Some(1400),
            sent: Arc::clone(&capture),
        };
        LpLinkService::new()
            .send(&tx, wrapped.clone(), None)
            .await
            .unwrap();

        let sent = capture.lock().unwrap();
        assert!(
            sent.len() > 1,
            "oversize framed packet must re-fragment, not send whole"
        );
        for frag in sent.iter() {
            assert!(frag.len() <= 1400, "re-fragment exceeds MTU");
            assert!(ndn_packet::lp::is_lp_packet(frag));
        }
    }

    #[test]
    fn congestion_params_apply_and_snapshot() {
        // faces/update routes BaseCongestionMarkingInterval / DefaultCongestionThreshold
        // here; the values must take effect and be reported in the snapshot.
        let ls = LpLinkService::new();
        ls.apply(FaceOption::BaseCongestionMarkingInterval(
            std::time::Duration::from_micros(50_000),
        ))
        .unwrap();
        ls.apply(FaceOption::DefaultCongestionThreshold(4321))
            .unwrap();
        let snap = ls.snapshot();
        assert_eq!(
            snap.base_congestion_marking_interval,
            Some(std::time::Duration::from_micros(50_000))
        );
        assert_eq!(snap.default_congestion_threshold, Some(4321));
    }

    #[test]
    fn default_link_service_matches_framing() {
        // Wire kinds (incl. WS/WT/WebRTC) frame with NDNLPv2.
        for kind in [
            FaceKind::Udp,
            FaceKind::Tcp,
            FaceKind::Ethernet,
            FaceKind::EtherMulticast,
            FaceKind::Serial,
            FaceKind::Multicast,
            FaceKind::WebSocket,
            FaceKind::WebTransport,
            FaceKind::WebRtc,
        ] {
            let svc = default_link_service_for_kind(kind);
            assert!(svc.lp_encodes(), "{kind:?} is a wire kind → LpLinkService");
        }

        // IPC kinds carry bare TLV.
        for kind in [
            FaceKind::Unix,
            FaceKind::App,
            FaceKind::Shm,
            FaceKind::Internal,
            FaceKind::Compute,
            FaceKind::Management,
        ] {
            let svc = default_link_service_for_kind(kind);
            assert!(
                !svc.lp_encodes(),
                "{kind:?} is an IPC kind → PassthroughLinkService"
            );
        }
    }
}

#[cfg(test)]
mod fragment_reliability_tests {
    use super::*;
    use crate::face::{FaceError, FaceId, FaceKind};
    use crate::transport::Transport;
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};

    struct Cap {
        mtu: Option<usize>,
        sent: Arc<Mutex<Vec<Bytes>>>,
    }
    impl Transport for Cap {
        fn id(&self) -> FaceId {
            FaceId(9)
        }
        fn kind(&self) -> FaceKind {
            FaceKind::Udp
        }
        fn send_mtu(&self) -> Option<usize> {
            self.mtu
        }
        async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError> {
            self.sent.lock().unwrap().push(wire);
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
            Err(FaceError::Closed)
        }
    }

    /// Feeds `recv` from a queue of inbound frames; records what is sent.
    struct Inbound {
        frames: Mutex<std::collections::VecDeque<Bytes>>,
        sent: Arc<Mutex<Vec<Bytes>>>,
    }
    impl Inbound {
        fn new(frames: impl IntoIterator<Item = Bytes>) -> Self {
            Self {
                frames: Mutex::new(frames.into_iter().collect()),
                sent: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }
    impl Transport for Inbound {
        fn id(&self) -> FaceId {
            FaceId(11)
        }
        fn kind(&self) -> FaceKind {
            FaceKind::Udp
        }
        fn send_mtu(&self) -> Option<usize> {
            Some(1452)
        }
        async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError> {
            self.sent.lock().unwrap().push(wire);
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
            match self.frames.lock().unwrap().pop_front() {
                Some(f) => Ok(f),
                None => Err(FaceError::Closed),
            }
        }
    }

    const PEER_TX_SEQ: u64 = 4242;
    const BURST: u64 = 8;

    /// `BURST` reliable frames from the peer, TxSequences `PEER_TX_SEQ..`.
    fn peer_burst() -> Vec<Bytes> {
        (0..BURST)
            .map(|i| {
                ndn_packet::lp::encode_lp_reliable(&[0x05, 0x01, 0xAB], PEER_TX_SEQ + i, None, &[])
            })
            .collect()
    }

    fn peer_seqs() -> Vec<u64> {
        (PEER_TX_SEQ..PEER_TX_SEQ + BURST).collect()
    }

    /// A burst of received reliable frames is acknowledged by ONE Ack packet
    /// on the idle-Ack tick, not by one Ack packet per frame on receipt.
    ///
    /// Acking on receipt left every Ack alone in its own datagram: on the
    /// miniMUAS fleet ndn-rs sent 35523 Ack-only packets carrying 1.00 Ack
    /// each where NFD sent 2573 carrying 5.08, and the extra airtime pushed
    /// uplink loss from 1.2% to 7.2%.
    #[tokio::test]
    async fn a_received_burst_is_acked_by_one_packet_on_the_tick() {
        let tx = Inbound::new(peer_burst());
        let svc = LpLinkService::new();
        for _ in 0..BURST {
            svc.recv(&tx).await.expect("frame delivers");
        }
        assert!(
            tx.sent.lock().unwrap().is_empty(),
            "receiving must not emit Ack packets; got {}",
            tx.sent.lock().unwrap().len()
        );

        // The engine's 5 ms tick drains `take_acks` until `None`.
        let ack = svc
            .reliability_feature
            .take_acks(None)
            .expect("Acks queued");
        assert_eq!(
            ndn_packet::lp::extract_acks(&ack).1.as_slice(),
            &peer_seqs()[..],
            "one Ack packet must carry every Ack of the burst"
        );
        assert!(svc.reliability_feature.take_acks(None).is_none());
    }

    /// An outgoing frame after receipt carries the pending Acks piggybacked,
    /// through the forwarder's reliable send path (`ReliabilityFeature::frame`
    /// then `send_batch`), leaving nothing for the tick to send standalone.
    #[tokio::test]
    async fn an_outgoing_frame_piggybacks_the_pending_acks() {
        let tx = Inbound::new(peer_burst());
        let svc = LpLinkService::new();
        svc.reliability_feature.set_enabled(true);
        svc.reliability_feature.set_mtu(1452);
        for _ in 0..BURST {
            svc.recv(&tx).await.expect("frame delivers");
        }

        let mut w = ndn_tlv::TlvWriter::new();
        w.write_tlv(0x05, &[0xAB; 100]);
        let wires = svc.reliability_feature.frame(&w.finish(), None);
        svc.send_batch(&tx, &wires, None).await.unwrap();

        let sent = tx.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "one data frame, no standalone Ack");
        let (tx_seq, acks) = ndn_packet::lp::extract_acks(&sent[0]);
        assert!(tx_seq.is_some(), "the data frame is itself reliable");
        assert_eq!(
            acks.as_slice(),
            &peer_seqs()[..],
            "Acks ride the data frame"
        );
        assert!(
            svc.reliability_feature.take_acks(None).is_none(),
            "piggybacked Acks must not be sent again on the tick"
        );
    }

    /// Counts the frames a feature's ingress hook is shown.
    struct IngressSpy(Arc<std::sync::atomic::AtomicUsize>);
    impl LinkServiceFeature for IngressSpy {
        fn name(&self) -> &'static str {
            "ingress-spy"
        }
        fn on_ingress(&self, _frame: &InboundLpFrame, _ctx: &IngressCtx) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A frame whose first octet is the side marker is not an NDN packet: the
    /// link service returns it unchanged and before any bookkeeping. No feature
    /// sees it, no reliability state is touched, no Ack is queued and nothing
    /// is sent; the next real LP frame is still tracked as before.
    #[tokio::test]
    async fn a_marked_frame_passes_the_link_service_unchanged() {
        // Octets after the marker that an LP parser would take for a
        // TxSequence header, to show the marker alone decides.
        let marked =
            Bytes::from_static(&[crate::side::SIDE_MARKER, 0x64, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);
        let reliable =
            ndn_packet::lp::encode_lp_reliable(&[0x05, 0x01, 0xAB], PEER_TX_SEQ, None, &[]);
        let tx = Inbound::new([marked.clone(), reliable]);
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let svc = LpLinkService::new().with_extra_feature(Arc::new(IngressSpy(Arc::clone(&seen))));
        svc.reliability_feature.set_enabled(true);

        let frame = svc.recv(&tx).await.expect("marked frame delivers");
        assert_eq!(
            frame.wire, marked,
            "a marked frame comes back byte-identical"
        );
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no feature's on_ingress sees a marked frame"
        );
        assert!(
            svc.reliability_feature.take_acks(None).is_none(),
            "no Ack is queued for a marked frame"
        );
        assert!(tx.sent.lock().unwrap().is_empty(), "nothing is sent");

        let frame = svc.recv(&tx).await.expect("LP frame delivers");
        assert_ne!(frame.wire.first(), Some(&crate::side::SIDE_MARKER));
        assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 1);
        let ack = svc
            .reliability_feature
            .take_acks(None)
            .expect("the LP frame is acked as before");
        assert_eq!(
            ndn_packet::lp::extract_acks(&ack).1.as_slice(),
            &[PEER_TX_SEQ]
        );
    }

    /// The passthrough service of a local face returns a marked frame as is.
    #[tokio::test]
    async fn a_marked_frame_passes_the_passthrough_service_unchanged() {
        let marked = Bytes::from_static(&[crate::side::SIDE_MARKER, 0x20, 9, 9, 9]);
        let tx = Inbound::new([marked.clone()]);
        let frame = PassthroughLinkService::default().recv(&tx).await.unwrap();
        assert_eq!(frame.wire, marked);
    }

    /// Every fragment of an over-MTU packet MUST carry a `TxSequence`.
    ///
    /// Without one the sender has nothing to retransmit, so a single lost
    /// fragment destroys the whole packet permanently. On the miniMUAS Wi-Fi
    /// fleet that turned ~5% frame loss into 26% unrecoverable packet loss and
    /// collapsed live video to 1.5 fps (NFD: 9.6). Regression guard for the
    /// `fragment_packet`-without-TxSequence egress path.
    #[tokio::test]
    async fn fragments_carry_txsequence_and_are_retransmittable() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let tx = Cap {
            mtu: Some(200),
            sent: Arc::clone(&sent),
        };
        let svc = LpLinkService::new();

        // A packet several times the MTU -> must fragment.
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_tlv(0x05, &vec![0xAB; 900]);
        let pkt = w.finish();

        svc.send(&tx, pkt, None).await.unwrap();

        let wires = sent.lock().unwrap().clone();
        assert!(
            wires.len() > 1,
            "packet far above MTU must fragment (got {} wire(s))",
            wires.len()
        );

        for (i, wire) in wires.iter().enumerate() {
            let lp = ndn_packet::lp::LpPacket::decode(wire.clone())
                .unwrap_or_else(|_| panic!("fragment {i} must decode as an LpPacket"));
            assert!(
                lp.frag_count.unwrap_or(1) > 1,
                "fragment {i} must carry FragCount > 1"
            );
            assert!(
                lp.tx_sequence.is_some(),
                "fragment {i} of {} carries NO TxSequence -- a lost fragment \
                 could never be retransmitted",
                wires.len()
            );
        }

        // Nothing has been Acked, so every fragment is still owed a
        // retransmission once the RTO expires.
        assert_eq!(
            svc.reliability_feature.unacked_count(),
            wires.len(),
            "every fragment must be tracked for retransmission"
        );
    }
}

/// No frame leaves over the transport's limit as it is NOW. A datagram
/// transport cannot send one at all (QUIC: "datagram over the path size,
/// dropped"), and its limit moves: a path MTU black-hole reset takes it back
/// to the minimum.
#[cfg(test)]
mod frame_limit_tests {
    use super::*;
    use crate::face::LinkType;
    use crate::transport::Transport;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    /// A datagram transport with a frame limit that can move. A frame over
    /// the limit is recorded and dropped, as a QUIC link drops it.
    struct Moving {
        limit: AtomicUsize,
        sent: Mutex<Vec<Bytes>>,
        dropped: Mutex<Vec<usize>>,
        inbound: Mutex<VecDeque<Bytes>>,
    }
    impl Moving {
        fn new(limit: usize) -> Self {
            Self {
                limit: AtomicUsize::new(limit),
                sent: Mutex::new(Vec::new()),
                dropped: Mutex::new(Vec::new()),
                inbound: Mutex::new(VecDeque::new()),
            }
        }
        fn limit(&self) -> usize {
            self.limit.load(Ordering::Relaxed)
        }
        fn set_limit(&self, limit: usize) {
            self.limit.store(limit, Ordering::Relaxed);
        }
        fn sent(&self) -> Vec<Bytes> {
            self.sent.lock().unwrap().clone()
        }
        fn assert_none_dropped(&self) {
            let dropped = self.dropped.lock().unwrap().clone();
            assert!(
                dropped.is_empty(),
                "datagram over the path size, dropped: {dropped:?} B frames over the {} B limit",
                self.limit.load(Ordering::Relaxed)
            );
        }
    }
    impl Transport for Moving {
        fn id(&self) -> FaceId {
            FaceId(21)
        }
        fn kind(&self) -> FaceKind {
            FaceKind::Quic
        }
        fn link_type(&self) -> LinkType {
            LinkType::PointToPoint
        }
        fn send_mtu(&self) -> Option<usize> {
            Some(self.limit.load(Ordering::Relaxed))
        }
        async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError> {
            if wire.len() > self.limit.load(Ordering::Relaxed) {
                self.dropped.lock().unwrap().push(wire.len());
            } else {
                self.sent.lock().unwrap().push(wire);
            }
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
            self.inbound
                .lock()
                .unwrap()
                .pop_front()
                .ok_or(FaceError::Closed)
        }
    }

    /// A network packet of exactly `len` bytes.
    fn packet(len: usize) -> Bytes {
        let mut w = ndn_tlv::TlvWriter::new();
        // Type 1 byte + a length of 1 byte (under 253) or 3 + the value.
        let header = if len >= 257 { 4 } else { 2 };
        w.write_tlv(0x06, &vec![0xAB; len - header]);
        let wire = w.finish();
        assert_eq!(wire.len(), len);
        wire
    }

    /// A bare packet is wrapped in an LpPacket (8 bytes of headers) when it
    /// fits, else fragmented. The decision allowed for 4, so a packet of
    /// the limit minus 4 to 7 bytes was wrapped into a frame 1 to 4 bytes
    /// over the limit.
    #[tokio::test]
    async fn a_packet_that_no_longer_fits_once_wrapped_is_fragmented() {
        let t = Moving::new(1200);
        let svc = LpLinkService::new();
        for len in 1190..=1200 {
            svc.send(&t, packet(len), None).await.unwrap();
        }
        t.assert_none_dropped();
        assert!(t.sent().iter().all(|w| w.len() <= 1200));
    }

    /// A feature adds its link-local field after the frame was sized: a
    /// frame it would push over the limit goes out without the field, one it
    /// fits in keeps it.
    #[tokio::test]
    async fn an_egress_field_that_would_overflow_the_frame_is_left_off() {
        struct Pad;
        impl LinkServiceFeature for Pad {
            fn name(&self) -> &'static str {
                "pad"
            }
            fn on_egress(&self, frame: &mut OutboundLpFrame, _ctx: &EgressCtx) {
                frame.wire = Bytes::from([&frame.wire[..], &[0u8; 16]].concat());
            }
        }
        let t = Moving::new(1200);
        let svc = LpLinkService::new().with_extra_feature(Arc::new(Pad));

        // Wraps to exactly the limit: no room for the field.
        svc.send(&t, packet(1192), None).await.unwrap();
        // Wraps well under it: the field rides.
        svc.send(&t, packet(100), None).await.unwrap();

        t.assert_none_dropped();
        let sent = t.sent();
        assert_eq!(sent[0].len(), 1200, "the field was left off");
        assert_eq!(
            sent[1].len(),
            ndn_packet::lp::encode_lp_packet(&packet(100)).len() + 16,
            "the field fit and rode"
        );
    }

    /// The send loop frames for the transport's limit as it is, not for the
    /// face's fragmentation threshold (8800 until something sets it, and
    /// nothing sets it for a QUIC link): a frame built for 8800 is cut again
    /// on its way out under fresh TxSequences, leaving the original tracked
    /// and never sent, to be "retransmitted" later.
    #[tokio::test]
    async fn the_send_loop_frames_for_the_transport_limit_and_tracks_what_it_sends() {
        let t = Moving::new(1200);
        let svc = LpLinkService::new();
        svc.reliability_feature.set_enabled(true);

        let wires = svc
            .reliability_feature
            .frame(&packet(3000), Some(t.limit()));
        svc.send_batch(&t, &wires, None).await.unwrap();

        t.assert_none_dropped();
        let sent = t.sent();
        assert!(sent.iter().all(|w| w.len() <= 1200));
        assert_eq!(
            svc.reliability_feature.unacked_count(),
            sent.len(),
            "exactly the frames that went out are tracked for retransmission"
        );
    }

    /// A packet fragmented for 1400 loses a fragment and the path's limit has
    /// fallen to 1200 by the time the receive path repairs it: the repair is
    /// the packet cut for 1200, not the old fragments.
    #[tokio::test]
    async fn a_repair_after_the_transport_limit_fell_fits_the_new_limit() {
        let t = Moving::new(1400);
        let svc = LpLinkService::new();
        svc.reliability_feature.set_enabled(true);

        let big = svc
            .reliability_feature
            .frame(&packet(3000), Some(t.limit()));
        svc.send_batch(&t, &big, None).await.unwrap();
        // Three frames after it, whose Acks arrive: the big packet is lost.
        let first_later = svc.reliability_feature.unacked_count() as u64;
        for _ in 0..3 {
            let wires = svc.reliability_feature.frame(&packet(100), Some(t.limit()));
            svc.send_batch(&t, &wires, None).await.unwrap();
        }
        t.sent.lock().unwrap().clear();
        t.set_limit(1200);
        t.inbound
            .lock()
            .unwrap()
            .push_back(ndn_packet::lp::encode_lp_acks(&[
                first_later,
                first_later + 1,
                first_later + 2,
            ]));

        svc.recv(&t).await.expect("the Ack frame delivers");

        t.assert_none_dropped();
        let repairs = t.sent();
        assert!(!repairs.is_empty(), "the lost packet is repaired at once");
        assert!(repairs.iter().all(|w| w.len() <= 1200));
    }
}
