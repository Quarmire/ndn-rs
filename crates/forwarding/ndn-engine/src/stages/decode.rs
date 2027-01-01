use std::sync::Arc;

use bytes::Bytes;
use dashmap::DashMap;
use tracing::{trace, warn};

use crate::observability::targets as t;
use crate::pipeline::{Action, DecodedPacket, DropReason, PacketContext};
use ndn_packet::ContentHashTarget;
use ndn_packet::fragment::{ReassemblyBuffer, ReassemblyClock};
use ndn_packet::lp::{LpPacket, extract_fragment, is_lp_packet};
use ndn_packet::wire::ensure_nonce;
use ndn_packet::{Data, Interest, Nack, Name, tlv_type};
use ndn_store::NameHashes;
use ndn_transport::{FaceId, FaceOptions, FaceScope, FaceTable, FaceTrust};

fn is_localhost_name(name: &Name) -> bool {
    name.components()
        .first()
        .is_some_and(|c| c.value.as_ref() == b"localhost")
}

/// `/localhop` scope enforcement lives in the strategy stage (egress-time,
/// mirroring NFD `daemon/fw/algorithm.cpp::wouldViolateScope`); this helper
/// is unit-test only.
#[cfg(test)]
fn is_localhop_name(name: &Name) -> bool {
    name.components()
        .first()
        .is_some_and(|c| c.value.as_ref() == b"localhop")
}

#[derive(Clone, Copy, Debug)]
pub struct CongestionMark(pub u64);

#[derive(Clone, Copy, Debug)]
pub struct NextHopFaceId(pub u64);

#[derive(Clone, Copy, Debug)]
pub struct LpCachePolicy(pub ndn_packet::CachePolicyType);

/// NDNLPv2 `PrefixAnnouncement` (TLV 0x0350) surfaced into `ctx.tags` for
/// self-learning strategies (mirrors NFD `self-learning-strategy.cpp`
/// reading `data.getTag<lp::PrefixAnnouncementTag>()`).
#[derive(Clone, Debug)]
pub struct PrefixAnnouncement(pub Bytes);

/// A [`PrefixAnnouncement`] that passed `try_self_learn`'s prefix-match,
/// validity, and trust-chain validation, safe to propagate hop-by-hop to
/// downstream LP-framed `NonLocal` faces in `satisfy()`.
#[derive(Clone, Debug)]
pub(crate) struct ValidatedPrefixAnnouncement {
    pub announced_prefix: ndn_packet::Name,
    pub raw: Bytes,
}

/// The NDNLPv2 `SideRoute` header (TLV 0x0370) a Data arrived with, surfaced
/// into `ctx.tags`: the Data pipeline installs a side route from it after the
/// PIT matched (see [`crate::side`]). A header split over fragments counts only
/// if it is on the final fragment, the one the reassembled packet continues
/// as; a session Data fits one LP packet.
#[derive(Clone, Copy, Debug)]
pub struct SideRouteTag(pub ndn_packet::SideRoute);

/// A trust context that only somebody reading on this node let in, whoever
/// signed it: it goes to who asked, and the CS never admits it.
#[derive(Clone, Copy, Debug)]
pub struct ReadOnlyTag;

/// A private answer: a Data that arrived on a face the forwarder issues
/// answer tokens to, carrying a kind-0x01 `PitToken` and the `PrivateAnswer`
/// marker (0x0371). The PIT match delivers it to the one Interest the token
/// names, and the CS never admits it (`docs/specs/answers-to-asker.md`). A
/// token without the marker makes no tag; the marker without a kind-0x01
/// token, or from a face not receiving tokens now, drops the frame.
#[derive(Clone, Copy, Debug)]
pub struct PrivateAnswerTag(pub ndn_transport::AnswerToken);

/// Decodes raw bytes into Interest, Data, or Nack. Handles bare TLV and
/// NDNLPv2 LpPacket wrappers (LpPackets with a Nack header produce
/// `DecodedPacket::Nack`). Enforces `/localhost` scope at ingress.
pub struct TlvDecodeStage {
    pub face_table: Arc<FaceTable>,
    pub(crate) reassembly: Arc<DashMap<FaceId, ReassemblyBuffer>>,
    /// Per-face ingress option overrides. Missing entries fall back to
    /// `FaceOptions::default_for_kind` (local computes, network skips).
    face_options: DashMap<FaceId, FaceOptions>,
    /// Engine face state, read to gate privileged ingress local fields
    /// (NextHopFaceId) on the ingress face's `LocalFields` option.
    face_states: Arc<DashMap<FaceId, crate::engine::FaceState>>,
    /// Told when a face begins to hold a partial group: the expiry task's timer
    /// starts. Every group times out equally late, so a later one never moves it.
    pub(crate) group_begun: Arc<tokio::sync::Notify>,
    /// Clock for the per-face reassembly buffers this stage creates; `None`
    /// keeps them on the system clock. The engine sets its runtime clock.
    reassembly_clock: Option<ReassemblyClock>,
}

impl TlvDecodeStage {
    pub fn new(
        face_table: Arc<FaceTable>,
        face_states: Arc<DashMap<FaceId, crate::engine::FaceState>>,
    ) -> Self {
        Self::with_reassembly(face_table, face_states, Arc::new(DashMap::new()))
    }

    /// Like [`Self::new`] but sharing the reassembly table with the caller.
    ///
    /// The engine keeps a handle so `faces/list` can report per-face
    /// multi-fragment delivery counters, and so a background sweeper can run
    /// [`ReassemblyBuffer::purge_expired`] on a timer. Without the shared
    /// handle the table is unreachable: the dispatcher owning this stage is
    /// moved into its spawned tasks.
    pub fn with_reassembly(
        face_table: Arc<FaceTable>,
        face_states: Arc<DashMap<FaceId, crate::engine::FaceState>>,
        reassembly: Arc<DashMap<FaceId, ReassemblyBuffer>>,
    ) -> Self {
        Self {
            face_table,
            reassembly,
            face_options: DashMap::new(),
            face_states,
            group_begun: Arc::default(),
            reassembly_clock: None,
        }
    }

    /// Time reassembly timeouts on `clock` (the engine passes its runtime),
    /// so a partial group ages in the same time the rest of the engine runs
    /// in — virtual time under a simulated runtime.
    pub fn with_reassembly_clock(mut self, clock: ReassemblyClock) -> Self {
        self.reassembly_clock = Some(clock);
        self
    }

    fn new_reassembly_buffer(&self) -> ReassemblyBuffer {
        let buffer = ReassemblyBuffer::default();
        match &self.reassembly_clock {
            Some(clock) => buffer.with_clock(Arc::clone(clock)),
            None => buffer,
        }
    }

    /// Shared handle to the per-face reassembly table.
    pub fn reassembly_map(&self) -> Arc<DashMap<FaceId, ReassemblyBuffer>> {
        Arc::clone(&self.reassembly)
    }

    /// Whether the ingress face may use NDNLPv2 LocalFields: it opted in *and*
    /// is a program face. Gates acceptance of privileged ingress fields
    /// (NextHopFaceId), mirroring NFD's `allowLocalFields` check. LocalFields
    /// lets the face choose the next hop, so a validated face (a TCP, UDP or
    /// WebSocket peer, another user's Unix socket) never has it, whatever its
    /// flag says; `faces/update` refuses to set the flag on such a face, and
    /// this check holds should the flag be set any other way.
    fn ingress_local_fields(&self, face_id: FaceId) -> bool {
        self.face_table
            .get(face_id)
            .is_some_and(|f| f.trust() == FaceTrust::Program)
            && self
                .face_states
                .get(&face_id)
                .is_some_and(|s| s.local_fields_enabled())
    }

    /// Override the ingress options for `face_id`, taking precedence over
    /// the `FaceKind`-derived default. Call after registering the face if
    /// the default is wrong (e.g. a network face hosting an in-process app).
    pub fn set_face_options(&self, face_id: FaceId, opts: FaceOptions) {
        self.face_options.insert(face_id, opts);
    }

    fn content_hash_target(&self, face_id: FaceId) -> Option<ContentHashTarget> {
        if let Some(opts) = self.face_options.get(&face_id) {
            return opts.content_hash_target;
        }
        self.face_table
            .get(face_id)
            .and_then(|f| FaceOptions::default_for_kind(f.kind()).content_hash_target)
    }

    /// Fast-path fragment collection bypassing `PacketContext` creation.
    ///
    /// - `Ok(Some(bytes))` -- reassembly complete
    /// - `Ok(None)` -- fragment buffered, waiting for more
    /// - `Err(bytes)` -- not a fragment; process through full pipeline
    pub fn try_collect_fragment(
        &self,
        face_id: FaceId,
        endpoint_id: u64,
        raw: Bytes,
    ) -> Result<Option<Bytes>, Bytes> {
        let hdr = match extract_fragment(&raw) {
            Some(h) => h,
            None => return Err(raw),
        };
        let fragment = raw.slice(hdr.frag_start..hdr.frag_end);
        // `base_seq = sequence − frag_index` underflows on a forged fragment
        // whose FragIndex exceeds its Sequence (audit W-2 call-site). Drop such
        // a packet instead of panicking / wrapping to a near-u64::MAX base.
        let base_seq = match hdr.sequence.checked_sub(hdr.frag_index) {
            Some(b) => b,
            None => return Ok(None),
        };
        let mut rb = self
            .reassembly
            .entry(face_id)
            .or_insert_with(|| self.new_reassembly_buffer());
        // `endpoint_id` (from the link-layer sender; 0 for unicast) keys
        // reassembly per-sender so concurrent fragmenting peers on a
        // multi-access face don't alias overlapping sequences.
        let none = rb.pending_count() == 0;
        let whole = rb.process(
            endpoint_id,
            base_seq,
            hdr.frag_index,
            hdr.frag_count,
            fragment,
        );
        if none && rb.pending_count() > 0 {
            // The group is in, and the notice is kept if the task is busy: it
            // finds one or the other.
            self.group_begun.notify_one();
        }
        Ok(whole)
    }

    /// One-shot inbound decode entrypoint: NDNLPv2 fragment fast-path followed
    /// by full TLV/LP decode. Turns raw link-layer bytes into a decoded
    /// `PacketContext` (`Action::Continue`), a buffered fragment
    /// (`Action::Drop(FragmentCollect)`), or a drop: what the dispatcher
    /// pipeline does in two steps, for callers outside it.
    pub fn decode_inbound(
        &self,
        raw: Bytes,
        face_id: FaceId,
        arrival: u64,
        endpoint_id: u64,
    ) -> Action {
        let raw = match self.try_collect_fragment(face_id, endpoint_id, raw) {
            Ok(None) => return Action::Drop(DropReason::FragmentCollect),
            Ok(Some(reassembled)) => reassembled,
            Err(raw) => raw,
        };
        self.decode_resolved(raw, face_id, arrival, endpoint_id)
    }

    /// Decode bytes that have already cleared the fragment fast-path (a bare
    /// TLV packet or a completed reassembly): build the `PacketContext` and run
    /// the decode stage. The dispatcher pipeline calls this directly because it
    /// runs `try_collect_fragment` itself; `decode_inbound` wraps it with the
    /// fast-path for callers without that pre-step.
    pub fn decode_resolved(
        &self,
        raw: Bytes,
        face_id: FaceId,
        arrival: u64,
        endpoint_id: u64,
    ) -> Action {
        let mut ctx = PacketContext::new(raw, face_id, arrival);
        ctx.endpoint_id = endpoint_id;
        self.process(ctx)
    }

    pub fn process(&self, mut ctx: PacketContext) -> Action {
        let first_byte = match ctx.raw_bytes.first() {
            Some(&b) => b as u64,
            None => {
                trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, "decode: empty packet");
                return Action::Drop(DropReason::MalformedPacket);
            }
        };

        if is_lp_packet(&ctx.raw_bytes) {
            trace!(target: t::FACE_LP, face=%ctx.face_id, len=ctx.raw_bytes.len(), "decode: LpPacket");
            return self.process_lp(ctx);
        }

        match first_byte {
            t_ if t_ == tlv_type::INTEREST => self.decode_interest(ctx),
            t_ if t_ == tlv_type::DATA => match Data::decode(ctx.raw_bytes.clone()) {
                Ok(mut data) => {
                    trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=%data.name, "decoded");
                    if data.name.len() > 3 {
                        ctx.name_hashes = Some(NameHashes::compute(&data.name));
                    }
                    ctx.name = Some(data.name.clone());
                    if let Some(target) = self.content_hash_target(ctx.face_id) {
                        data.populate_content_sha256_with(target);
                    }
                    ctx.packet = DecodedPacket::Data(Box::new(data));
                    if let Some(drop) = self.check_scope(&ctx) {
                        return drop;
                    }
                    Action::Continue(ctx)
                }
                Err(e) => {
                    trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, error=%e, "decode: malformed Data");
                    Action::Drop(DropReason::MalformedPacket)
                }
            },
            _ => {
                trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, tlv_type=first_byte, "decode: unknown TLV type");
                Action::Drop(DropReason::MalformedPacket)
            }
        }
    }

    fn decode_interest(&self, mut ctx: PacketContext) -> Action {
        match Interest::decode(ctx.raw_bytes.clone()) {
            Ok(interest) => {
                if interest.hop_limit() == Some(0) {
                    trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=%interest.name, "decode: HopLimit=0, dropping");
                    return Action::Drop(DropReason::HopLimitExceeded);
                }
                let nonce = interest.nonce().unwrap_or(0);
                trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=%interest.name, nonce, "decoded");
                ctx.raw_bytes = ensure_nonce(&ctx.raw_bytes);
                // Decrement HopLimit on the incoming pipeline (after the
                // zero-check). Re-decode so downstream stages see the new
                // value.
                if interest.hop_limit().is_some()
                    && let Some((new_wire, _new_hl)) =
                        ndn_packet::interest::decrement_hop_limit(&ctx.raw_bytes)
                {
                    ctx.raw_bytes = new_wire;
                }
                let Ok(interest) = Interest::decode(ctx.raw_bytes.clone()) else {
                    return Action::Drop(DropReason::MalformedPacket);
                };
                if interest.name.len() > 3 {
                    ctx.name_hashes = Some(NameHashes::compute(&interest.name));
                }
                ctx.name = Some(interest.name.clone());
                ctx.packet = DecodedPacket::Interest(Box::new(interest));
                if let Some(drop) = self.check_scope(&ctx) {
                    return drop;
                }
                Action::Continue(ctx)
            }
            Err(e) => {
                trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, error=%e, "decode: malformed Interest");
                Action::Drop(DropReason::MalformedPacket)
            }
        }
    }

    fn check_scope(&self, ctx: &PacketContext) -> Option<Action> {
        let name = ctx.name.as_ref()?;
        let is_non_local = self
            .face_table
            .get(ctx.face_id)
            .is_some_and(|f| f.scope() == FaceScope::NonLocal);
        if !is_non_local {
            return None;
        }
        if is_localhost_name(name) {
            trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=%name, "decode: /localhost on non-local face, dropping");
            return Some(Action::Drop(DropReason::ScopeViolation));
        }
        // /localhop on non-local faces is permitted at ingress so the
        // Interest can be consumed locally (e.g. `/localhop/nfd/rib/register`);
        // the egress restriction is enforced in the strategy stage.
        None
    }

    /// Process an NDNLPv2 LpPacket, buffering fragments per-face until
    /// reassembly completes. Incomplete reassemblies return
    /// `Action::Drop(FragmentCollect)`; complete packets re-enter `process`.
    fn process_lp(&self, mut ctx: PacketContext) -> Action {
        let lp = match LpPacket::decode(ctx.raw_bytes.clone()) {
            Ok(lp) => lp,
            Err(e) => {
                trace!(target: t::FACE_LP, face=%ctx.face_id, error=%e, "decode: malformed LpPacket");
                return Action::Drop(DropReason::MalformedPacket);
            }
        };

        if let Some(mark) = lp.congestion_mark {
            ctx.tags.insert(CongestionMark(mark));
        }
        if let Some(token) = lp.pit_token.clone() {
            ctx.lp_pit_token = Some(token);
        }
        if let Some(face_id) = lp.next_hop_face_id {
            // NextHopFaceId is a privileged local field: honour it only from a
            // face that opted into LocalFields, mirroring NFD's GenericLinkService
            // which DROPs NextHopFaceId unless `allowLocalFields`
            // (generic-link-service.cpp:362-370). Without the gate any
            // unprivileged remote peer could steer forwarding by injecting it.
            if self.ingress_local_fields(ctx.face_id) {
                ctx.tags.insert(NextHopFaceId(face_id));
            } else {
                trace!(target: t::FACE_LP, face=%ctx.face_id,
                    "decode: NextHopFaceId from face without LocalFields, ignoring");
            }
        }
        if let Some(ref policy) = lp.cache_policy {
            ctx.tags.insert(LpCachePolicy(*policy));
        }
        // A private answer counts only with both the marker and a kind-0x01
        // token, and only from a face the forwarder issues tokens to now. A
        // marked frame that fails either check is dropped, never matched as
        // ordinary Data: its producer meant it for one asker, so fanning it
        // out (or caching it as unsolicited) would leak it. A chained
        // forwarder that echoes tokens without the marker is matched as ever.
        if lp.private_answer {
            let Some(token) = lp
                .pit_token
                .as_deref()
                .and_then(ndn_transport::AnswerToken::parse)
            else {
                warn!(target: t::FACE_LP, face=%ctx.face_id,
                    "decode: private-answer marker without a kind-0x01 answer token from face {}, \
                     dropping; a producer must echo the PitToken of the Interest it answers", ctx.face_id);
                return Action::Drop(DropReason::AnswerTokenNotIssued);
            };
            if !self
                .face_table
                .get(ctx.face_id)
                .is_some_and(|f| f.receives_answer_tokens())
            {
                warn!(target: t::FACE_LP, face=%ctx.face_id,
                    "decode: private answer from face {} which does not receive answer tokens now, \
                     dropping; enable ANSWER_TOKENS on the face (faces/update) and ask again", ctx.face_id);
                return Action::Drop(DropReason::AnswerTokenNotIssued);
            }
            ctx.tags.insert(PrivateAnswerTag(token));
        }
        if let Some(ref pa) = lp.prefix_announcement {
            ctx.tags.insert(PrefixAnnouncement(pa.clone()));
        }
        if let Some(route) = lp.side_route {
            ctx.tags.insert(SideRouteTag(route));
        }
        // A-LAL geographic headers (CCLF Location Score). Surfaced as typed
        // tags; the strategy stage forwards them into `StrategyContext::extensions`.
        if let Some(ref pl) = lp.al_prev_hop_loc
            && let Some(g) = ndn_packet::lp::GeoFix::decode_value(pl)
        {
            ctx.tags
                .insert(ndn_strategy::PrevHopLocation(ndn_strategy::GeoPos {
                    lat_e7: g.lat_e7,
                    lon_e7: g.lon_e7,
                    alt_cm: g.alt_cm,
                }));
        }
        if let Some(ref dl) = lp.al_data_loc
            && let Some(g) = ndn_packet::lp::GeoFix::decode_value(dl)
        {
            ctx.tags
                .insert(ndn_strategy::DataLocation(ndn_strategy::GeoPos {
                    lat_e7: g.lat_e7,
                    lon_e7: g.lon_e7,
                    alt_cm: g.alt_cm,
                }));
        }

        if lp.is_ack_only() {
            return Action::Drop(DropReason::FragmentCollect);
        }

        let is_fragmented = lp.is_fragmented();
        let sequence = lp.sequence;
        let frag_index = lp.frag_index;
        let frag_count = lp.frag_count;
        let nack = lp.nack;

        let fragment = match lp.fragment {
            Some(f) => f,
            None => return Action::Drop(DropReason::MalformedPacket),
        };

        if is_fragmented {
            let face_id = ctx.face_id;
            let complete = {
                let mut rb = self
                    .reassembly
                    .entry(face_id)
                    .or_insert_with(|| self.new_reassembly_buffer());
                let seq = sequence.unwrap_or(0);
                let idx = frag_index.unwrap_or(0);
                // Guard the same underflow as the fast path (audit W-2).
                let Some(base_seq) = seq.checked_sub(idx) else {
                    return Action::Drop(DropReason::MalformedPacket);
                };
                rb.process(
                    ctx.endpoint_id,
                    base_seq,
                    idx,
                    frag_count.unwrap_or(1),
                    fragment,
                )
            };
            match complete {
                Some(packet) => {
                    trace!(target: t::FACE_LP, face=%ctx.face_id, len=packet.len(), "decode: reassembled");
                    ctx.raw_bytes = packet;
                    return self.process(ctx);
                }
                None => {
                    return Action::Drop(DropReason::FragmentCollect);
                }
            }
        }

        if let Some(header) = nack {
            match Interest::decode(fragment) {
                Ok(interest) => {
                    let reason = header.reason;
                    trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=%interest.name, reason=?reason, "decode: Nack");
                    let nack = Nack::new_with_reason(interest, reason);
                    if nack.interest.name.len() > 3 {
                        ctx.name_hashes = Some(NameHashes::compute(&nack.interest.name));
                    }
                    ctx.name = Some(nack.interest.name.clone());
                    ctx.packet = DecodedPacket::Nack(Box::new(nack));
                    // NFD NInNacks: count Nacks received on the ingress face
                    // (LinkService::receiveNack, link-service.cpp:103).
                    if let Some(s) = self.face_states.get(&ctx.face_id) {
                        s.counters
                            .in_nacks
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    if let Some(drop) = self.check_scope(&ctx) {
                        return drop;
                    }
                    Action::Continue(ctx)
                }
                Err(e) => {
                    trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, error=%e, "decode: malformed nacked Interest");
                    Action::Drop(DropReason::MalformedPacket)
                }
            }
        } else {
            ctx.raw_bytes = fragment;
            self.process(ctx)
        }
    }
}

#[cfg(test)]
mod d02_tests {
    use super::*;
    use ndn_packet::Name;

    #[test]
    fn n07_is_localhost_name_recognises_prefix() {
        let n: Name = "/localhost/nfd/foo".parse().unwrap();
        assert!(is_localhost_name(&n));
        let n: Name = "/local/host/foo".parse().unwrap();
        assert!(!is_localhost_name(&n));
    }

    #[test]
    fn d02_is_localhop_name_recognises_prefix() {
        let n: Name = "/localhop/nfd/foo".parse().unwrap();
        assert!(is_localhop_name(&n));
        let n: Name = "/local/hop".parse().unwrap();
        assert!(!is_localhop_name(&n));
        let n: Name = "/localhost/foo".parse().unwrap();
        assert!(!is_localhop_name(&n));
    }
}

#[cfg(test)]
mod d01_tests {
    use super::*;
    use ndn_packet::Name;
    use ndn_packet::encode::InterestBuilder;

    fn empty_face_table() -> Arc<FaceTable> {
        Arc::new(FaceTable::new())
    }

    /// Decode stage decrements HopLimit before passing Interests downstream.
    #[test]
    fn d01_decode_stage_decrements_hop_limit() {
        let stage = TlvDecodeStage::new(empty_face_table(), Arc::new(DashMap::new()));
        let name: Name = "/audit/d01".parse().unwrap();
        let wire = InterestBuilder::new(name).hop_limit(7).sign_digest_sha256();

        let ctx = PacketContext::new(wire, FaceId(0), 0);
        let action = stage.process(ctx);
        let new_ctx = match action {
            Action::Continue(ctx) => ctx,
            _ => panic!("expected Continue"),
        };
        let interest = Interest::decode(new_ctx.raw_bytes.clone()).unwrap();
        assert_eq!(
            interest.hop_limit(),
            Some(6),
            "HopLimit must be decremented by the decode stage"
        );
    }

    #[test]
    fn d01_decode_stage_drops_when_hop_limit_zero() {
        let stage = TlvDecodeStage::new(empty_face_table(), Arc::new(DashMap::new()));
        let name: Name = "/audit/d01-zero".parse().unwrap();
        let wire = InterestBuilder::new(name).hop_limit(0).sign_digest_sha256();

        let ctx = PacketContext::new(wire, FaceId(0), 0);
        match stage.process(ctx) {
            Action::Drop(DropReason::HopLimitExceeded) => {}
            _ => panic!("expected Drop(HopLimitExceeded)"),
        }
    }

    #[test]
    fn g09_decode_stage_surfaces_prefix_announcement_tag() {
        use ndn_packet::Name;
        use ndn_packet::encode::InterestBuilder;

        let stage = TlvDecodeStage::new(empty_face_table(), Arc::new(DashMap::new()));
        let name: Name = "/audit/g09".parse().unwrap();
        let interest_wire = InterestBuilder::new(name).sign_digest_sha256();
        assert!(
            interest_wire.len() < 253,
            "test fixture assumes single-byte length encoding"
        );

        // Hand-craft an LpPacket carrying a PrefixAnnouncement header
        // (TLV-TYPE 0x0350, encoded as the 3-byte var `FD 03 50`) followed
        // by the Fragment terminator (0x50). NDNLPv2 §3 places Fragment
        // last, with all headers preceding it in ascending TLV-TYPE order.
        let pa_payload: &[u8] = b"announce-payload";
        let mut inner: Vec<u8> = Vec::new();
        inner.extend_from_slice(&[0xFD, 0x03, 0x50]); // LP_PREFIX_ANNOUNCEMENT
        inner.push(pa_payload.len() as u8);
        inner.extend_from_slice(pa_payload);
        inner.push(0x50); // LP_FRAGMENT
        inner.push(interest_wire.len() as u8);
        inner.extend_from_slice(&interest_wire);

        let mut lp_wire_v: Vec<u8> = vec![0x64]; // LP_PACKET
        if inner.len() < 253 {
            lp_wire_v.push(inner.len() as u8);
        } else {
            lp_wire_v.extend_from_slice(&[
                0xFD,
                (inner.len() >> 8) as u8,
                (inner.len() & 0xFF) as u8,
            ]);
        }
        lp_wire_v.extend_from_slice(&inner);
        let lp_wire = bytes::Bytes::from(lp_wire_v);

        let ctx = PacketContext::new(lp_wire, FaceId(0), 0);
        let action = stage.process(ctx);
        let new_ctx = match action {
            Action::Continue(c) => c,
            _ => panic!("expected Continue from decode stage"),
        };
        let pa = new_ctx
            .tags
            .get::<PrefixAnnouncement>()
            .expect("PrefixAnnouncement tag must be present in ctx.tags after decode (G.09)");
        assert_eq!(pa.0.as_ref(), pa_payload);
    }

    #[test]
    fn d01_decode_stage_no_hop_limit_passes_through() {
        let stage = TlvDecodeStage::new(empty_face_table(), Arc::new(DashMap::new()));
        let name: Name = "/audit/d01-none".parse().unwrap();
        let wire = ndn_packet::encode::encode_interest(&name, None);

        let ctx = PacketContext::new(wire, FaceId(0), 0);
        match stage.process(ctx) {
            Action::Continue(ctx) => {
                let i = Interest::decode(ctx.raw_bytes).unwrap();
                assert!(i.hop_limit().is_none());
            }
            _ => panic!("expected Continue"),
        }
    }
}

#[cfg(test)]
mod content_sha256_tests {
    use super::*;
    use ndn_packet::encode::DataBuilder;
    use ndn_packet::{ContentHashTarget, Data, SignatureType};
    use ndn_tlv::TlvWriter;
    use ndn_transport::{FaceError, FaceId, FaceKind, FaceOptions, Transport};
    use sha2::Digest as _;

    struct MockFace {
        id: FaceId,
        kind: FaceKind,
    }

    impl Transport for MockFace {
        fn id(&self) -> FaceId {
            self.id
        }

        fn kind(&self) -> FaceKind {
            self.kind
        }

        async fn recv_bytes(&self) -> Result<bytes::Bytes, FaceError> {
            std::future::pending::<Result<bytes::Bytes, FaceError>>().await
        }

        async fn send_bytes(&self, _pkt: bytes::Bytes) -> Result<(), FaceError> {
            Ok(())
        }
    }

    fn build_data_wire(content: &[u8]) -> bytes::Bytes {
        DataBuilder::new(ndn_packet::name!("/test/content-sha256"), content).sign_sync(
            SignatureType::DigestSha256,
            None,
            |_| bytes::Bytes::from(vec![0u8; 32]),
        )
    }

    /// Build a Data whose Content is a TLV envelope containing a single
    /// child of `inner_type` with `inner_value` as value bytes.
    fn build_data_with_envelope(inner_type: u64, inner_value: &[u8]) -> bytes::Bytes {
        let mut env = TlvWriter::new();
        env.write_tlv(inner_type, inner_value);
        let envelope = env.finish();
        build_data_wire(&envelope)
    }

    fn decode_stage_with_face(face_id: FaceId, kind: FaceKind) -> (TlvDecodeStage, Arc<FaceTable>) {
        let face_table = Arc::new(FaceTable::new());
        face_table.insert(MockFace { id: face_id, kind });
        let stage = TlvDecodeStage::new(Arc::clone(&face_table), Arc::new(DashMap::new()));
        (stage, face_table)
    }

    fn extract_data(action: Action) -> Box<ndn_packet::Data> {
        let ctx = match action {
            Action::Continue(c) => c,
            _ => panic!("expected Continue"),
        };
        match ctx.packet {
            DecodedPacket::Data(d) => d,
            _ => panic!("expected Data"),
        }
    }

    #[test]
    fn app_face_default_whole_content() {
        let face_id = FaceId(1);
        let (stage, _) = decode_stage_with_face(face_id, FaceKind::App);
        let content = b"hello ndf";
        let wire = build_data_wire(content);
        let data = extract_data(stage.process(PacketContext::new(wire, face_id, 0)));
        let hash = data
            .content_sha256()
            .expect("App face must populate sidecar");
        let expected: [u8; 32] = sha2::Sha256::digest(content).into();
        assert_eq!(hash, expected);
    }

    #[test]
    fn network_face_default_none() {
        let face_id = FaceId(2);
        let (stage, _) = decode_stage_with_face(face_id, FaceKind::Udp);
        let wire = build_data_wire(b"irrelevant");
        let data = extract_data(stage.process(PacketContext::new(wire, face_id, 0)));
        assert!(
            data.content_sha256().is_none(),
            "Network face must not compute sidecar by default"
        );
    }

    #[test]
    fn network_face_override_whole_content() {
        let face_id = FaceId(3);
        let (stage, _) = decode_stage_with_face(face_id, FaceKind::Udp);
        stage.set_face_options(
            face_id,
            FaceOptions {
                content_hash_target: Some(ContentHashTarget::WholeContent),
                ..Default::default()
            },
        );
        let content = b"override test";
        let wire = build_data_wire(content);
        let data = extract_data(stage.process(PacketContext::new(wire, face_id, 0)));
        let hash = data
            .content_sha256()
            .expect("override must populate sidecar");
        let expected: [u8; 32] = sha2::Sha256::digest(content).into();
        assert_eq!(hash, expected);
    }

    #[test]
    fn app_face_inner_tlv_type_found() {
        let face_id = FaceId(4);
        let (stage, _) = decode_stage_with_face(face_id, FaceKind::App);
        stage.set_face_options(
            face_id,
            FaceOptions {
                content_hash_target: Some(ContentHashTarget::InnerTlvType(364)),
                ..Default::default()
            },
        );
        let inner_value = b"ndf payload bytes";
        let wire = build_data_with_envelope(364, inner_value);
        let data = extract_data(stage.process(PacketContext::new(wire, face_id, 0)));
        let hash = data
            .content_sha256()
            .expect("InnerTlvType(364) found → Some");
        let expected: [u8; 32] = sha2::Sha256::digest(inner_value).into();
        assert_eq!(
            hash, expected,
            "sidecar must equal SHA-256(inner TLV value)"
        );
    }

    #[test]
    fn inner_tlv_type_not_found_is_none() {
        let face_id = FaceId(5);
        let (stage, _) = decode_stage_with_face(face_id, FaceKind::App);
        stage.set_face_options(
            face_id,
            FaceOptions {
                content_hash_target: Some(ContentHashTarget::InnerTlvType(999)),
                ..Default::default()
            },
        );
        let wire = build_data_with_envelope(364, b"irrelevant");
        let data = extract_data(stage.process(PacketContext::new(wire, face_id, 0)));
        assert!(
            data.content_sha256().is_none(),
            "InnerTlvType not present → sidecar must be None"
        );
    }

    #[test]
    fn synthetic_data_has_no_sidecar() {
        let data = Data::decode(build_data_wire(b"local")).expect("decode ok");
        assert!(
            data.content_sha256().is_none(),
            "Data not from forwarder ingress must have content_sha256 = None"
        );
    }

    #[test]
    fn face_options_default_for_kind() {
        use ndn_transport::ContentHashTarget as CHT;
        assert_eq!(
            FaceOptions::default_for_kind(FaceKind::App).content_hash_target,
            Some(CHT::WholeContent),
            "App → WholeContent"
        );
        assert_eq!(
            FaceOptions::default_for_kind(FaceKind::Shm).content_hash_target,
            Some(CHT::WholeContent),
            "Shm → WholeContent"
        );
        assert_eq!(
            FaceOptions::default_for_kind(FaceKind::Udp).content_hash_target,
            None,
            "Udp → None"
        );
        assert_eq!(
            FaceOptions::default_for_kind(FaceKind::Tcp).content_hash_target,
            None,
            "Tcp → None"
        );
    }
}

#[cfg(test)]
mod reassembly_endpoint_tests {
    use super::*;
    use ndn_packet::encode::DataBuilder;
    use ndn_packet::fragment::fragment_packet;

    fn stage() -> TlvDecodeStage {
        TlvDecodeStage::new(Arc::new(FaceTable::new()), Arc::new(DashMap::new()))
    }

    /// Two senders on one multi-access face whose fragment sequences overlap
    /// (both base_seq 0) must reassemble independently when keyed by distinct
    /// endpoint ids — the per-sender keying the dispatcher now supplies from
    /// the link-layer source. Pre-fix, both used endpoint id 0 and aliased.
    #[test]
    fn n02_distinct_endpoints_isolate_overlapping_sequences() {
        let s = stage();
        let face = FaceId(7);
        let a =
            DataBuilder::new(ndn_packet::name!("/peer/a"), &vec![0xAA; 300]).sign_digest_sha256();
        let b =
            DataBuilder::new(ndn_packet::name!("/peer/b"), &vec![0xBB; 300]).sign_digest_sha256();
        let fa = fragment_packet(&a, 100, 0);
        let fb = fragment_packet(&b, 100, 0);
        assert!(fa.len() > 1 && fb.len() > 1, "both must be multi-fragment");

        let mut got_a = None;
        let mut got_b = None;
        for i in 0..fa.len().max(fb.len()) {
            if let Some(f) = fa.get(i)
                && let Ok(Some(p)) = s.try_collect_fragment(face, 1, f.clone())
            {
                got_a = Some(p);
            }
            if let Some(f) = fb.get(i)
                && let Ok(Some(p)) = s.try_collect_fragment(face, 2, f.clone())
            {
                got_b = Some(p);
            }
        }
        assert_eq!(got_a.expect("peer A reassembles"), a);
        assert_eq!(got_b.expect("peer B reassembles"), b);
    }

    /// `decode_inbound` runs the fragment fast-path and then full decode: non-final
    /// fragments buffer (`Drop(FragmentCollect)`), the final fragment yields a
    /// decoded `PacketContext`. Same outcome the dispatcher reaches via
    /// `try_collect_fragment` + `decode_resolved`.
    #[test]
    fn n02_decode_inbound_reassembles_then_decodes() {
        let s = stage();
        let face = FaceId(9);
        let data =
            DataBuilder::new(ndn_packet::name!("/peer/c"), &vec![0xCC; 300]).sign_digest_sha256();
        let frags = fragment_packet(&data, 100, 0);
        assert!(frags.len() > 1, "fixture must be multi-fragment");

        let mut decoded = None;
        for (i, f) in frags.iter().enumerate() {
            match s.decode_inbound(f.clone(), face, 0, 0) {
                Action::Continue(ctx) => decoded = Some(ctx),
                Action::Drop(DropReason::FragmentCollect) => {
                    assert!(i < frags.len() - 1, "only non-final fragments buffer");
                }
                _ => panic!("unexpected decode action"),
            }
        }
        let ctx = decoded.expect("final fragment completes decode");
        match ctx.packet {
            DecodedPacket::Data(d) => assert_eq!(d.name.to_string(), "/peer/c"),
            _ => panic!("expected reassembled Data"),
        }
    }

    #[test]
    fn n02_inbound_meta_endpoint_ids_isolate_overlapping_sequences() {
        use ndn_discovery_core::InboundMeta;

        let s = stage();
        let face = FaceId(11);
        let data_a = DataBuilder::new(ndn_packet::name!("/peer/udp-a"), &vec![0xA1; 300])
            .sign_digest_sha256();
        let data_b = DataBuilder::new(ndn_packet::name!("/peer/udp-b"), &vec![0xB2; 300])
            .sign_digest_sha256();
        let frags_a = fragment_packet(&data_a, 100, 0);
        let frags_b = fragment_packet(&data_b, 100, 0);
        assert!(
            frags_a.len() > 1 && frags_b.len() > 1,
            "fixtures must be multi-fragment"
        );

        let endpoint_a = InboundMeta::udp("192.0.2.11:6363".parse().unwrap()).endpoint_id();
        let endpoint_b = InboundMeta::udp("192.0.2.12:6363".parse().unwrap()).endpoint_id();
        assert_ne!(endpoint_a, 0);
        assert_ne!(endpoint_b, 0);
        assert_ne!(endpoint_a, endpoint_b);

        let mut got_a = None;
        let mut got_b = None;
        for i in 0..frags_a.len().max(frags_b.len()) {
            if let Some(frag) = frags_a.get(i) {
                match s.decode_inbound(frag.clone(), face, 0, endpoint_a) {
                    Action::Continue(ctx) => got_a = Some(ctx),
                    Action::Drop(DropReason::FragmentCollect) => {}
                    _ => panic!("unexpected decode action for peer A"),
                }
            }
            if let Some(frag) = frags_b.get(i) {
                match s.decode_inbound(frag.clone(), face, 0, endpoint_b) {
                    Action::Continue(ctx) => got_b = Some(ctx),
                    Action::Drop(DropReason::FragmentCollect) => {}
                    _ => panic!("unexpected decode action for peer B"),
                }
            }
        }

        match got_a.expect("peer A reassembles").packet {
            DecodedPacket::Data(d) => assert_eq!(d.name.to_string(), "/peer/udp-a"),
            _ => panic!("expected peer A Data"),
        }
        match got_b.expect("peer B reassembles").packet {
            DecodedPacket::Data(d) => assert_eq!(d.name.to_string(), "/peer/udp-b"),
            _ => panic!("expected peer B Data"),
        }
    }
}
