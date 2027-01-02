use std::sync::Arc;

use smallvec::SmallVec;
use tracing::trace;

use crate::Fib;
use crate::enricher::ContextEnricher;
use crate::observability::targets as t;
use crate::pipeline::{
    Action, AnyMap, DecodedPacket, DropReason, ForwardingAction, NackReason, PacketContext,
};
use ndn_discovery_core::scope::is_link_local;
use ndn_packet::Name;

fn is_localhost_name(name: &Name) -> bool {
    name.components()
        .first()
        .is_some_and(|c| c.value.as_ref() == b"localhost")
}

fn is_localhop_name(name: &Name) -> bool {
    name.components()
        .first()
        .is_some_and(|c| c.value.as_ref() == b"localhop")
}

/// True when an Interest must only egress onto `FaceScope::Local` faces
/// (link-local, `/localhost`, non-local-origin `/localhop`, or non-local
/// `HopLimit == 0` per NFD §4.2.1 & NDR-MAC-011).
pub(crate) fn restrict_to_local(
    name: &Name,
    in_face_scope: FaceScope,
    hop_limit: Option<u8>,
) -> bool {
    is_link_local(name)
        || is_localhost_name(name)
        || (is_localhop_name(name) && in_face_scope == FaceScope::NonLocal)
        || (in_face_scope == FaceScope::NonLocal && hop_limit == Some(0))
}
use ndn_store::{Pit, StrategyTable};
use ndn_strategy::{ErasedStrategy, MeasurementsTable, SignalsTable, StrategyContext};
use ndn_transport::face::FaceScope;

/// Outcome of consulting the `NextHopFaceId` LP header (NDNLPv2 0x0330)
/// before strategy dispatch.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum NextHopOverride {
    None,
    /// Forward directly to the named face, bypassing FIB / strategy.
    Forward(ndn_transport::FaceId),
    /// Tag set but the named face is unknown; drop.
    DropFaceGone,
}

/// `NextHopFaceId` is a privileged "send to this face, bypass FIB / strategy"
/// directive (NDNLPv2). Decode-stage `/localhost` / `/localhop` checks have
/// already run, so this does not re-apply scope.
pub(crate) fn next_hop_override(
    tags: &AnyMap,
    face_exists: impl Fn(ndn_transport::FaceId) -> bool,
) -> NextHopOverride {
    use crate::stages::decode::NextHopFaceId;
    let Some(NextHopFaceId(face_id_u64)) = tags.get::<NextHopFaceId>().copied() else {
        return NextHopOverride::None;
    };
    let face_id = ndn_transport::FaceId(face_id_u64);
    if face_exists(face_id) {
        NextHopOverride::Forward(face_id)
    } else {
        NextHopOverride::DropFaceGone
    }
}

/// Where a ForwardingHint reaches this forwarder — the NFD
/// `NetworkRegionTable`, plus the forwarder's own names. Empty = this
/// forwarder hosts no producer region and has no name, so a hinted Interest
/// is always forwarded toward its hint.
///
/// Two kinds of entry, judged differently:
///
/// - A **region** (NFD's sense: a network region this forwarder is in, such
///   as `/arizona/cs`) is reached by a delegation that is the region or an
///   ancestor of it: a hint `/arizona` names a network this forwarder is
///   part of (`NetworkRegionTable::isInProducerRegion`).
/// - An **own name** (the name of the device this forwarder runs for, such
///   as `/ns/member/dev`) is reached by a delegation that is that name or a
///   name under it: the hint names this device or something it produces. An
///   ancestor (`/ns`, the device's namespace) is not reached here: it names
///   whatever serves that namespace elsewhere (its CA, its relay), and an
///   Interest hinted toward it must keep going there.
///
/// Runtime-mutable: a node learns its own names (the identities it signs
/// as) or its region (a mobile node's `/ndn/node/<id>`) after build, so a
/// hinted Interest reaching it can be stripped and forwarded by name. The
/// lock is only taken when an Interest actually carries a forwarding hint
/// (rare on the hot path).
#[derive(Default)]
pub struct NetworkRegionTable {
    entries: std::sync::RwLock<RegionEntries>,
}

#[derive(Default)]
struct RegionEntries {
    regions: Vec<Name>,
    own_names: Vec<Name>,
}

impl NetworkRegionTable {
    pub fn new(regions: Vec<Name>) -> Self {
        Self {
            entries: std::sync::RwLock::new(RegionEntries {
                regions,
                own_names: Vec::new(),
            }),
        }
    }

    /// True if any delegation in the hint reaches this forwarder: is a
    /// prefix of one of its regions, or names one of its own names or a
    /// name under one (see [`NetworkRegionTable`]). At that point the hint
    /// is stripped and the Interest forwarded by its name.
    pub fn is_in_producer_region(&self, hint: &[Arc<Name>]) -> bool {
        let entries = self.entries.read().unwrap();
        hint.iter().any(|deleg| {
            entries
                .regions
                .iter()
                .any(|region| region.has_prefix(deleg))
                || entries.own_names.iter().any(|own| deleg.has_prefix(own))
        })
    }

    /// Add a producer region this forwarder is in (idempotent). Used at
    /// runtime when a node learns its region (e.g. discovery start).
    pub fn add_region(&self, region: Name) {
        let mut entries = self.entries.write().unwrap();
        if !entries.regions.contains(&region) {
            entries.regions.push(region);
        }
    }

    /// Add a name of the device this forwarder runs for (idempotent): a
    /// hint naming it, or a name under it, has reached this forwarder.
    pub fn add_own_name(&self, name: Name) {
        let mut entries = self.entries.write().unwrap();
        if !entries.own_names.contains(&name) {
            entries.own_names.push(name);
        }
    }

    /// Take a name the device no longer holds. Returns whether it was there.
    pub fn remove_own_name(&self, name: &Name) -> bool {
        let mut entries = self.entries.write().unwrap();
        let before = entries.own_names.len();
        entries.own_names.retain(|n| n != name);
        entries.own_names.len() != before
    }
}

/// Host part of a face's remote URI — the URI with scheme and port removed, so
/// `udp4://192.168.1.11:6363` and `udp4://192.168.1.11:40759` both yield
/// `192.168.1.11`.
///
/// Used to decide "is this nexthop the same NODE the Interest arrived from?".
/// Excluding by FaceId alone is not enough here: a pre-connected outbound UDP
/// face binds an ephemeral local port, so the peer's replies arrive on a
/// SEPARATE on-demand face. The same neighbour then occupies two face objects,
/// `nexthops_excluding(in_face)` misses the other one, and the Interest is
/// forwarded straight back to its origin.
///
/// Measured consequence on the fleet: 12 wire copies per Interest against NFD's
/// 9 — the 3 extra being exactly the returns to the originator — which put 35%
/// more packets on a shared medium and cost ~30% of video throughput.
///
/// `None` for a connection face (QUIC, TCP, WebSocket, WebTransport, WebRTC):
/// each connection is one peer, so it cannot duplicate another face the way an
/// on-demand UDP face does, and peers behind one NAT (or on one host, e.g.
/// several processes on loopback) share an address — a relay must forward
/// between them.
fn peer_host(
    face_table: &ndn_transport::FaceTable,
    face_id: ndn_transport::FaceId,
) -> Option<String> {
    use ndn_transport::FaceKind;
    let face = face_table.get(face_id)?;
    if matches!(
        face.kind(),
        FaceKind::Quic
            | FaceKind::Tcp
            | FaceKind::WebSocket
            | FaceKind::WebTransport
            | FaceKind::WebRtc
    ) {
        return None;
    }
    let uri = face.remote_uri()?;
    // strip scheme
    Some(host_of_remote_uri(&uri).to_string())
}

/// Tag attached to an origin Interest (no HopLimit from local app) when
/// forwarded onto `FaceKind::Ndr`, carrying its expanding-ring HopLimit
/// (`NDR-MAC-012`: `min(2 * 2^(k-1), 32)`). `outbound.rs` stamps this HopLimit
/// only on the NDR face copy so `PointToPoint` WAN copies stay untouched.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NdrOriginHopLimitTag(pub(crate) u8);

/// Bounded per-name re-expression counter for `NDR-MAC-012` origin expanding-
/// ring search (`H0 = 2`, `Hmax = 32`, reset on Data satisfaction or 12 s idle).
#[derive(Default)]
pub struct NdrOriginRings {
    entries: std::sync::Mutex<std::collections::HashMap<u64, (u8, u64)>>,
}

impl NdrOriginRings {
    pub const H0: u8 = 2;
    pub const HMAX: u8 = 32;
    const RING_TTL_NS: u64 = 12_000_000_000;
    const MAX_ENTRIES: usize = 4096;

    pub fn next_hop_limit(&self, name: &Name, now_ns: u64) -> u8 {
        let key = ndn_store::NameHashes::full_name_hash(name);
        let mut map = self.entries.lock().unwrap();
        let k = match map.get(&key).copied() {
            Some((prev_k, last_ns)) if now_ns.saturating_sub(last_ns) <= Self::RING_TTL_NS => {
                prev_k.saturating_add(1)
            }
            _ => 1,
        };
        if map.len() >= Self::MAX_ENTRIES && !map.contains_key(&key) {
            map.retain(|_, (_, last_ns)| now_ns.saturating_sub(*last_ns) <= Self::RING_TTL_NS);
            if map.len() >= Self::MAX_ENTRIES {
                map.clear();
            }
        }
        map.insert(key, (k, now_ns));
        let shift = u32::from(k.saturating_sub(1));
        Self::H0
            .saturating_mul(1u8.checked_shl(shift).unwrap_or(16))
            .min(Self::HMAX)
    }

    pub fn clear(&self, name: &Name) {
        let key = ndn_store::NameHashes::full_name_hash(name);
        self.entries.lock().unwrap().remove(&key);
    }
}

pub struct StrategyStage {
    pub strategy_table: Arc<StrategyTable<dyn ErasedStrategy>>,
    pub default_strategy: Arc<dyn ErasedStrategy>,
    pub fib: Arc<Fib>,
    pub measurements: Arc<MeasurementsTable>,
    pub signals: Arc<SignalsTable>,
    pub pit: Arc<Pit>,
    pub face_table: Arc<ndn_transport::FaceTable>,
    pub enrichers: Vec<Arc<dyn ContextEnricher>>,
    pub runtime: Arc<dyn ndn_runtime::Runtime>,
    pub network_region: Arc<NetworkRegionTable>,
    pub ndr_origin_rings: NdrOriginRings,
}

impl StrategyStage {
    /// NDNLPv2 ForwardingHint: the FIB lookup name (NFD `onIncomingInterest`
    /// and `Strategy::lookupFib`). Normally the Interest name. An Interest
    /// whose hint has reached a producer region of this forwarder loses the
    /// hint (`ctx`'s wire and decoded packet): it is forwarded by its name
    /// from here on, by this forwarder and every one after it. One whose
    /// hint has not is forwarded toward the first delegation the FIB
    /// resolves. The PIT still keys on the Interest name.
    pub(crate) fn fib_lookup_name(&self, ctx: &mut PacketContext, interest_name: &Name) -> Name {
        let delegation = {
            let DecodedPacket::Interest(i) = &ctx.packet else {
                return interest_name.clone();
            };
            let Some(hint) = i.forwarding_hint().filter(|h| !h.is_empty()) else {
                return interest_name.clone();
            };
            if self.network_region.is_in_producer_region(hint) {
                None
            } else {
                // The first delegation that resolves in the FIB; if none
                // do, the first one (the lookup misses → NoRoute).
                let deleg = hint
                    .iter()
                    .find(|d| self.fib.lpm(d).is_some())
                    .unwrap_or(&hint[0]);
                Some(deleg.as_ref().clone())
            }
        };
        if let Some(deleg) = delegation {
            return deleg;
        }
        if let Some(wire) = ndn_packet::interest::strip_forwarding_hint(&ctx.raw_bytes)
            && let Ok(stripped) = ndn_packet::Interest::decode(wire.clone())
        {
            trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%interest_name, "forwarding hint reached a producer region: stripped");
            ctx.raw_bytes = wire;
            ctx.packet = DecodedPacket::Interest(Box::new(stripped));
        }
        interest_name.clone()
    }
}

/// Tag on an Interest sent again because the face it had been sent to, this
/// one, is gone: it is no choice of the strategy's, though its routes may
/// still be there.
pub(crate) struct LostUpstreamTag(pub(crate) ndn_transport::FaceId);

impl StrategyStage {
    /// Record that this Interest is forwarded to `faces` by a path that does
    /// not go through the strategy's `Forward` (a `NextHopFaceId` pin, a
    /// reflexive reverse route): each face is an upstream of the PIT entry,
    /// so a Nack from it is accepted (see `nack_pipeline`), as for any
    /// forwarded Interest.
    pub(crate) fn record_out_records(&self, ctx: &PacketContext, faces: &[ndn_transport::FaceId]) {
        let (Some(token), DecodedPacket::Interest(i)) = (ctx.pit_token, &ctx.packet) else {
            return;
        };
        let Some(nonce) = i.nonce() else { return };
        let answering = self.answering_only(faces.iter().copied().collect());
        self.pit.with_entry_mut(&token, |entry| {
            let of_this =
                |r: &&mut ndn_store::InRecord| r.face_id == ctx.face_id.0 && r.nonce == nonce;
            for record in entry.in_records.iter_mut().filter(of_this) {
                record.pinned = true;
            }
            for face in faces {
                if answering.contains(face) {
                    entry.add_ask(face.0, ctx.face_id.0, nonce, ctx.arrival);
                } else {
                    entry.add_out_record(face.0, nonce, ctx.arrival);
                }
            }
        });
    }

    /// The faces among `faces` the forwarder issues answer tokens to.
    fn answering_only(
        &self,
        mut faces: SmallVec<[ndn_transport::FaceId; 4]>,
    ) -> SmallVec<[ndn_transport::FaceId; 4]> {
        faces.retain(|f| {
            self.face_table
                .get(*f)
                .is_some_and(|face| face.receives_answer_tokens())
        });
        faces
    }
}

impl StrategyStage {
    pub async fn process(&self, mut ctx: PacketContext) -> Action {
        match &ctx.packet {
            DecodedPacket::Interest(_) => {}
            _ => return Action::Continue(ctx),
        };

        let name = match &ctx.name {
            Some(n) => n.clone(),
            None => return Action::Drop(DropReason::MalformedPacket),
        };

        match next_hop_override(&ctx.tags, |fid| self.face_table.get(fid).is_some()) {
            NextHopOverride::Forward(face_id) => {
                trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, override_face=%face_id, action="forward", "strategy decision");
                ctx.out_faces.push(face_id);
                self.record_out_records(&ctx, &[face_id]);
                let out = ctx.out_faces.clone();
                return Action::Send(ctx, out);
            }
            NextHopOverride::DropFaceGone => {
                trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, action="drop", "strategy decision");
                return Action::Drop(DropReason::UnknownFace);
            }
            NextHopOverride::None => {}
        }

        // ForwardingHint: FIB lookup may target the hint's delegation rather
        // than the Interest name (the PIT still keys on the Interest name).
        let fib_name = self.fib_lookup_name(&mut ctx, &name);
        let past = crate::stages::pit::asked_past(&ctx.tags);
        let fib_lookup = self.fib.lpm_past(&fib_name, past);
        let fib_entry_arc = fib_lookup.as_ref().map(|(_, e)| Arc::clone(e));
        let fib_entry_ref = fib_entry_arc.as_deref();

        // The longest-prefix-match diagnostic (skyfall FIELD-REPORT-2 SS2): the event names
        // the MATCHED ENTRY'S prefix, not the queried name — LPM returns exactly one entry,
        // so a coarse route and an exact registration at different lengths never merge, and
        // the loser vanishes silently ("zero packets, no error"). With this event, the
        // shadow is one line: the face you expected is absent from the matched entry's
        // nexthops, and `matched_prefix` tells you which entry actually won.
        if let Some((depth, e)) = &fib_lookup {
            if tracing::enabled!(target: t::FWD_FIB, tracing::Level::TRACE) {
                let matched_prefix = ndn_packet::Name::from_components(
                    fib_name.components().iter().take(*depth).cloned(),
                );
                trace!(target: t::FWD_FIB, face=%ctx.face_id, name=%name, matched=true,
                    matched_prefix=%matched_prefix, matched_depth=*depth,
                    nexthops=?e.nexthops.iter().map(|nh| (nh.face_id, nh.cost)).collect::<Vec<_>>(),
                    "fib lookup: Interest matched THIS entry; an expected face missing from these nexthops sits on a shadowed entry");
            }
        } else {
            trace!(target: t::FWD_FIB, face=%ctx.face_id, name=%name, matched=false, "fib lookup: no entry");
        }

        let lost = ctx.tags.get::<LostUpstreamTag>().map(|l| l.0);
        let left_out = |f: ndn_transport::FaceId| Some(f) == lost || Some(f) == past;
        let strategy_fib: Option<ndn_strategy::FibEntry> =
            fib_entry_ref.map(|e| ndn_strategy::FibEntry {
                fanout: e.fanout,
                nexthops: e
                    .nexthops
                    .iter()
                    .filter(|nh| !left_out(nh.face_id))
                    .map(|nh| ndn_strategy::FibNexthop {
                        face_id: nh.face_id,
                        cost: nh.cost,
                    })
                    .collect(),
            });

        // Hot path: known cross-layer inputs (RSSI, GPS, …) come from
        // `signals`, so when no open-ended enricher is registered and no A-LAL
        // geo headers were decoded, we skip building a per-packet AnyMap
        // entirely and share one empty map.
        let pl = ctx.tags.get::<ndn_strategy::PrevHopLocation>().copied();
        let dl = ctx.tags.get::<ndn_strategy::DataLocation>().copied();
        let built_extensions;
        let extensions: &AnyMap = if self.enrichers.is_empty() && pl.is_none() && dl.is_none() {
            static EMPTY: std::sync::LazyLock<AnyMap> = std::sync::LazyLock::new(AnyMap::new);
            &EMPTY
        } else {
            let mut e = AnyMap::new();
            for enricher in &self.enrichers {
                enricher.enrich(strategy_fib.as_ref(), &mut e);
            }
            // Forward A-LAL geo headers (CCLF Location Score) per-Interest.
            if let Some(pl) = pl {
                e.insert(pl);
            }
            if let Some(dl) = dl {
                e.insert(dl);
            }
            built_extensions = e;
            &built_extensions
        };

        // The PIT entry as this Interest found it on arrival. NFD runs the
        // Interests of an entry one at a time in arrival order; the parallel
        // pipeline can run two strategy passes for one entry together (the PIT
        // check sends a new downstream's Interest to the strategy while
        // nothing went upstream yet), or a later Interest's first. An
        // out-record sent for an Interest that arrived later (`sent_at` is
        // that Interest's arrival) is not part of this view, and suppression
        // is judged at this arrival: the time base of `sent_at` and of the
        // PIT check's retransmission window. `seen` is also what the
        // out-record commit below checks against.
        let arrival = ctx.arrival;
        // An Interest asked on its own (`OwnAskTag`) within the entry's
        // suppression window is a first Interest: nothing seen, nothing
        // suppressed. So is a new local downstream that passed the PIT check
        // while nothing went upstream yet, when a nexthop answers its own
        // Interests: another pass may be sending there, and that Interest's
        // answer is not this one's.
        let own_ask_tag = ctx
            .tags
            .get::<crate::stages::pit::OwnAskTag>()
            .map(|t| (t.answerers.clone(), t.retransmission));
        // Asked of the answering faces only (no retransmission of the entry).
        let ask_alone = matches!(own_ask_tag, Some((_, false)));
        let own_ask = ask_alone
            || (ctx
                .tags
                .get::<crate::stages::pit::NewLocalDownstreamTag>()
                .is_some()
                && strategy_fib.as_ref().is_some_and(|fib| {
                    fib.nexthops.iter().any(|nh| {
                        self.face_table
                            .get(nh.face_id)
                            .is_some_and(|f| f.receives_answer_tokens())
                    })
                }));
        let hop_limit_escalated = ctx
            .tags
            .get::<crate::stages::pit::HopLimitEscalatedTag>()
            .is_some();
        let (seen, suppressed_faces, entry_retx_suppressed) = ctx
            .pit_token
            .filter(|_| !own_ask)
            .and_then(|tok| {
                self.pit.with_entry(&tok, |e| {
                    (
                        e.out_records
                            .iter()
                            .filter(|r| r.sent_at <= arrival)
                            .map(|r| (r.face_id, r.last_nonce, r.sent_at))
                            .collect::<SmallVec<[(u64, u32, u64); 4]>>(),
                        // Retransmission suppression (NFD
                        // RetxSuppressionExponential). Read-only here: the
                        // per-entry window grows in `note_forward_decision`,
                        // i.e. when a forward actually happens, so merely
                        // consulting a strategy never advances it.
                        if hop_limit_escalated {
                            SmallVec::new()
                        } else {
                            e.suppressed_upstreams(arrival)
                                .into_iter()
                                .map(ndn_transport::FaceId)
                                .collect::<SmallVec<[ndn_transport::FaceId; 4]>>()
                        },
                        if hop_limit_escalated {
                            false
                        } else {
                            e.entry_retx_suppressed(arrival)
                        },
                    )
                })
            })
            .unwrap_or_default();
        // Upstreams already forwarded to for this PIT entry (D.09). Empty on the
        // first forward or when an expanding-ring HopLimit escalation
        // (`NDR-MAC-011`) must re-relay across the same upstream.
        let tried_faces: SmallVec<[ndn_transport::FaceId; 4]> = if hop_limit_escalated {
            SmallVec::new()
        } else {
            seen.iter()
                .map(|&(face_id, _, _)| ndn_transport::FaceId(face_id))
                .collect()
        };

        let in_face_link_type = self
            .face_table
            .get(ctx.face_id)
            .map_or(ndn_transport::LinkType::PointToPoint, |f| f.link_type());
        let matched_root = fib_lookup.as_ref().is_some_and(|(depth, _)| *depth == 0);
        let hinted = fib_name != *name;
        let ndr_face = self.face_table.ndr_face();
        let sctx = StrategyContext {
            name: &name,
            in_face: ctx.face_id,
            in_face_link_type,
            fib_entry: strategy_fib.as_ref(),
            matched_root,
            hinted,
            ndr_face,
            pit_token: ctx.pit_token,
            tried_faces: &tried_faces,
            suppressed_faces: &suppressed_faces,
            entry_retx_suppressed,
            measurements: &self.measurements,
            signals: self.signals.as_ref(),
            extensions,
            runtime: &self.runtime,
        };

        // Choose the strategy by the FIB-lookup name, not the raw Interest name:
        // a forwarding-hinted Interest is routed toward its hint delegation, so it
        // must use that namespace's strategy. Otherwise a hinted file Interest
        // (`/ripple/<id>/file/...`, hint `/ndn/node/<peer>`) has no strategy entry
        // for its own name and falls back to the root `MulticastStrategy`, which
        // fans it over *every* nexthop (incl. dead radios) instead of the per-peer
        // best-route that prefers the fast face. For non-hinted Interests
        // `fib_name == name`, so this is a no-op. (NFD picks the strategy for the
        // namespace being forwarded.)
        let strategy = self
            .strategy_table
            .lpm(&fib_name)
            .unwrap_or_else(|| Arc::clone(&self.default_strategy));
        if tracing::enabled!(target: t::FWD_STRATEGY, tracing::Level::TRACE) {
            static AUTO_NAME: std::sync::LazyLock<Name> =
                std::sync::LazyLock::new(ndn_strategy::AutoStrategy::strategy_name);
            let reason = if *strategy.name() == *AUTO_NAME {
                ndn_strategy::AutoStrategy::classify(&sctx).as_str()
            } else {
                "explicit"
            };
            trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, fib_name=%fib_name, strategy=%strategy.name(), reason, "strategy invoked");
        }

        let actions = if let Some(a) = strategy.decide_sync(&sctx) {
            a
        } else {
            strategy.after_receive_interest_erased(&sctx)
        };

        // Self-learning discovery: expand `Broadcast` to every eligible face
        // (the strategy has no face table). The Forward handling below applies
        // scope and split-horizon, so a no-route flood is safe.
        let action = match actions.into_iter().next() {
            Some(ForwardingAction::Broadcast) => {
                let faces: smallvec::SmallVec<[ndn_transport::FaceId; 4]> = self
                    .face_table
                    .face_ids()
                    .into_iter()
                    .filter(|f| *f != ctx.face_id && !left_out(*f))
                    .collect();
                Some(ForwardingAction::Forward(faces))
            }
            other => other,
        };

        // A new local downstream asked on its own (`AskAnswerers`) is sent to
        // the faces that answer their own Interests — the entry's
        // (`answerers`) and any the strategy chose — for its own token there.
        // Within the suppression window that is all: every other upstream's
        // pending Interest serves it, as aggregation does, so the strategy's
        // other choices (an upstream not asked yet, or the face another
        // downstream's Interest came in on) get no copy. Past the window the
        // strategy's choice is sent too, as the entry's retransmission.
        let action = match own_ask_tag {
            None => action,
            Some((answerers, retransmission)) => {
                let ask = |faces: SmallVec<[ndn_transport::FaceId; 4]>| {
                    let mut out = if retransmission {
                        faces
                    } else {
                        self.answering_only(faces)
                    };
                    for f in &answerers {
                        if *f != ctx.face_id && !out.contains(f) {
                            out.push(*f);
                        }
                    }
                    out
                };
                match action {
                    Some(ForwardingAction::ForwardAfter { faces, delay }) => {
                        Some(ForwardingAction::ForwardAfter {
                            faces: ask(faces),
                            delay,
                        })
                    }
                    Some(ForwardingAction::Forward(faces)) => {
                        Some(ForwardingAction::Forward(ask(faces)))
                    }
                    // The strategy sends nothing (it would Nack or suppress):
                    // the answering faces are asked all the same.
                    other => {
                        let faces = ask(SmallVec::new());
                        if faces.is_empty() {
                            other
                        } else {
                            Some(ForwardingAction::Forward(faces))
                        }
                    }
                }
            }
        };
        if ask_alone
            && let Some(
                ForwardingAction::Forward(faces) | ForwardingAction::ForwardAfter { faces, .. },
            ) = &action
            && faces.is_empty()
        {
            trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, action="aggregate", "strategy decision: own ask has no face to go to; it waits on the entry's pending Interest");
            return Action::Drop(DropReason::Suppressed);
        }

        if let Some(action) = action {
            match action {
                ForwardingAction::Broadcast => unreachable!("mapped to Forward above"),
                ForwardingAction::Forward(faces) => {
                    trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, out_faces=?faces, action="forward", "strategy decision");
                    // Egress scope (mirrors NFD `wouldViolateScope`):
                    //   /localhost  → never egress to a non-local face
                    //   /localhop   → only egress to non-local if arrived
                    //                 on a local face
                    //   /ndn/local/* → link-local, local-only
                    let in_face_scope = self
                        .face_table
                        .get(ctx.face_id)
                        .map(|f| f.scope())
                        .unwrap_or(FaceScope::NonLocal);
                    // NFD §4.2.1 & NDR-MAC-011: an Interest whose decremented
                    // HopLimit reached 0 may still be satisfied locally (CS or
                    // local app), but MUST NOT egress onto any non-local face.
                    let interest_hop_limit = match &ctx.packet {
                        DecodedPacket::Interest(i) => i.hop_limit(),
                        _ => None,
                    };
                    let restrict_to_local =
                        restrict_to_local(&name, in_face_scope, interest_hop_limit);
                    let effective_faces: SmallVec<[ndn_transport::FaceId; 4]> = if restrict_to_local
                    {
                        faces
                            .iter()
                            .copied()
                            .filter(|fid| {
                                let keep = self
                                    .face_table
                                    .get(*fid)
                                    .map(|f| f.scope() == FaceScope::Local)
                                    .unwrap_or(false);
                                if !keep {
                                    trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, out_face=%fid, "strategy: scope violation, dropping out-face");
                                }
                                keep
                            })
                            .collect()
                    } else {
                        faces.iter().copied().collect()
                    };
                    if effective_faces.is_empty() {
                        return Action::Nack(ctx, NackReason::NoRoute);
                    }
                    // Outgoing-Interest loop avoidance: record (face_id,
                    // nonce) in out-records and suppress re-sends matching
                    // an existing pair. An upstream whose out-record is not
                    // the one this pass `seen` is skipped too: another pass
                    // for this entry sent there meanwhile, or for a later
                    // Interest. In NFD's serial order one of the two would
                    // have found the other's out-record and been suppressed;
                    // the Interest pending there brings the Data that
                    // satisfies this downstream as well. Not so at a face
                    // that answers its own Interests, for a local
                    // downstream: its pending Interest's answer is another
                    // asker's, so only this Interest's own nonce is skipped.
                    let interest_nonce = match &ctx.packet {
                        DecodedPacket::Interest(i) => i.nonce(),
                        _ => None,
                    };
                    let now = ctx.arrival;
                    let pit_token = ctx.pit_token;
                    let surviving_faces: SmallVec<[ndn_transport::FaceId; 4]> =
                        if let (Some(nonce), Some(token)) = (interest_nonce, pit_token) {
                            effective_faces
                                .into_iter()
                                .filter(|fid| {
                                    let answers_own = self
                                        .face_table
                                        .get(*fid)
                                        .is_some_and(|f| f.receives_answer_tokens());
                                    let own_token =
                                        in_face_scope == FaceScope::Local && answers_own;
                                    let skip = self.pit.with_entry_mut(&token, |entry| {
                                        let skip = entry
                                            .out_records
                                            .iter()
                                            .find(|or| or.face_id == fid.0)
                                            .is_some_and(|or| {
                                                or.last_nonce == nonce
                                                    || (!own_token
                                                        && !seen.contains(&(
                                                            or.face_id,
                                                            or.last_nonce,
                                                            or.sent_at,
                                                        )))
                                            });
                                        if !skip && answers_own {
                                            entry.add_ask(fid.0, ctx.face_id.0, nonce, now);
                                        } else if !skip {
                                            entry.add_out_record(fid.0, nonce, now);
                                        }
                                        skip
                                    });
                                    !skip.unwrap_or(false)
                                })
                                .collect()
                        } else {
                            effective_faces.into_iter().collect()
                        };
                    // Never send an Interest back to the NODE it came from.
                    // `nexthops_excluding(in_face)` removes the ingress FACE,
                    // but a neighbour reached over a pre-connected UDP face
                    // (ephemeral local port) delivers its packets on a separate
                    // on-demand face, so the same node appears twice in the
                    // face table and the FIB nexthop survives that exclusion.
                    // An ad hoc face is a shared medium, not one node: sending
                    // an Interest back out it reaches the other listeners (NFD
                    // `isNextHopEligible` allows the ingress face when ad hoc),
                    // while a *different* face to the same host stays excluded.
                    let ingress_ad_hoc = in_face_link_type == ndn_transport::LinkType::AdHoc;
                    let surviving_faces: SmallVec<[ndn_transport::FaceId; 4]> =
                        match peer_host(&self.face_table, ctx.face_id) {
                            Some(ingress_host) => surviving_faces
                                .into_iter()
                                .filter(|fid| {
                                    keeps_out_face(
                                        ctx.face_id,
                                        &ingress_host,
                                        ingress_ad_hoc,
                                        *fid,
                                        peer_host(&self.face_table, *fid).as_deref(),
                                    )
                                })
                                .collect(),
                            None => surviving_faces,
                        };
                    if surviving_faces.is_empty() {
                        trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, action="drop", "strategy decision: no chosen upstream left (each already has this entry's Interest, or is the ingress node)");
                        return Action::Drop(DropReason::Suppressed);
                    }
                    // NDR-MAC-012: an origin Interest (arriving from a local
                    // face without a HopLimit) targeting a `FaceKind::Ndr`
                    // face gets expanding-ring HopLimit `min(2 * 2^(k-1), 32)`
                    // stamped on the NDR egress copy in `outbound.rs`.
                    let sends_to_ndr = surviving_faces.iter().any(|fid| {
                        self.face_table
                            .get(*fid)
                            .is_some_and(|f| f.kind() == ndn_transport::FaceKind::Ndr)
                    });
                    let stamped_ndr_hl = if sends_to_ndr
                        && in_face_scope == FaceScope::Local
                        && interest_hop_limit.is_none()
                    {
                        let hl = self.ndr_origin_rings.next_hop_limit(&name, now);
                        ctx.tags.insert(NdrOriginHopLimitTag(hl));
                        Some(hl)
                    } else {
                        None
                    };
                    let relayed_hl = interest_hop_limit.or(stamped_ndr_hl);
                    let sends_non_local = surviving_faces.iter().any(|fid| {
                        self.face_table
                            .get(*fid)
                            .is_some_and(|f| f.scope() == FaceScope::NonLocal)
                    });
                    // One forward DECISION -> one growth of the per-entry
                    // suppression window, however many upstreams it fans out to
                    // (NFD's decidePerPitEntry takes the entry, not a face).
                    if let Some(token) = pit_token {
                        self.pit.with_entry_mut(&token, |entry| {
                            entry.note_forward_decision();
                            if sends_non_local && let Some(hl) = relayed_hl {
                                entry.last_relayed_hop_limit = Some(
                                    entry.last_relayed_hop_limit.map_or(hl, |prev| prev.max(hl)),
                                );
                            }
                        });
                    }
                    ctx.out_faces.extend_from_slice(&surviving_faces);
                    let out = ctx.out_faces.clone();
                    return Action::Send(ctx, out);
                }
                ForwardingAction::ForwardAfter { faces, delay } => {
                    trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, out_faces=?faces, delay_ms=%delay.as_millis(), action="forward-after", "strategy decision");
                    let in_face_scope = self
                        .face_table
                        .get(ctx.face_id)
                        .map(|f| f.scope())
                        .unwrap_or(FaceScope::NonLocal);
                    let interest_hop_limit = match &ctx.packet {
                        DecodedPacket::Interest(i) => i.hop_limit(),
                        _ => None,
                    };
                    let restrict_to_local =
                        restrict_to_local(&name, in_face_scope, interest_hop_limit);
                    let faces: SmallVec<[ndn_transport::FaceId; 4]> = if restrict_to_local {
                        faces
                            .into_iter()
                            .filter(|fid| {
                                self.face_table
                                    .get(*fid)
                                    .is_some_and(|f| f.scope() == FaceScope::Local)
                            })
                            .collect()
                    } else {
                        faces
                    };
                    if faces.is_empty() {
                        return Action::Nack(ctx, NackReason::NoRoute);
                    }
                    let pit = Arc::clone(&self.pit);
                    let face_table = Arc::clone(&self.face_table);
                    let raw_bytes = ctx.raw_bytes.clone();
                    let pit_token = ctx.pit_token;
                    // It is on its way: a repeat until then joins it (decision 018).
                    if let Some(token) = pit_token {
                        pit.with_entry_mut(&token, |e| {
                            e.upstream_lost = None;
                            e.forward_scheduled = true;
                        });
                    }
                    let sent_nonce = match &ctx.packet {
                        DecodedPacket::Interest(i) => i.nonce(),
                        _ => None,
                    };
                    let arrival = ctx.arrival;
                    let in_face = ctx.face_id;
                    let runtime = Arc::clone(&self.runtime);
                    let sleep = runtime.sleep(delay);
                    self.runtime.spawn(Box::pin(async move {
                        sleep.await;
                        // Re-check the PIT on wake and always clear
                        // `forward_scheduled` so a cancelled send never leaves
                        // the entry permanently unable to accept new arrivals.
                        if let Some(token) = pit_token {
                            let proceed = pit
                                .with_entry_mut(&token, |e| {
                                    e.forward_scheduled = false;
                                    !e.forward_cancelled
                                })
                                .unwrap_or(false);
                            if !proceed {
                                return;
                            }
                        }
                        for face_id in &faces {
                            if let Some(face) = face_table.get(*face_id) {
                                // The scheduled send makes the face an upstream
                                // of the entry: its Nack is accepted.
                                if let (Some(token), Some(nonce)) = (pit_token, sent_nonce) {
                                    let answers_own = face.receives_answer_tokens();
                                    pit.with_entry_mut(&token, |e| {
                                        if answers_own {
                                            e.add_ask(face_id.0, in_face.0, nonce, arrival)
                                        } else {
                                            e.add_out_record(face_id.0, nonce, arrival)
                                        }
                                    });
                                }
                                // Sent as the strategy's `Send` would be: from
                                // the Interest's in-face, with its answer token.
                                let mut intent = crate::engine::EgressIntent::default();
                                crate::engine::issue_answer_token(
                                    &face,
                                    pit_token,
                                    sent_nonce,
                                    &mut intent,
                                );
                                let _ = crate::engine::send_with_intent(
                                    &face,
                                    raw_bytes.clone(),
                                    in_face,
                                    &intent,
                                )
                                .await;
                            }
                        }
                    }));
                    return Action::Drop(DropReason::Other);
                }
                ForwardingAction::Nack(reason) => {
                    trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, reason=?reason, action="nack", "strategy decision");
                    return Action::Nack(ctx, reason);
                }
                ForwardingAction::Suppress => {
                    trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, action="drop", "strategy decision");
                    return Action::Drop(DropReason::Suppressed);
                }
            }
        }

        trace!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, action="nack", "strategy decision");
        Action::Nack(ctx, NackReason::NoRoute)
    }
}

/// Whether an Interest that arrived on `ingress` (whose peer is `ingress_host`)
/// may leave on `out`: not to the node it came from, unless `out` is the
/// ingress face itself and that face is ad hoc.
fn keeps_out_face(
    ingress: ndn_transport::FaceId,
    ingress_host: &str,
    ingress_ad_hoc: bool,
    out: ndn_transport::FaceId,
    out_host: Option<&str>,
) -> bool {
    (ingress_ad_hoc && out == ingress) || out_host.is_none_or(|h| h != ingress_host)
}

/// Host extraction, factored out of `peer_host` so it is testable without a
/// FaceTable.
fn host_of_remote_uri(uri: &str) -> &str {
    let after_scheme = uri.split("://").nth(1).unwrap_or(uri);
    if let Some(end) = after_scheme.find(']') {
        &after_scheme[..=end]
    } else {
        after_scheme
            .rsplit_once(':')
            .map_or(after_scheme, |(h, _)| h)
    }
}

#[cfg(test)]
mod tests {
    use super::{NdrOriginRings, host_of_remote_uri, keeps_out_face};

    #[test]
    fn an_ad_hoc_ingress_face_may_send_back_but_not_to_the_same_node() {
        use ndn_transport::FaceId;
        let (radio, other) = (FaceId(1), FaceId(2));
        assert!(keeps_out_face(radio, "medium", true, radio, Some("medium")));
        assert!(!keeps_out_face(
            radio,
            "medium",
            false,
            radio,
            Some("medium")
        ));
        assert!(!keeps_out_face(
            radio,
            "medium",
            true,
            other,
            Some("medium")
        ));
        assert!(keeps_out_face(
            radio,
            "medium",
            true,
            other,
            Some("elsewhere")
        ));
    }

    #[test]
    fn ndr_origin_rings_double_from_h0_to_hmax_and_reset_on_clear() {
        let rings = NdrOriginRings::default();
        let name: ndn_packet::Name = "/mesh/sensor/temp".parse().unwrap();
        let t0 = 1_000_000_000_000u64;
        let seq: Vec<u8> = (0..6)
            .map(|i| rings.next_hop_limit(&name, t0 + i * 500_000_000))
            .collect();
        assert_eq!(seq, vec![2, 4, 8, 16, 32, 32]);
        rings.clear(&name);
        assert_eq!(rings.next_hop_limit(&name, t0 + 4_000_000_000), 2);
    }

    /// The same neighbour reached over a pre-connected face and over the
    /// on-demand face its replies create must resolve to ONE host, so the
    /// strategy can tell they are the same node.
    #[test]
    fn two_faces_to_one_peer_resolve_to_the_same_host() {
        let persistent = host_of_remote_uri("udp4://192.168.1.11:6363");
        let on_demand = host_of_remote_uri("udp4://192.168.1.11:40759");
        assert_eq!(persistent, "192.168.1.11");
        assert_eq!(
            persistent, on_demand,
            "an ephemeral source port must not make a peer look like a different node"
        );
    }

    #[test]
    fn distinct_peers_stay_distinct() {
        assert_ne!(
            host_of_remote_uri("udp4://192.168.1.11:6363"),
            host_of_remote_uri("udp4://192.168.1.12:6363"),
        );
    }

    /// IPv6 literals are bracketed; the port must be stripped without eating
    /// the address's own colons.
    #[test]
    fn ipv6_literal_keeps_its_colons() {
        assert_eq!(host_of_remote_uri("udp6://[fe80::1]:6363"), "[fe80::1]");
        assert_eq!(
            host_of_remote_uri("udp6://[fe80::1]:6363"),
            host_of_remote_uri("udp6://[fe80::1]:40759"),
        );
    }

    /// Non-network faces (unix sockets, internal) have no host:port shape;
    /// they must not collide with each other or suppress forwarding.
    #[test]
    fn non_network_uris_do_not_collapse_together() {
        assert_ne!(
            host_of_remote_uri("unix:///run/nfd/nfd.sock"),
            host_of_remote_uri("internal://management"),
        );
    }

    /// A face of `kind` to `uri`, for `peer_host`.
    struct UriFace(ndn_transport::FaceId, ndn_transport::FaceKind, &'static str);

    impl ndn_transport::Transport for UriFace {
        fn id(&self) -> ndn_transport::FaceId {
            self.0
        }
        fn kind(&self) -> ndn_transport::FaceKind {
            self.1
        }
        fn remote_uri(&self) -> Option<String> {
            Some(self.2.to_string())
        }
        async fn send_bytes(&self, _wire: bytes::Bytes) -> Result<(), ndn_transport::FaceError> {
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<bytes::Bytes, ndn_transport::FaceError> {
            std::future::pending().await
        }
    }

    /// Two UDP faces to one host are one node; two connections (TCP, QUIC, …)
    /// from one host are two peers, e.g. processes on loopback, and a relay
    /// forwards between them.
    #[test]
    fn only_datagram_faces_share_a_peer_host() {
        use ndn_transport::{FaceId, FaceKind, FaceTable};
        let table = FaceTable::new();
        let udp = |id, uri| table.insert(UriFace(FaceId(id), FaceKind::Udp, uri));
        let a = udp(1, "udp4://127.0.0.1:6363");
        let b = udp(2, "udp4://127.0.0.1:40759");
        assert_eq!(super::peer_host(&table, a), super::peer_host(&table, b));
        assert_eq!(super::peer_host(&table, a).as_deref(), Some("127.0.0.1"));
        for kind in [
            FaceKind::Tcp,
            FaceKind::Quic,
            FaceKind::WebSocket,
            FaceKind::WebTransport,
            FaceKind::WebRtc,
        ] {
            let f = table.insert(UriFace(FaceId(10), kind, "tcp4://127.0.0.1:6363"));
            assert_eq!(super::peer_host(&table, f), None, "{kind:?}");
            table.remove(f);
        }
    }

    use super::*;

    #[test]
    fn link_local_scope_check_is_accurate() {
        use std::str::FromStr;
        let link_local = ndn_packet::Name::from_str("/ndn/local/nd/hello/1").unwrap();
        let global = ndn_packet::Name::from_str("/ndn/edu/test").unwrap();
        assert!(is_link_local(&link_local), "/ndn/local/ must be link-local");
        assert!(!is_link_local(&global), "/ndn/edu/ must not be link-local");
    }

    #[test]
    fn d03_next_hop_override_absent_falls_through() {
        let tags = AnyMap::new();
        let outcome = next_hop_override(&tags, |_| false);
        assert_eq!(outcome, NextHopOverride::None);
    }

    #[test]
    fn d03_next_hop_override_forwards_when_face_exists() {
        use crate::stages::decode::NextHopFaceId;
        use ndn_transport::FaceId;
        let mut tags = AnyMap::new();
        tags.insert(NextHopFaceId(7));
        let outcome = next_hop_override(&tags, |fid| fid == FaceId(7));
        assert_eq!(outcome, NextHopOverride::Forward(FaceId(7)));
    }

    #[test]
    fn d03_next_hop_override_drops_when_face_unknown() {
        use crate::stages::decode::NextHopFaceId;
        let mut tags = AnyMap::new();
        tags.insert(NextHopFaceId(99));
        let outcome = next_hop_override(&tags, |_| false);
        assert_eq!(outcome, NextHopOverride::DropFaceGone);
    }

    #[test]
    fn d03_next_hop_override_drops_when_face_id_unknown() {
        use crate::stages::decode::NextHopFaceId;
        let mut tags = AnyMap::new();
        tags.insert(NextHopFaceId(u64::from(u32::MAX) + 1));
        let outcome = next_hop_override(&tags, |_| false);
        assert_eq!(outcome, NextHopOverride::DropFaceGone);
    }

    /// PIT out-record duplicate-detection primitive (used by the
    /// StrategyStage Forward branch's loop-avoidance filter).
    #[test]
    fn d06_pit_out_record_detects_duplicate_face_nonce() {
        use ndn_packet::Name;
        use ndn_store::{Pit, PitEntry, PitToken};
        use std::str::FromStr;
        use std::sync::Arc;

        let pit = Pit::new();
        let name = Arc::new(Name::from_str("/d06/test").unwrap());
        let token = PitToken(0xDEADBEEF);
        pit.insert(token, PitEntry::new(name, 0, 1000));

        let already_first = pit
            .with_entry_mut(&token, |entry| {
                let dup = entry
                    .out_records
                    .iter()
                    .any(|or| or.face_id == 5 && or.last_nonce == 0xCAFEBABE);
                if !dup {
                    entry.add_out_record(5, 0xCAFEBABE, 0);
                }
                dup
            })
            .unwrap();
        assert!(
            !already_first,
            "first send should not be flagged as duplicate"
        );

        let already_second = pit
            .with_entry_mut(&token, |entry| {
                let dup = entry
                    .out_records
                    .iter()
                    .any(|or| or.face_id == 5 && or.last_nonce == 0xCAFEBABE);
                if !dup {
                    entry.add_out_record(5, 0xCAFEBABE, 1);
                }
                dup
            })
            .unwrap();
        assert!(already_second, "duplicate (face, nonce) must be flagged");

        let different_nonce = pit
            .with_entry_mut(&token, |entry| {
                let dup = entry
                    .out_records
                    .iter()
                    .any(|or| or.face_id == 5 && or.last_nonce == 0x11112222);
                if !dup {
                    entry.add_out_record(5, 0x11112222, 2);
                }
                dup
            })
            .unwrap();
        assert!(!different_nonce, "regenerated nonce must be admitted");

        let other_face = pit
            .with_entry_mut(&token, |entry| {
                let dup = entry
                    .out_records
                    .iter()
                    .any(|or| or.face_id == 9 && or.last_nonce == 0xCAFEBABE);
                if !dup {
                    entry.add_out_record(9, 0xCAFEBABE, 3);
                }
                dup
            })
            .unwrap();
        assert!(!other_face, "same nonce on a fresh face is allowed");
    }
}

/// Two Interests for one PIT entry whose strategy passes run in an order the
/// parallel pipeline allows: both pass the PIT check (the second arrives from
/// a new downstream before anything went upstream), then the passes run one
/// after the other in the order under test, through the real stages.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod concurrent_pass_tests {
    use super::*;
    use crate::stages::pit::{PitCheckStage, PitMatchStage};
    use ndn_packet::encode::{InterestBuilder, encode_data_unsigned};
    use ndn_packet::{Data, Interest};
    use ndn_strategy::BestRouteStrategy;
    use ndn_transport::{FaceId, FaceKind};

    const A: FaceId = FaceId(1);
    const B: FaceId = FaceId(2);
    const UPSTREAM: FaceId = FaceId(3);

    struct Rig {
        name: Name,
        check: PitCheckStage,
        strategy: StrategyStage,
        matcher: PitMatchStage,
        /// Arrival of the first Interest, read from the runtime clock that
        /// stamps arrivals in the engine; the second arrives 0.1 ms later.
        t0: u64,
        t1: u64,
    }

    /// Best-route, with `route` the only nexthop for `name`.
    fn rig(name: &str, route: FaceId) -> Rig {
        rig_with_faces(name, route, &[])
    }

    /// As [`rig`], with in-process faces of `kinds` in the face table (an
    /// in-process kind receives answer tokens; a network kind stands in for a
    /// network peer).
    fn rig_with_faces(name: &str, route: FaceId, kinds: &[(FaceId, FaceKind)]) -> Rig {
        let name: Name = name.parse().unwrap();
        let pit = Arc::new(Pit::new());
        let face_table = Arc::new(ndn_transport::FaceTable::new());
        for &(id, kind) in kinds {
            face_table.insert(ndn_face_local::InProcFace::new_kind(id, 4, kind).0);
        }
        let fib = Arc::new(Fib::new());
        fib.add_nexthop(&name, route, 0);
        let runtime = ndn_runtime::default_runtime();
        let t0 = runtime.unix_nanos();
        Rig {
            check: PitCheckStage {
                pit: Arc::clone(&pit),
                face_table: Arc::clone(&face_table),
                dead_nonce_list: None,
                validator: None,
                replay_guard: None,
            },
            strategy: StrategyStage {
                strategy_table: Arc::new(StrategyTable::new()),
                default_strategy: Arc::new(BestRouteStrategy::new()),
                fib,
                measurements: Arc::new(MeasurementsTable::new()),
                signals: Arc::new(SignalsTable::new()),
                pit: Arc::clone(&pit),
                face_table,
                enrichers: Vec::new(),
                runtime,
                network_region: Arc::new(NetworkRegionTable::new(Vec::new())),
                ndr_origin_rings: NdrOriginRings::default(),
            },
            matcher: PitMatchStage {
                pit,
                dead_nonce_list: None,
            },
            name,
            t0,
            t1: t0 + 100_000,
        }
    }

    impl Rig {
        /// An Interest for the name from `face`, arrived at `arrival`, past
        /// the PIT check and on its way to the strategy.
        async fn arrive(&self, face: FaceId, arrival: u64) -> PacketContext {
            match self.check_arrival(face, arrival).await {
                Action::Continue(ctx) => ctx,
                other => panic!("PIT check: {}", verdict(&other)),
            }
        }

        /// The PIT check's verdict on an Interest for the name from `face`.
        async fn check_arrival(&self, face: FaceId, arrival: u64) -> Action {
            let wire = InterestBuilder::new(self.name.clone()).build();
            let interest = Interest::decode(wire.clone()).unwrap();
            let mut ctx = PacketContext::new(wire, face, arrival);
            ctx.name = Some(Arc::clone(&interest.name));
            ctx.packet = DecodedPacket::Interest(Box::new(interest));
            self.check.process(ctx).await
        }

        /// The downstreams the upstream's Data reaches.
        fn data_reaches(&self) -> Vec<FaceId> {
            let wire = encode_data_unsigned(&self.name, b"x");
            let mut ctx = PacketContext::new(wire.clone(), UPSTREAM, self.t1 + 1_000_000);
            ctx.packet = DecodedPacket::Data(Box::new(Data::decode(wire).unwrap()));
            match self.matcher.process(ctx) {
                Action::Continue(ctx) => {
                    let mut faces = ctx.out_faces.to_vec();
                    faces.sort_by_key(|f| f.0);
                    faces
                }
                _ => Vec::new(),
            }
        }
    }

    fn verdict(action: &Action) -> String {
        match action {
            Action::Send(_, faces) => format!("Send{faces:?}"),
            Action::Nack(_, reason) => format!("Nack({reason:?})"),
            Action::Drop(reason) => format!("Drop({reason:?})"),
            Action::Continue(_) => "Continue".into(),
            _ => "other".into(),
        }
    }

    /// The interleaving traced on the engine: B's pass runs after A's sent
    /// A's Interest upstream. B is suppressed and waits on the entry, so the
    /// upstream's one Data reaches both. It used to be Nacked NoRoute, with
    /// its in-record released: the strategy's "suppressed" read as "no route".
    #[tokio::test]
    async fn a_pass_finding_the_interest_already_sent_upstream_waits_for_its_data() {
        let rig = rig("/race/second-pass-later", UPSTREAM);
        let a = rig.arrive(A, rig.t0).await;
        let b = rig.arrive(B, rig.t1).await;

        let a = rig.strategy.process(a).await;
        assert_eq!(verdict(&a), format!("Send{:?}", [UPSTREAM]));
        let b = rig.strategy.process(b).await;
        assert_eq!(verdict(&b), "Drop(Suppressed)", "B waits on the entry");
        assert_eq!(rig.data_reaches(), [A, B]);
    }

    /// The passes the other way round: B's pass forwards first. A's pass
    /// judges the entry as at A's arrival, before B's Interest went upstream,
    /// so it picks the same upstream, which already has the entry's Interest:
    /// nothing is sent again, and A waits for that Data with B.
    #[tokio::test]
    async fn an_earlier_interest_whose_pass_runs_second_does_not_ask_the_upstream_again() {
        let rig = rig("/race/first-pass-later", UPSTREAM);
        let a = rig.arrive(A, rig.t0).await;
        let b = rig.arrive(B, rig.t1).await;

        let b = rig.strategy.process(b).await;
        assert_eq!(verdict(&b), format!("Send{:?}", [UPSTREAM]));
        let a = rig.strategy.process(a).await;
        assert_eq!(verdict(&a), "Drop(Suppressed)", "A waits on the entry");
        assert_eq!(rig.data_reaches(), [A, B]);
    }

    /// B's Interest has no route but back to B; A's, arrived just after,
    /// goes to B and its pass ran first. Judged as at B's arrival, when
    /// nothing was sent, B's Interest has no route and is Nacked, as NFD's
    /// arrival order gives. Suppressed instead, it would wait on its own
    /// face, while B aggregates A's Interest onto B's own entry: both would
    /// wait out their lifetimes.
    #[tokio::test]
    async fn an_interest_routed_only_back_is_nacked_though_a_later_one_went_there() {
        let rig = rig("/race/route-back", B);
        let b = rig.arrive(B, rig.t0).await;
        let a = rig.arrive(A, rig.t1).await;

        let a = rig.strategy.process(a).await;
        assert_eq!(verdict(&a), format!("Send{:?}", [B]));
        let b = rig.strategy.process(b).await;
        assert_eq!(verdict(&b), "Nack(NoRoute)");
    }

    /// Two local askers of one name at a producer that answers its own
    /// Interests, both past the PIT check before either pass: each is asked
    /// of the producer with its own Interest (its own answer token), in
    /// either pass order. Suppressed, one asker would wait out its lifetime:
    /// the producer's private answer is the other's.
    #[tokio::test]
    async fn concurrent_local_askers_of_an_answering_producer_are_each_sent() {
        let kinds = [
            (A, FaceKind::App),
            (B, FaceKind::App),
            (UPSTREAM, FaceKind::App),
        ];
        for b_first in [false, true] {
            let rig = rig_with_faces("/race/answerer", UPSTREAM, &kinds);
            let a = rig.arrive(A, rig.t0).await;
            let b = rig.arrive(B, rig.t1).await;
            let (first, second) = if b_first { (b, a) } else { (a, b) };
            let first = rig.strategy.process(first).await;
            let second = rig.strategy.process(second).await;
            assert_eq!(
                verdict(&first),
                format!("Send{:?}", [UPSTREAM]),
                "b_first={b_first}"
            );
            assert_eq!(
                verdict(&second),
                format!("Send{:?}", [UPSTREAM]),
                "the second asker was suppressed (b_first={b_first})"
            );
        }
    }

    /// Non-local askers of an in-process producer aggregate as in NFD: the
    /// producer is asked once.
    #[tokio::test]
    async fn non_local_askers_of_an_answering_producer_aggregate() {
        let rig = rig_with_faces(
            "/net/x/1",
            UPSTREAM,
            &[
                (A, FaceKind::Udp),
                (B, FaceKind::Udp),
                (UPSTREAM, FaceKind::App),
            ],
        );
        let a = rig.arrive(A, rig.t0).await;
        let a = rig.strategy.process(a).await;
        assert_eq!(verdict(&a), format!("Send{:?}", [UPSTREAM]));
        // Aggregated at the PIT check, or suppressed by the strategy.
        let b = match rig.check_arrival(B, rig.t1).await {
            Action::Continue(b) => rig.strategy.process(b).await,
            other => other,
        };
        assert_eq!(
            verdict(&b),
            "Drop(Suppressed)",
            "a non-local asker was sent to the producer again"
        );
        assert_eq!(rig.data_reaches(), [A, B]);
    }
}
