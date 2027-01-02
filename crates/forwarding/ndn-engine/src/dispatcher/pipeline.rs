use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, trace};

use crate::observability::targets as t;
use crate::pipeline::{
    Action, DecodedPacket, DropReason, ForwardingAction, NackReason, PacketContext,
};
use crate::stages::pit::AsksPastTag;
use ndn_discovery_core::InboundMeta;
use ndn_packet::Name;
use ndn_store::PitToken;
use ndn_transport::{FaceId, FaceScope, FaceTrust};

use super::inbox::Work;
use super::{InboundPacket, Inbox, PacketDispatcher};

/// How final a Nack reason is, least first: what is told when every upstream of an Interest has
/// Nacked is the one that says "ask again" before the ones that say "nothing here" (NFD orders
/// `Congestion` < `Duplicate` < `NoRoute`; `NotYet` is "ask again with more" and goes between).
fn nack_severity(reason: &ndn_packet::NackReason) -> u8 {
    match reason {
        ndn_packet::NackReason::Congestion => 0,
        ndn_packet::NackReason::NotYet => 1,
        ndn_packet::NackReason::Duplicate => 2,
        ndn_packet::NackReason::NoRoute => 3,
        ndn_packet::NackReason::Refused(_) | ndn_packet::NackReason::Other(_) => 4,
    }
}

/// One downstream Interest a Nack failover may resend for: an in-record of
/// the entry, as rebuilt for the next upstream.
struct FailoverAsk {
    face: FaceId,
    selector: ndn_packet::Selector,
    parameters: Option<bytes::Bytes>,
    forwarding: ndn_packet::interest::ForwardingFields,
    left_ns: u64,
    nonce: u32,
}

impl PacketDispatcher {
    /// Forward what waits in `inbox`, until `cancel`. Several of these may share one.
    pub(super) async fn run_pipeline(&self, inbox: &Inbox, cancel: CancellationToken) {
        // One of several takes one: packets it held would wait while another has nothing to do.
        let most = if self.pipeline_threads > 1 { 1 } else { 64 };
        let mut batch = Vec::with_capacity(most);
        loop {
            let more = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                more = inbox.take(&mut batch, most) => match more {
                    Some(more) => more,
                    None => break,
                },
            };
            for work in batch.drain(..) {
                self.process_or_lose(work).await;
            }
            if more {
                // The faces' senders have their turn while packets wait here, or a burst would fill
                // a face's queue before its sender ran once.
                tokio::task::yield_now().await;
            }
        }
        inbox.close();
    }

    /// Do `work`. If that panics its packet is lost, and the worker goes on.
    async fn process_or_lose(&self, work: Work) {
        let face_id = match &work {
            Work::Packet(packet) => packet.face_id,
            Work::AskAgain { lost, .. } => *lost,
        };
        let name = OnceLock::new();
        let mut work = pin!(async {
            match work {
                Work::Packet(packet) => self.process_packet(packet, &name).await,
                Work::AskAgain { entry, lost } => self.ask_again(entry, lost).await,
            }
        });
        let panicked =
            poll_fn(
                |cx| match catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(cx))) {
                    Ok(done) => done.map(|()| false),
                    Err(_) => Poll::Ready(true),
                },
            )
            .await;
        if panicked {
            let name = name.get().map(tracing::field::display);
            error!(target: t::FWD_PIPELINE, face=%face_id, name, "a packet made the forwarder panic and is lost; forwarding goes on");
        }
    }

    /// `name` is told as soon as it is known.
    async fn process_packet(&self, mut pkt: InboundPacket, name: &OnceLock<Arc<Name>>) {
        let face_id = pkt.face_id;
        pkt.raw = match self
            .decode
            .try_collect_fragment(face_id, pkt.meta.endpoint_id(), pkt.raw)
        {
            Ok(None) => {
                trace!(target: t::FACE_LP, face=%face_id, "fragment collected, awaiting reassembly");
                return;
            }
            Ok(Some(whole)) => whole,
            Err(raw) => raw,
        };
        let span = tracing::info_span!(
            target: t::FWD_PIPELINE,
            "interest",
            in_face = %face_id,
            name = tracing::field::Empty,
            nonce = tracing::field::Empty,
        );
        self.process_packet_inner(pkt, name).instrument(span).await
    }

    async fn process_packet_inner(&self, pkt: InboundPacket, name: &OnceLock<Arc<Name>>) {
        trace!(target: t::FWD_PIPELINE, face=%pkt.face_id, len=pkt.raw.len(), "pipeline: packet arrived");
        let meta = pkt.meta;
        let face_id = pkt.face_id;
        // G9: keep the raw wire only when a hop responder is configured, so a hop-limited
        // *trace probe* can be answered with this node's identity instead of dropped.
        let trace_raw = self.traceroute_responder.as_ref().map(|_| pkt.raw.clone());
        let ctx = match self.decode.decode_resolved(
            pkt.raw,
            pkt.face_id,
            pkt.arrival,
            meta.endpoint_id(),
        ) {
            Action::Continue(ctx) => ctx,
            Action::Drop(DropReason::FragmentCollect) => {
                trace!(target: t::FACE_LP, face=%pkt.face_id, "fragment collected, awaiting reassembly");
                return;
            }
            Action::Drop(DropReason::HopLimitExceeded) => {
                if let (Some(resp), Some(raw)) = (&self.traceroute_responder, trace_raw)
                    && let Ok(interest) = ndn_packet::Interest::decode(raw)
                    && crate::traceroute::is_trace_probe(&interest.name)
                {
                    // Reply with our identity out the in-face; the upstream hop's PIT
                    // carries it back to the prober. (Distance-only probes are unmarked
                    // and still drop below.)
                    let reply = crate::traceroute::identity_reply(&interest.name, &resp.node_name);
                    self.enqueue_send(face_id, reply, crate::engine::EgressIntent::default());
                    return;
                }
                debug!(target: t::FWD_PIPELINE, face=%pkt.face_id, "drop at decode (hop limit exceeded)");
                return;
            }
            Action::Drop(r) => {
                debug!(target: t::FWD_PIPELINE, face=%pkt.face_id, reason=?r, "drop at decode");
                return;
            }
            other => {
                self.dispatch_action(other).await;
                return;
            }
        };

        if let Some(known) = &ctx.name {
            let _ = name.set(Arc::clone(known));
        }
        self.forward_decoded(ctx, meta).await;
    }

    /// Forward an already-decoded packet: discovery hook, ingress counters,
    /// inbound rate limit, then the Interest/Data/Nack pipeline. See
    /// `docs/wiki/src/inside/architecture/forwarding-pipeline.md`.
    async fn forward_decoded(&self, mut ctx: PacketContext, meta: InboundMeta) {
        if let Some(ref name) = ctx.name {
            tracing::Span::current().record("name", name.to_string());
        }
        if let DecodedPacket::Interest(ref i) = ctx.packet
            && let Some(nonce) = i.nonce()
        {
            tracing::Span::current().record("nonce", nonce);
        }

        if self
            .discovery
            .on_inbound(&ctx.raw_bytes, ctx.face_id, &meta, &*self.discovery_ctx)
        {
            return;
        }

        let is_interest = matches!(ctx.packet, DecodedPacket::Interest(_));
        let is_data = matches!(ctx.packet, DecodedPacket::Data(_));
        if is_interest || is_data {
            if let Some(state) = self.face_states.get(&ctx.face_id) {
                if is_interest {
                    state.counters.in_interests.fetch_add(1, Ordering::Relaxed);
                    if let Some(own) = state.asks_past() {
                        ctx.tags.insert(AsksPastTag(own));
                    }
                } else {
                    state.counters.in_data.fetch_add(1, Ordering::Relaxed);
                }
                state
                    .counters
                    .in_bytes
                    .fetch_add(ctx.raw_bytes.len() as u64, Ordering::Relaxed);
            }
            let ctx = match self.check_rate_limit_inbound(ctx) {
                Ok(c) => c,
                Err(action) => {
                    self.dispatch_action(*action).await;
                    return;
                }
            };
            if is_interest {
                trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=?ctx.name, "pipeline: Interest → interest_pipeline");
                self.interest_pipeline(ctx).await;
            } else {
                trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=?ctx.name, "pipeline: Data → data_pipeline");
                self.data_pipeline(ctx).await;
            }
        } else {
            match &ctx.packet {
                DecodedPacket::Nack(_) => {
                    trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, name=?ctx.name, "pipeline: Nack → nack_pipeline");
                    self.nack_pipeline(ctx).await;
                }
                DecodedPacket::Raw => {}
                _ => unreachable!("Interest/Data handled in the is_interest||is_data branch"),
            }
        }
    }

    async fn interest_pipeline(&self, ctx: PacketContext) {
        // G3 PathControl fast path (opt-in): a control Interest that mutates per-hop
        // FIB/session state in transit and walks onward — not normal forwarding, so
        // it bypasses CS/PIT/strategy entirely. `None` ⇒ one untaken branch.
        if let Some(handler) = &self.path_control
            && let DecodedPacket::Interest(i) = &ctx.packet
            && let Some(pc) = ndn_pathcontrol::PathControl::parse(&i.name)
        {
            if let Some(faces) = handler.decide(&pc, i, ctx.face_id).await {
                for face in faces {
                    self.enqueue_send(
                        face,
                        ctx.raw_bytes.clone(),
                        crate::engine::EgressIntent::default(),
                    );
                }
            }
            return;
        }

        // Data-plane name-activity signal (opt-in): notify soft-state that must follow
        // real traffic — e.g. ndn-pipes' relay PUI inactivity monitor, which renews a
        // pipe while its namespace is still being fetched. `None` ⇒ one untaken branch.
        // After the PathControl bypass (control Interests aren't data-plane use) and
        // before CS/PIT (a cache hit still counts as demand).
        if let Some(obs) = &self.name_activity
            && let DecodedPacket::Interest(i) = &ctx.packet
        {
            obs.on_activity(&i.name);
        }

        let ctx = match self.pit_check.process(ctx).await {
            Action::Continue(ctx) => ctx,
            Action::Drop(r) => {
                debug!(target: t::FWD_PIT, reason=?r, "drop at pit check");
                return;
            }
            other => {
                self.dispatch_action(other).await;
                return;
            }
        };

        // Content Store AFTER PIT aggregation, matching NFD: an Interest that
        // aggregates onto an in-flight fetch never reaches the cache
        // (`onIncomingInterest` consults the CS only when the PIT entry is new,
        // `!pitEntry->hasInRecords()`). `PitCheckStage` has already returned
        // Drop(Suppressed) for those, so everything arriving here is a new
        // entry or a deliberate re-forward.
        //
        // Measured reason for the order: this fleet carries ~1736 Interests/s
        // for ~164 distinct names/s (~10.6x repeat amplification from multicast
        // fan-out, mesh re-flooding and retransmission). Looking up first made
        // ndn-fwd perform 55217 CS lookups against NFD's 14670 for the same
        // workload -- and `LruCs::lookup` takes a global mutex, so 75% of those
        // were pure serialisation on a cache that could not have helped.
        let looked_up = match ctx.tags.get::<AsksPastTag>() {
            Some(_) => Action::Continue(ctx),
            None => self.cs_lookup.process(ctx).await,
        };
        let ctx = match looked_up {
            Action::Continue(ctx) => ctx,
            Action::Satisfy(mut ctx) if self.consumer_validates(ctx.face_id) => {
                trace!(target: t::FWD_CS, face=%ctx.face_id, "cs hit not served: the consumer judges Data itself");
                ctx.cs_hit = false;
                ctx.out_faces.clear();
                ctx
            }
            Action::Satisfy(ctx) => {
                if !crate::stages::cs::take_hit_in_record(&self.strategy.pit, &ctx) {
                    trace!(target: t::FWD_CS, face=%ctx.face_id, "cs hit for an Interest the PIT match already answered; not answered again");
                    return;
                }
                self.satisfy(ctx).await;
                return;
            }
            Action::Drop(r) => {
                debug!(target: t::FWD_CS, reason=?r, "drop at cs lookup");
                return;
            }
            other => {
                self.dispatch_action(other).await;
                return;
            }
        };

        // Reflexive forwarding: an Interest carrying a REFLEXIVE_NAME installs a
        // temporary reverse route `name -> incoming face` (W-RF-1: only ever the
        // incoming face), bounded by the Interest lifetime (W-RF-3). A later
        // reverse Interest under that name routes back along this face.
        if let DecodedPacket::Interest(i) = &ctx.packet
            && let Some(rname) = i.reflexive_name()
        {
            let lifetime = i.lifetime().unwrap_or(Duration::from_millis(4000));
            let rname: &ndn_packet::Name = rname.as_ref();
            // W-RF-8: only the reserved form `/rfx/<nonce>` is a reflexive
            // name (never `/localhost`, `/localhop` or a routable prefix). The
            // FIB holds nothing at or under `/rfx`, so a reverse route shadows
            // no FIB entry at any depth, whichever came first.
            let reserved = crate::reflexive::is_reflexive_form(rname);
            // A restricted face installs a reverse route only where its rights
            // let it register. The check and the install run under the RIB's
            // rights gate, so a prune of routes beyond rights never falls
            // between them. An absent face (gone since this Interest was read)
            // installs nothing.
            let face = self.face_table.get(ctx.face_id);
            let install = || {
                self.reflexive
                    .install(rname, ctx.face_id, lifetime, ctx.arrival)
            };
            let installed = match face.as_ref().map(|f| f.rights()) {
                _ if !reserved => None,
                None => None,
                Some(None) => Some(install()),
                Some(Some(rights)) => self
                    .rib
                    .under_rights_gate(|| rights.may_register(rname).then(install)),
            };
            match installed {
                None => debug!(
                    target: t::FWD_PIPELINE,
                    face = %ctx.face_id,
                    "reflexive route refused (not the reserved /rfx form, the face is gone, or beyond its rights)"
                ),
                Some(false) => debug!(
                    target: t::FWD_PIPELINE,
                    face = %ctx.face_id,
                    "reflexive route refused (per-face cap or face collision)"
                ),
                Some(true) => {}
            }
        }

        // Reverse routing: an Interest whose name matches a live reflexive route
        // is a producer's reverse Interest — forward it *only* along that reverse
        // route (the exact inverse of the path the original Interest came in on),
        // never via FIB (W-RF-5). Reflexive names are unpredictable and never
        // appear in the FIB, so a normal Interest cannot match one.
        let reverse_face = if self.reflexive.is_empty() {
            None
        } else {
            ctx.name
                .as_deref()
                .and_then(|n| self.reflexive.lookup(n, ctx.arrival))
        };
        if let Some(rev_face) = reverse_face {
            trace!(target: t::FWD_PIPELINE, face=%ctx.face_id, rev_face=%rev_face, "reflexive: reverse routing");
            self.strategy.record_out_records(&ctx, &[rev_face]);
            self.dispatch_action(Action::Send(ctx, smallvec::smallvec![rev_face]))
                .await;
            return;
        }

        let action = self.strategy.process(ctx).await;
        if let Action::Nack(ctx, _) = &action {
            self.release_nacked_interest(ctx);
        }
        self.dispatch_action(action).await;
    }

    /// The strategy Nacked this Interest instead of forwarding it: its
    /// downstream no longer waits on the entry. Drop that in-record, and the
    /// entry itself once no downstream waits on it (NFD
    /// `rejectPendingInterest`); left in place, it would aggregate every later
    /// Interest for the name from other faces until it expires, and nothing
    /// would ever satisfy them. An in-record of another face stays: that
    /// Interest has its own strategy pass (the PIT check sends a new
    /// downstream's Interest to the strategy while nothing went upstream),
    /// which forwards it or Nacks and releases it in turn.
    fn release_nacked_interest(&self, ctx: &PacketContext) {
        let Some(token) = ctx.pit_token else { return };
        self.strategy.pit.release_in_record(&token, ctx.face_id.0);
    }

    async fn nack_pipeline(&self, ctx: PacketContext) {
        let nack = match &ctx.packet {
            DecodedPacket::Nack(n) => n,
            _ => return,
        };

        if !self.nacks_allowed_on_face(ctx.face_id) {
            debug!(target: t::FWD_PIT, face=?ctx.face_id, "nack on multi-access/ad-hoc face, dropping");
            return;
        }

        let name = match &ctx.name {
            Some(n) => n.clone(),
            None => return,
        };

        // PIT key is the bare Interest name; selectors live on each in-record. Of an Interest
        // asked past a face of this node, which has an entry of its own, it is the one that
        // went to this upstream with this nonce.
        let nack_nonce = nack.interest.nonce();
        let past = self.strategy.pit.past(ctx.arrival).into_iter().find(|own| {
            let disc = ndn_store::PitKeyDiscriminator::Past(*own);
            let asked = self.strategy.pit.with_named_entry(&name, disc, |e| {
                e.out_records.iter().any(|o| {
                    o.face_id == ctx.face_id.0
                        && (Some(o.last_nonce) == nack_nonce
                            || o.asks.iter().any(|(_, n)| Some(*n) == nack_nonce))
                })
            });
            asked == Some(true)
        });
        let token = match past {
            Some(own) => PitToken::from_name_hash_keyed(
                ndn_store::NameHashes::full_name_hash(&name),
                None,
                ndn_store::PitKeyDiscriminator::Past(own),
            ),
            None => PitToken::from_interest(&nack.interest.name),
        };
        let past = past.map(FaceId);

        // Only a program face (a forwarder on this host reached over its Unix socket, an
        // in-process peer) may say it refused the Data; from anyone else, a loopback TCP face
        // included, a refusal is an unverified claim, passed on as NoRoute.
        let upstream_reason = match nack.reason {
            Some(r) if r.refusal().is_none() || self.is_program_face(ctx.face_id) => r,
            _ => ndn_packet::NackReason::NoRoute,
        };

        let nonce = if self
            .face_table
            .get(ctx.face_id)
            .is_some_and(|f| f.receives_answer_tokens())
        {
            // A face that answers its own Interests is asked once per downstream, each with
            // that downstream's nonce (answers-to-asker.md), so its Nack answers that one ask:
            // it is accepted only with the nonce of a pending in-record asked of this face.
            // While another ask to the face is pending, only that in-record is released and
            // told, unless another upstream that has not Nacked still serves it, and the other
            // askers wait on; the Nack to the last pending ask is the face's answer to the
            // entry, handled as any upstream's below.
            let taken = nack_nonce.and_then(|nonce| {
                self.strategy
                    .pit
                    .take_nacked_ask(&token, ctx.face_id.0, nonce, upstream_reason)
                    .map(|taken| (nonce, taken))
            });
            match taken {
                Some((_, ndn_store::NackedAsk::Taken(entry_name, record))) => {
                    self.nack_in_record(&entry_name, &record, upstream_reason)
                        .await;
                    return;
                }
                Some((_, ndn_store::NackedAsk::Held)) => {
                    debug!(target: t::FWD_PIT, face=%ctx.face_id, name=%name,
                           "nack held: another upstream still serves this ask");
                    return;
                }
                Some((nonce, ndn_store::NackedAsk::Last)) => nonce,
                None => {
                    debug!(target: t::FWD_PIT, face=%ctx.face_id, name=%name,
                           "nack dropped: it names no pending Interest asked of this face");
                    return;
                }
            }
        } else {
            // A Nack speaks for an upstream: it is accepted only from a face the
            // Interest was forwarded to (an out-record of this entry) and only
            // with the nonce that out-record last sent (NFD `onIncomingNack`).
            // Any other face naming a pending Interest would otherwise end a
            // fetch with a reason of its own choosing, or steer the failover.
            // The upstream has answered: its out-record says so, for the
            // strategy that waits on the others and for the fallback below.
            let origin = self.strategy.pit.with_entry_mut(&token, |e| {
                match e
                    .out_records
                    .iter_mut()
                    .find(|r| r.face_id == ctx.face_id.0)
                {
                    None => Err("no out-record"),
                    Some(r) if Some(r.last_nonce) != nack_nonce => Err("nonce differs"),
                    Some(r) => {
                        r.nacked = Some(upstream_reason);
                        Ok(r.last_nonce)
                    }
                }
            });
            match origin {
                None => {
                    debug!(target: t::FWD_PIT, face=%ctx.face_id, name=%name, "nack for unknown PIT entry, dropping");
                    return;
                }
                Some(Err(why)) => {
                    debug!(target: t::FWD_PIT, face=%ctx.face_id, name=%name, reason=why,
                           "nack dropped: only a face this Interest was forwarded to, echoing the nonce it was sent, may Nack it");
                    return;
                }
                Some(Ok(nonce)) => nonce,
            }
        };

        let fib_lookup = self.strategy.fib.lpm_past(&name, past);
        let matched_root = fib_lookup.as_ref().is_some_and(|(depth, _)| *depth == 0);
        let fib_entry_arc = fib_lookup.map(|(_, e)| e);
        let fib_entry_ref = fib_entry_arc.as_deref();
        let strategy_fib: Option<ndn_strategy::FibEntry> =
            fib_entry_ref.map(|e| ndn_strategy::FibEntry {
                fanout: e.fanout,
                nexthops: e
                    .nexthops
                    .iter()
                    .filter(|nh| Some(nh.face_id) != past)
                    .map(|nh| ndn_strategy::FibNexthop {
                        face_id: nh.face_id,
                        cost: nh.cost,
                    })
                    .collect(),
            });

        // An Interest for one face, by its asker's word or a reverse route, asks no other when that
        // one refuses: what another says is no answer to it. While somebody else waits on the
        // entry, theirs goes on.
        let for_one = self.strategy.pit.with_entry(&token, |e| e.is_pinned());
        let strategy_fib = strategy_fib.filter(|_| for_one != Some(true));

        // See StrategyStage::process — skip the per-packet AnyMap when no
        // enricher is registered (known signals come from `signals`).
        let built_extensions;
        let extensions: &ndn_transport::AnyMap = if self.strategy.enrichers.is_empty() {
            static EMPTY: std::sync::LazyLock<ndn_transport::AnyMap> =
                std::sync::LazyLock::new(ndn_transport::AnyMap::new);
            &EMPTY
        } else {
            let mut e = ndn_transport::AnyMap::new();
            for enricher in &self.strategy.enrichers {
                enricher.enrich(strategy_fib.as_ref(), &mut e);
            }
            built_extensions = e;
            &built_extensions
        };

        // Faces this PIT entry must not fail over to: the upstreams already tried, so two
        // mutually-nacking nexthops don't ping-pong (D.09), and the downstreams the Interest
        // came in over (split horizon: a route back through one is no upstream, and the
        // Interest sent there would be dropped as a loop by the router that sent it).
        // Also snapshot the primary waiting in-record's hint/scope/hop-limit before
        // stripping `routes` on failover rebuild so egress guards match StrategyStage.
        let (tried_faces, primary_hinted, primary_face, primary_hop_limit) = self
            .strategy
            .pit
            .with_entry(&token, |e| {
                let tried: smallvec::SmallVec<[FaceId; 4]> = e
                    .out_records
                    .iter()
                    .map(|r| FaceId(r.face_id))
                    .chain(e.in_records.iter().map(|r| FaceId(r.face_id)))
                    .collect();
                let waiting = || e.in_records.iter().filter(|r| !r.pinned);
                let primary_rec = waiting()
                    .find(|r| r.nonce == nonce)
                    .or_else(|| waiting().last());
                match primary_rec {
                    Some(r) => (
                        tried,
                        r.forwarding.routes.is_some(),
                        Some(FaceId(r.face_id)),
                        r.forwarding.hop_limit,
                    ),
                    None => (tried, false, None, None),
                }
            })
            .unwrap_or_else(|| (smallvec::SmallVec::new(), false, None, None));
        let primary_scope = primary_face
            .and_then(|fid| self.strategy.face_table.get(fid))
            .map(|f| f.scope())
            .unwrap_or(FaceScope::NonLocal);

        // Same retransmission-suppression read as StrategyStage (NFD
        // RetxSuppressionExponential); this is the Nack-failover path, which
        // must honour the same gate or a Nack storm re-forwards unthrottled.
        let now_ns = self.strategy.runtime.unix_nanos();
        let (suppressed_faces, entry_retx_suppressed) = self
            .strategy
            .pit
            .with_entry(&token, |e| {
                (
                    e.suppressed_upstreams(now_ns)
                        .into_iter()
                        .map(FaceId)
                        .collect::<smallvec::SmallVec<[FaceId; 4]>>(),
                    e.entry_retx_suppressed(now_ns),
                )
            })
            .unwrap_or_default();

        let in_face_link_type = self
            .strategy
            .face_table
            .get(ctx.face_id)
            .map_or(ndn_transport::LinkType::PointToPoint, |f| f.link_type());
        let sctx = ndn_strategy::StrategyContext {
            name: &name,
            in_face: ctx.face_id,
            in_face_link_type,
            fib_entry: strategy_fib.as_ref(),
            matched_root,
            hinted: primary_hinted,
            ndr_face: self.strategy.face_table.ndr_face(),
            pit_token: Some(token),
            tried_faces: &tried_faces,
            suppressed_faces: &suppressed_faces,
            entry_retx_suppressed,
            measurements: &self.strategy.measurements,
            signals: self.strategy.signals.as_ref(),
            extensions,
            runtime: &self.strategy.runtime,
        };

        let nack_reason = match nack.reason.unwrap_or(ndn_packet::NackReason::NoRoute) {
            ndn_packet::NackReason::NoRoute => NackReason::NoRoute,
            ndn_packet::NackReason::Duplicate => NackReason::Duplicate,
            ndn_packet::NackReason::Congestion => NackReason::Congestion,
            ndn_packet::NackReason::NotYet => NackReason::NotYet,
            // A local upstream forwarder refused the Data (only a local face
            // carries a refusal): to the strategy, that upstream has nothing
            // usable — another may.
            ndn_packet::NackReason::Refused(_) | ndn_packet::NackReason::Other(_) => {
                NackReason::NoRoute
            }
        };

        let strategy = self
            .strategy
            .strategy_table
            .lpm(&name)
            .unwrap_or_else(|| Arc::clone(&self.strategy.default_strategy));
        let action = strategy.on_nack_erased(&sctx, nack_reason);
        match action {
            ForwardingAction::Forward(faces) => {
                let faces: smallvec::SmallVec<[FaceId; 4]> =
                    if crate::stages::strategy::restrict_to_local(
                        &name,
                        primary_scope,
                        primary_hop_limit,
                    ) {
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
                    self.nack_downstreams(&token).await;
                    return;
                }
                // The failover Interest is the forwarder's own, rebuilt from
                // its PIT entry as a downstream's Interest is for a Nack: the
                // in-record of the Interest that went upstream (its nonce is
                // the verified one), else the latest, and none that was for
                // the refusing face alone. Not a byte of what the
                // Nack enclosed is sent on. The nonce stays: NFD resends the
                // entry's Interest to the next upstream unchanged.
                //
                // A face that answers its own Interests answers each only to
                // its asker, so it is asked once per waiting in-record, each
                // with that in-record's nonce and answer token, from that
                // downstream's face: one resend would answer one downstream
                // and leave the others that aggregated here to time out.
                let now = ctx.arrival;
                let pending = self
                    .strategy
                    .pit
                    .with_entry(&token, |e| {
                        let waiting = || e.in_records.iter().filter(|r| !r.pinned);
                        let primary = waiting()
                            .position(|r| r.nonce == nonce)
                            .or(waiting().count().checked_sub(1))?;
                        let records = waiting()
                            .map(|r| FailoverAsk {
                                face: FaceId(r.face_id),
                                selector: r.selector.clone(),
                                parameters: r.parameters.clone(),
                                // By its name, as `fib` above: without the hint, which may
                                // have been taken off here for good.
                                forwarding: ndn_packet::interest::ForwardingFields {
                                    routes: None,
                                    hop_limit: r.forwarding.hop_limit,
                                },
                                left_ns: r.expires_at.saturating_sub(now),
                                nonce: r.nonce,
                            })
                            .collect::<smallvec::SmallVec<[FailoverAsk; 2]>>();
                        Some((e.name.clone(), records, primary))
                    })
                    .flatten();
                let Some((entry_name, records, primary)) = pending else {
                    debug!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, "nack failover skipped: no downstream still waits on this entry");
                    return;
                };
                if records[primary].left_ns == 0 {
                    debug!(target: t::FWD_STRATEGY, face=%ctx.face_id, name=%name, "nack failover skipped: the Interest's lifetime is spent");
                    return;
                }
                // Record the failover send as an out-record so a subsequent
                // Nack from this new upstream excludes it too (D.09).
                // The failover out-record's sent_at must share the time base the retx
                // suppressor compares against (`ctx.arrival`), so it's the Nack's arrival,
                // not a fresh wall-clock read — deterministic under a virtual runtime.
                // (ndn-lab slice 0c; fixes a 0b miss on the Nack path.)
                let mut ndr_hl: Option<u8> = None;
                for face_id in &faces {
                    let face = self.face_table.get(*face_id);
                    let is_ndr = face
                        .as_ref()
                        .is_some_and(|f| f.kind() == ndn_transport::FaceKind::Ndr);
                    let answers_own = face.as_ref().is_some_and(|f| f.receives_answer_tokens());
                    let asks: smallvec::SmallVec<[&FailoverAsk; 2]> = if answers_own {
                        records.iter().filter(|r| r.left_ns > 0).collect()
                    } else {
                        smallvec::smallvec![&records[primary]]
                    };
                    for ask in asks {
                        // A token-receiving face gets each in-record's own
                        // nonce (its token names it); any other face the
                        // entry's Interest unchanged.
                        let sent_nonce = if answers_own { ask.nonce } else { nonce };
                        let stamped_ndr_hl = if is_ndr
                            && primary_scope == FaceScope::Local
                            && ask.forwarding.hop_limit.is_none()
                        {
                            Some(*ndr_hl.get_or_insert_with(|| {
                                self.strategy
                                    .ndr_origin_rings
                                    .next_hop_limit(&entry_name, now)
                            }))
                        } else {
                            None
                        };
                        let mut forwarding = ask.forwarding.clone();
                        if let Some(hl) = stamped_ndr_hl {
                            forwarding.hop_limit = Some(hl);
                        }
                        let interest_wire = ndn_packet::Nack::pending_interest_wire(
                            &entry_name,
                            &ask.selector,
                            sent_nonce,
                            ask.left_ns.div_ceil(1_000_000),
                            &forwarding,
                            ask.parameters.as_ref(),
                        );
                        self.strategy.pit.with_entry_mut(&token, |e| {
                            if answers_own {
                                e.add_ask(face_id.0, ask.face.0, sent_nonce, now)
                            } else {
                                e.add_out_record(face_id.0, sent_nonce, now)
                            }
                            if let Some(hl) = stamped_ndr_hl {
                                e.last_relayed_hop_limit =
                                    Some(e.last_relayed_hop_limit.map_or(hl, |prev| prev.max(hl)));
                            }
                        });
                        if let Some(state) = self.face_states.get(face_id) {
                            state.counters.out_interests.fetch_add(1, Ordering::Relaxed);
                        }
                        // out_bytes is counted once, in the send loop, where the
                        // framed wire length is known.
                        // The answer token names the in-record this resend asks
                        // for, as on every other Interest send.
                        let mut intent = crate::engine::EgressIntent::default();
                        if let Some(face) = &face {
                            crate::engine::issue_answer_token(
                                face,
                                Some(token),
                                Some(ask.nonce),
                                &mut intent,
                            );
                        }
                        self.enqueue_send_with_source(
                            *face_id,
                            interest_wire,
                            ask.face,
                            intent,
                            self.classify(Some(&name), true),
                        );
                    }
                }
            }
            // The strategy has nothing more to send (it would Nack, or multicast sent to every
            // upstream already). While an upstream that has not Nacked may still answer the
            // entry waits for it; once every upstream has Nacked nobody can, and the downstreams
            // are told the least severe reason among them (NFD `ProcessNackTraditional`) instead
            // of timing out.
            ForwardingAction::Nack(_) | ForwardingAction::Suppress => {
                self.nack_downstreams(&token).await
            }
            ForwardingAction::ForwardAfter { .. } | ForwardingAction::Broadcast => {
                debug!(target: t::FWD_STRATEGY, "nack suppressed by strategy");
            }
        }
    }

    /// Once every upstream of the PIT entry `token` has Nacked, take the entry and tell every
    /// downstream that waited on it the least severe reason among them, each with its own
    /// Interest and PitToken back. The check and the removal are one step: between two, a
    /// Data could answer the entry and a new Interest install another at the same key, and
    /// that one would be taken and Nacked.
    async fn nack_downstreams(&self, token: &PitToken) {
        let all_nacked = |e: &ndn_store::PitEntry| {
            e.out_records
                .iter()
                .map(|r| r.nacked)
                .collect::<Option<smallvec::SmallVec<[ndn_packet::NackReason; 4]>>>()
                .and_then(|all| all.into_iter().min_by_key(nack_severity))
        };
        let Some(entry) = self
            .strategy
            .pit
            .remove_if(token, |e| all_nacked(e).is_some())
        else {
            debug!(target: t::FWD_STRATEGY, "nack held: an upstream may still answer");
            return;
        };
        let Some(upstream_reason) = all_nacked(&entry) else {
            return;
        };
        let mut told: smallvec::SmallVec<[u64; 4]> = smallvec::SmallVec::new();
        for r in &entry.in_records {
            if told.contains(&r.face_id) {
                continue;
            }
            told.push(r.face_id);
            self.nack_in_record(&entry.name, r, upstream_reason).await;
        }
    }

    /// Tell the downstream of in-record `r` of the entry `name` the upstream's Nack
    /// `upstream_reason`, with its own Interest and PitToken back.
    async fn nack_in_record(
        &self,
        name: &ndn_packet::Name,
        r: &ndn_store::InRecord,
        upstream_reason: ndn_packet::NackReason,
    ) {
        let face_id = FaceId(r.face_id);
        if !self.nacks_allowed_on_face(face_id) {
            debug!(target: t::FWD_STRATEGY, face=%face_id, "nack propagation suppressed on multi-access/ad-hoc in-record face");
            return;
        }
        // A refusal is told to local downstreams only (see `refuse`); a non-local one
        // learns that this path has nothing usable, as from any other upstream.
        let reason = if upstream_reason.refusal().is_some() && !self.is_local_face(face_id) {
            ndn_packet::NackReason::NoRoute
        } else {
            upstream_reason
        };
        // Each downstream gets its own Interest (its nonce, selectors and parameters) and
        // its PitToken back, as a refusal this node makes does.
        let interest =
            ndn_packet::Nack::interest_wire(name, &r.selector, r.nonce, r.parameters.as_ref());
        self.nack_downstream(face_id, interest, r.lp_pit_token.clone(), reason)
            .await;
    }

    async fn data_pipeline(&self, mut ctx: PacketContext) {
        // G1 congestion bridge (opt-in; `None` ⇒ one untaken branch). A returning
        // Data carrying an NDNLP congestion mark means the link it arrived over is
        // congesting; record it for the per-face signal the strategy reads. Done
        // before PIT match so a mark counts as link-level info regardless of routing.
        if let Some(fb) = &self.congestion_feedback
            && ctx
                .tags
                .get::<crate::stages::decode::CongestionMark>()
                .is_some()
        {
            fb.observe(ctx.face_id);
        }

        // Validation is keyed by the face's TRUST, never its scope: only a
        // program face (an in-process app face, shared memory, a Unix socket
        // of the daemon's user, root or a `[security] program_groups` member)
        // is believed without a check, and
        // its Data may be cached unverified. A TCP/UDP/WebSocket/WebTransport/
        // QUIC face is validated even to a loopback address, which any process
        // of any user on the host can reach. A face's scope (reach of
        // `/localhost`, `/localhop`; here only the unsolicited-Data policy)
        // is decided separately. See `ndn_transport::FaceTrust`,
        // trust-context.md §6.6.
        //
        // A program face may opt OUT of the fast path via
        // `require_data_validation` (multi-tenant host: forged Data from one
        // local app must not poison the shared CS or spoof another app's
        // namespace). When required, validation runs as for a validated face,
        // and fail-closes if no validator is configured.
        let (scope, link_type, is_program, local) = self
            .face_table
            .get(ctx.face_id)
            .map(|f| {
                // A restricted face's own local namespace (`FaceRights::local`).
                let local = match (&ctx.packet, f.rights()) {
                    (DecodedPacket::Data(data), Some(rights)) if rights.is_local(&data.name) => {
                        rights.local.clone()
                    }
                    _ => None,
                };
                (
                    f.scope(),
                    f.link_type(),
                    f.trust() == FaceTrust::Program,
                    local,
                )
            })
            .unwrap_or((
                FaceScope::NonLocal,
                ndn_transport::LinkType::PointToPoint,
                false,
                None,
            ));
        let require_program_validation = is_program
            && self
                .face_states
                .get(&ctx.face_id)
                .is_some_and(|s| s.require_data_validation());
        let validate = local.is_none() && (!is_program || require_program_validation);
        // A Data that is validated may be refused: PIT match then keeps each
        // downstream's Interest, which the refusal Nack echoes.
        ctx.record_downstream = validate && self.validation.validator.is_some();

        let ctx = match self.pit_match.process(ctx) {
            Action::Continue(ctx) => ctx,
            Action::Drop(r) => {
                debug!(target: t::FWD_PIT, reason=?r, "data dropped at pit-match");
                return;
            }
            other => {
                self.dispatch_action(other).await;
                return;
            }
        };

        // Data a restricted face answers under its own local namespace is
        // unsigned by design: taken from that face only, unvalidated, it goes
        // to the faces that read that namespace and to no other, and is
        // neither cached nor learned from.
        if let Some(local) = local {
            if ctx.unsolicited {
                debug!(target: t::FWD_PIT, face=%ctx.face_id, "unsolicited local data dropped");
                return;
            }
            let mut ctx = ctx;
            self.keep_local_readers(&mut ctx, &local);
            self.dispatch_action(Action::Satisfy(ctx)).await;
            return;
        }

        // Unsolicited Data (no matching PIT entry) is never forwarded
        // (`out_faces` is empty). Whether it is *cached* is the
        // UnsolicitedDataPolicy's call (NFD onDataUnsolicited): drop by default,
        // or opportunistically cache when overheard on a broadcast/ad-hoc
        // bearer. Admission still flows through validation below, so only
        // verified Data ever enters the CS (fail-secure).
        if ctx.unsolicited && !self.unsolicited_policy.admits_face(scope, link_type) {
            debug!(target: t::FWD_PIT, face=%ctx.face_id, "unsolicited data dropped (policy)");
            return;
        }

        let mut ctx = if !validate {
            let mut ctx = ctx;
            ctx.verified = true;
            ctx
        } else {
            let mut ctx = ctx;
            if self.hand_to_judging_consumers(&mut ctx).await && ctx.out_faces.is_empty() {
                return;
            }
            if require_program_validation && self.validation.validator.is_none() {
                debug!(
                    target: t::SECURITY,
                    face = %ctx.face_id,
                    "data on a require-validation face but no validator configured; dropping (fail-closed)"
                );
                return;
            }
            match self.validation.process(ctx).await {
                Action::Satisfy(ctx) => ctx,
                // Parked awaiting its certificate: the stage logged it and
                // re-validates the Data once the certificate arrives.
                Action::Drop(DropReason::ValidationPending) => return,
                Action::Drop(r) => {
                    debug!(target: t::SECURITY, reason=?r, "data validation failed");
                    return;
                }
                // Refused (the stage logged why): the local downstreams are
                // told, see `refuse`.
                other => {
                    self.dispatch_action(other).await;
                    return;
                }
            }
        };

        self.post_validated_data(&mut ctx).await;

        let action = self.cs_insert.process(ctx).await;
        self.dispatch_action(action).await;
    }

    /// Post-validation bookkeeping for Data about to be cached and satisfied
    /// (invoked from both the fast path in `data_pipeline` and the async
    /// certificate-arrival path in `run_validation_drain`).
    async fn post_validated_data(&self, ctx: &mut PacketContext) {
        if !ctx.unsolicited
            && let DecodedPacket::Data(data) = &ctx.packet
        {
            // Reset any expanding-ring origin counter (`NDR-MAC-012`) on satisfaction.
            self.strategy.ndr_origin_rings.clear(&data.name);
            // Only measure link RTT on network (`NonLocal`) faces: local app
            // response latency reflects application computation (signing, DB),
            // not link congestion, and must never reorder local app nexthops.
            let is_network_face = self
                .face_table
                .get(ctx.face_id)
                .is_some_and(|f| f.scope() == FaceScope::NonLocal);
            if is_network_face
                && (ctx.verified || ctx.validation_not_configured)
                && let Some(&crate::stages::pit::MeasuredRttTag(rtt_ns)) =
                    ctx.tags.get::<crate::stages::pit::MeasuredRttTag>()
                && let Some((depth, _)) = self.strategy.fib.lpm_past(&data.name, None)
            {
                let prefix =
                    Name::from_components(data.name.components().iter().take(depth).cloned());
                self.strategy.measurements.update_rtt_at(
                    Arc::new(prefix),
                    ctx.face_id,
                    rtt_ns.min(ndn_strategy::measurements::MAX_RTT_SAMPLE_NS as u64) as f64,
                    ctx.arrival,
                );
            }
        }

        // Self-learning: a Data may carry a PrefixAnnouncement; learn a route
        // from it (validated) before caching/satisfying. Unsolicited Data is
        // cache-only and never drives route installation.
        if !ctx.unsolicited {
            self.try_self_learn(ctx).await;
        }
    }

    fn consumer_validates(&self, face: FaceId) -> bool {
        self.face_states
            .get(&face)
            .is_some_and(|s| s.consumer_validates())
    }

    /// Hand Data this forwarder would validate, had it a validator, to those
    /// of its downstreams that judge it themselves
    /// ([`set_consumer_validates`](crate::ForwarderEngine::set_consumer_validates)),
    /// leaving the others in `ctx`. Whether there were any.
    async fn hand_to_judging_consumers(&self, ctx: &mut PacketContext) -> bool {
        let mut judged = PacketContext::new(ctx.raw_bytes.clone(), ctx.face_id, ctx.arrival);
        for i in (0..ctx.out_faces.len()).rev() {
            if !self.consumer_validates(ctx.out_faces[i]) {
                continue;
            }
            judged.out_faces.push(ctx.out_faces.remove(i));
            let token = (i < ctx.out_pit_tokens.len()).then(|| ctx.out_pit_tokens.remove(i));
            judged.out_pit_tokens.push(token.flatten());
        }
        if judged.out_faces.is_empty() {
            return false;
        }
        ctx.out_interests
            .retain(|i| !judged.out_faces.contains(&i.face));
        judged.name = ctx.name.clone();
        self.satisfy(judged).await;
        true
    }

    /// Narrow a local Data's downstreams to the faces that read `local`
    /// (`Face::reading_local`), keeping each one's PIT token beside it.
    fn keep_local_readers(&self, ctx: &mut PacketContext, local: &ndn_packet::Name) {
        let mut kept = 0;
        for i in 0..ctx.out_faces.len() {
            let face = ctx.out_faces[i];
            let reads = self
                .face_table
                .get(face)
                .is_some_and(|f| f.reads_local() == Some(local));
            if !reads {
                debug!(target: t::FWD_PIT, face=%face, "local data withheld from a face that does not read its namespace");
                continue;
            }
            ctx.out_faces[kept] = face;
            if i < ctx.out_pit_tokens.len() {
                ctx.out_pit_tokens.swap(kept, i);
            }
            kept += 1;
        }
        ctx.out_faces.truncate(kept);
        ctx.out_pit_tokens.truncate(kept);
    }

    /// Self-learning route install (mirrors NFD self-learning-strategy +
    /// RibManager::slAnnounce). On a Data carrying a PrefixAnnouncement, when
    /// the active strategy for the announced prefix is self-learning, **validate
    /// the announcement** (a separate signed object — *not* the outer Data) and
    /// only then install a route toward the arriving face. Fails closed: no
    /// validator, an invalid/untrusted announcement, one no key signed, or one
    /// of a name of this host's own scope installs nothing.
    async fn try_self_learn(&self, ctx: &mut PacketContext) {
        use crate::stages::decode::{PrefixAnnouncement as PaTag, ValidatedPrefixAnnouncement};
        use crate::stages::pit::DataFromUnaskedFace;

        /// Ceiling on any self-learned route lifetime (1 hour).
        const MAX_PA_LIFETIME: Duration = Duration::from_secs(3600);
        /// NFD self-learning route cost (2048) so learned routes never
        /// override configured static, NLSR, or DV routes.
        const PREFIX_ANN_ROUTE_COST: u32 = 2048;

        // Refuse learning from an unasked face (a face the forwarder never sent
        // the Interest out of): blocks unsolicited/off-path PA injection.
        if ctx.tags.get::<DataFromUnaskedFace>().is_some() {
            debug!(target: t::SECURITY, face=%ctx.face_id, "self-learning: refusing PrefixAnnouncement from unasked face");
            return;
        }
        let Some(pa_raw) = ctx.tags.get::<PaTag>().map(|t| t.0.clone()) else {
            return;
        };
        if pa_raw.len() > crate::engine::MAX_PA_WIRE_BYTES {
            debug!(target: t::SECURITY, len=pa_raw.len(), face=%ctx.face_id, "self-learning: oversized PrefixAnnouncement rejected");
            return;
        }
        let Ok(pa) = ndn_packet::PrefixAnnouncement::decode(pa_raw.clone()) else {
            return;
        };
        if pa.announced_prefix.is_empty() || pa.announced_prefix.is_host_scoped() {
            debug!(target: t::SECURITY, prefix=%pa.announced_prefix, face=%ctx.face_id, "self-learning: an announcement of a name under /localhost or /localhop, this host's own, installs no route");
            return;
        }
        // NFD self-learning invariant: a PrefixAnnouncement carried on a Data
        // packet must announce a prefix of that Data's own name (prevents an
        // attacker answering `/other/x` from replaying an unrelated PA to
        // hijack another namespace).
        let data_matches = match &ctx.packet {
            DecodedPacket::Data(d) => d.name.has_prefix(&pa.announced_prefix),
            _ => false,
        };
        if !data_matches {
            debug!(target: t::SECURITY, prefix=%pa.announced_prefix, data=?ctx.name, face=%ctx.face_id, "self-learning: PrefixAnnouncement does not cover Data name, no route installed");
            return;
        }
        // Gate: learn from validated PrefixAnnouncements under `self-learning`
        // or `auto` (the default strategy). Explicit non-learning strategies
        // (such as `best-route` or `multicast`) ignore announcements.
        let active_strategy = self
            .strategy
            .strategy_table
            .lpm(&pa.announced_prefix)
            .unwrap_or_else(|| Arc::clone(&self.strategy.default_strategy));
        let learns_announcements = self.learn_prefix_announcements.load(Ordering::Relaxed)
            || active_strategy
                .name()
                .components()
                .iter()
                .any(|c| matches!(c.value.as_ref(), b"self-learning" | b"auto"));
        if !learns_announcements {
            return;
        }

        // Enforce absolute ValidityPeriod (TLV 0xFD) when present, and clamp
        // effective TTL to `min(expiration, MAX_PA_LIFETIME, not_after - now)`.
        let mut effective_ttl = pa.expiration.min(MAX_PA_LIFETIME);
        if let Some((not_before, not_after)) = pa.validity {
            let now_secs = self.runtime.unix_nanos() / 1_000_000_000;
            if now_secs < not_before || now_secs >= not_after {
                debug!(target: t::SECURITY, prefix=%pa.announced_prefix, face=%ctx.face_id, "self-learning: PrefixAnnouncement outside ValidityPeriod");
                return;
            }
            let remaining = Duration::from_secs(not_after - now_secs);
            effective_ttl = effective_ttl.min(remaining);
        }
        if effective_ttl.is_zero() {
            return;
        }

        // Validate the announcement against trust anchors using command-gated
        // live validation (`Rule::LiveCommand`): requires live, unrevoked certs
        // AND rejects suspect-marked keys immediately via `Gated::Interest`
        // without recording routing PAs into `SuspectMarks`'s durable data pool.
        let Some(validator) = self.validation.validator.as_ref() else {
            debug!(target: t::SECURITY, "self-learning: no validator, ignoring PrefixAnnouncement");
            return;
        };

        let now = self.runtime.now();
        let trust_epoch = validator.trust_epoch();
        let validated = match self.prefix_announcements.cached_validation(
            ctx.face_id,
            &pa_raw,
            trust_epoch,
            now,
        ) {
            Some(v) => v,
            None => match validator.validate_command_data_cached(&pa.data).await {
                (ndn_security::ValidationResult::Valid(safe), _) if safe.is_authenticated() => {
                    self.prefix_announcements.record_validation(
                        ctx.face_id,
                        pa_raw.clone(),
                        true,
                        trust_epoch,
                        now,
                    );
                    true
                }
                (ndn_security::ValidationResult::Pending, Some(missing_cert)) => {
                    // Cold cert cache (e.g. gateway Node-signed PA on Member Data):
                    // trigger async background fetch so subsequent PAs validate.
                    let _ = self
                        .validation
                        .request_cert(validator, &missing_cert, ctx.face_id);
                    debug!(target: t::SECURITY, prefix=%pa.announced_prefix, cert=%missing_cert, "self-learning: PA signer certificate not cached; fetch started");
                    return;
                }
                _ => {
                    self.prefix_announcements.record_validation(
                        ctx.face_id,
                        pa_raw.clone(),
                        false,
                        trust_epoch,
                        now,
                    );
                    false
                }
            },
        };

        if !validated {
            debug!(target: t::SECURITY, prefix=%pa.announced_prefix, "self-learning: PrefixAnnouncement failed validation, no route installed");
            return;
        }

        let Some(expires_at) = now.checked_add(effective_ttl) else {
            return;
        };
        let half_deadline = now.checked_add(effective_ttl / 2).unwrap_or(expires_at);

        // Fast path: if an identical fresh PREFIX_ANN route already exists
        // (>50% TTL left), avoid per-packet RIB/FIB recomputation while still
        // allowing hop-by-hop propagation (throttled by egress cooldown).
        let fresh = self.rib.has_fresh_route(
            &pa.announced_prefix,
            ctx.face_id,
            ndn_mgmt_wire::control_parameters::origin::PREFIX_ANN,
            half_deadline,
        );
        if !fresh {
            let route = crate::rib::RibRoute {
                face_id: ctx.face_id,
                origin: ndn_mgmt_wire::control_parameters::origin::PREFIX_ANN,
                cost: PREFIX_ANN_ROUTE_COST,
                flags: 0,
                expires_at: Some(expires_at),
            };
            // A restricted face learns no route its rights do not allow.
            let face = self.face_table.get(ctx.face_id);
            let learned =
                self.rib
                    .add_checked(&pa.announced_prefix, route, &self.strategy.fib, |p| {
                        face.as_ref()
                            .is_some_and(|f| f.rights().is_none_or(|r| r.may_register(p)))
                    });
            if !learned {
                debug!(target: t::FWD_FIB, prefix=%pa.announced_prefix, face=%ctx.face_id, "self-learning: announcement beyond the face's rights, no route installed");
                return;
            }
            debug!(target: t::FWD_FIB, prefix=%pa.announced_prefix, face=%ctx.face_id, cost=PREFIX_ANN_ROUTE_COST, "self-learning: route installed from PrefixAnnouncement");
        }

        // Mark as validated so `satisfy()` propagates this PA hop-by-hop
        // to downstream LP-framed NonLocal faces (throttled by egress cooldown).
        ctx.tags.insert(ValidatedPrefixAnnouncement {
            announced_prefix: pa.announced_prefix,
            raw: pa_raw,
        });
    }

    pub(super) async fn run_validation_drain(&self, cancel: CancellationToken) {
        // How long a certificate that came by another way than its fetch may go
        // unseen, while Data waits (a few seconds at most).
        let tick_dur = Duration::from_millis(100);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                () = self.validation.data_waits() => {}
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = async {
                    tokio::select! {
                        () = self.validation.fetch_ended() => {}
                        () = self.runtime.sleep(tick_dur) => {}
                    }
                } => {
                    let actions = self.validation.drain_pending().await;
                    for action in actions {
                        match action {
                            Action::Satisfy(mut ctx) => {
                                self.post_validated_data(&mut ctx).await;
                                let action = self.cs_insert.process(ctx).await;
                                self.dispatch_action(action).await;
                            }
                            other => self.dispatch_action(other).await,
                        }
                    }
                }
            }
        }
    }

    /// Consult the rate-limit hook for an inbound packet. `Ok(ctx)` if the
    /// hook permits (or none installed); `Err(action)` short-circuits with
    /// `Drop(RateLimited)` or `Nack(Congestion)`. Boxed to keep the success
    /// path small (clippy `result_large_err`).
    fn check_rate_limit_inbound(&self, ctx: PacketContext) -> Result<PacketContext, Box<Action>> {
        let Some(hook) = self.rate_limit.as_ref() else {
            return Ok(ctx);
        };
        let Some(name) = ctx.name.as_ref() else {
            return Ok(ctx);
        };
        let (kind, is_interest) = match &ctx.packet {
            DecodedPacket::Interest(_) => (crate::rate_limit_hook::PacketKind::Interest, true),
            DecodedPacket::Data(_) => (crate::rate_limit_hook::PacketKind::Data, false),
            _ => return Ok(ctx),
        };
        let decision = hook.check_inbound(ctx.face_id, name, kind, ctx.raw_bytes.len());
        match decision {
            crate::rate_limit_hook::Decision::Permit => Ok(ctx),
            crate::rate_limit_hook::Decision::Drop => {
                debug!(
                    target: t::FWD_PIPELINE,
                    face = %ctx.face_id,
                    name = ?ctx.name,
                    "rate-limit: inbound dropped"
                );
                Err(Box::new(Action::Drop(DropReason::RateLimited)))
            }
            crate::rate_limit_hook::Decision::Nack if is_interest => {
                debug!(
                    target: t::FWD_PIPELINE,
                    face = %ctx.face_id,
                    name = ?ctx.name,
                    "rate-limit: inbound Interest NACKed (Congestion)"
                );
                Err(Box::new(Action::Nack(ctx, NackReason::Congestion)))
            }
            crate::rate_limit_hook::Decision::Nack => {
                // NACK is not meaningful for Data; fall back to silent drop.
                debug!(
                    target: t::FWD_PIPELINE,
                    face = %ctx.face_id,
                    name = ?ctx.name,
                    "rate-limit: inbound Data dropped (NACK not valid for Data)"
                );
                Err(Box::new(Action::Drop(DropReason::RateLimited)))
            }
        }
    }

    /// Consult the rate-limit hook for an outbound packet. Returns `true` if
    /// the packet may pass, `false` to drop.
    pub(super) fn check_rate_limit_outbound(
        &self,
        face: FaceId,
        name: Option<&ndn_packet::Name>,
        is_interest: bool,
        wire_bytes: usize,
    ) -> bool {
        let Some(hook) = self.rate_limit.as_ref() else {
            return true;
        };
        let Some(name) = name else {
            return true;
        };
        let kind = if is_interest {
            crate::rate_limit_hook::PacketKind::Interest
        } else {
            crate::rate_limit_hook::PacketKind::Data
        };
        let decision = hook.check_outbound(face, name, kind, wire_bytes);
        matches!(decision, crate::rate_limit_hook::Decision::Permit)
    }
}
