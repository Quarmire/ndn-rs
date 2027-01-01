//! Self-selecting forwarding strategy (`/localhost/nfd/strategy/auto/v=1`).
//!
//! Installed at `/` by default so ordinary users, apps, and transit forwarders
//! never have to hand-bind `multicast`, `broadcast`, or `best-route` per prefix,
//! while keeping standard NFD LPM overrides in `StrategyTable` fully intact:
//!
//! 1. **Explicit override wins:** any more-specific entry in `StrategyTable`
//!    (or replacing `/` with another strategy) takes precedence before
//!    `AutoStrategy` is ever invoked.
//! 2. **Hinted unicast:** an Interest carrying a `ForwardingHint`
//!    (`ctx.hinted`) is steered toward its delegation via [`MeasuredStrategy`]
//!    so an inner `32=sync` name never triggers unintended fan-out.
//! 3. **Fan-out (sync / route hint):** on a **non-root** FIB match
//!    (`!ctx.matched_root`), Interests whose name carries a sync keyword
//!    (`32=sync` or `32=svs`) or whose matched FIB entry has `fanout == true`
//!    (from `route_flags::FANOUT` / `Fib::set_fanout`) are multicast across all
//!    eligible nexthops (obeying `suppressed_faces`; including `in_face` on
//!    `LinkType::AdHoc` radios). Refusing auto fan-out on catch-all `/` prevents
//!    untrusted `/junk/32=sync` amplification across default routes.
//! 4. **Ad-hoc radio relay:** unicast Interests arriving on a `LinkType::AdHoc`
//!    face with no non-`in_face` nexthop re-radiate out `in_face` (obeying
//!    `tried_faces` and suppression), so single-radio relays work without manual
//!    `BroadcastStrategy` config while multi-homed gateways still prefer wired
//!    uplinks.
//! 5. **Adaptive unicast default:** everything else delegates to
//!    [`MeasuredStrategy`] (cold-start identical to `BestRouteStrategy`,
//!    adapting to live RTT + `LinkSignals` with 30 s idle decay).

use std::sync::Arc;

use bytes::Bytes;
use smallvec::{SmallVec, smallvec};

use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_transport::{FaceId, ForwardingAction, LinkType, NackReason};

use crate::{
    ErasedStrategy, MeasuredStrategy, MulticastStrategy, Strategy, StrategyContext,
    register_strategy,
};

register_strategy!(AUTO_REG, b"auto", 1, || Arc::new(AutoStrategy::new())
    as Arc<dyn ErasedStrategy>,);

/// Which rule inside [`AutoStrategy`] handled an Interest (for trace/explain).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoChoice {
    /// Interest carried a `ForwardingHint` — routed unicast toward its delegation.
    HintedUnicast,
    /// Non-root FIB match whose name carries a sync keyword (`32=sync` or `32=svs`).
    FanoutSync,
    /// Non-root FIB entry marked with the local `fanout` route hint.
    FanoutRoute,
    /// Route-free egress/relay onto the node's `FaceKind::Ndr` radio (`NDR-MAC-010`).
    NdrRouteFree,
    /// Unicast Interest on `LinkType::AdHoc` with only `in_face` as a nexthop.
    AdhocRelay,
    /// Standard adaptive unicast via [`MeasuredStrategy`].
    Measured,
}

impl AutoChoice {
    /// Short stable label for structured trace logs and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HintedUnicast => "auto:hinted-unicast",
            Self::FanoutSync => "auto:multicast(sync)",
            Self::FanoutRoute => "auto:multicast(route-fanout)",
            Self::NdrRouteFree => "auto:ndr-route-free",
            Self::AdhocRelay => "auto:adhoc-relay",
            Self::Measured => "auto:measured",
        }
    }
}

/// True when `name` contains a well-known sync keyword component (`32=sync` or
/// `32=svs`), e.g. `<ns>/32=sync`, `<ns>/32=trust-context/32=sync`, or DV
/// prefix sync `<net>/.../32=svs`.
pub fn is_sync_keyword_name(name: &Name) -> bool {
    name.components()
        .iter()
        .any(|c| c.typ == tlv_type::KEYWORD && matches!(c.value.as_ref(), b"sync" | b"svs"))
}

/// Default self-selecting strategy: `/localhost/nfd/strategy/auto/v=1`.
pub struct AutoStrategy {
    name: Name,
    measured: MeasuredStrategy,
    multicast: MulticastStrategy,
}

impl AutoStrategy {
    /// Canonical strategy name `/localhost/nfd/strategy/auto/v=1`.
    pub fn strategy_name() -> Name {
        Name::from_components([
            NameComponent::generic(Bytes::from_static(b"localhost")),
            NameComponent::generic(Bytes::from_static(b"nfd")),
            NameComponent::generic(Bytes::from_static(b"strategy")),
            NameComponent::generic(Bytes::from_static(b"auto")),
        ])
        .append_version(1)
    }

    pub fn new() -> Self {
        Self {
            name: Self::strategy_name(),
            measured: MeasuredStrategy::new(),
            multicast: MulticastStrategy::new(),
        }
    }

    /// Classify which rule applies to `ctx` without mutating state.
    pub fn classify(ctx: &StrategyContext<'_>) -> AutoChoice {
        if ctx.hinted {
            return AutoChoice::HintedUnicast;
        }
        let Some(fib) = ctx.fib_entry else {
            return if ctx.ndr_face.is_some() {
                AutoChoice::NdrRouteFree
            } else {
                AutoChoice::Measured
            };
        };
        if !ctx.matched_root {
            if fib.fanout {
                return AutoChoice::FanoutRoute;
            }
            if is_sync_keyword_name(ctx.name) {
                return AutoChoice::FanoutSync;
            }
        }
        if ctx.in_face_link_type == LinkType::AdHoc
            && fib.nexthops_excluding(ctx.in_face).is_empty()
            && fib.nexthops.iter().any(|n| n.face_id == ctx.in_face)
        {
            return AutoChoice::AdhocRelay;
        }
        AutoChoice::Measured
    }

    /// Hybrid-gateway NDR inclusion (`NDR-MAC-010` + Option B locality guard):
    /// - Interest arriving on `ndr` (relay) or matching only catch-all `/`
    ///   includes `ndr` alongside any chosen wired nexthop.
    /// - Interest arriving from a local or wired face with a **specific
    ///   non-root wired route** stays unicast on that wired route so bulk WAN
    ///   traffic does not blast the shared radio; it falls back to `ndr` only
    ///   if no wired nexthop is eligible (`NoRoute`) or on `on_nack`.
    fn append_ndr_if_eligible(
        &self,
        ctx: &StrategyContext<'_>,
        mut actions: SmallVec<[ForwardingAction; 2]>,
    ) -> SmallVec<[ForwardingAction; 2]> {
        let Some(ndr) = ctx.ndr_face else {
            return actions;
        };
        if ctx.hinted || ctx.entry_retx_suppressed || ctx.suppressed_faces.contains(&ndr) {
            return actions;
        }
        if ctx.tried_faces.contains(&ndr) {
            return actions;
        }
        let include_alongside_wired = ctx.in_face == ndr || ctx.matched_root;
        match actions.as_mut_slice() {
            [ForwardingAction::Forward(faces)] => {
                if include_alongside_wired && !faces.contains(&ndr) {
                    faces.push(ndr);
                }
            }
            [ForwardingAction::Nack(NackReason::NoRoute)] => {
                actions = smallvec![ForwardingAction::Forward(smallvec![ndr])];
            }
            _ => {}
        }
        actions
    }

    fn decide_fanout(&self, ctx: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        if ctx.in_face_link_type != LinkType::AdHoc {
            return self.multicast.decide(ctx).unwrap();
        }
        // Ad-hoc shared radio: include `in_face` alongside other nexthops,
        // still honoring per-upstream retransmission suppression.
        let Some(fib) = ctx.fib_entry else {
            return smallvec![ForwardingAction::Nack(NackReason::NoRoute)];
        };
        if fib.nexthops.is_empty() {
            return smallvec![ForwardingAction::Nack(NackReason::NoRoute)];
        }
        let faces: SmallVec<[FaceId; 4]> = fib
            .nexthops
            .iter()
            .map(|n| n.face_id)
            .filter(|f| !ctx.suppressed_faces.contains(f))
            .collect();
        if faces.is_empty() {
            smallvec![ForwardingAction::Suppress]
        } else {
            smallvec![ForwardingAction::Forward(faces)]
        }
    }

    fn decide_adhoc_relay(&self, ctx: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        let Some(fib) = ctx.fib_entry else {
            return smallvec![ForwardingAction::Nack(NackReason::NoRoute)];
        };
        if ctx.entry_retx_suppressed || ctx.suppressed_faces.contains(&ctx.in_face) {
            return smallvec![ForwardingAction::Suppress];
        }
        let has_in_face = fib.nexthops.iter().any(|n| n.face_id == ctx.in_face);
        if !has_in_face || ctx.tried_faces.contains(&ctx.in_face) {
            return smallvec![ForwardingAction::Nack(NackReason::NoRoute)];
        }
        smallvec![ForwardingAction::Forward(smallvec![ctx.in_face])]
    }
}

impl Default for AutoStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl Strategy for AutoStrategy {
    fn name(&self) -> &Name {
        &self.name
    }

    fn decide(&self, ctx: &StrategyContext<'_>) -> Option<SmallVec<[ForwardingAction; 2]>> {
        if ctx.fib_entry.is_none() {
            if let Some(ndr) = ctx.ndr_face {
                if ctx.entry_retx_suppressed || ctx.suppressed_faces.contains(&ndr) {
                    return Some(smallvec![ForwardingAction::Suppress]);
                }
                if ctx.tried_faces.contains(&ndr) {
                    return Some(smallvec![ForwardingAction::Nack(NackReason::NoRoute)]);
                }
                return Some(smallvec![ForwardingAction::Forward(smallvec![ndr])]);
            }
            return Some(smallvec![ForwardingAction::Nack(NackReason::NoRoute)]);
        }
        let action = match Self::classify(ctx) {
            AutoChoice::FanoutSync | AutoChoice::FanoutRoute => self.decide_fanout(ctx),
            AutoChoice::NdrRouteFree => unreachable!("fib_entry is Some"),
            AutoChoice::AdhocRelay => self.decide_adhoc_relay(ctx),
            AutoChoice::HintedUnicast => {
                // Hinted Interests prefer non-in_face nexthops; fall back to
                // ad-hoc relay only on single-radio mesh nodes.
                let fib = ctx.fib_entry.unwrap();
                if ctx.in_face_link_type == LinkType::AdHoc
                    && fib.nexthops_excluding(ctx.in_face).is_empty()
                    && fib.nexthops.iter().any(|n| n.face_id == ctx.in_face)
                {
                    self.decide_adhoc_relay(ctx)
                } else {
                    self.measured.decide(ctx).unwrap()
                }
            }
            AutoChoice::Measured => self.measured.decide(ctx).unwrap(),
        };
        Some(self.append_ndr_if_eligible(ctx, action))
    }

    fn after_receive_interest(&self, ctx: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        self.decide(ctx).unwrap()
    }

    fn after_receive_data(&self, _ctx: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        SmallVec::new()
    }

    fn on_nack(&self, ctx: &StrategyContext<'_>, reason: NackReason) -> ForwardingAction {
        let action = match Self::classify(ctx) {
            AutoChoice::FanoutSync | AutoChoice::FanoutRoute => self.multicast.on_nack(ctx, reason),
            AutoChoice::NdrRouteFree | AutoChoice::AdhocRelay => ForwardingAction::Nack(reason),
            AutoChoice::HintedUnicast | AutoChoice::Measured => self.measured.on_nack(ctx, reason),
        };
        // Option B fallback: if a specific wired route Nacks with no wired
        // backup left, try the local NDR face once (unless hinted/suppressed).
        if matches!(action, ForwardingAction::Nack(_))
            && let Some(ndr) = ctx.ndr_face
            && !ctx.hinted
            && !ctx.tried_faces.contains(&ndr)
            && !ctx.suppressed_faces.contains(&ndr)
            && ctx.in_face != ndr
        {
            return ForwardingAction::Forward(smallvec![ndr]);
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{FibEntry, FibNexthop};
    use crate::measurements::MeasurementsTable;
    use ndn_signals_core::NoSignals;
    use ndn_transport::AnyMap;

    fn n(uri: &str) -> Arc<Name> {
        Arc::new(uri.parse().unwrap())
    }

    fn make_ctx<'a>(
        name: &'a Arc<Name>,
        in_face: FaceId,
        fib: Option<&'a FibEntry>,
        measurements: &'a MeasurementsTable,
        ext: &'a AnyMap,
        rt: &'a Arc<dyn ndn_runtime::Runtime>,
    ) -> StrategyContext<'a> {
        StrategyContext {
            name,
            in_face,
            in_face_link_type: LinkType::PointToPoint,
            fib_entry: fib,
            matched_root: false,
            hinted: false,
            ndr_face: None,
            pit_token: None,
            tried_faces: &[],
            suppressed_faces: &[],
            entry_retx_suppressed: false,
            measurements,
            signals: &NoSignals,
            extensions: ext,
            runtime: rt,
        }
    }

    #[test]
    fn sync_and_svs_keywords_multicast_on_non_root_route() {
        let strat = AutoStrategy::new();
        let m = MeasurementsTable::new();
        let ext = AnyMap::new();
        let rt = ndn_runtime::default_runtime();
        let fib = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(1),
                cost: 10,
            },
            FibNexthop {
                face_id: FaceId(2),
                cost: 20,
            },
        ]);

        for uri in [
            "/alice/32=sync/notes",
            "/alice/32=trust-context/32=sync",
            "/net/32=dv/32=pfx/32=svs/v=1",
        ] {
            let name = n(uri);
            let ctx = make_ctx(&name, FaceId(9), Some(&fib), &m, &ext, &rt);
            assert_eq!(AutoStrategy::classify(&ctx), AutoChoice::FanoutSync);
            assert!(matches!(
                strat.decide(&ctx).unwrap().as_slice(),
                [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(1), FaceId(2)]
            ));
        }
    }

    #[test]
    fn sync_keyword_never_fans_out_on_catch_all_root_route() {
        let strat = AutoStrategy::new();
        let m = MeasurementsTable::new();
        let ext = AnyMap::new();
        let rt = ndn_runtime::default_runtime();
        let fib = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(1),
                cost: 10,
            },
            FibNexthop {
                face_id: FaceId(2),
                cost: 20,
            },
        ]);
        let name = n("/attacker/32=sync/flood");
        let mut ctx = make_ctx(&name, FaceId(9), Some(&fib), &m, &ext, &rt);
        ctx.matched_root = true;

        assert_eq!(AutoStrategy::classify(&ctx), AutoChoice::Measured);
        assert!(matches!(
            strat.decide(&ctx).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(1)]
        ));
    }

    #[test]
    fn route_fanout_flag_multicasts_custom_prefix_unless_root() {
        let strat = AutoStrategy::new();
        let m = MeasurementsTable::new();
        let ext = AnyMap::new();
        let rt = ndn_runtime::default_runtime();
        let mut fib = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(1),
                cost: 10,
            },
            FibNexthop {
                face_id: FaceId(2),
                cost: 20,
            },
        ]);
        fib.fanout = true;

        let name = n("/custom/chat/room1");
        let ctx = make_ctx(&name, FaceId(9), Some(&fib), &m, &ext, &rt);
        assert_eq!(AutoStrategy::classify(&ctx), AutoChoice::FanoutRoute);
        assert!(matches!(
            strat.decide(&ctx).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(1), FaceId(2)]
        ));

        let mut root_ctx = make_ctx(&name, FaceId(9), Some(&fib), &m, &ext, &rt);
        root_ctx.matched_root = true;
        assert_eq!(AutoStrategy::classify(&root_ctx), AutoChoice::Measured);
        assert!(matches!(
            strat.decide(&root_ctx).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(1)]
        ));
    }

    #[test]
    fn forwarding_hint_forces_unicast_even_for_sync_name() {
        let strat = AutoStrategy::new();
        let m = MeasurementsTable::new();
        let ext = AnyMap::new();
        let rt = ndn_runtime::default_runtime();
        let fib = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(1),
                cost: 10,
            },
            FibNexthop {
                face_id: FaceId(2),
                cost: 20,
            },
        ]);
        let name = n("/alice/32=sync/notes");
        let mut ctx = make_ctx(&name, FaceId(9), Some(&fib), &m, &ext, &rt);
        ctx.hinted = true;

        assert_eq!(AutoStrategy::classify(&ctx), AutoChoice::HintedUnicast);
        assert!(matches!(
            strat.decide(&ctx).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(1)]
        ));
    }

    #[test]
    fn adhoc_radio_relays_out_in_face_only_when_no_other_nexthop() {
        let strat = AutoStrategy::new();
        let m = MeasurementsTable::new();
        let ext = AnyMap::new();
        let rt = ndn_runtime::default_runtime();
        let name = n("/sensors/temp/v=1");

        // Single-radio relay: only nexthop is the ad-hoc in_face -> re-radiates.
        let relay_fib = FibEntry::new(vec![FibNexthop {
            face_id: FaceId(7),
            cost: 10,
        }]);
        let mut ctx = make_ctx(&name, FaceId(7), Some(&relay_fib), &m, &ext, &rt);
        ctx.in_face_link_type = LinkType::AdHoc;
        assert_eq!(AutoStrategy::classify(&ctx), AutoChoice::AdhocRelay);
        assert!(matches!(
            strat.decide(&ctx).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(7)]
        ));

        // Multi-homed gateway (ad-hoc radio + wired uplink): prefers wired uplink.
        let gw_fib = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(7),
                cost: 10,
            },
            FibNexthop {
                face_id: FaceId(2),
                cost: 20,
            },
        ]);
        let mut gw_ctx = make_ctx(&name, FaceId(7), Some(&gw_fib), &m, &ext, &rt);
        gw_ctx.in_face_link_type = LinkType::AdHoc;
        assert_eq!(AutoStrategy::classify(&gw_ctx), AutoChoice::Measured);
        assert!(matches!(
            strat.decide(&gw_ctx).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(2)]
        ));
    }

    #[test]
    fn adhoc_fanout_includes_in_face_and_respects_suppression() {
        let strat = AutoStrategy::new();
        let m = MeasurementsTable::new();
        let ext = AnyMap::new();
        let rt = ndn_runtime::default_runtime();
        let name = n("/mesh/32=sync/state");
        let fib = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(7),
                cost: 10,
            },
            FibNexthop {
                face_id: FaceId(2),
                cost: 20,
            },
        ]);
        let mut ctx = make_ctx(&name, FaceId(7), Some(&fib), &m, &ext, &rt);
        ctx.in_face_link_type = LinkType::AdHoc;
        assert_eq!(AutoStrategy::classify(&ctx), AutoChoice::FanoutSync);
        assert!(matches!(
            strat.decide(&ctx).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(7), FaceId(2)]
        ));

        let suppressed = [FaceId(7), FaceId(2)];
        ctx.suppressed_faces = &suppressed;
        assert!(matches!(
            strat.decide(&ctx).unwrap().as_slice(),
            [ForwardingAction::Suppress]
        ));
    }

    #[test]
    fn ndr_face_routes_free_and_joins_hybrid_gateway_unless_hinted() {
        let strat = AutoStrategy::new();
        let m = MeasurementsTable::new();
        let ext = AnyMap::new();
        let rt = ndn_runtime::default_runtime();
        let name = n("/mesh/doc/v=1");
        let ndr = FaceId(42);

        // Zero FIB routes: NDR-MAC-010 sends onto the NDR face route-free.
        let mut route_free = make_ctx(&name, FaceId(1), None, &m, &ext, &rt);
        route_free.ndr_face = Some(ndr);
        assert_eq!(
            AutoStrategy::classify(&route_free),
            AutoChoice::NdrRouteFree
        );
        assert!(matches!(
            strat.decide(&route_free).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [ndr]
        ));

        // Hybrid gateway: Interest arriving ON ndr relays back onto ndr AND uses wired uplink.
        let wired_fib = FibEntry::new(vec![FibNexthop {
            face_id: FaceId(2),
            cost: 10,
        }]);
        let mut gw_relay = make_ctx(&name, ndr, Some(&wired_fib), &m, &ext, &rt);
        gw_relay.in_face_link_type = LinkType::AdHoc;
        gw_relay.ndr_face = Some(ndr);
        assert!(matches!(
            strat.decide(&gw_relay).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(2), ndr]
        ));

        // Hybrid gateway (Option B): local/wired Interest matching a SPECIFIC
        // non-root wired route stays unicast on wired (does not blast radio).
        let mut gw_wired = make_ctx(&name, FaceId(1), Some(&wired_fib), &m, &ext, &rt);
        gw_wired.ndr_face = Some(ndr);
        assert!(matches!(
            strat.decide(&gw_wired).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(2)]
        ));

        // If that specific wired route Nacks with no wired backup left, fall back to ndr.
        let tried_wired = [FaceId(2)];
        let mut gw_nack = make_ctx(&name, FaceId(2), Some(&wired_fib), &m, &ext, &rt);
        gw_nack.ndr_face = Some(ndr);
        gw_nack.tried_faces = &tried_wired;
        assert!(matches!(
            strat.on_nack(&gw_nack, NackReason::NoRoute),
            ForwardingAction::Forward(faces) if faces.as_slice() == [ndr]
        ));

        // Catch-all root `/` route STILL includes ndr for local radio discovery.
        let mut gw_root = make_ctx(&name, FaceId(1), Some(&wired_fib), &m, &ext, &rt);
        gw_root.ndr_face = Some(ndr);
        gw_root.matched_root = true;
        assert!(matches!(
            strat.decide(&gw_root).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(2), ndr]
        ));

        // Hinted Interest stays unicast toward its delegation (does not flood NDR).
        let mut hinted = make_ctx(&name, FaceId(1), Some(&wired_fib), &m, &ext, &rt);
        hinted.ndr_face = Some(ndr);
        hinted.hinted = true;
        assert!(matches!(
            strat.decide(&hinted).unwrap().as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(2)]
        ));
    }
}
