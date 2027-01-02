//! Adaptive best-route strategy that blends the static `LinkProfile` cost prior
//! with live measured signals.

use std::sync::Arc;

use bytes::Bytes;
use smallvec::{SmallVec, smallvec};

use ndn_packet::{Name, NameComponent};
use ndn_signals_core::CongestionLevel;
use ndn_transport::{FaceId, ForwardingAction, NackReason};

use crate::{ErasedStrategy, Strategy, StrategyContext, register_strategy};

register_strategy!(
    MEASURED_REG,
    b"measured",
    1,
    || Arc::new(MeasuredStrategy::new()) as Arc<dyn ErasedStrategy>,
);

/// **Measured best-route**: rank FIB nexthops by a blend of the static
/// per-face cost (the [`LinkProfile`](ndn_transport::LinkProfile) prior) and
/// live measurement — prefix-level EWMA RTT ([`MeasurementsTable`]) plus per-face
/// [`LinkSignals`] (link RTT, throughput, congestion, retransmit rate, RSSI),
/// then forward on the best.
///
/// With no signals yet it reduces to pure static cost, so it behaves exactly
/// like [`BestRouteStrategy`] on a cold link and adapts as measurements accrue.
/// Used on the per-peer `/ndn/node/<id>` routes: a phone prefers a warm Wi-Fi
/// Aware **NDP** (low static cost + good RTT) over BLE, but shifts off the NDP if
/// it degrades (rising RTT / congestion / retransmits) even though its static
/// cost is lower — the dynamic counterpart to the cost-only `BestRoute`.
///
/// [`BestRouteStrategy`]: crate::BestRouteStrategy
/// [`LinkSignals`]: ndn_signals_core::LinkSignals
/// [`MeasurementsTable`]: crate::MeasurementsTable
pub struct MeasuredStrategy {
    name: Name,
}

impl MeasuredStrategy {
    /// `/localhost/nfd/strategy/measured/v=1`.
    pub fn strategy_name() -> Name {
        Name::from_components([
            NameComponent::generic(Bytes::from_static(b"localhost")),
            NameComponent::generic(Bytes::from_static(b"nfd")),
            NameComponent::generic(Bytes::from_static(b"strategy")),
            NameComponent::generic(Bytes::from_static(b"measured")),
        ])
        .append_version(1)
    }

    pub fn new() -> Self {
        Self {
            name: Self::strategy_name(),
        }
    }

    /// After this idle window without fresh RTT samples on a face, its RTT
    /// penalty decays linearly back toward the static cost prior so a healed
    /// primary link recovers automatically with zero extra probe traffic.
    pub const RTT_DECAY_START_NS: u64 = crate::measurements::RTT_DECAY_START_NS;
    /// Idle duration at which the stale RTT penalty has fully decayed to 0.
    pub const RTT_DECAY_END_NS: u64 = crate::measurements::RTT_DECAY_END_NS;
    /// Healthy RTT floor (100 ms): links responding at or below this floor
    /// incur zero penalty so proven-live links never lose to unmeasured or
    /// black-holed equal-cost nexthops; only degraded RTT above the floor adds
    /// +1 cost point per 10 ms.
    pub const RTT_HEALTHY_FLOOR_NS: f64 = 100_000_000.0;

    /// Cost score for a nexthop — **lower is better**. The static cost is the
    /// prior; measured signals adjust it (all in the same small "cost point"
    /// units as `LinkProfile`, so e.g. a 200 ms RTT (+20) can outweigh the
    /// 40-point static gap between Wi-Fi Aware and BLE). Saturates at 0.
    fn score(
        &self,
        ctx: &StrategyContext<'_>,
        measurement: Option<&crate::measurements::MeasurementsEntry>,
        face_id: FaceId,
        static_cost: u32,
    ) -> i64 {
        let mut s = static_cost as i64;

        // Prefix-level EWMA RTT (the forwarder's own round-trip measurement):
        // +1 point per 10 ms, decaying linearly toward 0 after 30 s idle.
        if let Some(entry) = measurement
            && let Some(rtt) = entry.rtt_per_face.get(&face_id)
        {
            let raw_penalty = (rtt.srtt_ns - Self::RTT_HEALTHY_FLOOR_NS).max(0.0) / 1.0e7;
            let decayed = if rtt.last_updated_ns > 0 {
                let idle = ctx.runtime.unix_nanos().saturating_sub(rtt.last_updated_ns);
                if idle <= Self::RTT_DECAY_START_NS {
                    raw_penalty
                } else if idle >= Self::RTT_DECAY_END_NS {
                    0.0
                } else {
                    let rem = (Self::RTT_DECAY_END_NS - idle) as f64;
                    let span = (Self::RTT_DECAY_END_NS - Self::RTT_DECAY_START_NS) as f64;
                    raw_penalty * (rem / span)
                }
            } else {
                raw_penalty
            };
            s += decayed as i64;
        }

        // Per-face link signals (what the radio/backend can read).
        if let Some(sig) = ctx.signals.link(face_id) {
            if let Some(rtt_ms) = sig.observed_rtt_ms {
                s += (rtt_ms / 10.0) as i64;
            }
            if let Some(tput) = sig.observed_tput_bps {
                s -= (tput / 1_000_000) as i64; // -1 point per Mbps
            }
            if let Some(rx) = sig.retransmit_rate {
                s += (rx * 100.0) as i64; // 0.0..=1.0 → 0..100
            }
            s += match sig.congestion {
                Some(CongestionLevel::High) => 100,
                Some(CongestionLevel::Medium) => 20,
                _ => 0,
            };
            if let Some(rssi) = sig.rssi_dbm {
                // Penalise weak signal: nothing down to -60 dBm, then ramp.
                let weak = (-(rssi as i64)) - 60;
                if weak > 0 {
                    s += weak;
                }
            }
        }

        s.max(0)
    }

    /// Untried nexthops (excluding `in_face` and `tried_faces`) sorted
    /// best-first by [`Self::score`]. When `allow_wrap` is true (retransmission
    /// liveness on `decide`), falls back to all non-`in_face` nexthops once
    /// every upstream has been tried.
    fn ranked(&self, ctx: &StrategyContext<'_>, allow_wrap: bool) -> SmallVec<[FaceId; 4]> {
        let Some(fib) = ctx.fib_entry else {
            return SmallVec::new();
        };
        let untried = fib.nexthops_excluding_any(ctx.in_face, ctx.tried_faces);
        let candidates = if untried.is_empty() && allow_wrap {
            fib.nexthops_excluding(ctx.in_face)
        } else {
            untried
        };
        let measurement = ctx.measurements.get_lpm(ctx.name);
        let mut scored: SmallVec<[(i64, FaceId); 4]> = candidates
            .iter()
            .map(|nh| {
                (
                    self.score(ctx, measurement.as_ref(), nh.face_id, nh.cost),
                    nh.face_id,
                )
            })
            .collect();
        scored.sort_by_key(|(s, _)| *s);
        scored.into_iter().map(|(_, f)| f).collect()
    }
}

impl Default for MeasuredStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl Strategy for MeasuredStrategy {
    fn name(&self) -> &Name {
        &self.name
    }

    fn decide(&self, ctx: &StrategyContext<'_>) -> Option<SmallVec<[ForwardingAction; 2]>> {
        if ctx.fib_entry.is_none() {
            return Some(smallvec![ForwardingAction::Nack(NackReason::NoRoute)]);
        }
        if ctx.entry_retx_suppressed {
            return Some(smallvec![ForwardingAction::Suppress]);
        }
        match self.ranked(ctx, true).first() {
            Some(&face_id) => Some(smallvec![ForwardingAction::Forward(smallvec![face_id])]),
            None => Some(smallvec![ForwardingAction::Nack(NackReason::NoRoute)]),
        }
    }

    fn after_receive_interest(&self, ctx: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        self.decide(ctx).unwrap()
    }

    fn after_receive_data(&self, _ctx: &StrategyContext<'_>) -> SmallVec<[ForwardingAction; 2]> {
        SmallVec::new()
    }

    /// On Nack, exclude the nacking upstream and every upstream already tried
    /// for this PIT entry (D.09), then retry on the next-best nexthop;
    /// propagate downstream if none remain.
    fn on_nack(&self, ctx: &StrategyContext<'_>, reason: NackReason) -> ForwardingAction {
        match self.ranked(ctx, false).first() {
            Some(&face_id) => ForwardingAction::Forward(smallvec![face_id]),
            None => ForwardingAction::Nack(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{FibEntry, FibNexthop};
    use crate::measurements::MeasurementsTable;
    use crate::signals::SignalsTable;
    use ndn_signals_core::{LinkSignals, SignalStore};

    fn ctx_with<'a>(
        name: &'a Arc<Name>,
        fib: &'a FibEntry,
        signals: &'a SignalsTable,
        measurements: &'a MeasurementsTable,
        rt: &'a Arc<dyn ndn_runtime::Runtime>,
        ext: &'a ndn_transport::AnyMap,
    ) -> StrategyContext<'a> {
        StrategyContext {
            name,
            in_face: FaceId(0),
            in_face_link_type: ndn_transport::LinkType::PointToPoint,
            fib_entry: Some(fib),
            matched_root: false,
            hinted: false,
            ndr_face: None,
            pit_token: None,
            tried_faces: &[],
            suppressed_faces: &[],
            entry_retx_suppressed: false,
            measurements,
            signals,
            extensions: ext,
            runtime: rt,
        }
    }

    #[test]
    fn cold_link_falls_back_to_static_cost() {
        // No signals → pick the lowest static cost (like BestRoute).
        let name: Arc<Name> = Arc::new("/ndn/node/peer".parse().unwrap());
        let fib = FibEntry {
            fanout: false,
            nexthops: vec![
                FibNexthop {
                    face_id: FaceId(8),
                    cost: 20,
                }, // NAN
                FibNexthop {
                    face_id: FaceId(11),
                    cost: 10,
                }, // NDP
                FibNexthop {
                    face_id: FaceId(9),
                    cost: 50,
                }, // BLE
            ],
        };
        let signals = SignalsTable::new();
        let measurements = MeasurementsTable::new();
        let rt: Arc<dyn ndn_runtime::Runtime> = ndn_runtime::default_runtime();
        let ext = ndn_transport::AnyMap::new();
        let s = MeasuredStrategy::new();
        assert_eq!(
            s.ranked(
                &ctx_with(&name, &fib, &signals, &measurements, &rt, &ext),
                true
            )
            .first()
            .copied(),
            Some(FaceId(11))
        );
    }

    #[test]
    fn degraded_cheap_face_loses_to_a_healthy_dearer_one() {
        // The cheap NDP face (cost 10) is congested + high-RTT; the dearer BLE
        // face (cost 50) is clean → BLE should win.
        let name: Arc<Name> = Arc::new("/ndn/node/peer".parse().unwrap());
        let fib = FibEntry {
            fanout: false,
            nexthops: vec![
                FibNexthop {
                    face_id: FaceId(11),
                    cost: 10,
                }, // NDP, degraded
                FibNexthop {
                    face_id: FaceId(9),
                    cost: 50,
                }, // BLE, clean
            ],
        };
        let signals = SignalsTable::new();
        signals.set_link(
            FaceId(11),
            LinkSignals {
                observed_rtt_ms: Some(800.0),
                congestion: Some(CongestionLevel::High),
                ..LinkSignals::default()
            },
        );
        let measurements = MeasurementsTable::new();
        let rt: Arc<dyn ndn_runtime::Runtime> = ndn_runtime::default_runtime();
        let ext = ndn_transport::AnyMap::new();
        let s = MeasuredStrategy::new();
        assert_eq!(
            s.ranked(
                &ctx_with(&name, &fib, &signals, &measurements, &rt, &ext),
                true
            )
            .first()
            .copied(),
            Some(FaceId(9)),
            "a congested 800ms NDP should lose to a clean BLE despite lower static cost",
        );
    }

    #[test]
    fn suppressed_retransmission_returns_suppress_and_on_nack_skips_tried_faces() {
        let name: Arc<Name> = Arc::new("/demo/item".parse().unwrap());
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
        let signals = SignalsTable::new();
        let measurements = MeasurementsTable::new();
        let rt: Arc<dyn ndn_runtime::Runtime> = ndn_runtime::default_runtime();
        let ext = ndn_transport::AnyMap::new();
        let s = MeasuredStrategy::new();

        // Suppressed retransmission must return Suppress without trying face 2.
        let mut ctx = ctx_with(&name, &fib, &signals, &measurements, &rt, &ext);
        ctx.entry_retx_suppressed = true;
        assert!(matches!(
            s.decide(&ctx).unwrap().as_slice(),
            [ForwardingAction::Suppress]
        ));

        // D.09 failover: if face 1 was tried and nacked, fail over to face 2;
        // once both are tried, propagate Nack instead of ping-ponging.
        let tried_one = [FaceId(1)];
        let mut nack_ctx = ctx_with(&name, &fib, &signals, &measurements, &rt, &ext);
        nack_ctx.in_face = FaceId(1);
        nack_ctx.tried_faces = &tried_one;
        assert!(matches!(
            s.on_nack(&nack_ctx, NackReason::NoRoute),
            ForwardingAction::Forward(faces) if faces.as_slice() == [FaceId(2)]
        ));

        let tried_both = [FaceId(1), FaceId(2)];
        nack_ctx.in_face = FaceId(2);
        nack_ctx.tried_faces = &tried_both;
        assert!(matches!(
            s.on_nack(&nack_ctx, NackReason::Congestion),
            ForwardingAction::Nack(NackReason::Congestion)
        ));
    }

    #[test]
    fn rtt_penalty_uses_lpm_and_decays_after_idle_window() {
        use ndn_runtime::{BoxFuture, Now, Runtime, Sleep, Spawn};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::Duration;

        struct FakeClock(AtomicU64);
        impl Spawn for FakeClock {
            fn spawn(&self, _: BoxFuture) {}
        }
        impl Sleep for FakeClock {
            fn sleep(&self, _: Duration) -> BoxFuture {
                Box::pin(std::future::ready(()))
            }
        }
        impl Now for FakeClock {
            fn now(&self) -> ndn_runtime::Instant {
                ndn_runtime::Instant::now()
            }
            fn unix_nanos(&self) -> u64 {
                self.0.load(Ordering::Relaxed)
            }
        }
        impl Runtime for FakeClock {}

        let clock = Arc::new(FakeClock(AtomicU64::new(1_000_000_000_000)));
        let rt: Arc<dyn ndn_runtime::Runtime> = clock.clone();
        let fib_prefix: Arc<Name> = Arc::new("/notes".parse().unwrap());
        let seg_name: Arc<Name> = Arc::new("/notes/v=1/seg=42".parse().unwrap());
        let fib = FibEntry::new(vec![
            FibNexthop {
                face_id: FaceId(1),
                cost: 10,
            }, // cheaper primary
            FibNexthop {
                face_id: FaceId(2),
                cost: 25,
            }, // backup
        ]);
        let signals = SignalsTable::new();
        let measurements = MeasurementsTable::new();
        let ext = ndn_transport::AnyMap::new();
        let s = MeasuredStrategy::new();

        // Record 500ms RTT spike on face 1 under FIB prefix `/notes` at t=0.
        let t0 = clock.unix_nanos();
        measurements.update_rtt_at(fib_prefix, FaceId(1), 500_000_000.0, t0);

        // Immediately (idle = 0s): LPM hits `/notes`; face 1 scores 10+50=60 > face 2 (25).
        assert!(matches!(
            s.decide(&ctx_with(&seg_name, &fib, &signals, &measurements, &rt, &ext))
                .unwrap()
                .as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(2)]
        ));

        // At 25s idle (before 30s decay start): face 2 still wins.
        clock.0.store(t0 + 25_000_000_000, Ordering::Relaxed);
        assert!(matches!(
            s.decide(&ctx_with(&seg_name, &fib, &signals, &measurements, &rt, &ext))
                .unwrap()
                .as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(2)]
        ));

        // At 60s idle: face 1's stale RTT penalty has decayed back to 0 -> primary recovers.
        clock.0.store(t0 + 60_000_000_000, Ordering::Relaxed);
        assert!(matches!(
            s.decide(&ctx_with(&seg_name, &fib, &signals, &measurements, &rt, &ext))
                .unwrap()
                .as_slice(),
            [ForwardingAction::Forward(faces)] if faces.as_slice() == [FaceId(1)]
        ));
    }
}
