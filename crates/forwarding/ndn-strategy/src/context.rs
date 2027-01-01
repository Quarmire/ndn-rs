use std::sync::Arc;

use ndn_packet::Name;
use ndn_runtime::Runtime;
use ndn_signals_core::{GeoPos, SignalView};
use ndn_store::PitToken;
use ndn_transport::{AnyMap, FaceId, LinkType};

use crate::MeasurementsTable;

/// Previous-hop geographic position (NDNLPv2 A-LAL PL header), surfaced
/// per-Interest in [`StrategyContext::extensions`] for geographic strategies
/// (CCLF Location Score). The previous hop is whoever forwarded this Interest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrevHopLocation(pub GeoPos);

/// Destination/data geographic position (NDNLPv2 A-LAL DL header), surfaced
/// per-Interest in [`StrategyContext::extensions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataLocation(pub GeoPos);

#[derive(Clone, Copy, Debug)]
pub struct FibNexthop {
    pub face_id: FaceId,
    pub cost: u32,
}

#[derive(Clone, Debug, Default)]
pub struct FibEntry {
    pub nexthops: Vec<FibNexthop>,
    /// Local-only fan-out hint propagated from RIB `route_flags::FANOUT` or
    /// `Fib::set_fanout`.
    pub fanout: bool,
}

impl FibEntry {
    pub fn new(nexthops: Vec<FibNexthop>) -> Self {
        Self {
            nexthops,
            fanout: false,
        }
    }

    /// Split-horizon: exclude a specific face.
    pub fn nexthops_excluding(&self, exclude: FaceId) -> Vec<FibNexthop> {
        self.nexthops
            .iter()
            .copied()
            .filter(|n| n.face_id != exclude)
            .collect()
    }

    /// Split-horizon plus tried-upstream exclusion: drop `exclude` (the
    /// incoming face) and every face in `tried` (upstreams this PIT entry
    /// already forwarded to). Used for D.09 failover — pick an upstream not
    /// yet tried for this Interest, so a Nack or retransmission moves to a
    /// fresh path instead of ping-ponging between two mutually-nacking hops.
    pub fn nexthops_excluding_any(&self, exclude: FaceId, tried: &[FaceId]) -> Vec<FibNexthop> {
        self.nexthops
            .iter()
            .copied()
            .filter(|n| n.face_id != exclude && !tried.contains(&n.face_id))
            .collect()
    }
}

/// Immutable view of engine state provided to strategy methods.
pub struct StrategyContext<'a> {
    pub name: &'a Arc<Name>,
    pub in_face: FaceId,
    /// Link type of `in_face` (`AdHoc` allows re-radiation on shared radios).
    pub in_face_link_type: LinkType,
    pub fib_entry: Option<&'a FibEntry>,
    /// True when `fib_entry` came from the catch-all root `/` entry (depth 0).
    pub matched_root: bool,
    /// True when the Interest is being routed via a `ForwardingHint` delegation.
    pub hinted: bool,
    /// Live `FaceKind::Ndr` face on this forwarder, if mounted (`NDR-MAC-010`:
    /// route-free egress & relay across the shared NDR radio neighborhood).
    pub ndr_face: Option<FaceId>,
    pub pit_token: Option<PitToken>,
    /// Upstreams this PIT entry already forwarded to (its out-record faces).
    /// Empty on the first forward; populated when the strategy reconsiders an
    /// Interest (Nack failover, retransmission re-forward) so it can pick an
    /// untried nexthop. See [`FibEntry::nexthops_excluding_any`].
    pub tried_faces: &'a [FaceId],
    /// Upstreams inside their per-upstream retransmission-suppression window
    /// (NFD `RetxSuppressionExponential::decidePerUpstream`). A fan-out
    /// strategy must skip these: without the gate every consumer
    /// retransmission is re-sent to every nexthop with no backoff, which on a
    /// shared medium is pure airtime amplification.
    pub suppressed_faces: &'a [FaceId],
    /// Whether the whole PIT entry is inside its suppression window (NFD
    /// `decidePerPitEntry`, exponential: 10 ms x2 up to 250 ms). A
    /// single-upstream strategy should forward nothing while this holds.
    pub entry_retx_suppressed: bool,
    pub measurements: &'a MeasurementsTable,
    /// External/environmental signals (RSSI, SNR, GPS, …) pushed by signal
    /// sources. The canonical cross-layer input surface — read via
    /// [`SignalView::link`] / [`SignalView::node`] / [`SignalView::neighbor`].
    /// `&NoSignals` when no source is installed.
    pub signals: &'a (dyn SignalView<FaceId> + Send + Sync),
    /// Open-ended cross-layer DTOs from `ContextEnricher`s. Prefer
    /// [`Self::signals`] for known metrics; this slot is for experimental data.
    pub extensions: &'a AnyMap,
    /// Platform-agnostic spawn/sleep handle used by
    /// [`crate::Strategy::schedule`].
    pub runtime: &'a Arc<dyn Runtime>,
}
