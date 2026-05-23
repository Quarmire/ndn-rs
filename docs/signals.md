# Cross-layer signals

Forwarding strategies in ndn-rs can read **cross-layer signals** — external,
environmental inputs such as radio link quality (RSSI, SNR, congestion) and
node state (GPS position, heading, battery). This document is the canonical
taxonomy and trait contract. It is an **ndn-rs API spec, not an NDN wire-format
change**: signals are local inputs to decisions, not packet fields.

## Signals vs. measurements

Two distinct cross-layer inputs, kept separate on purpose:

- **Measurements** (`ndn-strategy` `MeasurementsTable`) — *derived from observed
  NDN traffic*: per-prefix RTT (EWMA) and satisfaction ratio. Canonical, the NFD
  `MeasurementsAccessor` analog.
- **Signals** (`ndn-signals-core`) — *external/environmental*: RSSI, SNR,
  congestion, GPS, battery. New first-class subsystem.

A strategy may use both. CCLF (`ndn-strategy-cclf`) uses signals.

## Taxonomy (`ndn-signals-core`)

`no_std`, no-alloc, `Copy` types. All metrics are `Option` — a backend provides
what it can read — and every reading carries a monotonic `updated_ms` stamp.

**`LinkSignals`** (per-face, hop-local):

| Field | Type | Unit |
|---|---|---|
| `rssi_dbm` | `Option<i8>` | dBm |
| `snr_db` | `Option<i8>` | dB |
| `retransmit_rate` | `Option<f32>` | `0.0..=1.0` |
| `congestion` | `Option<CongestionLevel>` | Low / Medium / High (NDNLP-mark aligned) |
| `observed_rtt_ms` | `Option<f32>` | ms (link-level) |
| `observed_tput_bps` | `Option<u32>` | bits/s |
| `updated_ms` | `u32` | monotonic ms |

**`NodeSignals`** (node-scoped, or per-neighbor when learned via NDN):
`position: Option<GeoPos>`, `heading_cdeg`, `speed_cms`, `battery_pct`,
`clock_ms`, `updated_ms`. **`GeoPos`** is integer-only (`lat_e7`, `lon_e7`
degrees ×1e7; `alt_cm`) — no float/trig, usable on the bare-metal floor —
with a `planar_dist2` monotonic distance proxy for "which nexthop is closer?".

## Traits

```rust
pub trait SignalView<F: Copy + Eq> {
    fn link(&self, face: F) -> Option<LinkSignals>;
    fn node(&self) -> NodeSignals;
    fn neighbor(&self, face: F) -> Option<NodeSignals>;
}
pub trait SignalStore<F: Copy + Eq>: SignalView<F> {
    fn set_link(&self, face: F, signals: LinkSignals);
    fn set_node(&self, signals: NodeSignals);
    fn set_neighbor(&self, face: F, signals: NodeSignals);
}
```

`SignalView` is the platform-neutral **input surface** a decision reads;
`SignalStore` is the **push** side a source writes. Generic over the engine
face-id type (`FaceId` native, `u8` embedded). `NoSignals` is a zero-cost view
(everything absent) — the default, keeping signal-agnostic forwarders identical.

Per-engine stores: `ndn_strategy::SignalsTable` (native/wasm; `DashMap` /
`Mutex<HashMap>`) and `ndn_embedded::SignalTable<N>` (heapless, no-alloc).

## Sources and backends (`ndn-signal-sources`)

Signals are **push, not pull** — a driver loop polls a source on a cadence and
the source pushes into the store; the forwarding hot path never blocks. A
*source* is decoupled from its *backend* (the hardware/JS/mock) so it is
reusable across strategies and platforms:

- `RadioMetricsSource<B: RadioBackend>` → `LinkSignals`
- `LocationSource<B: LocationBackend>` → `NodeSignals`

Backends: `FixedLocationBackend` (stationary), `SharedLocationBackend` +
`LocationHandle` (async/browser-geolocation push), and `Mock*` backends for
tests. Register on the native engine with `EngineBuilder::signal_source(...)`,
which spawns a background driver that feeds the shared `SignalsTable`.

## Local telemetry vs. named data

RSSI / SNR / own-position are **local** inputs and never travel on the NDN wire
as a side channel — NDN stays content-centric and location-independent. A
*neighbor's* position that is legitimately shared travels as ordinary named,
signed Data (via a discovery/neighbor protocol) and is cached under
`SignalView::neighbor`.

## Observability

The read-only dataset `/localhost/nfd/faces/link-quality` returns the current
per-face `LinkSignals`. It is **ndn-rs-local, not an NFD dataset** (TLV codes in
the application range); it is a public (unsigned-readable) telemetry surface for
dashboards and operators.

## Using signals in a strategy

See the [Writing a strategy](wiki/src/guides/writing-a-strategy.md) guide. In
short: native strategies read `ctx.signals`; embedded/measured strategies share
one pure decision kernel across platforms (e.g. `ndn_strategy_cclf::cclf_decide`).
