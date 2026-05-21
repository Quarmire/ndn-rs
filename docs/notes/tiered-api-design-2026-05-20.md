# Tiered API design (Phase 3 deliverable)

**Status:** Phase-3 design doc. Authoritative inventory + decision log
for the v0.1.0 public API split. Phase 4 (wiki rewrite) consumes this
verbatim.

**Inputs:**

- `docs/notes/refactorability-assessment-2026-05-20.md` §1
- `docs/notes/architecture-gap-inventory-2026-05-20.md` (ARCH-1 … ARCH-20)
- `docs/notes/phase2-design-sketches-2026-05-20.md` (S1 … S20)

**Scope:** what the three tiers export, what is deliberately not
exported, and which Phase-3 surface ties back to which reference
implementation on disk under `~/Documents/Dev/`.

This doc is descriptive of the API as Phase 3 ships it. Items still
to land in Phase 3 itself (the umbrella crate, `fetch_object`,
`experimental-instrument` feature, examples) are marked **PENDING**
inline.

---

## 1. The three tiers

| Tier | Audience | "5-minute" promise |
|---|---|---|
| **Develop** | Application authors | "I want to fetch a Data by name, or serve one." |
| **Extend** | Protocol authors | "I want a new routing protocol / strategy / face transport without forking the engine." |
| **Instrument** | Researchers | "I want to observe every packet / inject a strategy / wire two engines back-to-back." |

### Stability guarantees

| Tier | Guarantee |
|------|-----------|
| Develop | Strict SemVer. Breaking changes require a major bump. |
| Extend | Strict SemVer. Breaking changes require a major bump. |
| Instrument | Feature-gated `experimental-instrument`. SemVer applies to the *shape* of the feature surface (it does not disappear at random); individual items inside may move between patch releases. Out-of-feature use must fail to compile, not silently no-op at runtime. |

The tier split is the contract; the crate map below realises it.

---

## 2. Develop tier — what `ndn` exports (PENDING crate)

The Develop tier ships as a single umbrella crate
`crates/spec/ndn-rs-prelude/` (package name `ndn-rs-prelude`,
library name `ndn`) that re-exports a curated slice of `ndn-app`,
`ndn-packet`, and `ndn-security`. **No other workspace crate is a
dependency of `ndn-rs-prelude`.**

> **Package-name decision (2026-05-20).** The unqualified `ndn` name on
> crates.io is held by a 2018-era WIP placeholder at version 0.0.1
> (`https://crates.io/crates/ndn`). The prompt's pre-ratified fallback is
> `ndn-rs-prelude`. The library-name aliasing (`[lib] name = "ndn"`)
> preserves the intended `use ndn::Consumer;` ergonomics — only the
> Cargo.toml dependency line carries the longer name. A future attempt
> to take ownership of the `ndn` crate name is a v0.1.x task.

### 2.1 Inventory

| Re-export | Source path | Purpose |
|---|---|---|
| `Consumer` | `ndn_app::Consumer` (`crates/spec/ndn-app/src/consumer.rs`) | Express Interests; fetch a single Data or a segmented object. |
| `Producer` | `ndn_app::Producer` (`crates/spec/ndn-app/src/producer.rs`) | Register a prefix and serve Data on demand. |
| `KeyChain` | `ndn_app::KeyChain` (`crates/spec/ndn-app/src/security.rs` → `ndn_security::KeyChain`) | Identity / key / cert management; entry point for signing per `SigningInfo`. |
| `Connection` (trait) | `ndn_app::Connection` (`crates/spec/ndn-app/src/connection.rs`) | Trait-object form for "what engine does this app talk to?"; unifies IPC and in-process. |
| `IpcConnection` | `ndn_app::IpcConnection` | Connect to a running `ndn-fwd` via Unix socket. |
| `InProcConnection` | `ndn_app::InProcConnection` | Connect to an embedded engine (mobile / wasm). |
| `Query`, `Queryable` | `ndn_app::queryable::*` | Request/reply primitive (one Interest → one Data). |
| `Subscriber`, `SubscriberConfig`, `Sample` | `ndn_app::subscriber::*` | SVS-style multi-publisher stream subscription. |
| `Responder` | `ndn_app::responder::Responder` | Callback-style producer (one closure → one Data). |
| `AppError` | `ndn_app::error::AppError` | Single error type at the Develop tier boundary. |
| `Name`, `NameComponent` | `ndn_packet::{Name, NameComponent}` | NDN names. |
| `Interest`, `Data`, `NackReason` | `ndn_packet::{Interest, Data, NackReason}` | Decoded packets. |
| `InterestBuilder`, `DataBuilder` | `ndn_packet::encode::{InterestBuilder, DataBuilder}` | Builder-style packet construction. |
| `SigningInfo`, `SignerSelection` | `ndn_security::{SigningInfo, SignerSelection}` | "Sign me with X" descriptor (ARCH-8 / S12). |
| `ValidationPolicy`, `TrustPolicy` | `ndn_security::{ValidationPolicy, TrustPolicy}` | Trust-decision contracts (ARCH-20 / S14). |
| `InsecureTrust`, `StaticTrust`, `LvsTrust`, `HierarchicalPolicy`, `AcceptAllPolicy` | `ndn_security::{...}` | Concrete policies shipped in-tree. |

### 2.2 Prelude

`ndn::prelude` is the minimum surface to write "fetch one Data" or
"serve one Data" without `use` ceremony:

```rust
pub mod prelude {
    pub use crate::{
        AppError, Consumer, KeyChain, Producer,
        Query, Queryable, Subscriber,
        Name, Interest, Data, InterestBuilder, DataBuilder,
    };
}
```

The full Develop-tier types live at the crate root so users opt in
explicitly to `Connection`, `IpcConnection`, etc., when they need them.

### 2.3 Develop-tier 5-minute path

```rust
use ndn::prelude::*;
use ndn::IpcConnection;

#[tokio::main]
async fn main() -> Result<(), AppError> {
    let conn = IpcConnection::connect("/run/nfd/nfd.sock").await?;
    let mut consumer = Consumer::new(conn);
    let data = consumer.fetch("/example/data").await?;
    println!("got {} bytes", data.content().len());
    Ok(())
}
```

The embedded-engine path is one line different (`InProcConnection`
plus an `EngineBuilder` call), but `EngineBuilder` itself lives in
`ndn-engine` — the Develop tier deliberately treats the engine as
opaque.

### 2.4 Decision log — what `ndn` deliberately omits

| Omitted symbol | Why |
|---|---|
| `EngineBuilder` / `WasmEngineBuilder` / `EngineConfig` | The Develop-tier promise is that the engine is opaque. Anyone who needs to *build* an engine has crossed into Extend / Instrument and can `use ndn_engine::EngineBuilder` directly. |
| `Face`, `Transport`, `LinkService`, `FaceKind` | Transport authorship is Extend. |
| `Strategy`, `StrategyContext`, `Strategy::schedule`, `register_strategy!` | Strategy authorship is Extend. The umbrella does not re-export them because most app authors never write a strategy. |
| `RoutingProtocol`, `RoutingHandle`, `RoutingProtocolStatus` | Routing authorship is Extend. |
| `DiscoveryProtocol`, `DiscoveryContext`, `NeighborTable` | Discovery authorship is Extend. |
| `MgmtModule`, `MgmtContext`, `MgmtRouter`, `NotificationStream` | Mgmt extension is Extend. |
| `Fib`, `Pit`, `Cs`, `Rib`, `MeasurementsTable`, `ContextEnricher` | Direct table access is Instrument; gated by `experimental-instrument` (see §4). |
| `CallbackFace`, `InProcFace::new_kind`, `TapFace` | Instrument-tier; gated by `experimental-instrument`. |
| `ContentStore` trait | Custom CS implementations are Extend (currently no third-party CS lives in-tree; this is a v0.1.x gap, see §6). |
| `Validator`, `SafeData`, `CertCache`, `KeyStore`, `TrustSchema` | Security primitives below the `KeyChain` / `SigningInfo` / `TrustPolicy` line are Extend. Most app authors compose with `TrustPolicy`; they do not subclass `Validator`. |
| `NdnConnection` enum | ARCH-16: replaced by the `Connection` trait + `IpcConnection` / `InProcConnection` concrete types. The enum is internal-only. |

### 2.5 Develop-tier API additions in Phase 3

- `Consumer::fetch_object(name)` — RDR-driven segmented fetch.
  Mirrors ndnd `Client.Consume` at `~/Documents/Dev/ndnd/std/object/client_consume.go:22`.
  Consults `<name>/32=metadata`, parses the
  [`rdr::MetaData`](../../crates/spec/ndn-app/src/rdr.rs) payload,
  fetches every segment under the versioned name, reassembles. Shipped.
- `Producer::publish_object(name, content, chunk_size)` — multi-segment
  publish that runs a serve loop answering both the `/32=metadata`
  Interest and the per-segment Interests. Each Data flows through the
  engine pipeline so the CS hook caches segments transparently
  (no Instrument-tier access needed). Mirrors ndnd `Client.Produce` at
  `~/Documents/Dev/ndnd/std/object/client_produce.go:118`. Shipped.

The lower-level `Consumer::fetch_segmented` / `Producer::publish_large`
(no metadata round-trip) remain available for callers that already
know the segment count.

---

## 3. Extend tier — protocol-author surface (settled in Phase 2)

The Extend tier is *not* a single crate. It is the union of public
trait surfaces in the workspace's spec crates. A protocol author
depends on whichever crate hosts the trait they implement.

Phase 2 settled every Extend-tier trait listed below; Phase 3 adds no
new ones. The Phase-3 deliverable for this tier is the audit in §3.4
plus the inventory below.

### 3.1 Trait inventory

| Trait | Crate path | Purpose | In-tree impls |
|---|---|---|---|
| `RoutingProtocol` + `RoutingHandle` | `ndn_engine::routing` (`crates/spec/ndn-engine/src/routing.rs`) | Pluggable routing-plane. Produces a `RoutingProtocolStatus` (ARCH-3 / S3 typed). | `StaticProtocol`, `NlsrProtocol`, `DvProtocol` (in `ndn-routing`). |
| `InstallableProtocol` + `PostBuildQueue` | `ndn_engine::installable` (`crates/spec/ndn-engine/src/installable.rs`) | "Install yourself into an `EngineBuilder`" trait (ARCH-13 / S13). | NLSR, DV, Static, NDNCERT, NDNSD adapter. |
| `Strategy` + `StrategyContext` + `ScheduledEvent` | `ndn_strategy::strategy` (`crates/spec/ndn-strategy/src/strategy.rs:7`) | Forwarding-strategy contract; `schedule()` default method is ARCH-9 / S9. | `BestRouteStrategy`, `MulticastStrategy`, `ComposedStrategy`. |
| `register_strategy!` macro | `ndn_strategy::registry` (`crates/spec/ndn-strategy/src/registry.rs`) | `linkme`-backed strategy registry (ARCH-2 / S2). | All built-in strategies register. |
| `Transport` | `ndn_transport::transport` (`crates/spec/ndn-transport/src/transport.rs`) | Raw byte send/recv. | UDP / TCP / Unix / InProc / Shm / Ether / WebTransport / Bluetooth / Serial / IpcFace. |
| `LinkService` + `LinkServiceFrame` | `ndn_transport::link_service` (`crates/spec/ndn-transport/src/link_service.rs`) | NDNLPv2 framing, IncomingFaceId, congestion-mark policy (ARCH-4 / S4). | `LpLinkService` (default), `PassthroughLinkService`. |
| `Face` = `Transport` + `LinkService` | `ndn_transport::face` (`crates/spec/ndn-transport/src/face.rs:298`) | The composition that the engine sees. | All faces in `ndn-faces`. |
| `FaceKind`, `FaceAddr`, `FaceScope`, `CongestionPolicy`, `FacePersistency` | `ndn_transport::face` | Face classification + advisories. | n/a. |
| `DiscoveryProtocol` + `DiscoveryContext` + `NeighborContext` + `RoutingTableContext` + `FaceLifecycleContext` | `ndn_discovery_core` (`crates/spec/ndn-discovery-core/src/`) | Neighbor discovery contract (ARCH-18 / S18). | `NoDiscovery`, the autoconf path in `ndn-discovery`. |
| `MgmtModule` + `MgmtContext` + `MgmtRouter` | `ndn_mgmt::module` (`crates/spec/ndn-mgmt/src/module.rs`) | Per-module mgmt verb authorship (ARCH-12 / S12-mgmt). | `faces`, `fib`, `rib`, `strategy`, `cs`, `forwarder-status`, `routing` modules. |
| `NotificationStream` | `ndn_mgmt::notification` (`crates/spec/ndn-mgmt/src/notification.rs`) | Async notification dataset publisher (ARCH-15 / S15). | `FaceEvent`, `RouteEvent`, `StrategyEvent` streams. |
| `RateLimitMgmtBackend`, `CodingHandler` | `ndn_mgmt` (`crates/spec/ndn-mgmt/src/lib.rs:300`+) | Hooks for adapter crates to expose state via mgmt. | Used by `ndn-fwd` for rate-limit and coding. |
| `TrustPolicy` | `ndn_security::trust` (`crates/spec/ndn-security/src/trust.rs`) | "Should this signing key be trusted for this name?" (ARCH-20 / S14). | `InsecureTrust`, `StaticTrust`, `LvsTrust`. |
| `ValidationPolicy` | `ndn_security::validation_policy` | Pluggable verdict chain (ARCH-20 / S14). | `AcceptAllPolicy`, `HierarchicalPolicy`, `LvsPolicy`, `ChainedPolicy`. |
| `Signer` / `Verifier` | `ndn_security::{signer, verifier}` | Crypto primitives (Ed25519 / ECDSA P-256 / HMAC-SHA-256 / BLAKE3 plain & keyed). | Concrete signers shipped in-tree. |

### 3.2 Convenience surfaces (Phase-2 deliverables not in §3.1's trait list)

These are concrete helpers a protocol author reaches for rather than
new traits:

- `InterestBuilder::pin_face(face_id)` — emits an LP-wrapped Interest
  carrying `NextHopFaceId`. ARCH-1 / S1 entry point.
- `Consumer::fetch_on(face_id, …)` — Develop-tier convenience that
  uses `pin_face` underneath. ARCH-1 / S1 user-facing wrapper.
- `EngineBuilder` + `WasmEngineBuilder` — the engine assembly point;
  used by the Extend tier when wiring an embedded engine but not
  re-exported from `ndn`.

### 3.3 Reference impls per Extend-tier trait

Every trait has a working in-tree impl Phase-3 verifies; this is the
"protocol author can grep `impl Strategy for X` and find a working
template" guarantee.

| Trait | In-tree reference impl |
|---|---|
| `RoutingProtocol` | `crates/spec/ndn-routing/src/protocols/static.rs`; `…/nlsr/protocol.rs`; `…/dv/...`. |
| `InstallableProtocol` | Same crates as above; `ndn-cert` `CaProtocol`; `ndn-discovery` `NdnsdAdapter`. |
| `Strategy` | `crates/spec/ndn-strategy/src/best_route.rs`; `…/multicast.rs`; `examples/strategy-custom/`. |
| `Transport` / `LinkService` / `Face` | `crates/spec/ndn-faces/src/{net,local,l2,serial}/...`. |
| `DiscoveryProtocol` | `crates/spec/ndn-discovery-core/src/no_discovery.rs`; the autoconf path in `crates/spec/ndn-discovery/src/`. |
| `MgmtModule` | `crates/spec/ndn-mgmt/src/modules/{faces,fib,rib,strategy,cs,forwarder_status,routing}.rs`. |
| `NotificationStream` | Same files (each module exposes its event stream). |
| `TrustPolicy` / `ValidationPolicy` | `crates/spec/ndn-security/src/{trust.rs,validation_policy.rs}`. |
| `Signer` / `Verifier` | `crates/spec/ndn-security/src/{signer.rs,verifier.rs}`. |

### 3.4 Audit checklist (Phase 3 §3.3 deliverable)

For each row in §3.1, Phase 3 verifies:

1. **Doc.** Every Extend-tier trait + its public methods have a `///`
   doc comment that explains the contract (preconditions,
   ownership, threading, drop semantics). Gap-fix if any are bare.
2. **Reference impl.** Every Extend-tier trait has at least one
   in-tree impl listed in §3.3 that compiles and is exercised by
   tests.
3. **Visibility.** No `pub(crate)` / `pub(super)` blocks the trait
   or its required types from compiling outside the workspace.
4. **No new code** unless step 1–3 reveals a gap.

The Phase-3 commit closing this section reports the audit result
(green or any gap-fix patches).

---

## 4. Instrument tier — researcher / experiment surface

Instrument-tier items are public for in-tree use and for opted-in
external researchers, but `#[doc(hidden)]` by default. Researchers
enable the `experimental-instrument` feature on the relevant crate to
see them in `cargo doc` output and to acknowledge the looser
stability guarantee (§1).

### 4.1 Gating mechanism (shipped)

```toml
# crates/spec/ndn-engine/Cargo.toml — and likewise for ndn-faces
[features]
experimental-instrument = []
```

Each Instrument-tier item carries:

```rust
#[cfg_attr(not(feature = "experimental-instrument"), doc(hidden))]
```

Items remain public so the workspace builds without the feature
(needed for in-tree tests and the dashboard); the feature only
controls whether they show up in user-facing docs.

### 4.2 Inventory

| Item | Crate path | Purpose |
|---|---|---|
| `ForwarderEngine::fib()`, `rib()`, `pit()`, `cs()`, `strategy_table()`, `measurements()`, `routing()`, `discovery_ctx()` | `ndn_engine::engine` (`crates/spec/ndn-engine/src/engine.rs`) | Direct table access. |
| `ContextEnricher` | `ndn_engine::enricher` | Pipeline-stage hook for cross-layer enrichment. |
| `observability::targets` | `ndn_engine::observability::targets` | Tracing target taxonomy. |
| `InProcFace::new_kind` | `ndn_faces::local::InProcFace` | Synthesize an in-process face with a custom `FaceKind`. |
| `CallbackFace` | `ndn_faces::callback::CallbackFace` | Virtual face whose send-path is a Rust callback. |
| `TapFace` | `ndn_faces::callback::TapFace` | Records every wire packet the engine sends to it without participating in forwarding. Shipped. |

### 4.3 Out-of-feature use is a compile error

Researchers who depend on Instrument items but forget the feature
should get a missing-symbol error at compile time. Because the items
remain `pub` (not `cfg`-gated), the protection is via
`#[doc(hidden)]` plus documentation, not via the type system. Authors
who want hard compile-time protection should `cfg`-gate their own
consumer code on the feature.

(Phase 3 considered `#[cfg(feature = "experimental-instrument")]` on
the items themselves but rejected it: the engine internals call these
methods from in-tree code, and turning the feature off would break
the workspace. The `doc(hidden)` + feature-documented contract is the
pragmatic split.)

### 4.4 Decision log — what Instrument deliberately omits

- **Pit injection / fake in-records** — out of scope for Phase 3.
  Researchers use `engine.pit()` and call the public PIT API; if a
  use case needs `inject_in_record(...)` it lands in v0.1.x with a
  witness.
- **Structured packet-trace export** — out of scope for Phase 3.
  `TapFace` is the v0.1.0 minimum-viable wire trace; a structured
  trace format (jsonl, otlp) is a v0.2 candidate.

---

## 5. Cross-impl reference table

Which Phase-3 surface maps to which on-disk reference implementation.
Paths under `~/Documents/Dev/`.

| ndn-rs surface | Reference impl (path) | Notes |
|---|---|---|
| `Consumer` / `Producer` / `KeyChain` | `ndn-cxx/face.hpp`; `ndn-cxx/security/key-chain.hpp` | Verb shape mirrored; method signatures Rust-idiomatic. |
| `Consumer::fetch_object` | `ndnd/std/object/client_consume.go:22` (`Client.Consume`) | RDR `<name>/32=metadata` discovery. |
| `Producer::publish_object` | `ndnd/std/object/client_produce.go:118` (`Client.Produce`) | Segments-into-ContentStore-once model. |
| `Subscriber` | `ndn-svs` (SVS pub/sub) | Already shipped in Phase 2. |
| `RoutingProtocol` typed status | `ndnd/dv/SPEC.md` codes 201/202/204/206/208/210/301... | Phase 2 / ARCH-3 land. |
| `Face = Transport + LinkService` | `NFD/daemon/face/face.hpp:41-101` | Phase 2 / ARCH-4 land. |
| `Strategy::schedule` | `NFD/daemon/fw/strategy.hpp` `scheduleEvent` | Phase 2 / ARCH-9 land. |
| `MgmtModule` per-file | `NFD/daemon/mgmt/` directory | Phase 2 / ARCH-12 land. |
| `KeyChain::sign(SigningInfo)` | `ndn-cxx/security/key-chain.hpp:300, 329` | Phase 2 / ARCH-8 / S12 land. |
| `TrustPolicy` / `ValidationPolicy` | `ndn-cxx/security/validator.hpp` + ndnd `trust_schema/` | Phase 2 / ARCH-20 / S14 land. |
| `InstallableProtocol` | (no direct upstream analogue) | Rust-specific composition; framed as the cleanup of `ndn-fwd`'s wiring. |
| `register_strategy!` macro | (no direct upstream analogue) | Rust-specific; uses `linkme`. |
| `TapFace` (PENDING) | `NFD/tools/ndndump`; ndn-cxx `Face` + sniffer | Researcher convenience. |

Project memory `feedback_no_comparisons`: these are stated as
inspirations, not as foils. ndn-rs's tier shape is a coherent
best-practice Rust surface, not a comparative improvement over any
single upstream.

---

## 6. Open questions / v0.1.x follow-ups

Items surfaced during Phase 3 that do not block v0.1.0:

1. **Multi-source round-robin segmented fetcher.** ndnd ships this
   at `~/Documents/Dev/ndnd/std/object/client_consume_seg.go`;
   ndn-rs's `fetch_object` (Phase 3) is single-source. Out of scope
   for v0.1.0; file as v0.1.x. The shape would be
   `Consumer::fetch_object_multisource(name, faces: &[FaceId])`.
2. **NDNSD adapter in the Develop tier.** Phase 2 shipped NDNSD as
   an `InstallableProtocol`; whether Develop-tier apps should see
   `Subscriber::for_service("/svc/foo")` directly is a v0.1.x
   design discussion.
3. **Tier-stable error types.** Each crate has its own error enum;
   `AppError` is the Develop boundary, but the Extend tier exposes
   `ConfigError`, `TrustError`, `FaceError`, `PacketError`,
   `LvsError`, `PibError`, `PersistencyError`, `MtuError`,
   `ShmError`, `SubscriberError`. Consolidating these into a
   tier-coherent error story is a v0.1.x program.
4. **Custom ContentStore impl.** The `ContentStore` trait lives in
   `ndn-store`; no third-party impl ships in-tree. v0.1.x candidate:
   write a `MemContentStore` template under `examples/` so the
   trait is exercised by a non-default impl.
5. **`Pit` test-injection hooks.** Researchers may want
   `pit().inject_in_record(name, face_id, ...)`. Not in v0.1.0; file
   if a use case appears.
6. **Structured trace export for `TapFace`.** v0.1.0 ships the raw
   bytes; jsonl / OTLP / pcap export is a v0.2 candidate.
7. **Extend-tier proc-macro for `MgmtModule`.** Today's authors
   implement the trait by hand; a `#[mgmt_module]` derive would cut
   boilerplate. v0.1.x.

---

## 7. Example crates (shipped)

Each tier gets one minimal end-to-end example under `examples/`. Each
is the demo cited by the Phase 4 wiki.

| Tier | Example crate | Demonstrates |
|---|---|---|
| Develop | `examples/tier1-develop-5min/` | Consumer + Producer round-trip via IPC. Depends only on `ndn`. |
| Extend | `examples/tier2-extend-strategy/` | Third-party `RandomNexthopStrategy` registered via `register_strategy!`. Depends on `ndn-strategy` + `ndn-engine`. |
| Instrument | `examples/tier3-instrument-tap/` | `TapFace` records wire packets crossing two in-process engines. Depends on `ndn-faces` + `ndn-engine` with `experimental-instrument`. |

Each example carries a top-of-file docstring stating its tier and
this doc's section reference.

---

## 8. Phase-3 closeout signal

Phase 3 is closed when:

- `crates/spec/ndn/` exists; `cargo doc -p ndn` is Develop-only;
  `cargo build --target wasm32-unknown-unknown -p ndn` succeeds.
- `Consumer::fetch_object` / `Producer::publish_object` ship with a
  two-engine RDR witness.
- `experimental-instrument` feature exists on `ndn-engine` and
  `ndn-faces`; `cargo doc -p ndn-engine` (no feature) does not list
  `fib()` / `rib()` / `pit()` / `cs()`.
- Three `examples/tier{1,2,3}-*/` crates run their audit witnesses.
- This doc plus the witnesses under `testbed/tests/audit/phase3_*`
  are the durable artefacts; Phase 4 (wiki rewrite) consumes them.

v0.1.0 tagging stays user-gated per `feedback_release_and_issue_workflow`.
