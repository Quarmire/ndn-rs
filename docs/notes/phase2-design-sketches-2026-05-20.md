# Phase 2 architectural cleanup — design sketches (pre-v0.1.0)

Companion to:
- `architecture-gap-inventory-2026-05-20.md` — ARCH-1 … ARCH-20.
- `refactorability-assessment-2026-05-20.md` — phasing, risks, cross-impl
  references.

Per the 2026-05-20 user decision: **all 20 ARCH items land before v0.1.0**,
and the public trait surfaces are designed on paper first to avoid
breaking-change churn after a half-built migration. This file is the
"on paper" half; no code changes until the sketches are signed off.

Each sketch carries:
- **Signature** — the concrete Rust shape we'd commit to.
- **Why this shape** — short rationale + on-disk reference impl that
  validates it.
- **File targets** — where the edits land.
- **Migration impact** — what downstream callers (`ndn-fwd`,
  `ndn-dashboard`, `dioxus-demo`, `ndn-runtime`) have to do.
- **Witness** — how we know it's done.

## Reading order

```
1. inventory      ←  the "what"
2. assessment     ←  the "how to phase"
3. this file      ←  the "what the API looks like"
4. implementation ←  begins only after sign-off on §S1-S20
```

## Dependency DAG

```
            ┌─ S1 Connection ─────┐
            │                     │
            ├─ S2 Consumer/fetch_on
            │
            S3 Face split ── S4 FaceKind variants
            │                │
            ├─ S5 Strategy registry
            ├─ S6 Strategy::schedule
            ├─ S7 StrategyFilter scope (decision)
            │
            S8 RoutingProtocolStatus ── S9 routing lifecycle ── S10 split contexts
            │
            S11 Status surface bridge
            │
            S12 KeyChain SigningInfo ── S13 Validator policy ── S14 Trust handle
            │
            S15 NDNSD adapter (additive, after S2)
            │
            S16 MgmtModule split ── S17 NotificationStream ── S18 Protocol::install
            │
            S19 URI scheme docs (independent)
            S20 mechanical sweeps (ARCH-10/11/19)
```

Implementation order (driven by the DAG):

1. **Tier-0 small / no-API** — S19, S20.3 (docstring), S9 (lifecycle).
2. **Tier-1 trait surfaces with no downstream impl** — S8 (RoutingProtocolStatus), S6 (Strategy::schedule), S5 (StrategyRegistry).
3. **Tier-2 trait surfaces with one downstream impl** — S1, S2 (Connection + fetch_on), S10 (context split), S4 (FaceKind variants).
4. **Tier-3 broad refactors** — S3 (Face split), S12/S13/S14 (security composition).
5. **Tier-4 organizational refactors** — S16 (MgmtModule), S18 (Protocol::install), S17 (NotificationStream), S11 (status bridge), S15 (NDNSD adapter), S7 (StrategyFilter decision).

Implementation halts and waits for review at each tier boundary.

---

## S1 — `Connection` trait (ARCH-16)

### Signature

```rust
// crates/spec/ndn-app/src/connection.rs
pub trait Connection: Send + Sync {
    async fn send(&self, wire: Bytes) -> Result<(), AppError>;
    async fn recv(&self) -> Option<Bytes>;
    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError>;
}

// Two impls replace the existing `NdnConnection` enum:
pub struct IpcConnection { client: ForwarderClient }
pub struct InProcConnection { handle: InProcHandle }

impl Connection for IpcConnection { ... }
impl Connection for InProcConnection { ... }
```

`Consumer` and `Producer` hold `Arc<dyn Connection>` instead of the
enum.

### Why this shape

ndnd's `engine.Express` and `client.Produce`
(`~/Documents/Dev/ndnd/std/object/client.go`,
`client_produce.go:118`) accept a connection at construction; whether
it's embedded or external is opaque to the application. ndn-cxx's
`ndn::Face` (`~/Documents/Dev/ndn-cxx/ndn-cxx/face.hpp`) takes a
`Transport` in its constructor — same pattern. Our enum (`NdnConnection`
in `crates/spec/ndn-app/src/connection.rs`) leaks the choice into every
method.

### File targets

- `crates/spec/ndn-app/src/connection.rs` — replace enum with trait + 2 impls.
- `crates/spec/ndn-app/src/consumer.rs`, `producer.rs` — hold `Arc<dyn Connection>`.
- `crates/spec/ndn-app/src/lib.rs` — re-export `Connection`,
  `IpcConnection`, `InProcConnection`.

### Migration impact

- Inside the workspace: existing `Consumer::connect` /
  `Consumer::from_handle` keep working as shortcuts that build the
  appropriate impl. No call-site changes in `ndn-fwd`, `dioxus-demo`,
  `ndn-dashboard`.
- External impls: anyone implementing their own `Connection` (e.g. a
  future WebTransport-direct-to-engine connector) gets the trait as
  the extension point.

### Witness

- Existing ndn-app doctests must still pass.
- New unit: `Consumer::new(Arc::new(InProcConnection::new(handle)))`
  fetches a Data through an engine identically to
  `Consumer::from_handle(handle)`.

---

## S2 — `Consumer::fetch_on` + `InterestBuilder::pin_face` (ARCH-1, ARCH-19)

### Signature

```rust
// crates/spec/ndn-packet/src/encode/interest.rs
impl InterestBuilder {
    pub fn pin_face(self, face_id: FaceId) -> Self { ... }
}

// crates/spec/ndn-app/src/consumer.rs
impl Consumer {
    pub async fn fetch_on(&mut self, face_id: FaceId, name: impl Into<Name>) -> Result<Data, AppError>;
    pub async fn fetch_with_on(&mut self, face_id: FaceId, builder: InterestBuilder) -> Result<Data, AppError>;
}
```

`pin_face` attaches the face id as an `NDNLPv2 NextHopFaceId` LP header
(TLV type 0x0330) on egress. The strategy stage already honors this via
`NextHopOverride` (`crates/spec/ndn-engine/src/stages/strategy.rs:79-98`)
— no engine change needed beyond ensuring the override is sourced from
the decoded LP header on the in-process face path.

### Why this shape

ndn-cxx's `Face::expressInterest(interest, ..., nextHopFaceId)`
(`face.hpp:200-230`) is the direct ancestor. NextHopFaceId is in the
NDNLPv2 spec (`https://redmine.named-data.net/projects/nfd/wiki/NDNLPv2`).
This shape closes ARCH-1 without inventing a new wire field.

### File targets

- `crates/spec/ndn-packet/src/encode/interest.rs` — builder method.
- `crates/spec/ndn-engine/src/stages/decode.rs` — surface
  NextHopFaceId from inbound LP into `ctx.tags` (most likely already
  done; verify against E.02 tag-bag implementation at
  `engine.rs:330-336`).
- `crates/spec/ndn-engine/src/stages/strategy.rs` — confirm
  `NextHopOverride` consumes the tag.
- `crates/spec/ndn-app/src/consumer.rs` — `fetch_on` / `fetch_with_on`.
- `binaries/spec/ndn-fwd/src/main.rs:826-973` — delete the entire
  private-Hello-face / private-sync-face / CallbackFace block. NLSR
  becomes a regular Consumer/Producer client.
- `crates/spec/ndn-routing/src/protocols/nlsr/protocol.rs:79-100` —
  delete `hello_face` / `sync_face` config fields and the bypass logic
  that consumes them.

### Migration impact

- NLSR's wire behaviour stays bit-identical (the `g04_nlsr_interop.sh`
  witness pins this). Internally it goes from 3 CallbackFaces + 2
  private UdpFaces to one Consumer + one Producer.
- ARCH-19 sentinels (`FaceId(u64::MAX - 1)`, `FaceId(u64::MAX)`) are
  deleted as a side-effect.
- `ndn-fwd`'s NLSR block shrinks from ~150 lines to ~30.

### Witness

- `testbed/tests/audit/g04_nlsr_interop.sh` (existing) — must remain
  green.
- New: `testbed/tests/audit/arch1_nlsr_uses_app_api.sh` — GREP-PROOF
  that `nlsr/protocol.rs` no longer references `ErasedFace` or
  `hello_face`/`sync_face`, and that `ndn-fwd/main.rs` doesn't
  construct CallbackFaces for NLSR.

---

## S3 — `Face = Transport + LinkService` split (ARCH-4)

### Signature

```rust
// crates/spec/ndn-transport/src/transport.rs
pub trait Transport: Send + Sync + 'static {
    fn id(&self) -> FaceId;
    fn kind(&self) -> FaceKind;
    fn remote_uri(&self) -> Option<String> { None }
    fn local_uri(&self) -> Option<String> { None }
    fn link_type(&self) -> LinkType { LinkType::PointToPoint }

    async fn send_bytes(&self, wire: Bytes) -> Result<(), FaceError>;
    async fn recv_bytes(&self) -> Result<Bytes, FaceError>;
    async fn recv_bytes_with_addr(&self) -> Result<(Bytes, Option<FaceAddr>), FaceError> {
        self.recv_bytes().await.map(|b| (b, None))
    }
}

// crates/spec/ndn-transport/src/link_service.rs
pub trait LinkService: Send + Sync + 'static {
    async fn send(&self, transport: &dyn Transport, packet: Bytes, source: Option<FaceId>) -> Result<(), FaceError>;
    async fn recv(&self, transport: &dyn Transport) -> Result<LinkServiceFrame, FaceError>;
}

pub struct LinkServiceFrame {
    pub wire: Bytes,
    pub source_face_tag: Option<FaceId>,
    pub congestion_mark: Option<u64>,
    pub prefix_announcement: Option<Bytes>,
    // ... other surfaced LP fields
}

// Default link services:
pub struct PassthroughLinkService;        // local kinds (Unix, App, InProc, Shm)
pub struct LpLinkService { reliability: ReliabilityConfig, ... } // network kinds

// crates/spec/ndn-transport/src/face.rs
pub struct Face {
    pub transport: Arc<dyn Transport>,
    pub link_service: Arc<dyn LinkService>,
}
```

### Why this shape

NFD's split (`~/Documents/Dev/NFD/daemon/face/face.hpp:41-101` —
`Face` composes `LinkService` + `Transport`, with `FaceCounters`
exposing both layers' counters). The split is precisely what lets NFD
ship `LpReliability`, `Lossless`, IncomingFaceId tagging, and
fragmentation as composable LinkService modes without touching every
transport.

### File targets

- New `crates/spec/ndn-transport/src/transport.rs` and `link_service.rs`.
- `crates/spec/ndn-transport/src/face.rs:298-358` — `Face` becomes a
  struct, not a trait.
- All `impl Face for ...` blocks across `crates/spec/ndn-faces/src/`
  (~20 face impls) and `crates/spec/ndn-face-local/` become
  `impl Transport for ...`.
- `crates/spec/ndn-engine/src/engine.rs:314-402` — `add_face`,
  `add_face_with_persistency`, `add_face_send_only` take a built
  `Face` struct (or accept `(Transport, LinkService)` separately).
- Builder helpers in `ndn-faces` factory functions select the
  appropriate `LinkService` based on `Transport::kind().scope()`.
- `EngineBuilder::face(face: Face)` and a convenience
  `EngineBuilder::transport(t)` that wraps with the default
  LinkService.

### Migration impact

- This is the biggest internal refactor in Phase 2. ~20 face impls
  change their trait header. Wire behaviour is unchanged because the
  default LinkService preserves the current
  "LP-encode-if-non-local-scope" rule.
- `dioxus-demo` constructs `InProcFace` — `InProcFace` becomes a
  `Transport` impl, paired with `PassthroughLinkService`. The
  `WasmEngineBuilder` mirrors `EngineBuilder` (memory
  `feedback_consider_wasm` — verify wasm32 build still passes).
- `ndn-fwd`'s `add_face` calls all go through the same path.
- The fused `Face` trait is deleted outright; no back-compat blanket
  impl ships. Decision §1 — every `impl Face for ...` becomes
  `impl Transport for ...` atomically inside the workspace, and
  external impls (none today) take a source-breaking change at v0.1.

### Witness

- All existing face-level integration tests
  (`testbed/tests/audit/f04_lp_wrap_nonlocal_egress.sh`, the F.04 LP
  encoding witness, etc.) must remain green.
- New: a Rust-unit test pinning that `PassthroughLinkService` does
  not LP-encode, and `LpLinkService` does.
- New: `arch4_per_face_reliability.sh` — toggles LpReliability on
  one network face and observes retransmissions on a witness packet
  loss scenario.

---

## S4 — `FaceKind` variants used at construction time (ARCH-5)

### Signature

```rust
// crates/spec/ndn-face-local/src/lib.rs
impl InProcFace {
    pub fn new(face_id: FaceId, cap: usize) -> (Self, InProcHandle) { Self::new_kind(face_id, cap, FaceKind::App) }
    pub fn new_kind(face_id: FaceId, cap: usize, kind: FaceKind) -> (Self, InProcHandle);
}

impl Transport for InProcFace {
    fn kind(&self) -> FaceKind { self.kind }   // stored, not constant
}
```

### Why this shape

`FaceKind` already has the right variants — `Internal`, `Management`,
`Compute`, `App` (`crates/spec/ndn-transport/src/face.rs:57-93`) — but
every in-process face stamps `App`. The audit's E.03 close uses
`is_extended_module` for the same kind of classification on mgmt
verbs; doing the same on face provenance keeps `FaceStatus.Flags` and
authorization consistent.

### File targets

- `crates/spec/ndn-face-local/src/lib.rs:78-100` — store the kind.
- `crates/spec/ndn-faces/src/callback.rs:97-98` — accept a kind at
  construction.
- `crates/spec/ndn-mgmt/src/lib.rs:193` — pass `FaceKind::Internal`
  for the management mount.
- `crates/spec/ndn-mgmt/src/lib.rs:3541` — same for the security
  handler face.
- `binaries/spec/ndn-fwd/src/demo_ca.rs` — `FaceKind::Compute` or
  `FaceKind::App`.
- DV's inner faces (`main.rs:1009-1011`) stay `FaceKind::App` (DV is
  acting as an in-process app).

### Migration impact

- `InProcFace::new` keeps its signature (defaults to `App`); existing
  callers don't change. Tests / docs are unaffected.
- `FaceStatus.Flags` distinguishes mgmt/demo-CA from regular app
  faces — observable in `nfdc face list` and the dashboard.

### Witness

- New: `testbed/tests/audit/arch5_face_kind_classification.sh` —
  start `ndn-fwd`, query `/localhost/nfd/faces/list`, assert that
  the mgmt face's kind is `Internal` and the demo CA face's kind is
  `App`/`Compute`.

---

## S5 — Strategy registry via `linkme` (ARCH-2)

### Signature

```rust
// crates/spec/ndn-strategy/src/registry.rs
#[linkme::distributed_slice]
pub static STRATEGIES: [StrategyEntry] = [..];

pub struct StrategyEntry {
    pub name: &'static [u8],              // e.g. b"best-route"
    pub version: u64,                     // matches /v=N if the audit D.10 path lands
    pub builder: fn() -> Arc<dyn ErasedStrategy>,
}

pub fn registered() -> impl Iterator<Item = &'static StrategyEntry>;
pub fn create_by_name(short_name: &[u8]) -> Option<Arc<dyn ErasedStrategy>>;
```

Built-ins register via macro:

```rust
#[linkme::distributed_slice(STRATEGIES)]
static BEST_ROUTE: StrategyEntry = StrategyEntry {
    name: b"best-route", version: 5,
    builder: || Arc::new(BestRouteStrategy::new()),
};
```

### Why this shape

NFD's `Strategy::registerType<S>()` static-initialiser pattern
(`~/Documents/Dev/NFD/daemon/fw/strategy.hpp`) translates cleanly to
`linkme::distributed_slice` in Rust. Built-ins live in `ndn-strategy`;
external crates can register their own at the same registry.

### File targets

- New `crates/spec/ndn-strategy/src/registry.rs`.
- `crates/spec/ndn-strategy/src/{best_route.rs, multicast.rs}` —
  registration via macro.
- `crates/spec/ndn-mgmt/src/lib.rs:2077-2098` — replace
  `create_strategy_by_name` body with `registry::create_by_name`.
- `crates/spec/ndn-strategy/Cargo.toml` — add `linkme` dep
  (verify wasm32 compat per `feedback_consider_wasm`).

### Migration impact

- No call-site changes; `create_strategy_by_name` continues to exist
  as a thin alias.
- External strategy crates (none in-tree today; document the pattern
  in the wiki).

### Witness

- `testbed/tests/audit/arch2_strategy_registry.sh` — assert
  `/localhost/nfd/strategy-choice/list` returns the two built-ins
  with their expected versions.
- New unit test: build a strategy crate stub in `tests/`, register
  via macro, assert `create_by_name` returns it.

---

## S6 — `Strategy::schedule` callback (ARCH-9)

### Signature

```rust
// crates/spec/ndn-strategy/src/strategy.rs
pub trait Strategy: ... {
    // existing methods unchanged

    /// Schedule a callback to run after `delay`, with the strategy in scope.
    /// Returns a handle the strategy can use to cancel.
    fn schedule(&self, ctx: &StrategyContext, delay: Duration, event: impl FnOnce(&StrategyContext) -> ForwardingAction + Send + 'static) -> ScheduledEvent;
}

pub struct ScheduledEvent { ... }
impl ScheduledEvent { pub fn cancel(self); }
```

Default impl spawns on the engine `Runtime` (already in scope on
`StrategyContext`). Existing `ForwardingAction::ForwardAfter`
(`crates/spec/ndn-engine/src/stages/strategy.rs:159-182`) keeps working
as sugar.

### Why this shape

NFD `Strategy::scheduleEvent` is the canonical primitive
(`~/Documents/Dev/NFD/daemon/fw/strategy.hpp`). Adding it as a default
method on `Strategy` lets ported strategies (ndn-cxx / python-ndn
shapes) compile without re-architecting their delay handling.

### File targets

- `crates/spec/ndn-strategy/src/strategy.rs`.
- `crates/spec/ndn-strategy/src/context.rs` — expose
  `runtime()` if not already.

### Migration impact

- Additive default method; existing built-in strategies don't need to
  change.
- `ForwardAfter` documented as the sugar pattern alongside
  `schedule()`.

### Witness

- New unit test: schedule a callback that fires and observes a PIT
  state change.
- `testbed/tests/audit/arch9_strategy_schedule.sh` — RUST-UNIT.

---

## S7 — `StrategyFilter` scope decision (ARCH-14)

### Decision (no API change)

Keep `StrategyFilter` as an engine-builder-time opt-in. Do **not** wire
it into the mgmt surface; `/localhost/nfd/strategy-choice/set` continues
to behave NFD-style (one strategy per prefix).

### Why

Audit D.15 already DOCUMENTED this as an ndn-rs extension; making it
mgmt-visible cements a fork. Leaving it builder-only means operators
who don't opt in see exactly NFD-shape behavior.

### File targets

- `crates/spec/ndn-strategy/src/filter.rs` — doc comment marking the
  type as "advanced engine-builder use only."
- `docs/wiki/src/` — note the scope under the strategy chapter.

### Witness

- No code change; documentation only. `cargo doc -p ndn-strategy`
  reflects the scope note.

---

## S8 — Typed `RoutingProtocolStatus` (ARCH-3)

### Signature

```rust
// crates/spec/ndn-engine/src/routing.rs
pub trait RoutingProtocol: Send + Sync + 'static {
    fn origin(&self) -> u64;
    fn start(&self, handle: RoutingHandle, cancel: CancellationToken) -> JoinHandle<()>;

    /// Structured status for management verbs and the binary Status TLV
    /// codec (commit 98e7d33).
    fn status(&self) -> RoutingProtocolStatus { RoutingProtocolStatus::default() }

    /// Apply a typed config update. Each protocol defines its own
    /// `ConfigUpdate` flavor; unsupported keys return Err.
    fn apply_config(&self, params: &ConfigUpdate) -> Result<usize, ConfigError> { Err(ConfigError::Unsupported) }

    /// Downcast for protocol-specific verbs that the trait can't unify
    /// (e.g. NLSR LSDB queries).
    fn as_any(&self) -> &dyn std::any::Any;
}

#[derive(Default)]
pub struct RoutingProtocolStatus {
    pub network: Option<Name>,
    pub router: Option<Name>,
    pub origin: u64,
    pub neighbors: Vec<NeighborInfo>,
    pub lsdb: Vec<LsdbEntry>,
    pub counters: HashMap<String, u64>,
    pub extra: serde_json::Value,
}

pub struct ConfigUpdate { pub fields: HashMap<String, String> }
```

### Why this shape

ndnd's `dv status` Data carries a binary Status TLV
(`~/Documents/Dev/ndnd/dv/SPEC.md`) with structured fields. ndn-rs's
G.10 close already produced that codec (commit 98e7d33); the gap is
that the `RoutingProtocol` trait surfaces strings instead. Typed
status lets the same struct render to TLV or text from one place.

### File targets

- `crates/spec/ndn-engine/src/routing.rs:25-75` — trait + structs.
- `crates/spec/ndn-routing/src/protocols/nlsr/protocol.rs` — impl `status()` and `as_any()`.
- `crates/spec/ndn-routing/src/protocols/dv/...` — same.
- `crates/spec/ndn-routing/src/protocols/r#static/...` — same (trivial).
- `crates/spec/ndn-mgmt/src/lib.rs:1297-1448` (`handle_routing`) — consume typed status.

### Migration impact

- The mgmt verb wire format (`ControlResponse` body) stays text for
  v0.1; `RoutingProtocolStatus` renders via `Display`.
- The binary Status TLV (commit 98e7d33) becomes the canonical source.
- The four `*_text` methods + `apply_runtime_config(&str)` are
  deleted outright. Decision §2 — no deprecated provided defaults; no
  back-compat aliases. The three in-tree impls (`StaticProtocol`,
  `NlsrProtocol`, `DvProtocol`) update atomically.

### Witness

- Existing `testbed/tests/audit/g10_*` verb witnesses must remain
  green.
- New unit test in `ndn-engine`: construct `StaticProtocol`, call
  `status()`, assert structured fields.

---

## S9 — Routing-protocol shutdown joined (ARCH-11)

### Signature

```rust
// crates/spec/ndn-engine/src/routing.rs
struct ProtocolHandle {
    cancel: CancellationToken,
    task: JoinHandle<()>,            // named, was _task
    proto: Arc<dyn RoutingProtocol>,
}

impl RoutingManager {
    pub async fn disable(&self, origin: u64) -> bool {
        if let Some((_, handle)) = self.handles.remove(&origin) {
            handle.cancel.cancel();
            let _ = handle.task.await;
            self.rib.flush_origin(origin);
            // ... existing FIB apply loop
            true
        } else { false }
    }
}
```

### Why

Current `disable()` cancels but doesn't join; the protocol's task may
hold Arcs through awaits and race the engine's drop. Joining gives
clean ordering: cancel → await task → drop Arc → flush RIB.

### File targets

- `crates/spec/ndn-engine/src/routing.rs:77-83, 137-145, 162-174`.
- `crates/spec/ndn-mgmt/src/lib.rs:1297-1448` —
  `routing/disable` verb becomes `async` (already an `async fn handle_...`
  on the dispatch side; verify).

### Migration impact

- `disable()` becomes async; callers in mgmt are already in async
  context. No public-API surprise for embedders since they use
  `ShutdownHandle::shutdown().await` which already joins everything.

### Witness

- New `crates/spec/ndn-engine/tests/arch11_routing_shutdown.rs` —
  spawn `StaticProtocol`, observe that an internal "cancel
  observed" sentinel resolves before `disable()` returns.

---

## S10 — Split discovery / routing contexts (ARCH-18)

### Signature

```rust
// crates/spec/ndn-engine/src/discovery_context.rs
pub struct DiscoveryContext { ... }   // neighbours-only

// crates/spec/ndn-engine/src/routing.rs
pub struct RoutingHandle {             // already exists; gain methods
    pub rib: Arc<Rib>,
    pub fib: Arc<Fib>,
    pub faces: Arc<FaceTable>,
    pub neighbors: Arc<NeighborTable>,
    // NEW: cancel token for protocol-owned tasks
    pub cancel: CancellationToken,
}
```

`DvProtocol`, which today reaches for the discovery context in its
`on_inbound` / `on_tick` *and* the routing handle in `start`, takes
both as constructor parameters.

### Why

The context value was inflated to carry "engine back-pointer for both
discovery and routing." Splitting it makes the contract per subsystem
crisp, and matches NFD's split between rib-manager and face-manager
contexts.

### File targets

- `crates/spec/ndn-engine/src/discovery_context.rs` — slim down,
  remove routing-side accessors.
- `crates/spec/ndn-engine/src/routing.rs:13-18` — extend `RoutingHandle`.
- `crates/spec/ndn-discovery/src/lib.rs` — narrow `DiscoveryContext`
  bound used by `DiscoveryProtocol`.
- DV's `start()` uses both handles via constructor injection
  (`crates/spec/ndn-routing/src/protocols/dv/...`).

### Migration impact

- DV is the only protocol holding both today; one edit site.
- `Static` and NLSR (post-S2 migration) use only `RoutingHandle`.

### Witness

- DV interop witness `testbed/tests/audit/g05_dv_interop.sh`
  remains green.

---

## S11 — Status surface bridge (ARCH-6)

### Design

Keep the NFD-style mgmt verbs as-is (operators / dashboards keep their
path). Add an ndnd-shape Producer:

```
/localhost/nlsr/status
/localhost/<network>/32=DV/status     // or matching ndnd's choice
```

returning a Data whose Content is the binary Status TLV. Producer
mounts in `ndn-mgmt::mount_management` next to the existing handlers,
behind a per-protocol "publish status" toggle.

### File targets

- `crates/spec/ndn-mgmt/src/lib.rs` — new `mount_routing_status`
  helper called from each routing-protocol's install hook (S18).
- `crates/spec/ndn-routing/src/protocols/<proto>/...` — derives the
  status name per protocol.

### Witness

- Run `ndnd dv status` against an ndn-rs DV node — should return a
  parseable Status TLV.
- `testbed/tests/audit/arch6_status_bridge.sh`.

---

## S12 — `KeyChain::sign(packet, SigningInfo)` (ARCH-8 signing half)

### Signature

```rust
// crates/spec/ndn-security/src/keychain.rs
pub enum SignerSelection {
    /// Use the identity's default key.
    Identity(Name),
    /// Use a specific key.
    Key(Name),
    /// Use a specific cert (binds key + locator).
    Cert(Name),
    /// HMAC-SHA-256 with a named symmetric key.
    HmacKey(Name),
    /// DigestSha256 (unsigned-but-integrity-checked).
    Digest,
    /// LVS-suggested signer for `data_name`.
    Suggested { for_name: Name },
}

pub struct SigningInfo {
    pub selection: SignerSelection,
    pub signature_info_overrides: Option<SignatureInfoOverrides>,
}

impl KeyChain {
    pub async fn sign_packet<P: Sign>(&self, packet: &mut P, info: &SigningInfo) -> Result<(), TrustError>;
}
```

The existing `Identity::signer()` becomes a convenience that builds
`SigningInfo { selection: Identity(name), .. }` and signs once.

### Why this shape

ndn-cxx `KeyChain::sign(data, SigningInfo)`
(`~/Documents/Dev/ndn-cxx/ndn-cxx/security/key-chain.hpp:300, 329`)
already validated this design. ndnd's `client.SuggestSigner(name)`
(`~/Documents/Dev/ndnd/std/object/client_produce.go:123`) is the
LVS-driven sibling — wired in as `SignerSelection::Suggested`.

### File targets

- `crates/spec/ndn-security/src/keychain.rs`.
- `crates/spec/ndn-security/src/signing_info.rs` (new).
- DV's `signing.rs:460-470` migrates `Trust::handle()` to consume
  `SigningInfo` (folds into S14).

### Witness

- Existing C.07 / C.08 / C.18 cert witnesses (audit) remain green.
- New: `arch8_signing_info.sh` exercising each `SignerSelection`
  variant.

---

## S13 — `Validator` policy composition (ARCH-8 validation half)

### Signature

```rust
// crates/spec/ndn-security/src/validator/mod.rs
pub struct Validator {
    pub policy: Arc<dyn ValidationPolicy>,
    pub fetcher: Arc<dyn CertificateFetcher>,
    pub anchors: Arc<AnchorSet>,
    pub cache: Arc<CertCache>,
}

pub trait ValidationPolicy: Send + Sync {
    /// Verdict on a single Data packet given its key locator.
    async fn check(&self, data: &Data, key_locator: &Name, depth: usize) -> PolicyVerdict;
}

pub enum PolicyVerdict {
    Allow,
    NeedCert(Name),     // fetch this cert and retry
    Deny(TrustError),
}

// Built-in policies:
pub struct AcceptAllPolicy;
pub struct HierarchicalPolicy;
pub struct LvsPolicy { schema: Arc<LvsModel> }
pub struct ChainedPolicy(Vec<Arc<dyn ValidationPolicy>>); // first-Deny wins
```

`Identity::validator()` returns a `Validator { policy: HierarchicalPolicy, ... }` —
matches the current behaviour at `keychain.rs:192-200`.

### Why this shape

ndn-cxx's `ValidationPolicy`
(`~/Documents/Dev/ndn-cxx/ndn-cxx/security/validator.hpp` and the
`policy-simple-hierarchy.hpp` / `policy-config-file.hpp` impls) is the
established composition shape. `ChainedPolicy` matches how ndn-cxx
composes a key-locator-checker with a signing-policy-checker.

### File targets

- `crates/spec/ndn-security/src/validator/mod.rs` — replace the
  monolithic struct with composed fields.
- `crates/spec/ndn-security/src/validator/policy.rs` (new) — the four
  built-in policies.
- All callers of `Validator::new(schema)` keep working via a
  back-compat constructor that wraps a schema in `HierarchicalPolicy` or
  `AcceptAllPolicy`.

### Witness

- Audit C.17 witness (whichever closes "default validator is
  hierarchical") remains green.
- New: `arch8_validator_chain.sh` — a `ChainedPolicy` of (hierarchical,
  LVS) rejects Data that passes one and fails the other.

---

## S14 — Unified `Trust` handle (ARCH-20)

### Signature

```rust
// crates/spec/ndn-security/src/trust.rs (new, or in keychain)
pub trait TrustPolicy: Send + Sync {
    fn signer(&self, for_name: &Name) -> Result<Arc<dyn Signer>, TrustError>;
    fn validator(&self) -> Validator;
}

// Built-in implementations (lift DV's current shape):
pub struct InsecureTrust;
pub struct StaticTrust { roots: Vec<Cert>, key_chain: Arc<KeyChain> }
pub struct LvsTrust { schema: Arc<LvsModel>, key_chain: Arc<KeyChain> }
```

DV's `protocols/dv/signing.rs:460-470` `InsecureTrust` /
`StaticTrust` / `LvsTrust` move to `ndn-security`. NLSR's
`permissive_validation` flag (`protocol.rs:127`) becomes a `TrustPolicy`
selection. ndn-cert configures via a `TrustPolicy` instead of bespoke
acceptors.

### Why

Three crates have three different "select signing+validation" patterns.
One trait unifies them; protocols pick the impl they want.

### File targets

- `crates/spec/ndn-security/src/trust.rs` (new).
- `crates/spec/ndn-routing/src/protocols/dv/signing.rs:1-100,
  460-470` — re-export DV's existing `*Trust` types as canonical
  built-ins, or delete in favor of the lifted shapes.
- `crates/spec/ndn-routing/src/protocols/nlsr/protocol.rs:118-127` —
  replace `permissive_validation` with a `TrustPolicy` parameter.
- `crates/spec/ndn-cert/src/...` — switch its acceptor to a
  `TrustPolicy`.

### Witness

- `testbed/tests/audit/g05_dv_interop.sh` (DV) — green.
- `testbed/tests/audit/g04_nlsr_interop.sh` (NLSR) — green.
- NDNCERT existing witnesses — green.
- New: `arch20_trust_handle_uniform.sh` — GREP-PROOF that
  `permissive_validation` no longer exists and DV/NLSR/ndn-cert all
  reference `ndn_security::TrustPolicy`.

---

## S15 — Service-discovery NDNSD adapter (ARCH-7)

### Design

Keep the existing `/root/{services,service-info,updates}` mgmt verbs
as the local-control surface. Add an optional adapter that exposes the
NDNSD layout in parallel:

```
/root/<scope>/<type>/<identifier>/NDNSD/discovery
/root/<scope>/<type>/<identifier>/NDNSD/service-info
```

Implementation is a Producer/Consumer pair over `ndn-app` (post-S2),
mounted by `ndn-fwd` only when `[discovery.ndnsd]` is set.

### File targets

- New `crates/spec/ndn-service-discovery/` (or inside `ndn-mgmt`
  feature-gated).
- `binaries/spec/ndn-fwd/src/main.rs` — config wiring.
- `crates/extension/ndn-config/src/...` — `[discovery.ndnsd]` table.

### Witness

- `testbed/tests/audit/arch7_ndnsd_adapter.sh` — publishes a service
  via NDNSD layout, browses via NDNSD layout.

---

## S16 — `MgmtModule` trait + per-module split (ARCH-12)

### Signature

```rust
// crates/spec/ndn-mgmt/src/module.rs (new)
pub trait MgmtModule: Send + Sync + 'static {
    fn name(&self) -> &'static [u8];               // e.g. b"rib"
    fn requires_signed(&self) -> bool { true }     // E.03 effective_require_signed default
    async fn dispatch(&self, verb: &[u8], params: ControlParameters, ctx: &MgmtContext<'_>) -> MgmtResponse;
}

pub struct MgmtContext<'a> {
    pub engine: &'a ForwarderEngine,
    pub source_face: Option<FaceId>,
    pub config: &'a ForwarderConfig,
    pub pib: Option<&'a Arc<FilePib>>,
    pub discovery_sd: Option<&'a Arc<ServiceDiscoveryProtocol>>,
    pub handles: &'a MgmtHandles,
}

// Top-level registry
pub struct MgmtRouter { modules: HashMap<&'static [u8], Arc<dyn MgmtModule>> }
impl MgmtRouter {
    pub fn register(&mut self, m: Arc<dyn MgmtModule>);
    pub async fn dispatch(&self, name: &Name, params: ControlParameters, ctx: MgmtContext<'_>) -> MgmtResponse;
}
```

### Why

`crates/spec/ndn-mgmt/src/lib.rs` at 5632 lines is impossible to PR
against without conflict. NFD's `daemon/mgmt/` layout (one file per
module) is the proven shape.

### File targets

Split `crates/spec/ndn-mgmt/src/lib.rs` into:

```
crates/spec/ndn-mgmt/src/
    lib.rs                  (router, mount_management, listeners)
    module.rs               (trait + context + router)
    modules/
        rib.rs              (was handle_rib block)
        routing.rs          (was handle_routing — uses S8 typed status)
        discovery.rs
        faces.rs
        fib.rs
        strategy.rs
        coding.rs
        rate_limit.rs
        cs.rs
        status.rs
        neighbors.rs
        service.rs
        measurements.rs
        security.rs
        config.rs
        log.rs
```

`mount_management` builds the `MgmtRouter` by registering each
module's constructor and threading the relevant context fields.

### Migration impact

- No external API change at the wire level — same verbs, same
  ControlParameters / ControlResponse shapes.
- Internal: every contributor adding a verb edits a small per-module
  file, not the 5.6K lib.rs.

### Witness

- All E.* audit witnesses must remain green.
- `cargo test -p ndn-mgmt` retains all existing tests.

---

## S17 — `NotificationStream<T>` (ARCH-15)

### Signature

```rust
// crates/spec/ndn-mgmt/src/notification.rs
pub struct NotificationStream<T: NotificationEvent> {
    prefix: Name,
    seq: AtomicU64,
    sender: broadcast::Sender<T>,
    producer: Arc<NotificationProducer<T>>,
}

pub trait NotificationEvent: Send + Sync + Clone + 'static {
    fn encode(&self) -> Bytes;   // produces the Notification TLV payload
}

impl<T: NotificationEvent> NotificationStream<T> {
    pub fn new(prefix: Name) -> Self;
    pub fn publish(&self, event: T);
    pub async fn install(&self, engine: &ForwarderEngine);   // mounts the long-lived persistent-Interest Producer
}
```

Each mgmt module that mutates state holds an
`Arc<NotificationStream<FaceEvent>>` (or `RouteEvent`, etc.) and
calls `publish` on mutation.

### Why

NFD's notification streams
(`/localhost/nfd/<module>/notifications/<seq>`) drive
`nfd-status-http-server`, ndn-cxx autoconfig, dashboard live updates.
Without them ndn-rs observers must poll datasets.

### File targets

- New `crates/spec/ndn-mgmt/src/notification.rs`.
- Per-module hooks in `modules/{faces,rib,strategy,...}.rs` (post-S16).

### Witness

- `testbed/tests/audit/arch15_notifications.sh` — subscribe to
  `/localhost/nfd/faces/notifications`, create a face, observe the
  event.

---

## S18 — `Protocol::install(builder, post_build)` (ARCH-13)

### Signature

```rust
// crates/spec/ndn-engine/src/installable.rs (new)
pub trait InstallableProtocol {
    /// Called during EngineBuilder construction; the protocol may add
    /// faces, register routing protocols, or schedule post-build work.
    fn install(self: Arc<Self>, builder: &mut EngineBuilder, post_build: &mut PostBuildQueue);
}

pub struct PostBuildQueue { ... }   // queued FIB writes, neighbour seeds, FIB-prefix registrations

// Each routing/discovery/face-system module exposes:
impl InstallableProtocol for NlsrProtocol { ... }
impl InstallableProtocol for DvProtocol { ... }
impl InstallableProtocol for ServiceDiscoveryProtocol { ... }
```

`binaries/spec/ndn-fwd/src/main.rs` reduces to:

```rust
let mut builder = EngineBuilder::new(cfg);
let mut post = PostBuildQueue::new();
for protocol in enabled_protocols(&cfg) {
    protocol.install(&mut builder, &mut post);
}
let (engine, shutdown) = builder.build().await?;
post.apply(&engine).await;
```

### Why

`ndn-fwd/main.rs` at 2512 lines is a wiring monolith — every new
protocol touches it. NFD avoids this because its protocols are
separate processes; ndn-rs's embedded model needs the install hook to
recover the locality.

### File targets

- `crates/spec/ndn-engine/src/installable.rs` (new).
- `crates/spec/ndn-routing/src/protocols/nlsr/protocol.rs` — impl
  `InstallableProtocol`.
- DV — same.
- `binaries/spec/ndn-fwd/src/main.rs:304-1826` — extract the per-
  protocol blocks into the protocols' own `install()` methods.

### Migration impact

- `ndn-fwd/main.rs` shrinks ~1500 lines.
- External binaries embedding ndn-rs (e.g. dioxus-demo) gain the
  same install-hook ergonomics.
- Decision §5 — `EngineBuilder::routing_protocol`,
  `routing_protocol_dyn`, `discovery`, and `discovery_arc` are
  deleted; `EngineBuilder::install(p)` is the only entry. Protocols
  that fill only one slot ship trivial `install` impls. DV's
  current pattern of registering as both `RoutingProtocol` +
  `DiscoveryProtocol` collapses from two builder calls to one.

### Witness

- All existing top-level integration scenarios
  (`testbed/tests/scenarios/`) must remain green.
- `arch13_protocol_install.sh` — GREP-PROOF that
  `ndn-fwd/main.rs` no longer contains protocol-specific FIB writes
  or CallbackFace construction.

---

## S19 — FaceUri scheme documentation (ARCH-17)

### Decision

`shm://` and `serial://` stay as ndn-rs-proprietary URI schemes; document
this clearly in the wiki under "Face Transports". File no upstream
registration during v0.1; revisit when the NDN FaceUri registry
accepts new schemes.

### File targets

- `docs/wiki/src/face-transports.md` (or equivalent) — add a
  "Proprietary schemes" section.

### Witness

- Documentation-only; `mdbook build` succeeds.

---

## S20 — Mechanical sweeps

### S20.1 — ARCH-10 ownership-topology docstring

Top-of-file docstring on `crates/spec/ndn-engine/src/engine.rs`
explaining the Arc/Weak topology (see assessment §3.1).

### S20.2 — ARCH-19 sentinel cleanup

Falls out of S2 (NLSR migration to ndn-app). After S2 lands, no
`FaceId(u64::MAX - …)` references should remain. Witness:
`arch19_no_sentinel_face_ids.sh`.

### S20.3 — ARCH-11 confirmation

Covered by S9.

---

## What we explicitly do NOT change in Phase 2

- Wire format for any TLV — no Interest / Data / LpPacket / Status TLV
  edits beyond what's already landed in audit-honesty Phase 1.
- Mgmt verb wire surface — `ControlParameters` / `ControlResponse`
  shapes stay identical; we change how handlers are organized
  internally.
- Routing protocols' on-wire behaviour — NLSR Hello + Sync + LSA wire
  is bit-identical; DV Status TLV is bit-identical.
- BLAKE3 SignatureType 6/7 — already reserved; no change.

## Sign-off decisions (2026-05-20)

User ratified the design with five explicit decisions; embedded into the
relevant sketches above and restated here for the implementation record.

1. **S3 LinkService split — no back-compat shim.** `Face` becomes a
   `struct { transport, link_service }`; every existing `impl Face for
   …` block is rewritten as `impl Transport for …`. No blanket impl
   that lets the old trait keep compiling. Rationale: pre-v0.1 with no
   external consumers means the cheapest moment to break shape; a
   compat shim would be permanent maintenance debt for an audience
   that doesn't exist yet.
2. **S8 RoutingProtocol — delete the `*_text` methods.** The new
   `status()` / `apply_config()` / `as_any()` shape is the only
   surface; no deprecated provided defaults. Rationale: same as S3 —
   if no caller relies on the old methods, keeping them around is
   pure cost.
3. **S13 ChainedPolicy — first-Deny.** Any policy in the chain that
   returns `Deny` kills the chain (matches ndn-cxx
   `policy-config-file.cpp` composition semantics).
4. **S16 MgmtModule — single crate, single `lib.rs` orchestrator,
   modules split into sibling files.** Structure:
   ```
   crates/spec/ndn-mgmt/src/
       lib.rs              (router, mount_management, listeners, dispatch)
       module.rs           (trait + MgmtContext)
       modules/
           mod.rs          (re-exports)
           rib.rs
           routing.rs
           …
   ```
   Each `modules/*.rs` is reachable via `pub mod modules;` from
   `lib.rs`; `lib.rs` registers each module's `MgmtModule` impl in the
   `MgmtRouter` it builds inside `mount_management`. No separate
   sub-crates — keeps Cargo metadata, feature flags, and
   `cfg(target_arch = "wasm32")` gating in one place.
5. **S18 InstallableProtocol — subsume.** `EngineBuilder::routing_protocol()`,
   `routing_protocol_dyn()`, `discovery()`, and `discovery_arc()` are
   deleted. Everything goes through `InstallableProtocol::install`.
   `RoutingProtocol`-only / `DiscoveryProtocol`-only protocols get
   trivial `install` impls that register exactly one slot.
   `EngineBuilder::install(p)` is the only entry. Rationale: zero
   downside in performance (one trait method call at build time),
   ergonomics (DV today calls both `discovery_arc` and
   `routing_protocol_dyn` on the same Arc — one `install` is shorter),
   or extensibility (a future protocol kind doesn't need a new
   `EngineBuilder` method). The "convenience" doubt evaporates once
   `install` itself is the convenience.

The implementation phase is open. Tier-0 starts now; halt after Tier-0
for review before Tier-1.

## Status table (2026-05-20)

| Sxx | ARCH | Tier | Status | Witness |
| --- | --- | --- | --- | --- |
| S1  | ARCH-16 | Tier-2 | ✅ landed | arch16_connection.sh |
| S2  | ARCH-1+19 | Tier-2 | ✅ landed (NLSR migrated) | arch19_no_sentinel_face_ids.sh |
| S3  | ARCH-4 | Tier-3 | ✅ landed | arch4_passthrough_no_lp_encode.sh |
| S4  | ARCH-5 | Tier-2 | ✅ landed | arch5_facekind.sh |
| S5  | ARCH-2 | Tier-1 | ✅ landed | arch2_strategy_registry.sh |
| S6  | ARCH-9 | Tier-1 | ✅ landed | arch9_strategy_schedule.sh |
| **S7** | **ARCH-14** | **Tier-4** | **✅ landed 2026-05-20 (DOCS-only)** | **arch14_strategy_filter_docs.sh** |
| S8  | ARCH-3 | Tier-1 | ✅ landed | arch3_routing_status.sh |
| S9  | ARCH-11 | Tier-0 | ✅ landed | arch11_routing_lifecycle.sh |
| S10 | ARCH-18 | Tier-2 | ✅ landed | arch18_discovery_context.sh |
| **S11** | **ARCH-6** | **Tier-4** | **✅ landed 2026-05-20 (DV only; NLSR queued Phase-2b)** | **arch6_status_bridge.sh** |
| S12 | ARCH-8 (signing) | Tier-3 | ✅ landed | a09 / sign_packet tests |
| S13 | ARCH-8 (validation) | Tier-3 | ✅ landed | ChainedPolicy tests |
| S14 | ARCH-20 | Tier-3 | ✅ landed | arch20_trust_handle_uniform.sh |
| **S15** | **ARCH-7** | **Tier-4** | **✅ landed 2026-05-20** | **arch7_ndnsd_adapter.sh** |
| **S16** | **ARCH-12** | **Tier-4** | **✅ landed 2026-05-20** | **arch12_mgmt_modules_split.sh** |
| **S17** | **ARCH-15** | **Tier-4** | **✅ landed 2026-05-20** | **arch15_notifications.sh** |
| **S18** | **ARCH-13** | **Tier-4** | **✅ landed 2026-05-20 (incl. Phase-2b main.rs trim → 727 lines)** | **arch13_protocol_install.sh** |
| S19 | ARCH-17 | Tier-0 | ✅ landed | arch17_faceuri_doc.sh |
| S20 | mechanical | Tier-0 | ✅ landed | n/a |
