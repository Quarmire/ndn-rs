# Architecture-gap inventory (pre-v0.1.0)

Phase 2 of the release-readiness program: a flat list of architectural drift
points, hacky patterns, and seams that pre-date the tiered-API design. No
phasing, no remediation order — that is in `refactorability-assessment-2026-05-20.md`.

Conventions:

- **Severity** uses the audit alphabet (BLOCKER / MAJOR / MINOR / DOCS) but
  reframed for architecture: BLOCKER = ships a hostile API; MAJOR = forces
  external consumers to reach into private guts; MINOR = drift you'd rather
  not document as supported; DOCS = naming / discoverability only.
- File:line refs point at the head of the construct. References are valid
  as of `1109ba4` (audit honesty pass complete).
- Cross-refs to `docs/notes/spec-compliance-audit-2026-04-20.md` use the
  audit's own letter codes (A.xx, B.xx, …).

## ARCH-1 — NLSR runs three CallbackFaces plus two private UDP faces, bypassing the ndn-app API

- **Severity:** RESOLVED 2026-05-20
- **Original drift:**
  - `binaries/spec/ndn-fwd/src/main.rs:840-878` — two `UdpFace::bind` calls
    with sentinel `FaceId(u64::MAX - 1)` and `FaceId(u64::MAX)`, stashed in
    `nlsr_cfg.hello_face` / `sync_face`. Faces deliberately not added to
    the engine FaceTable.
  - `binaries/spec/ndn-fwd/src/main.rs:889-969` — three `CallbackFace`s
    glued to NLSR internals (`handle_incoming_interest`,
    `sync_inbound_sender`, `handle_lsa_interest`).
  - `crates/spec/ndn-routing/src/protocols/nlsr/protocol.rs:79-100` —
    `hello_face` / `sync_face` config fields.
- **Resolution:** Migration done in two passes:
  1. The NDNLPv2 `NextHopFaceId` (TLV 0x0330) trait surface — already
     shipped on `main` (`InterestBuilder::pin_face` +
     `Consumer::fetch_on` + `Consumer::fetch_with_on` +
     `LpHeaders::next_hop_face_id`, with `encode_lp_with_headers`
     writing tags in ascending TLV order). The engine strategy stage
     honours the header via `NextHopOverride::Forward` at
     `crates/spec/ndn-engine/src/stages/strategy.rs:79-98`.
  2. NLSR body migration (this commit) —
     `crates/spec/ndn-routing/src/protocols/nlsr/{protocol.rs,hello.rs,sync.rs}`
     no longer reference `ErasedFace`, `hello_face`, or `sync_face`.
     `NlsrProtocol::with_io(config, NlsrIo)` accepts engine-allocated
     `FaceId`s per neighbour plus one shared sync/LSA `InProcHandle`
     and one Hello `InProcHandle` per neighbour. Hello uses
     `Consumer::fetch_on(face_id, name)` (per-loop Consumer);
     Sync + LSA outbound goes through a shared Consumer with
     `NextHopFaceId` pinning to the first neighbour;
     `binaries/spec/ndn-fwd/src/main.rs` spawns three
     `Producer::serve` mounts (Hello / Sync / LSA inbound) with FIB
     entries pointing at the producer InProcFaces.
- **Engine cleanup landed with the migration:**
  `crates/spec/ndn-engine/src/dispatcher/inbound.rs` now only flips
  `face_states[fid].uses_lp = true` for non-local faces. The previous
  unconditional flip turned the per-face egress LP-wrap on for any
  local (InProc/App) face that received an LP packet — including the
  Consumer that pins outbound via `NextHopFaceId`. The result was
  `run_face_sender` LP-wrapping every reply Data; PSync's raw-byte
  `0x06` check then silently dropped the LP-wrapped Sync Data and
  reconciliation stalled. The new code matches NFD's behaviour
  (Internal/App faces never speak LP). Also removed the redundant
  point-to-point `[[face]]` entry from
  `testbed/configs/ndn-fwd-nlsr/ndn-fwd.toml` (the old
  `find_face_by_uri` lookup that needed it is gone), and added a
  repo-root `.dockerignore` so testbed builds don't ship `target/`.
- **Witnesses (all PASS):**
  - `testbed/tests/audit/arch1_nlsr_uses_app_api.sh` (GREP-PROOF) —
    pins absence of `ErasedFace` / `hello_face` / `sync_face` /
    `CallbackFace` in NLSR scope and presence of `NlsrProtocol::with_io`.
  - `testbed/tests/audit/g04_nlsr_interop.sh` (INTEROP) — live two-way
    LSA exchange against ndn-cxx NLSR converges in ≤ 5 s after
    container start; bit-identical wire format before/after migration.
- **Cross-ref:** `docs/notes/routing-engine-integration-2026-05-19.md:67-84`;
  `dvr-ndnd-alignment-NEXT.md:101` filed the original gap.

## ARCH-2 — Plugin strategy registry is a hardcoded match arm

- **Where:** `crates/spec/ndn-mgmt/src/lib.rs:2077-2098` —
  `create_strategy_by_name` matches `b"best-route"` and `b"multicast"`
  literally; anything else returns `None`. The runtime `StrategyTable::insert`
  works (see `routing-engine-integration-2026-05-19.md:97-103`); the gap is
  purely the factory.
- **Why it is drift:** NFD registers strategies via a static
  `StrategyRegistry` (`NFD/daemon/fw/strategy.hpp::registerType<S>()`) that
  third-party strategy crates plug into via static initialisers. ndn-rs
  closes off that extension point.
- **Proposed fix shape:** an `inventory`- or `linkme`-backed
  `StrategyRegistry` in `ndn-strategy`, populated by each strategy crate via
  a `register_strategy!(name, builder)` macro. Mgmt looks up names through
  the registry rather than a match.
- **Severity:** MINOR.
- **Cross-ref:** `routing-engine-integration-2026-05-19.md:118-124`;
  [[routing-as-wasm-NEXT]].

## ARCH-3 — `RoutingProtocol` trait grows a `*_text` method per management verb

- **Where:** `crates/spec/ndn-engine/src/routing.rs:25-75` — five
  string-returning methods (`status_text`, `neighbors_text`, `lsdb_text`,
  `config_text`) plus an `apply_runtime_config(params: &str)` stringly-typed
  setter. Added 1b1edb9 + b12eb51 + c57a6bc for G.10.
- **Why it is drift:** every new protocol-specific verb (NLSR `lsdb`, DV
  `dvr-config`, future link-state-DB dumps) is shaped like text rendering
  on the trait. The actual data — `Vec<NextHop>`, `LsdbEntry`, `DvConfig`
  — never escapes the protocol crate, so mgmt can't render JSON / TLV
  consistently across protocols. The G.10 binary Status TLV codec
  (commit 98e7d33) already exists alongside, doubling the surface (see ARCH-6).
- **Proposed fix shape:** a typed `RoutingProtocolStatus` enum (or
  per-protocol downcast via `as_any()`) returning structured data; mgmt
  formats it once. Drop `*_text` from the trait.
- **Severity:** MAJOR (every new routing protocol pays the cost otherwise).

## ARCH-4 — `Face` trait fuses LinkService and Transport in one async trait

- **Where:** `crates/spec/ndn-transport/src/face.rs:298-358` — the `Face`
  trait owns `recv`, `send`, `send_with_source`, `kind`, `link_type`,
  `local_uri`, `remote_uri`. LP encode/decode is decided by each impl
  based on `FaceKind::scope()` (see the docstring at 326-337 and how
  `StreamFace` toggles `lp_encode`). Reliability landed off by default
  in the same trait (audit B.06, commit 79801b2 → `engine.rs` +
  `dispatcher/mod.rs`).
- **Why it is drift:** NFD splits `Face = LinkService + Transport`
  (`NFD/daemon/face/face.hpp:41-101`), so `LpReliability`, `Lossless`,
  `IncomingFaceId`, fragmentation, and counters live on a swappable
  service above an opaque byte transport. ndn-rs's fused trait makes it
  hard to enable LP reliability on one face (e.g. NLSR's hello link)
  without changing the transport impl, and the source-face provenance
  path (audit E.02) had to grow `send_with_source` as a side channel on
  the same trait.
- **Proposed fix shape:** split into `Transport` (byte send/recv +
  URIs + kind) and `LinkService` (LP wrap/unwrap, reliability,
  IncomingFaceId tagging, fragmentation) traits, with a `Face` struct
  that composes them. Existing impls become `Transport` impls; the
  default `LinkService` is the current LP-encode-if-non-local rule.
- **Severity:** RESOLVED 2026-05-20.
- **Cross-ref:** audit B.06 (DOCUMENTED) + E.02 (RESOLVED via tag-bag).
- **Closure note:** S3 landed with the prescribed shape — `Transport`
  (`crates/spec/ndn-transport/src/transport.rs`) +
  `LinkService` (`…/src/link_service.rs`) +
  `Face` struct (`…/src/face.rs`). The fused trait is deleted; every
  pre-split `impl Face for …` block (StreamFace, UdpFace,
  MulticastUdpFace, CallbackFace, InProcFace, SpscFace, Bluetooth,
  Ethernet, WebSocket, WebTransport, WebRtc, SharedWorker, SimFace,
  ComputeFace, dioxus-demo AppFace, dashboard browser AppFace,
  WebRtcFaceAdapter, ndn-routing MemoryLink, ndn-engine decode-test
  MockFace) is now `impl Transport for …`. `EngineBuilder::face` takes
  a `T: Transport` and wraps with the default LinkService;
  `EngineBuilder::face_composed` accepts a pre-composed `Face` for
  callers picking a non-default LinkService. LP-encode + fragmentation
  for the core transports (StreamFace / UdpFace / MulticastUdpFace)
  moved into `LpLinkService`; legacy LP code in the
  platform-specific transports (Ethernet, BLE, WebSocket,
  WebTransport) is now dead-but-safe under the LpLinkService's
  idempotent `is_lp_packet` passthrough and is queued for a Phase-2b
  follow-up. F.04, E.02, ARCH-1, ARCH-19 witnesses remain green
  alongside the new `arch4_passthrough_no_lp_encode.sh`.

## ARCH-5 — `InProcFace` (FaceKind::App) is reused as a generic in-process escape hatch

- **Where:**
  - `crates/spec/ndn-face-local/src/lib.rs:97-99` — InProcFace returns
    `FaceKind::App` unconditionally.
  - `crates/spec/ndn-mgmt/src/lib.rs:193` — mgmt mounts itself on an
    `InProcFace` (so the mgmt socket appears as `app`).
  - `crates/spec/ndn-mgmt/src/lib.rs:3541` — security/keychain handler
    mounts another `InProcFace`.
  - `binaries/spec/ndn-fwd/src/main.rs:1009-1011` — DV's fetch /
    produce inner faces are `InProcFace`s.
  - `binaries/spec/ndn-fwd/src/demo_ca.rs` — demo CA face.
  - `crates/spec/ndn-faces/src/callback.rs:97-98` — `CallbackFace` also
    returns `FaceKind::App`.
- **Why it is drift:** `FaceKind` already has the right vocabulary —
  `Internal`, `Management`, `Compute`, and `App` are separate variants
  (`crates/spec/ndn-transport/src/face.rs:57-93`) — but every
  non-network face is stamped as `App`. NFD reserves the `internal://`
  scheme for the management-dispatcher pair (audit F.12), and uses
  `Management` for operator-trust faces.
- **Proposed fix shape:** `InProcFace::new_kind(face_id, cap, kind)`
  constructor; mgmt mount uses `FaceKind::Internal`, DV inner pair uses
  `FaceKind::App` (it is acting as an application), demo CA uses
  `FaceKind::Compute` or `App`. The classification feeds
  `FaceStatus.Flags` and the `effective_require_signed` check
  (E.03 RESOLVED commit; `binaries/spec/ndn-fwd/src/main.rs`).
- **Severity:** MINOR (architectural clarity; observable via FaceStatus
  and authz).
- **Cross-ref:** audit F.12 (DOCUMENTED).

## ARCH-6 — Routing-protocol status surface — **RESOLVED 2026-05-20 (Tier-4 / S11)**

- **Where (was):** two parallel shapes — binary Status TLV under
  `ndn-routing/protocols/dv/tlv.rs::Status`, vs text via the NFD-style
  mgmt verb `routing/dvr-status`. ndnd's `dvc status` could not query
  ndn-rs without a custom adapter.
- **Resolution (2026-05-20, Tier-4 / S11):** new
  `crates/spec/ndn-mgmt/src/status_bridge.rs::mount_routing_status`
  helper. `DvInstaller::install` now mounts a Producer at
  `/localhost/nlsr/status` (the prefix ndnd's `dvc` consumer
  expresses, per
  `~/Documents/Dev/ndnd/tools/dvc/dvc_status.go:22`); the Data
  Content is the binary `Status` TLV encoded by
  `ndn_routing::protocols::dv::tlv::Status::encode_content`. The
  NFD-style text mgmt verbs (`/localhost/nfd/routing/dvr-status` etc.)
  stay in place — operators get both formats. NLSR doesn't have a
  binary status codec today; its status producer is queued as
  Phase-2b.
- **Witness:** `testbed/tests/audit/arch6_status_bridge.sh`
  (GREP-PROOF + RUST-INTEG against
  `crates/spec/ndn-mgmt/tests/status_bridge.rs`). PASS 2026-05-20.
- **Cross-ref:** audit G.10 close commits 1b1edb9, b12eb51, c57a6bc.

## ARCH-7 — Service discovery — **RESOLVED 2026-05-20 (Tier-4 / S15)**

- **Where (was):** the mgmt `module::SERVICE` verbs
  (ANNOUNCE / WITHDRAW / BROWSE) under
  `/root/{services,service-info,updates}` were the only surface; no
  NDNSD-layout Producer/Consumer wrappers for cross-impl interop.
- **Decision (sign-off 2026-05-20):** keep the NFD-style mgmt verbs
  as the local control plane; add an optional adapter that
  publishes/consumes under the NDNSD layout in parallel.
- **Resolution (2026-05-20, Tier-4 / S15):**
  `crates/spec/ndn-mgmt/src/ndnsd_adapter.rs` ships
  `NdnsdServiceInfo` + `mount_ndnsd_discovery(builder, post_build,
  root_prefix, list_provider)`. The helper mounts a long-lived
  Producer at `<root>/NDNSD/discovery`; on each Interest the
  `list_provider` snapshot is encoded via `encode_service_list` into
  the Data Content. v1 encoding is a flat `<name>\tfreshness=<ms>\n`
  text line per service — the canonical NDNSD `service-info` TLV is
  queued as Phase-2b. Per-service variants at
  `<root>/<identifier>/NDNSD/service-info` likewise queued.
  ANNOUNCE/WITHDRAW/BROWSE mgmt surface unchanged.
- **Witness:** `testbed/tests/audit/arch7_ndnsd_adapter.sh`
  (GREP-PROOF + RUST-INTEG against
  `crates/spec/ndn-mgmt/tests/ndnsd_adapter.rs`). PASS 2026-05-20.
  Note: no NDNSD reference impl exists in ndnd / ndn-cxx / NFD today
  so the witness is in-proc only.
- **Cross-ref:** audit G.07 (DOCUMENTED 2026-05-20).

## ARCH-8 — `KeyChain::signer()` and `Validator` lack ndn-cxx-style composition

- **Where:**
  - `crates/spec/ndn-security/src/keychain.rs:181-183` —
    `Identity::signer()` returns the identity's default `Arc<dyn Signer>`,
    no `SigningInfo` parameter.
  - `crates/spec/ndn-security/src/keychain.rs:192-200` —
    `Identity::validator()` constructs a `Validator` with `TrustSchema::
    hierarchical()` (so the audit C.17 "accept_all default" claim is
    stale — current code uses hierarchical).
- **Why it is drift:** ndn-cxx's `KeyChain::sign(data,
  SigningInfo(signerType, signerName, signatureInfo))`
  (`~/Documents/Dev/ndn-cxx/ndn-cxx/security/key-chain.hpp:300, 329`)
  composes signer selection (identity / key / cert / HMAC / digest-sha256)
  in one parameter. ndn-rs forces the caller to look up an `Identity`
  first and uses its default key. ndnd's `client.SuggestSigner(name)`
  (`~/Documents/Dev/ndnd/std/object/client_produce.go:123`) is a LVS-
  driven sibling. The DV signing module already wants this hook
  (`crates/spec/ndn-routing/src/protocols/dv/signing.rs:465` — deferred to v0.2).
- **Proposed fix shape:** `KeyChain::sign(data, SigningInfo)` and an
  LVS-aware `SuggestSigner` trait method. `Validator` gets a
  `ValidationPolicy` composition layer mirroring ndn-cxx's
  (`security/validator.hpp`) — schema, certificate-fetcher, anchor set,
  policy-on-name-relation — instead of the current monolithic struct.
- **Severity:** MINOR (existing default is safe; ergonomics only).

## ARCH-9 — `ForwardingAction::ForwardAfter` is an ndn-rs strategy primitive not in NFD

- **Where:** `crates/spec/ndn-engine/src/stages/strategy.rs:159-182`
  (`tokio::spawn` + PIT re-check + send).
- **Why it is drift:** NFD's strategy API (Developer Guide §5) gives
  `sendInterest` / `sendNack` / `afterReceiveInterest` plus a
  `scheduleEvent(delay, callback)` that runs *in strategy context*.
  Strategy code ported from ndn-cxx / python-ndn expects callback
  scheduling; ndn-rs's `ForwardAfter` is a different primitive that
  doesn't compose with NFD-style strategies.
- **Proposed fix shape:** add `Strategy::schedule(delay) -> ScheduledEvent`
  returning a handle the strategy can use to call back into itself
  with the current `StrategyContext`. Keep `ForwardAfter` as syntactic
  sugar on top.
- **Severity:** MINOR (extension, not breakage).
- **Cross-ref:** audit D.14 (DOCUMENTED).

## ARCH-10 — `EngineInner` ownership topology is mixed Arc/Weak

- **Where:**
  - `crates/spec/ndn-engine/src/engine.rs:174-208` — `EngineInner` holds
    every subsystem as `Arc<…>` (fib, rib, routing, pit, cs, face_table,
    measurements, strategy_table, validator, replay_guard, face_states,
    discovery, neighbors, runtime).
  - `crates/spec/ndn-engine/src/builder.rs:363-368` —
    `EngineDiscoveryContext::new(Arc::downgrade(&inner), …)` and
    `inner.discovery_ctx.set(Arc::clone(&discovery_ctx))` close the
    cycle through a `Weak`.
  - `crates/spec/ndn-engine/src/discovery_context.rs:32-46` — the
    `pub(crate) inner: Weak<EngineInner>` field is the only `Weak` in
    the engine; everything else clones `Arc`.
- **Why it is drift:** the topology is "everything is Arc except the
  one back-pointer we need to break a cycle on." That works, but
  there's no documented ownership rule, so the next subsystem that
  needs an engine-back-pointer will either clone (memory leak on
  shutdown) or invent a second Weak path.
- **Proposed fix shape:** crate-level docstring on `engine.rs`
  explaining "every subsystem holds the engine via `Weak<EngineInner>`
  and upgrades on each call; `ForwarderEngine` is the only `Arc` owner."
  Migrate the half-dozen subsystems that currently hold `Arc<FaceTable>`
  / `Arc<Rib>` etc. to upgrade-on-call once the rule is set, OR keep
  the current shape and document why the cycle is only via discovery.
- **Severity:** DOCS (no observable bug; clarity for v0.1 contributors).

## ARCH-11 — Routing-protocol lifecycle is not documented

- **Where:** `crates/spec/ndn-engine/src/routing.rs:77-83, 113-145,
  162-174, 177-183` — `ProtocolHandle` keeps `Arc<dyn RoutingProtocol>`
  next to the cancel token. `disable(origin)` drops the Arc; the
  protocol's `start()` task is expected to react to `cancel`.
  `Drop for RoutingManager` cancels all child tokens but does NOT
  wait for tasks to finish.
- **Why it is drift:** if a protocol's `start()` task holds Arcs
  through long awaits (e.g. NLSR's PSync `JoinHandle`), engine
  shutdown returns to the caller before those tasks are joined —
  potentially racing the runtime's task drop with the engine's
  `EngineInner` drop. The 1b1edb9 commit added the `Arc<dyn
  RoutingProtocol>` field to allow mgmt verb handlers to call
  `status_text()`, which means the Arc has two refholders now (mgmt
  + the task itself), and ordering between disable() and an
  in-flight `status_text()` is unspecified.
- **Proposed fix shape:** `RoutingManager::stop_and_flush` should
  await the task (`_task` field becomes `task: JoinHandle<()>`,
  joined after `cancel.cancel()`). Document the ordering: cancel →
  await task → drop Arc → flush RIB.
- **Severity:** MINOR.

## ARCH-12 — `ndn-mgmt/src/lib.rs` is a 5632-line monolith — **RESOLVED 2026-05-20 (Tier-4 / S16)**

- **Where:** previously `crates/spec/ndn-mgmt/src/lib.rs` (only file in
  the crate). Twenty `handle_<module>` functions in one file.
- **Why it was drift:** NFD splits each module into its own file under
  `daemon/mgmt/` (`fib-manager.cpp`, `face-manager.cpp`, etc.). One
  module = one extension point; ndn-rs collapsed them all into one
  crate with the only boundary being function names.
- **Resolution (2026-05-20, Tier-4 / S16):** split into per-module
  files under `crates/spec/ndn-mgmt/src/modules/{rib, faces, fib,
  strategy, cs, status, routing, discovery, neighbors, service,
  measurements, security, config, log, coding, rate_limit}.rs`. Each
  is a stateless unit struct implementing the new `MgmtModule` trait
  (in `module.rs`). `MgmtRouter` dispatches by module-name lookup;
  `modules::register_builtins` wires the full set. Auth helpers
  moved to `auth.rs`, wire helpers to `wire.rs`, listeners to
  `listeners.rs`. `lib.rs` is 512 lines (witness cap: 800). All
  54 ndn-mgmt unit tests + 11 integration tests still pass; wire
  bytes unchanged.
- **Witness:** `testbed/tests/audit/arch12_mgmt_modules_split.sh`
  (GREP-PROOF + RUST-UNIT) — PASS 2026-05-20.

## ARCH-13 — `binaries/spec/ndn-fwd/src/main.rs` wiring monolith — **RESOLVED 2026-05-20 (Tier-4 / S18 + Phase-2b)**

- **Where:** previously `main()` ran from line 304 to 1826 with inline
  NLSR / DV / demo-CA / discovery / mgmt blocks intermixed with face
  listeners.
- **Why it was drift:** every new protocol, listener, or transport
  forced a diff into the same file.
- **Resolution (2026-05-20, Tier-4 / S18) — first half:** the
  `InstallableProtocol` trait + `PostBuildQueue` ship in
  `crates/spec/ndn-engine/src/installable.rs`. Old chaining methods
  `routing_protocol` / `routing_protocol_dyn` / `discovery` /
  `discovery_arc` on `EngineBuilder` are **deleted** (strict subsume
  per Decision §5); replaced by `&mut self` primitives
  `register_routing_protocol(Arc<dyn RoutingProtocol>)` /
  `register_discovery(Arc<dyn DiscoveryProtocol>)` /
  `add_face<T: Transport>` / `add_face_composed(Face)` plus the
  consuming `install<P: InstallableProtocol>(Arc<P>, &mut PostBuildQueue) -> Self`
  entry. `binaries/spec/ndn-fwd/src/installs/{nlsr.rs, dv.rs}` host
  the per-protocol install adapters; `main.rs` collapses the NLSR + DV
  setup to a pair of `prepare → install` calls and a single
  `post_build.apply(&engine, &cancel)` after `build()`. Phase-2b
  (2026-05-20) finished the trim by extracting face listeners +
  WT/WebRTC mounts + auto-multicast + hotplug watcher to
  `face_setup.rs`, tracing setup to `tracing_init.rs`, transport
  listeners to `transport_listeners.rs`, security identity loading
  to `security_init.rs`, and small utilities to `host_helpers.rs`.
  `main.rs` is now **727 lines** (under the 800-line cap the
  witness gates on, down from 2602 originally).
- **Witness:** `testbed/tests/audit/arch13_protocol_install.sh`
  (GREP-PROOF + RUST-UNIT). PASS 2026-05-20.

## ARCH-14 — `StrategyFilter` composition — **RESOLVED 2026-05-20 (Tier-4 / S7, DOCS-only)**

- **Where (was):** `crates/spec/ndn-strategy/src/{filter.rs, filters/}`,
  plumbed through `StrategyStage`. Filters not exposed via the
  NFD-canonical mgmt surface but unmarked in code/docs as "builder-only".
- **Decision (sign-off 2026-05-20, Decision §1):** keep
  `StrategyFilter` as an ndn-rs-specific engine-builder extension; the
  mgmt surface stays NFD-parity (one strategy per prefix). No API
  change in v0.1 — document the scope.
- **Resolution (2026-05-20, Tier-4 / S7):**
  - `crates/spec/ndn-strategy/src/filter.rs` gained a module-level
    `//!` doc + a trait-level scope warning: "advanced engine-builder
    use only; never wired into the mgmt surface".
  - `docs/wiki/src/design/strategy-composition.md` gained the
    "Scope — engine-builder only" subsection with rationale and a
    worked `ComposedStrategy::new` example.
  - `crates/spec/ndn-mgmt/src/modules/strategy.rs` verified clean of
    any `StrategyFilter` reference (GREP witness).
- **Witness:** `testbed/tests/audit/arch14_strategy_filter_docs.sh`
  (GREP-PROOF only — DOCS-only finding). PASS 2026-05-20.
- **Severity:** MINOR.
- **Cross-ref:** audit D.15 (DOCUMENTED).

## ARCH-15 — Management notifications missing — **RESOLVED 2026-05-20 (Tier-4 / S17)**

- **Where (was):** no `/localhost/nfd/<module>/notifications/<seq>`
  producer; the mgmt surface was pull-only.
- **Resolution (2026-05-20, Tier-4 / S17):**
  `crates/spec/ndn-mgmt/src/notification.rs` ships
  `NotificationStream<T>` + the `NotificationEvent` trait. Three
  streams are mounted by [`mount_management`] (`FaceEvent` /
  `RouteEvent` / `StrategyEvent`) at `/localhost/nfd/{faces, rib,
  strategy-choice}/notifications`. Each per-module `MgmtModule::dispatch`
  publishes on successful state changes (faces create/destroy, rib
  register/unregister, strategy-choice set/unset). Subscribers issue
  a persistent Interest at `<prefix>/seg=<N>`; the producer serves the
  cached Data immediately when seq `N` is already in the ring, or
  holds the Interest on a `tokio::sync::Notify` until the next
  publish raises seq to `N`. Wire shape is `Data` with name
  `<prefix>/seg=<seq>`, content = `NotificationEvent::encode()`
  (per-event minimum-viable TLV; NFD-canonical
  `FaceEventNotification` shape is queued as Phase-2b).
- **Witness:**
  `testbed/tests/audit/arch15_notifications.sh` (GREP-PROOF +
  RUST-INTEG against the two new tests in
  `crates/spec/ndn-mgmt/tests/notifications.rs`). PASS 2026-05-20.
- **Cross-ref:** audit E.05 (MAJOR).

## ARCH-16 — Embedded engine vs. external forwarder is plumbed twice in ndn-app

- **Where:** `crates/spec/ndn-app/src/connection.rs` (the `NdnConnection`
  enum) — `External(ForwarderClient)` and `Embedded(InProcHandle)` are
  two parallel branches in every `Consumer::fetch_wire`, `send_raw`,
  `recv_data`, `Producer::serve`. Both ultimately speak the NDN wire
  protocol, but each method matches on the enum.
- **Why it is drift:** the abstraction is the wire protocol; the
  enum splits it. ndnd's `engine.Express(interest, callback)` works
  identically regardless of whether the engine is in-process or
  reached over an external socket — the embedding is hidden inside
  the engine, not surfaced in the API.
- **Proposed fix shape:** `Consumer` / `Producer` take an
  `Arc<dyn Connection>` (trait with `send` / `recv` / `register_prefix`).
  Two impls: `IpcConnection(ForwarderClient)` and
  `InProcConnection(InProcHandle)`. The enum match disappears.
- **Severity:** MINOR (mostly cleanup; reduces the API surface delta
  between Develop-tier and Extend-tier).

## ARCH-17 — SHM and Serial face URI schemes are ndn-rs inventions

- **Where:** `crates/spec/ndn-faces/src/local/shm/spsc.rs` (emits
  `shm://...`), `crates/spec/ndn-faces/src/serial/serial.rs` (emits
  `serial://dev:baud`).
- **Why it is drift:** there is no NDN FaceUri standard for either.
  ndn-rs is the only impl shipping SHM faces, and the `serial://`
  scheme follows the esp8266ndn convention but isn't registered.
- **Proposed fix shape:** keep behaviour, document the schemes as
  ndn-rs-proprietary in the wiki, register them upstream if/when
  the FaceUri registry accepts new schemes. No code change.
- **Severity:** DOCS.
- **Cross-ref:** audit F.07 / F.08 (DOCUMENTED).

## ARCH-18 — Discovery + routing share a single `EngineDiscoveryContext` back-channel

- **Where:** `crates/spec/ndn-engine/src/discovery_context.rs:32-46`.
  Both `DiscoveryProtocol` impls and `RoutingProtocol` impls reach
  state changes (`update_neighbor`, FIB writes) through this single
  context value.
- **Why it is drift:** the context conflates two concerns —
  discovery's neighbour-state mutations and routing's RIB / FIB
  writes — into one Weak-back-pointered struct. A new subsystem
  needs to extend this struct or invent a new one, and the line is
  fuzzy.
- **Proposed fix shape:** split into `DiscoveryContext` (neighbour
  table writes) and `RoutingContext` (RIB writes). The latter already
  exists in `crates/spec/ndn-engine/src/routing.rs:13-18` as
  `RoutingHandle`; the gap is that DV uses both `RoutingHandle`
  *and* the discovery context (its `on_inbound` / `on_tick` path).
- **Severity:** MINOR.

## ARCH-19 — `FaceId` sentinels are used to signal "not in the engine table"

- **Severity:** RESOLVED 2026-05-20 (closed by ARCH-1).
- **Original drift:** `binaries/spec/ndn-fwd/src/main.rs:849-850, 865-866` —
  `FaceId(u64::MAX - 1)` / `FaceId(u64::MAX)` for NLSR's private Hello /
  sync faces.
- **Resolution:** the ARCH-1 migration deleted the private-face
  workaround entirely; the NLSR block now allocates every face via
  `builder.alloc_face_id()` (engine UDP per neighbour + per-loop Hello
  InProcFace + shared sync/LSA InProcFace + three Producer
  InProcFaces). Zero `FaceId(u64::MAX...)` occurrences remain.
- **Witness:** `testbed/tests/audit/arch19_no_sentinel_face_ids.sh`
  (GREP-PROOF) — exits 0; pins zero `FaceId([…]u64::MAX[…])` in
  `binaries/spec/ndn-fwd/src/`.

## ARCH-20 — `KeyChain::sign_data` for DV signing is wrapped in a `Trust` handle pattern

- **Where:** `crates/spec/ndn-routing/src/protocols/dv/signing.rs:1-100,
  460-470` — `InsecureTrust::handle()`, `StaticTrust::handle()`,
  `LvsTrust::handle()` each return an `Arc<dyn DvSigner>`. The trust
  mode is selected by `[routing.dv.trust]` TOML (commits f0dd06e,
  0ef7865, b3b9f42).
- **Why it is drift:** this is the right shape *for DV*; the gap is
  that NLSR has its own ad-hoc validation (`permissive_validation` flag
  at `protocol.rs:127`) and ndn-cert has another. Three crates have
  three different "how do I select a signing/validation policy"
  patterns.
- **Proposed fix shape:** lift the `Trust` handle pattern out to
  `ndn-security` as the canonical "signing+validation policy" type,
  parameterised by protocol. DV, NLSR, ndn-cert all consume the same
  primitive. Ties into ARCH-8 (SigningInfo composition).
- **Severity:** RESOLVED 2026-05-20.
- **Closure note:** S14 lifted the trust handle to
  `crates/spec/ndn-security/src/trust.rs` as the
  `TrustPolicy` trait + three built-ins (`InsecureTrust`,
  `StaticTrust`, `LvsTrust`). `TrustPolicy::signer(for_name)`
  returns an `Arc<dyn Signer>` (or `None` for DigestSha256
  fallback); `TrustPolicy::validator()` returns the ndn-security
  `Validator` the policy wants applied. NLSR's
  `permissive_validation: bool` field is gone — the protocol-side
  config now accepts `trust_policy: Option<Arc<dyn TrustPolicy>>`,
  matching the operator-facing shape DV already had. DV's signing
  module re-exports `ndn_security::TrustPolicy`; ndn-cert's
  policy module does the same so future CA acceptors can compose
  trust + namespace + challenge + issuance policies on one
  handle. ndn-fwd's `nlsr_toml.permissive_validation` lookup is
  retired (the TOML key still parses for back-compat but is
  ignored). Witness:
  `testbed/tests/audit/arch20_trust_handle_uniform.sh` — PASSES.

  Phase-2b follow-up: thread `StaticTrust::from_keychain(engine_kc)`
  through ndn-fwd's NLSR + DV wiring so production deployments stop
  defaulting to `InsecureTrust`. The `Validator` recomposition into
  `Arc<dyn ValidationPolicy>` + fetcher + anchors + cache (S13's
  full design) likewise stages here once every consumer is on
  `TrustPolicy`.

---

## Inventory summary

| ID | Severity | Theme |
|----|----------|-------|
| ARCH-1 | RESOLVED 2026-05-20 | NLSR private-face workaround |
| ARCH-2 | MINOR | Strategy registry hardcoded |
| ARCH-3 | MAJOR | RoutingProtocol trait grows `*_text` |
| ARCH-4 | RESOLVED 2026-05-20 | Face split into Transport + LinkService |
| ARCH-5 | MINOR | `App` FaceKind as escape hatch |
| ARCH-6 | MINOR | Status surface in two shapes |
| ARCH-7 | MINOR | Service discovery as mgmt verbs |
| ARCH-8 | RESOLVED 2026-05-20 | SigningInfo (S12) + ValidationPolicy (S13) composition |
| ARCH-9 | MINOR | `ForwardAfter` not in NFD model |
| ARCH-10 | DOCS | Mixed Arc/Weak ownership undocumented |
| ARCH-11 | MINOR | Routing-protocol shutdown not joined |
| ARCH-12 | MAJOR | `ndn-mgmt/lib.rs` 5632-line monolith |
| ARCH-13 | MAJOR | `ndn-fwd/main.rs` 2512-line wiring monolith |
| ARCH-14 | MINOR | StrategyFilter composition fork |
| ARCH-15 | MAJOR | Notifications missing |
| ARCH-16 | MINOR | `NdnConnection` enum duplicates wire path |
| ARCH-17 | DOCS | `shm://` / `serial://` FaceUri proprietary |
| ARCH-18 | MINOR | Discovery+routing share one context |
| ARCH-19 | RESOLVED 2026-05-20 | FaceId sentinels in ndn-fwd |
| ARCH-20 | RESOLVED 2026-05-20 | TrustPolicy lifted to ndn-security (S14) |

Phasing and remediation: see `refactorability-assessment-2026-05-20.md`.
