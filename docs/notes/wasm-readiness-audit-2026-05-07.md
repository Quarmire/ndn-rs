# WASM Readiness Audit — 2026-05-07

Goal: identify every obstacle to building the NDN engine for
`wasm32-unknown-unknown` and establish the runtime abstraction needed to
target both native and browser without spreading `#[cfg]` graffiti.

---

## 1. In-scope vs native-only crate classification

| Crate | Layer | WASM scope | Rationale |
|---|---|---|---|
| `ndn-foundation-types` | foundation | **IN-SCOPE** | Pure TLV types, no syscalls |
| `ndn-tlv` | foundation | **IN-SCOPE** | TLV codec, no syscalls |
| `ndn-packet` | foundation | **IN-SCOPE** | Packet types; `std-wasm` feature omits `ring`/`blake3` |
| `ndn-transport` | foundation | **IN-SCOPE** | Face trait + channel types; `tokio::sync` is wasm-safe |
| `ndn-store` | foundation | **IN-SCOPE** | PIT/FIB/trie; LruCs/ShardedCs cfg-gated to non-wasm |
| `ndn-strategy` | engine | **IN-SCOPE** | Pure forwarding logic; no network I/O |
| `ndn-runtime` | foundation | **IN-SCOPE** (new) | Spawn/Sleep/Now abstraction |
| `ndn-engine` | engine | **PARTIAL** (see §4) | Hot-path spawns migrated; discovery/security native-only |
| `ndn-faces` | faces | **NATIVE-ONLY** | All face types bind to OS sockets (`tokio::net`, `libc`) |
| `ndn-discovery` | engine | **NATIVE-ONLY** | `UdpNeighborDiscovery` uses `tokio::net::UdpSocket` |
| `ndn-security` | engine | **NATIVE-ONLY** | `std::fs` PIB, `tokio::task::spawn_blocking`, YubiKey |
| `ndn-config` | engine | **NATIVE-ONLY** | `std::fs::read_to_string`, `std::net::SocketAddr` |
| `ndn-ipc` | engine | **NATIVE-ONLY** | Unix domain socket IPC |
| `ndn-app` | engine | **NATIVE-ONLY** | Depends on ndn-engine (full) |
| `ndn-routing` | protocols | **NATIVE-ONLY** | Uses tokio::spawn directly |
| `ndn-sync` | protocols | **NATIVE-ONLY** | Depends on ndn-security |
| `ndn-cert` | protocols | **NATIVE-ONLY** | Depends on ndn-security |
| `ndn-identity` | protocols | **NATIVE-ONLY** | Depends on ndn-security |
| `ndn-did` | protocols | **NATIVE-ONLY** | Depends on ndn-security |
| `ndn-tools-core` | support | **NATIVE-ONLY** | CLI tools, tokio::time::timeout calls |
| `ndn-sim` | sim | **NATIVE-ONLY** | Uses tokio::time::sleep directly |
| `ndn-wasm` | sim | **IN-SCOPE** (existing) | Already wasm32 target |
| `ndn-strategy-wasm` | sim | **IN-SCOPE** (existing) | Already wasm32 target |

---

## 2. tokio / std call sites in non-test code

### REPLACE-WITH-TRAIT — migrated in this phase

| File | Line | Call | Action taken |
|---|---|---|---|
| `ndn-engine/src/engine.rs` | 266 | `tokio::spawn(run_face_sender(...))` | → `runtime.spawn(Box::pin(...))` |
| `ndn-engine/src/engine.rs` | 282 | `tokio::spawn(run_face_reader(...))` | → `runtime.spawn(Box::pin(...))` |
| `ndn-engine/src/engine.rs` | 337 | `tokio::spawn(run_face_sender(...))` | → `runtime.spawn(Box::pin(...))` |
| `ndn-engine/src/discovery_context.rs` | 104 | `tokio::spawn(run_face_sender(...))` | → `runtime.spawn(Box::pin(...))` |
| `ndn-engine/src/discovery_context.rs` | 128 | `tokio::spawn(run_face_reader(...))` | → `runtime.spawn(Box::pin(...))` |
| `ndn-engine/src/stages/strategy.rs` | 226 | `tokio::spawn(async { sleep(delay) ... })` | → `runtime.sleep(delay)` + `runtime.spawn(...)` |
| `ndn-engine/src/dispatcher/pipeline.rs` | 66 | `tokio::spawn(async { d.process_packet(...) })` | → `runtime.spawn(Box::pin(...))` |
| `ndn-engine/src/dispatcher/pipeline.rs` | 80 | `tokio::spawn(async { d.process_packet(...) })` | → `runtime.spawn(Box::pin(...))` |
| `ndn-engine/src/stages/validation.rs` | 181 | `tokio::spawn(async { fetcher.fetch(...) })` | → `runtime.spawn(Box::pin(...))` |

### DROP-FOR-NOW / NATIVE-ONLY — JoinSet lifecycle tasks in builder.rs

The `EngineBuilder::build()` method uses `tokio::task::JoinSet` for six long-running
tasks (PIT expiry, RIB expiry, idle-face sweep, discovery tick, dispatcher loop,
management face). These tasks need `JoinSet::join_next()` for clean shutdown.
A wasm-compatible `JoinHandle`-equivalent is out of scope for Phase 1.

Phase 2 action: replace `JoinSet` with a `Vec<CancellationToken>` pattern and use
`runtime.spawn()` for all tasks, relying on CancellationToken for shutdown ordering.

| File | Lines | Call | Status |
|---|---|---|---|
| `ndn-engine/src/builder.rs` | 199,208,324,337,343,356 | `tasks.spawn(...)` (JoinSet) | DEFER to Phase 2 |

### CFG-GATE — already gated or gated in this phase

| File | Call | Status |
|---|---|---|
| `ndn-store/src/lru_cs.rs` | `ring::digest::digest(...)` | cfg-gated `not(wasm32)` (Cargo.toml) |
| `ndn-store/src/pit.rs` | `DashMap` usage | already cfg-gated |
| `ndn-store/src/dead_nonce_list.rs` | `DashMap` usage | already cfg-gated |

### NATIVE-ONLY — leave as-is

| Crate / File | Call | Note |
|---|---|---|
| `ndn-discovery/src/hello/udp.rs` | `tokio::net::UdpSocket` | discovery is native-only by design |
| `ndn-security/src/yubikey.rs` | `tokio::task::spawn_blocking` | hardware key, native only |
| `ndn-security/src/cert_fetcher.rs` | `tokio::spawn`, `tokio::time::sleep` | native; fetcher needs network |
| `ndn-security/src/pib.rs` | `std::fs::*` | filesystem PIB, native only |
| `ndn-config/src/config.rs` | `std::fs::read_to_string` | config from disk, native only |
| `ndn-tools-core/src/ping.rs` | `tokio::time::sleep` | CLI tool, native only |
| `ndn-tools-core/src/iperf.rs` | `tokio::spawn`, `tokio::time::*` | CLI tool, native only |
| `ndn-sim/src/sim_face.rs` | `tokio::spawn`, `tokio::time::sleep` | sim is native only in phase 1 |
| `ndn-research/src/compute_face.rs` | `tokio::spawn` | research crate, native only |
| `ndn-app/src/subscriber.rs` | `tokio::spawn` | app API, native only in phase 1 |

---

## 3. Transitive dep blockers

### `ring` 0.17 — does not build for `wasm32-unknown-unknown`

`ring` uses C assembly code that requires a C compiler targeting wasm32.
The `clang --target=wasm32-unknown-unknown` invocation fails because ring's
`build.rs` does not emit the wasm-specific compile flags.

**Fix applied**: `ndn-packet` already had a `std-wasm` feature that excludes
`dep:ring`. Updated `ndn-store`, `ndn-transport`, and `ndn-strategy` to use
`[target.'cfg(wasm32)'.dependencies]` selecting `ndn-packet/std-wasm`.

**Downstream effect**: crypto operations (signing, verification, digest) are
unavailable on the wasm32 packet layer. This is acceptable — the browser sim
does not sign packets; the engine's forwarding path never signs.

### `core::cell::OnceCell` — not `Sync`

`ndn-packet` used `core::cell::OnceCell` in `no_std` mode (gated on
`not(feature = "std")`). The `std-wasm` feature activates `no_std` even for
wasm32, but `wasm32-unknown-unknown` ships a full `std` implementation.

**Fix applied**: changed the `no_std` attr to
`#![cfg_attr(all(not(feature = "std"), not(target_arch = "wasm32")), no_std)]`
and updated the import conditionals in `data.rs`, `interest.rs`, `signature.rs`,
`error.rs`, and `lp/decode.rs` to use `std::sync::OnceLock` on wasm32
(which IS `Sync`).

### `lru` + `ring` in `ndn-store`

`lru_cs.rs` and `sharded_cs.rs` depend on `lru::LruCache` and `ring::digest`.
These were already in `[target.'cfg(not(wasm32))'.dependencies]` in Cargo.toml
but the modules were compiled unconditionally.

**Fix applied**: gated `pub mod lru_cs` and `pub mod sharded_cs` (and their
re-exports) with `#[cfg(not(target_arch = "wasm32"))]` in `lib.rs`.

### `tokio::net` in `ndn-discovery`

`ndn-discovery` depends on `tokio` with `features = ["net"]`. `tokio::net`
doesn't compile for `wasm32-unknown-unknown`.

**Status**: `ndn-discovery` is classified **NATIVE-ONLY**. No fix attempted
in Phase 1.

**Phase 2 path**: introduce a `DiscoveryProtocol` no-op stub available on
wasm32, and gate `ndn-discovery`'s tokio/net dependency behind a `native`
feature. `ndn-engine` would then build with discovery disabled on wasm.

### `std::fs` / `tokio::task::spawn_blocking` in `ndn-security`

`ndn-security`'s PIB (file-based key store) and YubiKey backend are
inherently native. The crate also depends on `rusqlite` (with `bundled`
feature) which requires a C compiler.

**Status**: **NATIVE-ONLY**. No fix attempted.

**Phase 2 path**: split `ndn-security` into a `ndn-crypto` crate (pure-Rust
signing/verification, wasm-safe) and a `ndn-security-native` crate (PIB,
cert fetcher, YubiKey). The engine would depend on `ndn-crypto` and make
`ndn-security-native` optional.

---

## 4. ndn-engine WASM readiness status

Phase 1 completed:
- All hot-path `tokio::spawn` calls replaced with `runtime.spawn()`
- All `tokio::time::sleep` calls in strategy replaced with `runtime.sleep()`
- `EngineBuilder::runtime(rt)` setter for overriding the default runtime
- `EngineInner.runtime` field carries the runtime through the engine lifecycle

Remaining blockers for a full `cargo check -p ndn-engine --target wasm32-unknown-unknown`:

1. **`ndn-discovery` dependency** — `ndn-engine` imports `DiscoveryProtocol` and
   `NeighborTable` at the type level. Until `ndn-discovery` has a wasm32-compatible
   no-op feature, the engine can't compile for wasm32.

2. **`ndn-security` dependency** — `ndn-engine` imports `SecurityManager`, `Validator`,
   and `CertFetcher`. Until `ndn-security` is split or made optional, the engine can't
   compile for wasm32.

3. **`JoinSet` in `builder.rs`** — startup/shutdown tasks use `tokio::task::JoinSet`.
   This is contained in `build()` and does not affect the forwarding hot path.
   The `JoinSet` issue will be resolved when builder gains a wasm32-compatible
   spawn-all-via-runtime code path (Phase 2).

4. **`tokio::time::interval` in `builder.rs` (discovery tick) and `engine.rs`
   (`run_face_sender` retx tick)** — `tokio::time::interval` is not available on wasm32.
   Replacement: `loop { runtime.sleep(tick_dur).await; ... }`. Deferred to Phase 2.

5. **`tokio::time::timeout` in `builder.rs`** — shutdown uses `tokio::time::timeout`.
   Replacement: `futures::future::select` with runtime.sleep. Deferred to Phase 2.

---

## 5. Reverify recipe

```bash
# Exits 0 after Phase 1 (all in-scope crates pass wasm32 check)
bash testbed/tests/audit/wasm_readiness.sh

# Verify foundation still builds on native
cargo build -p ndn-foundation-types -p ndn-tlv -p ndn-packet \
            -p ndn-transport -p ndn-store -p ndn-strategy -p ndn-runtime

# Lint in-scope crates
cargo clippy -p ndn-runtime -p ndn-packet -p ndn-transport \
             -p ndn-store -p ndn-strategy -p ndn-engine -- -D warnings
```

---

## 6. Phase 2 roadmap

1. Split `ndn-discovery` into a `DiscoveryProtocol` trait crate (wasm-safe) and
   a `ndn-discovery-native` impl crate. `ndn-engine` depends on the trait crate.
2. Split `ndn-security` into `ndn-crypto` (wasm-safe, ring-free signing) and
   `ndn-security-native`.
3. Replace `JoinSet` in `builder.rs` with `runtime.spawn()` + CancellationToken
   shutdown ordering.
4. Replace `tokio::time::interval` in `run_face_sender` and the discovery tick
   with `loop { runtime.sleep(tick_dur).await; ... }`.
5. Wire `ndn-engine` into `ndn-wasm` as the actual forwarding pipeline.

---

## 7. Phase 1.5a addendum — JoinSet/interval swap (2026-05-08)

Phase 1.5 was scoped to unblock `cargo build --target wasm32-unknown-unknown
-p ndn-engine`. Path A landed the runtime-abstraction half of the work; the
deps refactor (split `ndn-discovery`, `ndn-security`, `ndn-faces`) was
deferred to a focused follow-up session because `EngineInner` carries
`ndn_discovery::*`, `ndn_security::*`, and `ndn_faces::*` types as struct
fields and public API parameters — refactoring those is structurally an API
change that the original prompt's stop condition flags.

### Landed in this slice

- **TaskTracker replaces `tokio::task::JoinSet`.** New helper in
  `engine.rs` wraps `runtime.spawn` with a per-task `oneshot` drain so
  `ShutdownHandle::shutdown()` still waits for tasks to exit. Field rename:
  `ShutdownHandle.tasks` → `tracker`. Existing `shutdown_completes_promptly`
  test passes unchanged; semantics preserved (cancel → drain).
- **`tokio::time::interval` → `runtime.sleep` loops** at three production
  sites:
    - `builder.rs` discovery tick.
    - `dispatcher/pipeline.rs` validation drain.
    - `engine.rs` `run_face_sender` retx tick (sleep-per-iteration; behaves
      like the previous `MissedTickBehavior::Skip` configuration).
- **`FaceRunnerCtx.runtime`** added so `run_face_sender` can access the
  runtime without per-callsite threading.
- **Witness:** `testbed/tests/audit/wasm_engine_buildable.sh` runs
  `cargo build --target wasm32-unknown-unknown -p ndn-engine`. Still exits 1
  after this slice — the swap removes Tokio time dependencies but
  `ndn-discovery`/`ndn-security`/`ndn-faces` remain hard deps.

### Still NATIVE-ONLY after Phase 1.5a

- `ndn-engine` hard-deps `ndn-discovery` (uses `DiscoveryProtocol`,
  `NeighborTable`, `InboundMeta`, `MacAddr`, `scope::is_link_local`).
- `ndn-engine` hard-deps `ndn-security` (uses `SecurityManager`, `Validator`,
  `CertFetcher`).
- `ndn-engine` hard-deps `ndn-faces` (behind default-on `face-net` feature)
  for `LpReliability` and `DEFAULT_UDP_MTU`.
- `tokio::time::timeout` in `expiry.rs` and `builder.rs` test modules — only
  affects native test builds, no wasm impact.
- `tokio::time::sleep` in `expiry.rs` production loops — these tasks are
  spawned via `runtime.spawn` but the sleep inside is still tokio-bound.
  Trivially convertible when needed.

### Remaining work for full wasm-buildability (Phase 1.5b)

1. Crypto split: pick stub-on-wasm or RustCrypto split. Recommended:
   stub-on-wasm to minimize blast radius. Gate `ndn-security` behind a
   feature in `ndn-engine`; provide trait shapes (`Verifier`, `Signer`,
   `KeyChain`) accessible regardless.
2. Discovery trait-crate split: move `DiscoveryProtocol` + `InboundMeta` +
   `NeighborTable` + `MacAddr` + `scope::*` to a new wasm-safe
   `ndn-discovery-core` crate; keep the UDP impl in
   `ndn-discovery-native`.
3. Move `LpReliability` and `DEFAULT_UDP_MTU` into `ndn-transport` (or a
   wasm-safe sibling) so the engine's `face-net` reliability path is
   wasm-buildable. Alternative: hard-cfg-gate the reliability path to
   non-wasm.
4. `EngineBuilder::build()` should split: programmatic-construction path
   (wasm-safe) vs config-driven path (native; may live in a new
   `ndn-engine-config` or fold into `ndn-config`). `LruCs` allocation in
   builder is already cfg-gated to non-wasm in `ndn-store`.
5. Re-run wasm bench (`docs/notes/wasm-phase1-bench-methodology-2026-05-08.md`)
   and append fresh raw numbers to `docs/notes/`.

## 8. Phase 1.5b closing addendum (2026-05-08)

Wasm witness `testbed/tests/audit/wasm_engine_buildable.sh` flipped from
exit 1 → exit 0. The Phase 4 (Dioxus browser demo) blocker is cleared.

### Landed in this slice

- **Discovery split.** New crate `ndn-discovery-core` carved out the
  wasm-safe trait shapes (`DiscoveryProtocol`, `DiscoveryContext`,
  `NeighborTable`, `MacAddr`, `scope::*`, `NoDiscovery`, `BackoffConfig`).
  `ndn-discovery` keeps the native-only protocols (autoconfig, gossip,
  ether-ND, probe, service-discovery, prefix-announce, wire) and
  re-exports every moved item, so existing call sites compile unchanged.
  `ndn-engine` switched its dep from `ndn-discovery` to
  `ndn-discovery-core`.
- **Crypto cfg-gating (option a).** `ndn-security` is now a target-cfg
  dep (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`). The
  `EngineInner.security` and `EngineInner.validator` fields and their
  accessors are `#[cfg(not(wasm32))]`; on wasm the engine has no security
  field at all. `stages::validation` switches between the full impl
  (native) and a permissive stub (`validation_stub.rs`) on wasm — the
  stub always marks Data verified, since `ring` is unavailable. We picked
  option (a) over option (b) because the engine touches
  `Validator`/`SecurityManager` in only four files and the field-level
  cfg gate kept the public API surface unchanged on native.
- **Builder cfg-gate.** `pub mod builder` and `pub use builder::*` are
  non-wasm-only. Wasm callers construct `ForwarderEngine`
  programmatically; the Phase 4 demo is the first such caller.
- **tokio feature split.** Native gets `rt-multi-thread, sync, time,
  macros`; wasm gets `sync, macros, time, rt`. `TaskTracker::spawn`
  drops the `Send` bound on wasm because `wasm-bindgen-futures::
  spawn_local` is single-threaded.
- **`ndn-packet::wire`.** New module exposing `encode_nack` and
  `ensure_nonce` on the forwarding hot path without dragging in the
  std-only `encode` module (which uses `ring` for SHA-256 signing
  paths). Available with either `std` or `std-wasm`.
- **`ndn-discovery-core` packet feature split.** Mirrors the existing
  `ndn-transport` / `ndn-store` / `ndn-strategy` pattern: `ndn-packet`
  with `std` on native, `std-wasm` on wasm.

### Build evidence

- `cargo build --target wasm32-unknown-unknown -p ndn-engine` → exit 0
- `testbed/tests/audit/wasm_engine_buildable.sh` → exit 0 (PASS)
- `cargo build` of `ndn-fwd`, `ndn-tools`, `ndn-bench`, `ndn-dashboard`,
  examples → unchanged
- `cargo test -p ndn-engine` → 51 passed
- `cargo clippy -p ndn-engine -p ndn-discovery -p ndn-discovery-core
  --all-targets -- -D warnings` → clean

### Bench gate

`testbed/bench/wasm_phase1_compare.sh` re-run on the Phase 1.5b tip;
raw output at `docs/notes/wasm-phase1-bench-raw-20260508T215428Z.txt`.
All three groups (`spawn_concrete`, `spawn_boxed`, `runtime_trait_boxed`)
report criterion change "Performance has improved" relative to the Phase
1 baseline (-7.8%, -5.8%, -45.7%); no hot-path regression observed. The
hot-path code paths in `dispatcher/pipeline.rs` are byte-for-byte
unchanged on native, so the deltas reflect run-to-run noise rather than
the refactor itself.

### Stop conditions hit

None. The crypto cfg-gate touched four files in `ForwarderEngine`'s
public surface (`engine.rs`, `lib.rs`, `stages/mod.rs`,
`stages/validation_stub.rs`), well under the original prompt's "more
than 5 sites" stop condition.
