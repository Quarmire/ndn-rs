# ndn-compute: first-class in-network compute — design

Status: design draft, 2026-05-21. Author-led (`docs/notes`, unregistered).
Companion wire spec: [`compute-wire-spec-2026-05-21.md`](compute-wire-spec-2026-05-21.md).

## 1. Goal

Promote `crates/draft/ndn-compute` from a 257-line proof-of-concept to a
first-class feature with:

- a **performant** hot path that reuses the existing pipeline rather than
  bolting a side-channel onto it;
- a **layered** API — one obvious call for the 90% case, depth on demand for
  WASM sandboxing, long-running jobs, and authenticated/large inputs;
- **extensibility seams** (handler trait, executor trait, naming convention)
  that let downstream crates add execution backends without forking;
- **thorough, non-bloated docs** plus a **wire spec** that another NDN library
  can implement against (the companion document).

Non-goal: a general distributed-scheduling / placement layer (NFaaS-style
unikernel migration). That is a separate concern layered *above* this; see §11.

## 2. What exists today

`ComputeHandler` (async `compute(&Interest) -> Result<Data, ComputeError>`),
`ComputeRegistry` (a `NameTrie` doing LPM dispatch), and `ComputeFace` (a
synthetic `Transport` of `FaceKind::Compute` that decodes an Interest, spawns
the handler, and injects the resulting Data wire bytes back through
`recv_bytes` so the normal Data pipeline caches it and satisfies the PIT).

The mechanism is sound and we keep it as the substrate. Gaps: the README is
stale (documents an `async_trait` `handle` method that does not exist), there
is no FIB-wiring helper, no typed-function ergonomics, no sandbox, no
long-running/thunk story, and no spec. `ARCHITECTURE.md` links to a
`docs/compute.md` that does not exist.

## 3. Design principles

1. **Computed Data is just Data.** A result re-enters the pipeline like any
   inbound Data: PIT match → validation (skipped for the local-scope compute
   face) → CS insert → dispatch. We never special-case the forwarding core.
   This is what makes results cache and aggregate for free.
2. **The name is the contract.** What runs, and whether the result is cacheable,
   is decided by the *name*, not by side state. This keeps ndn-rs honest about
   NDN semantics and makes cross-library interop possible.
3. **Determinism is explicit.** Transparent (referentially-transparent) results
   are CS-cacheable and PIT-aggregatable; opaque results must carry an
   unpredictable name component. This is forced by the existing PIT doctrine
   (PSDC is stripped at insert and is *not* a multiplexing key — see
   `ARCHITECTURE.md` "PIT substrate-extension doctrine"), so opaque compute
   *must* disambiguate via a name component, not via `ApplicationParameters`
   digest. Our spec rule and the engine's existing behavior are the same rule.
4. **Tiers, not flags.** Each capability is a layer a user opts into by reaching
   for a richer type, never a config knob that silently changes wire behavior.

## 4. Layered architecture

```
Tier 3  long-running / large-input / authenticated   → Thunks + reflexive pull (RICE-aligned)
Tier 2  sandboxed, hot-loadable functions            → WasmExecutor (wasmtime, fuel-metered)
Tier 1  typed functions (serde-style params/results) → ComputeFn<I, O>
Tier 0  raw handler (Interest -> Data)               → ComputeHandler   [exists today]
        ───────────────────────────────────────────────────────────────
        substrate: ComputeFace (Transport) + ComputeRegistry (NameTrie LPM)
        re-uses: PIT / CS / pipeline / ReplayGuard / signing
```

Tiers 0–1 are the ergonomic core and ship first. Tier 2 reuses the
`ndn-strategy-wasm` pattern (wasmtime, per-invocation fuel, memory-ABI host
funcs). Tier 3 is the cross-library-significant part of the wire spec and lands
last.

## 5. API surface

### Tier 0 — raw handler (unchanged, cleaned up)

```rust
pub trait ComputeHandler: Send + Sync + 'static {
    fn compute(&self, interest: &Interest)
        -> impl Future<Output = Result<Data, ComputeError>> + Send;
}
```

### Tier 1 — typed functions (the "obvious" API)

A `ComputeService` owns a registry and the synthetic face. The 90% case is one
call; the user never touches `Data`, signing, or `FaceId`:

```rust
let compute = ComputeService::attach(&engine).await?;        // allocates the ComputeFace, wires FIB on register

compute.function("/calc/add", |args: (i64, i64)| async move {
    Ok(args.0 + args.1)                                       // -> i64, framed into signed Data automatically
}).await?;

// closure form for opaque results (forces an unpredictable name component per call):
compute.opaque_function("/rng/u64", |_req| async move {
    Ok(rand::random::<u64>())
}).await?;
```

`function` registers a *transparent* function: results are cached, and repeat
calls with identical arguments coalesce in the PIT. `opaque_function` registers
a *non-deterministic* one: the service requires (and the client library emits) a
nonce name component so results never alias (§3, and wire spec §4).

Argument/return framing uses a small `ComputeCodec` trait with a default
implementation over the project's existing TLV writer (no serde dependency
forced on `spec`-scope crates; serde is an opt-in feature). Depth on demand:
`function` is sugar over `register::<H: ComputeHandler>` which is sugar over the
raw `ComputeRegistry`.

### Consumer side

Mirror the existing `Consumer::fetch_object` ergonomics in `ndn-app`:

```rust
let sum: i64 = consumer.call("/calc/add", (2, 3)).await?;     // builds Interest, fetches, decodes
```

`call` is a thin convenience over `Consumer::fetch`; for opaque functions it
injects the nonce component automatically.

### Tier 2 — sandboxed functions

```rust
compute.wasm_function("/img/thumbnail", WasmExecutor::from_file(path, fuel)?).await?;
```

`WasmExecutor` implements a new `ComputeExecutor` trait (§7) and is the
extension seam: native, WASM, or a future remote-process executor all implement
the same trait, so the registry and face are executor-agnostic.

### Tier 3 — long-running / thunks

Handlers that cannot answer within a sub-RTT return a `ComputeOutcome::Thunk`
instead of `Data`; the service frames the thunk Data (handle name + completion
estimate) and the client library polls. See wire spec §6–§7.

```rust
compute.job("/render/scene", |req| async move {
    Ok(ComputeOutcome::deferred(estimate, move || heavy_render(req)))
}).await?;
```

## 6. Engine integration

`ComputeFace` stays a `FaceKind::Compute` `Transport`. Wiring uses the existing
`InstallableProtocol` seam (no new engine surface):

1. allocate the compute `FaceId` before build;
2. `EngineBuilder::face(compute_face)` adds it;
3. on each `register(prefix, …)`, `PostBuildQueue::add_fib_entry(prefix,
   compute_face_id, cost)` routes that prefix to the face.

`ComputeService::attach` packages those three steps. Because the face is
local-scope, `ValidationStage` is skipped for its injected Data and `CsInsert`
admits it (the local-IPC-trust path that already exists). Signed *request*
Interests are still replay-checked by the engine's `ReplayGuard`, so Tier 3
authenticated invocation gets integrity for free.

## 7. Extensibility: the executor seam

```rust
pub trait ComputeExecutor: Send + Sync + 'static {
    fn execute(&self, req: ComputeRequest<'_>)
        -> impl Future<Output = Result<ComputeOutcome, ComputeError>> + Send;
}
```

`ComputeRequest` exposes the decoded name, parsed arguments, raw
`ApplicationParameters`, and the determinism class. `ComputeOutcome` is
`Data | Thunk | Nack`. The registry stores `Arc<dyn ErasedExecutor>` keyed by
prefix; `ComputeHandler`, `ComputeFn`, and `WasmExecutor` are all blanket-impl
adapters onto it. New backends (e.g. a sidecar process, a GPU kernel host) land
as new `ComputeExecutor` impls in downstream crates with **zero** changes to
`ndn-compute` — this is the adaptability requirement.

## 8. Performance

- **No extra copies on the result path.** `Data::raw()` bytes are moved into the
  inject channel; the pipeline already operates on `Bytes`.
- **Bounded concurrency.** The face spawns handler tasks; add an explicit
  semaphore (configurable permit count) so a slow function can't unbounded-spawn
  under load. Default permits = CPU count.
- **PIT coalescing does the dedup.** N identical concurrent transparent calls
  produce one handler invocation: the first Interest creates the PIT entry and
  reaches the face; the rest aggregate; the single result satisfies all. This is
  free and is the main throughput argument for "compute as Data."
- **CS as memo table.** Repeat transparent calls within freshness never reach
  the handler at all — `CsLookup` short-circuits before `Dispatch`. Functions
  set `freshness` to control memo lifetime.
- **WASM**: per-invocation fuel (mirrors `ndn-strategy-wasm`), pre-compiled
  module, `Store` per call. Pool stores if profiling shows instantiation cost.

## 9. Caching, PIT, determinism (the correctness core)

| Class | Name rule | PIT | CS |
|---|---|---|---|
| Transparent | args fully determine name | aggregates | cached (freshness-bounded) |
| Opaque | name carries a nonce component | never aggregates | per-call entry, short/zero freshness |

This table *is* the wire spec §4. The engine already enforces the mechanism via
the PIT doctrine; the service layer's job is to refuse to register an opaque
function under the transparent API and to emit/require the nonce on the client.

## 10. Crate layout & scope

Promote `ndn-compute` from `crates/draft/` to `crates/extension/`:

- There is **no adopted community spec** for compute-over-NDN (NFN is research;
  RICE is an individual ICNRG draft). Therefore the crate is `extension`
  ("pragmatic engineering, no NDN spec basis"), not `spec`. Our own wire spec is
  author-led and lives in `docs/notes`, not claimed as community-authoritative.
- Dependency direction holds: `extension` may depend on `spec` (`ndn-packet`,
  `ndn-engine`, `ndn-store`, `ndn-transport`, `ndn-app`). WASM support is a
  `wasm-exec` feature so the base crate stays light.
- Consumer-side `call`/typed-fetch sugar goes in `ndn-app` (already `spec`?) —
  no: keep the compute-specific consumer helpers in `ndn-compute` to avoid
  `spec` → compute coupling. `ndn-app` stays compute-agnostic.

## 11. Open decisions (made, flag for review)

1. **Scope = `extension`, not `spec`.** (No community spec exists.) Reversible
   if ICNRG adopts RICE/NFN.
2. **NFN λ-expression naming = optional Tier-1.5, behind `nfn` feature.** The
   default direct-call naming (`/<fn-prefix>/<args>`) is simpler and sufficient
   for native + WASM. Full λ-reduction (issuing sub-Interests for argument
   names) is powerful but heavy; we specify it for interop but gate the
   reduction engine behind a feature. See wire spec §3.2.
3. **Placement/migration (NFaaS) is out of scope** for this crate; a future
   `ndn-compute-placement` draft can score and migrate WASM functions using the
   `ComputeExecutor` seam.
4. **No serde in the default build.** TLV-native `ComputeCodec`; serde behind a
   feature.

## 12. Implementation plan (witness-first)

Each step ships with a `testbed/tests/audit/<id>_<slug>.sh` witness that exits 1
before and 0 after, per the project's witness-first workflow.

1. **C-COMPUTE-01 — landed 2026-05-21.** Crate promoted `crates/draft/` →
   `crates/extension/`, scope metadata + workspace paths updated, stale README
   rewritten to the real API, `docs/compute.md` created (was a dead
   `ARCHITECTURE.md` link), crate `//!` docs added.
2. **C-COMPUTE-02 — landed 2026-05-21.** `ComputeService::attach` (allocates a
   `Permanent` compute face on a live engine) + `register` FIB wiring.
   Witness: `tests/end_to_end.rs::transparent_function_round_trip_and_cs_memoization`
   (fetch through a real engine, second call served from CS — handler runs once).
3. **C-COMPUTE-03 — landed 2026-05-21.** Tier-1 typed `function` +
   `codec` (`ComputeArgs`/`ComputeValue`/`ArgComponent`, TLV-native, no serde) +
   `ComputeClient::call`. Witness: same test, `(i64,i64) -> i64` round-trip.
4. **C-COMPUTE-04 — landed 2026-05-21.** `opaque_function` + `ComputeClient::call_opaque`
   (appends a nonce component, requests fresh). Witnesses:
   `transparent_concurrent_calls_coalesce` (two concurrent identical calls → one
   execution) and `opaque_calls_do_not_coalesce` (two opaque calls → two).
   Crate `tests/` witnesses (run via `cargo test -p ndn-compute`) are wrapped by
   `testbed/tests/audit/compute02_typed_determinism.sh` (see C-COMPUTE-07).
5. **C-COMPUTE-05 — landed 2026-05-21.** `ComputeExecutor` seam (sync
   bytes→bytes; blanket impl for `Fn(&[u8]) -> Result<Bytes>`) + `WasmExecutor`
   (`wasm-exec` feature, wasmtime 31, per-invocation fuel, `ndn_compute`
   memory ABI) + `ComputeService::executor_function` (transparent; input rides
   one name component, so caching/coalescing hold). Witnesses:
   `tests/wasm_exec.rs` (echo round-trip + fuel-trap) and
   `tests/end_to_end.rs::wasm_executor_function_round_trip`. Run with
   `cargo test -p ndn-compute --features wasm-exec`.
6. **C-COMPUTE-06 — landed 2026-05-21.** Tier 3 thunks (transparent jobs).
   `ComputeService::job` registers an invoke endpoint (`<prefix>`) that spawns
   the background computation and returns a `Thunk` (spec §7/§11 TLV in
   `thunk.rs`) plus a poll endpoint (`<prefix>/thunk`); `ComputeClient::call_job`
   runs the handshake (fetch → thunk → poll until result). Identical args share
   one job. Witness: `tests/end_to_end.rs::job_thunk_handshake_and_sharing` +
   `thunk.rs` unit round-trip. **Opaque jobs landed 2026-05-21**
   (`ComputeService::opaque_job` / `ComputeClient::call_opaque_job`): a per-call
   nonce makes each invocation a distinct thunk with a non-fresh result, so
   jobs never share — witness `opaque_job_runs_each_call_separately`. (Job store
   currently never evicts; add TTL/eviction before production use with opaque
   jobs.)

   **Argument-by-reference landed 2026-05-21** (`ComputeService::function_ref` +
   `ComputeContext::fetch`): a handler pulls a parameter *by name* via an
   in-process sub-Interest (NFN-style dereference, wire spec §3.2). The
   referenced name must be routable to a producer; one shared in-process
   consumer serializes fetches. Witness:
   `tests/end_to_end.rs::function_ref_pulls_parameter_by_reference`. This is
   **not** RICE reflexive forwarding (§8): calling back an unroutable consumer
   needs engine-level support — gap analysis in
   [`compute-reflexive-pull-2026-05-21.md`](compute-reflexive-pull-2026-05-21.md),
   hardened engine design in
   [`reflexive-forwarding-engine-2026-05-21.md`](reflexive-forwarding-engine-2026-05-21.md).
7. **C-COMPUTE-07 — landed 2026-05-21.** Testbed audit witnesses
   `testbed/tests/audit/compute0{1,2,5,6}_*.sh` (GREP-PROOF for promotion +
   RUST-UNIT wrappers around the crate tests, exit 0 today) and the user-facing
   wiki page `docs/wiki/src/guides/in-network-compute.md` (registered in
   SUMMARY, within the 30-page cap and phase4 length/word witnesses). A
   cross-implementation interop test (ndn-rs compute answered by a non-Rust
   consumer) remains future work — it depends on the wire-spec TLV codes
   stabilizing past provisional.

Docs (wiki) land with the code per the docs-with-code convention: a single
user-facing `docs/wiki/src/...` compute page (kept within the page cap), the
design note stays in `docs/notes`.
