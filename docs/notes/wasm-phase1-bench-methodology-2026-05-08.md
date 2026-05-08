# WASM Phase 1 Dispatch Benchmark — Methodology

**Written before any benchmarks were run.** Methodology fixed here; results recorded separately.

## What changed

Commit `8f8a2e7` (SWIM deletion / ndn-runtime wiring) converted two `tokio::spawn` call sites in `crates/engine/ndn-engine/src/dispatcher/pipeline.rs` from:

```rust
tokio::spawn(async move { d.process_packet(pkt).await });
```

to:

```rust
self.runtime.spawn(Box::pin(async move { d.process_packet(pkt).await }));
```

This was necessary for WASM compatibility: `tokio::spawn` doesn't compile on `wasm32-unknown-unknown`; `wasm_bindgen_futures::spawn_local` does. The `ndn_runtime::Spawn` trait abstracts over both.

## Overhead hypothesis

**Before**: `tokio::spawn(concrete_future)` — tokio uses a custom allocator that places the task header and the future's state in a single allocation.

**After**: `Box::pin(concrete_future)` + `tokio::spawn(Pin<Box<dyn Future>>)` — two allocations: one for the boxed future, one for the tokio task header wrapping the 16-byte fat pointer.

Estimated overhead per spawn: ~10–30 ns (one extra `malloc`/`free` pair on the packet hot path).

## Configuration clarification

The `pipeline_threads` config field is NOT a boolean inline/parallel switch:

- `pipeline_threads = 0` (TOML default) → `resolve_pipeline_threads(0)` returns `available_parallelism()`, typically the physical core count. On a multi-core machine this is ≥ 2, which means `parallel = true`.
- `pipeline_threads = 1` → `parallel = false` (inline path, no spawn). This is the single-core or explicitly-inline configuration.
- `pipeline_threads ≥ 2` → `parallel = true`.

The relevant benchmark cells are therefore `pipeline_threads = 1` (inline, spawn path not exercised) and `pipeline_threads = 4` (parallel, spawn path hot).

## Spawn_boxed optimization analysis

The optimization proposed in the prompt brief — adding `Spawn::spawn_boxed` with a `TokioRuntime` override — **cannot reduce the allocation count below 2**. The reason: the `Box::pin(...)` occurs at the call site in `pipeline.rs` before the trait method is invoked. By the time `runtime.spawn_boxed(boxed_fut)` is called, one allocation has already been made. `TokioRuntime::spawn_boxed` would call `tokio::spawn(boxed_fut)` — identical to the current `TokioRuntime::spawn`. No improvement.

To eliminate the extra allocation, the `Spawn` trait would need a generic `fn spawn<F: Future>(&self, fut: F)` method — which destroys object-safety (`dyn Spawn` is no longer possible). This is incompatible with the WASM-compat design goal.

The optimization is therefore assessed pre-benchmark as a no-op. The benchmark will confirm or refute the overall regression magnitude; the decision to ship `spawn_boxed` will be based on whether the regression is large enough to warrant the API surface for other reasons (e.g., to make the "already-boxed" call site semantically explicit).

## Test matrix

| Cell | `pipeline_threads` | Path exercised |
|------|--------------------|---------------|
| T1   | 1 (inline)         | `self.process_packet(pkt).await` — no spawn |
| T4   | 4 (parallel)       | `self.runtime.spawn(Box::pin(...))` — spawn hot |

Both cells are measured against two code paths in the same criterion run:

- `spawn_concrete`: direct `tokio::spawn(async move { ... })` — represents the "before" baseline
- `spawn_boxed`: `tokio::spawn(Box::pin(async move { ... }))` — represents the "after" state
- `runtime_trait_boxed`: `TokioRuntime::spawn(Box::pin(async move { ... }))` — adds vtable dispatch cost to after

Representing before/after as two bench functions in the same run is more reliable than checking out separate git revisions: it eliminates hardware noise between runs and avoids compilation drift from unrelated changes in the before commit.

## Workload

The existing `crates/engine/ndn-engine/benches/pipeline.rs` is used as the bench harness. A new `spawn_overhead` group is added that isolates spawn cost using a batch of 64 tasks (matching `PacketDispatcher::BATCH_SIZE = 64`) on a 4-worker multi-thread runtime.

Per-spawn latency is derived by dividing the criterion-measured batch time by 64.

The testbed benchmarks (`testbed/bench/internal_throughput.sh`) require a running `ndn-fwd` instance and `ndn-iperf` binary — not available in a development environment without Docker. Criterion provides a self-contained, repeatable measurement.

## Statistical bar

- Criterion default: 100 samples, warm-up 3 s.
- Regression threshold: regression is reported when `spawn_boxed` mean exceeds `spawn_concrete` mean by more than 2σ (criterion's change-detection default).
- Anything ≤ 2σ is treated as noise.

## Hardware and environment

Run `testbed/bench/wasm_phase1_compare.sh` which:
1. Checks for interfering processes and warns if load average > 1.0
2. Disables frequency scaling if possible (requires root; skips gracefully if not)
3. Runs `cargo bench -p ndn-engine --bench pipeline -- spawn_overhead` with `RUSTFLAGS="-C target-cpu=native"`

## Metrics

- Per-spawn latency (ns), mean ± stdev from criterion
- Batch throughput (spawns/sec) — derived from per-spawn latency
- Overhead ratio: `(spawn_boxed_mean - spawn_concrete_mean) / spawn_concrete_mean × 100%`

## Repeatability

Exact command:

```bash
RUSTFLAGS="-C target-cpu=native" \
  cargo bench -p ndn-engine --bench pipeline -- spawn_overhead \
  --output-format bencher 2>&1 | tee docs/notes/wasm-phase1-bench-raw-$(date +%Y%m%dT%H%M%S).txt
```

Criterion HTML reports written to `target/criterion/spawn_overhead/`.
