# In-network compute

`ndn-compute` (`crates/extension/ndn-compute`) lets a forwarder answer Interests
with *computed* Data. A synthetic `ComputeFace` routes matching Interests to a
named function and injects the result back into the pipeline, so it caches in
the Content Store and aggregates in the PIT exactly like fetched Data.

## Layers

| Tier | Entry point | Use |
|------|-------------|-----|
| 0 | `ComputeHandler` (`&Interest -> Data`) | full control over the wire Data |
| 1 | `ComputeService::function` / `ComputeClient::call` | typed Rust args/results |
| 2 | `ComputeService::executor_function` + `ComputeExecutor` | sandboxed/native bytes→bytes kernels |
| 3 | `ComputeService::job` + `ComputeClient::call_job` | long-running jobs via thunks |
| — | `ComputeService::function_ref` + `ComputeContext` | pull a parameter by name |

`ComputeExecutor` is the backend seam: a native kernel or a `WasmExecutor`
(`wasm-exec` feature — wasmtime, per-invocation fuel) plug in behind the same
trait. An executor's input rides a single name component, so executor-backed
functions remain transparent (cached, PIT-coalesced).

A `job` answers the invocation Interest with a **thunk** — a `Thunk` TLV naming
`<prefix>/thunk/<args>` plus a completion estimate — and runs the computation in
the background. The client polls the thunk name until the result is ready.
Identical arguments map to the same thunk, so concurrent callers share one
execution. An `opaque_job` (paired with `ComputeClient::call_opaque_job`)
appends a per-call nonce instead, so every invocation runs as its own job.

`ComputeService::attach(&engine)` allocates the compute face on a live engine;
each `register`/`function` call wires a FIB route for the function prefix to
that face. Because the face is local-scope, injected results skip validation and
are admitted to the CS on the engine's local-trust path.

## Determinism (caching contract)

Every function is transparent or opaque:

- **Transparent** (`function`) — the result is fully determined by the
  invocation name. The result Data carries a freshness period, so it caches and
  identical concurrent calls coalesce in the PIT into a single execution.
- **Opaque** (`opaque_function`) — the client adds an unpredictable nonce name
  component and the result is non-fresh, so calls never alias or serve stale.

Opaque calls **must** disambiguate via a name component, never via the
`ApplicationParameters` digest: the engine strips the
`ParametersSha256DigestComponent` before PIT/CS keying (see the PIT
substrate-extension doctrine in [`ARCHITECTURE.md`](../ARCHITECTURE.md)), so two
otherwise-identical opaque calls would otherwise collapse onto one entry.

## Parameters by reference

When an input is too large to encode in the name, a `function_ref` handler can
take the parameter's *name* as its argument and pull it with
`ComputeContext::fetch`, which issues an in-process Interest. This is the
NFN-style "dereference an argument name" model and requires the parameter name
to be routable to a producer.

For a consumer that holds no routable prefix, `function_reflexive` pulls the
params over the **reflexive reverse path** instead (RICE §8): the invocation
Interest carries an unpredictable reflexive name `R`, the node Interests
`R/params` back along the path the Interest arrived on, and the consumer answers
without registering any prefix. This builds on the engine's reflexive-forwarding
support — see `docs/notes/reflexive-forwarding-engine-2026-05-21.md`.

## Cross-implementation spec

The wire conventions (naming, determinism flags, thunks for long-running
compute, reflexive parameter pull) are specified for other NDN libraries in
`docs/notes/compute-wire-spec-2026-05-21.md`, aligned with NFN and RICE. The
architecture and API rationale are in `docs/notes/compute-design-2026-05-21.md`.
`function_reflexive_authenticated` adds RICE's authorization leg: the node
validates the consumer's signed params before computing and learns the signer.
`function_reflexive_sealed` (`sealed-params` feature) adds confidentiality — an
X25519/AES-256-GCM sealed box so the params are encrypted over the reverse path.
`function_reflexive_secure` combines both — validated *and* encrypted, with the
signature over the sealed blob defeating key-exchange MITM — the recommended
default on an untrusted path. Multi-hop interop across non-reflexive forwarders
remains future work.
