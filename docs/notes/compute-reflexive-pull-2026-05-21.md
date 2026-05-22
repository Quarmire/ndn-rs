# Reflexive parameter pull (compute wire spec §8) — gap + plan

Status: design note, 2026-05-21. Companion to
[`compute-design-2026-05-21.md`](compute-design-2026-05-21.md) and
[`compute-wire-spec-2026-05-21.md`](compute-wire-spec-2026-05-21.md) §8.

## Why this isn't implemented yet

Wire spec §8 (L3) is RICE's by-reference parameter pull: the compute node, on
receiving the invocation Interest **I1**, sends an Interest **I2** *back toward
the consumer* along a temporary reverse path, the consumer answers with the
parameters as Data **D2**, and the node returns the result/thunk **D1**. The
reverse path is established by a **reflexive name component**
(`T_REFLEXIVE_NAME`) that each forwarder turns into a temporary reverse-FIB
entry pointing at the Interest's incoming face.

ndn-rs has **none** of the required primitives today (grep: no `reflexive`,
`T_REFLEXIVE_NAME`, or reverse-FIB anywhere in `crates/`). The forwarding core
only moves Interests consumer→producer and Data producer→consumer; there is no
producer-initiated Interest path. So §8 cannot be implemented in `ndn-compute`
alone — it needs `ndn-engine` (spec scope) and `ndn-packet` (spec scope) work.
Per the project's no-shortcuts rule for wire/protocol code, we are **not**
shipping a stand-in that mislabels a different mechanism as §8.

## What §8 actually requires (engine + packet work)

1. **`ndn-packet`** — define the `T_REFLEXIVE_NAME` name-component / LP TLV per
   `draft-oran-icnrg-reflexive-forwarding`, with encode/decode and a witness.
2. **`ndn-engine` reverse-FIB lifecycle** — when an Interest carries a reflexive
   name, install a temporary FIB entry mapping that name → incoming `FaceId`,
   scoped to the PIT entry's lifetime (removed on satisfy/expire). This is the
   load-bearing new mechanism.
3. **Producer-initiated Interest origination** — a way for a face/handler to
   *emit* an Interest into the pipeline and await its Data. The `ComputeFace`
   already injects Data; it would gain the ability to originate an Interest and
   correlate the returning Data (PIT token or a dedicated in-proc consumer
   wired to the engine).
4. **Anti-amplification / replay** — reflexive names must be unpredictable
   (≥64-bit) and single-use; reuse the engine's `ReplayGuard` discipline.
5. **`ndn-compute` surface** — a `job`/`function` variant whose handler receives
   a context that pulls the declared parameter set over the reflexive path, then
   computes. Witnesses: reverse-FIB install/expire (RUST-UNIT), end-to-end I1→
   I2→D2→D1 against the embedded engine, and eventually a cross-impl interop.

## A smaller, honest middle step (optional)

Independent of full reflexive forwarding, the *intent* of "inputs too big for the
name" can be served by **argument-by-reference**: the consumer publishes the
parameter under a routable name and passes that *name* as an argument; the
compute handler fetches it with an in-process consumer. This is the NFN-style
"dereference argument names via sub-Interests" model (wire spec §3.2), **not**
RICE reflexive forwarding — it requires the consumer to be reachable as a
producer for the parameter name, and it would be documented as such rather than
as §8. It is implementable in `ndn-compute` alone (an internal fetch face +
`ComputeContext::fetch`), ~80 lines, no engine changes.

**Landed 2026-05-21** as `ComputeService::function_ref` + `ComputeContext::fetch`.
The handler re-enters the pipeline (a nested fetch), and this works on a
single-threaded runtime — verified by running the witness on the default
`#[tokio::test]` (current-thread) runtime. (An earlier note here claimed a
single-thread deadlock requiring a multi-threaded runtime; that was a
misdiagnosis. The hang was a test-teardown bug — a producer `serve` task awaited
after the engine was torn down — not engine re-entrancy. The engine drives
re-entrant fetches fine on one thread.)

## Recommendation

Reflexive forwarding is a general engine capability (it benefits NDNCERT, RICE,
and any callback pattern), so it deserves its own spec-scope design + sign-off
rather than being bolted on under the compute crate. The argument-by-reference
middle step is available for pull-by-reference where the consumer is routable.

## Update: implemented 2026-05-22

§8 reflexive forwarding is now implemented end-to-end. The engine gained
reflexive-forwarding support (design + invariants in
[`reflexive-forwarding-engine-2026-05-21.md`](reflexive-forwarding-engine-2026-05-21.md)):
the `REFLEXIVE_NAME` Interest element, a hardened `ReflexiveTable`,
install-on-ingress, and reverse routing. `ndn-compute` exposes it as
`ComputeService::function_reflexive`, witnessed end-to-end by
`reflexive_function_end_to_end` (full RICE I1→I2→D2→D1 on the embedded engine).
The **authorization leg** also landed: `function_reflexive_authenticated`
validates the consumer's signed D2 against a `Validator` before computing and
surfaces the signer (witnesses `reflexive_authenticated_*`). The
**confidentiality** leg also landed: `function_reflexive_sealed` (X25519+AES-GCM
sealed box, `sealed-params` feature) encrypts params over the reverse path, and
`function_reflexive_secure` combines auth + confidentiality (MITM-resistant).
Multi-hop is witnessed across two ndn-rs forwarders
(`reflexive_multi_hop_traverses_intermediate_forwarder`). Remaining: cross-impl
interop with a non-ndn-rs reflexive-aware forwarder (none ships one yet).
