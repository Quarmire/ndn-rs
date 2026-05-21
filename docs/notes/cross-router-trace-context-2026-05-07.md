# Cross-router trace context — design note

**Status:** Phase-3 design reference. Tracks the LP `TraceContext` TLV and
the engine wiring that makes spans stitch across forwarders. Cited from
the operator guide (`docs/wiki/src/operations/opentelemetry.md`) and the
phase-3 implementation prompt
(`.claude/prompts/observability/phase3-otel-and-trace-id.md`).

## Problem

An Interest traverses N forwarders. Each forwarder emits spans locally —
decode, CS lookup, PIT insert, FIB lookup, strategy decision, outbound
dispatch. Without a shared identifier the spans live in N independent
traces, even though they describe one logical request. The operator wants
**one** trace with N×6-ish spans, parent-child stitched in pipeline order,
so the question "which hop spent the time" becomes a flame-graph read.

## Mechanism — LP TLV inject + extract

The carrier is a new NDNLPv2 TLV: `TraceContext`, type `0x520`, in the
ndn-rs experimental range
([ndn-rs-tlv-allocations-2026-05-20.md][tlv-alloc]). It is the W3C trace-
context binary form
([draft][w3c-binary]) — 16-byte trace_id, 8-byte span_id, 1-byte flags —
plus an 8-byte timestamp the receiver can use for single-hop latency
without a separate LP TLV. 33-byte value, 4-byte TLV header → 37 bytes
on the wire per egress packet when propagation is enabled.

[tlv-alloc]: ndn-rs-tlv-allocations-2026-05-20.md
[w3c-binary]: https://w3c.github.io/trace-context-binary/

```
TraceContext = TYPE(0x520) LENGTH(33) VALUE(
    trace_id    [16 bytes, big-endian]
    span_id     [ 8 bytes, big-endian]
    trace_flags [ 1 byte;  bit 0 = sampled]
    timestamp   [ 8 bytes, micros since router epoch]
)
```

W3C's text form (`traceparent`) is 55 ASCII bytes — too wide for an LP
slot. The binary form has been a W3C working draft since 2021 but is not
yet REC. We adopt it as-is for the bytes that matter (the 25 trace
bytes) and add the 8-byte timestamp as ndn-rs convention. Documented as
non-standard; a future REC of the W3C binary form supersedes the
timestamp choice if it lands.

### Inject (on egress)

When `[observability] propagate_to_peers = true`, the
`TraceContextFeature::on_egress` hook reads the current outbound span
context (from the `tracing-opentelemetry` Layer's span stack) and emits
the LP TLV alongside the bare Interest / Data wire. The composer then
serialises typed slots into a spec-correct LP frame.

> **Implementation status (2026-05-20):**
> `OutboundLpFrame.trace_context` is not yet a typed slot —
> [`crates/spec/ndn-transport/src/link_service/feature.rs`][feat] line
> ~57 calls it out as Tier 2+ work. The codec
> (`crates/spec/ndn-packet/src/lp/trace_context.rs`) is in place and
> tested round-trip; the composer extension is the remaining work.
> Once the slot lands, `on_egress` becomes one line. See the
> Phase-3 status block in `features/trace_context.rs`.

[feat]: ../../crates/spec/ndn-transport/src/link_service/feature.rs

### Extract (on ingress)

`TraceContextFeature::on_ingress` decodes the LP TLV when present and
sets the inbound trace_id on the per-Interest tag bag. The engine's
top-level pipeline span opens with that trace_id as its parent context,
so all subsequent spans stitch.

When the TLV is absent (peer is NFD / ndnd, or peer-propagation is off),
the feature synthesises a trace ID via the Nonce-fallback path:

```rust
TraceContext::from_nonce_and_name(
    interest.nonce,
    interest.name_wire,
    self.router_id,
    span_id,
    now_us,
)
```

The synthesis is stable per `(nonce, name, router-id)`. Two routers
that both synthesise from the same Interest get the same trace_id, so
even an all-NFD chain (no propagation) eventually stitches once the
ndn-rs hop sees the Interest a second time on the return path. This is
internal-only — synthesised contexts are never echoed back on the wire
untouched; we always emit a freshly-constructed TraceContext from our
own span identity if propagation is enabled.

## PIT aggregation — the three sub-cases

PIT aggregation is the load-bearing observability problem. The Kobayashi
et al. paper (`~/Downloads/ndn_opentel.pdf`, "Distributed Tracing for SFC
in NDN", 2024-12) calls it out as a research gap; we treat it as a
first-class design item.

### 1. Aggregation on Interest

Two consumers express the same name; the second arrives while the first
is still in flight. The PIT record gains a second in-record. Both have
their own trace_id. Without care, only one trace continues upstream.

**Rule:** each incoming Interest's trace_id is appended to the PIT
record's `consumer_trace_ids` list (already a field in
[`InRecord`][in-record] from Tier 1). The PIT record's *propagated*
trace_id is the first arrival's — only one LP TLV goes upstream because
only one Interest goes upstream.

[in-record]: ../../crates/spec/ndn-store/src/pit.rs

### 2. Fan-out on Data

The single Data return satisfies N in-records. The Data-satisfy path
emits **N spans** on completion, one per `consumer_trace_id`, each
parented under the *consumer's* trace, not the *forwarder's*. The
signature NDN observability shape: one network event, N spans, each in a
different trace. IP-shaped OTel has no analog because IP doesn't
aggregate at the routing layer.

### 3. Nack fan-out

Same shape as Data, with `nack.reason` as a span attribute. One Nack →
N trace entries, each in a different consumer's trace.

> **Implementation status (2026-05-20):** the `InRecord.trace_ids`
> field exists. The fan-out emission lives in
> `ndn_engine::stages::pit` once the Data-satisfy code path is
> instrumented to read it. Pending alongside the inject/extract wiring.

## Segment-splitting heuristic

A segmented fetch is N Interest / N Data pairs for one logical request.
Emitting N spans per hop ×N hops ×N consumers explodes the cardinality
without adding signal. Rule from the Kobayashi paper, adopted as-is:

- **Emit Interest spans only when the segment component is absent or
  `seg=0`.** First segment is the request; intermediate chunks are
  continuation.
- **Emit Data spans only when `segment == FinalBlockId`.** Last segment
  is the response; intermediate chunks are continuation.

Intermediate chunks still count toward span metrics (counter increments,
duration histograms) but don't create new spans.

## Privacy

A `TraceContext` LP TLV on every egress frame:

1. Reveals to peers that this router is observable.
2. Attaches an identifier they can correlate across flows.
3. Builds a graph (if they're observable too) of which prefixes
   traverse which links.

Operators decide. Default `propagate_to_peers = false` keeps the spans
host-local; the trace_id only ever appears in the publisher's Data, which
is served under the same NAC/ACL the operator already configures.

## Future work

- **Upstream the TLV.** File an NDN-LPv2 standardisation issue proposing
  `TraceContext` as a registered TLV type. Draft body lives in
  `docs/notes/issues-to-file/lp-trace-context-upstream.md`. Needs
  cross-impl discussion (NFD, ndnd, ndn-rs) before filing.
- **W3C binary REC.** If the W3C binary draft becomes REC with a
  different layout, migrate the codec and document the version skew.
- **Trace-aware strategies.** Strategies can read the trace_flags
  `sampled` bit to bias forwarding decisions (e.g. prefer lower-RTT
  faces for sampled traces). Speculative; not in Phase-3.
- **NAC-encrypted spans.** Per-prefix span access control via NAC
  attributes — multi-tenant edge where two orgs share a forwarder but
  each consumes only their own traces. Speculative; v0.2-ish.

## References

- W3C Trace Context (text): https://www.w3.org/TR/trace-context/
- W3C Trace Context binary (draft): https://w3c.github.io/trace-context-binary/
- Kobayashi, Kanai, Nakazato, Detti. *Distributed Tracing for SFC in NDN.*
  2024-12. `~/Downloads/ndn_opentel.pdf`.
- OTLP `Span` protobuf v1.3.2: https://opentelemetry.io/docs/specs/otlp/
- ndn-rs LP TLV allocations: [`ndn-rs-tlv-allocations-2026-05-20.md`][tlv-alloc]
- NDN-native observability rationale:
  [`ndn-native-observability-2026-05-20.md`](ndn-native-observability-2026-05-20.md)
