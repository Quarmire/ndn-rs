# Upstream issue draft — propose `TraceContext` LP TLV for NDNLPv2

**Status:** draft body. Not filed; needs cross-impl discussion (NFD, ndnd,
ndn-rs) before reaching out to named-data/NDNLPv2 maintainers.

**Target tracker:** redmine.named-data.net (NDN-LPv2 area) or, depending
on community preference, a GitHub discussion under
`github.com/named-data/specs`.

---

## Title

[NDN-LPv2] Propose `TraceContext` LP TLV for cross-router distributed
tracing

## Summary

Reserve a new NDN-LPv2 TLV — `TraceContext`, 33-byte value — carrying a
W3C-compatible 16-byte trace_id, 8-byte span_id, 1-byte flags, plus an
8-byte timestamp. Lets observability-aware forwarders stitch spans into
a single distributed trace as an Interest crosses N hops; non-aware
forwarders ignore the TLV (it's non-critical).

## Motivation

Existing NDN tracing work (Kobayashi et al., *Distributed Tracing for
SFC in NDN*, 2024-12) reconstructs traces post-hoc from per-router log
agents, IP-keyed correlation, and a central log server. The proposed
TLV moves trace context **in-band**: each forwarder emits LP frames
already carrying the trace identifier its observability layer attached.
Downstream forwarders read it, parent their pipeline span under it, and
optionally inject their own trace_id on outbound frames.

Benefits over the external-agent model:

- **Real-time stitching** — no post-hoc IP correlation needed.
- **FaceId-keyed**, not IP-keyed — works for WebRTC datachannel, SHM,
  Bluetooth, browser-engine faces (which the external-agent model
  cannot reach).
- **Application-layer trace correlation** — a producer that already
  uses OTel sees its application spans stitched with the forwarding
  spans; one trace covers both layers.
- **Per-Interest, not per-flow** — different from IP-shaped distributed
  tracing because NDN doesn't have flows.

## Wire format

```
TraceContext = TYPE(0x520) LENGTH(33) VALUE(
    trace_id    [16 bytes, big-endian]
    span_id     [ 8 bytes, big-endian]
    trace_flags [ 1 byte;  bit 0 = sampled; remaining reserved (0)]
    timestamp   [ 8 bytes, big-endian micros since router epoch]
)
```

- TYPE `0x520` is in ndn-rs's experimental range; the registry-assigned
  value goes wherever the NDN-LPv2 maintainers prefer.
- 25 of 33 bytes match the W3C trace-context binary form
  (https://w3c.github.io/trace-context-binary/) for direct interop with
  the wider OTel ecosystem.
- 8-byte timestamp is ndn-rs-originated: lets the receiver compute
  single-hop latency without a separate LP TLV. Removable if the
  community prefers a strict W3C-binary match.

## Behaviour

**Non-critical TLV** — receivers that don't understand it MUST forward
the carrying packet unchanged (NFD `daemon/face/lp-fragmenter.cpp`
already treats unknown non-critical LP TLVs this way; see also
`docs/notes/spec-compliance-audit-2026-04-20.md` finding N.03 for
ndn-rs's audit witness on this rule).

**No multiplexing across LP frames** — fragmentation already complicates
LP semantics; `TraceContext` rides on the *first* fragment only and is
implicit for subsequent fragments of the same reassembly unit.

**Privacy** — sending `TraceContext` is opt-in per forwarder. Operators
who don't want to reveal their observability posture to peers can
ingest spans without emitting context on egress.

## Reference implementation

ndn-rs has the codec at
[`crates/spec/ndn-packet/src/lp/trace_context.rs`](https://github.com/Quarmire/ndn-rs/blob/main/crates/spec/ndn-packet/src/lp/trace_context.rs)
and round-trip tests for inject/extract symmetry, length rejection, and
Nonce-derived fallback synthesis (for the case where a peer doesn't
emit context but the receiver still wants a trace ID).

## Asks

1. Reserve a registry-assigned TLV-TYPE (we're using `0x520` in our
   experimental range; happy to move).
2. Cross-impl discussion: NFD and ndnd to confirm the "non-critical
   pass-through" path doesn't drop the TLV, and to express any
   appetite for emitting / consuming it themselves.
3. Stamp the binary form as a recognised LP extension once ratified.

## Open questions

- Should the 8-byte timestamp move into a separate optional sub-TLV so
  the byte layout is exactly W3C trace-context binary? Lean yes,
  pending sub-TLV cost.
- Sampling rate signalling: should the LP TLV carry a recommended
  downstream sample rate, or do we keep sample decisions strictly
  upstream-driven via the W3C `sampled` flag? Lean strict-sampled-flag.

## References

- W3C Trace Context: https://www.w3.org/TR/trace-context/
- W3C Trace Context binary draft: https://w3c.github.io/trace-context-binary/
- OTLP `Span` protobuf v1.3.2: https://opentelemetry.io/docs/specs/otlp/
- Kobayashi et al. *Distributed Tracing for SFC in NDN.* 2024-12.
- ndn-rs design note: `docs/notes/cross-router-trace-context-2026-05-07.md`
- ndn-rs TLV allocations: `docs/notes/ndn-rs-tlv-allocations-2026-05-20.md`
