# ndn-coding: first-class network coding — design

Status: design note, 2026-05-22. Author-led (`docs/notes`, unregistered).
Companion wire spec: [`coding-wire-spec-2026-05-22.md`](coding-wire-spec-2026-05-22.md).

## 1. Goal

Give `ndn-coding` the same first-class treatment `ndn-compute` received:
a working implementation, an ergonomic endpoint API, and docs plus a wire
spec another NDN library can implement against. The FEC core (GF(2^8)
arithmetic, systematic K-of-N encoder/decoder, `FecMetadata` codec,
segmenter, assembler, policy table, mgmt backend, TOML config) already
existed and worked; what was missing was the "one obvious call" and the
surrounding documentation. This note records the design as landed.

Non-goal: in-network recoding (F2). See §7.

## 2. Where coding belongs: producer + consumer, not the router

F1 is **end-to-end**: the producer encodes K source + (N−K) parity
segments per generation; the consumer decodes once any K of the N arrive.
The forwarder is never modified. The decisive property — and the reason
this is the correct NDN placement — is that **every coded segment is an
independently named, independently signed Data object** (`<object>/<i>`).
Caches, PIT aggregation, and signature verification all apply unchanged.
This mirrors `ndn-compute`'s "computed Data is just Data": here, *coded
Data is just Data*.

The management layer already encodes the producer/consumer duality: the
`coding` policy table is keyed by a role enum `{ Produced, Consumed }`, so
a node can hold one policy for content it publishes and another for
content it fetches.

The honest caveat: systematic FEC only pays off under **loss, multipath,
or multicast**. On a single clean path it is pure overhead — you fetch K,
all arrive, and the parity is wasted. The value lives in the consumer's
*fetch strategy* (fetch sources, substitute parity on loss, spread
Interests so the forwarder's multipath strategy answers them over
different next-hops/caches), which is exactly the piece that did not exist
before and is the headline addition here.

## 3. Layered architecture

```
endpoint   CodedProducer / CodedFetcher        the "one obvious call"
───────────────────────────────────────────────────────────────────
core       segment_payload + CodedAssembler     building blocks
           FecMetadata wire codec               (wire spec)
           GF(2^8) + systematic K-of-N codec
```

The **core** layer carries no async runtime and stays wasm32/embedded
clean (`--no-default-features`). The **endpoint** layer (default feature
`endpoint`) wraps it with the `ndn-app` `Producer`/`Consumer`; it follows
ndn-app's target support (native; the wasm path uses the core directly).

## 4. Endpoint API

```rust
// Producer: encode one object as a generation and serve its N segments.
let coded = CodedProducer::new(producer, FecPolicy::systematic(8, 12).unwrap());
coded.serve_object("/alice/clip/v=3".parse()?, payload, /*generation*/ 1).await?;

// Consumer: fetch K-of-N and recover, over-fetching parity on loss.
let fetcher = CodedFetcher::new();
let payload = fetcher.fetch(&consumer, "/alice/clip/v=3".parse()?, &policy).await?;
```

`CodedProducer::serve_object` pre-encodes the generation and answers
`<object>/<i>` Interests from the resulting table. `CodedFetcher::fetch`
runs the adaptive K-of-N loop (§5).

## 5. The fetch strategy (where the win is)

A single `ndn-app` `Connection` cannot correlate concurrent Interests to
replies without PIT tokens, so the fetcher pipelines app-side instead: it
sends a window of segment Interests with `Consumer::send_raw`, drains
replies with `Consumer::recv_data`, and correlates each segment by the FEC
index in its `FecMetadata`. On a per-segment timeout it assumes a loss and
issues the next (parity) index; it stops as soon as the decoder reaches
rank K. Intra-path parallelism is therefore bounded by the connection;
the multipath/multi-cache benefit comes from the forwarder's own strategy
answering the spread of segment Interests, not from consumer threads.

This is deliberately *adaptive K-of-N selection*, not "racing" — claiming
parallel racing would overstate what one connection can do.

## 6. Management and configuration: both, split by concern

This is the `strategy-choice` pattern.

- **Policy** (which prefixes are coded, K/N, role) is **management +
  config**: `/localhost/nfd/coding/{set,unset,list}` (the `coding` module
  in `ndn-mgmt`, backed by `CodingMgmtHandler`) plus the TOML
  `[[coding.policy]]` parser. Runtime-mutable via the shared policy table.
- **Mechanism** (encode/decode) is **library API** (§4). You never
  "manage" an encode; the producer library does it inline when publishing
  under a policy.

Note the namespace nuance: `/localhost/nfd/coding/*` files it as a
forwarder-daemon module, but F1 coding is an *endpoint* function, not a
forwarding-plane behaviour. It is surfaced through the NFD-style namespace
for tooling uniformity (the dashboard drives it like any other module);
the `Produced`/`Consumed` role split keeps that honest.

## 7. What is deferred and why

- **F2 (in-network RLNC recoding)** — the "router" placement. A recoded
  packet is a new linear combination the original producer never signed,
  so a forwarder cannot re-emit it as authentic Data without homomorphic
  signatures or a per-generation MAC scheme. Gated behind `f2-recode`,
  pending a trust-model doctrine memo. This is the genuinely hard NDN
  problem and is intentionally not attempted here.
- **F3 (COPE-style inter-flow MAC NC)** — link-layer; belongs in an
  `ndn-face-native` link driver, not this crate.
- **NDNLP per-hop link-FEC** — a separate `ndn-transport` feature for
  known-lossy faces (BLE/WebRTC).

## 8. Crate scope

`extension` ("pragmatic engineering, no adopted NDN spec"): RFC 9273 is
the nearest anchor but specifies no segment-FEC wire format, so the
`FecMetadata` layout (companion wire spec) is author-led, not claimed as
community-authoritative. Same rationale `ndn-compute` used.

## 9. Witnesses

- `testbed/tests/audit/nc01_fec_recovery.sh` — core K-of-N recovery
  through an embedded engine.
- `testbed/tests/audit/nc02_crate_promotion.sh` — GREP-PROOF: extension
  scope, endpoint API present, docs accurate.
- `testbed/tests/audit/nc03_endpoint_api.sh` — RUST-UNIT: CodedProducer /
  CodedFetcher round-trip + parity recovery.

Cross-implementation interop (ndn-rs producer, non-Rust consumer) remains
future work; it depends on the `FecMetadata` TLV codes stabilising past
provisional (wire spec §5).
