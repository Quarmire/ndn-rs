# Network coding (FEC)

`ndn-coding` (`crates/extension/ndn-coding`) adds end-to-end forward error
correction over named Data. A producer publishes K source + (N−K) parity
Data segments per generation; a consumer recovers the payload once any K of
the N segments arrive. Every coded segment is an independently named,
signed Data object, so the Content Store, the PIT, and signature
verification apply unchanged — intermediate forwarders are never modified.
*Coded Data is just Data.*

This is phase **F1** (end-to-end). In-network recoding (F2) and link-layer
coding (F3) are out of scope; see "Scope" below.

## Layers

| Layer | Entry point | Use |
|-------|-------------|-----|
| endpoint | `CodedProducer::serve_object` | encode + serve N segments by name |
| endpoint | `CodedFetcher::fetch` | pull K-of-N, over-fetch parity on loss |
| core | `segment_payload` | payload → N coded segment bodies |
| core | `CodedAssembler::absorb_content` | absorb any K, recover payload |

The endpoint layer (default feature `endpoint`) wraps the `ndn-app`
`Producer`/`Consumer`. The core layer carries no async runtime and builds
for `wasm32`/embedded with `--no-default-features`.

```rust
// Producer
let policy = FecPolicy::systematic(8, 12).unwrap();
CodedProducer::new(producer, policy.clone())
    .serve_object("/alice/clip/v=3".parse()?, payload, 1).await?;

// Consumer
let payload = CodedFetcher::new()
    .fetch(&consumer, "/alice/clip/v=3".parse()?, &policy).await?;
```

## Fetch strategy

A single `ndn-app` connection cannot correlate concurrent Interests to
replies without PIT tokens, so `CodedFetcher` pipelines app-side: it sends
a window of segment Interests (`Consumer::send_raw`), drains replies
(`Consumer::recv_data`), and correlates each by the FEC index in its
`FecMetadata`. On a per-segment timeout it assumes a loss and requests the
next (parity) index, stopping at decoder rank K. The multi-path / multi-cache
benefit comes from the forwarder's strategy answering the spread of segment
Interests, not from consumer-side threads — so this is adaptive K-of-N
selection, not parallel racing.

## When FEC helps

Only under loss, multi-path, or multicast retrieval. On a single clean path
it is overhead. Set policy accordingly.

## Policy, management, config

- **Policy** (which prefixes are coded, K/N, `produced`/`consumed` role) is
  set via the `[[coding.policy]]` TOML blocks and the
  `/localhost/nfd/coding/{set,unset,list}` management module
  (`CodingMgmtHandler`). The policy table is a per-role longest-prefix-match
  `NameTrie`.
- **Mechanism** (encode/decode) is the library API above — not driven over
  the management protocol.

## Wire format

A segment `Content` is a `FecMetadata` TLV (generation, role, index, K, N,
field, optional padding length) prepended to the row bytes; GF(2^8) with a
Vandermonde generator. Full layout and provisional TLV codes:
`docs/notes/coding-wire-spec-2026-05-22.md`. Design rationale:
`docs/notes/coding-design-2026-05-22.md`.

## Scope

`extension` — pragmatic engineering with no adopted community wire format
(RFC 9273 is the nearest anchor). F2 in-network RLNC recoding is gated
behind the `f2-recode` feature, pending a trust-model doctrine for
authenticating recoded Data the producer never signed. F3 (link-layer
inter-flow coding) belongs in a face driver.
