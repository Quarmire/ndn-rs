# FEC metadata sub-TLV

> **Status:** ndn-rs-proprietary, **draft** (F1 phase). Wire format
> is not yet stable across the F1/F2 boundary. The F2 (in-network RLNC
> recoding) extension — coded `Role`, coding vectors, generation
> descriptor — is specified in
> [`../notes/coding-f2-wire-spec-2026-05-23.md`](../notes/coding-f2-wire-spec-2026-05-23.md)
> and gated behind `f2-recode` (not yet implemented).
> **TLV-TYPE:** `0xC8` plus seven contiguous sub-TLVs (`0xCA`,
> `0xCC`, `0xCE`, `0xD0`, `0xD2`, `0xD4`, `0xD6`).
> **Reference impl:** [`crates/ndn-coding/src/metadata.rs`](../../crates/ndn-coding/src/metadata.rs).

Per-segment metadata declaring the FEC parameters of a coded Data
segment. Lets the consumer reconstruct the generation from any
**K of N** received segments without out-of-band coordination.

The codec itself — a systematic K-of-N Vandermonde code over
GF(2^8) — is implemented in
[`crates/ndn-coding/src/fec.rs`](../../crates/ndn-coding/src/fec.rs).
This spec covers only the wire format.

## Phase F1

F1 is **producer-side** forward error correction:

- The producer segments a stream into K source segments + (N−K)
  parity segments per generation.
- Each segment is a normal NDN Data packet whose `Content` begins
  with a `FecMetadata` block, followed by the segment payload.
- The forwarder is unchanged. Intermediate hops see ordinary Data
  packets and route them by name.
- The consumer collects any K of the N segments and decodes the
  full generation.

F2 — in-network recoding (random linear network coding where
forwarders mix Data along the path) — is deferred until a trust-
model doctrine for in-network packet mutation is settled. The wire
format for F2 will land alongside F1 in a re-spec; the F1 codepoints
in this document are draft until that point.

## Placement

`FecMetadata` is carried at the **start of the Data `Content` field**,
not inside `MetaInfo`. Reason: `ndn-packet::MetaInfo::decode` does
not preserve unknown sub-TLVs across a round-trip, so a metadata
block inside MetaInfo would be lost by non-FEC consumers (silently
degrading the systematic-compat property). Placing the metadata at
the head of `Content` keeps the layout reversible:

```text
Data
├── Name
├── MetaInfo  (untouched)
└── Content
    ├── FecMetadata           ← TLV 0xC8, here, leading
    └── <segment payload>     ← actual K source or N-K parity bytes
```

When `MetaInfo` grows preserve-unknown decoding, a future revision
of this spec will migrate `FecMetadata` into `MetaInfo` — which
would restore the property that non-FEC consumers see the source
segments as normal Data without any deserialisation hint at the
content boundary.

## Wire shape

```text
FecMetadata = FEC-METADATA-TYPE TLV-LENGTH
                GenerationId       ; TLV 0xCA, value u64 big-endian, 1..8 bytes
                Role               ; TLV 0xCC, value 1 byte: 0=source, 1=parity
                Index              ; TLV 0xCE, value u16 big-endian
                K                  ; TLV 0xD0, value u16 big-endian
                N                  ; TLV 0xD2, value u16 big-endian
                Field              ; TLV 0xD4, value 1 byte: 0 = GF(2^8)
                [PaddingLen]       ; TLV 0xD6, value u32 big-endian — optional
```

All sub-TLVs are **even** (non-critical per the NDN TLV
critical-bit rule). A consumer that does not implement FEC ignores
the metadata, treats the segment payload as if it were the full
Content, and gets garbage — but the Interest/Data exchange itself
does not fail.

## TLV codepoint table

| Field | TLV-TYPE | Width | Notes |
|---|---|---|---|
| `FecMetadata` (outer) | `0xC8` | n/a | Container. |
| `GenerationId` | `0xCA` | 1..8 B | Big-endian u64. Stable per generation. |
| `Role` | `0xCC` | 1 B | `0` = source, `1` = parity. Any other value MUST be rejected as malformed. |
| `Index` | `0xCE` | 2 B | Big-endian u16. `0..K` for source, `K..N` for parity. |
| `K` | `0xD0` | 2 B | Big-endian u16. Number of source segments per generation. |
| `N` | `0xD2` | 2 B | Big-endian u16. Total segments (source + parity). MUST be `≤ K + 255` so parity coefficients `v_p = p+1` fit in a nonzero byte. |
| `Field` | `0xD4` | 1 B | `0` = GF(2^8). Other values reserved; reject as malformed today. |
| `PaddingLen` | `0xD6` | 4 B | Optional. Number of padding bytes in the last source segment of a short stream. Present only on the last source segment when the source stream length is not a multiple of the segment size. |

The block is reserved as a contiguous range (`0xC8 … 0xD6`, eight
even codepoints). F2 takes the next contiguous range when it
lands.

## Field semantics

- **`GenerationId`** — identifies the generation. Stable per
  generation; segments from different generations MUST NOT mix
  during decoding. Producer is free to choose any u64; the codec
  treats values opaquely.
- **`Role` + `Index`** — `(Source, j)` for source segment `j ∈ [0, K)`;
  `(Parity, j)` for parity segment `j ∈ [K, N)`. The Index range
  `[K, N)` for parity is the convention used by the reference impl
  (`fec.rs::Encoder`).
- **`K` / `N`** — fixed per generation. The producer MUST set both
  on every segment of the generation; the consumer MAY reject a
  generation whose segments disagree on `K` or `N`.
- **`Field`** — exactly `0` in F1 (GF(2^8) with the AES-style
  irreducible polynomial `x^8 + x^4 + x^3 + x + 1`). The reference
  impl rejects unknown values.
- **`PaddingLen`** — present only on the **last** source segment
  (Index `K-1`) of generations whose source stream is not a
  multiple of the segment size. Indicates how many trailing bytes
  of that segment's payload are padding. A consumer recovering the
  original stream trims these bytes from the reassembly buffer.

## Encoding

Systematic K-of-N Vandermonde code over GF(2^8):

- Rows `[0, K)` of the encoding matrix are the K×K identity —
  source segments are emitted unchanged.
- Parity row `p` (`p ∈ [0, N-K)`) carries Vandermonde coefficients
  `[v_p^0, v_p^1, …, v_p^(K-1)]` with `v_p = p + 1` in GF(2^8).

Constraint: `N ≤ K + 255` because `v_p` must fit in a nonzero byte.
Distinct nonzero `v_p` plus the Vandermonde structure guarantees
any K of the N rows are linearly independent — the MDS property
that lets any K received segments decode the generation.

See `fec.rs::Encoder` for the encoding loop and `fec.rs::Decoder`
for incremental Gauss–Jordan elimination on receive.

## Decoding contract

A consumer that recognises `FecMetadata`:

1. Groups inbound segments by `(generation_id, K, N)`.
2. Absorbs them into a per-generation decoder until `K` linearly
   independent rows have been collected.
3. Reassembles the source stream by concatenating source-segment
   payloads in `Index` order, trimming `PaddingLen` bytes from the
   last source segment if set.
4. Drops the per-generation decoder once reassembly succeeds (or
   when the generation times out, per consumer policy).

A consumer MUST NOT mix segments across `(generation_id, K, N)`
triples. A producer that re-uses a `generation_id` after the
generation is reaped is responsible for ensuring no in-flight
consumer is still trying to decode the prior generation.

## Backwards compatibility

The block is marked **draft** and the codepoints are subject to
change at the F1/F2 boundary. A consumer that implements this
spec MUST tolerate metadata blocks that:

- Carry an unknown sub-TLV in the non-critical range (ignore it).
- Are missing the optional `PaddingLen` (treat as no padding).

A consumer MUST reject metadata blocks that:

- Have a `Role` byte not in `{0, 1}`.
- Have a `Field` byte not in `{0}` (F1).
- Have an inconsistent `(K, N)` across segments of the same
  generation.
- Lack any of the seven mandatory sub-TLVs (`Generation`, `Role`,
  `Index`, `K`, `N`, `Field`).

## Implementation status

- **Codec + metadata:** complete
  ([`crates/draft/ndn-coding/`](../../crates/draft/ndn-coding/)).
- **Engine integration:** the FEC layer is application-level; the
  forwarder is unchanged. Producers wire it via the `ndn-coding`
  crate before publishing.
- **Witness:** the crate's unit tests (`cargo test -p ndn-coding`)
  exercise the encoder, decoder, and metadata round-trip.

## See also

- [`crates/draft/ndn-coding/`](../../crates/draft/ndn-coding/) — the
  reference implementation, scoped `draft` per the workspace scope
  policy.
- F2 (in-network RLNC recoding) — deferred pending a trust-model
  doctrine for forwarder-mutated Data.
