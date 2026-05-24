# ndn-coding F1 wire spec (network coding over named Data)

Status: author-led wire spec, 2026-05-22. Companion to
[`coding-design-2026-05-22.md`](coding-design-2026-05-22.md). **Not** a
community-authoritative format; TLV type codes are provisional (§5).

This document is what another NDN library implements to interoperate with
ndn-rs F1 systematic FEC: produce coded segments an ndn-rs `CodedFetcher`
can decode, or decode segments an ndn-rs `CodedProducer` emits.

## 1. Model

For a logical object named `<object>`, the producer chooses systematic
parameters K-of-N over a finite field (GF(2^8) today) and a 64-bit
`generation_id`. It splits the payload into K equal-length **source**
rows (zero-padding the last) and computes (N−K) **parity** rows as
Vandermonde linear combinations of the sources. Each of the N rows is
published as one Data packet:

```
Name:    <object>/<i>          ; i in [0, N), ASCII-decimal generic component
Content: FecMetadata || row    ; metadata TLV (§3) prepended to the row bytes
```

The consumer fetches rows by index, reads `FecMetadata`, and decodes once
it holds any K linearly-independent rows; source rows are concatenated and
trimmed by `padding_len` to recover the payload.

## 2. Naming

- Segment name = `<object>` plus one final component carrying the FEC
  index `i` as ASCII decimal (e.g. `/alice/clip/v=3/0` … `/alice/clip/v=3/11`).
- All N segments of one generation share `<object>` and differ only in the
  final index component.
- `generation_id` is **not** in the name; it lives in `FecMetadata` so a
  consumer can detect a mismatched generation across segments. (A producer
  that versions objects by name — e.g. RDR `v=` — gives each generation a
  distinct `<object>` and may keep `generation_id` constant.)

## 3. FecMetadata

`FecMetadata` rides at the **head of `Content`** (not in `MetaInfo`,
because `ndn-packet::MetaInfo` does not preserve unknown sub-TLVs across a
round-trip today). The row bytes follow immediately.

```
FecMetadata = FEC-METADATA-TYPE TLV-LENGTH
                GenerationId       ; u64, big-endian, length 1..8 (NNI)
                Role               ; 1 byte: 0 = source, 1 = parity
                Index              ; u16 big-endian
                K                  ; u16 big-endian
                N                  ; u16 big-endian
                Field              ; 1 byte: 0 = GF(2^8)
                [PaddingLen]       ; optional u32 big-endian — pad bytes in the
                                   ;   last source row of a short payload
```

Unknown inner sub-TLVs MUST be ignored (forward compatibility). All of
`GenerationId, Role, Index, K, N, Field` are REQUIRED; absence is a decode
error. `PaddingLen` is carried on every segment of a padded generation so
the consumer can trim regardless of arrival order.

## 4. Determinism / caching

Coded Data is ordinary Data. Source and parity rows are deterministic
functions of the payload and parameters, so they are freshness-bounded
cacheable and PIT-aggregatable like any segmented object. There is no
opaque/nonce variant in F1.

## 5. TLV type codes (PROVISIONAL)

Even, non-critical, single-byte codes in the ndn-rs application block.
Final allocations land alongside F2 so both phases share a coherent block;
treat these as provisional until then. F2 continues this block (0xD8…0xE4)
and adds `Role` value 2 (coded) — see
[`coding-f2-wire-spec-2026-05-23.md`](coding-f2-wire-spec-2026-05-23.md) §6.

| Element        | Type |
|----------------|------|
| FEC-METADATA   | 0xC8 |
| GenerationId   | 0xCA |
| Role           | 0xCC |
| Index          | 0xCE |
| K              | 0xD0 |
| N              | 0xD2 |
| Field          | 0xD4 |
| PaddingLen     | 0xD6 |

## 6. Field arithmetic (GF(2^8))

Reduction polynomial `0x11d`. Parity row `j` (for `j` in `[K, N)`) is
`sum_{s in [0,K)} coeff(j, s) * source[s]` where multiplication is GF(2^8)
and addition is XOR. ndn-rs uses a Vandermonde generator so any K of the N
rows are linearly independent (MDS); a conforming implementation may use
any generator that preserves that property, since the decoder recovers the
sources by Gaussian elimination over the K received rows' coefficient
matrix and does not assume a specific generator beyond MDS.

## 7. Decoding

1. Collect rows; for each, read `FecMetadata`. Reject rows whose
   `(generation_id, K, N)` disagree with the established generation.
2. When K linearly-independent rows are held, solve for the K source rows
   (RREF over GF(2^8)).
3. Concatenate sources in index order, drop `PaddingLen` trailing bytes.

A consumer needs only K of N rows and may request parity in place of
missing sources; it never needs all N.
