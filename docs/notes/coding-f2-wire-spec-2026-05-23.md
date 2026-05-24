# ndn-coding F2 wire spec (in-network RLNC recoding)

Status: author-led wire spec, 2026-05-23 (rev. 2026-05-24). **Interop v1**,
gated behind `f2-recode`. Companion to the trust-model doctrine
[`../doctrine/nc-recoding-trust-model-2026-05-23.md`](../doctrine/nc-recoding-trust-model-2026-05-23.md)
and the F1 spec [`coding-wire-spec-2026-05-22.md`](coding-wire-spec-2026-05-22.md).
Not community-authoritative; RFC 9273 is the nearest anchor and specifies no
NC wire format. The TLV codes (§6) are **pinned** by golden byte-vectors in
`crates/ndn-coding/tests/recode_interop.rs` — another implementation matches
those bytes. They are frozen for interop v1 (they will be formally registered
on first cross-impl validation, not changed silently).

This document is what another NDN library implements to interoperate with
ndn-rs F2: produce, recode, and decode random-linear-combination packets of
a generation, anchored to a producer-signed generation descriptor.

## 1. Model

F2 extends F1 from *systematic, producer-only* coding to *random linear*
coding that **forwarders may recode in flight**. The producer publishes a
signed **generation descriptor** (§3) and an initial set of coded packets
(§4) for a generation; intermediate forwarders may emit fresh linear
combinations of the coded packets they hold for that generation (§5); the
consumer collects K linearly-independent combinations, decodes (RREF over the
field), and **verifies the recovered source rows against the descriptor**
(verify-on-decode, doctrine §3a).

Mixing is **intra-flow only**: a recoder combines only packets sharing one
`(GenerationId, descriptor)` (doctrine §5, "Mixing scope"). Cross-generation
or cross-object mixing is forbidden.

## 2. Naming (fork B — `req=` pull)

Per the doctrine §4a fork, F2 uses **request-index-in-name, vector-in-packet**:

```
Generation : <object>/_gen/<id>            ; the coding scope (immutable)
Descriptor : <object>/_gen/<id>/_desc       ; signed Data (§3)
Coded req  : <object>/_gen/<id>/_req/<j>    ; one coded packet per request j
Named comb : <object>/_gen/<id>/_nc/<vec>   ; deterministic combination (§8)
Challenge  : <object>/_gen/<id>/_chal/<r>   ; consumer fingerprint challenge (§3.3)
```

- `_gen`, `_req`, `_desc` are the (provisional) marker components as built
  (`recode::naming`); `<id>` is the 64-bit generation id, `<j>` a monotonic
  request counter.
- The **name addresses the request, not the bytes.** A recoder answering
  `…/req=3` emits a *different* combination than an upstream node would, but
  **does not change the name** (doctrine §4a). Coded packets are therefore
  **not content-addressed**.
- Distinct `_req/<j>` values are **distinct names**, hence distinct PIT
  entries with no aggregation — a consumer pulling `_req/0,1,2,…` receives
  distinct innovative combinations, not copies. Because fork (B) makes this a
  naming property, **no `PitKeyDiscriminator` change to the engine was needed**
  (as built — the originally-envisaged `CodedGeneration` discriminator is
  unnecessary under fork B).
- The `<object>/_gen/<id>/_nc/<vector>` form (fork A) is **not** the pull
  name; it is the **deterministic named-combination** request — the recoder
  answers with the exact combination for `<vector>` (recode-as-named-
  computation, doctrine §8, built). It coexists with `_req/<j>`, selected by
  name.

The descriptor name carries `generation_id` in the name (unlike F1, where it
lived only in metadata) because F2 must *name* the generation to scope
requests, recoding, and the descriptor itself.

## 3. Generation descriptor

The descriptor is an **ordinary signed NDN Data** at
`<object>/<GEN>=<id>/_desc`. Its `Content` is a `GenerationDescriptor` TLV.
Being normal signed Data, it is cacheable, verifiable against the producer's
trust schema, and discoverable with no side channel — it is the trust anchor
for every combination of the generation.

```
GenerationDescriptor = GEN-DESCRIPTOR-TYPE TLV-LENGTH
                         GenerationId        ; u64 NNI (shared with F1, 0xCA)
                         K                   ; u16 (0xD0)
                         SymbolSize          ; u32 BE — row length in bytes (0xE6)
                         Field               ; 1 byte: 0 = GF(2^8) (0xD4)
                         CodingVectorWidth   ; u16 — coefficients per vector = K (0xDA)
                         ContentName         ; Name TLV — object/version coded (0xDC)
                         SourceCommitment    ; §3.1 (0xDE)
                         RecodePolicy        ; 1 byte (§3.2, 0xE0)
                         [DelegationLocator]  ; Name/KeyLocator of authorized
                                             ;   recoder namespace (0xE2),
                                             ;   REQUIRED iff RecodePolicy ∈
                                             ;   {delegated, local-domain}
                         [Fingerprint]        ; §3.3 — optional in-flight
                                             ;   pollution fingerprint (0xE8)
```

`GenerationId, K, SymbolSize, Field, CodingVectorWidth, ContentName,
SourceCommitment, RecodePolicy` are REQUIRED. Unknown inner sub-TLVs MUST be
ignored (forward compatibility). The descriptor's own
`SignatureInfo`/`SignatureValue` (outer Data, not shown) bind it to the
producer key; this is also where RFC 9273 §9 #2's KeyId restriction is
expressed.

### 3.1 SourceCommitment

The verify-on-decode commitment over the K source rows:

```
SourceCommitment = SOURCE-COMMITMENT-TYPE TLV-LENGTH
                     CommitmentKind     ; 1 byte: 0 = per-row hashes,
                                        ;         1 = Merkle root
                     CommitmentData     ; kind 0: K × 32-byte row hashes;
                                        ; kind 1: one 32-byte root
```

Hash = SHA-256 (workspace hash choice). For `encrypt-then-code` (doctrine
§5), the committed rows are **ciphertext** rows. The consumer recomputes row
hashes from the decoded source rows and checks them against the commitment;
mismatch ⇒ reject the generation (pollution), do not surface the content.

### 3.2 RecodePolicy

One byte, signed in the descriptor; **never** inferred from the descriptor's
mere existence (doctrine §4):

| Value | Name | Meaning | Verification |
|-------|------|---------|--------------|
| 0 | `none` | no recoding; producer-coded only | verify-on-decode |
| 1 | `open` | any forwarder may recode | verify-on-decode (floor) |
| 2 | `delegated` | only schema-authorized recoder keys | delegated signing |
| 3 | `local-domain` | recoding confined to a named domain | delegated signing |
| 4 | `token-required` | recoding needs a producer capability token | token (§3.4) + verify-on-decode |

### 3.3 Fingerprint (optional, in-flight pollution filter)

A homomorphic linear fingerprint (doctrine §6 resilience axis — *not*
authenticity) lets any node reject a polluted combination before decode.

```
Fingerprint = FINGERPRINT-TYPE TLV-LENGTH      ; 0xE8
                FpR    ; SymbolSize bytes — random projection vector r (0xEA)
                FpH    ; K bytes — h[s] = <r, source[s]> over GF(2^8) (0xEC)
```

For a coded packet `(vector c, payload y)`, `<r, y>` must equal `Σ c[s]·h[s]`.

**Delayed-seed mode** (adaptive-resistant): the descriptor may carry
`FpSeedHash = SHA-256(r)` (0xF4) and an **empty** `FpR` — `r` is withheld until
the producer reveals it later. Coders cannot filter in flight (the seed is
secret), but once `r` is revealed a verifier checks `SHA-256(r)` against the
commitment and then the homomorphic check retroactively, identifying polluters
an attacker who committed before the reveal cannot pass. With public `r`
(`FpR` non-empty, no `FpSeedHash`) the filter runs in flight.

**Consumer-challenge mode** (also adaptive-resistant): the consumer picks a
fresh `r` and fetches `<object>/_gen/<id>/_chal/<r>`; a holder with
descriptor-verified sources answers with a signed `Fingerprint` TLV (the
`for_sources(r, …)` projections) as `Content`. The consumer then checks its
held packets against it. Because `r` is chosen after packets are in flight, an
attacker cannot have crafted pollution to pass.

### 3.4 RecodeToken (for `token-required`)

A producer-issued capability presented by a recoder; not part of the
descriptor (carried alongside the recoded packet / out of band).

```
RecodeToken = RECODE-TOKEN-TYPE TLV-LENGTH     ; 0xEE
                GenerationId   ; u64 NNI (0xCA)
                TokenRecoder   ; Name TLV — authorized recoder key/namespace (0xF0)
                TokenSig       ; producer signature over (GenerationId||TokenRecoder) (0xF2)
```

A verifier accepts a recoded packet iff the token's producer signature is
valid, the token names this generation, the packet's signer falls under
`TokenRecoder`, and the recoder's own signature verifies.

## 4. Coded packet

A coded packet answers a `…/_req/<j>` Interest. Its `Content` is a
`CodedMetadata` TLV followed by the coded row bytes (length = `SymbolSize`).

```
CodedMetadata = FEC-METADATA-TYPE TLV-LENGTH        ; reuses F1 0xC8
                  GenerationId      ; u64 NNI (0xCA)
                  Role              ; 1 byte: 0=source, 1=parity, 2=coded (0xCC)
                  Field             ; 1 byte (0xD4)
                  K                 ; u16 (0xD0)
                  CodingVector      ; §4.1 (0xE4) — REQUIRED iff Role=2
                  [Index]           ; u16 (0xCE) — present iff Role∈{0,1}
```

- `Role=0/1` (source/parity) packets are exactly F1 packets — systematic
  rows with an implicit identity/Vandermonde coding vector given by `Index`.
  An F2 consumer treats them as coded rows whose vector is derived from
  `Index`. This keeps F1 producers interoperable: an F1 generation is an F2
  generation with `RecodePolicy=none` and only `Role∈{0,1}` packets.
- `Role=2` (coded) packets carry an **explicit** `CodingVector` and no
  `Index`. These are the recoded combinations.

### 4.1 CodingVector

```
CodingVector = CODING-VECTOR-TYPE TLV-LENGTH
                 coeff[0] coeff[1] … coeff[K-1]    ; K bytes, GF(2^8)
```

The coefficient row of this packet over the K source rows, in source-index
order. Length MUST equal `CodingVectorWidth` (= K) from the descriptor. The
coded payload equals `Σ coeff[s] · source_row[s]` over GF(2^8) (XOR add).

## 5. Recoding

A forwarder permitted by `RecodePolicy` (and, for `delegated`/`local-domain`,
holding an authorized recoder key) that holds ≥2 packets of the generation
MAY emit a coded packet:

1. Pick random non-zero coefficients `r[i]` over GF(2^8), one per held packet.
2. New `CodingVector = Σ r[i] · vector(held[i])` (each held packet's vector;
   for `Role∈{0,1}` the vector is derived from `Index`).
3. New payload = `Σ r[i] · payload(held[i])`.
4. Emit `Role=2` with the new `CodingVector`, same `GenerationId`/`K`/`Field`.
5. Under `delegated`/`local-domain`, sign the packet with the recoder key
   (in-flight verifiable); under `open`, the packet is unsigned coded
   evidence (verified only at decode).

A recoder MUST NOT alter `GenerationId`, `K`, `SymbolSize`, `Field`, or mix
packets from different generations (intra-flow invariant, §1).

## 6. TLV type codes (interop v1 — pinned by `recode_interop.rs`)

F1 block (0xC8–0xD6) unchanged; F2 continues it. Even, non-critical.

| Element | Type | Phase |
|---------|------|-------|
| FEC-METADATA / CodedMetadata | 0xC8 | F1/F2 |
| GenerationId | 0xCA | F1/F2 |
| Role (adds value 2 = coded) | 0xCC | F1/F2 |
| Index | 0xCE | F1 |
| K | 0xD0 | F1/F2 |
| N | 0xD2 | F1 |
| Field | 0xD4 | F1/F2 |
| PaddingLen | 0xD6 | F1 |
| GEN-DESCRIPTOR | 0xD8 | F2 |
| CodingVectorWidth | 0xDA | F2 |
| ContentName | 0xDC | F2 |
| SourceCommitment | 0xDE | F2 |
| RecodePolicy | 0xE0 | F2 |
| DelegationLocator | 0xE2 | F2 |
| CODING-VECTOR | 0xE4 | F2 |
| SymbolSize | 0xE6 | F2 |
| Fingerprint | 0xE8 | F2 |
| FpR | 0xEA | F2 |
| FpH | 0xEC | F2 |
| RecodeToken | 0xEE | F2 |
| TokenRecoder | 0xF0 | F2 |
| TokenSig | 0xF2 | F2 |
| FpSeedHash | 0xF4 | F2 (delayed fingerprint) |

> Resolved (implementation pass, 2026-05-24): the §8 `SymbolSize` /
> `GEN-DESCRIPTOR` collision is settled by giving `SymbolSize` the distinct
> code **0xE6** (rather than relying on outer-vs-inner context to disambiguate
> a shared 0xD8). Codes here match `crates/ndn-coding/src/recode.rs`.

## 7. Decoding (verify-on-decode)

1. Fetch the descriptor; verify its producer signature against the trust
   schema. Reject the generation if it fails.
2. Pull `…/<REQ>=<j>` for increasing `j`. For each coded packet, read
   `CodingVector` (or derive it from `Index` for `Role∈{0,1}`). Reject any
   packet whose `GenerationId`/`K`/`Field` disagree with the descriptor.
3. **Rank-aware admission:** keep a reduced coefficient basis; drop any packet
   whose vector is already in the span (no new rank). Continue until rank = K.
4. Solve for the K source rows (RREF over the field).
5. **Verify-on-decode:** recompute SHA-256 of each recovered source row and
   check against `SourceCommitment`. Mismatch ⇒ pollution; discard and
   refetch (the §3.2 trust guarantee holds — bad data never surfaces as
   authentic). Match ⇒ concatenate sources, drop padding, deliver.

Under `delegated`/`local-domain`, a node MAY additionally verify each coded
packet's recoder signature in flight (and a CS verify-before-store), rejecting
pollution earlier; this is an optimisation over, not a replacement for, the
decode-time check.

## 8. Open items

Resolved in the 2026-05-24 implementation pass (see
`crates/ndn-coding/src/recode.rs` + `recode_face.rs`):

- Name-component markers fixed as `_gen` / `_req` / `_desc` (provisional,
  `recode::naming`).
- `SymbolSize` code disambiguation → distinct `0xE6` (§6).
- `Role∈{0,1}`→coded vector derivation is **computed by the consumer**
  (`CodingVector::unit`), keeping F1 packets byte-identical.

Also resolved 2026-05-24:

- `token-required` capability wire form — `RecodeToken` (§3.4, codes 0xEE–0xF2),
  with `issue_token` / `verify_token_recoder` in `recode_face`.
- In-flight pollution filter — `Fingerprint` (§3.3, codes 0xE8–0xEC), plus the
  **delayed-seed** adaptive-resistant variant (`FpSeedHash` 0xF4).
- Multi-hop lossy multicast (NC.05b); RTT/throughput sim (NC.16) + wall-clock
  live-stack (NC.17); interop golden vectors pin the codes (NC.20).

Still open:

- Formal cross-impl validation against a *second* implementation (the golden
  vectors are the contract; no second impl exists yet).
- Pairing-based homomorphic *signature* profile (open-network in-flight
  authenticity) — deliberately deferred (doctrine §3c: curve-pinned, anti-PQ).
- Delayed-disclosure homomorphic MAC (both fingerprint adaptive variants —
  delayed-seed and consumer-challenge — are built).
