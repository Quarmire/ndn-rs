# F2 in-network recoding — trust-model doctrine

**Status:** decision, 2026-05-23. Gates `f2-recode` in `ndn-coding`.
**Audience:** ndn-coding implementers, engine/PIT maintainers, downstream
substrate maintainers, spec-compliance auditors.
**Scope:** how a forwarder may emit a recoded packet — a linear
combination of a generation the original producer never signed — without
breaking NDN's data-centric trust model. Settles §3 of the design memo
[`../notes/nc-design-2026-05-11.md`](../notes/nc-design-2026-05-11.md),
which deferred this decision to a `docs/doctrine/` home that did not yet
exist. This is that home.

**Decision (read this first):**

1. **Trust floor — verify-on-decode.** The producer signs a *generation
   descriptor*. Forwarders recode freely under local policy. The
   **consumer** verifies the recovered source rows against the descriptor
   *after decode*. This is the always-on baseline, portable to every
   engine, and the only mode required for open/permissionless operation.
   It guarantees end-to-end **authenticity**; it does **not** reject
   pollution in flight (that is a bounded refetch/DoS cost, handled on the
   pollution-resilience axis, §6).
2. **Trust upgrade — delegated-recoder signing.** Inside a bounded trust
   domain, the producer's trust schema may delegate recoding authority to
   a recoder key namespace. A recoded packet is then *ordinary signed
   Data* whose signer is schema-authorized, so it is **in-flight
   verifiable with ordinary signature checks** — no homomorphic crypto.
   This is RFC 9273 §9's first listed approach (multi-signature) and the
   one ndn-rs gets nearly for free from existing NDNCERT + trust-schema
   machinery.
3. **Far-future opt-in — homomorphic verification.** Open-network *and*
   in-flight pollution rejection requires a homomorphic signature or
   vector commitment. It pins a curve, costs pairing-class crypto, is not
   no_std/wasm-portable, and has no NIST-PQC drop-in. It is a negotiated,
   native-first **profile**, never the baseline. Not implemented; not
   gating F2 v1.

Both (1) and (2) share **one** producer-signed generation descriptor and
**one** explicit `RecodePolicy` field (§4). They are a floor and an
upgrade on the same wire, not two protocols.

---

## 1. The fracture, stated precisely

NDN's data plane rests on one invariant: **a Data packet is verifiable
against a trust schema rooted at an anchor.** Note the precise phrasing.
A packet carries signature *material* (`SignatureInfo` + `SignatureValue`)
and a `SignatureType`; provenance is a property of *that material plus the
trust schema*, not of the packet format alone. `DigestSha256` gives
integrity but **no** provenance; an asymmetric signature gives provenance
**only** if the signer is authorized for that name under the schema. Any
doctrine that says "every Data is signed by its producer" is being loose;
the correct statement is the schema one above.

F1 (shipped) honours the invariant trivially: every coded segment is an
independently named, producer-signed Data object, so caches, the PIT, and
verification are unchanged — *coded Data is just Data*.

F2 breaks the invariant on purpose. A recoding forwarder takes ≥2 coded
packets of a generation and emits a **fresh linear combination the
producer never saw and cannot have signed**. That single fact is the
entire difficulty. The naive repairs all fail:

- forwarder signs with its own key → the consumer's schema rejects it, and
  you would have to trust every forwarder;
- omit the signature → NDN's only security property is deleted;
- so a verifier must be able to confirm "this packet is a legitimate
  combination of an *authentic* generation" **without** a per-packet
  producer signature.

That confirmation can happen at two different times, and the *when* is the
whole design space:

- **at decode** (verifier holds the recovered sources) — ordinary hashes
  suffice; this is the floor, §3.
- **in flight** (verifier holds one intermediate combination) — needs
  either a delegated signer it can verify normally (§3, the upgrade) or a
  homomorphic commitment over the row space (the far-future profile). An
  ordinary per-row hash **cannot** verify an arbitrary intermediate
  combination; assuming it can is the most common error in this space.

## 2. Options evaluated, grounded in RFC 9273 §9

RFC 9273 §9 ("Security Considerations") names exactly three integrity
approaches for in-network–recoded packets, plus a §7.3 caveat:

1. **Multi-signature** — the producer *and* recoding forwarders each hold
   a signing key; each forwarder signs the NC packet it generates so other
   nodes can validate it; the CS may verify before storing.
2. **Consumer KeyId restriction** — the Interest pins name + producer
   public-key digest; the CS does not reply unless the matching object's
   signature is correct.
3. **Certificate-chain management** (possibly CA-less) — forwarding-
   integrated hop-by-hop certificate collection yielding trustworthy
   delivery paths.
4. **§7.3 caveat** — per-packet signature verification *at forwarders* may
   be infeasible at line rate, and invalid NC packets amplify cache
   pollution and DoS; load-distribution and rate-limiting are needed.

Note what is **not** in RFC 9273 §9: homomorphic signatures, and
"sign-a-manifest-instead-of-each-packet." The manifest framing below is
**ours** (RDR/FLIC-adjacent, ref [30] in the RFC), not an RFC 9273
mechanism; it must not be cited as one. Homomorphic schemes come from the
broader literature (Charles–Jain–Lauter; Boneh–Freeman; Agrawal–Boneh for
the MAC variant; Krohn–Freedman–Mazières for homomorphic hashing), not the
RFC.

Mapping the candidate mechanisms (the original §3 four, plus the ones
surfaced in 2026-05-23 review) against cost, *when* they verify, and
portability to ndn-rs's four engine targets:

| Mechanism | Verifies | Crypto cost | Portable (embedded/wasm/mobile) | RFC 9273 §9 | Verdict |
|---|---|---|---|---|---|
| **Verify-on-decode descriptor** (b1) | at decode | ordinary hash + 1 sig verify | yes | (manifest-adjacent, ours) | **floor** |
| **Delegated-recoder signing** | in flight | ordinary signature verify | yes | **#1 (multi-sig)** | **upgrade (trust domain)** |
| Consumer KeyId restriction | in flight (producer-only) | ordinary | yes | #2 | folds into the descriptor's KeyId; useful, not sufficient alone for recoded packets |
| Cert-chain hop-by-hop | in flight | ordinary + chain collection | partial | #3 | a deployment shape of delegation; defer |
| Producer-issued recode **tokens** (a) | in flight | ordinary (capability) | yes | — | a `RecodePolicy` value (§4), not a separate model |
| **Homomorphic signature / commitment** (c/b2) | in flight, open net | pairing/commitment, curve-pinned | **no** | — | far-future opt-in profile |
| Shared-key **MAC** (d) | in flight | symmetric | yes | — | **rejected** past any trust boundary: any key holder forges to any other |
| Delayed-disclosure homomorphic MAC | post-facto | symmetric + key reveal | yes-ish | — | pollution-resilience axis only (§6), not an authenticity model |
| TEE-attested recoder | in flight | attestation | **no** | — | enterprise profile, out of scope |

The downstream substrate constraint memo (2026-05-12, recorded in the
design memo §5) independently ranked these: it **recommends** generation-
anchor signatures, flags homomorphic as a poor fit (curve pinning, PQ
regression), and rules MAC **unacceptable** on any path terminating at a
substrate mediator. Our decision composes cleanly with it: the floor is
the anchor/descriptor it recommends; delegated signing presents as "a
first-class capability source distinct from substrate-level keys," which
is the precondition the substrate set for accepting recode tokens.

## 3. The chosen model

### 3a. Floor: verify-on-decode against a signed generation descriptor

The producer publishes a **generation descriptor** as an ordinary signed
NDN Data object (§4). It commits to the source row hashes (or a Merkle
root over them) plus the generation parameters. Forwarders recode without
verifying anything in flight. The consumer collects K linearly-independent
coded packets, decodes (RREF over the field), and **verifies the recovered
source rows against the descriptor's commitments.** If they match, the
sources are authentic — provenance flows from the producer's signature on
the descriptor, transitively, to every row the descriptor commits to.

- **Guarantees:** end-to-end authenticity and integrity of recovered
  content. Polluted or forged combinations *cannot* pass as authentic.
- **Does not guarantee:** in-flight rejection. A malicious recoder can
  inject rank-looking junk that the consumer spends memory/CPU decoding
  before the descriptor check fails. That is a **pollution / refetch
  cost**, addressed on the resilience axis (§6) — *not* an authenticity
  hole.
- **Why it is the floor:** its verification path is "ordinary signature
  verify + linear algebra," which already runs on every engine. It is the
  only mode that works in open, permissionless networks.

### 3b. Upgrade: delegated-recoder signing (bounded trust domain)

Within a trust domain (campus, UAV swarm, factory floor, ship/field
network, an NDF fabric, an operator mesh), the producer's trust schema
delegates recoding authority for a generation or prefix to a recoder key
namespace — e.g. `/<obj>/_nc/*` recoded packets are valid if signed by a
key under `/<domain>/recoders/*` that the schema authorizes. A recoded
packet is then **ordinary signed Data** whose signer is schema-authorized.

- **Guarantees:** in-flight rejection at any node (and CS-before-store, per
  RFC 9273 §9 #1) using **ordinary signature verification** — no
  homomorphic crypto, no curve pinning, no PQ regression.
- **Cost we already pay:** ndn-rs ships NDNCERT issuance, trust schemas,
  and KeyId matching. A recoder obtains an NDNCERT-issued cert under the
  delegated namespace; verification reuses the existing pipeline. This is
  why delegation is "nearly free" *here* specifically. As built, three
  strengths are available: `verify_delegated_recoder` (namespace prefix +
  a supplied key), `_schema` (a producer `TrustSchema` gate + one signature),
  and `_chained` (full certificate-chain resolution to a trust anchor via the
  engine `Validator` — the strongest, with no key supplied out of band).
- **Honest limit:** it requires a bounded trust domain. It does **not**
  give open-network in-flight verification — for that you need the
  homomorphic profile. It also inherits RFC 9273 §7.3's line-rate caveat:
  per-packet verification at a busy recoder needs load distribution / the
  CS-verify-before-store placement, not blind per-hop verification.

### 3c. Far-future: homomorphic verification profile

A homomorphic signature or vector commitment lets *any* node reject a
polluted intermediate combination in an *open* network. It is a negotiated
profile (declared in the descriptor), native-first, never required for
wasm/embedded/mobile, and explicitly not implemented in F2 v1. Reasons it
stays off the baseline: it pins a pairing curve, needs an `algorithm-id`
allocation, regresses the post-quantum track (NIST PQC standardized
ML-KEM / ML-DSA / SLH-DSA — there is **no** standardized linearly-
homomorphic signature to drop in), and is impractical on constrained
engines.

## 4. The generation descriptor and `RecodePolicy`

The descriptor is the load-bearing new object. It is an **ordinary signed
NDN Data** (named, e.g., `<object>/%GEN=<id>/_desc`), so it is itself
cacheable, verifiable, and discoverable — no exotic distribution channel.
It MUST commit to at least:

- generation id, K, symbol/row size, field, coding-vector width;
- content object identity/version it codes;
- producer key locator / KeyId (this is where RFC 9273 §9 #2's KeyId
  restriction lands);
- source-row hashes, or a Merkle root over them (the verify-on-decode
  commitment);
- **`RecodePolicy`** — the explicit, signed recoding-permission field.

`RecodePolicy` is explicit, **never implied** by the mere existence of a
descriptor. Publishing a descriptor means "this generation is coded," not
"any forwarder may recode it." Values:

| `RecodePolicy` | Meaning | Verification mode |
|---|---|---|
| `none` | no recoding; producer-coded packets only (F1-like) | verify-on-decode |
| `open` | any forwarder may recode | verify-on-decode (floor) |
| `delegated` | only schema-authorized recoder keys may recode | delegated signing (in-flight) |
| `local-domain` | recoding confined to a named trust domain | delegated signing |
| `token-required` | recoding requires a producer-issued capability token | token + verify-on-decode |

This makes the §3a/§3b choice a *property of the generation*, set by the
producer, carried on the wire, and enforceable by every node.

### 4a. Naming and PIT semantics under recoding

Recoding inverts the usual NDN naming reflex, and getting this wrong is the
most common modelling error in NC-over-NDN. Two facts force the change: a
recoded packet is a *random linear combination* that corresponds to no
single source segment, and its bytes **differ at every recoding hop**, so it
**cannot** be content-addressed (a content-hash name would change per hop,
destroying caching and PIT matching). F1's simple `<object>/<i>` index
naming therefore does **not** survive recoding; F2 needs the model below.

Principle: **name the *generation* (the coding scope); the coding vector —
the algebraic identity of a specific combination — rides *inside the
packet*, never as the matching key.** Three distinct things, only the first
two of which are names:

| Layer | Example | Role | Changes per hop? |
|---|---|---|---|
| **Generation name** | `/alice/clip/%GEN=5` | coding scope; what the signed descriptor commits to; the trust anchor | **no** — immutable end-to-end |
| **Request component** | `…/%GEN=5/req=3` | makes each fetch a *distinct* PIT entry / cacheable name | **no** — stable along the path |
| **Coding vector** | TLV in `Content` | which linear combination *this* packet is | **yes** — rewritten at each recoding hop |

**Per-hop recoding does not change the name.** A recoder's output still
answers the request name it received (`…/%GEN=5/req=3`); only the *content*
(coding vector + combined bytes) changes. The name addresses the **request**,
not the bytes; the packet is **not** content-addressed (which is exactly why
the substrate's C2 runs content-integrity *after decode*, never on a
combination). The producer-signed descriptor (`…/%GEN=5/_desc`) is the single
anchor tying *any* combination — however many times recoded — back to
authentic content; recoding rewrites the vector but can never leave the row
space the descriptor commits to, and verify-on-decode catches it if it tries.

**PIT non-aggregation requirement.** Classical NDN aggregates identical
Interests (one Data satisfies all pending). That is poison for RLNC, where a
consumer needs K *distinct innovative* packets, not K copies of one. The
`req=` component (or a per-Interest nonce) is what keeps K Interests for one
generation as K *distinct* PIT entries, each free to be answered by a fresh
combination from any recoder/cache/producer on any path. This is what the
`PitKeyDiscriminator::CodedGeneration` variant enforces: match coded requests
by the coded-request rule, and **never** serve a byte-equal cached
combination as if it were the requested innovative packet. The pull loop:
consumer issues `req=0,1,2,…`; each returns one coded packet; the rank-aware
assembler keeps packets that add rank and drops dependents (§5 cache rule);
it stops at rank K, then verifies recovered sources against the descriptor.

**Open wire-spec fork (decide in the F2 wire spec, not foreclosed here):**

- **(A) vector-in-name** `…/%GEN=5/_nc/<vector>` — each combination is
  content-deterministic and cacheable by exact name, but a consumer cannot
  predict which vectors exist, so it cannot easily express Interests for
  them.
- **(B) request-index-in-name, vector-in-packet** `…/%GEN=5/req=<j>` —
  pull-friendly (the consumer just counts up); the vector is discovered *in*
  the reply. The model described above.

**Recommendation: (B)** — it fits NDN pull semantics; (A)'s caching
advantage is partly recoverable by *also* naming a produced packet by its
vector once it exists. The reserved `<obj>/_nc/<vector>` form (§8) is kept as
the (A)-style/compute-seam variant, not the primary pull name.

## 5. Who recodes, what is tunable, where the boundaries are

### Who recodes

Recoding is sparse and strategic, never automatic at every hop (RFC 9273
§7.1/§7.2: per-hop coding feasibility and the congestion cost of redundant
repair packets must be justified). The natural recode points are
**lossy-edge aggregators, multicast branch points, and mesh convergence
points**. Therefore recoding is a **pluggable `Recoder` hook before
Dispatch**, installed only on a forwarder that (1) compiled `f2-recode`,
(2) is policy-enabled for a generation-bearing prefix/face, and (3) holds
≥2 independent coded packets of the generation and the `RecodePolicy`
permits it. Endpoints never recode: producer encodes, consumer decodes.

### Mixing scope and layer (intra-flow only)

F2 is a **network/forwarding-layer** feature: recoding happens at the
forwarder, on first-class *named, descriptor-anchored Data* that crosses
multiple hops and is cached — inside the engine's pipeline (the `Recoder`
pre-Dispatch hook, the coded-PIT match), not in a face/link driver. This is
the correct layer precisely because the unit is named Data, not a transparent
per-hop byte envelope.

The mixing it permits is **intra-flow only**: a recoder MUST combine **only
packets sharing one `(generation_id, descriptor)`**, never across generations
or objects. The generation is the hard mixing boundary — it is what the
descriptor signs, what the consumer decodes to, and what the
`CodedGeneration` PIT discriminator scopes. Intra-flow mixing is the useful
case (multipath, loss repair, multicast): all combinations collapse back to
one named object with one trust anchor.

**Inter-flow mixing** (combining packets from *different* content/flows,
COPE-style `A⊕B`) is deliberately **out of F2's layer**, and not because it is
forbidden in general but because at the content/network layer it is more
trouble than it is worth: a mixed packet belongs to no single name or
generation (no naming story), spans two producers/descriptors (no single
trust anchor), and is only decodable where a node already holds the other
flow as side information — which exists only on a **shared broadcast medium
via overhearing**. That makes inter-flow coding inherently a **link-layer**
concern: it is **F3** (COPE-style MAC-layer NC), not F2. Keeping F2 strictly
intra-flow is what lets every recoded packet retain a name and a trust anchor.

*As built (2026-05-24):* the F3 **coding core** is the `cope` module behind
`f3-link` (XOR of natives for distinct next-hops, decode via overheard
side-info; link framing `encode_native`/`encode_coded`/`decode_wire`) — placed
in `ndn-coding` for the same reason the F1/F2 cores are (pure algorithm). The
**broadcast-link wiring** is `cope_face::CopeBroadcastLink<T: Transport>`
(feature `f3-link-face`): it drives the core over a broadcast `Transport`
(code-on-egress / decode-on-ingress), validated over real broadcast faces. The
two layering constraints are **resolved in place** (both built, no core change):

- *Next-hop feed (seam A):* COPE codes by next-hop, which a bare
  `send_bytes(bytes)` doesn't carry. Resolved by `cope_face::CopeMemberFace` —
  a per-neighbor face over a shared link whose `send_bytes` feeds the link with
  **the out-`FaceId` the engine's strategy already chose** as next-hop.
  Threading per-neighbor `FaceAddr` through the PIT in-record was *deliberately
  rejected*: it would bloat the PIT hot path (and brush the documented
  face-provenance perf hazards) for a niche feature, when the out-`FaceId`
  already names the recipient under a one-face-per-neighbor deployment.
  `cope_mesh::CopeMesh` (feature `f3-link-mesh`) auto-installs these member
  faces per neighbor on a live engine (from a routing/neighbor set), plus a
  single ingress face and a report/flush ticker.
- *Reception reports (seam B):* a `TAG_REPORT` link frame (`encode_report`)
  carries a neighbor's held frame ids; `announce()` broadcasts them and
  `recv_event()` applies inbound reports to the coder automatically (replacing
  the manual `report()` call). A real deployment ticks `announce()`.

`LinkServiceFeature::on_ingress` is observe-only (cannot transform a coded
frame into the decoded native), which is *why* the wiring is a `Transport`
sublayer, not a link-service feature. F3 carries no producer signature
on the XOR; it is transparent framing below the trust layer, like NDNLP
fragmentation, and the recovered *native* is whatever signed packet it always
was.

### Interaction with measured forwarding (CCLF)

Recoding (the `Recoder` hook, *what* the content is) and a measured
forwarding strategy such as `ndn-strategy-cclf` (`Strategy::decide`, *where*
Interests/Data go) sit at different seams and are **not** opposing — they are
mutually enabling, and both draw on the same cross-layer `SignalView`
(RSSI/GPS/loss):

- **Fungibility is the link.** RLNC makes "any K innovative packets of
  generation G" interchangeable, so it no longer matters *which* packet
  arrives over *which* path. That is precisely the constraint CCLF wants
  relaxed: it can spread `req=` Interests over several measured-good links and
  partial success on each composes. CCLF's measured multipath is what
  *realises* RLNC's multipath gain; RLNC's fungibility is what keeps CCLF's
  spreading from being wasted on "wrong segment over a good link."
- **CCLF is the control plane for the recoder's local knobs.** This memo
  leaves recode *density* and *trigger* forwarder-local (§5 table) but does
  not say what drives them. The same signals CCLF computes to pick next-hops
  — low downstream RSSI, high measured loss — are the natural trigger for
  *recode here* and *how much parity to inject*. The `Recoder` hook and
  `cclf_decide` are separate seams fed by one `SignalView`.

Two interactions to **co-tune, not resolve**:

1. **Shared redundancy budget** (RFC 9273 §7.2). CCLF may already recover loss
   via path selection; RLNC adds coded redundancy. Stacked blindly they
   over-provision and congest. Coding redundancy and strategy-level
   replication must draw on one budget, not two independent ones.
2. **The innovative-packet problem** (RFC 9273 §7.4). Spreading one generation
   across many paths/recoders can deliver linearly *dependent* packets.
   Mitigated by random coefficients over a large field (innovative w.h.p.)
   **plus** the rank-aware CS/consumer drop (§5). CCLF therefore *depends on*
   rank-awareness to spread safely; without it, multipath amplifies waste.

### Tunable where, and how it propagates

| Parameter | Set by | Propagates? | Mutable in flight? |
|---|---|---|---|
| generation id, K, field, symbol size, coding-vector width | producer | yes (in descriptor) | **no** — a recoder cannot change them |
| source-row commitments | producer | yes (in descriptor) | no |
| `RecodePolicy` | producer | yes (signed in descriptor) | no |
| recode density (how many combinations to emit) | forwarder | no | local |
| recode trigger (reactive-per-Interest vs proactive) | forwarder | no | local |
| generation buffer lifetime / eviction | forwarder | no | local |
| recode enable per prefix/face, kill switch | operator | no | yes (runtime-mutable policy) |

Generation parameters are producer-fixed and immutable across the path
because they define the row space every verifier checks against. Per-hop
recode behaviour is forwarder/operator-local and never propagated.

### Application-layer boundary

The application's only knobs are *"code this prefix / `RecodePolicy` /
K-N hint."* It does **not** set per-hop recode behaviour. Generation
parameters belong to the producer; per-hop policy belongs to the
forwarder/operator. The `CodingPolicy` enum stays open exactly as F1 left
room for it: `{ Fec(FecPolicy) }` today, `{ Rlnc(RlncPolicy) }` added by
F2 — no breaking change to F1 policy.

### Cache semantics ≠ decode semantics

A Content Store holding coded packets MUST distinguish provenance, because
the three categories have different trust timing and usefulness:

- **source / producer-coded** — normal Data; verify and cache as today.
- **recoder-coded under `delegated`** — verify the recoder signature
  before store (RFC 9273 §9 #1); cache as verified.
- **recoder-coded under `open`** — *unverified coded evidence pending
  decode*; cacheable for rank value but never presented as
  producer-authentic. A `PitKeyDiscriminator::CodedGeneration` keeps these
  entries separate from classical byte-equal matches; this is also the
  hook the substrate constraint memo's C3 names.

**Rank-aware CS admission (v1 requirement).** A coded packet is worth
storing only if it adds rank to what the CS already holds for that
generation; a linearly-dependent packet carries no new information and is a
cheap pollution and cache-occupancy vector. So a CS on a coded-bearing face
MUST gate admission of `CodedGeneration` entries on a rank test: keep a
per-generation reduced coefficient basis, and reject (do not store) a coded
packet whose coding vector is already in the span. This is simultaneously a
cache-efficiency policy and the cheapest pollution dampener on the §6
resilience floor — duplicate-vector drop is its degenerate case. It is a
`ContentStore`-trait admission policy, distinct from ordinary freshness
eviction, and applies on every engine (it is pure linear algebra over the
field, no crypto).

### Confidentiality (ndn-abe / AEAD) composes orthogonally

Recoding is a *linear* operation over the field; it is oblivious to whether
the row bytes are plaintext or ciphertext. So content confidentiality
composes cleanly as **encrypt-then-code**: the producer encrypts (AEAD, or
`ndn-abe` CP-ABE/MA-ABE for one-to-many), *then* segments and codes the
ciphertext; the descriptor commits to **ciphertext** row hashes; the
consumer decodes the linear combination, verifies recovered ciphertext rows
against the descriptor, then decrypts. Recoders only ever mix ciphertext and
never hold a decryption capability — which is exactly the substrate
constraint memo's **C4** ("the recode mechanism lives entirely below the
trust layer, analogously to how ABE lives entirely above"). `ndn-abe` does
**not** address the recoding *authenticity* problem (it is confidentiality,
not provenance); it sits above this doctrine and is unaffected by it. The
one technical adjacency worth recording: `ndn-abe` already pulls a
pairing-curve dependency (`rabe`/BN-254) into the workspace, which is the
same crypto *family* the far-future homomorphic profile (§3c) would need on
native — so that profile's marginal dependency cost is lower than it looks,
but BN-254 is **not** post-quantum, which reinforces (not weakens) the §3c
verdict that homomorphic verification stays an opt-in native profile, never
the baseline.

## 6. Pollution resilience is a named requirement, not a caveat

Verify-on-decode guarantees authenticity but leaves a pollution/DoS gap.
That gap is closed on a **separate axis** from trust strength — the two
are orthogonal and climbed independently:

| Axis | Floor → stronger |
|---|---|
| **Trust strength** | verify-on-decode (§3a) → delegated signing (§3b) → homomorphic profile (§3c) |
| **Pollution resilience** | rank / coefficient / generation-id / symbol-size sanity + decode budget + duplicate-vector drop → per-face pollution counters + generation quarantine + fallback-to-producer-only → probabilistic linear fingerprints (delayed-seed or consumer-challenge) → delayed-disclosure homomorphic MAC |

F2 v1 ships the **trust floor + the pollution floor** (left column of each
axis): rank/coeff/generation sanity checks, a per-generation decode
budget, duplicate-coding-vector drop, per-face pollution counters, and an
operator kill switch (disable recoding by prefix, face, engine type,
generation size, or observed pollution rate — RFC 9273 §7.3's
rate-limiting / PIT-growth monitoring). Everything above the floor on
either axis is opt-in, native-first, negotiated in the descriptor, and
never required for wasm/embedded/mobile.

The probabilistic **linear fingerprint** rung is the most promising cheap
in-flight pollution filter (a hidden random projection `r` with published
commitment, checked homomorphically against the coding vector). It is
*not* an authenticity mechanism — an adaptive attacker who learns the seed
before crafting a packet can pass it — so for adversarial settings it
requires delayed-seed reveal or a consumer-chosen challenge, and it lives
strictly on the resilience axis.

**As built (2026-05-24):** v1 implements the pollution floor *and* the
linear-fingerprint rung — `LinearFingerprint` (descriptor-committed, wire
spec §3.3) is checked in `GenerationBuffer::absorb` so a polluted packet is
rejected before it enters the rank basis, plus a per-generation decode budget
and rejection-threshold quarantine (`with_limits`). **Both adaptive-resistant
variants are also built:** the *delayed-seed* mode (`LinearFingerprint::delayed`
/ `reveal`, wire `FpSeedHash`; verified retroactively via
`verify_with_revealed_seed`), and the *consumer-challenge* mode — the consumer
picks a fresh `r`, a holder with descriptor-verified sources answers
(`GenerationBuffer::answer_challenge`, served at `…/_chal/<r>`), and the
consumer checks its held packets (`verify_against_challenge`); since `r` is
chosen after packets are in flight, an attacker cannot have crafted pollution
to pass. Only a delayed-disclosure homomorphic MAC remains deferred (§9).

## 7. Cross-engine portability (the constraint that picked the floor)

Recoding is a forwarder capability, and the four engines are forwarders of
very different capacity:

- **native** — the only target where the homomorphic profile (§3c) is even
  plausible; full delegated signing is comfortable.
- **wasm (in-browser ForwarderEngine)** — has PIT/FIB/CS/pipeline and
  *can* recode, but GF(2^8) elimination + buffering a generation in a tab
  is real cost and pairing crypto is a non-starter. Floor or delegated
  only.
- **embedded (`ndn-fwd-core`, no_std)** — buffering a generation is
  memory-bound; homomorphic crypto is out. Most embedded nodes should set
  `RecodePolicy=none` and never install the `Recoder` hook.
- **mobile** — embeds an engine and *could* recode, but usually should not
  (battery/CPU); endpoint roles dominate.

This is what forced the floor: verify-on-decode's path is "ordinary
signature verify + linear algebra," already present on every engine;
delegated signing adds only ordinary signature verification, also
everywhere. Because the `Recoder` is a `f2-recode`-gated pre-Dispatch
hook, an engine that cannot afford recoding simply never installs it, and
F2 remains a strict optional superset — F1 and plain-NDN nodes interoperate
with an F2 network unchanged.

### Performance levers (both layers)

RLNC's cost is the GF(2^8) linear algebra; the wall-clock bench (NC.17) showed
~8× clean-path overhead before tuning. Levers, by impact:

- **Systematic-first (built, biggest win).** Serve the K source packets
  (identity vectors) first and mint random repair only beyond K; the decoder
  takes a unit-vector fast path (index, no Gauss-Jordan) and the recoder does
  no GF combine for sources. This dropped the clean-path overhead **~8× → ~1.2×**
  (NC.17) — the common (low-loss) case pays almost nothing.
- **Cache decoded sources (built).** `GenerationBuffer` solves once at full
  rank and reuses for `recode_exact`/`decode` (`OnceLock`).
- **SIMD GF(2^8) (available).** The `simd` Cargo feature gives `field::mul_add`
  an AVX2/NEON path; the dominant cost (combine/decode over `symbol_size`
  bytes) speeds up several-fold. Off by default (scalar is the reference);
  enable on native hot paths.
- **Smaller field / sparse codes (lever).** GF(2^4) or XOR-only (fountain/LT
  style) cut per-byte cost at the price of higher linear-dependence (more
  over-fetch); sparse coding vectors cut the number of `mul_add`s per combine.
- **Generation size K (lever).** Decode is O(K²·symbol); smaller K is cheaper
  but codes less, larger K codes more but costs quadratically — tune per link.
- **Incremental decode (lever).** `RankBasis` already reduces incrementally;
  extending to full online elimination spreads decode cost and cuts latency.

F3 (COPE) is XOR-only (no GF mul), so it is already cheap; its levers are
*airtime*, not CPU: larger coding sets (more natives per frame, needs more
overhearing), and cheaper control — piggyback reception reports on data frames
and compress them (id ranges / Bloom) rather than separate `announce`
broadcasts.

## 8. Recode-as-named-computation (built 2026-05-24)

A consumer can name the linear combination it wants (the coding vector in
the name), making the recoded result a *deterministic, nameable, cacheable*
Data — the most NDN-native recode framing, and exactly the `ndn-compute`
`function_ref` shape ("compute the linear function `<vector>` over this
generation"; the argument is the vector in the name).

**As built:** it is **layered on, not a toggle and not a replacement** — a
second name namespace on the same `RecoderFace`, coexisting with the
fresh-random `_req/<j>` mode and selected *per-Interest by name*:

- `…/_gen/<id>/_req/<j>` → `mint()` → a fresh **random** combination
  (multipath / loss-repair; non-deterministic per request).
- `…/_gen/<id>/_nc/<vector>` → `mint_exact()` → the **deterministic**
  combination for that exact coding vector, a pure function of
  `(generation, vector)`, hence cacheable by name.

Both share one `GenerationBuffer`, the same `RecodePolicy` gate, and the same
kill switch; `send_bytes` dispatches on the marker. The `RecoderFace` serves
`_nc/<vector>` natively — no `ComputeService` dependency required.

**Also built (2026-05-24):** the `ndn-compute` realization — `recode_compute`
(feature `f2-recode-compute`) registers the `_nc` subtree as a Tier-0
`ComputeHandler` (`register_named_recode`), so the named recode appears in
`/localhost/nfd/compute/list` as a *transparent* function and is served
through the compute face. The native `RecoderFace` path and the compute path
are two realizations of the same deterministic name; neither is required by
the other.

## 9. What F2 v1 implements vs defers

**Landed 2026-05-24 behind `f2-recode` (pure core) and `f2-recode-face`
(native), in `crates/ndn-coding/src/recode.rs` + `recode_face.rs`:**

- generation descriptor (signed-Data `Content`) + `RecodePolicy` field, with
  TLV codec (wire spec §3);
- generation/request naming `<object>/_gen/<id>/_req/<j>` (fork (B),
  `recode::naming`);
- `RlncPolicy` variant on the open `CodingPolicy` enum;
- `CodedMetadata`/`CodingVector` codec (`Role=2`, wire spec §4);
- `GenerationBuffer` — rank-aware absorb (`RankBasis`), recode (mint), and
  **verify-on-decode** against the descriptor's `SourceCommitment` (SHA-256;
  decode by Gauss-Jordan over GF(2^8));
- `RecoderFace` — a synthetic `Transport` (the ndn-compute `ComputeFace`
  pattern) attached via `add_face_with_persistency`; policy gate + runtime
  kill switch; mints fresh combinations for coded requests;
- delegated-recoder signing + `verify_delegated_recoder` (namespace) and
  `verify_delegated_recoder_schema` (producer `TrustSchema`-driven), then
  Ed25519 verify;
- **token-required** capability: `RecodeToken` + `issue_token` /
  `verify_token_recoder` (producer signs token, recoder signs Data);
- **pollution-resilience axis** (doctrine §6): in-flight homomorphic
  `LinearFingerprint` filter (descriptor-committed, rejects pollution before
  it pollutes the basis), per-generation **decode budget** and **quarantine**
  (`GenerationBuffer::with_limits`), atop the rank/duplicate-drop floor;
- **multi-hop lossy multicast** proven end-to-end (NC.05b): two forwarders,
  two consumers, per-consumer loss; both recover.
- **recode-as-named-computation** (§8): `_nc/<vector>` deterministic
  combinations (`recode_exact`), served by the same face alongside `_req/<j>`.
- **F3 inter-flow (COPE) coding** (§5 "Mixing scope"): the `cope` core behind
  `f3-link`; the broadcast-link wiring `cope_face::CopeBroadcastLink` +
  per-neighbor `CopeMemberFace` (seam A — next-hop = out-`FaceId`, no core
  change) + reception-report frames `announce()`/`recv_event()` (seam B) behind
  `f3-link-face`.
- **`_nc` as an `ndn-compute` function** (§8): `recode_compute` behind
  `f2-recode-compute` registers the deterministic named recode as a Tier-0
  `ComputeHandler`, surfaced in `compute/list`.
- **RTT/throughput benchmark** (`tests/recode_throughput.rs`): a seeded
  loss-channel simulation over the real coding logic — unicast parallel-retry
  recode ≈ ARQ (no win on a clean path, per the doctrine), multicast (M=16)
  recode beats ARQ on source transmissions (~1.5–2.0× at 10–50% loss).
- **Wall-clock live-stack benchmark** (`tests/recode_wallclock.rs`): times
  recovery through the real engine, recode vs plain segments. With
  systematic-first the clean-path overhead is **~1.2×** (was ~8×).
- **Performance (§7 "Performance levers"):** systematic-first serving + decode
  fast path + cached sources (recode_exact/decode reuse); the `simd` GF feature
  and other levers documented.
- **Adaptive-resistant fingerprints** (§6): *delayed-seed*
  (`LinearFingerprint::delayed`/`reveal` + `verify_with_revealed_seed`,
  `FpSeedHash` 0xF4) **and** *consumer-challenge* (`answer_challenge` /
  `verify_against_challenge`, served at `…/_chal/<r>`).
- **Cross-impl interop vectors** (`tests/recode_interop.rs`): golden bytes pin
  the `CodedMetadata` head + canonical descriptor/token round-trips; the F2
  wire codes are frozen for interop v1.
- **CopeMesh auto-install + live routing feed** (`cope_mesh`, `f3-link-mesh`):
  installs one egress `CopeMemberFace` per neighbor + a single ingress face on a
  live engine, with a report/flush ticker; `add_neighbor`/`remove_neighbor`/
  `sync_neighbors` (per-neighbor child cancel tokens) track a routing protocol's
  neighbor-table changes at runtime; `spawn_neighbor_sync` drives reconciliation
  from a routing `watch<Vec<NeighborId>>` (the NLSR `adjacency_watch` adapter is
  integration-layer glue — `ndn-coding` stays decoupled from the routing crate).
- **Cert-chain delegated verify** (`verify_delegated_recoder_chained`): the
  strongest delegated check — resolves the recoded Data's signer cert
  (KeyLocator → cache/fetcher), walks the chain to a trust anchor, and enforces
  the producer `TrustSchema`, all via the engine's `Validator::validate_chain`,
  with the descriptor's delegation namespace as a cheap pre-check.

**Simplification fork (B) bought:** distinct `_req/<j>` components are
distinct names, so coded requests are **not aggregated** by construction — no
`PitKeyDiscriminator::CodedGeneration` change to `ndn-store`/`ndn-engine` was
needed, and the recoder touches **zero** core engine code. Rank-aware
admission lives in `GenerationBuffer` (consumer + recoder), not as an engine
`ContentStore` admission policy.

**Deferred (deliberately):** the pairing-based **homomorphic signature**
profile (§3c — curve-pinned, anti-PQ, non-portable); a delayed-disclosure
homomorphic MAC (§6); and formal cross-impl validation against a second
implementation (golden vectors are the contract). The NLSR→`spawn_neighbor_sync`
adapter (a few lines mapping `adjacency_watch` to neighbor ids) and a
distributed reception-report broadcast schedule are operator integration that
lives in the binary, not `ndn-coding`; the mechanisms (`spawn_neighbor_sync`,
`announce`/ticker) are built and tested.

## 10. Witnesses

Per the project's witness-first compliance workflow, in
`testbed/tests/audit/` (all passing as of 2026-05-24; each guards against a
zero-match false pass):

- `nc04_verify_on_decode.sh` — RUST-UNIT: authentic sources verify against
  the descriptor; a polluted combination decodes to wrong sources and is
  rejected; recoded combinations still verify against the same anchor.
- `nc05_recode_through_engine.sh` — RUST-UNIT (engine): a `RecoderFace`
  attached to a live `ForwarderEngine` answers `_req/<j>` Interests with
  fresh innovative combinations a consumer decodes + verifies (single hop).
- `nc05b_multi_hop_lossy_multicast.sh` — RUST-UNIT (engine): two forwarders
  (A→B link), recoder on B, two consumers on A each dropping a different half
  of responses; both recover at rank K. The multi-hop lossy-multicast path.
- `nc06_delegated_signing.sh` — RUST-UNIT: a recoder key under the
  descriptor's delegation namespace (and under a producer `TrustSchema`)
  produces in-flight-verifiable Data; out-of-namespace/schema and bad-key
  cases are rejected.
- `nc07_recode_policy_gate.sh` — RUST-UNIT: `RecodePolicy=none` never mints;
  the runtime kill switch disables recoding.
- `nc08_rank_aware_naming.sh` — RUST-UNIT: rank-aware admission drops a
  linearly-dependent coded packet; distinct `_req/<j>` names round-trip
  (the fork-(B) non-aggregation property).
- `nc09_fingerprint_filter.sh` — RUST-UNIT: the in-flight linear fingerprint
  passes genuine (systematic + recoded) packets and rejects pollution before
  it enters the basis.
- `nc10_pollution_accounting.sh` — RUST-UNIT: decode budget caps attempts;
  quarantine refuses a generation after a rejection threshold.
- `nc11_recode_token.sh` — RUST-UNIT: a producer-signed `RecodeToken`
  round-trips and authorizes a recoder; wrong-namespace and forged tokens are
  rejected.
- `nc12_cope_inter_flow.sh` — RUST-UNIT (F3): COPE inter-flow XOR codes
  natives for distinct next-hops and decodes via overhearing; refuses to
  combine without overhearing; a node missing >1 member cannot decode.
- `nc13_named_computation.sh` — RUST-UNIT: `_nc/<vector>` yields the exact
  deterministic combination (name round-trips), and through a real engine a
  consumer naming the unit vectors recovers the sources.
- `nc14_cope_broadcast_link.sh` — RUST-UNIT (F3): COPE link framing (incl.
  reports) round-trips; `CopeBroadcastLink` codes/decodes over real broadcast
  faces; `CopeMemberFace` feeds next-hop (seam A); `announce()`/`recv_event()`
  apply reception reports (seam B).
- `nc15_nc_compute_function.sh` — RUST-UNIT: `_nc` registered as a compute
  function appears in `compute/list` and is served through the compute face.
- `nc16_rtt_throughput.sh` — RUST-UNIT: structural loss-channel benchmark —
  unicast recode ≈ ARQ, multicast (M=16) recode beats ARQ ~1.5–2.0×.
- `nc17_wallclock_livestack.sh` — RUST-UNIT: wall-clock through the real engine,
  recode vs plain — clean-path overhead ~1.2× with systematic-first.
- `nc18_systematic_first.sh` — RUST-UNIT: req<K served as systematic sources
  (unit vectors), repair beyond K (the perf optimization).
- `nc19_delayed_fingerprint.sh` — RUST-UNIT: delayed-seed fingerprint detects
  pollution retroactively after the seed is revealed.
- `nc20_interop_vectors.sh` — RUST-UNIT: F2 wire golden bytes + canonical
  round-trips (the cross-impl contract).
- `nc21_cope_mesh.sh` — RUST-UNIT: CopeMesh installs member+ingress faces on a
  live engine and codes over the medium.
- `nc22_consumer_challenge.sh` — RUST-UNIT: consumer-challenge fingerprint —
  fresh consumer-chosen `r`, holder answers, consumer catches pollution.
- `nc23_mesh_routing.sh` — RUST-UNIT: `sync_neighbors` tracks routing
  adjacency changes (evict dropped, install new, idempotent add).
- `nc24_chained_cert_verify.sh` — RUST-UNIT: a recoded Data is accepted by
  walking its cert chain (recoder cert → producer anchor) via the engine
  `Validator`; namespace mismatch and un-anchored signer rejected.
- `nc25_mesh_routing_driver.sh` — RUST-UNIT: `spawn_neighbor_sync` reconciles
  the mesh from a routing `watch<Vec<NeighborId>>` stream through the engine.

## 11. Cross-references

- RFC 9273 §7.3, §9 — Matsuzono, Asaeda, Westphal, 2022.
  `~/Documents/NetworkCoding/files/3909/`. §9 lists multi-signature /
  KeyId-restriction / cert-chain; §7.3 the line-rate + pollution caveat.
- Design memo (supersedes its §3 deferral):
  [`../notes/nc-design-2026-05-11.md`](../notes/nc-design-2026-05-11.md).
- F1 design + wire spec:
  [`../notes/coding-design-2026-05-22.md`](../notes/coding-design-2026-05-22.md),
  [`../notes/coding-wire-spec-2026-05-22.md`](../notes/coding-wire-spec-2026-05-22.md).
- **F2 wire spec** (implements this doctrine):
  [`../notes/coding-f2-wire-spec-2026-05-23.md`](../notes/coding-f2-wire-spec-2026-05-23.md).
  Scaffolding lives in `crates/ndn-coding/src/recode.rs` behind `f2-recode`.
- Substrate coded-Data constraint memo (C1–C5, 2026-05-12) — held by the
  substrate maintainers; cross-stack prompt at
  `.claude/prompts/ndf-coded-data-constraints-2026-05-11.md`.
- Measured forwarding interaction (§4a, §5): cross-layer signals + CCLF
  design note `.claude/notes/signals/cross-layer-signals-design-2026-05-23.md`
  (`cclf_decide` sans-IO kernel over `SignalView`).
- Homomorphic literature (far-future profile only): Charles–Jain–Lauter;
  Boneh–Freeman; Agrawal–Boneh (homomorphic MAC); Krohn–Freedman–Mazières
  (homomorphic hashing). RLNC base: Ho et al. 2006 (RFC 9273 [10]).
  Pollution: Gkantsidis–Rodriguez (RFC 9273 [3]).
- PQ baseline: NIST FIPS 203/204/205 (ML-KEM / ML-DSA / SLH-DSA) — no
  linearly-homomorphic signature standardized.
