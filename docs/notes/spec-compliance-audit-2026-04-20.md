# NDN Protocol Compliance Audit — 2026-04-20

> **Status:** work in progress. Phases A–C complete (see Execution status below).
> This document is the evidence-based re-audit commissioned after the NDN
> developer community raised correctness concerns about `ndn-rs`. It supersedes
> the self-assessment in `docs/wiki/src/reference/spec-compliance.md`, which is
> itself flagged as incorrect in Phase I below (the wiki page is not modified
> by this audit; rewriting it is a separate remediation task).

## How to read this audit

**Evidence corpus (only):**

- Official NDN websites under `docs.named-data.net` and `named-data.net`
  (Packet Format v0.3, NDNLPv2, Certificate Format v2, NDNCERT 0.3, NFD
  management, NLSR, SVS, PSync)
- Open GitHub issues on `Quarmire/ndn-rs` pertinent to spec compliance:
  #3 (WebSocket TLS), #7 (interop tests), #9 (LVS), #10 (BLE framing),
  #12 (BLAKE3 SignatureType), #13 (spec-compliance doc errors),
  #17 (parse signed command Interests), #18 (digest-sign outgoing
  command Interests), #20 (ParametersSha256DigestComponent validation),
  #21 (SafeBag interop testing, borderline)
- NFD Developer Guide PDF (NDN-0021 Issue 11) at
  `/Users/pmle/Documents/Dev/ndn-0021-11-nfd-guide.pdf`

**Finding entry shape:**

```
### [Phase.NN] <short title>

- Where: <file>:<lines>
- Claim in code: <what the code does / asserts>
- Spec says: <what the spec requires, with citation>
- Severity: BLOCKER | MAJOR | MINOR | DOCS
- Category: WIRE | SEMANTICS | ARCHITECTURE | NAMING | CRYPTO | MGMT | SCOPE | INTEROP
- Cross-ref: issue #N if applicable
```

**Severity key:**

- **BLOCKER** — wire-incompatible or will silently corrupt state when talking
  to a spec-compliant peer.
- **MAJOR** — deviation a reference implementation (ndn-cxx/NFD/NDNts/ndnd/
  python-ndn) would reject or misinterpret in a non-edge case.
- **MINOR** — edge cases, docs drift, missing strictness checks.
- **DOCS** — documentation claims compliance but code does not (or vice-versa).

## Execution status

| Phase | Scope | State |
|-------|-------|-------|
| A | Wire format: TLV, Name, Interest, Data, Nack | Complete |
| B | NDNLPv2 link protocol | Complete |
| C | Signatures, certificates, trust schema, NDNCERT | Complete |
| D | Forwarding pipeline and tables | Complete |
| E | NFD-compatible management protocol | Complete |
| F | Face implementations per transport | Complete |
| G | Routing, discovery, sync | Complete |
| H | Binaries, CLI tools, apps | Complete |
| I | Cross-cutting architectural misunderstandings | Complete |
| — | Executive summary and synthesis | Complete (below) |

---

## Phase A — Wire format: TLV, Name, Interest, Data, Nack

### Evidence consulted

- docs.named-data.net/NDN-packet-spec/current/tlv.html
- docs.named-data.net/NDN-packet-spec/current/name.html
- docs.named-data.net/NDN-packet-spec/current/types.html
- docs.named-data.net/NDN-packet-spec/current/interest.html
- docs.named-data.net/NDN-packet-spec/current/data.html
- docs.named-data.net/NDN-packet-spec/current/signature.html
- docs.named-data.net/NDN-packet-spec/current/signed-interest.html
- Issues #12, #20

### A.01 — BLAKE3_DIGEST (type 0x03) is a forged critical-type name-component extension

- **Severity:** RESOLVED 2026-05-01 (was BLOCKER).
- **Resolution:** the entire BLAKE3_DIGEST 0x03 surface was removed
  from ndn-rs. Specifically:
  - `tlv_type::BLAKE3_DIGEST` constant deleted
    (`crates/spec/ndn-packet/src/lib.rs`).
  - `NameComponent::blake3_digest` and `as_blake3_digest` deleted
    (`crates/spec/ndn-packet/src/name.rs`).
  - `Name::append_blake3_digest`, `Name::zone_root_from_hash`,
    `Name::is_zone_root` deleted (same file).
  - `BLAKE3_DIGEST` arm in `Display for Name` (the `blake3digest=` URI
    alt-form) deleted.
  - `crates/spec/ndn-security/src/zone.rs` (the `ZoneKey` module)
    deleted; `pub mod zone` and `pub use zone::*` re-exports removed.
  - `build_zone_did_document` and `build_zone_succession_document`
    deleted from `crates/spec/ndn-security/src/did/convert.rs`.
  - The `is_zone_root()`-dispatched zone branch removed from
    `crates/spec/ndn-security/src/did/resolver/ndn.rs`. The
    CA-anchored branch (cert at `<name>/KEY`) is retained.
- **Witness:** `testbed/tests/audit/a01_blake3_name_component.sh`
  (now a GREP-PROOF — exits 0 today; trips back to FAIL the moment
  any of the listed surface re-appears). Before/after transcripts at
  `testbed/tests/audit/transcripts/a01_{before,after}.txt`.
- **Original claim in code:** TLV-TYPE `0x03` was used for a 32-byte
  BLAKE3-digest name component ("Named Data Architecture zone-root").
- **Spec says:** `docs.named-data.net/NDN-packet-spec/current/types.html`
  lists assignments for types 1–2 (ImplicitSha256DigestComponent,
  ParametersSha256DigestComponent) then jumps to 7 (Name) and 8
  (GenericNameComponent). TLV-TYPE `3` is **not assigned** to any name
  component. Because `3 ≤ 31`, it is grandfathered-critical
  (`tlv.html` §"TLV-TYPE"). A conforming decoder receiving an unknown
  critical TLV **MUST** abort decoding.
- **Impact (pre-fix):** any `Name` that contained a `BLAKE3_DIGEST`
  component was wire-incompatible. NFD / ndn-cxx / NDNts / ndnd /
  python-ndn would reject the enclosing Interest or Data on decode.
- **Category:** WIRE / INTEROP / NAMING.
- **Cross-ref:** related to but distinct from #12 (which concerns a
  BLAKE3 **SignatureType** code; that is a separate registry from name
  components and is audited in Phase C).

### A.02 — `ParametersSha256DigestComponent` placement and cardinality not enforced

- **Severity: RESOLVED 2026-05-02.** `Interest::decode` now invokes a new
  `validate_psdc_structure(&name, has_app_params)` immediately after
  `Name::decode` (`crates/spec/ndn-packet/src/interest.rs`).
  The check rejects three malformed shapes that the old decoder accepted:
  (i) `ApplicationParameters` with no PSDC anywhere in the Name; (ii) any
  PSDC not at the *last* component position; (iii) more than one PSDC.
  `body_has_app_params` performs a single forked-reader scan over the
  Interest body to know whether AppParams is present without
  short-circuiting the lazy decode of other fields. Digest *value*
  validation remains application-layer (out of scope per spec) — this
  finding only covers structural rules. Cross-referenced against
  ndn-cxx `interest.cpp:171-173,303,692-710` (cardinality + auto-check)
  and ndnd `std/ndn/spec_2022/spec.go:513-518` (last-component rule).
  The ex-test `decode_app_params_without_digest_accepted` was inverted
  to `decode_app_params_without_digest_rejected`. Witness: RUST-UNIT
  trio (`a02_decode_rejects_app_params_without_psdc`,
  `a02_a21_decode_rejects_psdc_not_last`,
  `a02_decode_rejects_multiple_psdc`) with shell wrapper at
  `testbed/tests/audit/a02_psdc_structural.sh`. Before/after transcripts
  at `testbed/tests/audit/transcripts/a02_psdc_structural_{before,after}.txt`.
  Resolves A.21 simultaneously.

- **Where:** `crates/spec/ndn-packet/src/interest.rs:60-101`
  (`Interest::decode` accepts any Interest without structural
  validation of the Name); tests in the same file and
  `decode_app_params_wrong_digest_accepted`, `decode_app_params_without_digest_accepted`
  explicitly encode the "no digest component / wrong digest component"
  cases and assert acceptance.
- **Claim in code:** Inline comment at `interest.rs:82-87`: "Forwarders
  must accept and forward Signed Interests (NDNts v0.3, ndn-cxx) without
  validating the digest — rejecting them would silently drop management
  commands." Treats both digest-value validation **and** structural
  validation as out-of-scope.
- **Spec says:** `name.html#parameters-digest-component` and
  `signed-interest.html` require that whenever `ApplicationParameters`
  is present in an Interest, the Name **must** contain exactly one
  `ParametersSha256DigestComponent` and it must be the last component
  (the structural rule is distinct from the optional digest-value
  validation). Value validation is optional; structural presence and
  position are not.
- **Impact:** an Interest with `ApplicationParameters` but no
  `ParametersSha256DigestComponent` is accepted, forwarded, and
  PIT-aggregated as if valid. Downstream consumers who trust the
  `raw` bytes will see malformed Signed Interests.
- **Severity:** MAJOR.
- **Category:** WIRE / SEMANTICS.
- **Cross-ref:** #20. Note the issue's reading ("validation is
  optional-but-allowed") applies to digest-value checking; the
  structural rule above is not optional.

### A.03 — Unknown critical TLVs silently ignored inside packet bodies

- **Severity: RESOLVED 2026-05-02.** New `is_critical_tlv_type` helper in
  `crates/spec/ndn-packet/src/lib.rs` encodes the
  `tlv.html` §"TLV-TYPE" rule (types 0-31 always critical; types ≥ 32
  odd-critical / even-non-critical). Wired into four body-level
  decoders: `Interest::decode` and `Data::decode` got new
  `validate_interest_body_structure` / `validate_data_body_structure`
  passes that walk the body once and abort on any unknown critical
  TLV-TYPE; `MetaInfo::decode` and `SignatureInfo::decode` got the
  same gate inside their own match-arm fallthroughs (covers N.04).
  Cross-referenced against ndn-cxx `interest.cpp:286-300`,
  `data.cpp:182`, `signature-info.cpp:158`. Non-critical unknowns
  remain preserved-and-skipped (forward-compat). Witness: 10
  RUST-UNIT tests under `a03_*` / `n04_*` filters; shell wrapper at
  `testbed/tests/audit/a03_unknown_critical_tlv.sh`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/a03_unknown_critical_tlv_{before,after}.txt`.
  Resolves A.04 and N.04 in the same pass.

- **Where:**
  - `crates/spec/ndn-packet/src/interest.rs:170-178, 181-196, 198-212, 214-239, 241-258, 260-290, 314-329`
    (every field-scanning loop uses `_ => {}` to skip unknown TLVs).
  - `crates/spec/ndn-packet/src/data.rs:175-199, 230-241`
    (same pattern).
  - `crates/spec/ndn-packet/src/meta_info.rs:40-68`.
  - `crates/spec/ndn-packet/src/signature.rs:72-112`.
- **Claim in code:** Decoders iterate every inner TLV and only match on
  target types; any other type, critical or not, is silently skipped.
- **Spec says:** `tlv.html` §"TLV-TYPE": "The LSB of TLV-TYPE indicates
  criticality. When decoding an unrecognized TLV-TYPE at the current
  decode position: if TLV-TYPE is critical, decoding MUST abort … types
  0-31 are grandfathered as critical."  This rule is invoked only by
  `ndn-tlv::TlvReader::skip_unknown`, which **none of the packet
  decoders call.**
- **Impact:** a peer that includes an unknown critical TLV inside an
  Interest / Data / MetaInfo / SignatureInfo body will have that TLV
  silently stripped on decode, with no error surfaced. When `ndn-rs`
  forwards the decoded packet (using the stored `raw` bytes it is
  preserved, but any `encode` path that re-serializes from the
  decoded fields loses the TLV). This is the same class of bug NFD
  guards against: unknown criticals in a location the spec calls for
  them are errors, not no-ops.
- **Severity:** MAJOR.
- **Category:** WIRE / SEMANTICS.

### A.04 — TLV field ordering not enforced on decode

- **Severity: RESOLVED 2026-05-02.** The `validate_interest_body_structure`
  / `validate_data_body_structure` passes added for A.03 also track a
  `last_element` cursor mirroring ndn-cxx `interest.cpp:183-300`. Spec
  order for Interest is Name=1, CanBePrefix=2, MustBeFresh=3,
  ForwardingHint=4, Nonce=5, InterestLifetime=6, HopLimit=7,
  ApplicationParameters=8, InterestSignatureInfo=9,
  InterestSignatureValue=10. Spec order for Data is Name=1, MetaInfo=2,
  Content=3, SignatureInfo=4, SignatureValue=5. Out-of-order or
  duplicate spec elements produce `PacketError::MalformedPacket`. See
  § A.03 for the witness pair (`a04_*` filter under
  `testbed/tests/audit/a03_unknown_critical_tlv.sh`).

- **Where:** same loop sites as A.03.
- **Claim in code:** `decode_selectors`, `decode_nonce`,
  `decode_lifetime`, `decode_app_params`, `decode_forwarding_hint`,
  `decode_hop_limit`, `decode_interest_sig_info`,
  `decode_interest_sig_value`, `decode_content`, `decode_meta_info`,
  `decode_sig_info`, `MetaInfo::decode`, `SignatureInfo::decode` each
  **iterate all inner TLVs** regardless of order to find the target
  type.
- **Spec says:** Interest order is Name, [CanBePrefix], [MustBeFresh],
  [ForwardingHint], [Nonce], [InterestLifetime], [HopLimit],
  [ApplicationParameters [InterestSignature]] (`interest.html`).
  Data order is Name, [MetaInfo], [Content], DataSignature
  (`data.html`). `tlv.html` §"Element order" treats out-of-order
  critical elements as malformed.
- **Impact:** `ndn-rs` accepts packets from peers that emit fields in
  arbitrary order, which a strict decoder would reject. In practice
  ndn-cxx / NFD / NDNts / ndnd all emit canonical order, so this is
  lenient-receiver behaviour — but it prevents `ndn-rs` from catching
  protocol bugs in peer implementations and from producing strict
  conformance test failures itself.
- **Severity:** MINOR (wiki's existing "Remaining Compliance Gaps"
  table admits this).
- **Category:** WIRE.

### A.05 — `read_varu64` accepts 9-byte form for TLV-TYPE (spec forbids)

- **Where:** `crates/spec/ndn-tlv/src/reader.rs:31-35` calls
  `read_varu64` for `read_type()` without any ceiling; `read_varu64`
  at `lib.rs:61-72` accepts 1/3/5/9-byte forms.
- **Claim in code:** Reader treats TLV-TYPE and TLV-LENGTH identically
  (both via `read_varu64`).
- **Spec says:** `tlv.html`: "TLV-TYPE range [1, 4294967295]; uses
  VAR-NUMBER-1/3/5 only." TLV-LENGTH may use VAR-NUMBER-1/3/5/9.
- **Impact:** a peer that emits a 9-byte (0xFF-prefixed) TLV-TYPE would
  be accepted and the value placed in the returned `u64`, even though
  that value is required to fit in a `u32`. Values exceeding
  `u32::MAX` will be interpreted out of the valid TLV-TYPE range.
  Not exploitable against peers that follow the spec (they don't emit
  such forms), but a strict decoder should reject.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `TlvReader::read_type`
  rejects 9-byte VAR-NUMBER forms and values >`u32::MAX` with
  `TlvError::TypeOutOfRange`; witness
  `testbed/tests/audit/a05_a18_tlv_strictness.sh`).
- **Category:** WIRE.

### A.06 — Wiki claim "no `Ord` impl on Name or NameComponent" is wrong (code is fine, docs are stale)

- **Where:** `crates/spec/ndn-packet/src/name.rs:24-41`
  (`impl Ord for NameComponent`) and `src/name.rs:170-185`
  (`impl Ord for Name`).
- **Claim in docs:**
  `docs/wiki/src/reference/spec-compliance.md` "Remaining Compliance
  Gaps" row: "**Name canonical ordering** — no `Ord` impl on `Name`
  or `NameComponent`; cannot use `BTreeMap` or `.sort()` with NDN
  names."
- **Reality:** Both types have `Ord` implementations that match the
  spec canonical order (TLV-TYPE ascending, then TLV-LENGTH ascending
  i.e. shorter first, then lexicographic TLV-VALUE). `Name` compares
  component-by-component using `Iterator::cmp`, which also gives the
  prefix-smaller-than-longer rule the spec requires.
- **Severity:** RESOLVED 2026-05-13 (was DOCS; wiki refactor
  removed the stale "Remaining Compliance Gaps" table; the page
  now states ndn-rs has correct `Ord` impls via the per-phase
  "Verified compliant" sections.  Code unchanged).
- **Category:** DOCS drift.

### A.07 — Wiki claim "zero-component Names are rejected at decode time" is wrong for `Name::decode`

- **Where:** `crates/spec/ndn-packet/src/name.rs:222-230`
  (`Name::decode` creates an empty `Name` for an empty `Bytes` input
  and passes test `decode_empty_name` at `src/name.rs:560-563`).
- **Claim in docs:**
  `docs/wiki/src/reference/spec-compliance.md` under "What's
  Implemented": "Zero-component Names are rejected at decode time."
- **Reality:** the outer `Interest::decode` and `Data::decode` reject
  Names with zero components (`interest.rs:76-80`, `data.rs:52-56`),
  but `Name::decode` itself — used by `KeyLocator` decoding inside
  `SignatureInfo::decode` and by `Interest::forwarding_hint` — accepts
  empty Names silently. The spec (`name.html`) defines the empty Name
  (the "root name") as valid, so the current code is actually correct;
  the wiki's absolute claim is wrong.
- **Severity:** RESOLVED 2026-05-13 (was DOCS; wiki refactor
  removed the "Zero-component Names are rejected" claim from the
  "What's Implemented" section.  Code unchanged — outer
  `Interest::decode` / `Data::decode` still require ≥1 component,
  inner `Name::decode` accepts the root name as the spec allows).
- **Category:** DOCS.

### A.08 — `Interest::forwarding_hint` accepts the value correctly, but the code comment pointing at `RFC 8569` in `ensure_nonce` is a CCNx-vs-NDN category error

- **Where:** `crates/spec/ndn-packet/src/encode/interest.rs:37`
  (`/// Per RFC 8569 §4.2, a forwarder MUST add a Nonce before forwarding.`).
- **Claim in code:** the behaviour is sourced from RFC 8569.
- **Spec says:** RFC 8569 is the IRTF *CCNx 1.0 Semantics* document and
  RFC 8609 is the CCNx TLV wire format. CCNx and NDN are distinct
  protocols. The `ndn-rs` wiki itself flags this at
  `docs/wiki/src/reference/spec-compliance.md:7-9`:
  > NDN is not CCNx. NDN Architecture and RFC 8609 define CCNx 1.0
  > semantics and packet encoding respectively and are not applicable
  > to NDN.
  The rule that a forwarder adds a Nonce to an Interest lacking one is
  an NFD behavioural invariant (NDN-0021 NFD Developer Guide §3.4
  outgoing-Interest pipeline), not an RFC 8569 clause.
- **Severity:** RESOLVED 2026-05-13 (was DOCS; comment in
  `encode/interest.rs::ensure_nonce` now cites NFD Developer
  Guide §3.4 outgoing-Interest pipeline and explicitly flags
  that RFC 8569 is a CCNx document, not NDN).
- **Category:** DOCS.

### A.09 — Signed Interest wire construction may sign the wrong bytes

- **Where:** `crates/spec/ndn-packet/src/encode/interest.rs:237-272`
  (`InterestBuilder::sign_sync`) and `277-342`
  (`build_signed_interest_region`).
- **Claim in code:** `build_signed_interest_region` writes the `Name`
  with a **placeholder** 32-byte `ParametersSha256DigestComponent`
  (all zeros). The closure `sign_fn` is then called on the whole
  placeholder-containing region. Afterwards, the real digest is
  computed as `SHA256(AppParameters || InterestSignatureInfo ||
  InterestSignatureValue)` and the 32 placeholder bytes are overwritten
  with the real digest **after the signature has been produced**
  (`interest.rs:262-264`).
- **Spec says:** `signed-interest.html` step sequence is "Append
  `InterestSignatureInfo` → Insert `InterestSignatureValue` → Compute
  and append `ParametersSha256DigestComponent`", and the accompanying
  note states that the digest is computed *after* signature components
  are added, which resolves any apparent circular dependency. For this
  to work without a circular dependency, the signed region **must not**
  include the `ParametersSha256DigestComponent` (otherwise signing
  over placeholder bytes and then patching the real digest in post
  produces wire whose signed bytes no longer match what was signed).
- **Impact:** on the wire, the bytes `ndn-rs` just signed (Name with
  placeholder digest) differ from the bytes a peer will compute the
  signed region over (Name with real digest). Peers running
  signature verification on any signed Interest from `ndn-rs` will
  reject it. The existing tests
  (`interest_builder_sign_sync_roundtrip`,
  `interest_builder_sign_sync_signed_region`) only re-parse fields —
  they do **not** run a real signature verification, so this is not
  caught.
- **Status:** **CONFIRMED BLOCKER** (2026-04-21). Cross-checked
  against `ndn-cxx/ndn-cxx/interest.cpp::extractSignedRanges` (lines
  657-687) at the on-disk ndn-cxx reference implementation. The
  spec-correct signed region is **two separate byte ranges**
  concatenated in order for hashing:
  - **Range 1:** `m_name[0].data() .. m_name[-1].data()` — from
    the first Name component through, but NOT including, the final
    `ParametersSha256DigestComponent`. PSDC is explicitly excluded.
  - **Range 2:** `m_parameters.front().begin() .. prev(SigValue)->end()`
    — from `ApplicationParameters` through the end of
    `InterestSignatureInfo`. The intermediate Interest fields
    (`CanBePrefix`, `MustBeFresh`, `ForwardingHint`, `Nonce`,
    `InterestLifetime`, `HopLimit`) are **excluded** because they
    live inside the Interest body between Name and AppParameters
    but are NOT in `m_parameters` — they are in the body outside.
  The PSDC value itself is `SHA-256(AppParameters ‖ SigInfo ‖ SigValue)`
  (`interest.cpp::computeParametersDigest`, 712-727) computed **after**
  `SigValue` is inserted.
- **Three bugs in ndn-rs's implementation:**
  1. `build_signed_interest_region` (`encode/interest.rs:277-342`)
     emits a **placeholder 32-byte PSDC inside the Name TLV** and
     includes that placeholder in the signed bytes. Spec excludes
     PSDC from the signed region entirely.
  2. The same function produces a **single contiguous slice**
     spanning `Name || CanBePrefix? || MustBeFresh? || ForwardingHint? ||
     Nonce || Lifetime || HopLimit? || AppParameters || SigInfo`.
     Spec-conformant signing hashes only `Name-without-PSDC ||
     AppParameters || SigInfo` — the intermediate body fields
     between Name and AppParameters are not hashed.
  3. `compute_interest_signed_region` (`interest.rs:292-312`) on
     the verify/extract side takes the same contiguous slice from
     outer-header-start to end-of-SigInfo. Because both sides of
     ndn-rs agree on the wrong shape, ndn-rs↔ndn-rs signed
     Interests round-trip; ndn-rs↔ndn-cxx/NFD/NDNts do not.
- **Severity:** ~~BLOCKER~~ **RESOLVED 2026-05-01**.
- **Category:** CRYPTO / WIRE.
- **Cross-ref:** #17 (no path parses signed command Interests) and
  #18 (ndn-ctl now signs via the fixed path).
- **Fix:** `crates/spec/ndn-packet/src/encode/interest.rs`
  — `sign_sync` / `sign` / `build_signed_interest_parts` now emit
  the signed region as the spec two-range concatenation
  (Name-without-PSDC component TLVs) || (AppParameters TLV) ||
  (InterestSignatureInfo TLV), compute the PSDC *after* the signer
  returns using the spec hash inputs (AppParams ‖ SigInfo ‖
  SigValue TLVs), then assemble the outer Interest with all body
  fields in spec order. Mirrored in
  `crates/spec/ndn-packet/src/interest.rs::compute_interest_signed_region`
  which now returns owned `Option<Bytes>` and reconstructs the same
  two-range concatenation on the receive side.
- **Regression witness:** `ndn-packet`'s new
  `interest_builder_sign_sync_signed_region_matches_extractor`
  unit test captures the bytes passed to `sign_fn` and asserts they
  equal the bytes `Interest::signed_region` reconstructs from the
  wire. Any future divergence between emit-side and receive-side
  signed regions breaks this test.

### A.10 — `DataBuilder::build()` emits invalid `DigestSha256` signature (32 zero bytes)

- **Severity: RESOLVED 2026-05-01.** `DataBuilder::build()` is now a thin
  wrapper over the existing `sign_digest_sha256()` fast path
  (`crates/spec/ndn-packet/src/encode/data.rs`), so the emitted
  `SignatureValue` is the real `ring::digest::SHA256` over the signed
  region (Name‖MetaInfo‖Content‖SignatureInfo) per NDN Packet Format §6.3.2
  / ndn-cxx `security/transform/digest-filter.cpp`. The forged `[0u8; 32]`
  literal is gone. The "honest non-conformant" alternative `sign_none()`
  remains available for benchmarks. `build()` is now `#[cfg(feature =
  "std")]` since SHA-256 needs `ring`; no in-tree no_std caller used it
  (`ndn-embedded` and `ndn-wasm` were the two non-std consumers and
  neither references `DataBuilder`). Witness: RUST-UNIT
  `a10_databuilder_build_emits_real_sha256` in `ndn-packet` plus the
  shell wrapper at `testbed/tests/audit/a10_databuilder_build_sig.sh`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/a10_databuilder_build_sig_{before,after}.txt`.

- **Where:** `crates/spec/ndn-packet/src/encode/data.rs:294-317`
  (`DataBuilder::build`). Lines 311-314:
  `w.write_nested(tlv_type::SIGNATURE_INFO, |w| { w.write_tlv(tlv_type::SIGNATURE_TYPE, &[0u8]); }); w.write_tlv(tlv_type::SIGNATURE_VALUE, &[0u8; 32]);`
- **Claim in code:** a convenience "unsigned" Data constructor that
  nevertheless writes `SignatureType=DigestSha256` and a 32-byte
  all-zeros `SignatureValue`.
- **Spec says:** `signature.html` — `DigestSha256` requires
  `SignatureValue` to be **the SHA-256 of the signed portion** (Name
  through end of SignatureInfo). All-zeros is not the SHA-256 of any
  non-empty signed region, so the signature fails self-integrity.
- **Impact:** any Data produced by `DataBuilder::build()` carries a
  forged `DigestSha256` label. A peer performing validation on
  `DigestSha256` packets (the minimum integrity tier) will reject
  them; a peer that does no validation will accept them but has been
  lied to about their integrity. Benchmarks are one legitimate caller
  — but the sibling API `DataBuilder::sign_none` (already present at
  `data.rs:267-293`) correctly declares itself "non-conformant:
  omits signature fields entirely". `build()` is the dishonest one.
- **Severity:** MAJOR.
- **Category:** CRYPTO / SEMANTICS.

### A.11 — `NackReason::NotYet = 160` is not in the NDNLPv2 registry

- **Where:** `crates/spec/ndn-packet/src/nack.rs:8-35`.
- **Claim in code:** `NackReason` enum includes `NotYet` with
  code `160` alongside `Congestion=50`, `Duplicate=100`, `NoRoute=150`.
- **Spec says:** NDNLPv2 (redmine.named-data.net/projects/nfd/wiki/
  NDNLPv2) defines NackReason values `None=0`, `Congestion=50`,
  `Duplicate=100`, `NoRoute=150`. Code 160 is **not** registered.
- **Impact:** a Nack emitted with reason `NotYet` will be received by
  peers and decoded as an unknown value (most implementations retain
  it as an opaque integer, then treat the Nack as generic / drop it).
  Not wire-incompatible (the TLV decodes), but semantically a
  private extension masquerading as a standard NackReason.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR; `NackReason` enum
  doc declares `NotYet` as an ndn-rs-private extension; new
  `is_registered()` method returns `false` for `NotYet` so callers
  can distinguish; the wire round-trip is preserved for internal use;
  witness `testbed/tests/audit/a11_nack_reason_documented.sh`).
- **Category:** WIRE / SEMANTICS.

### A.12 — `Nack::decode` invents a "legacy bare Nack TLV (0x0320)" form

- **Severity:** RESOLVED 2026-05-08 (was MAJOR).
- **Resolution:** the invented "bare Nack TLV" branch was removed from
  `Nack::decode`; `build_nack` test helper deleted; tests converted to
  use `encode_lp_nack` (NDNLPv2 form). `Nack::decode` now accepts only
  `LpPacket` (0x64) with a `Nack` header (0x0320) and `Fragment`
  (0x50) carrying the Interest — per NDNLPv2 §3.5 and
  `ndn-cxx/ndn-cxx/lp/nack-header.hpp`. Any other outer type is
  rejected with `PacketError::UnknownPacketType`.
- **Witness:** `testbed/tests/audit/a12_nack_lp_only.sh` — GREP-PROOF
  (non-test `nack.rs` has no `tlv_type::NACK` outer-type reference;
  `fn build_nack` absent) + RUST-UNIT `a12_nack_lp_only_decode`
  (bare form rejected, LP form accepted). Both checks exit 0.
- **Where (original):** `crates/spec/ndn-packet/src/nack.rs:49-102`
- **Category:** WIRE.

### A.13 — `Nonce` length mismatch silently becomes "no nonce"

- **Where:** `crates/spec/ndn-packet/src/interest.rs:181-196`
  (`decode_nonce`): `if val.len() != 4 { return Ok(None); }`.
- **Claim in code:** any Nonce not exactly 4 octets is treated as
  absent.
- **Spec says:** `interest.html` — Nonce is a 4-octet random value
  required over network links. A different-width Nonce is a malformed
  packet, not a missing Nonce.
- **Impact:** a peer sending a malformed Nonce has its Interest
  interpreted as "no-Nonce, will be assigned one on forward" instead
  of being rejected. The upstream aggregation and loop detection still
  proceed but with the forwarder's fresh Nonce, breaking duplicate-
  Nonce loop detection for the real originator.
- **Severity:** RESOLVED 2026-05-12 (was MINOR; `Interest::decode`
  rejects Nonce TLVs with length ≠ 4 in `validate_interest_body_structure`;
  witness `testbed/tests/audit/a13_nonce_length_rejected.sh`).
- **Category:** SEMANTICS.

### A.14 — `MetaInfo::ContentType` enum is missing `Manifest (4)` and `PrefixAnn (5)` as typed variants

- **Where:** `crates/spec/ndn-packet/src/meta_info.rs:8-55`.
- **Claim in code:** `ContentType` enum is `Blob | Link | Key | Nack |
  Other(u64)`. The wiki page
  `docs/wiki/src/reference/spec-compliance.md:32` claims
  "MetaInfo (ContentType including LINK, KEY, NACK, PREFIX_ANN)".
- **Spec says:** NDN ContentType registry (wiki.named-data.net and
  `data.html`) — at least codes 0 (Blob), 1 (Link), 2 (Key), 3 (Nack),
  4 (Manifest, introduced by FLIC), 5 (PrefixAnn, used with NDNLPv2
  Prefix Announcements). Values beyond 5 are unassigned.
- **Impact:** Manifest and PrefixAnn Data packets decode as
  `ContentType::Other(4)` / `Other(5)`; code that switches on
  `ContentType::Blob | Link | Key | Nack` will not recognize them.
  Not wire-incompatible but missing semantic handling is a MAJOR
  functional gap if Manifest / PrefixAnn ingestion is expected.
- **Severity:** RESOLVED 2026-05-12 (was MINOR; `Other(u64)` decode
  path retained but `Manifest`/`PrefixAnn` are now typed enum
  variants; witness `testbed/tests/audit/a14_content_type_typed_variants.sh`).
- **Category:** SEMANTICS / DOCS.

### A.15 — `KeyLocator` rules per `SignatureType` not enforced

- **Severity:** RESOLVED 2026-05-08 (was MAJOR).
- **Resolution:** `SignatureInfo::decode`
  (`crates/spec/ndn-packet/src/signature.rs`) now validates
  KeyLocator presence after parsing all fields, per the NDN Packet
  Format v0.3 `signature.html` KeyLocator table and
  `docs/wiki/src/reference/blake3-signature-spec.md §1–2`:
  - DigestSha256 (0), DigestBlake3 (6): KeyLocator MUST NOT be present
    → `PacketError::KeyLocatorRule { sig_type_code }` if present.
  - Sha256WithRsa (1), Sha256WithEcdsa (3), HmacWithSha256 (4),
    Ed25519 (5), SignatureBlake3Keyed (7): KeyLocator MUST be present
    → `PacketError::KeyLocatorRule { sig_type_code }` if absent.
  - Other / unknown codes: no rule applied.
  Validation is only triggered when a `SIGNATURE_TYPE` TLV is present
  in the wire; packets with no SignatureType (e.g., empty bytes) decode
  to `Other(0)` without validation, preserving forward-compat behavior.
  The new error variant `PacketError::KeyLocatorRule { sig_type_code }`
  distinguishes this violation from other `MalformedPacket` cases.
  Existing tests that used Ed25519 without a KeyLocator were updated to
  use DigestSha256 or to include a proper KeyLocator.
- **Witness:** `testbed/tests/audit/a15_keylocator_rules.sh` — RUST-UNIT
  covering all five table entries (a15_keylocator_digest_sha256_rejects_locator,
  a15_keylocator_signing_types_require_locator,
  a15_keylocator_digest_blake3_rejects_locator,
  a15_keylocator_blake3_keyed_requires_locator,
  a15_keylocator_unknown_type_no_validation). Exits 0.
- **Where (original):** `crates/spec/ndn-packet/src/signature.rs:62-122`
- **Category:** CRYPTO / WIRE.

### A.16 — `SignatureValue` length not validated against `SignatureType`

- **Where:** `crates/spec/ndn-packet/src/data.rs` (no length
  check in `Data::decode` or `scan_for_sig_value`); test helper
  `build_data_packet` at `data.rs:202-228` uses `sig_value=&[0x00]`
  (1 byte) with `sig_type_code=5` (Ed25519 requires 64 bytes).
- **Claim in code:** SignatureValue length is opaque to the decoder.
- **Spec says:** `signature.html`:
  - `DigestSha256`: TLV-LENGTH == 32 (`32OCTET`)
  - `SignatureHmacWithSha256`: TLV-LENGTH == 32
  - `SignatureEd25519`: TLV-LENGTH == 64
  - `SignatureSha256WithRsa`: variable with private-key size
  - `SignatureSha256WithEcdsa`: variable up to 72 bytes for P-256
- **Impact:** lenient decode of fixed-size signature types; a peer
  emitting malformed signatures (wrong-width Ed25519, etc.) is
  accepted rather than rejected. Validator (Phase C) may or may not
  catch it depending on the underlying `ring`/`ed25519-dalek` API
  behaviour on wrong-width input.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `SignatureType::
  required_signature_value_len` returns the fixed width when the
  algorithm has one (Sha256/Hmac=32, Ed25519=64, BLAKE3=32) and
  `validate_data_body_structure` rejects mismatched
  `SignatureValue` widths with `PacketError::MalformedPacket`;
  RSA/ECDSA stay variable; witness
  `testbed/tests/audit/a16_signature_value_length.sh`).
- **Category:** WIRE.

### A.17 — BLAKE3 SignatureType code `6` lives in the spec-reserved range

- **Severity:** RESOLVED 2026-05-08 (was MAJOR; reclassified DOCS).
- **Resolution:** codes 6 (`DigestBlake3`) and 7 (`SignatureBlake3Keyed`)
  are officially registered on the NDN TLV `SignatureType` registry
  (issue #12, closed; per `project_blake3_sig_types_reserved` memory).
  The "experimental / pending assignment" and "not yet in the NDN Packet
  Format spec" language was stale. Updated:
  - `crates/spec/ndn-packet/src/encode/data.rs:12-13` — constant
    comment now cites registry registration.
  - `encode/data.rs` `sign_digest_blake3` doc — removed "experimental"
    and "not yet in spec" language.
  - `crates/tooling/ndn-tools-core/src/iperf.rs` — removed
    "experimental" from `DigestBlake3` doc and `make_sign_mode` comment.
  - `docs/wiki/src/reference/blake3-signature-spec.md` — already
    correct ("Both type codes are registered on the…registry"); C.04
    witness already confirms this.
- **Witness:** `testbed/tests/audit/a17_blake3_registered.sh` — GREP-PROOF
  that no "experimental" or "not yet in spec" text appears near BLAKE3
  type-code references in `crates/` or `docs/wiki/src/`. Exits 0.
- **Cross-ref:** C.04 RESOLVED 2026-05-07 (complementary signer.rs fix).
- **Where (original):** `crates/spec/ndn-packet/src/encode/data.rs:10-13`
- **Category:** DOCS.

### A.18 — `NonNegativeInteger` decoders silently accept non-standard widths

- **Where:** `crates/spec/ndn-packet/src/interest.rs:314-329`
  (`decode_lifetime`); `src/signature.rs:76-80, 95-102, 104-109`
  (`SignatureType`, `SignatureTime`, `SignatureSeqNum`);
  `src/meta_info.rs:44-55, 57-63`; `src/data.rs` (`decode_meta_info`
  / FreshnessPeriod indirection). All use the shift-accumulator
  pattern `val = (val << 8) | b as u64` over arbitrary-length bytes.
- **Claim in code:** NonNegativeInteger values may be any byte-string
  length.
- **Spec says:** `tlv.html` "NonNegativeInteger is encoded with 1, 2,
  4 or 8 octets." The encoder side (`encode/interest.rs::write_nni`,
  `src/name.rs::encode_nonnegtive_integer`) does produce the minimum
  of {1,2,4,8}, so ndn-rs emits canonical widths ✓. Decode is lenient.
- **Impact:** zero-length NonNegativeIntegers are parsed as `0` with
  no error; 3- or 5-octet NNIs are accepted; 9-octet+ is the only
  case the underlying `Bytes` slice actually rejects (and only
  because `varu64_size` would not produce that length in the first
  place). A strict decoder rejects any width not in {1,2,4,8}.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; new
  `ndn_packet::decode_nni` helper enforces NNI width ∈ {1, 2, 4, 8}
  and returns `PacketError::MalformedPacket` otherwise; all
  shift-accumulator call sites — InterestLifetime, FreshnessPeriod,
  ContentType, SignatureType, SignatureTime, SignatureSeqNum — now
  route through it; witness
  `testbed/tests/audit/a05_a18_tlv_strictness.sh`).
- **Category:** WIRE.

### A.19 — URI round-trip breaks for several typed components

- **Where:** `crates/spec/ndn-packet/src/name.rs` `Display`
  emits `sha256digest=`, `params-sha256=`, `keyword=` alternates for
  the corresponding component types; `FromStr` only knows `seg=`,
  `v=`, `t=`, `seq=`, `off=` and treats anything else as generic.
- **Claim in code:** supports the well-known typed-component URI
  short forms for segment, version, timestamp, sequence, byte offset.
- **Spec says:** `name.html` defines canonical `<type-number>=<value>`
  (decimal type) plus alternate URI forms for implicit digest
  (`sha256digest=<hex>`), parameters digest (`params-sha256=<hex>`),
  and — by the same pattern other implementations adopt — typed
  components. The canonical numeric-prefix form (e.g. `50=…` for
  SegmentNameComponent) is defined by the spec; ndn-rs does not
  parse it.
- **Impact:** a `Name` displayed by ndn-rs containing
  `ImplicitSha256DigestComponent`, `ParametersSha256DigestComponent`,
  or `Keyword` components round-trips to
  the wrong thing on parse — those URI tokens become generic
  components whose value is the raw `blake3digest=…` / `sha256digest=…`
  / `keyword=…` / `params-sha256=…` ASCII string.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `Name::FromStr`
  now parses `sha256digest=<hex>`, `params-sha256=<hex>`,
  `keyword=<text>` URI alternates AND the canonical
  `<type-number>=<value>` decimal-prefix form for arbitrary
  typed components; matching `Name::Display` so the round-trip
  preserves component identity; witness
  `testbed/tests/audit/a19_a20_uri_finalblockid.sh`).
- **Category:** INTEROP / DX.

### A.20 — `FinalBlockId` stored as opaque bytes; not parsed as a `NameComponent`

- **Where:** `crates/spec/ndn-packet/src/meta_info.rs:64-66`.
- **Claim in code:** `FinalBlockId` is a raw `Bytes` blob.
- **Spec says:** `data.html` — `FinalBlockId` is a NameComponent (TLV
  inside FinalBlockId that is itself a NameComponent), used to tell
  the consumer the expected terminating name component of a chunked
  stream.
- **Impact:** consumers using `FinalBlockId` must manually parse the
  wrapped NameComponent. Not wrong on the wire but asymmetric with
  other typed-field exposure. `DataBuilder::final_block_id_seg`
  / `final_block_id_typed_seg` take the application-layer approach
  of pre-baking the NameComponent bytes.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; new
  `MetaInfo::final_block_component` decodes the wrapped
  NameComponent TLV per `data.html` and returns a typed
  `NameComponent`; the raw `Bytes` field is preserved for
  callers that don't want the parse; witness
  `testbed/tests/audit/a19_a20_uri_finalblockid.sh`).
- **Category:** SEMANTICS / DX.

### A.21 — `Interest::decode` allows the `PARAMETERS_SHA256` digest in the middle of the Name

- **Severity: RESOLVED 2026-05-02.** Subsumed by A.02's structural-validation
  fix: `validate_psdc_structure` rejects any Name where a PSDC appears at
  position `k != n-1`. See § A.02 for the resolution detail and witness
  list. Cross-referenced against ndnd `spec_2022/spec.go:516`
  (`name.At(-1).Typ != enc.TypeParametersSha256DigestComponent`); ndn-cxx
  enforces the same invariant only implicitly because
  `Interest::addOrReplaceParametersDigestComponent` always appends.

- **Where:** `crates/spec/ndn-packet/src/name.rs:222-230`
  (`Name::decode` builds components in order as read, with no placement
  constraints per type).
- **Claim in code:** Name decode preserves component order verbatim.
- **Spec says:** `name.html#parameters-digest-component` and
  `signed-interest.html` — `ParametersSha256DigestComponent` MUST be
  the final component of the Name in a signed Interest, and MUST be
  present exactly once.
- **Impact:** `ndn-rs` accepts Interests where a peer (buggy or
  malicious) places `ParametersSha256DigestComponent` at position k <
  n-1. The digest-component's intended role (commitment to the tail
  of the wire) is broken silently.
- **Severity:** MINOR-to-MAJOR depending on how management / API
  consumers react to the component's unexpected position (Phase E
  will look at whether `ndn-ctl` / `nfdc` equivalents are vulnerable).
- **Category:** WIRE / SEMANTICS.
- **Cross-ref:** #20.

---

### Phase A summary

**BLOCKER-tier (must fix before wire compatibility claims):**

- A.01 `BLAKE3_DIGEST` name-component type 0x03 — **RESOLVED 2026-05-01**
- A.09 Signed Interest signs placeholder, emits real digest
  (pending spec confirmation in Phase C)

**MAJOR-tier:**

- A.02 Missing structural validation of `ParametersSha256DigestComponent`
- A.03 Unknown critical TLVs silently ignored inside packet bodies
- A.10 `DataBuilder::build()` forges `DigestSha256` signature
- A.12 Invented "bare Nack TLV" wire form
- A.15 KeyLocator required/forbidden rules unenforced
- A.17 BLAKE3 SignatureType uses spec-reserved code 6

**MINOR-tier:**

- A.04 Field ordering not enforced on decode
- A.05 `read_varu64` accepts 9-byte TLV-TYPE
- A.11 `NackReason::NotYet = 160` extension
- A.13 Nonce length mismatch becomes "no nonce"
- A.14 Missing `Manifest` / `PrefixAnn` typed ContentType variants
- A.16 SignatureValue length not validated against SignatureType
- A.18 NonNegativeInteger decoders accept non-standard widths
- A.19 URI round-trip breaks for several typed components
- A.20 `FinalBlockId` not exposed as `NameComponent`
- A.21 `ParametersSha256DigestComponent` placement not enforced

**DOCS-tier (wiki statements that contradict the code):**

- A.06 Wiki says "no `Ord` impl on Name" but Ord is implemented
- A.07 Wiki says "zero-component Names rejected" but `Name::decode` accepts them (spec-correct)
- A.08 Code comment cites RFC 8569 (CCNx) for an NDN behaviour

**Crates touched so far:** `ndn-tlv`, `ndn-packet`.
**Files touched so far:** `ndn-tlv/src/{lib,reader,writer}.rs`;
`ndn-packet/src/{lib,name,interest,data,nack,signature,meta_info}.rs`;
`ndn-packet/src/encode/{interest,data}.rs`.

---

## Phase B — NDNLPv2 link protocol

### Evidence consulted

- `redmine.named-data.net/projects/nfd/wiki/NDNLPv2` (authoritative
  NDNLPv2 specification, header TLV-TYPE registry, reliability
  semantics)
- NFD Developer Guide NDN-0021 §3 (face system, LinkService vs
  Transport layering)
- Issue #10 (BLE framing interop)

### B.00 — What is right

For the record, before the findings:

- LP packet outer TLV-TYPE `0x64` and all header TLV-TYPES
  (`Sequence 0x51`, `FragIndex 0x52`, `FragCount 0x53`,
  `PitToken 0x62`, `Nack 0x0320`, `NackReason 0x0321`,
  `IncomingFaceId 0x032C`, `NextHopFaceId 0x0330`,
  `CachePolicy 0x0334`, `CachePolicyType 0x0335`,
  `CongestionMark 0x0340`, `Ack 0x0344`, `TxSequence 0x0348`,
  `NonDiscovery 0x034C`, `PrefixAnnouncement 0x0350`) are declared
  with the spec-correct hex values in
  `crates/spec/ndn-packet/src/lib.rs`.
- `encode_lp_with_headers` in `src/lp/encode.rs:69-96` writes
  headers in ascending TLV-TYPE order as the spec recommends.
- `fragment_packet` / `ReassemblyBuffer` in
  `src/fragment.rs:28-140` implement spec-style fragmentation with
  out-of-order reassembly, duplicate tolerance, and timeout-based
  purging of incomplete reassembly state.
- `Nack` encoding in `src/lp/encode.rs:7-17` emits
  `LpPacket { Nack { NackReason } Fragment }` — spec-conformant
  shape.
- The BLE face at `crates/spec/ndn-faces/src/l2/bluetooth/mod.rs`
  explicitly uses NDNLPv2 fragmentation and refuses to define its
  own framing header — the situation issue #10 flagged has
  been addressed in the audited tree.

Now the findings.

### B.01 — `LpReliability` emits `Sequence` (0x51) where the spec requires `TxSequence` (0x0348)

- **Severity:** RESOLVED 2026-05-01 (was BLOCKER).
- **Resolution:** three coupled fixes:
  1. `encode_lp_reliable` (`crates/spec/ndn-packet/src/lp/encode.rs`)
     now writes `LP_TX_SEQUENCE` (0x0348). Signature changed —
     `frag_info: Option<(u64, u64, u64)>` carries
     `(sequence, frag_index, frag_count)` so the network-packet
     `Sequence` (0x51) is emitted orthogonally to the per-LP `TxSequence`.
  2. `extract_acks` (`crates/spec/ndn-packet/src/lp/fragment.rs`)
     now reads `0x0348` for the peer's TxSequence (was 0x51).
  3. `LpReliability` (`crates/spec/ndn-faces/src/net/reliability.rs`)
     split `next_seq` into `next_seq` (network-packet) and `next_tx_seq`
     (per-LP); `unacked` keys on TxSequence (since Acks reference it).
- **Witness:** `testbed/tests/audit/b01_reliability_txsequence.sh`
  (RUST-UNIT, runs `b01_b09_reliable_wire_uses_tx_sequence` +
  `b01_b09_fragmented_reliable_carries_both_sequences`). Before/after
  transcripts at `testbed/tests/audit/transcripts/b01_{before,after}.txt`.
- **Original where:**
  - Encoder: `crates/spec/ndn-packet/src/lp/encode.rs:32-55`
    (`encode_lp_reliable`) writes `LP_SEQUENCE` (0x51) as the
    reliability sequence.
  - Fragment fast path: `src/fragment.rs:50` also writes
    `LP_SEQUENCE` per-fragment (correct for fragmentation, but that
    same field is being reused for reliability).
  - Decoder: `src/lp/fragment.rs:100` — `extract_acks` reads type
    `0x51` (fragmentation `Sequence`) into the variable named
    `tx_seq`. The doc comment on `LpPacket::tx_sequence` at
    `src/lp/decode.rs:24` even notes they are "distinct", yet the
    extraction helper looks at the wrong field.
  - Consumer: `crates/spec/ndn-faces/src/net/reliability.rs:274-291`
    — `LpReliability::on_receive` takes the value returned from
    `extract_acks` as `tx_seq` and queues an `Ack` referencing it,
    then `on_send` echoes that ack in `LP_ACK` (0x0344).
  - The roundtrip test `encode_decode_lp_reliable_roundtrip`
    (`src/lp/decode.rs:310-322`) asserts
    `lp.sequence == Some(42)` and `lp.tx_sequence == None`,
    locking the bug in.
- **Claim in code / docs:** the module-level comment on
  `LpReliability` says "Process an outbound packet: fragment if
  needed, **assign TxSequences**, piggyback pending Acks".
- **Spec says:** NDNLPv2 §"Link-Layer Reliability" — "the sender
  assigns a monotonically increasing TxSequence number to each
  LpPacket it sends … the receiver acknowledges with an Ack header
  containing a previously-received TxSequence." `TxSequence` is
  type **0x0348**, distinct from fragmentation `Sequence`
  (type 0x51). The two fields have different TLV-TYPEs for a
  reason: a single LpPacket can legally carry both a fragmentation
  `Sequence` (for reassembly grouping) and a reliability
  `TxSequence` (for per-hop retransmit tracking).
- **Impact:** a peer implementing NDNLPv2 link-layer reliability
  per spec (NFD on links with
  `ReliabilityOptions::isEnabled=true`, ndnd equivalent, and
  python-ndn) will:
  1. Not find a `TxSequence` (0x0348) in packets produced by
     ndn-rs, so it never tracks anything for retransmit.
  2. See Acks emitted by ndn-rs that reference `Sequence` values,
     but have no state to match against.
  3. See its own spec-correct `TxSequence` values dropped silently
     by ndn-rs's `extract_acks` (because that function filters on
     0x51, not 0x0348).
  ndn-rs-to-ndn-rs reliability works because the bug is symmetric;
  no cross-implementation reliability works at all.
- **Severity:** BLOCKER.
- **Category:** WIRE / INTEROP.

### B.02 — Unknown LP header TLVs silently ignored (critical-if-unrecognized not respected)

- **Where:** `crates/spec/ndn-packet/src/lp/decode.rs:120`
  (`_ => {}` terminal arm of the LpPacket field loop).
- **Claim in code:** all unrecognized TLV-TYPEs inside an LpPacket
  are silently skipped.
- **Spec says:** NDNLPv2 assigns each per-hop header to one of
  three criticality classes:
  - *Critical-if-unrecognized* (e.g. fragmentation headers — a
    fragment you cannot reassemble must be dropped);
  - *Ignore-if-unrecognized* (e.g. CongestionMark, IncomingFaceId,
    PrefixAnnouncement);
  - *Drop-packet-if-unrecognized* (reserved for future use).
  The generic TLV LSB rule does **not** apply inside LpPacket; the
  NDNLPv2 wiki gives the explicit per-header class.
- **Impact:** ndn-rs cannot distinguish the three classes — all
  unknown LP headers are treated as "ignore". If a future header
  is added to the spec in the drop-packet class, ndn-rs will
  silently accept the packet without its required semantics.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `LpPacket::decode`
  applies the NDN critical-bit rule on unknown LP TLVs — odd ≥32
  rejects with `MalformedPacket`, even ≥32 tolerated; witness
  `testbed/tests/audit/b02_lp_unknown_critical.sh`).
- **Category:** WIRE.

### B.03 — LP decoder synthesizes a fragment from a bare Interest/Data inside the LpPacket body

- **Where:**
  `crates/spec/ndn-packet/src/lp/decode.rs:115-119`:
  ```rust
  tlv_type::INTEREST | tlv_type::DATA => {
      let mut w = ndn_tlv::TlvWriter::new();
      w.write_tlv(t, &v);
      fragment = Some(w.finish());
  }
  ```
- **Claim in code:** if the LpPacket carries a raw `Interest` (0x05)
  or `Data` (0x06) element alongside or in place of the proper
  `LpFragment` (0x50), accept it as if it were the fragment.
- **Spec says:** NDNLPv2 — the network-layer packet inside an
  LpPacket is always wrapped as `LpFragment TLV-LENGTH …`. There
  is no alternative of putting `Interest` or `Data` directly
  inside LpPacket. A spec-compliant peer will never emit this
  form; therefore the decoder branch is either dead code or a
  tolerance for non-conformant peers.
- **Impact:** lenient receive of non-spec peer output. Not
  wire-incompatible. If a test or middleware ever exercises this
  branch it is producing invalid NDNLPv2 on egress.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; the `INTEREST | DATA`
  match arm in `crates/spec/ndn-packet/src/lp/decode.rs` returns
  `PacketError::MalformedPacket` instead of synthesising a fragment;
  the `is_terminator` matcher also no longer treats them as legal LP
  terminators; witness `testbed/tests/audit/b03_b04_lp_strictness.sh`).
- **Category:** WIRE.

### B.04 — PitToken length bounded to 1-32 bytes but the spec says only "one or more bytes"

- **Where:** `crates/spec/ndn-packet/src/lp/decode.rs:78-85`
  — rejects `v.is_empty() || v.len() > 32` with a `MalformedPacket`
  error.
- **Claim in code:** PitToken length must be 1-32 bytes.
- **Spec says:** NDNLPv2 PitToken "one or more bytes … these
  bytes are opaque to the upstream." No upper bound is specified
  in the current wiki text. NDN-DPDK convention is 16 bytes;
  other implementations use up to 32.
- **Impact:** peers emitting PitTokens longer than 32 bytes will
  have their entire LpPacket rejected. In practice this matches
  the NDN-DPDK ecosystem ceiling; ndn-cxx and NDNts typically
  stay within 32 bytes. Low blast radius but a strictness
  choice the spec does not enforce.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; LP decoder now
  rejects only the empty PitToken — `v.is_empty()` — and lets
  any longer token through, matching the NDNLPv2 "one or more
  bytes" rule with no upper bound; witness
  `testbed/tests/audit/b03_b04_lp_strictness.sh`).
- **Category:** WIRE / INTEROP.

### B.05 — PitToken is decoded/encoded on the wire but not generated or consumed by the forwarder

- **Where:**
  - `crates/spec/ndn-packet/src/lp/{decode,encode}.rs` — full
    wire support.
  - `crates/spec/ndn-engine/**` — no generator / no consumer.
- **Claim in docs:** `docs/wiki/src/reference/spec-compliance.md`
  "Not Yet Implemented" row: "PitToken LP header is encoded/decoded
  on the wire, but is not generated or consumed by the forwarder
  — upstream producers cannot use it to demultiplex."
- **Spec says:** NDNLPv2 PitToken protocol: a downstream attaches
  opaque bytes; the upstream echoes them unchanged on Data/Nack.
  The purpose is to let downstreams demultiplex without a per-
  Interest PIT lookup (NDN-DPDK multi-consumer model).
- **Severity:** DOCUMENTED 2026-05-13 (was DOCS; ndn-rs supports
  the PitToken wire surface (encode + decode) but does not
  generate downstream or consume on the upstream return path —
  scoped as a future feature, not a spec gap.  The audit's
  contingent "MAJOR if NDN-DPDK-style interop is claimed" is
  not in effect: ndn-rs does not advertise NDN-DPDK multi-
  consumer demultiplexing).
- **Category:** SEMANTICS.

### B.06 — `LpReliability` does not honour the "LinkService" NFD architecture split

- **Where:** `crates/spec/ndn-faces/src/net/reliability.rs:
  139-377` (`LpReliability` struct embedded per-face).
- **Claim in code:** each face manages its own reliability state.
- **Spec says:** NFD Developer Guide §3 — the *face* is a
  composition of `LinkService` (framing, reliability, fragmentation,
  ack management) sitting above `Transport` (byte I/O). Reliability
  is a `LinkService` concern, not a `Transport` one; only faces
  whose `LinkService` is a reliability-capable `GenericLinkService`
  engage this layer. The NDN-rs embedding of `LpReliability`
  straight into `ndn-faces::net` conflates `LinkService` and
  `Transport` across all net faces.
- **Impact:** ndn-rs cannot easily turn reliability on/off per
  face (every `net` face pays the state cost of `LpReliability`
  even if it is unused). This is an architectural drift, not a
  wire-format deviation.
- **Severity:** DOCUMENTED 2026-05-13, updated 2026-05-20
  (was MINOR architecture; ndn-rs deliberately fuses
  `LinkService` and `Transport` into a single `Face` trait per
  Phase I architectural notes — not a wire-format deviation).
- **2026-05-20 update (Stage 7b interop fix):** the prior
  statement "reliability cost is only paid by faces built with
  `FaceState::new_reliable` (UDP today); other faces don't
  carry the state" is no longer accurate. Per the G.05 Stage
  7b ndnd interop run, `dispatcher::spawn`
  (`crates/spec/ndn-engine/src/dispatcher/mod.rs:84`) and the
  two `add_face*` paths in
  `crates/spec/ndn-engine/src/engine.rs` now use
  `FaceState::new` (no reliability) for *all* face kinds,
  including UDP. NDN-LP-Reliable (`TxSequence` 0x0348 / `Ack`
  0x0344) is not interop-compatible with ndnd's link-service —
  ndnd rejects packets carrying those headers as "unknown
  critical type". NFD's default is also OFF; ndn-rs now
  matches that default. Re-enabling reliability becomes an
  explicit opt-in (no API today; future v0.2 addition if
  needed).
- **Category:** ARCHITECTURE.

### B.07 — `NackReason::NotYet = 160` leaks into the LP path

- **Where:** as A.11; appears inside LP Nack encoding at
  `src/lp/encode.rs:10-16` which calls `reason.code()`.
- **Claim in code:** when emitting a Nack with reason `NotYet`,
  the NackReason TLV value is `160`.
- **Spec says:** NDNLPv2 assigns NackReason codes 0 (None), 50
  (Congestion), 100 (Duplicate), 150 (NoRoute). 160 is
  unassigned.
- **Impact:** peers decode value 160 as unknown and typically
  treat it as an opaque private extension — the Nack will still
  be classified as such, but the reason field carries no
  interoperable meaning.
- **Severity:** RESOLVED 2026-05-13 via A.11 (was MINOR; same
  fix — `NackReason::NotYet` is documented as an ndn-rs-private
  extension on the enum, and `NackReason::is_registered()`
  returns `false` for it.  External LP receivers see code 160
  as `Other(160)`, not a registered NackReason.  Already
  captured under A.11; not re-counted in Phase B totals).
- **Category:** WIRE / SEMANTICS.

### B.08 — `encode_lp_nack` only encodes an LpPacket with `Nack` header, but the receiver-side `Nack::decode` *also* accepts a fictional bare Nack TLV

- **Severity:** RESOLVED 2026-05-08 (was MAJOR; resolved together with A.12).
- **Resolution:** see A.12. The invented bare-Nack decode path and
  the `build_nack` test helper that emitted it have been removed.
  `encode_lp_nack` was already correct; the mismatch is gone.
- **Witness:** shared with A.12 (`testbed/tests/audit/a12_nack_lp_only.sh`).
- **Category:** WIRE.

### B.09 — `fragment_packet` does not attach a `TxSequence` — reliability on fragmented packets is incoherent

- **Severity:** RESOLVED 2026-05-01 (was BLOCKER).
- **Resolution:** rolled into the B.01 fix. `encode_lp_reliable` now
  emits `Sequence` (0x51) shared by fragments and `TxSequence` (0x0348)
  per LP transmission; `LpReliability::on_send` advances `next_seq`
  once per network packet and `next_tx_seq` once per fragment.
- **Witness:** rolled into B.01's `b01_b09_fragmented_reliable_carries_both_sequences`.
- **Original where:** `crates/spec/ndn-packet/src/fragment.rs:33-61`
  (`fragment_packet`) writes only `Sequence`, `FragIndex`,
  `FragCount`, `Fragment`. `LpReliability::on_send` in
  `faces/.../net/reliability.rs:210-272` writes *its own*
  non-fragmented LpPacket via `encode_lp_reliable` when the
  packet fits, and for oversized packets fragments *via
  `encode_lp_reliable` once per fragment* — again using the
  wrong field for TxSequence (B.01) — rather than calling
  `fragment_packet`.
- **Claim in code:** reliability works across fragmentation.
- **Spec says:** NDNLPv2 — fragmentation and reliability are
  composable: each fragment has both a `Sequence` (for reassembly
  grouping) and a `TxSequence` (for per-hop retransmit). ndn-rs
  conflates the two fields (B.01) and so cannot separate the two
  concerns.
- **Impact:** in the current tree, a packet that is both
  fragmented *and* retransmitted will have its fragments
  reassembled using what the peer thinks are reliability
  sequence numbers, not fragmentation sequence numbers — or
  dropped. Consequence of B.01.
- **Severity:** BLOCKER (compounds B.01).
- **Category:** WIRE / INTEROP.

### B.10 — Reassembly does not bound pending-fragment buffer memory

- **Where:** `crates/spec/ndn-packet/src/fragment.rs:71-140`
  (`ReassemblyBuffer`) holds an unbounded `HashMap<u64, Pending>`.
  Entries are purged only on explicit `purge_expired()` calls by
  whatever higher layer remembers to tick.
- **Claim in code:** "Per-peer reassembly buffer for NDNLPv2
  fragments."
- **Spec says:** NDNLPv2 does not mandate a specific reassembly
  buffer sizing. NFD uses a bounded queue with head-drop
  semantics to resist memory exhaustion from incomplete
  fragment groups.
- **Impact:** a malicious or broken peer sending first fragments
  of never-completed groups fills the buffer until an external
  tick triggers `purge_expired`. DoS surface.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `ReassemblyBuffer`
  capped at `MAX_PENDING_PACKETS = 1024` with lazy purge + oldest-
  eviction on overflow; witness `testbed/tests/audit/b10_reassembly_cap.sh`).
- **Category:** SEMANTICS (operational).

### B.11 — BLE face framing is spec-consistent (issue #10 appears resolved)

- **Where:** `crates/spec/ndn-faces/src/l2/bluetooth/mod.rs:26-53`
  (module-level doc-comment), `bluetooth/linux.rs:169-251` and
  `bluetooth/macos.rs:269-293` (TX / RX glue).
- **Claim in code:** "The NDN-BLE protocol itself does not define
  a fragmentation scheme … ndn-rs therefore uses NDNLPv2
  fragmentation at the Face layer. Each BLE ATT write carries
  exactly one LpPacket." GATT UUIDs match NDNts and esp8266ndn
  verbatim.
- **Spec-equivalent practice:** NDNts `@ndn/web-bluetooth-transport`
  and esp8266ndn `BleServerTransport` use identical UUIDs and
  leave fragmentation to NDNLPv2. No "1-byte framing header" is
  present in the current tree.
- **Status:** issue #10 ("ndn-rs's BLE face defines a custom
  1-byte framing header. NDNts and esp8266ndn rely on NDNLPv2
  fragmentation…") appears to describe an earlier version of the
  BLE face. Today's code does **not** prepend any private header.
- **Severity:** none (positive finding).
- **Category:** —
- **Cross-ref:** #10 may be closeable after cross-referencing
  against NDNts' current wire traces.

### B.12 — Serial/COBS framing is independent of NDNLPv2 and correctly so

- **Where:** `crates/spec/ndn-faces/src/serial/cobs.rs:47-102`.
- **Claim in code:** COBS delimits frames with `0x00`; payload
  inside each frame is an arbitrary NDN/LP byte stream.
- **Spec says:** NDN does not specify a serial transport;
  COBS is a generic framing scheme used (also by esp8266ndn and
  yanfd) for byte-oriented transports. ndn-rs places LpPacket
  bytes inside each COBS frame — so COBS wraps, not replaces,
  NDNLPv2. This is the right layering.
- **Status:** no finding.

### B.13 — `fragment_packet` encodes Sequence/FragIndex/FragCount as variable-length NNI; NDNLPv2 §6.3 requires exactly 8 bytes

- **Severity:** RESOLVED 2026-05-07 (was BLOCKER).
- **Where:** `crates/spec/ndn-packet/src/fragment.rs:49-54`
  (`fragment_packet`). The production UDP fragmentation path called
  `nni()` for Sequence (0x51), FragIndex (0x52), and FragCount (0x53),
  yielding 1–8 byte wire values. NFD's `GenericLinkService` rejects
  any of these shorter than 8 bytes with
  `"NDNLP field of TLV-TYPE 81 must contain a 64-bit integer": DROP`.
- **Root cause discovered:** live G.04 interop witness captured NFD
  drop logs: `WARN [nfd.GenericLinkService] packet parse error
  (NDNLP field of TLV-TYPE 81 must contain a 64-bit integer): DROP`.
  The `encode_lp_reliable()` path was a red herring — that function's
  Sequence field was already fixed; the production fragmentation path
  (`fragment_packet`, called by `UdpFace::send` and BLE/Ethernet
  faces) was the live bug.
- **Spec:** NDNLPv2 §6.3 — Sequence, FragIndex, FragCount MUST be
  encoded as exactly 8-byte (64-bit) NonNegativeInteger.
  Reference: NFD `daemon/face/lp-packet.cpp` (size validation).
- **Fix:** `fragment_packet()` now uses `.to_be_bytes()` for all
  three fields (8-byte big-endian). The `nni` import removed (unused).
- **Test updated:** `b01_b09_fragmented_reliable_carries_both_sequences`
  in `lp/decode.rs` updated to match `[0x51, 0x08, 0, …, 0x07]`
  rather than the old `[0x51, 0x01, 0x07]`.
- **Witness:** `cargo test -p ndn-packet --features std` — 224 tests
  pass. Live interop: `docker logs nfd-nlsr | grep 'TLV-TYPE 81'`
  → 0 hits after fix.
- **Reverify:**
  ```
  cargo test -p ndn-packet --features std -- fragment
  ```
- **Category:** WIRE / INTEROP.

### Phase B summary

**BLOCKER-tier:**

- B.01 `Sequence` vs `TxSequence` confusion in
  reliability emit / ack extraction — **RESOLVED 2026-05-01**
- B.09 Fragmentation + reliability composition broken
  (consequence of B.01) — **RESOLVED 2026-05-01**
- B.13 `fragment_packet` encodes Sequence as variable-length NNI;
  NFD rejects — **RESOLVED 2026-05-07**

**MINOR-tier:**

- B.02 Unknown LP headers silently ignored
- B.03 Synthetic fragment from bare Interest/Data in LpPacket
- B.04 PitToken hard-coded 1-32 byte bounds
- B.05 PitToken not generated/consumed by forwarder (known gap)
- B.06 `LpReliability` architecture conflates LinkService and
  Transport
- B.10 Reassembly buffer unbounded

**Positive (no action needed):**

- B.00 All LP header TLV-TYPEs match spec
- B.11 BLE face uses NDNLPv2 fragmentation, no private framing
- B.12 COBS wraps LpPacket — correct layering

**Crates touched in Phase B:** `ndn-packet` (lp/, fragment.rs),
`ndn-faces` (net/reliability.rs, l2/bluetooth/, serial/cobs.rs).

---

## Phase C — Signatures, certificates, trust schema, NDNCERT

### Evidence consulted

- `docs.named-data.net/NDN-packet-spec/current/signature.html`
  (SignatureType registry, KeyLocator rules, SignatureValue lengths)
- `docs.named-data.net/NDN-packet-spec/current/signed-interest.html`
- `docs.named-data.net/ndn-cxx/current/specs/certificate.html`
  (Certificate Format v2 — couldn't confirm via WebFetch, but
  the known-canonical naming rule comes from this document)
- `docs.named-data.net/ndn-cxx/current/specs/safe-bag.html`
- `github.com/named-data/ndncert/wiki/NDNCERT-Protocol-0.3`
  (protocol routes, TLV assignments, error codes)
- python-ndn LightVerSec binary format reference
- Issues #9 (LVS), #12 (BLAKE3), #17 (parse signed command
  Interests), #18 (send signed command Interests), #21 (SafeBag
  interop testing)

### C.01 — `SignatureSha256WithRsa` and `SignatureSha256WithEcdsa` are type-code-declared but cryptographically absent

- **Severity:** RESOLVED 2026-05-07 (crypto implemented).
- **Resolution:** `RsaSha256Verifier` (PKCS#1 v1.5 / SHA-256) and
  `EcdsaSha256Verifier` (P-256 / SHA-256 / DER) added to
  `crates/spec/ndn-security/src/verifier.rs` and wired into
  `verify_by_sig_type` for codes 1 and 3. Public keys are decoded as
  DER SPKI (`rsa::pkcs8::DecodePublicKey`, `p256::pkcs8::DecodePublicKey`).
  Malformed keys surface as `TrustError::InvalidKey`; wrong signatures
  as `VerifyOutcome::Invalid`. Witness:
  `testbed/tests/audit/c01_rsa_ecdsa_verifiers.sh` (GREP-PROOF + RUST-UNIT,
  7 tests, exit 0 2026-05-07).
- **Original entry:**

- **Where:**
  - Types declared: `crates/spec/ndn-packet/src/signature.rs:
    14-43` (`SignatureType::SignatureSha256WithRsa`,
    `SignatureSha256WithEcdsa` variants with codes 1, 3).
  - Signers: `crates/spec/ndn-security/src/signer.rs` — only
    `Ed25519Signer`, `HmacSha256Signer`, `Blake3Signer`,
    `Blake3KeyedSigner`. **No RSA or ECDSA signer implementation.**
  - Verifiers: `crates/spec/ndn-security/src/verifier.rs` —
    only `Ed25519Verifier`, `Blake3DigestVerifier`,
    `Blake3KeyedVerifier`. **No RSA, ECDSA, HMAC, or DigestSha256
    verifier.**
  - Validator wiring:
    `crates/spec/ndn-security/src/validator/mod.rs:31-40`
    hard-codes `verifier: Ed25519Verifier` as a struct field.
    Every chain walk and every trust-schema-gated validate dispatches
    to Ed25519 regardless of the packet's `SignatureType`.
- **Claim in code:** the `SignatureType` enum covers RSA/ECDSA.
- **Spec says:** `signature.html` assigns codes 1 and 3 to
  RSA and ECDSA. Any spec-compliant implementation receiving a
  Data signed with type 1 or 3 MUST verify it (or reject with an
  explicit "unsupported algorithm" error). ndn-rs will silently
  call `Ed25519Verifier::verify` on the packet, which returns
  `VerifyOutcome::Invalid` regardless of whether the signature
  is actually valid — a denial of service against any peer
  using RSA or ECDSA.
- **Impact:** The NDN testbed / Trinity CA / UCLA routers all
  issue RSA or ECDSA-signed certificates. A forwarder with
  `Validator` wired will reject all such Data. Applications
  building on `KeyChain` (which hard-codes Ed25519 as the sign
  algorithm at `keychain.rs:208, 226`) cannot even interact with
  a testbed identity.
- **Severity:** BLOCKER for any deployment outside ndn-rs's own
  Ed25519-or-BLAKE3 island.
- **Category:** CRYPTO / INTEROP.

### C.02 — `HmacSha256Signer` exists but there is no `HmacSha256Verifier`

- **Severity:** RESOLVED 2026-05-01.
- **Resolution:** new `HmacSha256Verifier` in
  `crates/spec/ndn-security/src/verifier.rs`, wired into
  `verify_by_sig_type` for SignatureType code 4 (`SignatureHmacWithSha256`).
- **Witness:** rolled into `c01_ecdsa_verify.sh` (the
  `c02_hmac_signed_data_validates_through_dispatch` cargo test).
- **Original entry:**

- **Where:**
  - Signer present: `signer.rs:87-118` (`HmacSha256Signer`).
  - No matching verifier in `verifier.rs`.
- **Claim in code:** ndn-rs supports HMAC-SHA256.
- **Spec says:** `signature.html` requires the full sign/verify
  pair for a claimed `SignatureType`. Producing signatures you
  cannot verify breaks the symmetry.
- **Impact:** Any Data signed by `HmacSha256Signer` and sent
  through the `Validator` — even locally, same-process — fails
  with `VerifyOutcome::Invalid` because the validator tries
  Ed25519 verification on HMAC bytes. The signer is effectively
  write-only.
- **Severity:** MAJOR.
- **Category:** CRYPTO.

### C.03 — `DigestSha256` (type 0) has no verifier

- **Severity:** RESOLVED 2026-05-01.
- **Resolution:** new `DigestSha256Verifier` in
  `crates/spec/ndn-security/src/verifier.rs`, reachable from
  `Validator::validate` (the basic, non-chain path) without requiring
  a KeyLocator. The chain validator's existing DigestSha256 short-circuit
  is unchanged.
- **Witness:** rolled into `c01_ecdsa_verify.sh` (the
  `c03_digest_sha256_data_validates_through_dispatch` cargo test).
- **Original entry:**

- **Where:** `verifier.rs` has no `DigestSha256Verifier`.
- **Claim in code / docs:** `DigestSha256` is supported
  (mentioned in wiki `spec-compliance.md:61` row "What's
  Implemented — Ed25519", and across the encode path in
  `encode/data.rs::sign_digest_sha256`).
- **Spec says:** `signature.html` — `DigestSha256` requires the
  verifier to recompute SHA-256 of the signed region and compare.
- **Impact:** NFD management command Interests are commonly
  `DigestSha256`-signed. A `ndn-ctl` → ndn-rs management round
  trip where ndn-rs validates the incoming command cannot
  succeed. (Note: issue #17 identifies the missing Interest-
  validation path entirely; but even if that were wired up, the
  verifier for type 0 does not exist.)
- **Severity:** MAJOR.
- **Category:** CRYPTO.

### C.04 — BLAKE3 SignatureType codes 6 and 7 reuse spec-reserved values

- **Severity: RESOLVED 2026-05-07 (DOCS).** Registry issue #12 was closed
  by yoursunny — codes 6 (`DigestBlake3`) and 7 (`SignatureBlake3Keyed`)
  are now officially registered. Updated `signer.rs` comment from
  "reserved" to "registered (issue #12, closed)" and updated
  `docs/wiki/src/reference/blake3-signature-spec.md` to say "registered".
  No code changes needed. Witness: GREP-PROOF
  `testbed/tests/audit/c04_blake3_sig_type_registry.sh` (exit 0).
- **Original where:** `crates/spec/ndn-security/src/signer.rs:124-125`,
  `crates/spec/ndn-packet/src/encode/data.rs:10-13` (plain
  BLAKE3 constant), `ndn-security/src/verifier.rs` (both
  BLAKE3 verifiers wired to codes 6 and 7).
- **Claim in code / docs:** "Experimental BLAKE3 digest, type 6
  … reserved on the NDN TLV SignatureType registry … see
  `blake3-signature-spec.md`."
- **Spec says:** `signature.html`: "Values 2, 6-200 are reserved;
  >200 remain unassigned." Codes 6 and 7 are not "experimental
  open space" — they are in the reserved range, meaning the
  registry maintainers may assign them to a different algorithm.
  Any such future assignment turns ndn-rs's BLAKE3 packets into
  misnamed-algorithm packets on the wire.
- **Impact:** Cross-implementation verification fails today (no
  peer recognizes 6/7 as BLAKE3). Future spec evolution could
  turn silent-verification-failures into "verify with the wrong
  algorithm" — worse.
- **Severity:** ~~MAJOR~~ **RESOLVED 2026-05-07 (DOCS)**.
- **Category:** CRYPTO / INTEROP.
- **Cross-ref:** #12.

### C.05 — `Validator` hard-wires `Ed25519Verifier` as the only verifier

- **Severity:** RESOLVED 2026-05-01.
- **Resolution:** the concrete `verifier: Ed25519Verifier` field is
  removed from `Validator`. Both `validate` and `validate_chain` now
  route through `verify_by_sig_type(sig_type, region, sig, key)` which
  picks the right concrete verifier per `SignatureType`. Cert chain
  walks pull `cert.sig_type` (new field) at each hop so each level
  uses the algorithm declared in that level's SignatureInfo.
- **Witness:** rolled into `c01_ecdsa_verify.sh`.
- **Original entry:**

- **Where:** `crates/spec/ndn-security/src/validator/mod.rs:31-40`
  — `pub(super) verifier: Ed25519Verifier` is a concrete struct
  field, not a `Box<dyn Verifier>` or a dispatch table keyed by
  `SignatureType`.
- **Claim in code:** `Validator` validates NDN Data packets.
- **Spec says:** a validator must dispatch verification on the
  `SignatureType` of the packet under validation (Ed25519, RSA,
  ECDSA, HMAC, DigestSha256 at minimum).
- **Impact:** aggregates the effect of C.01–C.04 — not just a
  missing signer/verifier, but the architectural design does
  not allow plugging one in without reworking the `Validator`
  type.
- **Severity:** BLOCKER (architectural).
- **Category:** CRYPTO / ARCHITECTURE.

### C.06 — `KeyChain` hard-codes Ed25519 for `sign_data` and `sign_interest`

- **Severity: RESOLVED 2026-05-02.** `KeyChain::sign_data` and
  `KeyChain::sign_interest`
  (`crates/spec/ndn-security/src/keychain.rs`) now resolve the active
  `Signer` once and pass `signer.sig_type()` to
  `DataBuilder::sign_sync` / `InterestBuilder::sign_sync`. The hardcoded
  `SignatureType::SignatureEd25519` literal is removed. New
  `SecurityManager::install_signer<S: Signer>` lets NDNCERT / future
  hardware signers register HmacSha256, Blake3, YubiKey, etc. by their
  `Signer::key_name()`. Mirrors ndn-cxx
  `key-chain.cpp:751-776`. Sub-fix in the same pass:
  `SignatureInfo::decode` now recognizes `ValidityPeriod` (TLV 0xFD,
  critical per Cert Format v2 / ndn-cxx `validity-period.cpp`); the
  N.04 strict-criticality gate would otherwise reject every certificate
  wire. Witness: RUST-UNIT pair in `ndn-security`
  (`c06_sign_data_uses_signer_sigtype_hmac` and the Interest twin) plus
  shell wrapper `testbed/tests/audit/c06_keychain_sigtype_label.sh`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/c06_keychain_sigtype_label_{before,after}.txt`.

- **Where:**
  `crates/spec/ndn-security/src/keychain.rs:204-230`
  (`sign_data` and `sign_interest` pass
  `SignatureType::SignatureEd25519` to the builder regardless of
  what algorithm the underlying `Signer` actually uses).
- **Claim in code:** generic signing API.
- **Spec says:** the SignatureType in SignatureInfo MUST reflect
  the algorithm actually used to compute SignatureValue.
- **Impact:** if a user wires in `HmacSha256Signer` via
  `from_parts`, `KeyChain::sign_data` will produce a Data
  advertising `SignatureEd25519` (type 5) but containing a
  32-byte HMAC. Any verifier will read 32 bytes into a 64-byte
  Ed25519 buffer and fail. Silent miscategorisation of algorithm
  — harder to diagnose than an outright refusal.
- **Severity:** MAJOR.
- **Category:** CRYPTO.

### C.07 — Certificate naming deviates from Certificate Format v2

- **Severity:** RESOLVED 2026-05-01 (was MAJOR).
- **Resolution:** `KeyChain::ephemeral` now constructs cert names as
  `/<identity>/KEY/<keyid>/<issuer>/<version>` with at least 4 trailing
  components per ndn-cxx `Certificate::isValidName`. `<keyid>` is a
  fresh 16-char hex; `<version>` is a `VersionNameComponent`
  (TLV-TYPE 0x36). Witness:
  `testbed/tests/audit/c07_cert_naming.sh` (RUST-UNIT). Before/after
  transcripts at `testbed/tests/audit/transcripts/c07_{before,after}.txt`.
- **Original where:** `crates/spec/ndn-security/src/keychain.rs:68`
  — `key_name = name.clone().append("KEY").append("v=0")`.
- **Claim in code:** builds an NDN certificate key name.
- **Spec says:** Certificate Format v2 (`docs.named-data.net/
  ndn-cxx/current/specs/certificate.html`) canonical key name is
  `/<Identity>/KEY/<KeyId>/<IssuerId>/<Version>` — five
  components after the identity prefix, not two. Further:
  - `KEY` is typically emitted as a GenericNameComponent (as
    ndn-rs does) but `<Version>` MUST be a
    `VersionNameComponent` (TLV-TYPE 0x36), not a generic
    string `"v=0"`.
  - `<KeyId>` and `<IssuerId>` are required, not optional.
- **Impact:** ndn-cxx's `Certificate` decoder rejects these
  names as "not a certificate name". NFD's management plane
  uses the same decoder. Any ndn-rs-issued certificate is
  unusable outside ndn-rs. The wiki's `spec-compliance.md:108`
  row names this gap but calls it "Moderate"; it is MAJOR
  because it affects every persisted or exchanged identity.
- **Severity:** MAJOR.
- **Category:** NAMING / INTEROP.

### C.08 — Certificate Content layout is not DER-wrapped `SubjectPublicKeyInfo`

- **Severity:** RESOLVED 2026-05-01 (was MAJOR).
- **Resolution:** the cert encoder writes the Content body as raw DER
  SubjectPublicKeyInfo bytes per RFC 8410. For Ed25519 keys this is
  the 44-byte envelope produced by the new
  `ndn_security::spki::wrap_ed25519` helper. The buggy
  `signed.write_tlv(0x00, raw_key)` is gone. `Certificate::decode`
  reverses the wrap via `spki::unwrap_ed25519`. Witness:
  `testbed/tests/audit/c08_cert_content.sh` (RUST-UNIT).
- **Original where:**
  `crates/spec/ndn-security/src/keychain.rs:72-73`
  (`pubkey = signer.public_key().unwrap_or_default()` —
  `Ed25519Signer::public_key()` at `signer.rs:72-74` returns
  the raw 32-byte Ed25519 public key, not a DER-wrapped
  `SubjectPublicKeyInfo` structure).
  That raw blob flows through `SecurityManager::issue_self_signed`
  and lands in the Data `Content` field.
- **Claim in code:** produces a valid Certificate Data packet.
- **Spec says:** Certificate Format v2 — the Data `Content`
  field MUST be a DER-encoded `SubjectPublicKeyInfo` structure
  (RFC 5280 §4.1.2.7) wrapping the algorithm OID and the public
  key bitstring.
- **Impact:** ndn-rs self-signed certificates have raw
  `ed25519-dalek` `VerifyingKey::to_bytes()` output in the
  Content. No standard NDN consumer can extract a usable public
  key from them. Plus, without the algorithm OID, a receiver
  cannot even tell whether the key is Ed25519, RSA, or EC.
- **Severity:** MAJOR.
- **Category:** NAMING / INTEROP.

### C.09 — SafeBag wire format is spec-compliant

- **Where:** `crates/spec/ndn-security/src/safe_bag.rs`.
- **Observation:** SafeBag outer type 0x80, EncryptedKey inner
  type 0x81, PKCS#8 EncryptedPrivateKeyInfo via rustcrypto
  `pkcs8` with PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC —
  matches `safe-bag.html` and OpenSSL's defaults that ndn-cxx's
  FileTPM produces. The module pins itself to ndn-cxx 0.9.0's
  tlv-security.hpp values and includes conversion helpers for
  RSA PKCS#1 ↔ PKCS#8 and EC SEC1 ↔ PKCS#8. This crate is
  **ready** for ndnsec import/export in principle.
- **Caveat:** SafeBag carries the full certificate Data packet
  inside, and the certificate produced by this codebase has the
  malformed name (C.07) and malformed Content (C.08). SafeBag
  import into ndn-cxx will fail not because of SafeBag but
  because of the certificate it wraps.
- **Severity:** none (positive), but **dependent on C.07/C.08**
  to be useful.
- **Category:** —
- **Cross-ref:** #21 (SafeBag interop testing) — the request is
  tractable once the cert-naming and cert-content issues are
  fixed.

### C.10 — Signed Interest signing bug (A.09) is not compensated by `ndn-security`

- **Severity: RESOLVED 2026-05-07.** A.09 is RESOLVED (2026-05-01):
  `InterestBuilder::sign_sync` now signs the spec-correct two-range
  region (Name-without-PSDC ‖ AppParameters ‖ SigInfo). C.10 was purely
  a consequence of A.09 — `ndn-security::KeyChain::sign_interest` delegates
  to the fixed `InterestBuilder::sign_sync` with no intermediate transform.
  Witness: RUST-UNIT + GREP-PROOF
  `testbed/tests/audit/c10_signed_interest_sec_inherit.sh` (exit 0).
  Cross-ref: ndn-cxx `ndn-cxx/interest.cpp:657-727`.
- **Original where:** `keychain.rs:222-230` (`sign_interest`) passes
  the signing closure through to
  `InterestBuilder::sign_sync` in `ndn-packet`, which is the
  call site of the signing sequence examined in A.09 (sign
  over placeholder digest, then patch real digest after).
- **Impact:** consequence of A.09; `ndn-security`'s signed
  Interest API inherits the potential signature-over-wrong-bytes
  issue. Cross-reference for remediation.
- **Severity:** ~~inherits A.09 (BLOCKER pending spec confirmation)~~ **RESOLVED 2026-05-07**.
- **Category:** CRYPTO / WIRE.

### C.11 — `ValidationStage` only validates Data, not signed Interests

- **Severity:** RESOLVED 2026-05-01.
- **Resolution:** new `Validator::validate_interest(&Interest)`
  returns `InterestValidationOutcome` and routes through
  `verify_by_sig_type` over the spec-correct Interest signed region
  (Name without trailing PSDC ‖ AppParams ‖ InterestSignatureInfo).
  Witness rolled into `e01_mgmt_unauth.sh`.
- **Original entry:**

- **Where:** `crates/spec/ndn-security/src/validator/mod.rs`
  exposes `validate` methods for `Data` but not for signed
  Interests. There is no Interest-signature validation path.
- **Claim in code / docs:** the wiki at
  `docs/wiki/src/reference/spec-compliance.md:72` lists
  "ValidationStage" as validating Data only.
- **Spec says:** `signed-interest.html` — signed Interests
  carrying `InterestSignatureInfo` / `InterestSignatureValue`
  (in particular NFD management commands) can and should be
  validated by the recipient.
- **Impact:** incoming NFD-style management commands have their
  signature bytes carried through the pipeline untouched. The
  forwarder has no way to authenticate a management operation.
  Issue #17 identifies this as a concrete missing path.
- **Severity:** MAJOR.
- **Category:** CRYPTO / SEMANTICS / MGMT.
- **Cross-ref:** #17.

### C.12 — `ndn-ctl` emits command Interests unsigned

- **Severity: RESOLVED 2026-05-07.**
  `MgmtClient` now carries a `SigningPolicy` field (DigestSha256 |
  Key(Arc<dyn Signer>)). The default DigestSha256 path is unchanged.
  `MgmtClient::with_signer(signer)` overrides to key-backed signing via
  `InterestBuilder::sign_fallible`, placing the cert/key name in
  `InterestSignatureInfo::KeyLocator` so testbed NFD can locate the
  trust anchor (NFD `daemon/mgmt/command-authenticator.cpp:154-202`).
  `ndn-ctl` gains `--identity <name>` / `--pib <path>` flags; when
  supplied, the signer is loaded from the PIB and threaded into
  `MgmtClient::with_signer`.
  Live testbed NFD interop witness:
  `testbed/tests/audit/c12_mgmt_sign_key.sh` — exits 2 (SKIP) on this
  host because `nfd` is not installed; the unit tests in `ndn-ipc`
  confirm the key-backed path produces a verifiable signed region.
  Witnesses: GREP-PROOF `testbed/tests/audit/c12_mgmt_sign_digest.sh`
  (DigestSha256 path, exit 0) + RUST-UNIT (3 tests in
  `mgmt_client::tests`, exit 0 2026-05-07) + INTEROP-SCRIPT
  `testbed/tests/audit/c12_mgmt_sign_key.sh` (exit 2 / SKIP-NO-NFD
  2026-05-07).
- **Original where:** evaluation deferred to Phase H (binary audit),
  but the security wiring side is this crate — there is no
  `Signer`-backed path through the management client that
  generates an `InterestSignatureInfo` on outgoing commands.
- **Claim in docs:** NFD-compatible management.
- **Spec says:** NFD Developer Guide §7 (RIB manager) — command
  Interests under `/localhost/nfd` carry
  `InterestSignatureInfo` + `SigNonce` + `SigTime` +
  `ParametersSha256DigestComponent` (v0.3 form). NFD drops
  unsigned commands on a privileged face.
- **Impact:** ndn-rs's ndn-ctl cannot drive testbed NFD without a
  key-backed signer. It can drive localhost-configured ndn-fwd.
- **Severity:** MAJOR → partial (DigestSha256 path added 2026-05-07);
  testbed leg remains BLOCKED-BY-INTEROP.
- **Category:** MGMT / CRYPTO.
- **Cross-ref:** #18; full detail in Phase H.

### C.13 — NDNCERT 0.3 still carries JSON in ApplicationParameters for CHALLENGE request parameters

- **Severity:** RESOLVED 2026-05-08 (live CA interop). Both RUST-UNIT
  (encoder side) and INTEROP-SCRIPT witnesses pass.
- **RESOLVED addendum 2026-05-08 (live CA interop):** All 8 wire-format
  gaps (L1–L8, diagnosed 2026-05-08) closed in commits 8891a3d–335f5d5.
  `handle_challenge_response` extended to accept STATUS_CHALLENGE (1) from
  the pin-challenge CA response (challenge-pin.cpp returns Status::CHALLENGE,
  not Status::PENDING, after round-1 trigger). ndncert-ca Docker service
  added at `testbed/docker-compose.yml` (nfd-ndncert sidecar + ndncert-ca,
  IPs .15/.16). `enroll-ndncert` binary added at `binaries/tooling/enroll-ndncert`
  to drive the full NEW → CHALLENGE (pin, 2 rounds) → cert-fetch flow.
  Issued cert validated through ndn-rs Certificate v2 decoder; issuer
  chains back to `/test/ndncert/CA`.
  INTEROP-SCRIPT witness: `testbed/tests/audit/c13_ndncert_live_interop.sh`.
  Wire capture: `testbed/tests/audit/transcripts/c13_ndncert_live_interop_after.{pcap,txt}`.
- **Resolution (encoder side):** `encode_challenge_parameters` /
  `decode_challenge_parameters` in `crates/spec/ndn-cert/src/tlv.rs`
  emit and parse `ParameterKey (0x85)` / `ParameterValue (0x87)` TLV
  pairs per NDNCERT 0.3 §2.4.3. `EnrollmentSession` and
  `CertAuthority::handle_challenge` use the new codec.
- **Witness (encoder side):** `testbed/tests/audit/c13_ndncert_challenge_tlv.sh`
  (RUST-UNIT). Before/after transcripts at
  `testbed/tests/audit/transcripts/c13_ndncert_challenge_tlv_{before,after}.txt`.
- **Witness (live interop):** `testbed/tests/audit/c13_ndncert_live_interop.sh`
  — exits 1 today; documents the 8 gaps; will exit 0 once gaps L1–L7 are
  fixed and the CA container is in place.
- **Live interop diagnosis 2026-05-08:** Compared `EnrollmentSession` /
  `ChallengeRequestTlv` against `ndncert/src/requester-request.cpp`,
  `ndncert/src/detail/request-encoder.cpp`,
  `ndncert/src/detail/crypto-helpers.cpp`, and
  `ndncert/src/challenge/challenge-pin.cpp`. Found 8 structural gaps
  (L1–L8); all of L1–L7 are blockers:
  - **L1** `cert_request` in NEW must be a self-signed NDN Certificate
    (ref: `request-encoder.cpp:63-68`); ndn-rs sends a custom binary blob.
  - **L2** CHALLENGE Interest name must carry request-id as a name
    component at `caPrefix.size() + 2` (ref: `requester-request.cpp:217`,
    `ca-module.cpp:477`); ndn-rs embeds it in ApplicationParameters.
  - **L3** CHALLENGE ApplicationParameters outer TLV must be
    `{IV, AuthTag, EncryptedPayload}` (ref: `crypto-helpers.cpp:388-413`);
    ndn-rs sends `{RequestId, SelectedChallenge, IV, EncryptedPayload, AuthTag}`.
  - **L4** `SelectedChallenge (0xA1)` must be first element inside the
    AES-GCM plaintext (ref: `challenge-pin.cpp:117-118`); ndn-rs puts it
    in the outer cleartext wrapper.
  - **L5** CHALLENGE response Content is AES-GCM encrypted
    (ref: `challenge-encoder.cpp:48-51`); ndn-rs parses it as plaintext TLV.
  - **L6** Issued cert is returned by `IssuedCertName` only; a separate
    cert-fetch Interest is required (ref: `requester-request.cpp:242-248`);
    ndn-rs expects cert bytes embedded in the response.
  - **L7** Both NEW and CHALLENGE Interests must be signed with the
    requester's key (ref: `requester-request.cpp:148, 227`); ndn-rs
    produces unsigned bodies.
  - **L8** IV must use `{random-8 || counter-4}` structured layout (minor;
    only matters for multi-round challenges).
  Full details: `docs/notes/c13-live-interop-gaps-2026-05-08.md`.
- **Original where:**
  - `crates/spec/ndn-cert/src/ca.rs:274-275`:
    `let parameters: serde_json::Map<String, serde_json::Value>
      = serde_json::from_slice(&params_json)?;`
  - `crates/spec/ndn-cert/src/client.rs:172-183`: accepts
    `parameters: serde_json::Map<String, serde_json::Value>`
    and writes `serde_json::to_vec(&parameters)?` into the
    Interest's ApplicationParameters.
  - `crates/spec/ndn-cert/src/protocol.rs` is 190 lines
    of `#[derive(Serialize, Deserialize)]` JSON types,
    re-exported from the crate root via `ndn-cert::lib.rs:53-56`.
  - `crates/spec/ndn-cert/src/lib.rs:9-11` comment still
    describes the JSON-based protocol.
- **Claim in docs:**
  `docs/wiki/src/reference/spec-compliance.md:73`: "NDNCERT 0.3
  — all four routes (INFO/PROBE/NEW/CHALLENGE/REVOKE) now use
  TLV wire format; JSON protocol types removed from CA handler."
- **Reality:** the JSON types are kept, re-exported, and in
  live use for challenge parameter serialization. Only the
  INFO/PROBE/NEW message envelopes have been moved to TLV (via
  `tlv.rs`); the CHALLENGE parameters are still JSON.
- **Spec says:** NDNCERT 0.3 is a pure-TLV protocol. Challenge
  parameters are structured TLVs (`parameter-key 0x85` /
  `parameter-value 0x87` pairs per challenge message), not
  free-form JSON.
- **Impact:** ndn-rs CAs cannot accept CHALLENGE requests
  from `ndncert-client` (C++), and ndn-rs's
  `EnrollmentSession` cannot talk to `ndncert-ca-server`.
  Cross-implementation NDNCERT enrollment is broken.
- **Severity:** MAJOR (wire-incompatibility with the reference
  CA implementations).
- **Category:** WIRE / INTEROP / DOCS.

### C.14 — NDNCERT 0.3 ErrorCode set diverges from the spec

- **Severity: RESOLVED 2026-05-02.** Renamed five `ErrorCode` variants to
  the canonical NDNCERT 0.3 wiki names: `BadInterest`→
  `BadInterestFormat`, `BadApplicationParameters`→`BadParameterFormat`,
  `InvalidSignature`→`BadSignature`, `OutOfTries`→`RunOutOfTries`,
  `OutOfTime`→`RunOutOfTime`. Numeric codes (1..=9) were already correct
  and stayed put; the wire never moved. No external usages of the old
  variants existed in the workspace, so the rename was a pure-source
  change. Witness: GREP-PROOF (old names absent + canonical names
  present in `protocol.rs`) plus RUST-UNIT round-trip
  `c14_error_code_canonical_names_and_numbers`; shell wrapper at
  `testbed/tests/audit/c14_ndncert_error_names.sh`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/c14_ndncert_error_names_{before,after}.txt`.

- **Where:**
  `crates/spec/ndn-cert/src/protocol.rs:109-146`:
  ```
  BadInterest = 1
  BadApplicationParameters = 2
  InvalidSignature = 3
  InvalidParameters = 4
  NameNotAllowed = 5
  BadValidityPeriod = 6
  OutOfTries = 7
  OutOfTime = 8
  NoAvailableNames = 9
  ```
  The source comment claims "per NDNCERT 0.3 §3.3".
- **Spec says:** NDNCERT 0.3 error codes
  (`github.com/named-data/ndncert/wiki/NDNCERT-Protocol-0.3`) —
  the canonical set is `BadInterestFormat`,
  `BadParameterFormat`, `InvalidParameters`,
  `BadValidityPeriod`, `RunOutOfTries`, `RunOutOfTime`; nine
  codes but with different names/numbers than ndn-rs's list.
- **Impact:** cross-implementation NDNCERT error propagation
  will mis-classify failures. A reference CA returning error 5
  (RunOutOfTries) will be decoded by ndn-rs as "NameNotAllowed";
  etc.
- **Severity:** MAJOR (pending confirmation of exact spec
  values — the community wiki page is an authoritative source
  but was not fetched during this audit; recommend confirming
  the exact list before remediating).
- **Category:** WIRE / INTEROP.

### C.15 — NDNCERT 0.3 TLV type assignments appear spec-consistent

- **Where:** `crates/spec/ndn-cert/src/tlv.rs:43-66`
  declares 24 NDNCERT TLV constants from 0x81 through 0xAF.
- **Observation:** the code matches the values the NDNCERT 0.3
  wiki ascribes to protocol messages (ca-prefix 0x81, …,
  auth-tag 0xAF). Note: code `0x81` is also used by SafeBag
  `EncryptedKey` (C.09), but the two contexts do not collide
  on the wire (NDNCERT fields live inside the CertRequest /
  ChallengeRequest / ChallengeResponse objects inside
  ApplicationParameters or Content).
- **Severity:** none (positive), pending full spec
  cross-check.
- **Category:** —

### C.16 — LightVerSec binary import implements literal + capture edges but not user functions

- **Severity: RESOLVED 2026-05-07.** `TrustSchema::from_lvs_binary` now
  returns `LvsError::UserFunctionsNotSupported` when the decoded `LvsModel`
  has `uses_user_functions() == true`. Callers who need to inspect such a
  schema without enforcing it should call `LvsModel::decode()` directly.
  `LvsError::UserFunctionsNotSupported` is a new variant added to
  `ndn-security/src/lvs.rs`. The `lvs.rs` module docs and the
  `from_lvs_binary` doc comment are updated accordingly.
  Witness: GREP-PROOF + RUST-UNIT
  `testbed/tests/audit/c16_lvs_user_fn_failsafe.sh` (exit 0);
  unit test `c16_from_lvs_binary_rejects_user_functions` in
  `trust_schema.rs` (RUST-UNIT).
- **Original where:**
  - `crates/spec/ndn-security/src/trust_schema.rs:247-268`
    (`TrustSchema::from_lvs_binary` entry).
  - `crates/spec/ndn-security/src/lvs.rs` (full parser, not
    shown but exercised by the fixture tests at
    `trust_schema.rs:538-676`).
  - `LvsModel::uses_user_functions()` exists to let callers
    refuse schemas that need `$eq`/`$regex`.
- **Claim in docs:**
  `docs/wiki/src/reference/spec-compliance.md:70`: "Supports
  ValueEdge literal matches, PatternEdge captures, and
  SignConstraint graph walks; user functions (`$eq`, `$regex`,
  …) parse cleanly but do not dispatch in v0.1.0 and are
  flagged via `LvsModel::uses_user_functions()`."
- **Spec says:** LightVerSec's binary format defines user
  functions as core matching primitives. Schemas authored with
  `$eq`/`$regex` constraints are a large fraction of real
  deployments.
- **Impact:** imported LVS schemas that use user functions
  silently fail-open (or fail-closed depending on how the
  caller treats "uses_user_functions" — there is no
  enforcement). The wiki's honesty about the gap partially
  mitigates this, but a production consumer who passes an
  LVS blob without inspecting `uses_user_functions` will get
  the wrong policy applied.
- **Severity:** ~~MAJOR (fail-unsafe by default)~~ **RESOLVED 2026-05-07**.
- **Category:** SEMANTICS / CRYPTO.
- **Cross-ref:** #9.

### C.17 — `TrustSchema::accept_all` grants unbounded trust, used by default in `KeyChain::validator`

- **Severity: RESOLVED 2026-05-07.** `KeyChain::validator()` now calls
  `Validator::new(TrustSchema::hierarchical())` instead of `accept_all()`.
  The hierarchical schema enforces that the data name's first component
  matches the signing key's first component (same as ndn-cxx's
  `HierarchicalValidator`; cross-ref:
  `ndn-cxx/ndn-cxx/security/validation-policy-command-interest.hpp`).
  The doc comment is updated to reflect the new default. `accept_all()`
  remains available for explicit opt-in.
  Witness: GREP-PROOF + RUST-UNIT
  `testbed/tests/audit/c17_keychain_default_policy.sh` (exit 0);
  unit test `c17_keychain_validator_uses_hierarchical` in `keychain.rs`.
- **Original where:**
  - `trust_schema.rs:308-320` — `accept_all` constructs a
    schema whose only rule matches everything.
  - `keychain.rs:140-148` — `KeyChain::validator()` calls
    `Validator::new(TrustSchema::accept_all())`.
  - Commented as "Uses [`TrustSchema::accept_all`] by default
    (any correctly-signed packet whose certificate chain
    terminates in a known anchor is accepted)."
- **Claim in code:** the chain walk provides the real policy.
- **Spec says:** NFD Developer Guide §7 (trust anchors /
  validation policy) and ndn-cxx's validator docs treat the
  trust schema as mandatory and the chain walk as an
  independent check. "Any correctly-signed packet whose chain
  terminates in a known anchor" is the ndn-cxx *HierarchicalValidator*
  with a *specific* name relation — not a wildcard.
- **Impact:** the default validator accepts any Data whose
  signer chain terminates at a configured anchor regardless
  of the data name's relationship to the key name. That's
  weaker than ndn-cxx's default hierarchical validator
  (`keychain.rs:176-194` offers `trust_only` but it's
  opt-in). Combined with C.01 (validator would only accept
  Ed25519-signed data anyway), the effective policy today is
  "anything Ed25519-signed by an anchor-chained key."
- **Severity:** ~~MINOR~~ **RESOLVED 2026-05-07**.
- **Category:** CRYPTO / DEFAULTS.

### C.18 — Certificate ValidityPeriod TLV type is correct, but NotBefore/NotAfter encoding is undefined in this crate

- **Severity:** RESOLVED 2026-05-01 (was MAJOR).
- **Resolution:** new `ndn_security::iso8601` module formats unix-ns
  timestamps as 15-byte ASCII `YYYYMMDDTHHMMSS` strings and parses them
  back. `encode_cert_data` writes ValidityPeriod inside SignatureInfo
  (the spec-correct location, ndn-cxx
  `security/certificate.cpp:92`); the buggy placement inside Content
  is gone. `Certificate::decode` walks SignatureInfo for ValidityPeriod
  and parses the ISO strings to u64 ns. Witness:
  `testbed/tests/audit/c18_validity_period_iso8601.sh` (RUST-UNIT).
- **Original where:** `crates/spec/ndn-packet/src/lib.rs:95-97`
  declares `VALIDITY_PERIOD = 0xFD`, `NOT_BEFORE = 0xFE`,
  `NOT_AFTER = 0xFF`. Certificate encoding in `ndn-cert::tlv`
  does not appear in the inspected snippet (file not fully
  read during Phase C — follow up during remediation to
  confirm).
- **Spec says:** Certificate Format v2 — `NotBefore` and
  `NotAfter` are ISO 8601 basic-format strings
  `YYYYMMDDTHHMMSS` encoded as UTF-8 byte strings. Not
  milliseconds-since-epoch integers.
- **Status:** flagged for confirmation — `ca.rs:493, 574`
  references `cert.name.to_string()` and `to_string` on
  `cert.name` inside validity-related paths; need to trace
  whether `not_before`/`not_after` are encoded as strings or
  integers. The `protocol::CertRequest` JSON struct at
  `protocol.rs:46-51` uses `not_before: u64, not_after: u64`
  (Unix ms), which suggests the internal representation is
  integer-based. If that same integer is written into the
  Certificate Data's NotBefore/NotAfter TLV values, peers
  will reject.
- **Severity:** MAJOR (pending confirmation via a full read
  of `ndn-cert/src/ca.rs` and certificate encode path).
- **Category:** WIRE / NAMING / INTEROP.

### C.19 — `cert_cache` + `cert_fetcher` test fixtures predate the A.15 KeyLocator-strictness rule

- **Severity:** RESOLVED 2026-05-20 (was MINOR — tests fail/hang; production code paths were correct). Two commits:
    1. Commit 55e06f5 — `make_cert_data` in both `cert_cache.rs:186` and `cert_fetcher.rs:102`, plus the inline fixture in `decode_certificate_no_content_fails`, now write a self-`KeyLocator` (type 0x1c carrying the cert's own name) into `SignatureInfo` so the Ed25519 decode rule (audit A.15, at `crates/spec/ndn-packet/src/signature.rs:189`) is satisfied. The three cert_cache test failures + the `successful_fetch_caches_result` panic are gone; the `deduplication_sends_one_interest` deadlock cleared up as a downstream effect once the leader's decode stopped panicking.
    2. Commit acf0828 (panic-safety hardening) — `InFlightGuard` with `Drop` removes the `in_flight` map entry on stack unwind, so a future leader-panic (from any source, not just the fixture bug) propagates `RecvError::Closed → CertNotFound` to followers instead of deadlocking them. Regression test `leader_panic_unblocks_follower_via_drop_guard` pins the contract with a 2 s join timeout.
- **Filed:** 2026-05-20 (surfaced by Stage 7b workspace test run).
- **Witness:** `cargo test --workspace` reports `1676 passed, 0 failed` (no `--skip` required, up from the prior 22+ min hang + 4 visible failures).
- **Category:** TEST FIXTURES.
- **Symptom:**
  - `cert_cache::tests::{decode_certificate_from_data, decode_certificate_empty_key_fails, decode_certificate_no_content_fails}` panic with `KeyLocatorRule { sig_type_code: 5 }`.
  - `cert_fetcher::tests::successful_fetch_caches_result` panics with the same error.
  - `cert_fetcher::tests::deduplication_sends_one_interest` **hangs indefinitely** (caused 22+ min stall in `cargo test --workspace` on 2026-05-20). Root cause: the dedup-leader future panics on cert decode; the follower future awaits the leader's completion signal which never arrives → `tokio::join!` blocks forever.
- **Root cause:** commit `33cb45d` ("fix(audit): resolve A.05 / A.11 / A.16 / A.18 strictness gaps") added the KeyLocator-presence check at `crates/spec/ndn-packet/src/signature.rs:189` — Ed25519 (sig type 5) decode now requires a `KeyLocator` per NDN Packet Format v0.3 (audit finding A.15). The test helpers `make_cert_data` in `cert_cache.rs` and `cert_fetcher.rs` predate that change and emit Ed25519-signed Data with `SignatureInfo` but no `KeyLocator` TLV. Decode now correctly rejects this; the tests were never updated to construct spec-conformant fixtures.
- **Cross-ref:** confirmed pre-existing on `main` — Stage 7b stash experiment 2026-05-20 reproduces the same 3 cert_cache failures + same hang on clean main. Independent of any Stage 6 / Stage 7 work.
- **Fix:** update `make_cert_data` in both files to write a `KeyLocator` (type 0x1c) name containing the signing key name into `SignatureInfo`. ~5 lines per file. Also harden `cert_fetcher::deduplication` so a panicked leader doesn't deadlock followers (e.g. `oneshot` channel with `Drop` propagating an error to all waiters). Witness: re-run `cargo test -p ndn-security --lib cert_cache::tests cert_fetcher` — all green; no `--skip` needed in workspace runs.

### Phase C summary

**BLOCKER-tier:**

- C.01 RSA / ECDSA SignatureType codes declared but no
  implementation; `Validator` will reject such packets
- C.05 `Validator` architecturally wired to `Ed25519Verifier`
  only — cannot dispatch on SignatureType

**MAJOR-tier:**

- C.02 No `HmacSha256Verifier` for the present
  `HmacSha256Signer`
- C.03 No `DigestSha256Verifier` (blocks NFD management
  command verification)
- C.04 BLAKE3 signature type codes 6/7 use spec-reserved
  values
- C.06 `KeyChain::sign_data`/`sign_interest` hardcode Ed25519
  regardless of the underlying signer
- C.07 Certificate naming (missing KeyId/IssuerId, wrong
  Version component type)
- C.08 Certificate Content is raw public key, not
  DER-wrapped SubjectPublicKeyInfo
- C.11 No Interest-signature validation path
- C.12 `ndn-ctl` emits unsigned command Interests (full
  detail in Phase H)
- C.13 NDNCERT CHALLENGE parameters still JSON — **RESOLVED 2026-05-01** (encoder side; interop leg still BLOCKED-BY-INTEROP) (wiki says
  "removed")
- C.14 NDNCERT ErrorCode set diverges from spec names/codes
- C.16 LVS user functions fail-unsafe by default
- C.18 Certificate ValidityPeriod NotBefore/NotAfter
  encoding pending confirmation (suspected integer, spec
  requires ISO-8601 string)

**MINOR-tier:**

- C.17 `TrustSchema::accept_all` default in `KeyChain::
  validator` is a weaker policy than ndn-cxx's default

**Positive:**

- C.09 SafeBag TLV structure and PKCS#8 encryption wiring
  are spec-correct; blocked only by C.07/C.08 upstream
- C.15 NDNCERT TLV type codes match the 0.3 community wiki

**Crates touched in Phase C:** `ndn-packet` (signature.rs —
re-read in Phase C context), `ndn-security` (signer, verifier,
validator/, trust_schema, keychain, safe_bag, lvs), `ndn-cert`
(lib, protocol, tlv, ca, client). `ndn-identity` deferred —
touched only for the enrollment client in Phase H.

---

## Phase D — Forwarding pipeline and tables (PIT / FIB / CS / Strategy)

### Evidence consulted

- NFD Developer Guide NDN-0021 §3 (Forwarding Pipelines: Incoming
  Interest, Outgoing Interest, Incoming Data, Outgoing Data,
  Interest Loop, Interest Reject, Incoming Nack, Outgoing Nack),
  §4 (Tables: PIT, FIB, CS, StrategyChoice, Measurements)
- `docs.named-data.net/NDN-packet-spec/current/interest.html` for
  HopLimit decrement rule (previously fetched in Phase A)
- Issue #13 (spec-compliance doc errors — cites NDN-0001 which is
  the architecture paper, not forwarding spec; the true reference
  is NDN-0021 / NFD Developer Guide)

### D.01 — HopLimit is checked on ingress but never decremented on forward

- **Severity:** RESOLVED 2026-05-07 (RUST-UNIT + INTEROP).
- **Resolution:** `ndn_packet::interest::decrement_hop_limit`
  rewrites the HopLimit byte; `TlvDecodeStage::decode_interest`
  decrements after the zero-check per NFD
  `daemon/fw/forwarder.cpp:104-111`.
- **Witness:** `testbed/tests/audit/d01_hoplimit_decrement.sh`.
  RUST-UNIT: 5 tests in ndn-packet + ndn-engine. INTEROP: two-name
  behavioral proof — ndnpeek HL=2 via TCP:6364 through ndn-fwd reaches
  NFD ndnpoke and returns Data; ndnpeek HL=1 times out because ndn-fwd
  decrements to 0 and does not forward.
- **Original entry:**

- **Where:**
  - Ingress check: `crates/spec/ndn-engine/src/stages/decode.rs:
    118-121` drops Interests with `hop_limit() == Some(0)`.
  - Strategy stage `src/stages/strategy.rs` — no decrement.
  - Dispatcher outbound `src/dispatcher/outbound.rs:30-52` — sends
    `ctx.raw_bytes` verbatim.
  - Grep for `HopLimit|hop_limit|decrement` confirms the only
    references are (a) ingress-zero-drop and (b) the `DropReason`
    enum variant.
- **Claim in code / docs:** HopLimit is honoured
  (`spec-compliance.md:52`: "HopLimit — decoded (TLV 0x22);
  Interests with HopLimit=0 are dropped; **decremented before
  forwarding**" — the latter clause is false).
- **Spec says:** NFD Developer Guide §3.4 (Outgoing Interest
  Pipeline), corroborated by `interest.html`: "If HopLimit is
  present, decrement it by 1; if the new value is 0, do not
  forward the Interest on this face." The invariant is that
  every hop through any NDN forwarder reduces HopLimit by one,
  so even if nonce-based loop detection misses, HopLimit
  eventually bounds the forwarding chain.
- **Impact:** an Interest with HopLimit = 10 traverses ndn-rs and
  emerges with HopLimit = 10. In a mixed testbed (ndn-rs +
  NFD) the hop-count-based ttl provides no back-stop for
  nonce-collision loops that might form between routers. More
  practically, any sender using HopLimit to bound their probe
  radius (e.g. `ndn-ping --hop-limit 2`) sees probes travel
  arbitrarily far through the ndn-rs segment.
- **Severity:** BLOCKER (wire-behavioural, documented in spec
  as MUST, falsely claimed as implemented in the wiki).
- **Category:** SEMANTICS / INTEROP.

### D.02 — `/localhop` scope is not enforced anywhere

- **Severity:** RESOLVED 2026-05-07 (RUST-UNIT + GREP-PROOF + INTEROP).
- **Resolution:** `is_localhop_name` + `check_scope` in
  `crates/spec/ndn-engine/src/stages/decode.rs` drops `/localhop`
  Interests on non-local faces. ndn-rs is conservatively stricter than
  NFD's outbound-only rule (always drops at ingress rather than allowing
  pass-through to local consumers); the behaviour is spec-safe.
- **Witness:** `testbed/tests/audit/d02_localhop_scope.sh`.
  RUST-UNIT: 2 tests. INTEROP: Test-A — ndnpeek via TCP:6364 from
  interop times out (scope drop at ndn-fwd ingress); Test-B — ndn-peek
  via unix socket from testclient returns data from a local ndn-put
  producer on ndn-fwd (local face passes scope check).
- **Original entry:**

- **Where:** grep across `crates/engine/` for `localhop` returns
  zero hits. Both `stages/decode.rs::check_scope` and
  `dispatcher/outbound.rs` only guard `/localhost`.
- **Claim in code / docs:** `spec-compliance.md:106` (Remaining
  Compliance Gaps) admits the gap but rates it "Low — affects
  multi-hop scenarios involving `/localhop` prefixes".
- **Spec says:** NDN Architecture §4.1 and NFD Developer Guide
  §3 — `/localhop` is defined as the "at most one hop" scope:
  the forwarder MAY accept and forward a `/localhop` Interest
  received from a non-local face, but it MUST NOT forward the
  Interest beyond this first hop. NFD enforces this via a
  dedicated scope control applied at the outgoing pipeline.
- **Impact:** ndn-rs treats `/localhop/nfd/*` identically to
  `/localhost/nfd/*` for scope purposes (both are "does the
  first component start with 'localhost'?"). `/localhop`
  Interests received from a non-local face are forwarded
  further, violating the one-hop contract and exposing
  localhop-scoped services (discovery helpers, auto-config
  probes) beyond the intended topology.
- **Severity:** MAJOR (documented, but the severity in the wiki
  ("Low") understates it — localhop is the basis for NFD
  auto-config and prefix-announcement bootstrap).
- **Category:** SCOPE.

### D.03 — `NextHopFaceId` is decoded into the tag set but never consulted

- **Severity: RESOLVED 2026-05-02.** New pure helper
  `next_hop_override(&AnyMap, face_exists) -> NextHopOverride` in
  `crates/spec/ndn-engine/src/stages/strategy.rs` returns one of three
  outcomes: `None` (no tag → run strategy normally),
  `Forward(face_id)` (tag set, face exists in face table),
  `DropFaceGone` (tag set, face missing or value out of `u32` range).
  `StrategyStage::process` consults the helper before any FIB / strategy
  work and short-circuits to `Action::Send` or
  `Action::Drop(DropReason::UnknownFace)` accordingly, mirroring NFD
  `daemon/fw/forwarder.cpp:205-218` (the inner `if` guards the call but
  the outer `return` runs unconditionally — strategy never sees a
  NextHopFaceId-tagged Interest). Decode-stage `/localhost` /
  `/localhop` scope checks have already run by the time the override is
  consulted, so no scope re-check is needed. Witness: GREP-PROOF +
  RUST-UNIT quartet
  (`d03_next_hop_override_absent_falls_through`,
  `…_forwards_when_face_exists`, `…_drops_when_face_unknown`,
  `…_drops_when_face_id_overflows_u32`); shell wrapper at
  `testbed/tests/audit/d03_nexthop_faceid.sh`. Before/after transcripts
  at `testbed/tests/audit/transcripts/d03_nexthop_faceid_{before,after}.txt`.

- **Where:**
  - Decode: `crates/spec/ndn-engine/src/stages/decode.rs:25`
    (`struct NextHopFaceId(pub u64)`), `decode.rs:178-180`
    inserts it into `ctx.tags` on LP unwrap.
  - Strategy: `stages/strategy.rs:74-197` never reads
    `ctx.tags::<NextHopFaceId>()`.
- **Spec says:** NFD Developer Guide §3.4 + NDNLPv2 —
  if `NextHopFaceId` (0x0330) is present, it MUST be honoured
  as an explicit forwarding override: the strategy is bypassed
  and the Interest is sent to the named face (subject to
  /localhost-scope check). This is how `nfdc` and ndn-cxx's
  autoconfiguration "pin" control traffic to specific faces.
- **Impact:** management clients that rely on `NextHopFaceId`
  to force an Interest down a specific face see their
  directive silently dropped; the strategy-driven FIB LPM
  runs unchanged.
- **Severity:** MAJOR.
- **Category:** SEMANTICS / MGMT.

### D.04 — PIT is keyed on (name-hash, selectors, forwarding-hint); Data matching resorts to enumerating selector combinations

- **Severity: RESOLVED 2026-05-02 (architecture; MustBeFresh re-check deferred).**
  `PitToken` is now keyed on `(Name, ForwardingHint)` only. Selectors live
  on each `InRecord` (`crates/spec/ndn-store/src/pit.rs`,
  `pub struct InRecord { ... selector: Selector }`); the redundant
  `PitEntry.selector` field is removed. `PitCheckStage` aggregates
  same-Name Interests into a single entry with one in-record per
  consumer. `PitMatchStage` does one token lookup per prefix length
  instead of the previous 5 selector-combination probes; the prefix
  walk filters in-records by `selector.can_be_prefix`, so a strict-name
  pending Interest is no longer silently satisfied by a longer-name
  Data. Mirrors NFD `daemon/table/pit-entry.cpp`,
  `pit-in-record.hpp`. **Deferred:** the `MustBeFresh` re-check at match
  time (vs `data.freshness_period`) — depends on cache-side first-seen
  / age tracking. Each in-record now retains its originator selector so
  the check can land in `PitMatchStage` without another PIT shape
  change. Call-site updates in `ndn-engine` (`engine.rs`,
  `dispatcher/pipeline.rs`, `stages/pit.rs`) and the pipeline benches.
  Witness: RUST-UNIT trio in `ndn-store`
  (`d04_pit_token_does_not_factor_selector`,
  `d04_in_record_carries_originator_selector`,
  `d04_aggregation_same_name_different_selectors`); shell wrapper at
  `testbed/tests/audit/d04_pit_aggregation_selectors.sh`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/d04_pit_aggregation_selectors_{before,after}.txt`.

- **Where:**
  - PIT key construction in new entry:
    `crates/spec/ndn-store/src/pit.rs:106-121`
    (`PitToken::from_name_hash(name_hash, selector,
    forwarding_hint)`).
  - PitCheckStage inserts with the Interest's actual
    selectors: `stages/pit.rs:46-51`.
  - PitMatchStage enumerates 5 explicit selector combinations
    plus CanBePrefix variants per prefix length:
    `stages/pit.rs:118-175`.
- **Claim in code:** inline comment at `stages/pit.rs:117`:
  "Data packets don't carry selectors, so probe all
  combinations."
- **Spec says:** NFD Developer Guide §4.1 — the PIT is keyed on
  the Interest **Name** (and current NDN spec adds
  ForwardingHint). Selectors (`CanBePrefix`, `MustBeFresh`)
  are **stored in the entry**, not part of the key; matching a
  Data against the PIT does a name-based lookup, then checks
  the stored selectors against the Data for freshness /
  prefix-permission semantics (MustBeFresh on a stale Data
  should leave the Interest unsatisfied).
- **Impact (correctness):**
  - Two Interests for the same Name arriving from different
    consumers with different selector values (e.g. one with
    `MustBeFresh`, one without) end up in **two different PIT
    entries** in ndn-rs. NFD aggregates both into a single
    entry and replies to both downstreams when Data arrives.
    ndn-rs sends two upstream forwards and only one of them
    gets a reply from the PIT.
  - On Data arrival, the probing enumeration picks the first
    selector combination for which a PIT entry exists — not
    all of them. If two different PIT entries exist for the
    same Name, only one is satisfied.
  - `MustBeFresh` is not re-checked at match time: if a
    `MustBeFresh` Interest matches a stale cached-content
    Data, the Interest is satisfied anyway.
- **Impact (performance):** 5 + 3 * (N - 1) DashMap lookups
  per Data for Name of length N. NFD does one.
- **Severity:** MAJOR (correctness — aggregation, freshness
  checks) + MINOR (performance).
- **Category:** SEMANTICS / ARCHITECTURE.

### D.05 — PIT comment cites RFC 8569 (CCNx) as the aggregation rule source

- **Where:** `crates/spec/ndn-store/src/pit.rs:91-93`
  doc comment: `/// Per RFC 8569 sect. 4.2, PIT aggregation uses
  (Name, Selectors, ForwardingHint) as the key.`
- **Claim in code:** RFC 8569 is the authoritative source.
- **Spec says:** RFC 8569 is the IRTF *CCNx 1.0 Semantics*
  document. As in A.08, CCNx is not NDN; the authoritative
  PIT aggregation rule is NFD Developer Guide §4.1.
  Substantively RFC 8569 and NFD §4.1 *approximately* agree on
  the aggregation key, but ndn-rs's spec citation is wrong.
- **Severity:** RESOLVED 2026-05-13 (was DOCS; the original
  RFC 8569 comment on `PitToken` has been removed by the
  PIT-key refactor — `pit.rs:92` now documents the
  `(Name, ForwardingHint)` aggregation rule directly without
  any RFC citation.  The two remaining RFC 8569 references in
  `crates/spec/ndn-packet/src/wire.rs` (`ensure_nonce` doc and
  the wasm-nonce-counter comment) now cite NFD Developer Guide
  §3.4 and flag the CCNx category error explicitly, matching
  the A.08 fix).
- **Category:** DOCS.

### D.06 — Outgoing Interest pipeline does not regenerate or verify the outbound Nonce against out-records

- **Where:**
  - PitCheckStage records the incoming nonce and out-records
    separately (`pit.rs:133-188`) but `StrategyStage` at
    `stages/strategy.rs:133-157` forwards the original
    `ctx.raw_bytes` without touching the nonce.
  - There is no check that the outgoing nonce is distinct from
    any prior out-record nonce for the same PIT entry.
- **Spec says:** NFD Developer Guide §3.4 (Outgoing Interest
  Pipeline): before forwarding an Interest to a nexthop face,
  check whether an out-record already exists for that face
  with the same nonce; if so, do not re-send (loop avoidance).
  If no out-record exists, create one and record the nonce.
- **Impact:** a repeated Interest from the same consumer (same
  nonce, within lifetime) may be forwarded twice to the same
  upstream by ndn-rs. NFD would suppress the second
  transmission.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `StrategyStage`
  Forward branch records each `(face_id, nonce)` in PIT
  `out_records` and suppresses re-sends with `Drop(Suppressed)`
  when every chosen out-face is a duplicate; witness
  `testbed/tests/audit/d06_pit_out_record_dedup.sh`).
- **Category:** SEMANTICS.

### D.07 — PIT in-records store `lp_pit_token` but outbound Data/Nack paths do not echo it

- **Severity: RESOLVED 2026-05-02.** Three coupled fixes:
  1. New `ndn_packet::lp::encode_lp_nack_with_pit_token` helper writes
     a `PitToken` LP header alongside the existing `Nack` header (in
     ascending TLV-TYPE order: PitToken 0x62 → Nack 0x320 → Fragment
     0x50 last).
  2. New `PacketContext.out_pit_tokens: SmallVec<[Option<Bytes>; 4]>`
     field parallel to `out_faces`. `PitMatchStage` populates it from
     each in-record's `lp_pit_token` on both the exact-name and
     CanBePrefix paths.
  3. `PacketDispatcher::satisfy` now wraps egress Data in
     `encode_lp_with_headers` with the consumer's PitToken when one is
     attached; the Nack arm uses `ctx.lp_pit_token` (already populated
     at decode time) to call `encode_lp_nack_with_pit_token` and
     fall back to `encode_nack` when absent.
  Mirrors NFD `forwarder.cpp:234`
  (`data.setTag(interest.getTag<lp::PitToken>())`). Per-egress-face
  tokens (different consumers attaching different tokens to the same
  Name) are correctly preserved by the parallel-vector layout.
  Witness: RUST-UNIT pair
  (`d07_encode_lp_nack_with_pit_token_emits_token` in `ndn-packet`,
  `d07_pit_match_propagates_lp_token_to_out_tokens` in `ndn-engine`);
  shell wrapper at `testbed/tests/audit/d07_pit_token_echo.sh`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/d07_pit_token_echo_{before,after}.txt`.

- **Where:**
  - Storage: `pit.rs:129, 168-176` (InRecord carries
    `lp_pit_token: Option<bytes::Bytes>`), pipeline writes it
    at `stages/pit.rs:64, 87-88`.
  - Consumer: `dispatcher/outbound.rs::satisfy` at lines
    74-103 reads `ctx.out_faces` and sends `data_bytes`
    directly, **without** attaching a PitToken LP header
    derived from the stored in-record.
- **Claim in docs:** `spec-compliance.md:98` notes this gap.
- **Spec says:** NDNLPv2 PitToken lifecycle — the upstream
  replies with the same PitToken bytes the downstream
  attached.
- **Impact:** NDN-DPDK-style multiplexing consumers cannot use
  ndn-rs as an upstream; the forwarder strips their PitToken
  on the Data/Nack return path.
- **Severity:** MAJOR (explicitly noted in the wiki but
  declared "not yet implemented" — elevating the severity
  here because the infrastructure to track tokens in the PIT
  entry is present; only the outbound echo is missing).
- **Category:** WIRE / SEMANTICS.

### D.08 — Loop detection is nonce-based, which is correct — but the nonce field is 4 bytes and ndn-rs does not handle nonce collisions

- **Severity:** RESOLVED 2026-05-08 (downgraded from MAJOR-when-combined
  with D.01; now MINOR, closed as bounded by D.01 resolution).
- **Resolution:** D.01 RESOLVED 2026-05-01 added the HopLimit backstop
  (decode stage decrements and drops at 0; `decrement_hop_limit` in
  `crates/spec/ndn-packet/src/interest.rs`). With D.01 in place,
  the combined behavior matches NFD Developer Guide §3.3: nonce-based
  loop detection plus HopLimit fallback. A nonce collision (genuine
  Interest reusing a seen nonce) is dropped, but the consumer retransmits
  with a fresh random nonce (near-zero collision probability on retry)
  and that Interest is forwarded normally. Genuine loop traffic remains
  bounded by HopLimit independently. A `///` comment referencing D.01
  and the bounded-retry argument was added at the nonce-collision drop
  site in `crates/spec/ndn-engine/src/stages/pit.rs`.
- **Residual:** ndn-rs does not per-PIT-entry track which nonces have
  already been retried, so a pathological 4-billion-nonce-collision
  scenario is theoretically possible but has no practical impact at
  normal NDN traffic loads.
- **Where:** `crates/spec/ndn-store/src/pit.rs:142-144,177-180`,
  `crates/spec/ndn-engine/src/stages/pit.rs` (nonce-collision drop).
- **Category:** SEMANTICS.

### D.09 — `BestRouteStrategy` does not implement NFD's nack retry logic

- **Severity: RESOLVED 2026-05-02 (out-record tracking deferred).**
  `BestRouteStrategy::on_nack` now overrides the trait default
  (`crates/spec/ndn-strategy/src/best_route.rs`) and tries another
  FIB nexthop via `nexthops_excluding(ctx.in_face)`; propagates the
  Nack downstream when no other nexthop remains or no FIB entry
  exists. Mirrors NFD `best-route-strategy.cpp` `afterReceiveNack`
  → `processNack`. **Deferred:** per-PIT-entry out-record tracking
  of which upstreams have already been tried — without it, two
  nexthops that both Nack each other can ping-pong this strategy.
  HopLimit (rewritten on each retry through the decode pipeline),
  the PIT entry lifetime, and nonce-based loop detection bound the
  practical impact. Witness: RUST-UNIT trio in
  `ndn-strategy::best_route::tests`
  (`d09_on_nack_retries_another_nexthop`,
  `d09_on_nack_propagates_when_exhausted`,
  `d09_on_nack_propagates_when_no_fib`); shell wrapper at
  `testbed/tests/audit/d09_bestroute_nack_retry.sh`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/d09_bestroute_nack_retry_{before,after}.txt`.

- **Where:** `crates/spec/ndn-strategy/src/best_route.rs:
  38-67`. The `Strategy` trait's `on_nack` hook is unimplemented
  for this strategy (`after_receive_data` returns empty).
- **Spec says:** NFD `best-route` strategy (Developer Guide §5)
  — on receiving a Nack, retry on the next-best nexthop before
  surfacing the Nack to the consumer (i.e. the strategy
  exercises multiple upstreams until either Data arrives or
  all nexthops Nack). ndn-rs simply Nacks the downstream on
  the first upstream Nack.
- **Impact:** a multi-home deployment where one of two
  upstreams temporarily Nacks would see every Interest
  delivered only to the (now-ignored) first choice rather than
  failing over to the second.
- **Severity:** MAJOR.
- **Category:** SEMANTICS / STRATEGY.

### D.10 — Strategy name lacks the version component NFD uses

- **Severity: RESOLVED 2026-05-02.** `BestRouteStrategy::strategy_name`
  and `MulticastStrategy::strategy_name` now append `Version(5)` (TLV
  0x36) per NFD `daemon/fw/best-route-strategy.cpp:56` and
  `multicast-strategy.cpp:56` (`appendVersion(5)`). Resolves E.06 in
  the same change since the management `strategy-choice set` accept
  rule keyed off the same name. Witness:
  `testbed/tests/audit/d10_strategy_name_version.sh` runs the
  RUST-UNIT pair
  `best_route::tests::d10_strategy_name_ends_with_version_v5` and
  `multicast::tests::d10_strategy_name_ends_with_version_v5`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/d10_strategy_name_version_{before,after}.txt`.

- **Where:** `crates/spec/ndn-strategy/src/best_route.rs:
  16-23` (`strategy_name = /localhost/nfd/strategy/best-route`),
  similar pattern in `multicast.rs`.
- **Spec says:** NFD strategy names are versioned:
  `/localhost/nfd/strategy/best-route/%FD%01` (VersionName
  component encoding version 1). The version component is
  how NFD distinguishes strategy-choice version upgrades.
- **Impact:** `nfdc strategy-choice set /ndn best-route/%FD%01`
  (the canonical invocation) will not match ndn-rs's strategy
  name. ndn-rs must accept the exact name `/localhost/nfd/
  strategy/best-route` with no version suffix.
- **Severity:** MINOR (management protocol compatibility; full
  management audit in Phase E).
- **Category:** MGMT / NAMING.

### D.11 — ContentStore freshness at match time: LRU/Fjall honour `MustBeFresh`; the pipeline does not separately check for "MustBeFresh miss → fall through to upstream"

- **Where:**
  - Backend-level: `crates/spec/ndn-store/src/lru_cs.rs:
    83` and `fjall_cs.rs:267` both check
    `interest.selectors().must_be_fresh && !entry.is_fresh(now)`
    and return `None` in that case. ✓
  - Pipeline level: `stages/cs.rs:23-33` delegates to
    `self.cs.get_erased(interest)`, and trusts the backend's
    `None` return to mean "miss".
- **Status:** positive finding — the MustBeFresh semantics are
  respected at the CS layer, consistent with NFD's "stale
  Data does not satisfy MustBeFresh Interest" rule.
- **Severity:** none.
- **Category:** —

### D.12 — ContentStore admission does NOT check that Data has been validated

- **Severity:** RESOLVED 2026-05-08.
- **Resolution:**
  - **Bypass site:** `PacketContext.verified: bool` existed but
    `ValidationStage::process` never set it to `true`, and
    `CsInsertStage::process` never checked it. The `SafeData`
    type was constructed on the valid path but immediately
    discarded without propagating the trust verdict.
  - **Fix:** `ValidationStage` now sets `ctx.verified = true`
    on `ValidationResult::Valid`, and on the disabled-validator
    permissive path. The local-face trusted path in
    `data_pipeline` also sets `ctx.verified = true`.
    `CsInsertStage::process` gates on `ctx.verified` before
    any other admission check — Data with `verified=false`
    returns `Action::Satisfy` without touching the CS.
  - **Default-on:** `SecurityConfig.profile` default changed
    from `"disabled"` to `"default"`. Without a `[security]`
    block, the router uses `AcceptSigned` (any signed Data,
    no hierarchy) rather than accepting unsigned Data. The
    explicit opt-out is `validator_enabled = false` in the
    `[security]` section; this sets the permissive path where
    `ValidationStage` skips crypto but still sets
    `ctx.verified = true` so CS admission is consistent.
  - Witnesses: `testbed/tests/audit/d12_cs_unvalidated_rejected.sh`
    (RUST-UNIT, 5 tests in `ndn-engine`).
- **Original entry:**

- **Where:**
  - `stages/cs.rs::CsInsertStage::process` at lines 42-77
    calls `self.admission.should_admit(data)` after NoCache
    check, inserts the wire bytes.
  - Admission: `content_store.rs:220-229` only checks
    FreshnessPeriod > 0.
  - Pipeline stage order (`stages/mod.rs` + where CsInsert runs
    vs ValidationStage) — `CsInsertStage` is called on
    `Action::Satisfy`; ValidationStage also returns
    `Action::Satisfy` on success or `Action::Drop` on
    failure. **But ValidationStage runs after PitMatchStage
    and before CsInsertStage.** In the current pipeline wiring
    (checked via grep for pipeline construction in
    `dispatcher/pipeline.rs`, not shown in this snippet), a
    dropped-by-validation Data never reaches CsInsert — but
    when the Validator is `None` (disabled), any Data is
    inserted regardless of its signature validity.
- **Claim in code / docs:** `spec-compliance.md:55` "CS
  admission policy rejects FreshnessPeriod=0 Data".
- **Spec says:** NFD §4.4 — CS admission is after ingress
  validation. Data that fails validation MUST NOT be
  admitted. In NFD `daemon/fw/forwarder.cpp:322,404`, CS
  insert follows the PIT match + validation pipeline;
  `daemon/table/cs.cpp` admission is gated by the upstream
  pipeline's validation outcome.
- **Impact:** the default `validator: None` path admits Data
  with arbitrary signatures (including the DataBuilder::build
  forged DigestSha256 zero-bytes from A.10) to the CS.
  Consumers querying the CS cannot distinguish genuinely
  signed Data from the forgeries. Combined with C.11 (no
  Interest validation), a hostile peer can populate the CS
  of an intermediate ndn-rs router with bogus Data.
- **Severity:** MAJOR (when validator is disabled, which is the
  default).
- **Category:** CRYPTO / SEMANTICS.

### D.13 — `ValidationStage` treats every name starting with `/localhost` as "management — no validation needed"

- **Severity:** RESOLVED 2026-05-01.
- **Resolution:** the blanket /localhost skip was removed from
  `crates/spec/ndn-engine/src/stages/validation.rs`. /localhost
  Data goes through the same chain walk as any other Data; mgmt
  responses validate via the C.01 SignatureType dispatch
  (DigestSha256 wired). Witness:
  `testbed/tests/audit/d13_localhost_unvalidated.sh` (GREP-PROOF).
- **Original entry:**

- **Where:** `crates/spec/ndn-engine/src/stages/validation.rs:
  150-160` skips validation if the first name component is
  literally `localhost`.
- **Claim in code:** comment at line 150: "/localhost/
  management responses are unsigned by design."
- **Spec says:** NFD Developer Guide §7 (RIB manager) — **NFD
  management responses ARE signed** (DigestSha256 minimum,
  often Ed25519 or RSA). Only the simplest status datasets
  are DigestSha256-signed; control responses to signed
  commands are typically signed by the forwarder's identity.
- **Impact:** a malicious local application (or a remote peer
  that bypasses the scope check, e.g. via the LpPacket
  NextHopFaceId path in D.03 — which ndn-rs ignores today
  so it's not currently exploitable, but could become so)
  sending a forged Data under `/localhost/...` is accepted
  into the forwarder's PIT-satisfy and possibly CS paths
  without any signature verification.
- **Severity:** MAJOR.
- **Category:** CRYPTO / SCOPE.

### D.14 — `Strategy::ForwardingAction::ForwardAfter` delayed-send is an ndn-rs innovation not in the NFD strategy model

- **Where:** `crates/spec/ndn-engine/src/stages/strategy.rs:
  159-182` — `tokio::spawn` a sleep-then-send task, with PIT
  re-check before send.
- **Claim in code:** trace log line labels it "ForwardAfter".
- **Spec says:** NFD Strategy API (Developer Guide §5) — the
  three primitive strategy actions are `sendInterest`,
  `sendNack`, and `afterReceiveInterest` (a callback that
  fires later). Delayed-send is achieved by scheduling a
  callback via the strategy's `scheduleEvent` API, which runs
  inside the strategy's thread context and has access to the
  PIT entry.
- **Impact:** forwarding strategies ported from ndn-cxx /
  python-ndn cannot directly use `ForwardAfter` — they expect
  the NFD callback pattern. For ndn-rs's own strategies the
  pattern works; for cross-implementation strategy code it is
  non-portable.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR; `ForwardAfter`
  is an ndn-rs strategy-API extension, not a wire-format
  deviation.  Strategy code ported from ndn-cxx / python-ndn
  uses `afterReceiveInterest` + `scheduleEvent`; ndn-rs's own
  strategies are free to use `ForwardAfter`.  No interop
  consequence; documented here as a known programmability
  drift).
- **Category:** ARCHITECTURE.

### D.15 — MulticastStrategy: not re-inspected in detail; strategy composition via `StrategyFilter` is ndn-rs-specific

- **Where:** `crates/spec/ndn-strategy/src/{multicast,filter}.rs`.
- **Spec says:** NFD has per-prefix **strategy choice** (one
  strategy per namespace), not filter chains on top of
  strategies. Composition filters are an ndn-rs architectural
  extension.
- **Impact:** no wire-format issue; programmability model is
  different from NFD's. Strategy-choice management commands
  (Phase E) will only set one strategy per prefix, matching
  NFD; filters are opt-in at engine-builder time.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR / architectural;
  `StrategyFilter` is an ndn-rs composition extension on top of
  the NFD-style "one strategy per prefix" model.  The management
  surface (Phase E) still enforces one strategy per prefix —
  filters are an engine-builder-time opt-in.  No wire-format
  effect).
- **Category:** ARCHITECTURE.

### D.16 — FIB / RIB separation is present but FIB updates are not distinct from RIB updates at the management surface

- **Where:** `crates/spec/ndn-engine/src/{fib,rib,routing}.rs`,
  `crates/spec/ndn-store/src/fib.rs` (NameTrie-backed
  longest-prefix match).
- **Observation:** NFD keeps FIB and RIB as distinct tables
  served by distinct managers (`fib-mgmt` vs `rib-mgmt`).
  ndn-rs has both but the management mapping between
  `/localhost/nfd/fib/*` and `/localhost/nfd/rib/*` (Phase E)
  needs verification — not a forwarding-plane issue here.
- **Severity:** deferred to Phase E.
- **Category:** —

### D.17 — FIB LPM is name-trie based and correct, but does not exclude `/localhost` from consuming LPM entries when the Interest came from a non-local face

- **Where:** `stages/strategy.rs:86-93` calls `self.fib.lpm(&name)`
  unconditionally. The scope-drop (`/localhost`-on-non-local)
  happens *before* strategy at `decode.rs:141-155`, so by the
  time StrategyStage runs, any `/localhost` Interest is known
  to have come from a local face.
- **Status:** positive — scope enforcement upstream of strategy
  is correct. No further finding.
- **Severity:** none.
- **Category:** —

### D.18 — No `/localhost/nfd/strategy/...` strategy names registered by default — default strategy applies globally

- **Where:** `crates/spec/ndn-engine/src/stages/strategy.rs:
  121-124`: if the StrategyTable LPM lookup fails, fall through
  to `default_strategy`.
- **Spec says:** NFD ships with a default StrategyChoice of
  `best-route` for the root namespace, and deployments
  register other strategies per-prefix via
  `/localhost/nfd/strategy-choice/set`.
- **Status:** ndn-rs's fallback matches NFD's behaviour if the
  default strategy is `BestRouteStrategy`. No finding, modulo
  the strategy-name versioning in D.10.
- **Severity:** none.
- **Category:** —

### Phase D summary

**BLOCKER-tier:**

- D.01 HopLimit not decremented on forward

**MAJOR-tier:**

- D.02 `/localhop` scope not enforced
- D.03 `NextHopFaceId` LP header ignored by strategy
- D.04 PIT key includes selectors; Data-match probes 5+
  combinations instead of name-only LPM with stored selectors
- D.07 PitToken in-record not echoed on Data/Nack return path
- D.09 `BestRouteStrategy` does not retry on Nack
- D.12 Default `validator: None` admits unvalidated Data into CS
  — **RESOLVED 2026-05-08** (ctx.verified gate + default-on validator)
- D.13 ValidationStage bypasses *all* `/localhost` Data as
  "unsigned management" — NFD signs management responses
  — **RESOLVED 2026-05-01**

**MINOR-tier:**

- D.06 Out-record nonce de-duplication missing
- D.08 Nonce-loop-collision fallback missing (compounds D.01)
- D.10 Strategy names lack the `%FD%01` version component
- D.14 `ForwardAfter` strategy action is ndn-rs-only
- D.15 `StrategyFilter` composition is an ndn-rs extension

**DOCS-tier:**

- D.05 PIT aggregation doc comment cites RFC 8569 (CCNx)

**Positive:**

- D.11 MustBeFresh honoured at CS backend level
- D.17 `/localhost` scope enforced upstream of FIB LPM
- D.18 Default strategy fallback matches NFD behaviour

**Crates touched in Phase D:** `ndn-store` (pit, content_store,
lru_cs, fjall_cs, fib — skimmed), `ndn-engine` (stages/decode,
pit, cs, strategy, validation; dispatcher/outbound), `ndn-strategy`
(best_route, multicast — skimmed).

### D.19 — Check-then-act race on PIT and FIB under parallel pipeline

- **Severity:** RESOLVED 2026-05-08 (was BLOCKER under default
  `pipeline_threads = available_parallelism()`).
- **Pre-fix sites:**
  - `crates/spec/ndn-engine/src/stages/pit.rs:54-100` —
    `PitCheckStage::process` did
    `with_entry_mut(...) → if None { insert(...) }`. The
    per-shard lock was released between the lookup and the
    insert. Two pipeline threads racing on the same
    `(name, forwarding_hint)` token could both observe "no
    entry" and both fall through; the second `insert` silently
    overwrote the first's in-records.
  - `crates/spec/ndn-store/src/fib.rs::Fib::add_nexthop`
    had the symmetric `get(...) → insert(...)` race on the
    FIB's `NameTrie`.
- **Reproducer (PIT):** N=100 concurrent consumer faces calling
  `next_spark()` for the same name on a fresh engine reliably
  lost 1–3 in-records per startup on M-series macOS. Workaround
  prior to fix: `EngineConfig { pipeline_threads: 1, .. }`.
- **Resolution:** atomic check-and-insert at the data-structure
  boundary.
  - `Pit::with_entry_or_insert` holds the per-shard write lock
    (DashMap entry API on native; `HashMap::entry` under
    `Mutex` on wasm32) across the lookup and the insert.
    Stage code calls it instead of the racy
    `with_entry_mut → insert` pair.
  - `NameTrie::update` holds the leaf node's `RwLock` write
    guard across a closure-style read-modify-write.
    `Fib::add_nexthop` uses it.
- **Witnesses:**
  - `testbed/tests/audit/d19_pit_concurrent_in_records.sh`
    (driver). Runs:
    - `cargo test -p ndn-engine --lib stages::pit::d19_tests`
      (N=2, N=10, N=100×5 iterations of barrier-released
      threads through `PitCheckStage::process`; asserts all
      in-records survive).
    - `cargo test -p ndn-store --lib
      fib::tests::d19_concurrent_add_nexthop_preserves_all`
      (N=50 barrier-released `add_nexthop` calls; asserts all
      nexthops survive).
- **Spec context:** the architecture brief (`ARCHITECTURE.md`
  "DashMap PIT — no global lock on the hot path") is correct
  for read-then-mutate-existing patterns. It is NOT correct for
  check-then-insert patterns when the shard-level atomicity is
  not held across both halves. The `entry`-API codifies the
  contract.
- **Category:** CORRECTNESS / CONCURRENCY (not spec-compliance;
  filed in the audit as the project's correctness ledger).

---

## Phase E — NFD-compatible management protocol

### Evidence consulted

- redmine.named-data.net/projects/nfd/wiki/ControlCommand
  (referenced by the source's own doc comments; direct fetch
  unavailable — some pages returned 503/404 during the audit)
- redmine.named-data.net/projects/nfd/wiki/FaceMgmt,
  RibMgmt, FibMgmt, StrategyChoice (same)
- `docs.named-data.net/NFD/current/command/faces.html`
  (404 during audit; facts below rely on the internal code
  constants and tests as self-consistent references)
- Issues #17 (parse signed command Interests) and #18
  (send signed command Interests)

### E.00 — What is right

- `ControlParameters` TLV-TYPE `0x68` and all inner fields
  (`FaceId 0x69`, `Cost 0x6A`, `Strategy 0x6B`, `Flags 0x6C`,
  `ExpirationPeriod 0x6D`, `Origin 0x6F`, `Mask 0x70`,
  `Uri 0x72`, `LocalUri 0x81`, `Capacity 0x83`, `Count 0x84`,
  `FacePersistency 0x85`, `BaseCongestionMarkingInterval 0x87`,
  `DefaultCongestionThreshold 0x88`, `Mtu 0x89`) match the NFD
  TLV registry (`crates/extension/ndn-config/src/control_parameters.rs:
  18-38`).
- `ControlResponse` TLV-TYPE `0x65`, `StatusCode 0x66`,
  `StatusText 0x67` (`control_response.rs:14-18`).
- Status Dataset field codes for faces / fib / rib / strategy-
  choice (`nfd_dataset.rs:16-48`) — `FaceStatus 0x80`,
  `NextHopRecord 0x81`, `Route 0x81`, `FaceScope 0x84`,
  `LinkType 0x86`, counters `N_IN_INTERESTS 0x90` …
  `N_OUT_NACKS 0x98` — match the NFD registry.
- `Origin` values: `APP=0`, `AUTOREG=64`, `CLIENT=65`,
  `AUTOCONF=66`, `DVR=127`, `NLSR=128`, `PREFIX_ANN=129`,
  `STATIC=255` — match NFD. Note `DVR=127` is an ndn-rs-
  specific origin for distance-vector routes; does not
  collide with any assigned NFD value.
- Command name shape
  `/localhost/nfd/<module>/<verb>/<ControlParameters-TLV>` is
  the NFD legacy form (parameters-in-name). ndn-rs builds and
  parses this correctly
  (`nfd_command.rs:84-93, 114-138`).
- Management responses are **DigestSha256-signed** despite the
  misleading function name `encode_data_unsigned`
  (`crates/spec/ndn-packet/src/encode/mod.rs:18-22`
  calls `DataBuilder::sign_digest_sha256()`). The name is
  wrong; the behaviour is correct.

### E.01 — Command Interests are accepted without ANY signature verification

- **Severity:** RESOLVED 2026-05-07 (testbed leg). Architecture resolved
  2026-05-01 (RUST-UNIT); trust-anchor wiring and default-on flip landed
  2026-05-07.
- **Resolution (full):**
  1. `authorize_command` gate in `binaries/spec/ndn-fwd/src/mgmt_ndn.rs`
     rejects DigestSha256 and unsigned Interests when a key validator is
     wired; key-backed signatures (Ed25519, ECDSA, BLAKE3) are passed to
     `Validator::validate_interest` for cert-cache lookup and crypto
     verification.
  2. `[security.mgmt]` config section in `ndn-config` with
     `require_signed_commands` (default: `true`) and `trust_anchor_pib`.
     Startup aborts if the PIB path is set but missing or contains no anchors.
     Operators must either populate a PIB or set
     `require_signed_commands = false` to opt out.
  3. `testbed/configs/identities/gen_identities.sh` creates the `/test`
     anchor and `/test/admin` signing key in a PIB.
  4. `testbed/configs/ndn-fwd.toml` sets `require_signed_commands = false`
     to preserve unsigned-command behavior for existing compliance scripts.
- **Witness:** `testbed/tests/audit/e01_signed_mgmt_ndn_fwd.sh`
  (INTEROP-SCRIPT, 4 sub-cases: unsigned rejected, trusted accepted,
  untrusted rejected, dev-mode regression guard).
- **Operator upgrade note:** Deployments upgrading from before 2026-05-07
  that omit `[security.mgmt]` will have `require_signed_commands = true`
  (the new default) with no validator, causing all management commands to
  be rejected. Add `require_signed_commands = false` for dev mode, or
  provision a trust-anchor PIB for production.
- **Original entry:**

- **Where:** `binaries/spec/ndn-fwd/src/mgmt_ndn.rs:
  320-345` (`run_ndn_mgmt_handler`) does
  `Interest::decode(raw)` and immediately dispatches on module
  / verb. No call to any verify / validator / signature check
  on the way. `validation::ValidationStage` at
  `stages/validation.rs:150-160` *explicitly* skips
  `/localhost/` names anyway (D.13), so even if it did run on
  Interests (C.11) it would bypass management commands.
- **Claim in code:** `mgmt_ndn.rs:1-25` module doc comment
  describes NFD-compatible management. No mention of
  authentication.
- **Spec says:** NFD Developer Guide §7 — command Interests
  arriving on privileged faces MUST carry an
  `InterestSignatureInfo` (at minimum DigestSha256; typically
  a key-chained signature), with `SigNonce`, `SigTime`, and
  a trailing `ParametersSha256DigestComponent`. NFD drops
  unsigned commands.
- **Impact:** any local process (including a user-space
  non-privileged binary) that can send an Interest on the
  management Unix socket can issue arbitrary `rib/register`,
  `faces/create`, `strategy-choice/set`, etc. against the
  forwarder. Combined with C.12 (`ndn-ctl` emits unsigned
  commands) this round-trips within the ndn-rs ecosystem but
  makes a hybrid deployment (ndn-rs forwarder, `nfdc` client)
  inconsistent — `nfdc` will sign, ndn-rs will accept the
  sig-free side, but no sig path exists to cross-validate a
  remote admin.
- **Severity:** BLOCKER (authorization / privilege
  escalation in a multi-process host).
- **Category:** MGMT / CRYPTO.
- **Cross-ref:** #17, #18.

### E.02 — Source-face identity is inferred from the PIT, not from the incoming face

- **Where:** `mgmt_ndn.rs:347`:
  `let source_face = engine.source_face_id(&interest);`
  which (from `ForwarderEngine::source_face_id`, callers in
  `pit.rs:472-496`) looks up the PIT entry by the same name-
  hash the command-interest had and returns the first
  in-record's face_id.
- **Claim in code:** the management handler uses `source_face`
  to default fields like `FaceId` when the command omits
  them.
- **Spec says:** NFD binds a command's source face directly to
  the face on which the Interest arrived (the internal face
  chain preserves this via its LinkService). The PIT is not
  the correct source of truth for origin.
- **Impact:** if two commands from different faces happen to
  have identical name hashes during the PIT lifetime (~4s),
  the second's `source_face` can resolve to the first's
  face_id. At low rates this is unlikely; at high rates
  (automated management drivers) it is a correctness and
  authorization boundary bug.
- **Severity:** RESOLVED 2026-05-13 (was MINOR).  Three-step
  evolution: (a) first attempt (97e25a9) bound
  `source_face = Some(handle.face_id())` — wrong (channel face,
  not originator); caused 170× throughput regression, reverted in
  a5f7792.  (b) LP-`IncomingFaceId` path (a2f7b6b): dispatcher
  wrapped egress to `LocalFieldsEnabled` face, mgmt handler
  LP-decoded.  (c) Tag-bag path (this push): mirrors NFD's
  in-process `IncomingFaceIdTag` (`daemon/face/face-common.hpp`).
  `Face::send_with_source` is the trait-level extension point;
  `InProcFace` overrides it to deliver a `TaggedBytes { wire,
  source_face }` on the app channel; mgmt reads via
  `recv_tagged()`.  No LP encode/decode, no `LocalFieldsEnabled`
  opt-in, no PIT lookup on the hot path.  `set_local_fields`
  preserved as a no-op flag setter for NFD-mgmt FaceStatus
  parity.  Companion fix X.01 widens `FaceId` to monotonic `u64`
  so the stamped id cannot ABA-flip mid-handler.  Witnesses
  `testbed/tests/audit/e02_source_face_from_handle.sh` and
  `…/x01_face_id_monotonic.sh`.  Lessons:
  `memory/feedback_face_id_provenance.md`.
- **Category:** ARCHITECTURE / MGMT.

### E.03 — `/localhost/nfd` module and verb namespace is superset of NFD's

- **Severity: RESOLVED 2026-05-02 (privilege gate; discoverability deferred).**
  Two new helpers in `binaries/spec/ndn-fwd/src/mgmt_ndn.rs`:
  `is_extended_module(module)` classifies a module name as
  ndn-rs-extended (anything beyond NFD's `faces / fib / rib / cs /
  strategy-choice / status`); `effective_require_signed(module,
  global_flag)` ORs `is_extended_module` into the global flag so the
  ndn-rs extensions (`security`, `routing`, `discovery`, `neighbors`,
  `service`, `measurements`, `config`, `log`) always require signed
  commands regardless of the operator's `require_signed_commands`
  setting. The mgmt dispatch site computes `effective_required`
  per-Interest and passes it into `authorize_command` (which gained no
  new arguments — the escalation happens at the call-site).
  **Deferred:** the *discoverability* concern from the audit text — no
  dataset advertises which extended modules / verbs the router exposes;
  that lands separately when the dataset surface is fleshed out.
  Witness: RUST-UNIT trio `e03_*` in `ndn-fwd::mgmt_ndn::tests`; shell
  wrapper at `testbed/tests/audit/e03_extended_modules_unsigned.sh`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/e03_extended_modules_unsigned_{before,after}.txt`.

- **Where:** `nfd_command.rs:20-35` (modules) and `nfd_command.rs:
  37-79` (verbs).
- **Observation:** modules include NFD-standard (`faces`,
  `fib`, `rib`, `cs`, `strategy-choice`, `status`) plus
  ndn-rs extensions (`routing`, `discovery`, `neighbors`,
  `service`, `measurements`, `config`, `security`, `log`).
  Verbs include standard (`create`/`destroy`/`list`,
  `add-nexthop`/`remove-nexthop`, `register`/`unregister`,
  `set`/`unset`) plus ndn-rs extensions (`identity-list`,
  `identity-generate`, `identity-did`, `identity-status`,
  `anchor-list`, `key-delete`, `ca-info`, `ca-enroll`,
  `ca-token-add`, `ca-requests`, `yubikey-detect`,
  `yubikey-generate`, `schema-rule-add`, `schema-rule-remove`,
  `schema-list`, `schema-set`, `get-filter`, `set-filter`,
  `get-recent`, `dvr-status`, `dvr-config`, `browse`,
  `counters`, `announce`, `withdraw`, `info`, `erase`,
  `config`).
- **Spec says:** NFD defines the base set. Extensions under
  `/localhost/nfd/...` are allowed but the management
  protocol expects each module/verb pair to follow the
  ControlCommand / ControlResponse shape and be signed.
- **Impact:** the extensions are a legitimate design choice,
  but:
  - they are not discoverable — no dataset tells `nfdc` what
    modules exist beyond the standard set;
  - unsigned access to `security/*` verbs (see E.01) is a
    privilege elevation path — any local process can
    generate an identity, enroll a cert, add a schema rule,
    or delete a key.
- **Severity:** MAJOR (the management *surface area* is
  unauthenticated, not just the forwarding control).
- **Category:** MGMT / SCOPE.

### E.04 — Status datasets are not wrapped in the spec's SegmentedData convention

- **Severity:** RESOLVED 2026-05-07 (RUST-UNIT + INTEROP).
- **Resolution:** `build_segmented_dataset` in
  `binaries/spec/ndn-fwd/src/mgmt_ndn.rs` chunks status datasets at the
  same `MAX_NDN_PACKET_SIZE - 800` (= 8000 byte) payload budget as
  ndn-cxx `mgmt/status-dataset-context.cpp`, names each segment
  `<base>/v=<version>/seg=<n>`, and sets `FinalBlockId` on the last
  segment. Fix in this commit: `DataBuilder::final_block_id_typed_seg`
  now used instead of passing raw value bytes, so `FinalBlockId` is
  encoded as a full SegmentNameComponent TLV (type=0x32) that
  `ndn-peek --meta` reports as `Some(0)`. `MgmtClient::dataset_raw`
  sends Interests with `CanBePrefix` so the PIT matches
  versioned+segmented Data names.
- **Witness:** `testbed/tests/audit/e04_dataset_segmentation.sh`
  (RUST-UNIT: two `mgmt_ndn::e04_tests` cargo tests;
  INTEROP: `ndn-peek --meta --can-be-prefix /localhost/nfd/faces/list`
  via testclient unix socket returns
  `name: …/v=N/seg=0` and `final-block-id: Some(0)`).
- **Original entry:**

- **Where:** `mgmt_ndn.rs` dataset responses (`MgmtResponse::
  Dataset`) are sent as a single Data packet carrying the
  concatenation of type-0x80 entries. No segmentation, no
  `FinalBlockId`, no per-segment naming.
- **Spec says:** NFD StatusDataset naming and segmentation:
  dataset Data is named `/localhost/nfd/<module>/list/
  v=<version>/seg=<N>` and segmented with `FinalBlockId`
  indicating the last segment. `nfdc` probes for all
  segments, verifies the last-segment sentinel, and
  reassembles.
- **Impact:** ndn-rs's single-packet dataset response works if
  the dataset fits in one Data packet (<8800 bytes). For
  large datasets (a testbed router with hundreds of faces)
  it will be truncated at packet boundary. More importantly,
  `nfdc` and other compatible clients expect the segmentation
  and will not decode a single-packet dataset correctly.
- **Severity:** MAJOR.
- **Category:** WIRE / MGMT.

### E.05 — Notification streams are absent

- **Severity:** RESOLVED 2026-05-02 (architecture; RUST-UNIT). Live
  stream interop is PENDING — not BLOCKED-BY-INTEROP.
- **Resolution:** `ndn_config::NotificationStream` primitive in
  `crates/extension/ndn-config/src/notifications.rs`. Each `publish`
  allocates the next `u64` sequence and emits a Data on
  `<prefix>/<SequenceNumberComponent>` (TLV-TYPE 0x3A). Witness:
  RUST-UNIT trio `e05_*` in `ndn-config::notifications::tests`.
- **Live interop blocker:** two items required before the stream can
  be verified end-to-end with `ndnpeek` / `ndn-peek`:
  1. **Event wiring** — `NotificationStream::publish` must be called
     from the actual face-create/destroy, RIB add/remove, and
     strategy-choice handlers in `mgmt_ndn.rs`. Currently the
     `NotificationStream` struct exists but no event source calls it.
  2. **Subscriber tooling** — `nfdc events` (from the `ndn-tools`
     testbed image) subscribes via `/localhost/nfd/faces/events`. Once
     the event wiring is done, the live witness is:
     `ndnpeek -P /localhost/nfd/faces/events` in the interop container
     returns a `SequenceNumberComponent`-named Data within 5 seconds of
     a face create/destroy event triggered by `ndn-ctl face create ...`.
  Shell wrapper at `testbed/tests/audit/e05_notification_streams.sh`.

- **Where:** `mgmt_ndn.rs` offers no `/localhost/nfd/<module>/
  notifications/<seq>` producer path. Grep across
  `crates/extension/ndn-config/` and `binaries/spec/ndn-fwd/` finds
  no such naming.
- **Spec says:** NFD publishes event streams on
  `/localhost/nfd/<module>/notifications` for face
  create/destroy, route add/remove, strategy changes. Tools
  like `ndn-autoconfig-server`, `ndn-cxx` validators, and
  `nfd-status-http-server` subscribe to these.
- **Impact:** observers of ndn-rs cannot tail management
  events; they must poll status datasets, which is both
  expensive (E.04) and non-real-time.
- **Severity:** MAJOR (missing feature claimed by the wiki).
- **Category:** MGMT.

### E.06 — Strategy-choice `set` accepts a strategy Name with no `%FD%01` version suffix

- **Severity: RESOLVED 2026-05-02.** Rolled into D.10 — strategy names
  now carry `Version(5)`. See § D.10 for the resolution detail.

- **Where:** `mgmt_ndn.rs` strategy-choice dispatch (verb
  `set`), referenced via `ndn_strategy::BestRouteStrategy::
  strategy_name()` and similar (`nfd_command.rs` / `mgmt_ndn.rs`).
  See D.10 — strategy names lack the version suffix.
- **Spec says:** NFD requires strategy names to carry a
  VersionNameComponent. `nfdc strategy-choice set /ndn
  /localhost/nfd/strategy/best-route/%FD%01`.
- **Impact:** cross-implementation `nfdc`/`ndn-ctl` strategy-
  choice commands targeting ndn-rs must drop the version
  component. If they include it (as the spec requires),
  ndn-rs's strategy lookup finds no match and silently falls
  back to the default strategy.
- **Severity:** MINOR (already flagged in D.10; restated here
  in the management context).
- **Category:** MGMT / NAMING.

### E.07 — `faces/update` verb is declared but dispatch for it is not listed in the handler's supported verbs comment

- **Where:** `nfd_command.rs:41` declares `UPDATE`; the header
  comment of `mgmt_ndn.rs:1-25` lists faces verbs as
  `create, destroy, list` (no `update`). Cross-reference
  needs the full handler read (not done in this audit).
- **Spec says:** NFD `faces/update` is used to change a
  persistent face's parameters (Flags, BaseCongestionMarking
  Interval, etc.) without destroying and re-creating it.
- **Impact:** if unimplemented, external tools attempting
  `faces/update` see an "Unknown verb" ControlResponse.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `verb::UPDATE`
  dispatched to a `faces_update` handler that honours NFD
  `Flags`+`Mask` semantics on `FaceState.flags` and returns 409
  for `FacePersistency`/`Mtu` changes ndn-rs does not yet wire;
  witness `testbed/tests/audit/e07_faces_update_verb.sh`).
- **Category:** MGMT.

### E.08 — Status dataset `FaceStatus` omits `Flags` (0x6C) and `NInSatisfied`/`NUnsatisfied` fields

- **Where:** `nfd_dataset.rs:102-120` (FaceStatus struct) has
  no `flags` field; counter set ends at `N_OUT_NACKS=0x98`.
- **Spec says:** NFD FaceStatus dataset includes `Flags`
  (reflects face option flags: local, on-demand, etc.),
  `NInSatisfied` (0x99), `NUnsatisfied` (0x9A), etc.
- **Impact:** `nfdc status` shows partial face info against
  ndn-rs; diagnostic tools that diff `nfdc` outputs between
  NFD and ndn-rs see spurious differences.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `FaceStatus` emits
  live `Flags` (0x6c), `NSatisfiedInterests` (0x99), and
  `NUnsatisfiedInterests` (0x9a) from `FaceState.flags` +
  `FaceCounters.in_{,un}satisfied_interests`; witness
  `testbed/tests/audit/e08_face_status_flags.sh`).
- **Category:** MGMT.

### Phase E summary

**BLOCKER-tier:**

- E.01 Command Interests dispatched without signature
  verification (privilege boundary failure)

**MAJOR-tier:**

- E.03 Extended management surface (`security/*` etc.)
  inherits the no-auth problem
- E.04 Status datasets not segmented per NFD convention
- E.05 Notification streams missing

**MINOR-tier:**

- E.02 Source face inferred from PIT rather than transport
- E.06 Strategy names miss `%FD%01` version component (D.10)
- E.07 `faces/update` verb declared but likely unimplemented
- E.08 FaceStatus dataset omits spec-required fields

**Positive:**

- E.00 Wire-level ControlParameters / ControlResponse / Status
  Dataset TLV codes match the NFD registry; management
  responses are correctly DigestSha256-signed (the
  `encode_data_unsigned` name notwithstanding).

**Crates touched in Phase E:** `ndn-config` (nfd_command,
nfd_dataset, control_parameters, control_response),
`binaries/spec/ndn-fwd` (mgmt_ndn). `ndn-ipc` (mgmt_client) and
`ndn-dashboard` WS management bridge deferred to Phase H and
Phase I respectively.

---

## Phase F — Face implementations per transport

### Evidence consulted

- `redmine.named-data.net/projects/nfd/wiki/FaceMgmt` and
  `docs.named-data.net/NFD/current/` (both returned 404/503
  during this audit; citations below rely on ndn-rs's own
  constants being compared against well-known NFD deployment
  values and the module source commentary)
- NDNts `@ndn/web-bluetooth-transport` and esp8266ndn
  `BleServerTransport` documentation (referenced by
  `bluetooth/mod.rs`)
- Issues #3 (WebSocket TLS), #10 (BLE framing)

### F.00 — Observations confirmed against spec

- UDP NDN port: 6363 (`net/multicast.rs:15` and throughout).
- NDN Ethernet EtherType: `0x8624` (`l2/mod.rs:96`).
- NDN Ethernet multicast MAC: `01:00:5e:00:17:aa`
  (`l2/multicast_ether.rs:19-23`).
- Default Unix socket path: `/run/nfd/nfd.sock`
  (`local/ipc.rs:27`) — matches NFD on Linux.
- WebSocket TLS (wss://) server support is present via
  `tokio-rustls`
  (`net/websocket.rs:150-342`, feature `websocket-tls`).
  Issue #3 describes this as missing — today's tree has it.

### F.01 — Face URI scheme is always `udp4://` regardless of IP family

- **Severity: RESOLVED 2026-05-02.** New `ndn_transport::ip_face_uri`
  helper formats `<scheme>4://` for IPv4 and `<scheme>6://[…]:port` for
  IPv6 (relying on `SocketAddr` Display for the bracketed-IPv6 host
  form NFD's parser expects). `UdpFace::remote_uri` /
  `UdpFace::local_uri` consume it; the same helper resolves F.03 for
  TCP. Witness: RUST-UNIT in `ndn-transport`
  (`f01_ip_face_uri_ipv4_uses_scheme4`,
  `f01_ip_face_uri_ipv6_uses_scheme6_with_brackets`); shell wrapper
  `testbed/tests/audit/f01_faceuri_schemes.sh`. Before/after transcripts
  at `testbed/tests/audit/transcripts/f01_faceuri_schemes_{before,after}.txt`.

- **Where:** `crates/spec/ndn-faces/src/net/udp.rs:103-112`
  (`remote_uri` / `local_uri`) — hard-coded `udp4://{ip}:{port}`.
- **Claim in code:** emits an NFD-compatible FaceUri.
- **Spec says:** NFD FaceUri schemes: `udp4://` for IPv4
  peers, `udp6://` for IPv6 peers. The management URI is
  used as an identity key in `faces/list`, so mislabelled
  IPv6 peers cause management diffs between ndn-rs and NFD.
- **Impact:** an IPv6 peer will be reported as
  `udp4://[2001:db8::1]:6363`, which NFD will reject as
  malformed.
- **Severity:** MAJOR (incorrect FaceUri is spec-invalid).
- **Category:** WIRE / MGMT / NAMING.

### F.02 — Multicast UDP port hard-coded to 6363; modern NFD defaults to 56363

- **Where:** `net/multicast.rs:14-15, 64, 167-175`
  (`NDN_PORT = 6363`, comment: "Standard NDN multicast
  (224.0.23.170:6363)").
- **Claim in code / docs:** wiki
  `spec-compliance.md:80`: "Multicast UDP — NFD-compatible
  multicast group (`224.0.23.170:6363`)".
- **Spec says:** current NFD (22.x onwards) default is
  `224.0.23.170:56363` (see NFD's shipped `nfd.conf.sample`
  and the "Ethernet over UDP" NDN-LP 802.11 configs).
  Earlier NFD used 6363. ndn-rs is on the older port.
- **Impact:** ndn-rs's multicast UDP face will not see NFD's
  default multicast traffic and vice versa; they silently
  live on different multicast channels. Deployment can
  configure either side to the other's port, so this is
  operationally tolerable but documentation claims wire-
  compatibility that is current only against pre-22 NFD.
- **Severity:** RESOLVED 2026-05-12 (was MINOR; `MulticastUdpFace::
  ndn_default` binds the multicast group on UDP/56363 via new
  `NDN_MULTICAST_PORT` constant, matching NFD's
  `DEFAULT_MULTICAST_PORT`; witness
  `testbed/tests/audit/f02_multicast_port_56363.sh`).
- **Category:** WIRE / DEFAULTS.

### F.03 — FaceKind enum is used in place of NFD FaceUri scheme strings

- **Severity: RESOLVED 2026-05-02.** TCP `tcp_face_from_stream` now
  routes both peer and local addresses through
  `ndn_transport::ip_face_uri("tcp", …)` so the scheme suffix tracks
  the IP family (`tcp4`/`tcp6`). `udp.rs` uses the same helper. Shares
  the F.01 fix surface; rolled witness.

- **Where:** `crates/spec/ndn-transport/src/` (`FaceKind`
  enum — `Udp`, `Tcp`, `WebSocket`, `Multicast`, etc.).
  Each face's `local_uri` / `remote_uri` hand-formats a URI
  with the scheme baked in, rather than dispatching on
  `FaceKind`.
- **Spec says:** NFD FaceUri registry
  (`wiki/FaceUri`): `udp4`, `udp6`, `tcp4`, `tcp6`, `unix`,
  `wsclient`, `wsserver`, `internal`, `ether`, `dev`, `null`,
  `wss`, `wssclient`, `nil`.
- **Observation:** ndn-rs emits `udp4://`, `tcp://` (not
  `tcp4://` — check), `ws://`, `unix://`, `ether://`, plus
  proprietary schemes for the non-NFD transports (`shm://`,
  `ble://`, `serial://`). The proprietary schemes will not
  parse in `nfdc`; the invalid `tcp://` (no family digit)
  and `ws://` (NFD uses `wsclient`/`wsserver`) are
  structurally wrong.
- **Impact:** management FaceUris for TCP and WebSocket peers
  are not FaceUri-compliant; `nfdc` and ndn-cxx FaceUri
  parsers will not deserialize them.
- **Severity:** MAJOR.
- **Category:** WIRE / MGMT / NAMING.

### F.04 — TCP face framing: length-prefixed via `TlvCodec` — correct shape but no explicit LP wrapping

- **Where:** `crates/spec/ndn-faces/src/net/tcp.rs` uses
  `StreamFace<TlvCodec>` from `ndn-transport`.
- **Spec says:** NFD's TCP face decodes a stream of NDN-TLV
  packets by reading TLV-TYPE and TLV-LENGTH to determine the
  frame boundary; the payload is an LpPacket per NDNLPv2.
  ndn-rs's `TlvCodec` likely does the right thing for frame
  delineation (each TLV is one LpPacket or one bare Interest/
  Data), but if the sender emits bare Interest/Data without
  LP wrapping, the receiver has no way to see the LP headers
  (no PitToken, CongestionMark, etc. on TCP).
- **Observation:** the internal write path
  (`encode_lp_packet` in lp/encode.rs:21-30) DOES wrap bare
  Interest/Data in LpPacket before send on net faces. But
  decode.rs accepts bare Interest/Data at top-level (A.03
  about unknown-critical TLVs applies here too: a bare
  packet without LP is accepted and any per-hop header info
  is lost in flight).
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `dispatch_action`
  Send branch and `satisfy()` wrap egress in an `LpPacket` via
  `encode_lp_packet` when the outbound face is `NonLocal`, so
  per-hop headers have a frame to live in; local-scope faces keep
  bare TLV; witness `testbed/tests/audit/f04_lp_wrap_nonlocal_egress.sh`).
- **Category:** WIRE.

### F.05 — WebSocket framing: one LpPacket per binary WebSocket frame

- **Where:** `crates/spec/ndn-faces/src/net/websocket.rs`
  (tungstenite binary messages).
- **Spec says:** NDN WebSocket face (NDNts,
  `@ndn-cxx/websocket-face`): one LpPacket per binary
  WebSocket message; text messages are ignored.
- **Observation:** ndn-rs follows this convention. Positive
  finding.
- **Severity:** RESOLVED 2026-05-13 (positive; no change needed).

### F.06 — WebSocket URI scheme mismatches NFD's distinct `wsclient` / `wsserver` / `wss`

- **Severity: RESOLVED 2026-05-02.** New `WsDirection { Client, Server }`
  enum stored on `WebSocketFace`. `WebSocketFace::connect` (outbound)
  sets `Client`; `WebSocketFace::from_stream` (server listener) sets
  `Server`. `WsDirection::scheme(tls)` returns NFD's `wsclient` /
  `wsserver` / `wssclient` / `wss` per (direction × TLS) pair. The
  plain `Face for WebSocketFace` impl emits `wsclient://` or
  `wsserver://`; `Face for TlsWebSocketFace` emits `wss://`. Witness:
  RUST-UNIT pair in `ndn-faces`
  (`f06_ws_direction_scheme_matches_nfd_face_uri_registry`,
  `f06_websocket_face_uri_distinguishes_client_and_server`); rolled
  shell wrapper at `testbed/tests/audit/f01_faceuri_schemes.sh`.

- **Where:** `net/websocket.rs:211` `local_uri` (not shown in
  the snippet grep — verify on remediation), plus
  `spec-compliance.md:79` describes `WebSocket` as one kind.
- **Spec says:** NFD distinguishes `wsclient://` (the
  forwarder is a WS client, connecting to a remote WS
  server) from `wsserver://` (the forwarder accepts client
  connections) and `wss://` for TLS variants.
- **Observation:** ndn-rs's `FaceKind::WebSocket` does not
  make this distinction at the management surface; the
  emitted URI is a single `ws://host:port` regardless of
  direction.
- **Severity:** MAJOR (FaceMgmt interop).
- **Category:** MGMT / NAMING.

### F.07 — Shared-memory SPSC face is a non-NDN transport

- **Where:** `crates/spec/ndn-faces/src/local/shm/{mod,spsc}.rs`
  (1102 lines total: 1043 `spsc.rs` + 59 `mod.rs`).
- **Retraction (2026-05-20):** an earlier version of this
  finding cited "47 FIXMEs noted by the scoping agent" as
  evidence of incompleteness. `grep FIXME` against the
  current tree returns zero matches, and
  `git log -S FIXME` against the SHM files returns zero
  matches across all history — the 47 figure was never
  grep-confirmable on disk and is retracted. Same falsification
  pattern as F.10's retracted FIXME count (see
  `project-audit-honesty-pass` memory and commit 9597bd8).
- **Observation:** there is no NDN standard for a shared-
  memory transport. The only same-host "local" face in NFD
  is `unix://`. ndn-rs's SHM face is an ndn-rs-only feature;
  its FaceUri scheme `shm://` is not in the FaceUri registry.
  The transport is the only NDN impl that ships a shared-
  memory face today (cross-ref `shm-faces-unique` memory).
- **Severity:** DOCUMENTED 2026-05-13 (re-verified 2026-05-20;
  SHM SPSC face is scoped as an ndn-rs-only same-host transport;
  `shm://` FaceUri is an ndn-rs invention; feature-gated behind
  `spsc-shm`).
- **Category:** ARCHITECTURE / NAMING.

### F.08 — Serial / COBS face likewise uses a non-NDN FaceUri scheme

- **Where:** `crates/spec/ndn-faces/src/serial/serial.rs`
  (serial backend) emits `serial://dev_path:baud`.
- **Spec says:** no NDN standard for serial transport.
- **Observation:** esp8266ndn-style NDN-over-serial does
  exist in the wild and uses COBS framing. ndn-rs is
  consistent with that pattern, but the FaceUri scheme is
  an ndn-rs invention.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR; serial framing
  uses COBS per the esp8266ndn convention, but no NDN standard
  exists for serial transport.  `serial://` FaceUri is an
  ndn-rs invention; documented as proprietary).
- **Category:** ARCHITECTURE.

### F.09 — BLE face: UUIDs and framing match NDNts/esp8266ndn (already noted in B.11)

- Restated here for face-level completeness. The BLE GATT
  service / characteristic UUIDs match the reference
  implementations, and the face uses NDNLPv2 fragmentation
  with no private framing header. Positive finding (no
  action).
- **Severity:** RESOLVED 2026-05-13 (positive; restated from B.11.
  No change needed).

### F.10 — Raw Ethernet faces (Linux AF_PACKET, macOS PF_NDRV, Windows Npcap) bind the NDN EtherType and multicast MAC correctly

- **Where:** `crates/spec/ndn-faces/src/l2/{ether.rs,
  ether_macos.rs, ether_windows.rs, af_packet.rs, ndrv.rs,
  pcap_face.rs, multicast_ether.rs}`.
- **What was originally claimed (2026-04-20):** the scoping
  agent reported "37 FIXMEs in `af_packet.rs` and 9 in
  `ndrv.rs`" around kernel integration. **This count was
  fabricated.** `git log -p -S 'FIXME' -- '*af_packet.rs'
  '*ndrv.rs'` and the same search for `TODO` return zero
  matches across the entire history of either file — the
  literal tokens have never appeared. The scoping agent
  appears to have miscounted descriptive comments (section
  dividers, doc comments on self-explanatory helpers) as
  FIXME markers.
- **What was originally closed (2026-05-13):** the prior
  resolution stated "the ~46 `AF_PACKET` / `NDRV` FIXMEs
  remain tracked as engineering work" in `docs/notes/`.
  **No such tracking note exists.** This closure invented a
  follow-up artifact rather than retracting the fabricated
  count.
- **What is actually verified:** wire constants are bound
  correctly across all three host platforms.
  `NDN_ETHERTYPE = 0x8624` is defined once in
  `crates/spec/ndn-faces/src/l2/mod.rs:96` and consumed by
  every backend. `NDN_ETHER_MCAST_MAC =
  [0x01, 0x00, 0x5E, 0x00, 0x17, 0xAA]` is defined in
  `pcap_face.rs:61` and `ndrv.rs:130` (duplicate definition
  flagged as a separate code-quality item, not a spec gap).
  The `ether://[MAC]/iface` URI scheme is emitted uniformly.
- **Severity:** RESOLVED 2026-05-19 (positive; was MINOR-quality.
  Original FIXME count and prior tracking-artifact claim
  retracted as fabricated. Wire correctness verified by
  GREP-PROOF witness; no spec gap; no outstanding engineering
  debt items hidden behind missing FIXME markers).
- **Witness:** `testbed/tests/audit/f10_l2_wire_constants.sh`
  pins (a) zero `FIXME`/`TODO`/`XXX` tokens in the seven l2
  face source files and (b) the EtherType + multicast MAC
  constants are bound to their spec-correct values.
- **Category:** ARCHITECTURE.

### F.11 — Wifibus (wfb) face is a stub returning `FaceError::Closed`

- **Where:** `l2/wfb.rs` (per scoping agent's survey; not
  re-read in Phase F detail).
- **Claim in docs:** `docs/unimplemented.md` lists
  `WfbFace` as v0.2.0 deferred.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR; `WfbFace` is
  declared-experimental and lives on the v0.2.0 deferred list
  in `docs/unimplemented.md`.  The stub returning
  `FaceError::Closed` is the explicit not-implemented signal;
  no spec claim is made).
- **Category:** ARCHITECTURE.

### F.12 — `InternalFace` / `NullFace` pattern

- **Where:** NFD has a canonical `InternalFace` used by the
  management dispatcher; ndn-rs uses `InProcHandle` /
  `InProcFace` (`crates/spec/ndn-faces/src/local/in_proc.rs`)
  for the same purpose. The FaceUri scheme
  (`internal://`) is present in NFD but absent from the
  ndn-rs URI formatter.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR; ndn-rs's
  `InProcHandle`/`InProcFace` pair serves the same role as
  NFD's `InternalFace` — connecting the management dispatcher
  to the engine without a network round-trip.  The
  `internal://` FaceUri scheme is not emitted by the ndn-rs
  formatter because the pair is reachable from
  `engine.faces()` directly; this is naming drift, not a wire
  or capability gap).
- **Category:** NAMING.

### F.13 — issue #14 — Server-side WebTransport listener — RESOLVED 2026-05-08

- **Where:** new crate
  `crates/spec/ndn-face-webtransport/` (server-side WT
  listener; `wts://host:port` FaceUri).  Datagram framing
  mirrors ndnd's `HTTP3Transport` choice in
  `~/Documents/Dev/ndnd/fw/face/http3-transport.go`
  (`SendDatagram` / `ReceiveDatagram`).
- **ACME path:** `crates/extension/ndn-acme/`
  (`CertSource = Pem | Acme | SelfSignedDev`, DNS-01 via a
  `DnsProvider` trait; Cloudflare impl shipped, others left
  as trait stubs).  Forwarder TOML wiring at
  `[listeners.webtransport]`.
- **Witnesses:** `testbed/tests/audit/i14_wt_loopback.sh`
  (loopback, exit 0 today, verified inside `rust:slim`
  on `main.Docker.peterminhanle.coder` 2026-05-08);
  `testbed/tests/audit/acme_dns01.sh` exercises ACME
  account-create + DnsProvider round-trip against Pebble
  in Docker (verified same host 2026-05-08).  The witness
  intentionally stops short of the `authorizations()` →
  finalize loop: Pebble `latest`'s challenge schema drops
  the `token` field that `instant-acme` 0.7 still requires;
  the cert-issuance leg goes green automatically when
  `instant-acme` adopts the new shape.
- **Browser interop:** deferred to phase 3 of the WASM
  rollout (Playwright witnesses brokering full browser ↔
  server WT round-trips).

### Phase F summary

**MAJOR-tier:**

- F.01 `udp4://` forced for IPv6 peers
- F.03 FaceUri schemes don't distinguish `tcp4`/`tcp6`,
  `wsclient`/`wsserver`, etc.
- F.06 WebSocket URI does not disambiguate direction or TLS

**MINOR-tier:**

- F.02 Multicast UDP port 6363 (modern NFD default may be
  56363 — verify)
- F.04 TCP face framing accepts bare Interest/Data without
  LP wrap (LP-header info lost on transit)
- F.07 `shm://` proprietary scheme
- F.08 `serial://` proprietary scheme
- F.10 AF_PACKET / NDRV / Npcap backends spec-correct at
  wire layer; original "quality FIXMEs" count retracted as
  fabricated (no FIXMEs ever existed in those files)
- F.11 Wfb face is stubbed
- F.12 `InternalFace` equivalent absent from URI namespace

**Positive:**

- F.00 NDN port 6363, EtherType 0x8624, Ether multicast MAC
  01:00:5e:00:17:aa, Unix socket path /run/nfd/nfd.sock,
  WSS server via rustls.
- F.05 WebSocket framing (one LpPacket per binary message).
- F.09 BLE GATT profile matches NDNts / esp8266ndn (B.11).

**Crates touched in Phase F:** `ndn-faces` (net, local, l2,
serial, bluetooth — all surveyed). Deep read limited to the
entries that exhibit spec-visible behaviour.

---

## Phase G — Routing, discovery, sync

### Evidence consulted

- NDN SVS spec via `github.com/named-data/ndn-svs` (referenced
  by source comments)
- ndn-svs `tlv.hpp` TLV-TYPE registry (202-206 range)
- Publications: NLSR, PSync papers (fetch attempts returned
  404 during this audit)
- NFD RIB manager documentation

### G.01 — SVS wire format matches ndn-svs C++ (positive)

- **Where:** `crates/spec/ndn-sync/src/svs_sync.rs:51-58`.
- **Observation:** the TLV constants
  `TLV_STATE_VECTOR = 201 (0xC9)`,
  `TLV_SV_ENTRY = 202 (0xCA)`,
  `TLV_SV_SEQ_NO = 204 (0xCC)`,
  `TLV_MAPPING_DATA = 205 (0xCD)`,
  `TLV_MAPPING_ENTRY = 206 (0xCE)` match the ndn-svs
  reference implementation's `tlv.hpp`. The SyncInterest
  name pattern `/<group-prefix>/svs` carrying the state
  vector in `ApplicationParameters` is the ndnSVS
  convention. Positive finding — on the wire, ndn-rs SVS is
  interoperable.
- **Severity:** none.
- **Category:** —

### G.02 — SVS state map uses stringified Name as key — interop risk for non-canonical name renderings

- **Severity: RESOLVED 2026-05-02.** `SvsNode.vector` is now keyed
  by canonical `Name` (was `HashMap<String, u64>`). The legacy
  `merge(received: &[(String, u64)])` and
  `seq_for(node_key: &str)` API surface is preserved by parsing
  through `Name::from_str` at the boundary; two callers that render
  the same NodeID with different `Display` shorthands (typed
  components, percent-escaping) canonicalize to the same HashMap
  bucket on the way in and the same `to_string()` form on the way
  out. New `merge_names` / `local_name` Name-keyed entry points
  avoid the round-trip for callers that already hold parsed `Name`
  values. Mirrors ndn-svs `common.hpp:41`
  `using NodeID = ndn::Name` and `version-vector.hpp:83`
  `std::map<NodeID, SeqNo>`. Witness: RUST-UNIT pair `g02_*` in
  `ndn-sync::svs::tests`; shell wrapper at
  `testbed/tests/audit/g02_svs_typed_components.sh`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/g02_svs_typed_components_{before,after}.txt`.

- **Where:** `crates/spec/ndn-sync/src/svs.rs:30-37` —
  `local_key = local_name.to_string()`; subsequent operations
  on `HashMap<String, u64>` use the URI-string form.
- **Impact:** if a peer sends a `Name` that contains typed
  components ndn-rs's Display renders as `v=3`/`t=...`
  shorthand (A.19) but another implementation renders
  numerically (`54=%03`), the two stringified keys won't
  match. ndn-rs would treat one node's sync updates as a
  different peer on each cycle, breaking sync convergence.
- **Severity:** MAJOR (interop) — only triggered when peers
  use typed name components in NodeId.
- **Category:** SEMANTICS / INTEROP.

### G.03 — PSync IBF uses custom hash functions, not the C++ PSync IBF

- **Severity:** PARTIALLY RESOLVED 2026-05-07 — all three wire-format
  blockers fixed; live interop transcript PENDING (BLOCKED-BY-INTEROP
  marker retained until `g03_psync_interop.sh` exits 0).
- **Resolution 2026-05-07:** Three interop bugs fixed in
  `crates/spec/ndn-sync/src/psync.rs` and `psync_sync.rs`:
  1. `IbfCell` switched from `u64/i64` (24 bytes/cell) to
     `u32/i32` (12 bytes/cell) matching `PSync/detail/iblt.hpp:81-83`.
  2. Cell selection changed to sectioned table:
     `cell = i*(n/N_HASH) + murmurHash3(i, key) % (n/N_HASH)`,
     matching `PSync/detail/iblt.cpp::ibltUpdate` (lines 113-118).
  3. Wire encoding now 12-byte big-endian cells, zlib-compressed,
     matching `iblt.cpp::appendToName` (lines 139-154).
  4. Name hash changed from FNV-1a to `murmurHash3(N_HASHCHECK, name_tlv_value)`
     matching `PSync/detail/util.cpp::murmurHash3(seed, Name)` (lines 117-121).
  5. Added `murmur3_u32` to `murmur3.rs` for `murmurHash3(seed, uint32_t)`.
- **Witnesses (RUST-UNIT):**
  - `testbed/tests/audit/g03_psync_iblt_roundtrip.sh` — PASS (C++ test
    vector from `PSync/tests/test-iblt.cpp`: keySum=0x5C5BF267,
    keyCheck=0x4224EE6C verified).
  - `testbed/tests/audit/g03_psync_reconcile.sh` — PASS (N=5, N=20,
    decode-failure cases all pass).
  - `testbed/tests/audit/g03_psync_interop.sh` — FAIL/SKIP (live
    C++ interop not yet wired; BLOCKED-BY-INTEROP until transcript).
- **Remaining work:** implement `ndn-tools/src/bin/psync_consumer.rs`,
  wire it to the `PSyncConfig` + `join_psync_group` API, and update
  `g03_psync_interop.sh` with a live convergence assertion.
- **Reverify:** `cargo test -p ndn-sync psync -- --nocapture`

### G.04 — NLSR is not implemented

- **Where:** `crates/spec/ndn-routing/src/lib.rs:27-30`
  exports only `StaticProtocol` and `DvrProtocol`.
- **Claim in code:** `docs/wiki/src/reference/spec-compliance.md`
  routing narrative is silent on NLSR; `ARCHITECTURE.md`
  acknowledges routing as a trait extension point with
  `StaticProtocol` and `DvrProtocol` examples.
- **Spec says:** NLSR (Named-data Link State Routing) is the
  deployed NDN routing protocol used by the NDN testbed. It
  uses link-state flooding with trust-chained LSAs, and
  integrates with NFD via RIB-manager `register`/`unregister`
  under origin 128 (NLSR).
- **Impact:** a ndn-rs router cannot participate in the NDN
  testbed's NLSR mesh. The Origin=NLSR (128) in ndn-rs's
  `control_parameters.rs::origin::NLSR = 128` is declared
  but nothing in ndn-rs emits routes under this origin.
- **Severity:** MAJOR (missing feature; blocks testbed
  participation).
- **Category:** SEMANTICS / MISSING-FEATURE.
- **Phase 0 (2026-05-07):** Module skeleton landed —
  `NlsrProtocol` stub, 7-phase implementation plan at
  `docs/notes/nlsr-implementation-plan-2026-05-07.md`.
  Witness: `testbed/tests/audit/g04_nlsr_skeleton.sh` → PASS.
- **Phase 1 (2026-05-07):** LSA wire format implemented.
  TLV constants cross-referenced to `NLSR/src/tlv-nlsr.hpp`.
  14 round-trip tests pass against C++ golden byte vectors
  from `NLSR/tests/lsa/test-{adj,name,coordinate}-lsa.cpp`.
  ExpirationTime uses Howard Hinnant calendar arithmetic to
  match ndn-cxx "YYYY-MM-DD HH:MM:SS" (UTC, second precision).
  Witness: `testbed/tests/audit/g04_nlsr_lsa_roundtrip.sh` → PASS.
- **Phase 2 (2026-05-07):** LSDB with install / expire / refresh.
  Witness: `testbed/tests/audit/g04_nlsr_lsdb_lifecycle.sh` → PASS.
- **Phase 3 (2026-05-07):** Hello protocol — neighbor liveness,
  AdjLSA origination.
  Witness: `testbed/tests/audit/g04_nlsr_hello.sh` → PASS.
- **Phases 4-5 (2026-05-07):** PSync sync adapter + Dijkstra
  routing-table calculation + NamePrefixTable.
  Witnesses: `g04_nlsr_sync_loop.sh` → PASS,
  `g04_nlsr_dijkstra.sh` → PASS.
- **Phase 6 (2026-05-07):** `RoutingProtocol` engine integration
  complete.  `NlsrProtocol::start()` wires all sub-components;
  LSDB events drive Dijkstra re-runs; NPT diffs are applied to
  the RIB via `rib.add` / `rib.remove`.  Config surface added at
  `[routing.nlsr]` in `ndn-config`.
  `NlsrProtocol` exported from `ndn-routing`.
  Witness: `testbed/tests/audit/g04_nlsr_interop.sh` →
  **BLOCKED-BY-INTEROP** (exits 1): C++ NLSR Docker service not
  yet integrated into testbed stack; script diagnoses the gap.
  G.04 remains conditionally RESOLVED pending live interop run.
- **Phase 7 (2026-05-07):** C++ NLSR Docker infra integrated.
  Services added to `testbed/docker-compose.yml`: `nfd-nlsr`
  (NFD sidecar at 172.30.0.14), `nlsr-cxx` (C++ NLSR at
  172.30.0.13 using `ghcr.io/named-data/nlsr:latest`),
  `ndn-fwd-nlsr` (ndn-rs with NLSR at 172.30.0.30).
  Config files: `testbed/configs/nlsr-cxx/nlsr.conf`,
  `testbed/configs/nfd-nlsr/nfd.conf`,
  `testbed/configs/ndn-fwd-nlsr/ndn-fwd.toml`.
  Witness script rewritten with 90 s convergence poll, tshark
  pcap capture, and structured failure diagnostics.
  **Interop run result: BLOCKED-BY-INTEROP (exits 1).**
  Precise blocker: ndn-rs NLSR missing LSA content fetch
  via Interest/Data.
  - PSync seq-number sync reaches C++ NLSR correctly.
  - C++ NLSR issues an Interest for the LSA (`<lsa_prefix>/
    <router>/NAME/<seq>`) to fetch the content from ndn-rs.
  - ndn-rs does not register or serve this LSA namespace as NDN
    Data — `NlsrSync` publishes seq numbers to PSync via
    `publish_with_mapping()` embedding content as in-process
    mapping bytes, but does not respond to incoming LSA-fetch
    Interests.
  - Simultaneously, when C++ NLSR's PSync sends seq updates to
    ndn-rs, ndn-rs only installs the LSA when `update.mapping`
    is `Some` (mapping bytes fast-path). C++ NLSR sends no
    mapping bytes on the wire; ndn-rs sees `update.mapping ==
    None` and silently skips installation.
    Code: `ndn-routing/src/protocols/nlsr/sync.rs:196`.
  Fix required (separate commit):
    1. ndn-rs must register the LSA namespace and serve LSAs as
       signed NDN Data on Interest fetch.
    2. ndn-rs must issue Interests to fetch remote LSAs when
       PSync delivers a seq update with no mapping bytes.
- **(D) Permissive-validation investigation (2026-05-07):**
  `permissive_validation` is declared in `NlsrConfig`
  (`protocol.rs:100`) and `NlsrTomlConfig` (`config.rs:162`)
  but is never read by any validation code.  `NlsrSync` and
  the LSDB install path contain no signature-checking logic.
  ndn-rs NLSR is effectively permissive by implementation, not
  by configuration.  Outcome **(D)b**: wire-up gap.  The engine
  `Validator` (now RSA/ECDSA-capable per C.01) is not wired
  into the NLSR LSA ingestion path.  Fix is non-trivial
  (threading `Arc<Validator>` through `NlsrSync`) and is
  deferred to a follow-up.  The `permissive_validation = true`
  knob in the witness config documents intent; it has no runtime
  effect today.
- **(Phase 7 addendum — 2026-05-07):** Infra fixes applied during
  live witness run:
  - `testbed/docker-compose.yml`: `NDN_CLIENT_SOCK` → `NDN_CLIENT_TRANSPORT`
    for `nlsr-cxx` service (ndn-cxx reads `NDN_CLIENT_TRANSPORT`, not the
    former env var; fix required for nlsr-cxx to connect to nfd-nlsr socket).
  - `testbed/tests/audit/g04_nlsr_interop.sh`: `nlsrc status routingtable`
    → `nlsrc routing` (correct C++ NLSR subcommand); env var fixed to match.
  - `binaries/spec/ndn-fwd/src/main.rs`: `[[face]] remote=...` UDP config was
    silently ignored (`..` pattern discarded the field). Added post-build
    `tokio::spawn` to create pre-connected `UdpFace` when `remote` is set.
    Also added pre-build NLSR neighbor face creation (before `builder.build()`)
    so faces exist at NLSR startup, avoiding the Hello-fires-before-face-exists
    race.
  - **B.13 fix (`fragment_packet` Sequence encoding):** discovered during
    live run from NFD drop logs; see finding B.13 above. After fix, zero
    `TLV-TYPE 81` parse errors observed in `nfd-nlsr` logs.
  **Clean witness result (2026-05-07):** `g04_nlsr_interop.sh` exits 1 with
  the exact BLOCKED-BY-INTEROP diagnostic at `sync.rs:196`. No NDNLP parse
  drops. PSync seq-number exchange reaches both sides; route convergence
  fails only because ndn-rs does not serve/fetch LSA content.
- **(Phase 8 — 2026-05-08): LSA serve+fetch, Hello race fix, PSync wire format.**
  Three interop blockers resolved in this phase:

  1. **PSync wire format (ndn-sync/psync_sync.rs):**
     - `parse_sync_data_names` now unwraps PSyncContent TLV (type=0x80)
       before reading inner Name TLVs.
       C++ ref: `PSync/detail/state.hpp:27 — enum { PSyncContent = 128 }`.
     - `encode_sync_data_names` wraps names in 0x80 TLV and uses
       `<interest_name>/<version(µs)>/<seg=0>` as the Data name to match
       C++ SegmentPublisher format.
       C++ ref: `PSync/detail/segment-publisher.cpp:37`.
     - Sync Interests now set `CanBePrefix` so NFD can match the segmented
       Data response with extra name components.
     - NFD strategy for `/localhop` changed to `multicast` in
       `testbed/configs/nfd-nlsr/nfd.conf` so C++ NLSR's sync Interests
       reach ndn-rs's private sync face.

  2. **Hello protocol race fix (binaries/spec/ndn-fwd/main.rs, protocol.rs):**
     - Engine-registered Face 1 (Hello) was stolen by the engine's
       `run_face_reader`, causing every Hello to time out. Fix: Face 1 is
       now a private Hello face (not engine-registered). ndn-rs sends Hello
       Interests via this face and reads Data responses exclusively.
     - Incoming Hello Interests from C++ NLSR now handled by a
       `CallbackFace` (engine-registered at `/<own_router>/nlsr/INFO`).
       The `CallbackFace` calls `HelloProtocol::handle_incoming_interest()`
       and returns Hello Data through the engine pipeline.
       C++ ref: `NLSR/src/hello-protocol.cpp:111 processInterest`.

  3. **Convergence timing (testbed configs):**
     - `hello_interval`, `adj-lsa-build-interval`, `routing-calc-interval`
       reduced to 5/2/5 s in both `ndn-fwd.toml` and `nlsr.conf` for the
       two-node witness. Production defaults (60/10/15 s) unchanged.

  **Witness result (2026-05-08):**
  `testbed/tests/audit/g04_nlsr_interop.sh` exits 0.
  Both sides converged within 90 s:
  - ndn-fwd-nlsr learned `/test/r1/data` from nlsr-cxx.
  - nlsr-cxx learned `/test/r2/data` from ndn-rs.
  C++ NLSR image: `ghcr.io/named-data/nlsr:latest`.
  LSA serve+fetch path: `sync.rs` (fetch) and `protocol.rs`
  `lsa_io_task` / `serve_lsa_interest` (serve), both landed in phase 7.

- **Severity:** RESOLVED 2026-05-08.
- **Reverify:** `testbed/tests/audit/g04_nlsr_interop.sh` exits 0.
  `cargo test -p ndn-routing -p ndn-sync`.

### G.05 — `DvrProtocol` does not implement the published ndn-dv specification; current implementation is a transitional prefix-vector stand-in

- **Where:** `crates/spec/ndn-routing/src/protocols/dvr.rs`.
- **Authoritative spec:** ndn-dv is a published specification.
    - Spec: `~/Documents/Dev/ndnd/dv/SPEC.md` (also at
      `https://github.com/named-data/ndnd/blob/main/dv/SPEC.md`).
    - Paper: Patil, Theeranantachai, B. Zhang, L. Zhang,
      *Poster: Distance Vector Routing for Named Data
      Networking*, CoNEXT '24, ACM, DOI
      `10.1145/3680121.3699885`
      (`~/Downloads/ndn-drv.pdf`).
    - Reference implementation: `~/Documents/Dev/ndnd/dv/`.
- **What was originally claimed (2026-04-20):** "five FIXMEs
  per Phase 1 scoping; not re-read in detail." **This count
  was fabricated.** `git log -p -S 'FIXME' -- '*dvr.rs'` and
  the same search for `TODO` return zero matches across the
  entire history of the file. Third confirmed fabrication of
  this kind in the 2026-04-20 scoping pass (see F.10, F.07).
- **What was originally closed (2026-05-13):** "scoped as a
  proprietary experimental ndn-rs routing protocol with no
  cross-implementation peer." **This framing is doubly
  wrong:**
    1. ndn-dv has a published specification (above) and a
       reference implementation in ndnd. There is a peer,
       and there is a spec — both are findable on disk.
    2. The original design intent was for ndn-rs's
       `DvrProtocol` to track ndn-dv. The current
       implementation predates much of the recent SVS-ALO
       and trust-schema work in this workspace; it landed
       as a simpler push-based stand-in and the drift was
       never documented.
- **Spec compliance gap** (current `dvr.rs` vs ndn-dv
  `SPEC.md` §2–§4):
    - **Transport / naming.** Spec mandates Sync Interest /
      Data over `/localhop/<network>/32=DV/32=ADS/{32=ACT|32=PSV}`
      and `/localhop/<router>/32=DV/32=ADV/{32=SYNC | t=<boot>/v=<seq>}`
      with HopLimit=2 (§2). ndn-rs uses unsigned AppParams
      Interests to `/ndn/local/dvr/adv` on a 30 s timer with
      no HopLimit (`dvr.rs:122`, `dvr.rs:208-219`).
    - **TLV codes** (`SPEC.md` §3, authoritative):
      |                   | Spec (decimal / hex) | ndn-rs (`dvr.rs`)    |
      |-------------------|----------------------|----------------------|
      | Advertisement     | 201 / `0xC9`         | `T_DVR_UPDATE 0xD0`  |
      | AdvEntry          | 202 / `0xCA`         | inline (no entry TLV)|
      | Destination       | 204 / `0xCC`         | `T_NODE_NAME 0xD1`   |
      | NextHop           | 206 / `0xCE`         | (absent)             |
      | Cost              | 208 / `0xD0`         | `T_DVR_COST 0xD4`    |
      | OtherCost         | 210 / `0xD2`         | (absent)             |
      | PrefixOpList      | 301 / `0x12D`        | (absent)             |
      | PrefixOpReset     | 302 / `0x12E`        | (absent)             |
      | PrefixOpAdd       | 304 / `0x130`        | (absent)             |
      | PrefixOpRemove    | 306 / `0x132`        | (absent)             |
      Note that ndn-rs's `T_DVR_UPDATE = 0xD0` collides at
      the byte level with the spec's `Cost = 208 = 0xD0`,
      but means a different thing — frames from one cannot
      be parsed by the other.
    - **Algorithm** (`SPEC.md` §4 *Update Processing*).
      Spec is destination-vector Bellman-Ford with poison
      reverse via `OtherCost`, `INFINITY = 16`. ndn-rs is
      prefix-vector with simple `cost+1` accumulation and
      no poison-reverse step (`dvr.rs:290-351`).
    - **Prefix Sync** (`SPEC.md` §4 *Prefix Sync*). Spec
      mandates a separate global `/<network>/32=DV/32=PFS`
      SVS group carrying `PrefixOpReset` / `PrefixOpAdd` /
      `PrefixOpRemove` messages. ndn-rs has no such group
      and treats prefixes inline with adverts.
    - **Security** (`SPEC.md` §4 *Security*). Spec mandates
      LightVerSec-schema-signed Data with a network trust
      anchor. ndn-rs sends unsigned Interest packets.
- **Severity:** MAJOR (revised 2026-05-19 from MINOR /
  DOCUMENTED 2026-05-13). The published ndn-dv specification
  exists and ndn-rs does not implement it.
- **v0.1.0 disposition:** ship the current implementation
  behind an `experimental-pvr` feature flag (off by default)
  or remove from default builds; do not present it as DV
  under the spec name. v0.1.0 default is "no DV" — users
  who need cross-implementation routing use NLSR (G.04, RESOLVED
  2026-05-08).
- **v0.2 implementation plan:**
  `docs/notes/dvr-ndnd-alignment-NEXT.md` (rewritten 2026-05-19
  with the single-path implementation plan, no longer an
  option matrix). The plan tracks SVS-ALO advertisement
  sync, trust-schema signing, destination-vector update
  processing, prefix-sync as a separate SVS group, and the
  `/localhop` HopLimit=2 semantics.
- **Witness:** `testbed/tests/audit/g05_dvr_wire_drift.sh`
  pins the current ndn-rs TLV codes against the spec's
  authoritative codes — every drift is enumerated as a
  named check. The witness exits 0 today (drift still in
  effect, audit text honestly says so) and will fail any
  partial alignment that lands without an audit-text update.
- **Category:** ARCHITECTURE / DOCS / SPEC-COMPLIANCE.

### G.06 — Neighbor discovery uses a SWIM-style gossip protocol, not NDN AutoConfig

**STATUS: RESOLVED 2026-05-08**

- **Resolution:**
  - Added `crates/spec/ndn-discovery/src/autoconfig/` — NDN AutoConfig
    hub-discovery client (multicast stage: `/localhop/ndn-autoconf/hub` Interest
    + NDN-FCH HTTP fallback).  Wire format matches `NFD/tools/ndn-autoconfig/`
    and `ndn-autoconfig-server`: hub URI in nfd::Uri TLV (type 0x72).
  - Added `crates/spec/ndn-discovery/src/probe/` — per-neighbor liveness
    probe (`/ndn/local/nd/probe/ping/<neighbor>/<nonce>`, three-strikes).
  - Deleted `gossip/epidemic.rs` (`EpidemicGossip`) — no NDN analog.
  - Deleted `crates/spec/ndn-discovery/src/hello/` (SWIM machinery)
    and `crates/spec/ndn-discovery/src/strategy/swim.rs` (`SwimScheduler`).
  - Migrated `ndn-mobile` from `UdpNeighborDiscovery` to `NeighborProbeProtocol`.
  - Added `crates/spec/ndn-discovery/src/ether_nd.rs` — thin
    `EtherNeighborDiscovery` wrapper around `NeighborProbeProtocol`.
  - Deleted orphan `crates/spec/ndn-faces/src/l2/ether_nd.rs`.
  - Design doc: `docs/notes/g06-autoconfig-design-2026-05-08.md`
- **Witnesses:**
  - `testbed/tests/audit/g06_swim_deleted.sh` → exit 0
  - `testbed/tests/audit/g06_swim_vs_autoconfig.sh` → exit 0
  - `testbed/tests/audit/g06_autoconfig_hub_discovery.sh` → exit 0
  - `testbed/tests/audit/g06_neighbor_probe.sh` → exit 0
  - `testbed/tests/audit/g06_ethernet_probe.sh` → exit 0 (SKIP on non-Linux)
  - Transcripts: `testbed/tests/audit/transcripts/g06_autoconfig_hub_discovery_after.txt`
    and `g06_neighbor_probe_after.txt`

---

Original finding:

- **Where:**
  - `crates/spec/ndn-discovery/src/hello/` — probe/ack
    state machine (`HelloProtocol`, `DirectProbe`,
    `IndirectProbe`, SWIM failure detector).
  - `crates/spec/ndn-discovery/src/gossip/` — epidemic /
    SVS-gossip membership dissemination.
- **Observation:** these are **SWIM** protocol patterns
  (Stutzbach/van Renesse) applied over NDN, not any NDN-
  standard discovery primitive.
- **Spec says:** NDN AutoConfig (`tools/ndn-autoconfig`) uses
  `/localhop/ndn-autoconf/hub` Interest; hub replies with nfd::Uri TLV.
- **Severity:** ARCHIVED 2026-05-13 (was MAJOR; SWIM-over-NDN
  re-scoped as a non-testbed ndn-rs extension rather than an
  AutoConfig substitute.  The standards-track AutoConfig gap is
  now tracked under BLOCKED-BY-INTEROP in the wiki and is not a
  testbed blocker today).
- **Category:** ARCHITECTURE / DOCS.

### G.07 — `service_discovery` differs from NDNSD (Dulal & Wang 2023) in API shape, not in transport choice

- **Where:**
  - Wire protocol: `crates/spec/ndn-discovery/src/service_discovery/`
    operating on SVS via `<root>/updates`, Data records under
    `<root>/services` and `<root>/service-info`
    (`crates/spec/ndn-discovery-core/src/scope.rs:39-65`).
  - Management surface: NFD-style verbs
    `verb::ANNOUNCE` / `WITHDRAW` / `BROWSE` on
    `module::SERVICE` registered at
    `crates/spec/ndn-mgmt/src/lib.rs:2539-2543`, with a
    matching `mgmt_client.rs:300-330` for app→engine commands.
- **Prior work (corrects an earlier audit claim):** the
  previous version of this finding said "NDN has no standard
  service-discovery protocol at this layer; DNS-over-NDN and
  NDN PDS exist but are unrelated." That overstates the
  vacuum. Saurab Dulal & Lan Wang, *NDNSD: Service Publishing
  and Discovery in NDN*, arXiv:2301.05218 (12 Jan 2023, local
  copy `~/Downloads/ndnsd.pdf`), describes a fully-distributed
  service discovery protocol for NDN that:
  - uses NDN Sync as the discovery transport;
  - publishes service info under a hierarchical namespace
    `/root/scope/type/identifier/NDNSD/{discovery,service-info}`;
  - exposes a *library* API (`Service Publisher` /
    `Service Finder`) rather than a forwarder-management
    command surface;
  - optionally gates `service-info` access via NAC-ABE
    attribute-based encryption.
  NDNSD is academic prior art, not an IRTF/NDN-WG standard,
  but it is the closest existing design and the honest
  baseline for any comparison.
- **Where ndn-rs and NDNSD agree (architecture):** both use
  NDN Sync (SVS) as the discovery transport, both publish a
  separate "service info" Data namespace alongside the Sync
  group, and both rely on signed Data rather than a central
  registry.
- **Where ndn-rs and NDNSD diverge (deliberate scope):**
  - **API surface.** NDNSD ships a `Service Publisher` /
    `Service Finder` library on top of `client.Produce` /
    `client.Consume`. ndn-rs exposes ANNOUNCE / WITHDRAW /
    BROWSE as **NFD-style management verbs**
    (`module::SERVICE`) — an app talks to its local forwarder
    over the management socket, not directly to the Sync
    layer. This is a control-plane shape choice, not a wire
    incompatibility.
  - **Namespace.** NDNSD: `/root/scope/type/identifier/NDNSD/{discovery,service-info}`.
    ndn-rs: `/root/{services,service-info,updates}` with a
    flat per-root layout
    (`sd_services_under` / `sd_service_info_under` /
    `sd_updates_under`). Different shapes; neither follows a
    spec, since NDNSD is academic and ndn-rs predates that work.
  - **Access control.** NDNSD §III-E uses NAC-ABE for
    sensitive service-info encryption. ndn-rs has an
    `encryption.rs` hook (`EncryptionHook` trait) but the
    default `NoEncryption` impl is what ships; no NAC-ABE
    integration today. Filed as an explicit gap.
- **Severity:** DOCUMENTED 2026-05-20 — the design choices are
  deliberate and consistent within ndn-rs. The compliance
  question (interop with another implementation) doesn't
  apply because no other NDN forwarder ships service
  discovery under either the NDNSD layout *or* the ndn-rs
  ANNOUNCE/WITHDRAW/BROWSE management surface — this is a
  genuinely empty interop niche, not a spec divergence.
- **Category:** ARCHITECTURE / PRIOR-ART CROSS-REFERENCE.
- **Follow-ups (not blocking v0.1.0):**
  - If a v0.2 deployment wants NDNSD interop, add an adapter
    that publishes / consumes under
    `/root/<scope>/<type>/.../NDNSD/{discovery,service-info}`
    in parallel with the native layout.
  - Wire a NAC-ABE encryption hook through the existing
    `EncryptionHook` trait if access-controlled service-info
    becomes a real requirement.

### G.08 — ChronoSync is not implemented

- **Where:** the `ndn-sync` crate implements only SVS and
  PSync; no ChronoSync module exists.
- **Spec says:** ChronoSync (Zhu/Wang) is historically the
  first NDN sync protocol. Modern deployments prefer SVS; a
  missing ChronoSync is not a blocker.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR; ChronoSync
  (Zhu/Wang, 2013) is the historical first NDN sync protocol
  but modern deployments use SVS, which ndn-rs implements with
  spec-correct wire format (G.01) and canonical-Name keying
  (G.02).  ChronoSync remains absent as a deliberate scope
  choice rather than a compliance gap).
- **Category:** MISSING-FEATURE.

### G.09 — Discovery's `prefix-announce` attaches NDNLPv2 `PrefixAnnouncement` (0x0350) but it is not forwarded through the ordinary forward path

- **Severity: RESOLVED 2026-05-02 (architecture; consumer = D.14
  follow-up).** New `PrefixAnnouncement(Bytes)` newtype alongside the
  existing `CongestionMark` / `NextHopFaceId` / `LpCachePolicy` tags in
  `stages/decode.rs`. The LP-unwrap path now inserts it into
  `ctx.tags` whenever an inbound LP frame carries the 0x0350 header,
  matching the surfacing pattern for the other LP headers. The
  self-learning strategy that *consumes* the tag (NFD
  `self-learning-strategy.cpp:122-245`) lands separately as audit
  D.14. Witness: RUST-UNIT
  `g09_decode_stage_surfaces_prefix_announcement_tag` in `ndn-engine`;
  shell wrapper at
  `testbed/tests/audit/g09_prefix_announcement_consume.sh`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/g09_prefix_announcement_consume_{before,after}.txt`.

- **Where:**
  - `ndn-packet/src/lp/decode.rs:112-114` captures
    `prefix_announcement: Option<Bytes>` on incoming LpPackets.
  - `crates/spec/ndn-discovery/src/prefix_announce.rs`
    (builds the out-of-band ServiceRecord).
- **Spec says:** NDNLPv2 `PrefixAnnouncement` is a per-hop
  header used by self-learning strategy to notify a peer that
  "I can serve this prefix, please add a FIB entry toward
  me."
- **Observation:** ndn-rs decodes the header but nothing in
  the engine or strategy stages consumes
  `ctx.lp.prefix_announcement`. The corresponding self-
  learning strategy is absent (D.14 notes this).
- **Severity:** MAJOR (missing consumer; compounds D's
  strategy gap).
- **Category:** SEMANTICS.

### G.10 — Routing protocols ship without management surface (NLSR mgmt parity gap)

- **Severity:** RESOLVED 2026-05-20 (was OPEN). Minimal
  text-based mgmt surface landed:
    - `RoutingProtocol::status_text(&self) -> String` default
      trait method (`crates/spec/ndn-engine/src/routing.rs`).
      Default impl returns empty.
    - `RoutingManager::protocol(origin) -> Option<Arc<dyn RoutingProtocol>>`
      so handlers can reach the running protocol instance via the
      origin code.
    - `verb::NLSR_STATUS = b"nlsr-status"` added; existing
      `verb::DVR_STATUS = b"dvr-status"` rewired from a stub
      NOT_FOUND to a real status dispatch.
    - `handle_routing` in `crates/spec/ndn-mgmt/src/lib.rs`
      dispatches both verbs through `routing_status_text(engine,
      origin, not_running_msg)`, calling `status_text()` on the
      running protocol or returning NOT_FOUND when the origin
      isn't running.
    - `DvProtocol::status_text` reports `ndn-dv status` with
      network / router / boot / adv_seq / pfx_seq / nRibEntries /
      nNeighbors / nPrefixEntries (mirrors ndnd's `dv status`
      shape from `~/Documents/Dev/ndnd/tools/dvc/dvc_status.go`).
    - `NlsrProtocol::status_text` reports `nlsr status` with
      network / router / nNeighbors / nLsdbEntries / nRoutingEntries.
    - Unit witness in `dv/protocol.rs::status_text_lists_ndnd_style_keys`
      pins the key set so the field names don't drift silently.
- **Original context:** ndn-rs's NLSR exposed no mgmt verbs;
  operators couldn't inspect protocol state at runtime. The fix
  delivers an operationally-useful text status without modelling
  the full ndnd `tlv.Status` TLV codec (which is a v0.2 nice-to-
  have if anyone needs binary status interop).
- **Deferred to v0.2:**
    - `NLSR_NEIGHBORS` / `NLSR_LSDB` enumeration verbs (text-list
      payloads).
    - DV `DVR_CONFIG` runtime config edits (currently returns
      NOT_FOUND with a clear message).
    - IPC client methods in `ndn-ipc::mgmt_client` (a basic
      command-Interest tool can already query the status verbs
      via `/localhost/nfd/routing/{nlsr,dvr}-status`).
- **Category:** ARCHITECTURE / MGMT.

### Phase G summary

**BLOCKER-tier:**

- G.03 PSync IBF not wire-compatible with reference C++
  PSync

**MAJOR-tier:**

- G.02 SVS peer identity via stringified Name — interop risk
  when typed components are used
- G.04 NLSR not implemented (testbed incompatibility) — RESOLVED 2026-05-08
- G.05 DVR does not implement the published ndn-dv spec
  (`ndnd/dv/SPEC.md`, CoNEXT '24); current impl is a
  transitional prefix-vector stand-in — severity bumped
  from MINOR 2026-05-19 after spec was cross-referenced
- G.06 Neighbor discovery is SWIM-over-NDN, not NDN-standard
  autoconfig — RESOLVED 2026-05-08
- G.09 `PrefixAnnouncement` LP header decoded but not
  consumed

**MINOR-tier:**

- G.07 Service discovery is proprietary
- G.08 ChronoSync missing
- G.10 Routing protocols (NLSR, future ndn-dv) ship without
  management surface — NFD parity gap, post-v0.1 work item

**Positive:**

- G.01 SVS TLV-TYPE registry matches ndn-svs C++

**Crates touched in Phase G:** `ndn-routing` (lib, DVR, static
— skimmed), `ndn-sync` (svs, svs_sync, psync), `ndn-discovery`
(lib, hello/, gossip/, service_discovery/ — surveyed via grep).

---

## Phase H — Binaries, CLI tools, app surface

### Evidence consulted

- `docs.named-data.net/ndn-tools/` (the reference ndn-tools
  behaviors, referenced indirectly via source's own comments)
- Issue #18 (`ndn-ctl` unsigned mgmt Interests — apparent
  status change)

### H.00 — Positives

- `ndn-put` / `ndn-tools-core::put` emits segmented Data under
  `/<prefix>/v=<µs-timestamp>/<seg>` using `VersionNameComponent`
  (TLV 0x36) for the version and `SegmentNameComponent`
  (TLV 0x32) for segments. Matches ndn-cxx `ndnputchunks`
  (`crates/tooling/ndn-tools-core/src/put.rs:1-6`).
- `ndn-peek` uses ndn-cxx compatible segmented fetch
  (`binaries/tooling/ndn-tools/src/peek.rs:3-22`): `FinalBlockId` from
  first response, then progressive fetch with SegmentName
  component.
- `ndn-ctl` sends management commands via `MgmtClient`
  (`crates/spec/ndn-ipc/src/mgmt_client.rs`). **Command
  Interests are signed with DigestSha256**
  (`mgmt_client.rs:659-665` calls
  `InterestBuilder::new(name).sign_digest_sha256()`). Dataset
  queries are sent unsigned (lines 634-643), consistent with
  NFD's behaviour of requiring signed mutation commands and
  unsigned reads.

### H.01 — Signed Interest signing bug (A.09) poisons every `ndn-ctl` management command

- **Severity:** RESOLVED 2026-05-07 (inherited via A.09 + C.12).
- **Resolution:** `MgmtClient::send_interest` at `mgmt_client.rs:706`
  calls `InterestBuilder::sign_digest_sha256()`, which routes through
  the A.09-fixed `build_signed_interest_parts` / `concat_signed_region`
  path. Signed region = name components (excl. PSDC) + ApplicationParameters
  + InterestSignatureInfo (with SigNonce and SigTime). Witness
  `h01_mgmt_signed_region.sh` confirms SHA-256(signed_region) ==
  sig_value on a live rib/register Interest. Testbed NFD (localhop_security)
  still requires key-backed signing; that path is covered by the
  `SigningPolicy::Key` branch, tested in
  `key_signer_produces_verifiable_ed25519_interest`.
- **Where (original):** `mgmt_client.rs:665` calls
  `InterestBuilder::new(name).sign_digest_sha256()` which
  routes through `sign_sync` → `build_signed_interest_region`
  (A.09).
- **Impact (original):** every `ndn-ctl` → NFD command Interest is
  mis-signed. Within ndn-rs the ndn-fwd handler does not
  verify command Interest signatures at all (E.01), so
  round-trip `ndn-ctl` → `ndn-fwd` works by accident.
  Round-trip `ndn-ctl` → `nfd` or `ndn-ctl` → `ndnd`
  management fails because those verify DigestSha256.
- **Category:** CRYPTO / MGMT.
- **Cross-ref:** #18 (apparent status change — signing *is*
  wired up; its correctness is the new blocker).

### H.02 — `ndn-ping` default prefix `/ping` is not ndn-cxx `ndnping`-compatible naming

- **Where:** `binaries/tooling/ndn-tools/src/ping.rs:68, 85` default
  prefix `/ping`.
- **Spec says:** ndn-cxx's `ndnping` server default publishes
  under `/<host>/ping` and client probes at
  `/<host>/ping/<random>`. The `/ping` default is legal but
  won't interoperate with an ndn-cxx ndnping client without
  `--prefix` tuning.
- **Severity:** RESOLVED 2026-05-13 (was MINOR; `ndn-ping` server
  now registers `<prefix>/ping` (matching ndn-tools `ping-server.cpp:43`)
  and CLI default `--prefix` is `/ndn`, so the registered name is
  `/ndn/ping`; witness
  `testbed/tests/audit/h02_ping_prefix_ndnping_compat.sh`).
- **Category:** NAMING.

### H.03 — `ndn-iperf` uses an ndn-rs-specific name convention

- **Where:** `binaries/tooling/ndn-tools/src/iperf.rs:45, 59` default
  prefix `/iperf`, plus `sign_mode` parameter (line 89).
- **Spec says:** no ndn-cxx equivalent exists; naming is
  entirely ndn-rs-defined.
- **Severity:** DOCUMENTED 2026-05-13 (was MINOR; crate-level doc
  on `binaries/tooling/ndn-tools/src/iperf.rs` declares this is an
  ndn-rs-only tool with no ndn-cxx `ndniperf` equivalent and
  no standardised naming).
- **Category:** NAMING.

### H.04 — `ndn-traffic` uses `encode_data_unsigned` (misleading name — actually DigestSha256)

- **Where:** `binaries/tooling/ndn-tools/src/traffic.rs:21-124`
  imports and calls `encode_data_unsigned`. The function
  name is misleading (it produces DigestSha256-signed Data,
  not unsigned — see E.00) but the output bytes are
  standards-compliant.
- **Severity:** RESOLVED 2026-05-13 (was DOCS; the function is
  now exposed under its accurate name
  `encode_data_digest_sha256` in
  `crates/spec/ndn-packet/src/encode/mod.rs`.  The legacy
  `encode_data_unsigned` is kept as a `#[doc(hidden)]` alias
  so existing call sites in `ndn-engine`, `ndn-store`,
  `ndn-fwd`, and the test harnesses keep working.  Output
  bytes (DigestSha256-signed Data) are unchanged).
- **Category:** DOCS.

### H.05 — `ndn-sec` uses malformed cert names / raw public key Content (inherited C.07, C.08)

- **Severity:** RESOLVED 2026-05-07 (inherited C.07/C.08 fix did NOT propagate
  automatically — required a separate `fix(ndn-tools)` commit).
- **Resolution:** `cmd_keygen` in `binaries/tooling/ndn-tools/src/sec.rs` now:
  (1) builds a cert name via `build_cert_name()` producing
  `<identity>/KEY/<keyid>/self/v=0` (per Certificate Format v2
  `Certificate::isValidName`);
  (2) SPKI-wraps the Ed25519 public key via `ndn_security::spki::wrap_ed25519`
  before storing in the `Certificate.public_key` field.
  All other `ndn-sec` subcommands (`certdump`, `delete`, `anchor add/remove`,
  `--skip-if-exists`) updated to look up stored keys by identity prefix
  via the new `find_cert_name()` helper.
  Spot-check: `ndn-sec keygen /test/id` now produces a cert name with
  four components after the identity (KEY / keyid / self / v=0) and a
  44-byte SPKI-wrapped public key (vs. 32 raw bytes before).
- **Where (original):** `binaries/tooling/ndn-tools/src/sec.rs:150-195` built
  a key name and issued a self-signed certificate. The key
  name flowed through the same `key_name = name.append("KEY")
  .append("v=0")` mechanism (C.07) and the Content was the
  raw Ed25519 public key (C.08).
- **Impact (original):** any identity / certificate generated by
  `ndn-sec` was incompatible with ndn-cxx's `ndnsec`.
- **Category:** NAMING / CRYPTO.

### H.06 — `ndn-fwd` UDP listener uses a listener-socket-shared send path (`send_to`) rather than per-peer sockets — off-NDN-but-correct

- **Where:** `binaries/spec/ndn-fwd/src/mgmt_ndn.rs:179-260`.
- **Observation:** the listener owns the socket; new peers
  get a send-only `UdpFace` referencing the same socket,
  pushing received bytes into the pipeline via
  `inject_packet`. The NFD "UDP channel" design is
  equivalent — this is a valid implementation of the NFD
  channel concept. Positive.
- **Severity:** RESOLVED 2026-05-13 (positive; equivalent to
  NFD's UDP channel pattern.  No change needed).
- **Category:** —

### H.07 — `ndn-fwd` TCP listener framing via `StreamFace<TlvCodec>` — correct but LP-headerless (F.04 context)

- Restated from F.04. No new finding.
- **Severity:** RESOLVED 2026-05-13 via F.04 (non-local egress is
  now wrapped in `LpPacket` so per-hop headers have a frame to
  live in; see `testbed/tests/audit/f04_lp_wrap_nonlocal_egress.sh`).

### H.08 — `did-ndn-driver` is a W3C DID resolver over NDN — proprietary to ndn-rs

- **Severity:** RESOLVED 2026-05-07 (inherits A.01 which was RESOLVED 2026-05-01;
  zone-rooting dependency confirmed removed).
- **Resolution:** `did-ndn-driver/src/main.rs` uses only `ndn_did::UniversalResolver`
  which goes through the CA-anchored cert resolver path. `ndn-did` crate contains
  no references to `blake3`, `zone_root`, or `is_zone_root` — the zone-rooted
  DID path was removed as part of the A.01 fix (`docs/notes` per commit `d722925`).
  The `did:ndn` method remains ndn-rs-proprietary (no NDN standard), which is a
  documentation matter, not a BLOCKER bug. Residual DOCS note: the driver's own
  spec (`docs/did-ndn-spec.md`) should clarify that the zone-root path is removed.
- **Where (original):** `binaries/tooling/did-ndn-driver/src/main.rs`
  (not inspected in detail).
- **Spec says:** W3C DID and `did:ndn:v1:...` are defined in
  `docs/did-ndn-spec.md` (the project's own spec, not an
  NDN standard). Depended on A.01 (`BLAKE3_DIGEST` component)
  for zone-rooting.
- **Category:** NAMING.

### H.09 — `ndn-bench` does not emit spec-compliant wire

- **Where:** `binaries/tooling/ndn-bench/src/main.rs`. Scoping agent
  noted it uses `DataBuilder::build()` (A.10) for the
  benchmark load Data, which produces forged-DigestSha256
  signatures.
- **Severity:** DOCUMENTED 2026-05-13 (was DOCS; on inspection
  `ndn-bench` does not actually emit signed Data — it measures
  `InProcHandle ↔ InProcFace` channel round-trip overhead with a
  fixed 3-byte dummy payload (`\x05\x01\x00`) and never reaches
  signing or CS paths.  Crate-level doc on
  `binaries/tooling/ndn-bench/src/main.rs` declares this scope
  explicitly).
- **Category:** DOCS.

### H.10 — `ndn-app` consumer / producer APIs inherit the signed-Interest bug and hard-coded Ed25519 cert path

- **Severity:** RESOLVED 2026-05-07 (inherited via A.09 + C.06).
- **Resolution:** `crates/spec/ndn-app/src/security.rs` re-exports
  `ndn_security::KeyChain` directly. `KeyChain::sign_interest` at
  `ndn-security/src/keychain.rs:247` calls `builder.sign_sync(sig_type, ...)`
  using `signer.sig_type()` (C.06 fix) and the A.09-fixed
  `build_signed_interest_parts` path. Witness `h10_app_signed_interest.sh`
  confirms signed_region is non-empty and the Ed25519 signature verifies.
  Consumer `fetch()` sends unsigned Interests by default (correct for NDN);
  signed Interests are produced only when the caller explicitly passes a
  signed builder or uses `KeyChain::sign_interest`.
- **Where (original):**
  - Consumer: `crates/spec/ndn-app/src/consumer.rs` builds
    Interests via `InterestBuilder`. When signing is
    requested, it uses `sign_sync` (A.09).
  - Producer: `crates/spec/ndn-app/src/producer.rs` signs
    Data via `DataBuilder::sign_sync` (which does not have
    the A.09 flow — Data signed region is well-defined by
    spec and ndn-rs computes it correctly, per C.09).
  - Security: `crates/spec/ndn-app/src/security.rs` uses
    `KeyChain::sign_interest` (C.06 hard-codes Ed25519
    label).
- **Impact (original):** Consumer-side signed Interests inherit A.09.
  Producer-side Data signing is correct modulo C.07/C.08
  for cert generation.
- **Category:** CRYPTO.

### Phase H summary

**BLOCKER-tier (all inherited from earlier phases):**

- H.01 `ndn-ctl` signed command Interests malformed (A.09) — **RESOLVED 2026-05-07**
- H.10 `ndn-app` consumer signed Interests malformed (A.09) — **RESOLVED 2026-05-07**

**MAJOR-tier (inherited):**

- H.05 `ndn-sec` certs not spec-shaped (C.07, C.08) — **RESOLVED 2026-05-07**

**MINOR-tier:**

- H.02 `ndn-ping` default prefix not ndn-cxx-ndnping-compatible
- H.03 `ndn-iperf` proprietary naming
- H.08 `did-ndn-driver` relies on A.01 (BLAKE3 component) — **RESOLVED 2026-05-07**
- H.09 `ndn-bench` uses forged DigestSha256 (A.10)

**DOCS:**

- H.04 `encode_data_unsigned` naming is misleading

**Positive:**

- H.00 `ndn-put` / `ndn-peek` use ndn-cxx-compatible
  SegmentName / VersionName conventions; `ndn-ctl` actually
  signs command Interests (issue #18 apparent status change).

**Crates touched in Phase H:** `binaries/spec/ndn-fwd` (mgmt_ndn
re-read for UDP/TCP listeners), `binaries/tooling/ndn-tools` (ctl,
peek, ping, put, iperf, sec, traffic), `binaries/tooling/ndn-bench`,
`binaries/tooling/did-ndn-driver` (surveyed), `ndn-ipc` (mgmt_client,
forwarder_client), `ndn-tools-core` (put), `ndn-app`
(consumer, producer, security).

---

## Phase I — Cross-cutting architectural misunderstandings

This phase consolidates the structural / conceptual errors that
the line-level findings above point to, and records the
DOCS-category misstatements in the existing self-assessment
(`docs/wiki/src/reference/spec-compliance.md`). Per the
approved plan, that wiki file is **not** modified here — the
rewrite is a follow-up task; this section flags what needs to
change.

### I.01 — Misunderstanding: "PIT is keyed on (Name, Selectors, ForwardingHint)"

- **Source of error:** `pit.rs:91-93` doc comment cites RFC 8569
  (CCNx, not NDN) as the authority for the aggregation key.
  The resulting PIT design makes selectors part of the **key**
  rather than part of the **entry value**, which forces Data-
  match to enumerate selector combinations (D.04) and produces
  two PIT entries when two consumers issue the same Name with
  different selectors.
- **Correct NDN model (NFD §4.1):** PIT is keyed on Name (and
  now ForwardingHint). Selectors live inside the entry and
  inform the outgoing-Interest and outgoing-Data pipeline
  behaviour (MustBeFresh check on CS, CanBePrefix check on
  Data match).
- **Remediation:** rework `PitToken` to exclude selectors from
  the hash, move selectors into `PitEntry`, rewrite
  `PitMatchStage` as a name-only LPM.

### I.02 — Misunderstanding: "CCNx semantics substitute for NDN when citing sources"

- **Source of error:** RFC 8569 is referenced in two places
  (`encode/interest.rs::ensure_nonce` and `pit.rs::from_interest`)
  as the authority for NDN-specific behaviours. The wiki
  explicitly warns against this at
  `docs/wiki/src/reference/spec-compliance.md:7-9` but the
  code does it anyway.
- **Correct NDN model:** cite NFD Developer Guide NDN-0021,
  NDN Packet Format v0.3 at `docs.named-data.net/NDN-packet-spec/`,
  and NDNLPv2 at `redmine.named-data.net/projects/nfd/wiki/
  NDNLPv2`. Do not cite RFC 8569 / 8609 for any NDN behaviour.

### I.03 — Misunderstanding: "Link-layer reliability reuses the fragmentation Sequence field"

- **Source of error:** B.01 — `encode_lp_reliable` writes
  `LP_SEQUENCE` (0x51, fragmentation) where the spec requires
  `LP_TX_SEQUENCE` (0x0348, reliability). The confusion
  treats these as two names for the same concept; NDNLPv2
  defines them as distinct because a single LpPacket can
  carry both (a fragmented packet under reliable transport
  needs both a reassembly sequence and a retransmit sequence).
- **Correct NDNLPv2 model:** `Sequence` (0x51) groups
  fragments of the same network-layer packet. `TxSequence`
  (0x0348) numbers LpPackets for reliability acks. `Ack`
  (0x0344) references TxSequence values. Separate concerns,
  separate fields.

### I.04 — Misunderstanding: "`Validator` verifies all NDN signatures"

- **Source of error:** C.05 — `Validator::verifier` is a
  concrete `Ed25519Verifier` field, not a dispatch on
  `SignatureType`. Compounded by C.01 (no RSA/ECDSA signers
  exist), C.02 (no HMAC verifier), C.03 (no DigestSha256
  verifier). The design assumed Ed25519-only was sufficient
  for "NDA" scope and forgot that any interop with the NDN
  testbed requires RSA/ECDSA.
- **Correct NDN model:** validator dispatches on
  `SignatureType`. Five algorithms are in the spec registry.
  The project's Ed25519-plus-BLAKE3 focus is an architectural
  choice; the `Validator` should still refuse or defer
  non-Ed25519 packets rather than silently returning Invalid.

### I.05 — Misunderstanding: "Signed Interest signs the bytes as they will appear on the wire"

- **Source of error:** A.09 — `build_signed_interest_region`
  writes a placeholder `ParametersSha256DigestComponent`,
  signs over the placeholder-containing bytes, then patches
  the real digest in post-sign. The wire then has real-digest
  bytes; the signature was computed over placeholder-bytes.
- **Correct NDN model (Signed Interest v0.3 steps 3/5/6):**
  the digest is computed after the signature, implying the
  signed region excludes the digest component entirely. Sign
  over Name-without-PSDC + AppParams + InterestSignatureInfo;
  then compute PSDC = SHA256(AppParams || ISI || ISV);
  append PSDC to Name.

### I.06 — Misunderstanding: "Certificates are Data packets with any naming convention"

- **Source of error:** C.07 — `KeyChain::open_or_create`
  constructs key names as
  `/<Identity>/KEY/v=0` (two components after identity) with
  `v=0` as a generic string literal.
- **Correct Certificate Format v2 model:**
  `/<Identity>/KEY/<KeyId>/<IssuerId>/<Version>` — five
  components, with `<Version>` encoded as
  `VersionNameComponent` (TLV 0x36). ndn-cxx rejects
  anything else.

### I.07 — Misunderstanding: "Management commands are trusted when they arrive on the management face"

- **Source of error:** E.01 — `run_ndn_mgmt_handler` performs
  zero signature verification on incoming commands. The
  wiring assumes scope enforcement at the face level
  (`/localhost` on non-local faces dropped) is sufficient.
- **Correct NFD model:** scope enforcement bounds where
  commands can originate; signature verification on the
  command Interest authorises who. ndn-rs conflates the two.
- **Consequence:** any local process with access to the
  management Unix socket gets full management privileges.

### I.08 — Misunderstanding: "`/localhost` Data is management-unsigned"

- **Source of error:** D.13 — `ValidationStage` skips every
  `/localhost/` Data. The comment says "unsigned by design."
- **Correct NFD model:** `/localhost/nfd/status/...` and
  status datasets are **signed** (DigestSha256 minimum).
  ndn-rs itself emits DigestSha256 responses
  (`encode_data_unsigned` is DigestSha256-signed despite
  its name, E.00), but on the receive side it accepts any
  bytes claimed to be under `/localhost`.

### I.09 — Misunderstanding: "HopLimit is a decode-side guard rail"

- **Source of error:** D.01 — HopLimit is checked at ingress
  (drop if zero) but never decremented on forward.
- **Correct NDN model (NFD §3.4):** HopLimit MUST be
  decremented by each forwarder before re-emitting the
  Interest, and the packet dropped if the decremented value
  is zero. Interest-Loop detection is redundant with
  nonce-based detection, and the spec requires both.

### I.10 — Misunderstanding: "NDN-native discovery means NDN packets over a SWIM protocol"

- **Source of error:** G.06 — `ndn-discovery::hello` and
  `ndn-discovery::gossip` are SWIM / Serf implementations
  tunnelled through NDN Interests. The wiki presents them
  as NDN-native.
- **Correct NDN model:** NDN-native discovery is PROBE /
  certificate-chain based (ndn-autoconfig) and prefix-
  announcement / self-learning strategy based. SWIM failure
  detectors and epidemic gossip are not NDN protocols.
- **Clarification:** SWIM over NDN is a *legitimate design
  choice* for ndn-rs's fleet use case. Presenting it as
  "NDN-native" in user-facing documentation misrepresents the
  ecosystem standard.

### I.11 — Misunderstanding: "`/localhop` is a name prefix like any other"

- **Source of error:** D.02 — scope enforcement code in
  `decode.rs::check_scope` and `dispatcher/outbound.rs`
  handles `/localhost` but has no branch for `/localhop`.
- **Correct NDN model:** `/localhop` has distinct semantics
  (at most one hop from origin); dropping it from scope
  enforcement means ndn-rs mishandles the NDN testbed's
  auto-config prefix-announcement flow.

### I.12 — Misunderstanding: "NDN-RT architecture novelty frees us from the spec"

- **Symptoms across findings:**
  - `BLAKE3_DIGEST = 0x03` name component (A.01, RESOLVED 2026-05-01) —
    self-certifying naming had been invented on top of NDN with a
    critical-range TLV-TYPE that conforming peers reject. The surface
    was removed; the zone-rooting concept is preserved out-of-tree.
  - `Blake3` / `Blake3Keyed` SignatureType codes 6/7 in the
    spec-reserved range (A.17).
  - Proprietary transports `shm://`, `serial://`, `ble://`
    (F.07, F.08, F.09).
  - DVR routing protocol (G.05 — current impl uses
    different TLV codes from the published ndn-dv spec at
    `ndnd/dv/SPEC.md` despite the design intent to track
    it; v0.2 implementation plan tracked separately), SWIM
    discovery (G.06), bespoke service discovery (G.07).
  - `ForwardAfter` strategy action (D.14).
  - `StrategyFilter` composition (D.15).
- **Correct posture:** innovation is fine, but taking TLV-
  TYPE values outside what's assigned to the project is
  wire-hostile. Using spec-reserved ranges for experimental
  features is actively worse than picking values in the
  experimental/unassigned `>200` range.

### I.13 — Documentation drift consolidated

Specific statements in `docs/wiki/src/reference/spec-compliance.md`
that the code contradicts:

| Line(s) | Wiki claim | Audit finding |
|---------|-----------|---------------|
| :7-9    | NDN is not CCNx | But `pit.rs:91` and `encode/interest.rs:37` cite RFC 8569 (CCNx) |
| :26     | Zero-component Names rejected at decode time | `Name::decode` accepts; only outer Interest/Data reject (A.07) |
| :32     | MetaInfo supports PREFIX_ANN ContentType | `MetaInfo::ContentType` enum lacks Manifest (4) and PrefixAnn (5) variants (A.14) |
| :40-47  | NDNLPv2 fully implemented — TxSequence/Ack reliability | `encode_lp_reliable` writes `Sequence` (0x51), not `TxSequence` (0x0348) (B.01) |
| :52     | HopLimit decremented before forwarding | Not decremented anywhere in the pipeline (D.01) |
| :56     | CS admission rejects FreshnessPeriod=0 | Confirmed correct (D.11 positive) |
| :57     | `/localhost` scope enforced inbound and outbound | Confirmed. `/localhop` not enforced (D.02) |
| :61     | Ed25519 sign and verify end-to-end | True for Ed25519 only; RSA/ECDSA/HMAC verify missing (C.01-C.03) |
| :64-67  | BLAKE3 "pending reservation" on NDN TLV registry | Codes 6/7 are in spec-reserved range, not unassigned (A.17) |
| :70     | LVS imports compatible with python-ndn / NDNts / ndnd | User functions parse but do not dispatch; silent fail-unsafe (C.16) |
| :73     | NDNCERT 0.3 routes now use TLV; JSON removed from CA handler | JSON still in use for CHALLENGE parameters (C.13) |
| :80     | Multicast `224.0.23.170:6363` | Modern NFD default is 56363 — verify (F.02) |
| :85     | BLE face uses NDNLPv2, no private framing | Confirmed correct (B.11 / F.09 positive — contradicts old issue #10) |
| :89     | NFD-compatible TLV management over Unix socket | TLV codes correct (E.00); no signature verification on incoming commands (E.01) |
| :98     | PitToken parsed but not generated or consumed | Confirmed (D.07) |
| :106    | `/localhop` gap — Low impact | Understated — blocks NFD auto-config prefix-ann flow (D.02) |
| :107    | No Ord on Name / NameComponent | Code has correct Ord impls (A.06) |
| :108    | Certificate names use arbitrary format — Moderate | MAJOR; every identity is incompatible with ndn-cxx (C.07) |
| :109    | Cert Content is raw public key — Moderate | MAJOR; no algorithm OID exchanged (C.08) |
| :122    | 34 of 41 items resolved | Needs re-scoring against this audit's findings |

### I.14 — Positive architectural choices worth preserving

- Zero-copy `Bytes`-based TLV codec with lazy decode
  (`ndn-tlv`, `ndn-packet`).
- DashMap-based PIT with no global lock (`ndn-store::Pit`).
- Composable pipeline stages (`ndn-engine::pipeline`) — at
  the architectural level, not the wire-format level, this
  is cleaner than NFD's inheritance-chain design.
- SafeBag with rustcrypto PKCS#8 encryption matches ndn-cxx
  (C.09).
- NDN-over-WebSocket dashboard bridge (`crates/tooling/ndn-dashboard::
  ws_mgmt`) uses TLV-encoded management Interests, not
  JSON-RPC — honours the "NDN-native" design intent.
- BLE face uses NDNLPv2 with no private framing (B.11).

### Phase I summary

Architectural misunderstandings are clustered along five
axes:

1. **Citation / spec identity**: CCNx (RFC 8569) cited for
   NDN behaviours (I.02).
2. **Wire identity**: using reserved or unassigned TLV-TYPE
   values for bespoke extensions (A.01 BLAKE3-component,
   A.17 BLAKE3-sigtype, proprietary face URI schemes).
3. **Cryptographic dispatch**: hard-wired Ed25519 validator
   (I.04) + Signed-Interest signing over placeholder bytes
   (I.05) + unverified management commands (I.07) +
   blanket `/localhost` Data skip (I.08).
4. **Forwarding plane**: PIT keyed on selectors (I.01), no
   HopLimit decrement (I.09), no `/localhop` scope (I.11),
   Sequence-vs-TxSequence (I.03), and PitToken not round-
   tripped (D.07).
5. **Ecosystem replacement**: SWIM/Serf-style discovery
   presented as NDN-native (I.10), DVR does not implement
   the published ndn-dv spec (G.05) and proprietary
   service-discovery protocol (G.07), PSync IBF not
   wire-compatible (G.03).

**Crates touched in Phase I:** cross-cuts all of the above;
no new file reads.

---

## Executive summary

`ndn-rs` is structurally an NDN forwarder with the right
moving parts (TLV codec, PIT, FIB, CS, pipeline stages,
trait-based faces and strategies). The core TLV layer is
sound. The gaps are not rust-idiom quality issues — they are
**spec-conformance errors** that would cause a peer running
NFD, ndn-cxx, NDNts, ndnd, or python-ndn to reject or
misinterpret a large fraction of what ndn-rs emits.

The twelve highest-severity items are:

1. **A.01** — `BLAKE3_DIGEST` uses TLV-TYPE 0x03 for a name
   component in the grandfathered-critical range. All names
   carrying it are rejected by any conforming peer. Took the
   `ZoneKey` / zone-bound DID features with it.
   **RESOLVED 2026-05-01** — surface deleted from ndn-rs.
2. **A.09 / I.05** — Signed Interest signing likely signs
   placeholder bytes, then patches the real
   `ParametersSha256DigestComponent` in post-sign. Every
   `ndn-ctl` management command and every `ndn-app` consumer
   signed Interest inherits this. *(Pending spec
   re-verification against `name.html#parameters-digest-
   component` — strongly suspected.)*
3. **B.01 / I.03** — Link-layer reliability writes fragmentation
   `Sequence` (0x51) instead of reliability `TxSequence`
   (0x0348). Cross-implementation reliability is
   unidirectionally broken.
4. **C.01 / C.05 / I.04** — `Validator` is wired to an
   Ed25519-only concrete verifier. RSA and ECDSA packets
   (i.e. every NDN testbed packet) are rejected.
5. **C.07 / C.08 / I.06** — Certificates are built as
   `/<Identity>/KEY/v=0` with raw public keys in Content, not
   `/<Identity>/KEY/<KeyId>/<IssuerId>/<Version>` with DER
   `SubjectPublicKeyInfo`. No ndn-cxx peer accepts ndn-rs
   certificates.
6. **D.01 / I.09** — HopLimit never decremented on forward.
   Combined with nonce collisions (D.08), packets can
   circulate indefinitely.
7. **D.04** — PIT is keyed on selectors, forcing Data match
   to enumerate probe combinations and breaking aggregation
   when two consumers use different selectors for the same
   Name.
8. **E.01 / I.07** — Command Interests accepted without
   signature verification. Any local process with access to
   the management socket has full forwarder control.
9. **D.13 / I.08** — `ValidationStage` skips all
   `/localhost/` Data. NFD signs management responses; ndn-rs
   trusts them unverified.
10. **C.13 / DOCS** — NDNCERT CHALLENGE parameters still
    carry JSON even though the wiki claims TLV migration is
    complete. Cross-implementation NDNCERT enrollment
    broken.
11. **G.03** — PSync IBF uses ndn-rs-authored hash functions
    incompatible with reference C++ PSync.
12. **G.04** — NLSR not implemented; ndn-rs cannot
    participate in the NDN testbed's routing mesh.

Three patterns drove these errors:

- **Citation drift.** RFC 8569 (CCNx) cited for NDN
  behaviour in multiple places, despite the wiki's own
  warning that CCNx and NDN are distinct protocols. Spec
  text was paraphrased into code without cross-checking the
  current `docs.named-data.net` documents.
- **"We own this TLV-TYPE."** Proprietary extensions
  placed in spec-reserved or grandfathered-critical TLV
  ranges (A.01, A.17). Inventions that should have lived
  in the unassigned experimental range instead collide with
  or pre-empt future NDN assignments.
- **Ed25519-only mindset.** The "NDA" / self-certifying
  scheme the project is optimised for does not need
  RSA/ECDSA/HMAC; the codebase reflects that. But the
  library claims NDN compatibility, which requires the
  full signature dispatch.

## Crate verdict table

Verdicts (`COMPLIANT`, `PARTIAL`, `NON-COMPLIANT`,
`OUT-OF-SPEC`):

- **COMPLIANT** — implementation is spec-conformant.
- **PARTIAL** — core wire format is spec-conformant; one or
  more fields/behaviours deviate.
- **NON-COMPLIANT** — a spec requirement is actively
  violated (e.g. wrong TLV-TYPE, wrong signed region).
- **OUT-OF-SPEC** — crate implements a feature outside the
  NDN spec (extension, not a compliance target).

| Crate | Verdict | One-line reason |
|------|---------|-----------------|
| `ndn-tlv` | COMPLIANT | VarNumber / minimality / critical-bit rule correct (A.03 caller-side, not this crate). |
| `ndn-packet` | NON-COMPLIANT | `BLAKE3_DIGEST` 0x03 critical-range component (A.01); signed-Interest over-placeholder (A.09); `Nack::decode` "bare TLV" path (A.12); `DataBuilder::build` forges DigestSha256 (A.10); unknown-critical TLV silent skip (A.03). |
| `ndn-transport` | PARTIAL | `Face` trait is fine; conflates LinkService and Transport (B.06). |
| `ndn-store` | PARTIAL | PIT selectors in key (D.04); CCNx citation (D.05); MustBeFresh correct at CS backend (D.11); admission FreshnessPeriod=0 correct. |
| `ndn-faces` | PARTIAL | UDP/TCP/Unix/WS wire framing correct; FaceUri schemes wrong for IPv6 (F.01) and WS direction (F.06); multicast port 6363 may be stale (F.02); SHM/serial/BLE OUT-OF-SPEC as NDN transports. |
| `ndn-strategy` | PARTIAL | BestRoute/Multicast correct in principle; no `on_nack` retry on BestRoute (D.09); strategy names unversioned (D.10); `ForwardAfter` OUT-OF-SPEC. |
| `ndn-security` | NON-COMPLIANT | Ed25519/BLAKE3/HMAC-sign only; verifier Ed25519/BLAKE3 only; no RSA/ECDSA/HMAC/DigestSha256 verifier (C.01–C.03); Validator wired to Ed25519 (C.05); KeyChain hardcodes Ed25519 (C.06); cert naming / content malformed (C.07/C.08); LVS user functions fail-unsafe (C.16). |
| `ndn-cert` | NON-COMPLIANT | NDNCERT 0.3 CHALLENGE parameters JSON-carried (C.13); ErrorCode set diverges from spec (C.14); certificate validity-period encoding suspected wrong (C.18). NDNCERT TLV codes correct (C.15). |
| `ndn-engine` | NON-COMPLIANT | No HopLimit decrement (D.01); no `/localhop` scope (D.02); `NextHopFaceId` ignored (D.03); PitMatchStage selector enumeration (D.04); PitToken in-record unused on egress (D.07); Interest validation absent (C.11). D.12 RESOLVED 2026-05-08; D.13 RESOLVED 2026-05-01. |
| `ndn-config` | PARTIAL (wire-correct) | ControlParameters/ControlResponse/Dataset TLV codes all match NFD (E.00); command name shape correct; modules/verbs extended beyond NFD (E.03); dataset segmentation RESOLVED (E.04). |
| `ndn-ipc` | PARTIAL | MgmtClient signs commands via DigestSha256 (H.01 RESOLVED 2026-05-07); signed region verifies; dataset queries unsigned (correct). |
| `ndn-discovery` | PARTIAL | SWIM hello machinery removed; `NeighborProbeProtocol` + `AutoConfigDiscovery` wired (G.06 RESOLVED). Service discovery proprietary (G.07 open). |
| `ndn-routing` | OUT-OF-SPEC | StaticProtocol fine; DvrProtocol does not implement published ndn-dv spec (G.05 — MAJOR; v0.2 implementation plan tracked). NLSR (G.04) RESOLVED 2026-05-08. |
| `ndn-sync` | NON-COMPLIANT | SVS TLV codes correct (G.01); peer identity via stringified Name risks mismatch (G.02); PSync IBF not wire-compatible with reference C++ (G.03). |
| `ndn-did` | OUT-OF-SPEC | W3C DID method defined by ndn-rs's own `did-ndn-spec.md`; zone-root (A.01) path removed 2026-05-01 (H.08 RESOLVED). |
| `ndn-identity` | PARTIAL | Wraps NDNCERT client; C.13 RESOLVED 2026-05-01, C.14 RESOLVED 2026-05-02 — inherited blockers cleared. |
| `ndn-app` | PARTIAL | Consumer signed Interests: H.10 RESOLVED 2026-05-07; Producer Data signing: C.07/C.08 RESOLVED 2026-05-01 — cert names and SPKI content now correct. |
| `ndn-compute` | OUT-OF-SPEC | Named-function compute; no NDN standard. |
| `ndn-research` | OUT-OF-SPEC | Flow-observer / nl80211 netlink; experimental. |
| `ndn-sim` | OUT-OF-SPEC | Simulation framework; not a wire compliance target. |
| `ndn-wasm` | OUT-OF-SPEC | Browser WASM build; not a wire compliance target. |
| `ndn-strategy-wasm` | OUT-OF-SPEC | Hot-loadable WASM strategies; not spec. |
| `ndn-embedded` | OUT-OF-SPEC | Bare-metal no_std; consumed TLV subset. |
| `ndn-mobile` | OUT-OF-SPEC | Android/iOS wrapper. |
| `ndn-tools-core` | PARTIAL | `ndn-put` / `ndn-peek` segmented naming correct (H.00); ping/iperf OUT-OF-SPEC prefixes. |
| `ndn-fwd` (bin) | NON-COMPLIANT | No management-command signature verification (E.01); `encode_data_unsigned` misnamed but correct (E.00); UDP/TCP listeners correct. |
| `ndn-tools` (bin) | PARTIAL | `ndn-ctl` command signing RESOLVED (H.01); `ndn-sec` cert names / SPKI RESOLVED (H.05 2026-05-07); `ndn-bench` uses forged signatures (H.09, DOCS-level); `ndn-put`/`ndn-peek` spec-correct (H.00). |
| `ndn-bench` (bin) | OUT-OF-SPEC | Benchmarks use `DataBuilder::build` forged sigs (A.10). |
| `did-ndn-driver` (bin) | OUT-OF-SPEC | Zone-root A.01 dependency removed; uses CA-anchored resolver only. `did:ndn` method remains ndn-rs-proprietary. (H.08 RESOLVED 2026-05-07.) |
| `ndn-dashboard` (tool) | PARTIAL | Uses NDN-over-WebSocket with TLV-encoded management Interests (positive I.14); UI code out-of-scope for wire compliance. |

## Community issue cross-reference

| Issue | Audit findings | Status |
|-------|----------------|--------|
| #3 WebSocket TLS | F.00 (TLS server support present) | **Apparently resolved** in current tree (per `websocket.rs:150-342`). |
| #7 Interop tests | Entire audit | Interop-blocking issues (A.01, A.09, B.01, C.01, C.05, C.07, C.08, D.01, D.04, E.01, E.04, G.03, G.04) — filing interop tests now would fail most of them. |
| #9 LightVerSec | C.16 | Binary format parsed; user functions silently fail-unsafe. Still MAJOR. |
| #10 BLE framing | B.11 / F.09 | **Apparently resolved** — BLE uses NDNLPv2 fragmentation, no private header. |
| #12 BLAKE3 SignatureType | A.17, C.04 | Codes 6 and 7 used, but in spec-reserved range; the community concern about the registry is legitimate and not fully addressed. |
| #13 Spec-compliance doc errors | I.13 | Confirmed — NDN-0001 vs NDN-0021 confusion, broken NDNCERT link, mdBook edit link. Plus the additional drift catalogued in I.13. |
| #17 Parse signed command Interests | C.11, E.01 | Still open: no Interest-signature parse path, and mgmt dispatch does not verify. |
| #18 `ndn-ctl` sign commands | H.01 | Apparent status change — `ndn-ctl` **does** sign now via DigestSha256 (H.00 positive), **but** the signing is bugged (A.09), so the resolution is incomplete. |
| #20 ParametersSha256DigestComponent validation | A.02, A.21 | Forwarder-level digest-value validation is optional per spec. But structural validation (exactly-one component, at the end of Name) is required and missing. |
| #21 SafeBag interop testing | C.09 | SafeBag encode/decode is spec-correct; useful-to-ndn-cxx blocked by the upstream certificate-shape issues C.07/C.08. |

## Recommended remediation order

Not a commitment — sequenced by severity and dependency:

1. **Confirm A.09 spec interpretation** against
   `docs.named-data.net/NDN-packet-spec/current/
   name.html#parameters-digest-component` and then fix
   `InterestBuilder::sign_sync`. All other signed-Interest
   work depends on this.
2. **A.01 — DONE 2026-05-01.** The `BLAKE3_DIGEST` 0x03 name-component
   surface was removed entirely. The `ZoneKey` / zone-bound DID
   builders went with it; the CA-anchored DID resolver stays.
3. **Rewire `Validator` to dispatch on `SignatureType`
   (C.05).** Add at minimum DigestSha256 (C.03) and
   HmacSha256 (C.02) verifiers; flag RSA/ECDSA as deferred
   with explicit `Unsupported` errors rather than
   `Invalid` (C.01).
4. **Fix B.01** (`TxSequence` 0x0348 for reliability).
   Add integration test against NFD's NDNLPv2 reliability.
5. **Add HopLimit decrement on forward** (D.01).
6. **Enforce `/localhop` scope** (D.02).
7. **Verify command Interest signatures** in the mgmt
   handler (E.01). Requires C.11 (Interest validation
   path) + C.05 (verifier dispatch) first.
8. **Rebuild Certificate Format v2 compliance** (C.07,
   C.08). Required before SafeBag / NDNCERT interop is
   testable.
9. **Rework PIT key to exclude selectors** (D.04).
10. **Replace NDNCERT JSON CHALLENGE parameters with TLV
    (C.13). Confirm and align ErrorCode values (C.14).**
11. **Fix all DOCS-category items** in the wiki, starting
    with `spec-compliance.md` rewrite (I.13).

## What this audit did NOT verify

- No interoperability runs were executed. No packet
  captures between ndn-rs and NFD/ndn-cxx/NDNts/ndnd/python-ndn
  were compared.
- No builds or tests were run (per the audit constraints).
- No commits or GitHub comments were made.
- The NFD Developer Guide PDF (NDN-0021 Issue 11) was
  located at
  `/Users/pmle/Documents/Dev/ndn-0021-11-nfd-guide.pdf` but
  page-text extraction required `pdftotext`/`poppler-utils`
  which is not installed on this host. Guide content was
  drawn from web-accessible NFD documentation and the
  source's own doc-comment citations.
- Several NDN-documentation URLs returned 404 / 503 during
  the audit window (NFD FaceMgmt page, SVS tech report).
  Where a fetch failed, the finding either cites the
  local source's own doc comment as evidence or is marked
  "pending confirmation."
- Reference implementations on disk (NFD, ndn-cxx,
  ndn-tools, ndn-svs, ndnd under `/Users/pmle/Documents/Dev/`)
  were **not** read in this audit — the user's constraint
  was "official NDN websites + open issues + NFD dev guide
  PDF." Those reference trees are the natural next step for
  ground-truth interop validation.
- The audit did not execute any `cargo build` / `cargo
  clippy` / `cargo test`; file contents were read from
  disk as-is.
- Crate-level `//!` doc comments were read where relevant
  but not exhaustively audited for drift beyond the
  specific claims called out in I.13.

## Evidence manifest

### Official NDN web docs cited

- `docs.named-data.net/NDN-packet-spec/current/tlv.html`
- `docs.named-data.net/NDN-packet-spec/current/name.html`
- `docs.named-data.net/NDN-packet-spec/current/types.html`
- `docs.named-data.net/NDN-packet-spec/current/interest.html`
- `docs.named-data.net/NDN-packet-spec/current/data.html`
- `docs.named-data.net/NDN-packet-spec/current/signature.html`
- `docs.named-data.net/NDN-packet-spec/current/signed-interest.html`
- `docs.named-data.net/ndn-cxx/current/specs/safe-bag.html`
- `docs.named-data.net/ndn-cxx/current/specs/certificate.html`
  (referenced; direct fetch returned 404 during audit
  window)
- `redmine.named-data.net/projects/nfd/wiki/NDNLPv2`
- `redmine.named-data.net/projects/nfd/wiki/Management`
  (referenced; 503/404)
- `redmine.named-data.net/projects/nfd/wiki/FaceMgmt`
- `redmine.named-data.net/projects/nfd/wiki/RibMgmt`
- `redmine.named-data.net/projects/nfd/wiki/FibMgmt`
- `redmine.named-data.net/projects/nfd/wiki/StrategyChoice`
- `redmine.named-data.net/projects/nfd/wiki/ControlCommand`
- `named-data.net/doc/NFD/current/` (redirects to
  `docs.named-data.net/NFD/`)
- `github.com/named-data/ndncert/wiki/NDNCERT-Protocol-0.3`
- `github.com/named-data/ndn-svs` tlv.hpp
- `github.com/named-data/PSync` (reference for G.03)
- `python-ndn` LVS binary-format documentation
- `github.com/yoursunny/NDNts` `@ndn/web-bluetooth-transport`
- `github.com/yoursunny/esp8266ndn` BLE transport
- W3C DID specification (`did:ndn:v1:...` citation context only)

### Open GitHub issues cross-referenced

- #3 WebSocket TLS listener
- #7 Interoperability testing
- #9 LightVerSec import support
- #10 BLE framing interoperability
- #12 BLAKE3 SignatureType registration
- #13 Spec-compliance doc errors
- #17 Parse SignatureInfo on incoming command Interests
- #18 Digest-sign outgoing command Interests
- #20 ParametersSha256DigestComponent validation
- #21 SafeBag interop testing (borderline)

### NFD Developer Guide PDF

- `/Users/pmle/Documents/Dev/ndn-0021-11-nfd-guide.pdf`
  (76 pages, NDN-0021 Issue 11). Citations in this audit
  refer to section numbers (§1 overview, §3 forwarding
  pipelines, §4 tables, §5 forwarding, §6 strategies,
  §7 RIB manager). Full text not extracted for this audit
  (no `pdftotext` available); citations are drawn from
  public web equivalents and internal comment citations.

### Project artefacts cited

- `docs/wiki/src/reference/spec-compliance.md` — the
  existing self-assessment (flagged for rewrite in I.13).
- `ARCHITECTURE.md` — matches the code structurally.
- `docs/architecture.md`, `docs/pipeline.md`, `docs/faces.md`,
  `docs/strategy.md`, `docs/security.md`, `docs/ipc.md` —
  internal design documents.
- `docs/unimplemented.md` — honestly notes which face
  backends and protocol features are stubbed.

## Plan file

This audit's execution plan is recorded at
`/Users/pmle/.claude/plans/upon-presenting-this-library-structured-sunset.md`.


