# NDN Spec-Compliance Cross-Reference — 2026-05-01

> **Status:** complementary to `spec-compliance-audit-2026-04-20.md`. That
> audit drew evidence only from public NDN documents and open issues; this
> document is the cross-reference pass against on-disk reference
> implementations and the named-data deepwikis. Each finding is paired with
> a reverification recipe so a future session can prove the finding is real
> before fixing it.
>
> **Sources consulted (not in original audit):**
>
> - `/Users/pmle/Documents/Dev/ndn-cxx/` — ndn-cxx C++ reference (`master` checkout)
> - `/Users/pmle/Documents/Dev/NFD/` — NFD C++ daemon (`master`)
> - `/Users/pmle/Documents/Dev/ndnd/` — ndnd Go forwarder + std library
> - `/Users/pmle/Documents/Dev/ndn-svs/` — ndn-svs C++ sync reference
> - `/Users/pmle/Documents/Dev/ndn-tools/` — reference NDN tools
> - https://deepwiki.com/named-data/ndn-cxx
> - https://deepwiki.com/named-data/NFD
> - https://deepwiki.com/named-data/ndnd
> - https://redmine.named-data.net/projects/ndn-tlv/wiki/SignatureType
>   (current TLV registry, post-yoursunny BLAKE3 registration)

## How to read this document

Each entry has the shape:

```
### <ID> — <short title>

- Status:       CONFIRMED | REFUTED | NUANCED | NEW
- Reference:    <ndn-cxx / NFD / ndnd / ndn-svs file:line>
- ndn-rs:       <crate path:line>
- Reverify:     RUST-UNIT  | INTEROP-SCRIPT | GREP-PROOF | WIRE-CAPTURE
- Witness:      <executable recipe — exact command(s) and pass/fail criterion>
- Witness file: <testbed/tests/audit/<name>.sh — existing or to-add>
```

**Reverification taxonomy:**

- **RUST-UNIT** — assertable inside `cargo test -p <crate>`; no external
  daemon needed. Cheapest. Used when the bug is observable purely in
  encode/decode behaviour of ndn-rs types.
- **GREP-PROOF** — the finding is the absence (or presence) of a string
  in the source tree. A `grep` invocation with a known-empty/known-non-empty
  expectation suffices.
- **INTEROP-SCRIPT** — needs the `testbed/` docker-compose harness
  (ndn-fwd + NFD + yanfd + ndn-cxx tools). Bash script under
  `testbed/tests/audit/`.
- **WIRE-CAPTURE** — needs `tshark` / `tcpdump` against a running peer
  pair; the script captures bytes and asserts a TLV-level shape.

**Pass/fail rule** (mirrors `testbed/tests/audit/_template.sh`):

- Exit `0` ⇒ ndn-rs matches spec. After the fix, this is the steady state.
- Exit `1` ⇒ spec violation present. Today every CONFIRMED/NEW finding
  must exit `1` to count as proven.
- Exit `2` ⇒ dependency missing (skip; not a result).

The cross-reference itself does NOT include witness execution — running
the harness against live containers is left for the future session.
What this document GUARANTEES is that every finding has a recipe whose
outcome is binary and reproducible by any subsequent operator.

---

## Section 1 — Refutations (REMOVE from audit)

These findings, originally in `spec-compliance-audit-2026-04-20.md`, are
**withdrawn** based on the reference cross-reference. The audit doc
should be updated in a separate commit; this section records the evidence.

### R.1 — A.17 / C.04 (BLAKE3 SignatureType codes 6/7 in spec-reserved range)

- **Original claim:** "Codes 6 and 7 are *reserved*, not unassigned. Using
  a reserved code stakes out a number that the registry may officially
  assign to something else."
- **Refutation evidence:** the NDN TLV registry at
  https://redmine.named-data.net/projects/ndn-tlv/wiki/SignatureType now
  lists `6 = Blake3` and `7 = Blake3Keyed` (yoursunny's registration;
  ndn-rs memory entry `project_blake3_sig_types_reserved.md` already
  noted this). ndn-cxx's `security/security-common.hpp` and
  `encoding/tlv.hpp` have not yet caught up to the registry — but the
  registry, not ndn-cxx headers, is authoritative.
- **What needs to change:**
  - Remove A.17 from `spec-compliance-audit-2026-04-20.md` MAJOR list.
  - Update stale comments in `crates/foundation/ndn-packet/src/encode/data.rs:12,219-220`
    and `crates/foundation/ndn-packet/src/name.rs:55-60` that still
    describe codes 6/7 as "experimental, not yet in the registry."
- **Reverify (REFUTATION, GREP-PROOF):** assert the registry page lists
  6 and 7. Single command:
  `curl -s https://redmine.named-data.net/projects/ndn-tlv/wiki/SignatureType | grep -E '\b6 = Blake3\b'`
  must exit 0.
- **Witness file:** none required (refutation is documentation-only).

### R.2 — B.03 (LP decoder accepts bare Interest/Data as fragment)

- **Original claim:** "LP decoder synthesizes a fragment from a bare
  Interest/Data inside the LpPacket body … no spec-compliant peer will
  ever emit this form."
- **Refutation evidence:** ndn-cxx `lp/packet.cpp:107-110` treats a
  top-level `tlv::Interest` or `tlv::Data` inside an `LpPacket` body as
  the implicit Fragment. This is a reference-implementation tolerance,
  not an ndn-rs invention.
- **Reverify (REFUTATION, GREP-PROOF):** `grep -nE 'Interest|Data' /Users/pmle/Documents/Dev/ndn-cxx/ndn-cxx/lp/packet.cpp`
  shows the relevant branch around lines 107-110. No witness script needed.

### R.3 — B.04 (PitToken 1-32 byte bound is overstrict)

- **Original claim:** "PitToken length bounded to 1-32 bytes but the spec
  says only 'one or more bytes.'"
- **Refutation evidence:** ndn-cxx `lp/pit-token.cpp:28-37` defines the
  bound `LENGTH_MIN = 1` and `LENGTH_MAX = 32` and rejects out-of-range.
  ndn-rs's bound matches the reference exactly.
- **Reverify:** ndn-cxx file:line above. No witness needed.

---

## Section 2 — Confirmations (already in audit, now cross-validated)

For findings already in `spec-compliance-audit-2026-04-20.md`, cross-reference
adds the **specific reference-implementation citation** that proves the
spec interpretation. Listed by audit ID with the new evidence and the
reverification recipe. Severity is unchanged from the audit unless noted.

### A.01 — `BLAKE3_DIGEST` TLV-TYPE 0x03 (RESOLVED 2026-05-01, was BLOCKER)

- **Reference:** ndn-cxx `encoding/tlv.hpp:73-80` — type 3 unassigned.
  Critical-bit rule at `tlv.hpp:161-165` (`type ≤ 31 || type & 1`).
- **Resolution:** the BLAKE3_DIGEST 0x03 surface was removed from
  ndn-rs. The `tlv_type::BLAKE3_DIGEST` constant, the
  `NameComponent::blake3_digest` / `as_blake3_digest` helpers, the
  `Name::append_blake3_digest` / `zone_root_from_hash` / `is_zone_root`
  helpers, and the `blake3digest=` Display alt-form were deleted from
  `crates/foundation/ndn-packet/src/`. The `ZoneKey` module was deleted
  from `crates/engine/ndn-security/src/zone.rs`; the
  `build_zone_did_document` / `build_zone_succession_document` builders
  were deleted from `did/convert.rs`; the `is_zone_root()`-dispatched
  zone branch was removed from `did/resolver/ndn.rs`.
- **Reverify (GREP-PROOF, replaces INTEROP-SCRIPT):** witness
  `testbed/tests/audit/a01_blake3_name_component.sh` greps for the
  forbidden surface; exits 0 today, trips back to FAIL on regression.
  The original interop test became vacuous because ndn-rs cannot emit
  type-3 bytes anymore. Before/after transcripts at
  `testbed/tests/audit/transcripts/a01_{before,after}.txt`.
- **Witness file:** `testbed/tests/audit/a01_blake3_name_component.sh`.

### A.02 / A.21 — `ParametersSha256DigestComponent` structural validation missing (RESOLVED 2026-05-02, was MAJOR)

- **Reference:** ndn-cxx `interest.cpp:171-173,303,692-710` —
  `wireDecode` rejects >1 PSDC and `s_autoCheckParametersDigest`
  invokes `isParametersDigestValid` (which returns false on
  AppParams-without-PSDC). ndnd `std/ndn/spec_2022/spec.go:513-518`
  rejects when the *last* Name component isn't PSDC and AppParams is
  present.
- **Resolution:** new `validate_psdc_structure` + `body_has_app_params`
  helpers in `crates/foundation/ndn-packet/src/interest.rs`. Called from
  `Interest::decode` immediately after `Name::decode`. Three rejection
  paths: AppParams without PSDC, PSDC not at last position, more than
  one PSDC. Digest *value* validation remains out of scope (still
  application-layer per spec). Pre-existing test
  `decode_app_params_without_digest_accepted` was inverted to
  `decode_app_params_without_digest_rejected`.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/a02_psdc_structural.sh` runs
  `cargo test -p ndn-packet --features std --lib --quiet a02_` which
  matches three regression tests
  (`a02_decode_rejects_app_params_without_psdc`,
  `a02_a21_decode_rejects_psdc_not_last`,
  `a02_decode_rejects_multiple_psdc`). Before/after transcripts at
  `testbed/tests/audit/transcripts/a02_psdc_structural_{before,after}.txt`.

### A.03 / A.04 / N.04 — Unknown critical TLVs silently ignored; element ordering not enforced (RESOLVED 2026-05-02, was MAJOR)

- **Reference:** ndn-cxx aborts on unknown criticals at every body level
  (`interest.cpp:286-300`, `data.cpp:182`, `signature-info.cpp:158`,
  `link.cpp:67`, `prefix-announcement.cpp:60`). Order-tracking via
  `lastElement` cursor in `interest.cpp:183-300`.
- **Resolution:** new `ndn_packet::is_critical_tlv_type` helper encodes
  the `tlv.html` rule. New body-level structural passes
  `validate_interest_body_structure` and `validate_data_body_structure`
  walk the body once after `Name::decode`, tracking a `last_element`
  cursor (A.04) and rejecting unknown critical TLV-TYPEs (A.03). The
  same critical-bit check landed in the match-arm fallthroughs of
  `MetaInfo::decode` and `SignatureInfo::decode` (N.04). Pre-existing
  test wire `wire_ndnd_data_no_metainfo_decode` had a stale outer
  length (0x15 vs the actual 0x17); fixed in the same pass.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/a03_unknown_critical_tlv.sh` runs three filters
  (`a03_`, `a04_`, `n04_`) covering 10 regression tests in
  `ndn-packet`. Before/after transcripts at
  `testbed/tests/audit/transcripts/a03_unknown_critical_tlv_{before,after}.txt`.

### A.10 — `DataBuilder::build()` forges DigestSha256 (RESOLVED 2026-05-01, was MAJOR)

- **Reference:** ndn-cxx `security/transform/digest-filter.cpp` defines
  the SHA-256 of the signed region as the only valid SignatureValue for
  type-0 signatures.
- **Resolution:** `DataBuilder::build()` is now a thin wrapper around the
  pre-existing `sign_digest_sha256()` fast path
  (`crates/foundation/ndn-packet/src/encode/data.rs`); the wire layout
  is unchanged but the `SignatureValue` is the real
  `ring::digest::SHA256` over the signed region. `build()` is gated on
  `feature = "std"` — both no_std consumers in the workspace
  (`ndn-embedded`, `ndn-wasm`) avoid `DataBuilder` so this introduces no
  caller breakage. The honest "non-conformant, no signature fields"
  helper remains `sign_none()`.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/a10_databuilder_build_sig.sh` runs
  `cargo test -p ndn-packet --features std --lib --quiet
  a10_databuilder_build_emits_real_sha256` which builds a Data via
  `.build()`, decodes it, and asserts
  `sig_value() == SHA-256(signed_region())`. Before/after transcripts
  at `testbed/tests/audit/transcripts/a10_databuilder_build_sig_{before,after}.txt`.

### A.12 — Invented "bare Nack TLV (0x0320)" form (MAJOR)

- **Reference:** ndn-cxx `lp/nack.cpp:28-40` — `lp::Nack` wraps an
  Interest plus an LpPacket NackHeader; no top-level decode path. Type
  800 (=0x320) is parsed only as an `lp::Packet` header field via
  `field-decl.hpp` machinery.
- **ndn-rs:** `crates/foundation/ndn-packet/src/nack.rs:51-102`,
  `build_nack` at lines 112-126 emits the invented form.
- **Reverify (RUST-UNIT + INTEROP-SCRIPT):**
  - Unit: capture bytes from `build_nack`, then attempt to parse with
    a minimal LpPacket decoder. Must fail.
  - Interop: send the bytes from `build_nack` over a UDP face to NFD;
    NFD must drop with a "malformed packet" log line.
- **Witness file:** new — `testbed/tests/audit/a12_bare_nack_tlv.sh` (to add).

### B.01 / I.03 — TxSequence (0x0348) vs Sequence (0x51) confusion (RESOLVED 2026-05-01, was BLOCKER)

- **Reference:** NFD `daemon/face/lp-reliability.cpp:222` calls
  `assignTxSequence` writing `TxSequenceField`. ndn-cxx
  `lp/tlv.hpp:39,51` defines `Sequence = 81` (0x51) distinct from
  `TxSequence = 840` (0x0348).
- **Resolution:** three coupled fixes:
  1. `encode_lp_reliable` in `crates/foundation/ndn-packet/src/lp/encode.rs`
     now writes `LP_TX_SEQUENCE` (0x0348). Signature changed: third arg
     became `frag_info: Option<(u64, u64, u64)>` carrying
     `(sequence, frag_index, frag_count)` for fragmented frames so the
     network-packet `Sequence` (0x51) is emitted *orthogonally* to the
     per-LP `TxSequence`.
  2. `extract_acks` in `crates/foundation/ndn-packet/src/lp/fragment.rs`
     now reads `0x0348` for the peer's TxSequence (was `0x51`).
  3. `LpReliability` in `crates/faces/ndn-faces/src/net/reliability.rs`
     split `next_seq` into `next_seq` (network-packet, increments per
     packet) and `next_tx_seq` (per-LP, increments per fragment); the
     `unacked` map keys on TxSequence (Acks reference TxSequence values).
- **Reverify (RUST-UNIT, replaces INTEROP-SCRIPT):** witness
  `testbed/tests/audit/b01_reliability_txsequence.sh` runs
  `cargo test -p ndn-packet b01_b09_` which exercises:
  `b01_b09_reliable_wire_uses_tx_sequence` (asserts the `FD 03 48`
  varnumber appears in the wire) and
  `b01_b09_fragmented_reliable_carries_both_sequences` (asserts both
  the `0x51 01 07` Sequence header and the `FD 03 48 01 64` TxSequence
  header appear in a fragmented frame). Before/after transcripts at
  `testbed/tests/audit/transcripts/b01_{before,after}.txt`.
- **Witness file:** `testbed/tests/audit/b01_reliability_txsequence.sh`.

### B.09 — Fragmentation+reliability composition broken (RESOLVED 2026-05-01, was BLOCKER)

- **Reference:** NFD `daemon/face/lp-reliability.cpp:73-83` — fragments
  carry both `SequenceField` and `TxSequenceField` orthogonally on the
  same packet.
- **Resolution:** rolled into the B.01 fix. `encode_lp_reliable`'s new
  signature emits `Sequence` (0x51) shared by fragments AND `TxSequence`
  (0x0348) per LP transmission; `LpReliability::on_send` advances
  `next_seq` once per network packet and `next_tx_seq` once per
  fragment.
- **Reverify:** rolled into B.01's witness; the
  `b01_b09_fragmented_reliable_carries_both_sequences` test asserts
  both fields are present on a fragmented frame.

### C.01 / C.05 / I.04 — Validator hardwired to Ed25519 (RESOLVED 2026-05-01 architecture; RSA/ECDSA deferred)

- **Reference:** ndn-cxx dispatches via `transform::VerifierFilter` keyed
  on `DigestAlgorithm` derived from SignatureType
  (`security/verification-helpers.cpp:222-246`); supports RSA(1)/ECDSA(3)
  /HMAC(4)/Ed25519(5)/DigestSha256(0).
- **Resolution:** new `verify_by_sig_type(sig_type, region, sig, key)`
  helper in `crates/engine/ndn-security/src/verifier.rs` dispatches on
  `SignatureType`. The Validator's `verifier: Ed25519Verifier` field is
  removed; `validate` and `validate_chain` route through the dispatcher.
  Concrete verifiers wired: DigestSha256 (new), HmacSha256 (new — also
  C.02), Ed25519 (existing), Blake3-plain / Blake3-keyed (existing).
  RSA and ECDSA surface as `TrustError::UnsupportedSignatureType`
  (explicit, distinct from `Invalid`) per the audit's recommendation 3 —
  the underlying crypto is a follow-up that needs ring's RSA / ECDSA
  primitives plus DER-SPKI parsing of the public key.
- **Reverify (RUST-UNIT):** witness `testbed/tests/audit/c01_ecdsa_verify.sh`
  runs three cargo tests: `c02_hmac_signed_data_validates_through_dispatch`,
  `c03_digest_sha256_data_validates_through_dispatch`, and
  `c01_rsa_and_ecdsa_return_unsupported_not_invalid`. Before/after
  transcripts at `testbed/tests/audit/transcripts/c01_ecdsa_verify_{before,after}.txt`.
- **Adjacent findings closed by this fix:** C.02 (no HmacSha256Verifier),
  C.03 (no DigestSha256 on basic validate path).

### C.02 — `HmacSha256Signer` exists; no `HmacSha256Verifier` (MAJOR)

- **Reference:** ndn-cxx `security/transform/verifier-filter.cpp:53`
  symmetric HMAC support.
- **ndn-rs:** `crates/engine/ndn-security/src/signer.rs:87-118`;
  `verifier.rs` has no `HmacSha256Verifier` struct.
- **Reverify (RUST-UNIT):** `let s = HmacSha256Signer::new(k); let d = build_signed_data_via(s); validator.validate(&d).await` ⇒ today returns `Invalid`. After fix: returns `Valid`.
- **Witness file:** `testbed/tests/audit/c02_hmac_roundtrip.sh` (skeleton).

### C.03 — No `DigestSha256Verifier` on basic validator path (NUANCED, MAJOR)

- **Reference:** ndn-cxx supports DigestSha256 verify on both basic
  and chain-validator paths (`security/verification-helpers.cpp:224,240`).
- **ndn-rs:** chain mode handles it (`chain.rs:25-38`); basic
  `validate()` (mod.rs:130) requires a key locator and falls into the
  Ed25519 verify branch. So a bare DigestSha256 Data fails on the basic path.
- **Reverify (RUST-UNIT):** call `Validator::new(...).validate(&digest_sha256_data)` (no chain). Today: `Invalid`. After fix: `Valid`.

### C.06 — `KeyChain` hardcodes Ed25519 SignatureType label (RESOLVED 2026-05-02, was MAJOR)

- **Reference:** ndn-cxx `key-chain.cpp:751-776` derives the type from
  the signing key.
- **Resolution:** `KeyChain::sign_data` and `sign_interest` resolve the
  active `Signer` once and forward `signer.sig_type()` to the builder.
  New `SecurityManager::install_signer<S: Signer>` lets non-Ed25519
  signers be registered by `Signer::key_name()`. Sub-fix:
  `SignatureInfo::decode` recognises `ValidityPeriod` (TLV 0xFD,
  critical) so the N.04 gate doesn't reject cert wires.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/c06_keychain_sigtype_label.sh` runs
  `cargo test -p ndn-security --lib --quiet c06_` covering both Data
  and Interest paths. Before/after transcripts at
  `testbed/tests/audit/transcripts/c06_keychain_sigtype_label_{before,after}.txt`.

### C.07 — Certificate naming wrong (RESOLVED 2026-05-01, was BLOCKER)

- **Reference:** ndn-cxx `security/certificate.hpp:152-158` —
  `MIN_CERT_NAME_LENGTH = 4`, version offset −1, `Certificate::isValidName`
  rejects shorter names.
- **Resolution:** `KeyChain::ephemeral` now constructs cert names as
  `/<identity>/KEY/<keyid>/<issuer>/<version>` with at least 4 trailing
  components. `<keyid>` is a fresh 16-char hex from
  `ephemeral_keyid()`. The `auto_init` PIB path's
  `append_key_component` helper still produces 2-trailing names but no
  longer participates in cert wire emission since
  `encode_cert_data` reads the cert name from its argument.
- **Reverify (RUST-UNIT, replaces INTEROP-SCRIPT):** witness
  `testbed/tests/audit/c07_cert_naming.sh` runs
  `cargo test -p ndn-security --test cert_format \
   c07_keychain_ephemeral_cert_name_has_four_trailing_components`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/c07_{before,after}.txt`.

### C.08 — Certificate Content is raw pubkey (RESOLVED 2026-05-01, was BLOCKER)

- **Reference:** ndn-cxx `security/transform/public-key.cpp:101`
  `loadPkcs8` requires DER SubjectPublicKeyInfo;
  `security/certificate.cpp:148` invokes it on Content.
- **Resolution:** `encode_cert_data` now writes the Content body as raw
  DER SPKI bytes (no inner TLV wrap). For Ed25519 keys this is a
  44-byte envelope per RFC 8410 wrapping the 32-byte raw key, produced
  by the new `ndn_security::spki::wrap_ed25519` helper. The buggy
  `signed.write_tlv(0x00, raw_key)` is gone. `Certificate::decode`
  reverses this via `spki::unwrap_ed25519` and falls back to passing
  bytes through for non-Ed25519 keys.
- **Reverify (RUST-UNIT):** `cargo test -p ndn-security --test
  cert_format c08_cert_content_body_is_der_spki`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/c08_{before,after}.txt`.

### C.11 — No Interest signature validation path (RESOLVED 2026-05-01)

- **Reference:** ndn-cxx has `Validator::validate(const Interest&, ...)`
  at `security/validator.cpp:60`.
- **Resolution:** `Validator::validate_interest(&Interest)` returns
  the new `InterestValidationOutcome` (Valid / Invalid / Pending),
  routing through `verify_by_sig_type` with the Interest's signed
  region (`Interest::signed_region()`, A.09 spec form), KeyLocator
  cert lookup, and trust schema check. DigestSha256 short-circuits
  the cert lookup since the integrity check is unkeyed.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/e01_mgmt_unauth.sh` (rolled with E.01) runs
  `c11_validate_signed_interest_returns_valid` +
  `c11_unsigned_interest_returns_invalid` in ndn-security.

### C.13 — NDNCERT 0.3 CHALLENGE parameters still JSON (RESOLVED 2026-05-01 encoder side, was BLOCKER)

- **Reference:** NDNCERT 0.3 wiki §2.4.3.
- **Resolution (encoder side):** `EnrollmentSession::challenge_request_body`
  in `client.rs` and `CertAuthority::handle_challenge` in `ca.rs` now
  use a new `encode_challenge_parameters` / `decode_challenge_parameters`
  codec in `tlv.rs` that emits a sequence of `ParameterKey` (0x85) /
  `ParameterValue` (0x87) TLV pairs. The handler-facing
  `serde_json::Map<String, Value>` interface is preserved (string
  values pass through unchanged; non-string JSON values are written
  in compact JSON text form so they still round-trip).
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/c13_ndncert_challenge_tlv.sh` runs
  `cargo test -p ndn-cert --lib c13_challenge_request_plaintext_is_tlv_not_json`
  which asserts the AES-GCM-decrypted plaintext starts with TLV-TYPE
  0x85. Before/after transcripts at
  `testbed/tests/audit/transcripts/c13_ndncert_challenge_tlv_{before,after}.txt`.
- **Still pending (interop side):** running ndn-rs's enrollment client
  against the upstream `ndncert-ca-server` is BLOCKED-BY-INTEROP until
  that image lands in the testclient container. The encoder-side
  RUST-UNIT is the strongest local proof available today.

### C.14 — NDNCERT ErrorCode names diverge (RESOLVED 2026-05-02, was MAJOR)

- **Reference:** NDNCERT 0.3 wiki canonical names.
- **Resolution:** five `ErrorCode` variants renamed in
  `crates/protocols/ndn-cert/src/protocol.rs`: `BadInterest` →
  `BadInterestFormat`, `BadApplicationParameters` →
  `BadParameterFormat`, `InvalidSignature` → `BadSignature`,
  `OutOfTries` → `RunOutOfTries`, `OutOfTime` → `RunOutOfTime`.
  Numeric codes 1..=9 unchanged. No external usages of the old names
  existed in the workspace.
- **Reverify (GREP-PROOF + RUST-UNIT):** witness
  `testbed/tests/audit/c14_ndncert_error_names.sh` greps for the
  diverged names (must be absent) and the canonical names (must be
  present) in `protocol.rs`, then runs
  `c14_error_code_canonical_names_and_numbers` to round-trip every
  `(variant, code, name)` triple. Before/after transcripts at
  `testbed/tests/audit/transcripts/c14_ndncert_error_names_{before,after}.txt`.

### C.18 — Cert ValidityPeriod encoded as raw u64 ms, not ISO-8601 (RESOLVED 2026-05-01, was BLOCKER)

- **Reference:** ndn-cxx `security/validity-period.cpp:64-65,102-108`
  uses `time::toIsoString`, validates `ISO_DATETIME_SIZE = 15`.
  ndnd uses `time.Format(TimeFmt)`.
- **Resolution:** new `ndn_security::iso8601` module formats
  unix-ns timestamps as 15-byte ASCII `YYYYMMDDTHHMMSS` and parses them
  back. `encode_cert_data` writes ValidityPeriod inside SignatureInfo
  (the spec-correct location, ndn-cxx
  `security/certificate.cpp:92`) using these strings; the buggy
  placement inside Content is gone. `Certificate::decode` walks
  SignatureInfo for ValidityPeriod and parses ISO strings to u64 ns.
- **Reverify (RUST-UNIT):** `cargo test -p ndn-security --test
  cert_format c18_cert_validity_period_is_iso8601_inside_signature_info`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/c18_{before,after}.txt`.

### D.01 / I.09 — HopLimit not decremented on forward (RESOLVED 2026-05-01)

- **Reference:** NFD `daemon/fw/forwarder.cpp:104-111`, ndnd
  `fw/fw/thread.go:190-195` — both decrement on incoming pipeline (after
  the zero-check).
- **Resolution:** new `ndn_packet::interest::decrement_hop_limit(&Bytes)`
  rewrites the HopLimit value byte in-place and returns
  `(new_wire, new_value)`. `TlvDecodeStage::decode_interest` now
  decrements after its existing zero-check; downstream stages
  observe the new value via the re-decoded Interest.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/d01_hoplimit_decrement.sh` runs two helper
  tests in `ndn-packet` and three decode-stage tests in `ndn-engine`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/d01_hoplimit_decrement_{before,after}.txt`.
  Live tcpdump verification on the egress face is still
  BLOCKED-BY-INTEROP until the testbed wires up a
  tcpdump-capable peer container.

### D.02 / I.11 — `/localhop` scope unenforced (RESOLVED 2026-05-01 RUST-UNIT + GREP-PROOF; live interop still BLOCKED-BY-INTEROP)

- **Reference:** NFD `daemon/fw/scope-prefix.hpp:46-58`
  (`LOCALHOP{"/localhop"}`); `daemon/fw/algorithm.cpp:45-49`
  `wouldViolateScope` — "/localhop Interests can be forwarded to
  a non-local face only if it comes from a local face."
- **Resolution:** new `is_localhop_name` helper in
  `crates/engine/ndn-engine/src/stages/decode.rs`; `check_scope`
  drops `/localhop` Interests received on a non-local face. ndn-rs
  takes the conservative drop-at-ingress shape; NFD's exact
  semantics permit /localhop from a non-local face when a local
  consumer exists. Refining to that finer-grained rule is a
  follow-up — first pass closes the audit's "scope unenforced"
  blocker.
- **Reverify (GREP-PROOF + RUST-UNIT):** witness
  `testbed/tests/audit/d02_localhop_scope.sh` runs both checks.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/d02_localhop_scope_{before,after}.txt`.

### D.03 — `NextHopFaceId` LP header ignored (RESOLVED 2026-05-02, was MAJOR)

- **Reference:** NFD `daemon/fw/forwarder.cpp:205-218` — bypasses
  strategy when `NextHopFaceId` is present.
- **Resolution:** new pure helper
  `next_hop_override(&AnyMap, face_exists)` in
  `crates/engine/ndn-engine/src/stages/strategy.rs` and an early-return
  branch in `StrategyStage::process` that forwards directly to the
  named face (or drops with `UnknownFace` when the face is missing).
- **Reverify (GREP-PROOF + RUST-UNIT):** witness
  `testbed/tests/audit/d03_nexthop_faceid.sh` greps for the read-site
  in `stages/strategy.rs` and runs the four `d03_next_hop_override_*`
  helper tests in `ndn-engine`. Before/after transcripts at
  `testbed/tests/audit/transcripts/d03_nexthop_faceid_{before,after}.txt`.

### D.04 — PIT key includes selectors + ForwardingHint (RESOLVED 2026-05-02 architecture, was MAJOR; MustBeFresh re-check deferred)

- **Reference:** NFD `daemon/table/pit-entry.cpp` `canMatch` — entry
  holds in-records (each with its own selectors); the key is the Name.
- **Resolution:** `PitToken` keyed on `(Name, ForwardingHint)` only.
  `InRecord` gains a `selector: Selector` field; the redundant
  `PitEntry.selector` field is removed. `PitCheckStage` aggregates;
  `PitMatchStage` does one token lookup per prefix length and filters
  in-records by `selector.can_be_prefix` on the prefix walk.
  `MustBeFresh` re-check at match time deferred (cache-side dep).
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/d04_pit_aggregation_selectors.sh` runs the
  `d04_*` filter against `ndn-store` (3 tests). Before/after
  transcripts at
  `testbed/tests/audit/transcripts/d04_pit_aggregation_selectors_{before,after}.txt`.

### D.06 — Outgoing Interest pipeline misses out-record nonce dedup (MINOR)

- **Reference:** NFD `forwarder.cpp:265` `insertOrUpdateOutRecord` +
  `BestRouteStrategy::afterReceiveInterest` (`best-route-strategy.cpp:73-78`)
  uses `isNextHopEligible` and retx suppression.
- **ndn-rs:** `crates/engine/ndn-strategy/src/best_route.rs:43-52` returns `nexthops.first()` unconditionally.
- **Reverify (RUST-UNIT):** repeated Interest with same nonce; ndn-rs
  forwards twice today. After fix: forwards once.

### D.07 — PitToken not echoed on Data/Nack outgoing (RESOLVED 2026-05-02, was MAJOR)

- **Reference:** NFD `forwarder.cpp:234`
  `data.setTag(interest.getTag<lp::PitToken>())`.
- **Resolution:** new `encode_lp_nack_with_pit_token` helper in
  `ndn-packet`; new `PacketContext.out_pit_tokens` field populated by
  `PitMatchStage` from each in-record's `lp_pit_token`; dispatcher
  Satisfy + Nack paths now LP-wrap egress with the consumer's token.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/d07_pit_token_echo.sh` runs `d07_*` filters on
  `ndn-packet` and `ndn-engine`. Before/after transcripts at
  `testbed/tests/audit/transcripts/d07_pit_token_echo_{before,after}.txt`.

### D.09 — `BestRouteStrategy` no Nack retry (RESOLVED 2026-05-02 architecture, was MAJOR)

- **Reference:** NFD `best-route-strategy.cpp` `afterReceiveNack`
  → `processNack` → tries another upstream.
- **Resolution:** `BestRouteStrategy::on_nack` now overrides the
  default `Suppress` and forwards to the next-best FIB nexthop
  excluding `in_face`; returns `ForwardingAction::Nack(reason)` when
  no other nexthop is available or no FIB entry exists. Per-PIT
  out-record tracking of tried-upstreams is deferred; HopLimit + PIT
  lifetime + nonce loop detection bound the bounce risk in the
  meantime.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/d09_bestroute_nack_retry.sh` runs the `d09_*`
  filter against `ndn-strategy` (3 tests). Before/after transcripts
  at
  `testbed/tests/audit/transcripts/d09_bestroute_nack_retry_{before,after}.txt`.

### D.10 / E.06 — Strategy names lack Version component (RESOLVED 2026-05-02, was MAJOR/MINOR)

- **Reference:** NFD `best-route-strategy.cpp:56`
  `Name("/localhost/nfd/strategy/best-route").appendVersion(5)`;
  `multicast-strategy.cpp:56` `appendVersion(5)`.
- **Resolution:** `BestRouteStrategy::strategy_name()` and
  `MulticastStrategy::strategy_name()` chain `.append_version(5)`.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/d10_strategy_name_version.sh` runs
  `cargo test -p ndn-strategy --lib --quiet d10_` (2 tests, one per
  strategy). Before/after transcripts at
  `testbed/tests/audit/transcripts/d10_strategy_name_version_{before,after}.txt`.

### D.13 / I.08 — `ValidationStage` blanket `/localhost/` skip (RESOLVED 2026-05-01)

- **Reference:** NFD uses an explicit `m_localhostValidator` config
  (`daemon/mgmt/rib-manager.cpp:60,87,348-350`), not blanket accept.
- **Resolution:** the blanket /localhost skip was removed from
  `crates/engine/ndn-engine/src/stages/validation.rs`. /localhost
  Data now goes through the same `validate_chain` path as any
  other Data; mgmt responses (DigestSha256-signed) verify via the
  dispatch added in C.01.
- **Reverify (GREP-PROOF):** witness
  `testbed/tests/audit/d13_localhost_unvalidated.sh` greps for the
  removed `skipping /localhost` trace line. Live forgery interop
  is still BLOCKED-BY-INTEROP.

### E.01 / I.07 — Command Interests dispatched without signature verification (RESOLVED 2026-05-01 architecture; default-on flip + trust anchor wiring deferred)

- **Reference:** NFD `daemon/mgmt/command-authenticator.cpp:127,194,244`
  invokes `Validator::validate(interest, ...)` per module; ndn-cxx
  `mgmt/dispatcher.cpp:166-185` wires auth into every `addControlCommand`.
- **Resolution:** new `authorize_command` gate in
  `binaries/ndn-fwd/src/mgmt_ndn.rs` runs ahead of dispatch and
  rejects an Interest with `status::UNAUTHORIZED` when
  `require_signed_commands=true` and the Interest fails
  `Validator::validate_interest` (audit C.11). New
  `MgmtHandles::{command_validator, require_signed_commands}` fields
  carry the policy; defaults are `None` / `false` for now so
  existing deployments keep dispatching unsigned commands. The
  flag is the operator opt-in for the wire-level enforcement step.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/e01_mgmt_unauth.sh` runs the C.11 cargo tests
  in `ndn-security` plus four `mgmt_ndn::e01_tests` cases covering
  the require-signed combinations. Before/after transcripts at
  `testbed/tests/audit/transcripts/e01_mgmt_unauth_{before,after}.txt`.
- **Still pending:** flipping `require_signed_commands` to `true`
  by default needs (1) a trust-anchor population path so operators
  don't get instantly locked out, and (2) live `ndn-ctl` /
  `nfd-status` integration tests. Both are tracked as follow-up.

### E.03 — Extended mgmt modules unsigned (RESOLVED 2026-05-02 privilege gate, was MAJOR; discoverability deferred)

- **Reference:** NFD's canonical management surface is `faces / fib /
  rib / cs / strategy-choice / status`
  (`daemon/mgmt/*-manager.cpp`).
- **Resolution:** new `is_extended_module` + `effective_require_signed`
  helpers in `mgmt_ndn.rs`. The mgmt dispatch site OR-escalates the
  global `require_signed_commands` flag whenever the parsed module is
  an ndn-rs extension — so `security/*` etc. always require signed
  commands. Discoverability dataset deferred.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/e03_extended_modules_unsigned.sh` runs
  `cargo test -p ndn-fwd --bin ndn-fwd --quiet e03_` covering the
  classifier, the escalation logic, and end-to-end rejection of an
  unsigned `/localhost/nfd/security/identity-generate`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/e03_extended_modules_unsigned_{before,after}.txt`.

### E.04 — Status datasets not segmented (RESOLVED 2026-05-01 RUST-UNIT; live `nfdc status` still BLOCKED-BY-INTEROP)

- **Reference:** ndn-cxx `mgmt/dispatcher.cpp:282-297`
  `setFinalBlock(dataName[-1])`; ndn-cxx
  `mgmt/status-dataset-context.cpp` chunks payloads at
  `MAX_NDN_PACKET_SIZE - 800` and names each segment
  `<prefix>/v=<version>/seg=<n>`.
- **Resolution:** new `build_segmented_dataset(base, version, content)`
  helper in `binaries/ndn-fwd/src/mgmt_ndn.rs` wraps a status dataset
  into versioned segments at the same 8000-byte payload budget. The
  last segment carries `FinalBlockId = seg=<last>`. `send_dataset`
  routes through it, so every dataset response is now versioned and
  segmented even when the payload fits in one segment.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/e04_dataset_segmentation.sh` runs two cargo
  tests in `mgmt_ndn::e04_tests`. Before/after transcripts at
  `testbed/tests/audit/transcripts/e04_dataset_segmentation_{before,after}.txt`.
- **Still pending:** live verification with `nfdc status` against
  the segmented response is BLOCKED-BY-INTEROP until the ndn-cxx
  `nfdc` binary lands in the testclient image. Multi-segment
  on-demand fetch (`/v=<v>/seg=N` with N > 0) is not yet served —
  the current implementation re-emits the full segment series on
  each Interest at the base name; an in-memory storage layer per
  ndn-cxx's `SendDestination::IMS` is the natural follow-up.

### E.05 — Notification streams missing (RESOLVED 2026-05-02 architecture, was MAJOR; live `nfdc events` interop still BLOCKED-BY-INTEROP)

- **Reference:** NFD `face-manager.cpp:70-71`
  `registerNotificationStream("events")`; ndn-cxx
  `mgmt/dispatcher.cpp:299-329` `addNotificationStream` /
  `postNotification` appends a `SequenceNumberComponent` per emitted
  notification.
- **Resolution:** new `ndn_config::NotificationStream` publishing
  primitive emits Data on `<prefix>/<seq>` per call. Wiring to actual
  event sources + live subscriber interop deferred.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/e05_notification_streams.sh` runs the `e05_*`
  filter against `ndn-config`. Before/after transcripts at
  `testbed/tests/audit/transcripts/e05_notification_streams_{before,after}.txt`.

### F.01 / F.03 / F.06 — FaceUri scheme deviations (RESOLVED 2026-05-02, was MAJOR)

- **Resolution:** new `ndn_transport::ip_face_uri(scheme_base, addr)`
  helper formats UDP/TCP face URIs with the spec-correct family suffix
  (`udp4`/`udp6`, `tcp4`/`tcp6`); `UdpFace` and TCP face wrappers
  consume it. New `WsDirection` enum on `WebSocketFace` plus
  `WsDirection::scheme(tls)` returns NFD's `wsclient` / `wsserver` /
  `wssclient` / `wss` per (direction × TLS); `connect` and `from_stream`
  set the direction. `TlsWebSocketFace` advertises `wss://`. Witness:
  `testbed/tests/audit/f01_faceuri_schemes.sh` runs the `f01_*` filter
  in `ndn-transport` and the `f06_*` filter in `ndn-faces`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/f01_faceuri_schemes_{before,after}.txt`.

- **Reference:** ndn-cxx FaceUri registry distinguishes `udp4`/`udp6`,
  `tcp4`/`tcp6`, `wsclient`/`wsserver`/`wss`.
- **ndn-rs:** `crates/faces/ndn-faces/src/net/udp.rs:103-112`
  hard-coded `udp4://`; TCP / WS similar.
- **Reverify:** `f01_ipv6_faceuri.sh`, `f03_faceuri_schemes.sh` (skeletons).

### G.02 — SVS state map keyed by stringified Name (RESOLVED 2026-05-02, was MAJOR)

- **Reference:** ndn-svs `common.hpp:41` `using NodeID = ndn::Name`;
  `version-vector.hpp:83` `std::map<NodeID, SeqNo>`.
- **Resolution:** `SvsNode.vector` keys on canonical `Name` (component-wise
  via `Name`'s derived `Hash + Eq`). Legacy String-based API parses
  through `Name::from_str` at the boundary; new `merge_names` /
  `local_name` Name-keyed entry points avoid the round-trip.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/g02_svs_typed_components.sh` runs
  `cargo test -p ndn-sync --lib --quiet g02_`. Before/after transcripts
  at
  `testbed/tests/audit/transcripts/g02_svs_typed_components_{before,after}.txt`.

### G.03 — PSync IBF custom hash (RESOLVED 2026-05-01 architecture; PSync wire interop still BLOCKED-BY-INTEROP)

- **Reference:** PSync `detail/util.cpp::murmurHash3` is Austin
  Appleby's `MurmurHash3_x86_32`; `detail/iblt.hpp` defines
  `N_HASH = 3` (cell-selection seeds 0..2) and `N_HASHCHECK = 11`
  (per-cell keyCheck seed).
- **Resolution:** new `crates/protocols/ndn-sync/src/murmur3.rs`
  ports MurmurHash3_x86_32 verified against canonical SMHasher test
  vectors. `psync.rs::cell_hash` now returns
  `murmur3_u64(value, N_HASHCHECK)`; `Ibf::cell_indices` returns
  `murmur3_u64(value, i) % n` for `i in 0..k`. The previous
  `splitmix64` + custom multiply path is removed.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/g03_psync_interop.sh` runs two cargo tests:
  `g03_ibf_cell_hash_is_murmur3` and
  `g03_ibf_cell_indices_use_murmur3_seeds`. Before/after transcripts
  at `testbed/tests/audit/transcripts/g03_psync_interop_{before,after}.txt`.
- **Still pending (interop side):** ndn-rs's IBF stores `u64` cells;
  PSync wire format uses `uint32_t` (key_sum, key_check, count).
  Full live interop with the PSync C++ peer also requires the IBF
  TLV envelope and the segmented Sync Data flow. These are tracked
  separately and remain BLOCKED-BY-INTEROP.

### G.04 — NLSR not implemented (MAJOR; PARTIAL 2026-05-07)

- **Status 2026-05-07:** phases 1-3 landed (LSA codecs, LSDB, Hello protocol).
  Phases 4-6 (PSync adapter, routing calc, engine integration) remain.
- **ndn-rs:** `crates/protocols/ndn-routing/src/protocols/nlsr/`
  — `lsa/`, `lsdb.rs`, `hello.rs` (phases 1-3 complete).
- **Witness (RUST-UNIT):**
  `cargo test -p ndn-routing nlsr::hello` — 5 tests pass.
  `testbed/tests/audit/g04_nlsr_hello.sh` exits 0.
- **Hello name format:** `/<neighbor>/nlsr/INFO/<own_router_wire>` matching
  `NLSR/src/hello-protocol.cpp:97-103`.
- **Remaining:** live interop with C++ NLSR deferred to phase 6.

### G.06 — SWIM-over-NDN, not NDN AutoConfig (MAJOR)

- **Reference:** NDN AutoConfig is the DNS-SRV/PROBE protocol bundled
  in ndn-tools. Not interoperable with SWIM/Serf-style gossip.
- **ndn-rs:** `crates/engine/ndn-discovery/src/{hello,gossip}/`.
- **Reverify (GREP-PROOF):** confirm `hello/` and `gossip/` directories exist;
  no `ndn-autoconfig` equivalent.

### G.09 — `PrefixAnnouncement` LP header decoded but unused (RESOLVED 2026-05-02 architecture, was MAJOR; consumer = D.14)

- **Reference:** NFD `daemon/fw/self-learning-strategy.cpp:122-245`
  reads `data.getTag<lp::PrefixAnnouncementTag>()` and inserts a route.
- **Resolution:** new `PrefixAnnouncement(Bytes)` newtype in
  `stages/decode.rs`; LP-unwrap path inserts it into `ctx.tags`. The
  consumer side (self-learning strategy) is tracked as D.14.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/g09_prefix_announcement_consume.sh` runs
  `cargo test -p ndn-engine --lib --quiet g09_`. Before/after
  transcripts at
  `testbed/tests/audit/transcripts/g09_prefix_announcement_consume_{before,after}.txt`.

---

## Section 3 — New findings discovered during cross-reference

These were not in `spec-compliance-audit-2026-04-20.md`. They were
identified by reading the reference implementations and noting absences /
divergences in ndn-rs not previously catalogued.

### N.01 — FragCount allocation DoS (RESOLVED 2026-05-01, was BLOCKER security)

- **Resolution:** new `MAX_FRAGMENTS = 400` constant + early
  rejection in `ReassemblyBuffer::process` matching NFD's
  `nMaxFragments`. The `vec![None; count]` allocation now runs only
  for `frag_count <= 400`. Witness:
  `testbed/tests/audit/n01_fragcount_dos.sh` (RUST-UNIT). Before
  transcript captures the `timeout 5` cutoff after the 32 GB-shape
  allocation hangs the test process; after transcript exits 0.
- **Original where:** `crates/foundation/ndn-packet/src/fragment.rs:100`
  — `vec![None; count]` where `count` is attacker-controlled `frag_count: u64`.
- **Reference:** NFD `daemon/face/lp-reassembler.hpp:52-56` enforces
  `nMaxFragments = 400` *before* allocation; rejects packets with
  larger FragCount.
- **Impact:** a peer sending a single LpPacket with `FragCount = 2^60`
  triggers an `usize::MAX` allocation → process crash / OOM. Triggerable
  on any face that delivers fragments without trusted peer assumptions
  (UDP multicast, Ethernet, TCP from external peers).
- **Severity:** BLOCKER (DoS, no authentication required).
- **Category:** SECURITY / WIRE.
- **Reverify (RUST-UNIT):** craft an LpPacket with `FragCount` set to a
  huge value (e.g. `u32::MAX as u64`) and a tiny payload; call
  `ReassemblyBuffer::feed`. Today: panics or allocates GB. After fix:
  returns Err with a clear "FragCount exceeds limit" error.
- **Witness file:** new — `testbed/tests/audit/n01_fragcount_dos.sh`
  (RUST-UNIT preferred since it's deterministic).

### N.02 — LP reassembly key collision on multi-peer faces (RESOLVED 2026-05-02 data-structure, was MAJOR; multi-access wire-up follow-up)

- **Where:** `crates/foundation/ndn-packet/src/fragment.rs`
  `pending: HashMap<(u64, u64), Pending>` keyed by `(endpoint_id, seq)`.
- **Reference:** NFD `daemon/face/lp-reassembler.hpp:134-137`
  `(EndpointId, Sequence)`.
- **Resolution:** `ReassemblyBuffer::process` gains an
  `endpoint_id: u64` first-arg; the `pending` HashMap key is now
  `(endpoint_id, seq)`. `TlvDecodeStage::process_lp` and the BLE test
  fixture pass `0` (unicast assumption); the face-side wire-up that
  derives a stable per-source identifier from `FaceAddr` for
  multi-access faces is a follow-up.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/n02_lp_reassembly_collision.sh` runs
  `cargo test -p ndn-packet --features std --lib --quiet n02_`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/n02_lp_reassembly_collision_{before,after}.txt`.

### N.03 — LP header sort-order and repeatability not enforced (RESOLVED 2026-05-02, was MAJOR)

- **Where:** `crates/foundation/ndn-packet/src/lp/decode.rs`.
- **Reference:** ndn-cxx `lp/packet.cpp:128-135`; NDNLPv2 §"Element
  Order".
- **Resolution:** `LpPacket::decode` now tracks a `last_typ` cursor
  plus a `fragment_seen` flag. Rejects (i) duplicate non-repeatable
  headers, (ii) out-of-order headers, (iii) any header after
  `Fragment`. Only `Ack` (0x0344) is repeatable.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/n03_lp_header_order.sh` runs `n03_*` filter
  against `ndn-packet` (4 tests: duplicate-IncomingFaceId,
  out-of-order, repeated-Ack sanity, header-after-Fragment).
  Before/after transcripts at
  `testbed/tests/audit/transcripts/n03_lp_header_order_{before,after}.txt`.

### N.04 — Critical-bit blind spot inside MetaInfo and SignatureInfo bodies (RESOLVED 2026-05-02, was MAJOR)

- **Resolution:** rolled into the A.03 fix. `MetaInfo::decode` and
  `SignatureInfo::decode` now call `is_critical_tlv_type` in their
  fallthrough arm and abort on unknown critical types. Witness rolled
  into `testbed/tests/audit/a03_unknown_critical_tlv.sh` under the
  `n04_` filter (4 regression tests covering both critical and
  non-critical paths in MetaInfo and SignatureInfo). See § A.03 / A.04
  / N.04 for detail.

### N.05 — `Nack::decode` coerces missing NackReason to `Other(0)` (MINOR)

- **Where:** `crates/foundation/ndn-packet/src/nack.rs:75,82-86`.
- **Reference:** ndn-cxx `lp/nack-header.cpp:101` treats absent
  NackReason as `NackReason::NONE`.
- **Impact:** strategies switching on `NackReason::None` won't match
  the `Other(0)` variant.
- **Severity:** MINOR (semantic divergence).
- **Reverify (RUST-UNIT):** decode a Nack header with no NackReason TLV; assert reason == `NackReason::None`.

### N.06 — No Dead Nonce List (RESOLVED 2026-05-02 data-structure, was MAJOR; engine wire-up follow-up)

- **Where:** `crates/foundation/ndn-store/src/dead_nonce_list.rs`.
- **Reference:** NFD `daemon/fw/forwarder.cpp:341,374` consults a
  separate `DeadNonceList`; `daemon/table/dead-nonce-list.cpp:32`
  configures the default 6 s entry lifetime.
- **Resolution:** new `DeadNonceList` type with `insert` /
  `contains` / `purge_expired` API and the matching 6 s default.
  Entries key on `NonceFingerprint { name_hash: u64, nonce: u32 }`
  so the table size is bounded by collision rate, not by name length.
  Wiring into `Pit::remove` (push retiring nonces) and the
  incoming-Interest decode pipeline (consult before PIT lookup, drop
  as loop on hit) is the engine-side follow-up.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/n06_dead_nonce_list.sh` runs `n06_*` filter
  against `ndn-store` (6 cases: insert/lookup, absent, reinsert-bumps,
  purge-expired, distinct-nonces, default-lifetime).
  Before/after transcripts at
  `testbed/tests/audit/transcripts/n06_dead_nonce_list_{before,after}.txt`.

### N.07 — `/localhost` Data **ingress** scope check missing (RESOLVED 2026-05-01)

- **Note:** the audit claim turned out to be stale by the time of
  this review. The decode stage's `check_scope` already covers Data
  on the ingress path because it keys on `ctx.name`, not packet
  kind. RUST-UNIT
  `stages::decode::d02_tests::n07_is_localhost_name_recognises_prefix`
  in `ndn-engine` confirms the helper. Combined with D.13's removal
  of the validation-stage blanket trust, the trust-boundary failure
  the audit described is closed.
- **Original where:** ndn-rs has the `/localhost` egress check at
  `dispatcher/outbound.rs:84-93` but no ingress check on Data.
- **Reference:** NFD `daemon/fw/forwarder.cpp:303-309` drops Data
  violating `/localhost` scope from a non-local face.
- **Impact:** a non-local peer can inject `/localhost/...` Data into
  the CS, masquerading as forwarder-internal management content.
  Combined with D.13 (ValidationStage skips /localhost), this is a
  significant trust-boundary failure.
- **Severity:** MAJOR (security).
- **Reverify (INTEROP-SCRIPT):** new — `n07_localhost_data_ingress.sh`.
  Inject a `/localhost/forged` Data over a UDP face; ndn-rs must drop.

### N.08 — Unsolicited Data has no policy hook (MINOR)

- **Where:** `crates/engine/ndn-engine/src/stages/pit.rs:178` — PIT
  miss returns `Action::Drop(DropReason::Other)` unconditionally.
- **Reference:** NFD `forwarder.cpp:394-407` `onDataUnsolicited`
  consults `m_unsolicitedDataPolicy` to optionally cache.
- **Severity:** MINOR (operational; default-secure today).
- **Reverify (GREP-PROOF):**
  `grep -rn 'unsolicited' /Users/pmle/Documents/Dev/ndn-rs/crates/engine/`
  returns 0.

### N.09 — Ad-hoc / multi-access link-type Nack handling missing (MINOR)

- **Where:** Nack ingress in ndn-rs has no link-type concept.
- **Reference:** NFD `forwarder.cpp:441-447` drops Nacks from
  non-point-to-point faces.
- **Severity:** MINOR (avoids a reflection class of issue NFD already mitigates).

### N.10 — No CommandIdentifier replay protection (RESOLVED 2026-05-02 architecture, was MAJOR; cache off-by-default)

- **Where:** `binaries/ndn-fwd/src/mgmt_ndn.rs`.
- **Reference:** ndn-cxx `ValidationPolicyCommandInterest` enforces a
  sliding timestamp window per signer.
- **Resolution:** new `check_sig_time` pure helper + `CommandReplayCache`
  (`Arc<Mutex<HashMap<Name, u64>>>`) wired into `authorize_command`.
  When the operator passes a cache, the gate enforces a ±120s window
  around the local clock AND a strictly-greater rule per signer's
  KeyLocator. `MgmtHandles.command_replay_cache` defaults to `None`
  (back-compat); operators flip it on by populating the field.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/n10_command_replay.sh` runs `n10_*` filter
  against `ndn-fwd::mgmt_ndn::tests` (5 pure-helper cases + 1
  end-to-end). Before/after transcripts at
  `testbed/tests/audit/transcripts/n10_command_replay_{before,after}.txt`.

### N.11 — ControlParameters location not bound to signature (RESOLVED 2026-05-02, was MAJOR)

- **Where:** `binaries/ndn-fwd/src/mgmt_ndn.rs`.
- **Resolution:** the binding question splits into two sub-cases, both
  now closed:
  1. **For signed commands** — A.09's signed-region calculation
     covers Name + AppParameters + InterestSignatureInfo, so any
     modification to either location invalidates the signature.
     A.02's PSDC enforcement (RESOLVED 2026-05-02) additionally
     requires the Name's last component to commit to AppParameters'
     SHA-256 whenever AppParameters is present.
  2. **For all commands** — new `resolve_control_parameters` pure
     helper rejects the dual-location shape (CP in BOTH Name and
     AppParameters) with `BAD_PARAMS` at the dispatch boundary,
     making the choice explicit instead of silently preferring the
     Name-side value.
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/n11_control_params_binding.sh` runs `n11_*`
  filter against `ndn-fwd::mgmt_ndn::tests` (4 cases). Before/after
  transcripts at
  `testbed/tests/audit/transcripts/n11_control_params_binding_{before,after}.txt`.

### N.12 — All mgmt responses use DigestSha256 only (RESOLVED 2026-05-02 architecture, was MAJOR; live `nfdc` trust-schema interop still BLOCKED-BY-INTEROP)

- **Where:** `binaries/ndn-fwd/src/mgmt_ndn.rs`.
- **Reference:** NFD signs control responses with the daemon's
  identity key; ndn-cxx `nfd::Controller` configured for an NFD trust
  schema rejects bare-digest responses.
- **Resolution:** new `build_mgmt_response_wire` helper plus
  `MgmtHandles.command_response_signer: Option<Arc<dyn Signer>>`
  field. When the operator wires a signer, `send_response` builds Data
  via `DataBuilder::sign_sync` with the signer's `sig_type()` and a
  KeyLocator (cert name if available, else key name); when `None`,
  falls back to the legacy `encode_data_unsigned` (DigestSha256) for
  back-compat. Default off; operators populate the field once a
  daemon identity is provisioned (depends on C.07/C.08 — both already
  RESOLVED 2026-05-01).
- **Reverify (RUST-UNIT):** witness
  `testbed/tests/audit/n12_mgmt_response_signing.sh` runs `n12_*`
  filter against `ndn-fwd::mgmt_ndn::tests`. Before/after transcripts
  at
  `testbed/tests/audit/transcripts/n12_mgmt_response_signing_{before,after}.txt`.
  Live `nfdc status` against ndn-fwd with an ndn-cxx-style trust
  schema stays BLOCKED-BY-INTEROP until the testclient image carries
  the ndn-cxx `nfdc` binary.

### N.13 — Custom non-TLV cert serialization for transport / requests (RESOLVED 2026-05-01, was MAJOR)

- **Reference:** NDNCERT 0.3 expects a real NDN Data packet (the
  requester's self-signed cert) for the request, and a real cert Data
  for the issued cert.
- **Resolution:** `serialize_cert` (in `crates/protocols/ndn-cert/src/ca.rs`)
  now reconstitutes a Data TLV from `Certificate.signed_region` and
  `Certificate.sig_value`; `deserialize_cert` parses bytes via
  `ndn_packet::Data::decode` followed by `Certificate::decode`.
  `SecurityManager::issue_self_signed` and `certify` now populate
  `signed_region`/`sig_value` on the returned `Certificate` so it can
  round-trip through the wire transport.
  *Note:* the parallel `encode_cert_request_bytes` /
  `decode_cert_request_bytes` path in `client.rs`/`ca.rs` (NDNCERT NEW
  request body) still uses the legacy custom blob; that's tracked
  separately and rolls together with the broader NDNCERT
  parameter-format work in C.13.
- **Reverify (RUST-UNIT):** `cargo test -p ndn-cert --test
  n13_serialize_data n13_serialize_cert_returns_parseable_data_tlv`.
  Before/after transcripts at
  `testbed/tests/audit/transcripts/n13_{before,after}.txt`.

### N.14 — `add_trust_anchor` skips validity-period check (MINOR)

- **Where:** `crates/engine/ndn-security/src/validator/mod.rs:77`
  inserts; `chain.rs:81` only checks during chain walk.
- **Impact:** an expired anchor stays trusted until a chain walk
  exercises the path.
- **Severity:** MINOR (defense-in-depth).
- **Reverify (RUST-UNIT):** insert an anchor whose `not_after` is in
  the past; today: succeeds without error. After fix: rejects on insert.

---

## Section 4 — Re-ranked priority (cross-reference adjusted)

The audit's executive summary listed 12 BLOCKERs. Cross-reference
adjusts the ranking as follows. The **top 12** by combined wire-impact
+ security-impact + dependency-graph order:

1. **A.01** — `BLAKE3_DIGEST` 0x03 critical-range squat (RESOLVED 2026-05-01)
2. **B.01 / B.09 / I.03** — TxSequence vs Sequence (RESOLVED 2026-05-01)
3. **C.07 + C.08 + C.18 + N.13** — Certificate Format v2 cluster
   (RESOLVED 2026-05-01)
4. **C.13** — NDNCERT JSON CHALLENGE parameters (encoder RESOLVED 2026-05-01; interop leg still BLOCKED-BY-INTEROP)
5. **C.01 / C.05 / I.04** — Validator hardwired Ed25519 (RESOLVED 2026-05-01; RSA/ECDSA crypto deferred)
6. **G.03** — PSync IBF hash family (architecture RESOLVED 2026-05-01; live interop still BLOCKED-BY-INTEROP)
7. **E.04** — Status datasets not segmented (RESOLVED 2026-05-01 RUST-UNIT; live `nfdc` interop BLOCKED-BY-INTEROP)
8. **E.01 / I.07** — Command Interests dispatched without validation
   (architecture RESOLVED 2026-05-01; default-on flip + trust anchor wiring deferred). C.11 also RESOLVED.
9. **D.01 / I.09** — HopLimit not decremented (RESOLVED 2026-05-01)
10. **N.01** — FragCount allocation DoS (RESOLVED 2026-05-01)
11. **D.02 / I.11** — `/localhop` scope unenforced (RESOLVED 2026-05-01 RUST-UNIT + GREP-PROOF)
12. **D.13 / I.08 + N.07** — `/localhost` validation skip + Data ingress
    scope (RESOLVED 2026-05-01)

Tier-2 (15 MAJOR): ~~A.02/A.21~~ (RESOLVED 2026-05-02),
~~A.03/A.04/N.04~~ (RESOLVED 2026-05-02), ~~A.10~~ (RESOLVED 2026-05-01),
C.02, C.03, ~~C.06~~ (RESOLVED 2026-05-02), C.11,
~~C.14~~ (RESOLVED 2026-05-02), ~~D.03~~ (RESOLVED 2026-05-02),
~~D.04~~ (RESOLVED 2026-05-02 architecture),
~~D.07~~ (RESOLVED 2026-05-02),
~~D.09~~ (RESOLVED 2026-05-02 architecture),
~~D.10/E.06~~ (RESOLVED 2026-05-02),
~~E.03~~ (RESOLVED 2026-05-02 privilege gate),
~~E.05~~ (RESOLVED 2026-05-02 architecture),
~~F.01/F.03/F.06~~ (RESOLVED 2026-05-02), ~~G.02~~ (RESOLVED 2026-05-02),
~~G.04~~ (recipe-only NOT-WITNESSABLE, 2026-05-02),
~~G.06~~ (recipe-only BLOCKED-BY-INTEROP, 2026-05-02),
~~G.09~~ (RESOLVED 2026-05-02 architecture),
~~N.02~~ (RESOLVED 2026-05-02 data-structure; multi-access wire-up
follow-up), ~~N.03~~ (RESOLVED 2026-05-02),
~~N.06~~ (RESOLVED 2026-05-02 data-structure; engine wire-up follow-up),
~~N.10~~ (RESOLVED 2026-05-02 architecture; cache off-by-default),
~~N.11~~ (RESOLVED 2026-05-02),
~~N.12~~ (RESOLVED 2026-05-02 architecture; live `nfdc` interop
BLOCKED-BY-INTEROP).

**All Tier-2 entries from the 2026-05-01 cross-reference doc are now
either RESOLVED or have a recipe-witness in place — see the matching
finding section above for the per-entry resolution notes.**

Tier-3 (MINOR/refinement): D.06, D.10 (E.06 alias), N.05, N.08, N.09,
N.14, plus all original audit MINORs.

---

## Section 5 — Refutations to land in the audit doc

When the audit is next revised, the following entries should be marked
withdrawn (not deleted — keep the record, with a `**RETRACTED 2026-05-01:**`
note):

- A.17 — codes 6/7 are now registered (per redmine TLV registry).
- C.04 — same as A.17.
- B.03 — bare Interest/Data inside LpPacket is ndn-cxx-compatible.
- B.04 — 1-32 byte PitToken bound matches ndn-cxx exactly.

Additionally, A.06 / A.07 / A.08 are already DOCS-tier in the audit; no
action change, but the wiki rewrite should remove the offending wiki
claims (see audit I.13).

---

## Section 6 — Deferred (cannot reverify in this session)

The following findings cannot be witnessed without infrastructure that
the testbed harness does not yet provide:

- **C.13 interop** — needs ndncert-ca-server in the testclient image.
- **E.05 notifications** — feature-absence; witness must show that
  `nfdc events` against ndn-fwd produces an "unknown route" rather
  than a stream. Requires ndn-cxx `nfdc` binary in the test image.
- **G.03 PSync interop** — needs PSync C++ peer in a container.
- **G.04 NLSR** — feature-absence; tracked as roadmap, not test.

For these, the reverification recipe in this document is the spec
citation + reference-implementation pointer; running the witness
requires container additions logged in `testbed/EXPECTED_FAILURES.md`
under `BLOCKED-BY-INTEROP`.

---

## Section 7 — How to act on this document in a future session

1. **Treat each entry's "Reverify" line as an executable task.** The
   recipe is binary: it produces exit 0, exit 1, or exit 2.
2. **For each BLOCKER and MAJOR entry without an existing witness file**,
   add one under `testbed/tests/audit/` named per the convention, and
   add the row to `testbed/EXPECTED_FAILURES.md` with status
   `EXPECTED-FAIL` until the fix lands.
3. **Run the witness BEFORE the fix.** Capture the exit-1 transcript.
4. **Fix the finding.**
5. **Run the witness AFTER the fix.** Capture the exit-0 transcript.
6. **Attach both transcripts to the PR.** This is the project's "no
   compliance claim without evidence" rule (per
   `testbed/tests/audit/README.md`).
7. **Update the audit doc** (`spec-compliance-audit-2026-04-20.md`)
   only after the witness flips: change `Severity:` to
   `RESOLVED <yyyy-mm-dd>` and link the PR.

The reason this rule exists: in 2026-04-20 the original audit was
based on documentation reading alone. A.09 in particular went from
"suspected" to "confirmed" only after `extractSignedRanges` was read
out of the on-disk ndn-cxx tree. The cross-reference pass formalised
that lesson — every claim now has a counter-citation. The witness
harness is the next layer: every claim must also be reproducible at
the wire level.
