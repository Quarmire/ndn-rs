# NDNCERT challenge attestations

A *challenge attestation* records **how** an NDNCERT challenge was satisfied,
embedded in the issued certificate itself. It lets a downstream relying party
ask not just "is this cert valid?" but "what proof of control did the CA
require before issuing it?" — e.g. "only trust certs under `/high-trust/*`
that were issued behind a `device-approval` challenge".

Attestations are produced by `ndn-cert`'s CA at issuance and consumed by any
validator that reads the cert. They are **off by default**: a CA must opt in
with `CaConfig::emit_attestations(true)`, and certs issued without it are
byte-identical to the pre-attestation flow.

## Wire format

Attestations ride in the cert's `SignatureInfo` → `AdditionalDescription`
(TLV `0x0102`) — the same non-critical extension point ndn-cxx uses for cert
metadata (`security/v2/additional-description.cpp`). A single
`DescriptionEntry` carries the whole set:

```text
SignatureInfo                0x16
  SignatureType              0x1b
  KeyLocator                 0x1c
  ValidityPeriod             0xFD
  AdditionalDescription      0x0102          (non-critical, even-typed)
    DescriptionEntry         0x0200
      DescriptionKey         0x0201  "ndn.challenge-attestations"
      DescriptionValue       0x0202  <canonical JSON of AttestationSet>
```

Three properties follow from this placement:

- **Signed by the CA.** `AdditionalDescription` is inside the cert's signed
  region, so the CA's signature covers every leaf. A leaf *may* additionally
  carry its own `signature` (see "Independently-signed leaves" below) when the
  evidence was attested by a party other than the CA.
- **Non-critical and skippable.** The element is even-typed and non-critical,
  so NDN verifiers that don't recognise it ignore it. Certs round-trip
  unchanged through ndn-cxx / ndnd, and `ndnsec cert-dump` renders the entry
  as readable text.
- **Forward-compatible.** A foreign `DescriptionEntry` (different key) is
  ignored by the parser; an absent `AdditionalDescription` parses as "no
  attestations".

### Why JSON in the value

`DescriptionValue` is a text element. Each attestation leaf carries a nested,
per-kind `evidence` map that flat key/value entries can't represent, so the
value is a canonical JSON document. Multi-challenge compositions encode as an
ordered `leaves` array with a `combinator` tag, so both the satisfied-leaf
order and the AND/OR shape survive the wire.

## Semantic shape

```jsonc
{
  // "Single" | "AllOf" | "AnyOf" | { "NofM": { "required": 2, "total": 3 } }
  "combinator": "Single",
  "leaves": [
    {
      "kind": "device-approval",   // the challenge type
      "performed_at": 1700000000,  // unix seconds, stamped by the CA
      "handler_name": "device-approval",
      "evidence": { "request_id": "req-3" },
      // present only for independently-signed leaves (see "Signing" below)
      "signature": null
    }
  ]
}
```

The Rust types are in `crates/spec/ndn-cert/src/attestation.rs`
(`AttestationSet`, `ChallengeAttestation`, `Combinator`).

## How a leaf is produced

A handler supplies its attestation **at satisfaction time**, in the
`ChallengeOutcome::Approved { attestation }` it returns. (This is why the
attestation rides in the outcome and not in a separate pull-style hook: a
composite like `any-of` loses the satisfying sub's context the moment it
returns, so it must capture the evidence as it approves.) A handler that
returns `attestation: None` gets a kind-only leaf synthesised by the CA. The
CA stamps `performed_at` on every leaf.

| Handler           | Combinator        | Leaves                                          |
|-------------------|-------------------|-------------------------------------------------|
| simple (token, …) | `Single`          | one leaf, `kind = challenge_type`               |
| `device-approval` | `Single`          | one leaf with `evidence.request_id` (+ signed)  |
| `all-of`          | `AllOf`           | one leaf per sub-challenge, each sub's evidence  |
| `any-of`          | `AnyOf`           | the satisfying sub's own leaf                    |
| `nofm`            | `NofM{required,total}` | one leaf per satisfied sub (`required` of them) |

Composites accumulate each satisfied sub's *own* attestation leaf (carried up
from the sub's `Approved` outcome), so the issued cert records exactly which
sub-challenges were met and their per-sub evidence — not just the kinds.

## Consuming attestations

- **Parse from a cert:** `AttestationSet::from_cert(&cert)` →
  `Option<AttestationSet>`.
- **Management:** `security/validate` returns the target cert's attestations
  under `challenge_attestations` (empty when the cert carries none).
- **Dashboard:** the trust-path inspector renders each leaf as a `kind` chip
  plus a rendered detail line.
- **Issuance policy:** the satisfied challenge's `AttestationSet` is exposed to
  `IssuancePolicy` via `IssuanceContext::attestation`, so a policy can gate on
  *how* the challenge was met — beyond what `challenge_type` alone conveys. The
  built-in `RequireAttestationKind { prefix, required_kind, require_signed }`
  does this: e.g. names under `/high-trust` must carry a `device-approval`
  leaf, optionally an independently *signed* one (distinguishing a
  cross-process approval from an in-process one). (This gates on the
  *just-satisfied* challenge; gating on a renewal requester's *prior* cert's
  attestations would additionally need the existing cert threaded into the
  context — not built.)

## Independently-signed leaves (cross-process device-approval)

The `device-approval` challenge maps push-style approval onto NDN's
Interest → signed-Data round-trip: the CA asks an already-trusted device to
approve an enrollment, and the device's user signs the approval with the
device's key. That signature is independent of the CA's, so it is recorded on
the leaf itself.

The approver signs a canonical statement binding the approval to the exact
request — `approval_statement(cert_name, request_id)` =
`ndncert-approve:<cert_name>:<request_id>` — which prevents replay onto a
different enrollment. The CA verifies it against the approver's public key
before satisfying the challenge; a signature that fails to verify is a hard
denial. On success the leaf carries:

- `evidence.approved_by` — the approving device's identity, and
- `signature` — the approver's signature (base64url), verifiable by anyone
  who can resolve the approver's cert.

`PendingApprovalStore::approve_signed(id, approver, approver_pubkey, sig)`
records a cross-process approval; `approve(id)` remains the unsigned in-process
path (no `signature`). The NDN Interest/Data transport that carries the
approval between the CA and the device is the engine/dashboard's job and lives
outside `ndn-cert`.

## Scope

Covered: CA-emitted attestations for all built-in challenges and composites
(`all-of` / `any-of` / `nofm`) with real per-sub evidence, and
independently-signed device-approval leaves. Out of scope here: the networked
Interest/Data transport for cross-process approval (engine-side), and gating
issuance on a *requester's existing* cert's attestations (an `IssuancePolicy`
extension — the hook exists, no built-in rule ships).
