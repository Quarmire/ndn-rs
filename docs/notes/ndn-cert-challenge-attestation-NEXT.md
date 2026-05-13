# Follow-up — `challenge_attestation` cert field — opens after dashboard security UI lands

Tracker for protocol-level work flagged out of the dashboard security
design (`dashboard-security-design-2026-05-13.md` §7.1, §11.12).

## Why deferred

The §5.5 device-approval challenge and §5.6 multi-challenge composer
both produce evidence about HOW a challenge was satisfied. Surfacing
that evidence in the §4.2 trust-path inspector requires the cert
itself to carry a structured `challenge_attestation` field. The
dashboard's `TrustValidationResult` (§7) reserves a
`challenge_attestations: Vec<ChallengeAttestation>` field as the
forward-compat hook; v1 leaves it empty.

The wire encoding is a **protocol-level decision** that belongs in
`ndn-cert`'s design space, not the dashboard's. Deferring lets the
dashboard's renderer requirements concretise before the wire format
is decided — once we're rendering attestations in real flows, the
shape they need is obvious.

## When to open this

After the v1 security UI is in flight. The trigger is: the trust-path
inspector (§4.2) is real, the device-approval challenge (§5.5) is
implemented, and we have at least one ChallengeHandler ready to emit
attestations.

## Scope when opened

1. **Wire encoding decision.** Two candidates:
   - X.509-style payload extension inside the cert's `Content`.
   - A new NDN-cert-specific TLV extension type.
   Both are workable; the trade is portability with X.509 tooling vs.
   alignment with NDN TLV conventions. Cross-reference ndn-cxx
   `security/v2/certificate-extension.cpp`, ndnd's cert serializer.

2. **Multi-attestation array shape.** Multi-challenge compositions
   (§5.6) produce one attestation per satisfied leaf. The wire
   format must carry an ordered list with combinator-shape tags.

3. **Signing relationship.** Is the attestation signed independently
   by the ChallengeHandler (the CA component that ran the challenge),
   or covered by the CA's signature over the whole cert? Likely the
   latter for simplicity, but worth pinning.

4. **Validator behaviour.** When a cert carries attestations, do
   downstream validators inspect them? `IssuancePolicy` (F.7) is the
   natural consumer — "require challenge_attestation.kind ==
   device-approval for certs under /high-trust/*".

5. **Concrete shape (semantic level — wire is per #1):**

   ```text
   ChallengeAttestation {
     kind: String,                 // "token", "email", "device-approval", …
     performed_at: u64,            // unix timestamp
     handler_name: Name,           // which CA component ran this leaf
     handler_version: String,
     evidence: Map<String, Value>, // kind-specific (e.g. device_did, uv_performed)
     signature: Option<Bytes>,     // if independently signed
   }
   ```

## Cross-references

- `dashboard-security-design-2026-05-13.md` §5.5, §5.6, §7.1, §11.12
- `project_f7_issuance_policy` memory — F.7 hook is the natural
  consumer of attestations.
- `ndn-cert` crate — the implementation site.
- `project_cert_cluster` memory — the C.07/C.08/C.18/N.13 cert format
  cluster that landed 2026-05-01; this work is the next layer up.

## Status

**NOT STARTED.** Open this file when the security UI is in flight.
