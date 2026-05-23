# Cross-device approval (developer guide)

A reusable capability: have a **trusted device** (phone, laptop, or an embedded
fob) approve an action for another device, by producing a **signed Data object**
that a relying party validates against a **trust schema**. Built for NDNCERT
device-approval, but decoupled so other capabilities (capability tokens, joins)
can build on it. The bigger design picture is in
`.claude/notes/trust-fob-and-cross-device-auth-2026-05-23.md`.

Module: `ndn_identity::device_approval_net`.

## Why it works without a secured channel

Trust lives in the **data** (a signed Data) verified against **anchors you
choose** + a **trust schema** — not in a TLS session to a vendor. The approval
is therefore a portable, named object: it needs no inbound route to the
approver (reflexive forwarding pulls it back along the reverse path) and can be
cached/forwarded/used offline.

## The two roles

### Approver (the trusted device)

```rust
use ndn_identity::offer_signed_approval;

// One approval cycle: advertise to the CA's feed, answer the reverse pull by
// signing a Data named <cert>/ndncert-approve/<request_id> with `signer`.
let approved = offer_signed_approval(
    &mut consumer,                 // an ndn_app::Consumer on this device's face
    ca_approve_prefix,             // /<ca>/CA/APPROVE-FEED
    "/lab/alice/devices/phone",    // this approver's identity
    signer.as_ref(),               // a hardware/UV-gated ndn_security::Signer
    |cert_name, _req| async move { // the UV gate: prompt the user, return consent
        prompt_user(&cert_name).await
    },
    Duration::from_secs(30),
).await?;
```

`run_approver(...)` loops `offer_signed_approval`'s sibling for a long-running
approver. The `decide` closure is where a biometric / passkey UV gesture goes —
ndn-rs only sees the resulting signed Data (see the trust-fob note).

### Relying party (the CA / verifier)

Use the `ApprovalFeed` builder — the canonical, schema-authorized path:

```rust
use ndn_identity::ApprovalFeed;

ApprovalFeed::validated(store, validator)   // store: impl ApprovalSink; validator: Arc<Validator>
    .timeout(Duration::from_secs(5))         // optional; default DEFAULT_APPROVAL_TIMEOUT
    .serve(producer, side)                   // producer serves /<ca>/CA/APPROVE-FEED; side = reverse-pull Consumer
    .await?;
```

Per cycle the feed: pops a pending request from the `ApprovalSink`, pulls the
approver's signed approval Data back along the reverse path, and runs it through
the `Validator` — **signature + certificate chain + trust schema**, over the
real `(data_name, signer-cert-name)`. On `Valid` it records the approval in the
sink; otherwise the request stays pending.

## Plugging your own sink: `ApprovalSink`

The transport is generic over `ApprovalSink`, so it doesn't depend on the
NDNCERT store. Implement three methods to wire any source of pending requests +
recorder of outcomes:

```rust
pub trait ApprovalSink: Send + Sync {
    fn pending(&self) -> Vec<PendingApproval>;                       // what needs approving
    fn record_signed(&self, request_id, approver, pubkey, signature);   // trait-authorizer path
    fn record_validated(&self, request_id, approver, signature);        // canonical path
}
```

NDNCERT's `PendingApprovalStore` implements it via a thin adapter. A capability-
token issuer or a join coordinator would supply its own. (This is the seam for a
future `ndn-approve` crate; today it lives in `ndn-identity`.)

## Authorization: schema (canonical) vs. trait

| Path | Function / builder | Authorization |
|------|--------------------|---------------|
| **canonical** | `ApprovalFeed::validated` / `serve_approve_feed_validated` | the **trust schema** the `Validator` enforces, over the real signer cert name |
| trait (no schema) | `serve_approve_feed` (+ `StaticTrustedApprovers` / `DidApproverAuthorizer`) | an explicit allowlist or the principal's published `trustedApprovers` |

Prefer the canonical path. The trait path exists for deployments without an LVS
trust schema.

### The schema rule shape

A canonical rule authorizes which approver may sign approvals for which subject —
ordinary signing-rule syntax over real names:

```text
/lab/<site>/devices/<**dev>/ndncert-approve/<rid> => /lab/<site>/devices/<**k>/KEY/<**kid>
```

i.e. any device under a site may approve any device under the same site. This is
identical to how NDN trust schemas (python-ndn / ndnd) are used for signature
validation — no synthetic names, no bare identities.

## Replay / scope binding

The approval Data is named `approval_data_name(cert_name, request_id)` =
`<cert_name>/ndncert-approve/<request_id>`. The CA verifies the pulled Data's
name binds to the exact pending `(cert_name, request_id)` before recording, so a
signature can't be replayed onto a different enrollment. Show the user
`cert_name` in the `decide` prompt to close the relay vector.

## Concurrency

The store is the single source of truth and **first-action-wins** (only
`Pending → Approved/Denied` transitions; later calls are no-ops); the feed
serializes pulls. Approver UIs must re-check `Pending` before submitting and
self-dismiss stale prompts — see `dashboard-security-design …` §5.5.4.

## NDNCERT integration

`NdncertCa::serve_with_feed(ca_producer, CaApproveFeed { … })` runs the `/CA/*`
service and an approve-feed together, sharing the `PendingApprovalStore` the
`DeviceApprovalChallenge` reads. (`CaApproveFeed` is the NDNCERT-specific config
struct; `ApprovalFeed` above is the standalone builder.)
