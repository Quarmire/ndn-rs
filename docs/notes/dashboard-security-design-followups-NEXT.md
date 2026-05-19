# Follow-ups — dashboard security design open questions

Tracker for the four `§11.9 – §11.12` open questions in
`dashboard-security-design-2026-05-13.md`. Each must resolve before
the implementation it gates can land. None block v1 from starting;
each binds at a specific component / decision point during v1.

## §11.9 — Operator-vs-user identity model

**Question.** Does the dashboard treat "managing this forwarder" as
the same identity as the user's primary content identity, or as a
distinct operator role with its own keys and certs?

**Binds when.** §5.2 NDNCERT enrollment wizard's first step. Today's
provisional answer ("ask the user; group operator-roles under primary
identity in the tree") works for both deployment shapes but the
underlying choice (is operator-role a distinct DID? a separate cert
under the same key? a `controller`-relationship in the DID Document?)
shapes the §4.7 DID lens and the §4.5 mgmt-access posture.

**What needs to happen.**
- Survey the deployment patterns: solo operator (operator = user);
  household forwarder managed by separate org (operator ≠ user);
  multi-operator forwarder (multiple operator-roles under one
  forwarder).
- Decide: distinct DID, distinct cert under same key, or
  controller-relationship.
- Update §5.2 wizard step 1 with the pinned answer + rationale.

**Status.** RESOLVED 2026-05-19. The §5.2 wizard landed the "ask the
user" branch (`IdentityRole::{Operator, Primary}` radio) and the
design doc §11.9 is back-edited from Open → Pinned. The underlying
cert-chain shape stays unchanged in v1; v2 may deepen it without
breaking the v1 UX contract.

---

## §11.10 — Mgmt-access posture as a signed declarative block

**Question.** Is mgmt-access posture (`require_signed_commands`,
`localhop_disabled`, validator anchors, etc.) edited as a signed
declarative block (auditable, transferable, replicatable
cross-forwarder), or stored as static TOML config?

**Binds when.** §4.5 mgmt-access tab implementation; specifically the
`security/mgmt/{get,set}` verb shape (one of the four NEW verbs in
§7).

**Lean (recorded in §11.10).** Design the on-wire shape now
(compatible with a future signed declarative block); v1 ships
runtime-mutable but unsigned posture (the §11.5 bootstrap gates the
initial set); flip to signed-block in v2.

**What needs to happen before v1's `security/mgmt/set` lands.**
- Sketch the signed-block wire shape (Data packet name, content
  schema, signing relationship to the active identity).
- Write the v1 `security/mgmt/set` verb so its accepted body
  conforms to the future signed-block's `fields` portion. v1 leaves
  the signature off; v2 wraps the same body.
- Make sure the §4.5 editor renders the future-signed posture
  identically (the user shouldn't notice the v1→v2 transition except
  for the appearance of "signed by" provenance).

**Status.** OPEN. Wire shape is the v1 binding decision; signing is
v2.

---

## §11.11 — `?engine=local` convergence with sibling browser apps

**Question.** When the dashboard runs in-browser (`?engine=local`),
how does it relate to other apps that might render in the same
browser process — same tab, same origin, same `SharedWorker`?

**Binds when.** Not v1. Flagged so the v1 `?engine=local` decisions
don't paint into a corner.

**Specifically:**
- The dashboard's in-page engine (`crates/tooling/ndn-dashboard/src/browser_engine.rs`)
  uses a process-wide `OnceLock` for the engine handle. A second app
  in the same JS realm couldn't get its own engine. Is that
  intended?
- The `mgmt_handles` constructed there bypasses signed-command auth
  (`require_signed_commands: false`). A sibling app in the same
  origin can issue mgmt commands against the same engine. Is that
  the right boundary?
- If sibling apps want their own engines, the `SharedWorker` pattern
  (memory: `project_shared_worker_face`) gives one-engine-per-origin
  but cross-tab. That's a different boundary again.

**What needs to happen.**
- Write a small note describing the tab/origin/SharedWorker
  containment story.
- Decide whether the in-page engine is per-tab, per-origin, or
  per-app.
- Decide whether mgmt-auth boundaries map onto JS-realm boundaries
  or NDN-identity boundaries.

**Status.** OPEN. v1 ships single-app-per-tab assumption (what
exists today); revisit if a second in-page app shows up.

---

## §11.12 — `challenge_attestation` cert field encoding

**Question.** Wire encoding for the cert-carried challenge
attestations the §5.5 device-approval and §5.6 multi-challenge
composer produce.

**Status.** Has its own dedicated tracker:
`docs/notes/ndn-cert-challenge-attestation-NEXT.md`. Open after v1
security UI is in flight so renderer requirements are concrete.

---

## How to use this file

When opening v1 implementation work, scan §11.9 / §11.10 / §11.11
for the binding-when conditions. If your component is the one each
question gates, resolve the question (or accept the provisional
answer with a written rationale) before the component lands.

Each resolved question gets a back-edit to
`dashboard-security-design-2026-05-13.md` §11 — replace "Open" with
"Pinned" and add the rationale.
