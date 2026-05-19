# ndn-dashboard — Security-first design — 2026-05-13

Effort-B kickoff. Tier 1 of the dashboard overhaul (the correctness
floor, see `dashboard-correctness-floor-2026-05-13.md`) is complete;
this doc designs the Security surface — the user's **first** interaction
with the dashboard, not a view tucked behind a sidebar tab.

> **Cross-stack design partnership — 2026-05-13.** The shape of this
> doc was refined through a cross-stack conversation with a substrate
> design partner. The dashboard remains a stock ndn-rs tool that ships
> for any operator with or without an underlying substrate; several
> patterns here happen to be substrate-compatible (chain-shaped record
> formats, portable trust-validator response, generic DID-Document
> extension renderer registry) but never substrate-dependent. The
> source-of-truth update prompt that drove this revision lives at
> `.claude/prompts/dashboard-security-design-update-prompt-2026-05-13.md`
> (gitignored); cross-project naming is kept out of committed sources
> per the workspace's neutral-substrate-language policy.

NDN's reason for existing is data-centric trust. The current
dashboard's Security view treats it as a configuration corner. That
inverts the actual stakes: when a browser tab can hold a full
forwarder, the security posture is the only thing standing between
"useful tool" and "a hole in the operator's network." Default-on,
defaults-visible, defaults-explicit.

Audience reality: most operators have no working NDN trust model in
their head. The dashboard educates by showing, not by docs. Every
actor (identity, key, cert, anchor, schema, CA) carries a one-line
plain-English label and links into the wiki at decision points.

## Implementation status

v1 ships in three phases — A (foundations), B (security view tabs),
C (sub-flows + extensibility). Each checkpoint commits separately
and passes the dashboard's full quality bar (desktop build, wasm32
web + browser-engine builds, clippy `-D warnings`, scoped tests, no
new EduGloss callsites without glossary entries).

| Phase | Surfaces | Landed | Commit range |
|---|---|---|---|
| A | §2 gate, §3.1 chip, §3.2 sec_dot, signed-data chain primitive, state model, mgmt verb shapes | 2026-05-13 → 2026-05-15 | `5efe2f6` → `467d055` |
| B | §4.1–§4.6 tabs, audit + schema journal bridges, validator trace + counters, anchor verbs, TOFU promote wire | 2026-05-16 → 2026-05-18 | `03547f6` → `ab75ec6` |
| C | §4.7 DID lens, §4.8 ext registry, §5.1 SafeBag import, §5.2 NDNCERT wizard, §5.3 key rotation, §5.5 device-approval, §5.6 AllOf/AnyOf, §8 engine pill, §11.2 FDE warning | 2026-05-19 | `9d1cfb0` → `15f052e` |

**§11 questions resolved during implementation:**
- §11.1 (desktop FilePib, web IdbPib): pinned in Phase A.
- §11.2 (in-browser PIB encryption): Option B (OS FDE + warning)
  pinned; v1 ships the honest "can't verify from the sandbox"
  warning on the first PIB-IDB write path.
- §11.3 (audit log scrubbing): pinned in Phase A.
- §11.4 (CA TOFU via service discovery): pinned in Phase B step D.
- §11.5 (structural bootstrap): pinned in Phase A / §2 gate.
- §11.6 (guided editor + raw-text tab): pinned in Phase B.
- §11.7 (no circuit metaphor): pinned and respected throughout.
- §11.8 (i18n deferred): strings carry `dash::txt!` markers; no
  extraction pass.
- §11.9 (operator-vs-user): RESOLVED in §5.2 step 1 — see this doc's
  §11.9 (Pinned 2026-05-19) and
  `dashboard-security-design-followups-NEXT.md`.
- §11.10 (mgmt-access policy shape): pinned in Phase B as
  forwarder-internal config; audit-bridge journals each set.
- §11.11 (`?engine=local` convergence with sibling apps): NOT v1;
  reserved for a v1.5 note.
- §11.12 (`challenge_attestation` cert field): NOT v1; the
  `TrustValidationResult.challenge_attestations` field is the
  forward-compat hook.

**v1.5 / v2 follow-ups surfaced during Phase C:**
- Cross-process device-approval (signed by the approver's cert,
  verified by the CA) — the `ApprovalRequest.signed_approval` field
  is the v1.5 wire-shape hook.
- NofM (k-out-of-N) challenge combinator beyond AllOf / AnyOf.
- Real FDE probe on native (`fdesetup` / `manage-bde` /
  `cryptsetup`) so the `FdeDetection::On` / `Off` branches stop
  returning `Unknown` on desktop.
- Public-key bytes on `security/identity-list` so the DID Document
  view shows real `publicKeyMultibase` instead of the "verification
  methods carry no `publicKey*` material yet" note.
- Cross-forwarder DID Document resolution trace (the current §4.7.3
  L2 frame is render-only over the L1 cert-chain trace).

---

## 1. Design principles

| # | Principle | Operational consequence |
|---|-----------|-------------------------|
| 1 | **Default-unsafe, explicit** | Ephemeral mode is allowed but never hidden. Persistent banner; loud sidebar dot; checkbox to opt into it carries the consequences in the label, not a tooltip. |
| 2 | **Education-by-doing** | Every UI atom that names an NDN concept carries a one-line hover gloss + wiki link. No "you can read about X here" — the gloss IS there. |
| 3 | **No magic** | NDNCERT's three-stage seam (NamespacePolicy → ChallengeHandler → IssuancePolicy) is visible during enrollment; each stage's actual decision is rendered. Same for command validation. |
| 4 | **Reversible & inspectable** | Every key/cert/anchor/schema-rule has provenance, expiry, what-it-signs, what-it-authorizes. Imports preview before commit. Deletions confirm and explain blast radius. |
| 5 | **Visible trust path** | When Data validates (or doesn't), render the chain from `KeyLocator` up to anchor. Failures point at the broken link with a fix-it action. |
| 6 | **Browser ≠ daemon** | In-browser engine (`?engine=local`) has a different threat surface; operations that need FilePib / YubiKey gray out with the *reason* visible. The dashboard says where it's running. |
| 7 | **One identity active at a time** | The currently-signing identity is shown everywhere relevant (top bar, every form that signs). Switching identities is a deliberate, modal action — never an autocomplete dropdown buried in a form. |
| 8 | **Substrate-compatible record formats** | The schema journal, the audit log, and the mgmt-access posture each store records as `(prev_record_hash, fields, signature_over_record)`. Each entry is **signed by the dashboard's active identity** — not just hash-chained — so a local-write attacker without the private key cannot rewrite history undetected. Hash-chaining alone (without sigs) detects only append-without-rewriting; signing closes the rewrite hole. v1 stores the chain as JSON locally; the format is forward-compatible with substrate-anchored chains. |

---

## 2. The first-run security gate

Anyone connecting to a forwarder for the first time — or with the
ephemeral default — hits a **modal gate** before any other view
renders. Not a banner, not a sidebar dot. A modal. This is the only
time the dashboard is allowed to be aggressive about UX; afterward
the gate's residue is the persistent banner from §3.

### 2.1 Gate states

```
                ┌──────────────────────────────────────┐
   first load → │ STATE = NoIdentity                   │
                │   (no FilePib, ephemeral signer)     │
                ├──────────────────────────────────────┤
   reconnect →  │ STATE = IdentityExpired              │
                │   (cert expired or anchor revoked)   │
                ├──────────────────────────────────────┤
   downgrade →  │ STATE = TrustSchemaWeakened          │
                │   (anchors removed since last visit) │
                └──────────────────────────────────────┘
                                  │
                                  ▼
                       ┌──────────────────────┐
                       │  Security Gate Modal │
                       └──────────────────────┘
```

The gate fires when the dashboard's `security_state()` poll returns
any of the three states above. State resolution comes from
`/localhost/nfd/security/identity/status` + `/security/anchor/list` +
`/security/schema/list` (verbs already exist in `ndn-mgmt`, audit at
`crates/spec/ndn-mgmt/src/lib.rs:2781-3401`).

### 2.2 Gate modal — `NoIdentity` state

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ ⚠  This forwarder has no persistent identity.                               │
│                                                                             │
│ Right now, ndn-fwd signs management responses with an ephemeral key. That   │
│ key disappears on restart. Other devices have no way to verify that this    │
│ forwarder is the one they trusted yesterday.                                │
│                                                                             │
│ For research and local testing, that's fine. For anything else, set up a    │
│ trust identity now.                                                         │
│                                                                             │
│ ┌─────────────────────────────────────────────────────────────────────────┐ │
│ │  🔑  I have an existing identity                                        │ │
│ │      Import a SafeBag (.tpb) file — created by ndnsec-export or         │ │
│ │      ndn-fwd-tokens. The dashboard will load the identity, its key,     │ │
│ │      and its cert into the local PIB.                                   │ │
│ │      [ Browse… ]   [ Paste SafeBag… ]                                   │ │
│ └─────────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
│ ┌─────────────────────────────────────────────────────────────────────────┐ │
│ │  📡  Join an existing zone                                              │ │
│ │      Enroll with an NDNCERT certificate authority. Used when there's    │ │
│ │      already a trust anchor for /your/zone you want to belong to.       │ │
│ │      CA prefix:  [ /example/CA               ]                          │ │
│ │      Your name:  [ /example/alice            ]                          │ │
│ │      [ Continue → ]                                                     │ │
│ └─────────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
│ ┌─────────────────────────────────────────────────────────────────────────┐ │
│ │  🛠  Create a new identity (no zone yet)                                │ │
│ │      Generate a self-signed identity. Useful for the first forwarder    │ │
│ │      in a new zone — this identity becomes the zone's root anchor.      │ │
│ │      Identity name:  [ /my/lab/router        ]                          │ │
│ │      Algorithm:      [ ECDSA P-256 (default) ▾ ]                        │ │
│ │      [ Generate → ]                                                     │ │
│ └─────────────────────────────────────────────────────────────────────────┘ │
│                                                                             │
│ ─────────────────────────────────────────────────────────────────────────── │
│ □  Skip — run in ephemeral mode for research/testing.                       │
│    I understand: no persistent identity, mgmt unauthenticated, anyone with  │
│    socket/WebSocket access can issue mgmt commands.                         │
│    [ Skip & continue ]   (disabled until checkbox)                          │
└─────────────────────────────────────────────────────────────────────────────┘
```

Design notes on the gate:
- **No "X" close button.** Either complete a flow or check the skip box.
  The user must make a choice; the dashboard never lets ephemeral
  through silently.
- **The skip checkbox's label is the consequence**, not "I accept the terms".
  Security-literacy-low users skim labels.
- **No "remember my choice"**. Each new connection re-evaluates. If the
  forwarder restarted into ephemeral mode, the user sees the gate again
  even if they "skipped" last time.
- **In-browser engine (`?engine=local`) gets a different skip label**:
  > "I understand: this tab IS the forwarder. The identity will be
  > stored in IndexedDB (PIB-IDB) and survives reloads, but disappears
  > if the user clears site data."

### 2.3 Gate state — `IdentityExpired`

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ ⏰  Your identity certificate expired 3 days ago.                            │
│                                                                             │
│   /lab/alice/KEY/k1/router-ca/v=1701234567                                  │
│   ├── Valid from: 2025-12-01 00:00 UTC                                      │
│   ├── Valid until: 2026-05-10 00:00 UTC  ← expired                          │
│   └── Issuer:      /lab/router-ca/KEY/k0                                    │
│                                                                             │
│   Data signed by this identity from now on will not validate at other       │
│   forwarders that have not also expired their schemas.                      │
│                                                                             │
│   ┌────────────────────────────────────────────────────────────────────┐    │
│   │  🔄  Renew with /lab/router-ca  (NDNCERT)                          │    │
│   │      Issues a fresh cert under the same key. Same identity, new    │    │
│   │      validity window. Recommended.                                 │    │
│   │      [ Renew → ]                                                   │    │
│   └────────────────────────────────────────────────────────────────────┘    │
│                                                                             │
│   ┌────────────────────────────────────────────────────────────────────┐    │
│   │  🆕  Generate a new key under /lab/alice                           │    │
│   │      New key pair, new cert. Old key becomes inactive.             │    │
│   │      [ Rotate → ]                                                  │    │
│   └────────────────────────────────────────────────────────────────────┘    │
│                                                                             │
│   ─────────────────────────────────────────────────────────────────────     │
│   □  Continue with the expired cert (testing only).                         │
│      [ Continue anyway ]                                                    │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 2.4 Gate state — `TrustSchemaWeakened`

Fires when anchors that were present last session are now missing. The
threat: an attacker who can run mgmt commands could have removed
anchors, narrowing what the validator catches. Show a diff:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ ⚠  Trust schema changed since last session.                                 │
│                                                                             │
│ Anchors removed:                                                            │
│   /lab/router-ca/KEY/k0                                                     │
│      Removed at: 2026-05-12 14:22 UTC (4 hours ago)                         │
│      By:        /lab/admin/KEY/k1   (signed mgmt command)                   │
│                                                                             │
│ Schema rules removed:                                                       │
│   "/lab/*/photos" must be signed by "/lab/*/KEY/*"                          │
│                                                                             │
│ This may be a legitimate operator change, or unauthorized tampering.        │
│                                                                             │
│ [ Restore previous anchors ]   [ Accept the new schema ]   [ Investigate ]  │
└─────────────────────────────────────────────────────────────────────────────┘
```

The dashboard maintains a **schema journal** in local storage (web) or
the PIB sidecar (desktop): every anchor add/remove + schema-rule change
stamped with WHO (validated KeyLocator) and WHEN. Backed by
`/localhost/nfd/log` mgmt verbs filtered to `target=security.audit`.

---

## 3. The persistent Security surface

Once past the gate, Security is still the dashboard's prime real estate.
Two visible touchpoints render on every view:

### 3.1 Top-bar identity chip

Always rendered in the conn-bar, far-right:

```
[ Connected ] … [ ☀ ] | 🔐 /lab/alice  ▾ |
                       └─ click opens the
                          identity panel
```

States:
- **Persistent identity, valid cert, no warnings** → green padlock,
  identity name in mono, no flash.
- **Ephemeral mode** → yellow open-padlock, label "EPHEMERAL".
- **Expired cert** → red exclamation, label "EXPIRED".
- **Cert expiring within 7 days** → amber, label "EXPIRES 5d".
- **Validator absent (`require_signed_commands=false`)** → red, label
  "UNSIGNED MGMT". Even if there's a persistent identity, the absence
  of command validation is itself a security state.

Clicking opens the identity panel inline:

```
┌──── Identity panel ─────────────────────────────────────┐
│ 🔐 /lab/alice                            [ Switch identity ]│
│                                                              │
│ Active cert:  /lab/alice/KEY/k1/router-ca/v=...              │
│   Valid for:  4 months 12 days                               │
│   Algorithm:  ECDSA P-256                                    │
│   Issued by:  /lab/router-ca                                 │
│                                                              │
│ Trust anchors: 2 installed                                   │
│   /lab/router-ca/KEY/k0 (root)                               │
│   /globalbus/anchor/KEY/k0                                   │
│                                                              │
│ Signing this dashboard's mgmt:  ✓ yes (DigestSha256 + key)   │
│ Mgmt commands require signing:  ✓ yes                        │
│                                                              │
│ [ Manage in Security view → ]                                │
└──────────────────────────────────────────────────────────────┘
```

### 3.2 Sidebar security dot

The `sec_dot` already exists; redesign it to be a meaningful glyph:

| State                                 | Symbol | Color  | Tooltip |
|---------------------------------------|--------|--------|---------|
| Identity active, schema valid, signed mgmt | 🔒    | green  | "Trust posture: hardened" |
| Identity active, schema valid, unsigned mgmt | 🔓 | amber  | "Mgmt unsigned — anyone on socket can issue commands" |
| Ephemeral identity                    | ⚠      | yellow | "Ephemeral mode — research only" |
| Expired cert                          | ⏰     | red    | "Cert expired N days ago" |
| Schema weakened                       | ⛔     | red    | "Trust schema changed without verification" |

Click jumps to the Security view.

---

## 4. The Security view itself

The view is the operator's central surface for trust-posture work.
Two-pane layout: left = identity tree, right = inspector for the
selected node. Tabs across the top: **Identities** / **Trust anchors
& Schema** / **CAs** / **Mgmt access** / **Audit log**.

### 4.1 Identities tab — primary layout

```
┌── Identities ── Trust anchors & Schema ── CAs ── Mgmt access ── Audit ─────┐
│                                                                            │
│ ┌───────────────────────────┬────────────────────────────────────────────┐ │
│ │ Identity tree              │ Inspector: /lab/alice                       │ │
│ │                            │                                             │ │
│ │ 🌐 /lab                    │ Status: ✓ active                            │ │
│ │  └── /lab/alice  ●         │ Signing this dashboard's mgmt: yes          │ │
│ │       ├── KEY/k1  ●        │                                             │ │
│ │       │   └── 🪪 v=…/r-ca  │ ┌── Keys ──────────────────────────────────┐ │
│ │       │       └── 🪪 v=…   │ │ KEY/k1  ●  active, ECDSA P-256           │ │
│ │       └── KEY/k0           │ │   1 active cert / 1 expired cert         │ │
│ │                            │ │ KEY/k0  ○  rotated 2026-03-12            │ │
│ │ 🌐 /globalbus              │ │   0 active certs                         │ │
│ │  └── /globalbus/router3    │ └──────────────────────────────────────────┘ │
│ │                            │                                             │ │
│ │ [+ Import SafeBag]         │ ┌── Active cert ─────────────────────────┐  │ │
│ │ [+ Generate identity]      │ │ /lab/alice/KEY/k1/router-ca/v=…       │  │ │
│ │ [+ Join via NDNCERT]       │ │ ┌─────────── validity window ────────┐│  │ │
│ │                            │ │ │ 2026-04-01 ████████░░░░ 2026-09-30  ││  │ │
│ │                            │ │ │              ↑                     ││  │ │
│ │                            │ │ │              now                   ││  │ │
│ │                            │ │ └────────────────────────────────────┘│  │ │
│ │                            │ │ Issuer:  /lab/router-ca  [ trace ↑ ]  │  │ │
│ │                            │ │ Renew at: 2026-09-20 (recommend)      │  │ │
│ │                            │ │ [ Renew now ]  [ Export SafeBag ]      │  │ │
│ │                            │ │ [ Set as active ]  [ Delete ]          │  │ │
│ │                            │ └────────────────────────────────────────┘  │ │
│ └───────────────────────────┴────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────────────────────────────┘
```

Tree node legend: ● = active key, ○ = rotated, 🪪 = certificate
(certs are leaves, keys are middle nodes, identities are roots-of-subtree).

### 4.2 Trust path trace — "[ trace ↑ ]"

Clicking `trace ↑` on any cert renders the chain from that cert up to
an anchor:

```
┌── Trust path: /lab/alice/KEY/k1/router-ca/v=… ─────────────────────────────┐
│                                                                            │
│   🪪 /lab/alice/KEY/k1/router-ca/v=1717…                                   │
│         ↑ signed by                                                        │
│   🔑 /lab/router-ca/KEY/k0                                                 │
│         ↑ self-signed (trust anchor)                                       │
│   ⚓ /lab/router-ca/KEY/k0  ← anchored                                     │
│                                                                            │
│   Schema rules applied:                                                    │
│     "/lab/*/KEY/*"  must be signed by  "/lab/router-ca/KEY/*"   ✓ matches  │
│                                                                            │
│   Verdict: ✓ valid chain, 1 anchor reached, schema satisfied                │
│                                                                            │
│   [ Show as JSON ]   [ Audit similar paths… ]                              │
└────────────────────────────────────────────────────────────────────────────┘
```

When validation fails, the broken edge is highlighted in red with a
fix-it suggestion:

```
   🪪 /lab/alice/KEY/k1/.../v=…
         ↑ signed by
   ✗ /lab/router-ca/KEY/k0    ← NOT in trust anchors
                              ← NOT in cert cache
                                Fix: import /lab/router-ca's cert as anchor
                                     [ Import anchor… ]
                                Or remove this cert as invalid.
                                     [ Remove cert ]
```

### 4.3 Trust anchors & Schema tab

```
┌── Trust anchors ──────────────────────────────────────────────────────────┐
│                                                                           │
│ ⚓ /lab/router-ca/KEY/k0                                                  │
│    Added: 2026-04-15 by /lab/admin (signed import)                         │
│    Used to validate: 12 identities (3 active, 9 inactive)                  │
│    [ View cert ] [ Remove anchor… ]                                        │
│                                                                           │
│ ⚓ /globalbus/anchor/KEY/k0                                               │
│    Added: 2026-04-15 (imported from /etc/ndn/trust-anchor.cert)            │
│    Used to validate: 1 identity                                            │
│    [ View cert ] [ Remove anchor… ]                                        │
│                                                                           │
│ [+ Add anchor from file]  [+ Add anchor from name…]                        │
└───────────────────────────────────────────────────────────────────────────┘

┌── Trust schema ───────────────────────────────────────────────────────────┐
│                                                                           │
│ Rule 1.  Pattern:  /lab/*/KEY/*                                            │
│          Signed by: /lab/router-ca/KEY/*                                   │
│          Source:   loaded from /etc/ndn/lab.tschema                        │
│          [ Edit ] [ Disable ] [ Remove ]                                   │
│                                                                           │
│ Rule 2.  Pattern:  /globalbus/*                                            │
│          Signed by: /globalbus/anchor/KEY/*                                │
│          Source:   added at runtime by /lab/admin                          │
│          [ Edit ] [ Disable ] [ Remove ]                                   │
│                                                                           │
│ [+ Add rule]                                                               │
│                                                                           │
│ ┌── Live validation activity ─────────────────────────────────────────┐   │
│ │ Last 60s: 2,341 packets verified ✓  /  7 rejected ✗                  │   │
│ │ ┌─────────── chart ────────────┐                                     │   │
│ │ │  ▁▂▃▅▆▇█▇▅▃▂▁ ✓                │                                     │   │
│ │ │  ░░░░░▁░░░▂░░ ✗                │                                     │   │
│ │ └────────────────────────────────┘                                     │   │
│ │ [ Show rejected packets → ]                                          │   │
│ └──────────────────────────────────────────────────────────────────────┘   │
└───────────────────────────────────────────────────────────────────────────┘
```

The **live validation activity** panel is the education-by-doing
hook. A user with no model of trust schemas will see the chart, click
"Show rejected packets", see actual examples with the broken-edge
trace from §4.2. They learn what the schema *does* by watching it.

### 4.4 CAs tab — NDNCERT

```
┌── Certificate Authorities ────────────────────────────────────────────────┐
│                                                                           │
│ 🏛 /lab/router-ca                                                         │
│    Reachable: yes (last probe 14s ago)                                     │
│    Anchor:    /lab/router-ca/KEY/k0  ✓ trusted                             │
│    Profile:   ECDSA P-256, cert validity 6 months                          │
│    Challenges: token, email, possession                                    │
│    Issued you: 1 cert (active) — see /lab/alice                            │
│    [ Request another cert ]  [ Inspect profile ]                           │
│                                                                           │
│ 🏛 /globalbus/CA   ⚠ ANCHOR NOT TRUSTED                                   │
│    Reachable: yes                                                          │
│    Anchor:    /globalbus/CA/KEY/k0  ✗ not in trust anchors                 │
│    The dashboard refuses to enroll here until you add the CA's anchor.     │
│    [ Add as anchor… ]  [ Remove CA ]                                       │
│                                                                           │
│ [+ Add CA prefix]                                                          │
└───────────────────────────────────────────────────────────────────────────┘
```

### 4.5 Mgmt access tab

The dashboard's window into the forwarder's own command-validator
config. Most operators never see this because today there's no UI:

```
┌── Management access control ──────────────────────────────────────────────┐
│                                                                           │
│ Localhost commands (Unix/WebSocket faces)                                  │
│   Status:           ✓ Signed commands REQUIRED                             │
│   Validator anchor: /lab/router-ca/KEY/k0                                  │
│   Replay window:    ±2 minutes (audit N.10)                                │
│   Last 60s:         12 accepted, 0 rejected                                │
│   [ Edit policy… ]                                                         │
│                                                                           │
│ Localhop commands (/localhop/nfd/…)                                       │
│   Status:           ✗ DISABLED                                             │
│   The forwarder rejects any /localhop/nfd/* command with STATUS 403.      │
│   [ Enable localhop with anchor… ]                                         │
│                                                                           │
│ Command response signing                                                   │
│   Responses signed by: /lab/router-ca/KEY/k0  (ed25519)                    │
│   Older clients accepting bare DigestSha256: ✓ also supported              │
│   [ Edit signer ]                                                          │
│                                                                           │
│ ─────────────────────────────────────────────────────────────────────────  │
│  ⚠ Warning: this dashboard is connected over an unauthenticated channel.   │
│    Anyone with WebSocket access to ws://localhost:9696 can issue mgmt      │
│    commands as if they were you. Restrict the WS bind interface, or run    │
│    a TLS WebSocket face.                                                   │
└───────────────────────────────────────────────────────────────────────────┘
```

#### 4.5.1 Hardcoded floors vs. configurable defaults

Mgmt-access policy splits two layers. The dashboard's UI makes the
layer-line visible: hardcoded entries render read-only with a
**"compiled-in floor"** badge; configurable entries are editable.

| Layer | Examples | UI |
|-------|----------|----|
| **Hardcoded floor** (compiled in; cannot be relaxed at runtime) | mgmt-command rate limit (default 100/min); replay window ±2 minutes; TLS WebSocket cannot silently downgrade; in-browser build refuses certain operations | Read-only row with `compiled-in floor` badge; tooltip explains what change is required to alter (recompile, upgrade) |
| **Configurable default** (mgmt-access posture; user can flip via signed mgmt action) | `require_signed_commands=true`, `localhop_disabled=true`, `ephemeral_allowed=false` | Editable; "Edit policy…" button; saves through `/localhost/nfd/security/mgmt/set` |

The user can be more permissive than the default (with explicit
checkbox-acknowledgement of the consequence in the editor modal) but
cannot relax below the hardcoded floor.

#### 4.5.2 High-security deployment alternative — file-emitted bootstrap token

For deployments that want an out-of-band-only mgmt-access bootstrap
(no in-band first-identity-creation path; see §11.5 for the default
structural-bootstrap design): the forwarder writes a one-time random
token to `/run/ndn-fwd/bootstrap-token` (or stdout) on cold boot. The
dashboard's mgmt-access editor accepts the token to enable signing;
token is consumed on use. This supports remote dashboards (operator
SSHs to read the token, types it into a dashboard at home) and
enforces an explicit out-of-band ceremony.

### 4.6 Audit log tab

```
┌── Security audit log ─────────────────────────────────────────────────────┐
│ filter: [ all ▾ ]  [ search… ]                                            │
│                                                                           │
│ 2026-05-13 18:42:11  ✓  Mgmt command accepted                              │
│    /localhost/nfd/rib/register   by /lab/alice/KEY/k1                      │
│                                                                           │
│ 2026-05-13 18:41:02  ✗  Mgmt command REJECTED                              │
│    /localhost/nfd/security/anchor/remove   sig invalid                     │
│    [ View raw Interest ]                                                   │
│                                                                           │
│ 2026-05-13 18:33:47  ⓘ  Cert validated                                     │
│    /lab/bob/photo/2026/v=… via /lab/router-ca/KEY/k0                       │
│                                                                           │
│ 2026-05-13 18:31:00  ⚠  Anchor added                                       │
│    /globalbus/anchor/KEY/k0   by /lab/admin/KEY/k1                         │
│                                                                           │
│ [ Export log… ]   [ Clear filtered… ]                                      │
└───────────────────────────────────────────────────────────────────────────┘
```

Sourced from `/localhost/nfd/log` with `target=security.audit`.

#### 4.6.1 Record format — signed chain

Both the audit log and the schema journal (§2.4) store entries as:

```text
{
  prev_record_hash: SHA-256 of canonical encoding of previous record bytes,
  fields:          { … the record payload … },
  signed_by:       /name/of/signing/key,
  signature:       signature over (prev_record_hash || fields)
}
```

The signature is produced by the dashboard's active identity at write
time. Tamper-evidence properties:

- **Append corruption** is detected by walking the chain from genesis
  to head — any mismatch breaks the hash linkage.
- **Past-record rewrite** is detected because rewriting one record
  forces every subsequent record's `prev_record_hash` to change,
  which invalidates every subsequent record's signature. A
  local-write attacker without the active signing key cannot
  re-sign; the chain is detectably broken.

What this **does not** defend against: an attacker with the active
signing key (who is the operator, by definition); or chain truncation
(the head can be replaced; defense is to anchor the head externally,
which is the v2 substrate-anchored upgrade path).

Add a one-paragraph note: future versions may back this with a signed
Data chain anchored on a substrate; v1's format is forward-compatible
with that change. v1 storage is JSON file (desktop, per §11.1) or
IndexedDB (browser).

### 4.7 DID lens

The §4.1 Identities tab presents the **packet-level** view: identities,
keys, certs, anchors, schemas, CAs. The DID lens is the same data
under an **identity-level** framing: who is being identified, what
controls them, where can you reach them. Surfaces ndn-rs's `ndn-did`
work (the resolver wired to CertFetcher) directly into UX. No new
`ndn-did` work is required for v1; the dashboard surfaces what the
crate already exposes.

Three v1 surfaces:

#### 4.7.1 DID toggle on the identity inspector

A toggle on the right pane of §4.1 flips between **Keys & Certs**
(today's view) and **DID Document**:

```
┌── Inspector: /lab/alice ─────────────────────────  [Keys ▾] [DID Document] ──┐
│                                                                              │
│ DID:  did:ndn:/lab/alice                                                     │
│                                                                              │
│ ┌── DID Document (resolved 14s ago) ─────────────────────────────────┐       │
│ │ {                                                                   │       │
│ │   "id": "did:ndn:/lab/alice",                                       │       │
│ │   "verificationMethod": [                                           │       │
│ │     { "id": "…/KEY/k1", "type": "EcdsaSecp256r1", "publicKey…": …}  │       │
│ │   ],                                                                │       │
│ │   "controller": ["did:ndn:/lab"],                                   │       │
│ │   "service": [                                                      │       │
│ │     { "id": "#inbox", "type": "NdnInbox", "endpoint": "/lab/alice…"}│       │
│ │   ]                                                                 │       │
│ │ }                                                                   │       │
│ └──────────────────────────────────────────────────────────────────────┘      │
│                                                                              │
│ Verification methods: 1                                                      │
│   /lab/alice/KEY/k1   "things that can sign as this DID"                     │
│                                                                              │
│ Controllers: 1                                                               │
│   did:ndn:/lab        "this DID's parent — can act on its behalf"            │
│                                                                              │
│ Service endpoints: 1                                                         │
│   #inbox    NdnInbox    /lab/alice/inbox/                                    │
│                                                                              │
│ [ Resolution trace ↑ ]                                                       │
└──────────────────────────────────────────────────────────────────────────────┘
```

#### 4.7.2 Resolve-any-DID search box

A small search input in the Security view header: type
`did:ndn:/whoever` → render the resolution trace and DID Document.
This is the L2 (DID-level) counterpart to §4.2's L1 (cert-chain)
trust-path inspector. Same education-by-doing posture — a user with
no DID model sees the resolution chain unfold visually.

```
[ Resolve DID:  did:ndn:/lab/bob       ] [ → ]

   ↓ resolution trace
   1. Lookup KeyLocator at /lab/bob/KEY/_LATEST           ✓ found
   2. Fetch cert /lab/bob/KEY/k0/lab-ca/v=…               ✓ valid
   3. Verify chain to anchor /lab-ca/KEY/k0               ✓ trusted
   4. Decode DID Document from cert payload               ✓ ok
   5. (Apply controller / service rules)                  ✓ ok

   Resolution: SUCCESS  (4 ms total, 2 cache hits, 1 network fetch)
```

#### 4.7.3 DID-resolution-failure inspector

Counterpart to §4.2's broken-trust-path inspector. When a counterparty
DID won't resolve, render WHY with a fix-it action — DID Document not
fetchable; signature invalid; controller missing; revocation indicator
set. Each row points at the broken step with a remediation gesture.

### 4.8 DID Document extension renderer registry

DID Documents may carry arbitrary extension fields beyond the
W3C-canonical core (`verificationMethod`, `controller`, `service`).
The dashboard provides a **renderer registry** by which a built or
installed extension renderer can register itself for a given
extension key. When the §4.7 inspector encounters an extension key
with a registered renderer, it calls that renderer; unrecognised
extensions render as a collapsed "Raw extension fields" panel showing
the raw JSON.

v1 ships **zero specific renderers** — the registry is the hook, not
content. Specific renderers (for substrate-defined extensions, for
deployment-specific posture fields, etc.) live outside the
dashboard's committed code and register at startup. This keeps the
dashboard substrate-neutral while making it forward-compatible with
any future extension a deployment defines.

Renderer trait shape (sketch):

```rust
pub trait DidExtensionRenderer: Send + Sync {
    /// Extension key in the DID Document this renderer handles
    /// (e.g., a registered URI or short identifier).
    fn key(&self) -> &str;
    /// Render the extension value as a Dioxus element.
    fn render(&self, value: &serde_json::Value) -> Element;
    /// One-line gloss for the §9 education seam.
    fn gloss(&self) -> &str;
}

// At dashboard startup, deployments register renderers:
//   registry.register(Box::new(MyExtensionRenderer));
```

Out of scope for v1: a renderer marketplace, dynamic loading from
files, sandboxing of registered renderers. The registry is a Rust
trait; renderers are compile-time-linked.

---

## 5. Sub-flows

### 5.1 SafeBag import (drag-drop)

The cleanest mode of "I have an existing identity": drag a `.tpb` file
onto the dashboard. The drop target is the layout root (every page
accepts), but the *resolution* opens a modal:

```
┌── Import SafeBag ─────────────────────────────────────────────────────────┐
│ File: alice-router.tpb (4,217 bytes)                                       │
│                                                                           │
│ Preview (after decryption):                                                │
│   Identity:  /lab/alice                                                    │
│   Key:       /lab/alice/KEY/k1   ECDSA P-256                               │
│   Cert:      /lab/alice/KEY/k1/router-ca/v=1717…                           │
│              Valid until: 2026-09-30                                       │
│              Issued by:   /lab/router-ca                                   │
│                                                                           │
│ Trust check:                                                               │
│   ✓  Issuer's anchor /lab/router-ca/KEY/k0 is in your trust anchors       │
│   ✓  Schema rule "/lab/*/KEY/*" → "/lab/router-ca/KEY/*"   matches         │
│   ✓  Cert validity window is in the future                                 │
│                                                                           │
│ Passphrase: [ •••••••••• ]                                                 │
│                                                                           │
│ After import:                                                              │
│   □  Set /lab/alice as the dashboard's active signing identity             │
│   □  Use this identity for /localhost/nfd/security/identity/sign           │
│                                                                           │
│ [ Cancel ]                                  [ Import & activate ]          │
└───────────────────────────────────────────────────────────────────────────┘
```

If the trust check fails (issuer not anchored, schema mismatch,
expired cert), the modal shows the specific failure with a fix
action. Imports never proceed silently with broken trust.

The SafeBag itself is `ndn-safebag` (memory:
`project_phase4_onboarding_link`). PIB persistence on desktop = FilePib;
on web = PIB-IDB (IndexedDB).

### 5.2 NDNCERT enrollment wizard

The three-stage seam (NamespacePolicy → ChallengeHandler →
IssuancePolicy) is the design's centerpiece. Each stage gets its own
panel; the wizard advances forward, never sideways. Users see what
each stage decided.

```
─── Step 1 of 4 — Choose CA ──────────────────────────────────────────────────
│                                                                           │
│ Which Certificate Authority issues your zone's certs?                      │
│                                                                           │
│ ◉ /lab/router-ca  (in your CA list)                                        │
│ ○ Other:  [ /your/ca/prefix             ]                                  │
│                                                                           │
│ ── About this CA ────────────────────────────────────────────────────────  │
│    Anchor:    /lab/router-ca/KEY/k0  ✓ trusted                             │
│    Profile:   ECDSA P-256, max cert validity 6 months                      │
│    Challenges this CA accepts: token, email, possession                    │
│                                                                           │
│                                                          [ Cancel ] [ Next ]
─────────────────────────────────────────────────────────────────────────────

─── Step 2 of 4 — Choose name ────────────────────────────────────────────────
│                                                                           │
│ What name do you want a cert for?                                          │
│   [ /lab/alice                              ]                              │
│                                                                           │
│ ── NamespacePolicy decision ─────────────────────────────────────────────  │
│   The CA's namespace policy decides if this name is acceptable.            │
│                                                                           │
│   ✓  Name is under the CA's namespace (/lab/*)                             │
│   ✓  No existing active cert at this name                                  │
│   ✓  Policy: "any /lab/<user>" → allowed                                   │
│                                                                           │
│   Decision: ALLOWED  (NamespacePolicy = LabPrefixPolicy v1)                │
│                                                                           │
│                                                  [ Back ] [ Cancel ] [ Next ]
─────────────────────────────────────────────────────────────────────────────

─── Step 3 of 4 — Prove identity ─────────────────────────────────────────────
│                                                                           │
│ This CA offers three challenges. Choose one:                               │
│                                                                           │
│ ◯  Token challenge                                                         │
│    Paste a one-time token issued out-of-band by the CA operator.           │
│                                                                           │
│ ◉  Email challenge                                                         │
│    The CA emails a code to your address; you paste it here.                │
│    Email: [ alice@lab.example                  ]                           │
│    [ Send code → ]                                                         │
│    Code:  [ ___-___-___ ]                                                  │
│                                                                           │
│ ◯  Possession challenge                                                    │
│    Prove you control an existing cert under /lab/*.                        │
│                                                                           │
│ ── ChallengeHandler decision ────────────────────────────────────────────  │
│   (decided after you submit)                                               │
│                                                                           │
│                                                  [ Back ] [ Cancel ] [ Next ]
─────────────────────────────────────────────────────────────────────────────

─── Step 4 of 4 — Issuance ──────────────────────────────────────────────────
│                                                                           │
│ ── ChallengeHandler decision ────────────────────────────────────────────  │
│   ✓  Email challenge satisfied (code matched)                              │
│   Handler: EmailChallengeHandler v1.2                                      │
│                                                                           │
│ ── IssuancePolicy decision ──────────────────────────────────────────────  │
│   ✓  Validity cap 6 months  → cert expires 2026-11-13                      │
│   ✓  Algorithm ECDSA P-256                                                 │
│   ✓  Issuer signs as /lab/router-ca/KEY/k0                                 │
│   Policy: AcceptAllIssuance (default; can be replaced — see F.7 memo)     │
│                                                                           │
│ ── Cert preview ─────────────────────────────────────────────────────────  │
│   Name:       /lab/alice/KEY/k2/router-ca/v=…                              │
│   Valid:      2026-05-13 → 2026-11-13                                      │
│   [ Show as JSON ]                                                         │
│                                                                           │
│                                                  [ Back ] [ Cancel ] [ Issue ]
─────────────────────────────────────────────────────────────────────────────
```

The three NDNCERT-stage panels (NamespacePolicy decision in step 2,
ChallengeHandler in step 3+4, IssuancePolicy in step 4) are explicit.
A user enrolling for the first time *sees* that there are three
gatekeepers and what each said. This is the F.7 issuance-policy hook
the project landed 2026-05-10 (memory:
`project_f7_issuance_policy`) finally surfacing as UX.

### 5.3 Key rotation

```
┌── Rotate key for /lab/alice ──────────────────────────────────────────────┐
│                                                                           │
│ Current active key: /lab/alice/KEY/k1                                      │
│                                                                           │
│ A new key /lab/alice/KEY/k2 will be generated. The new key will be         │
│ submitted to /lab/router-ca for a fresh cert.                              │
│                                                                           │
│ Algorithm:   [ ECDSA P-256 ▾ ]   (was: ECDSA P-256)                        │
│                                                                           │
│ Old key handling:                                                          │
│   ◉  Keep, marked rotated (recommended — old Data still validates)         │
│   ○  Delete after new cert issues (old Data stops validating immediately)  │
│                                                                           │
│ Active cert switchover:                                                    │
│   ◉  Auto-switch this dashboard to k2 once cert is issued                  │
│   ○  Manual — I'll switch in the identity panel                            │
│                                                                           │
│                                       [ Cancel ]   [ Generate & enroll ]   │
└───────────────────────────────────────────────────────────────────────────┘
```

### 5.4 YubiKey-PIV path

When `feature = "yubikey-piv"` is compiled in (memory:
`feedback_dioxus_ndn_native`), the identity-generation modal grows a
"Use YubiKey" tab:

```
┌── Generate identity ──────────────────────────────────────────────────────┐
│ ◯  Software key (in PIB)                                                  │
│ ◉  YubiKey PIV                                                            │
│                                                                           │
│ ── YubiKey detected ────────────────────────────────────────────────────  │
│   Serial:  15938472                                                        │
│   Slot:    [ 9a (Authentication) ▾ ]                                       │
│                                                                           │
│   Identity name:  [ /lab/alice                ]                            │
│   PIN:            [ •••••• ]                                               │
│                                                                           │
│ [ Cancel ]                                       [ Generate on YubiKey ]   │
└───────────────────────────────────────────────────────────────────────────┘
```

Web build: this whole tab grays out with "YubiKey access requires the
desktop dashboard."

### 5.5 Device-approval challenge for NDNCERT

A new ChallengeHandler that maps push-notification-style approval onto
NDN's natural Interest → signed-Data round-trip. The user's existing
NDN identity becomes the second factor; no proprietary push protocol,
no centralized push service.

#### 5.5.1 Protocol

```
   ┌─────────────────────────────────────────────────────────────────┐
   │  CA receives enrollment request for /lab/alice                  │
   │      ↓                                                          │
   │  CA emits Interest:                                             │
   │     /<device-did>/ndncert/approve                               │
   │     AppParameters: { nonce: <n>, requested_name: "/lab/alice" } │
   │      ↓                                                          │
   │  Device's "Trusted Devices" app holds long-lifetime sub on its  │
   │  own /<device-did>/ndncert/approve prefix                       │
   │      ↓                                                          │
   │  App displays: "Approve enrollment of /lab/alice ?"             │
   │      ↓                                                          │
   │  User taps approve. App signs Data:                             │
   │     { approved: true, nonce: <n>, requested_name: "/lab/alice"} │
   │     signed_by: <device-did>'s key                               │
   │      ↓                                                          │
   │  CA verifies signature against the device's resolvable cert     │
   │      ↓                                                          │
   │  ChallengeHandler decision: SATISFIED                           │
   └─────────────────────────────────────────────────────────────────┘
```

The Data is named `/<device-did>/ndncert/approve/<nonce>` so it
matches the Interest's PIT entry.

#### 5.5.2 "Register this device as a trusted approver" sub-flow

A new modal (analogous to §5.1 SafeBag import):

```
┌── Register trusted approver device ───────────────────────────────────────┐
│                                                                           │
│ Which device should be a trusted approver for enrollments under your      │
│ identity?                                                                 │
│                                                                           │
│ Approver-for principal:  /lab/alice                                       │
│ Device DID:              [ did:ndn:/lab/alice/devices/phone        ]      │
│                                                                           │
│ The device's DID Document will be updated to list it as an approver       │
│ for /lab/alice. Future enrollment challenges to /lab/alice/* may then     │
│ use this device.                                                          │
│                                                                           │
│ [ Cancel ]                                          [ Register approver ] │
└───────────────────────────────────────────────────────────────────────────┘
```

After registration, the principal's DID Document gains a
`trustedApprovers` field listing the device's DID; the §5.2 wizard's
step 3 surfaces "Device approval" as an available challenge whenever a
trusted approver is registered.

#### 5.5.3 How this differs from push-notification 2FA — trade-offs

| Property | Device-approval (this) | Proprietary push 2FA |
|----------|------------------------|----------------------|
| Notification transport | NDN Interest with long-lifetime subscription | Vendor push service (APNs/FCM) |
| End-to-end signing | Yes — Data signed by device key | Trust in the push vendor's relay |
| User identity reuse | Same NDN identity as everything else | Separate vendor account |
| Offline approver | Sub re-fires on reconnect; slow but not fatal | Push delivery on reconnect; vendor-controlled |
| Failure modes | Device DID resolution fails → fall through to other challenge | Vendor outage → can't enroll |
| Privacy | Approver request visible to anyone with NDN visibility into the device's prefix | Approver request visible to vendor + device |

The trade-offs in this list are real in both directions. Device-approval
is not strictly better — it removes the vendor dependency at the cost
of needing the device DID to be reachable. Deployments choose based on
which trade is appropriate.

### 5.6 Multi-challenge composition (combinator over ChallengeHandler)

Today's NDNCERT picks ONE challenge per enrollment. Deployments often
want richer policies: "must satisfy {token AND device-approval}",
"must satisfy ANY of {token, possession}", "must satisfy 2 of
{email, device-approval, possession}". This is a `ChallengeHandler`
combinator — analogous to F.7's `IssuancePolicy` post-issuance gate,
but for the pre-issuance gate.

#### 5.6.1 Combinator trait shape

```rust
pub trait ChallengeCombinator: ChallengeHandler {
    fn children(&self) -> &[Box<dyn ChallengeHandler>];
}

pub struct AllOf  { children: Vec<Box<dyn ChallengeHandler>> }
pub struct AnyOf  { children: Vec<Box<dyn ChallengeHandler>> }
pub struct NofM   { n: usize, children: Vec<Box<dyn ChallengeHandler>> }
```

Each combinator is itself a `ChallengeHandler`, so combinators
compose. Default `IssuancePolicy::AcceptAll` (the existing F.7
default) ignores the combinator structure; richer policies can read
the satisfied-leaf set.

#### 5.6.2 Wizard step 3 evolves

Today (and in §5.2 step 3 above) the wizard has the user pick one
challenge. With combinators, the CA exposes its required combinator
shape (via the CA-info verb); the wizard renders it as a tree and
walks the user through each leaf the combinator requires:

```
Required to enroll: ALL of
  ├── Email challenge      [ in progress ]
  └── Device approval      [ pending ]
```

Or:

```
Required to enroll: ANY of
  ◉ Token       (paste token)
  ○ Email       (send & enter code)
  ○ Possession  (prove existing cert)
```

Or N-of-M:

```
Required to enroll: 2 of
  □ Token
  □ Email
  □ Device approval
  (check 2 to satisfy)
```

#### 5.6.3 Scope

- **v1:** ship `AllOf` and `AnyOf`. Cover the common deployment
  patterns; small implementation surface.
- **v1.5:** add `NofM`. The UI is a small extension of `AllOf`.

---

## 6. State model

```
ConnectionState   = Disconnected | Connecting | Connected | Error
SecurityPosture   = Hardened | Ephemeral | Expired | Weakened | Unknown
ActiveIdentity    = None | Ephemeral(name) | Persistent { name, key, cert, expiry }

UIState =
  | FirstRunGate(SecurityPosture)   // modal, no other view rendered
  | Normal(ActiveIdentity, View)    // standard dashboard
  | SafeBagDrop(file)               // modal over Normal
  | EnrollmentWizard(step)          // modal over Normal
  | KeyRotation(identity)           // modal over Normal
  | TrustPathInspector(cert)        // sidesheet over Normal
```

Transition rules:
- On `Connected`, dashboard polls `security_state()`. If
  `SecurityPosture ≠ Hardened` AND user has not explicitly accepted
  the current posture this session → `FirstRunGate`.
- "Accepted this session" is a `Signal<bool>` keyed by
  `(forwarder identity, posture)`. New connection = new session.
- `SafeBagDrop` fires on file drop anywhere in the layout. Drop target
  is a layout-root listener, not per-view.
- `TrustPathInspector` opens as a right-hand sidesheet, not a modal.
  User can keep working with it open.

---

## 7. Data shape — mgmt verbs the Security surface consumes

| UI need                          | Verb                                            | Existing?            |
|----------------------------------|-------------------------------------------------|----------------------|
| Active identity status           | `/localhost/nfd/security/identity/status`        | ✓ `handle_security` |
| Identity tree                    | `/localhost/nfd/security/identity/list`          | ✓                   |
| Cert details for one identity    | `/localhost/nfd/security/identity/did`           | ✓ (DID style)       |
| Trust anchors                    | `/localhost/nfd/security/anchor/list`            | ✓                   |
| Schema rules                     | `/localhost/nfd/security/schema/list`            | ✓                   |
| CA list                          | `/localhost/nfd/security/ca/info`                | ✓                   |
| CA enrollment                    | `/localhost/nfd/security/ca/enroll`              | ✓ wizard wire       |
| Token challenge                  | `/localhost/nfd/security/ca/token/add`           | ✓                   |
| Key rotation                     | `/localhost/nfd/security/identity/generate`      | ✓                   |
| YubiKey detect / generate        | `/localhost/nfd/security/yubikey/{detect,generate}` | ✓ feature-gated  |
| Mgmt validator config            | `/localhost/nfd/security/mgmt/{get,set}`         | **NEW** — proposed  |
| Audit log stream                 | `/localhost/nfd/log/stream` filter=`security.audit` | partial          |
| Live validation counters         | `/localhost/nfd/security/validation/stats`       | **NEW** — proposed  |
| Trust-path trace for a cert      | `/localhost/nfd/security/validate`               | **NEW** — proposed  |
| Schema journal                   | (dashboard-side, persisted locally)              | **NEW** — dash only |

The four "**NEW** — proposed" verbs are gaps. Each is small but
required:

1. **`security/mgmt/{get,set}`** — read/write the runtime
   `require_signed_commands` / validator anchor / localhop policy.
   Today these are static-config only (`fwd_config.security.mgmt`).
   To make §4.5 editable at runtime, the forwarder needs a setter.
   Spec ref: NFD doesn't expose this either; we'd be ahead. Worth it
   for the dashboard's leverage.

2. **`security/validation/stats`** — per-second
   `(verified, rejected, by-anchor-breakdown)` counters. Plumbed off
   `ndn_security::Validator`'s decision loop. Lights up §4.3's chart.

3. **`security/validate`** — given a cert Name, return the chain and
   the schema rules that matched. Spec ref: ndn-cxx has
   `TrustValidator::trace`; we'd port the shape. Lights up §4.2.

   The response shape is specified as a **portable trust-validator
   artifact**, not ndn-rs-specific. Defining it as portable now costs
   nothing; defining it as ndn-rs-specific would invite a future
   divergence with any other validator implementation.

   ```rust
   pub struct TrustValidationResult {
       pub verdict: Verdict,                    // Valid | Invalid { failed_at, reason }
       pub chain: Vec<ChainStep>,               // cert → cert → … → anchor
       pub schema_rules_applied: Vec<SchemaRuleMatch>,
       pub failure_diagnosis: Option<FailureDiagnosis>,
       // Reserved for forward-compat with the proposed `ndn-cert`
       // challenge_attestation field. Empty in v1; see follow-up note
       // below for the protocol-level work this depends on.
       pub challenge_attestations: Vec<ChallengeAttestation>,
   }
   ```

4. **`schema journal`** — dashboard-side state, not mgmt. Keyed
   `(forwarder identity)` so reconnecting to the same forwarder picks
   up where we left off (each entry signed with the dashboard's
   active identity per §1 principle 8 / §4.6.1). On desktop: JSON
   file at `$XDG_CONFIG_HOME/ndn-dashboard/journals/<forwarder-id>.json`
   (Linux), `~/Library/Application Support/ndn-dashboard/journals/`
   (macOS), `%APPDATA%\ndn-dashboard\journals\` (Windows). On web:
   IndexedDB object store keyed by forwarder ID. `<forwarder-id>` is
   derived from the forwarder's signing-identity hash so it stays
   stable across reconnects.

### 7.1 Follow-up — `challenge_attestation` cert field (NOT v1)

The §5.5 device-approval challenge and §5.6 multi-challenge composer
both produce evidence about HOW a challenge was satisfied. Surfacing
that evidence in the §4.2 trust-path inspector requires the cert
itself to carry a structured `challenge_attestation` field. The wire
encoding is a **protocol-level decision** that belongs in `ndn-cert`'s
design space — X.509-style payload extension vs NDN-cert-specific TLV
extension, attestation array shape for multi-challenge cases, signing
relationship to the cert itself.

This work is **flagged for after the v1 security UI lands**, so the
dashboard's renderer requirements are concrete by the time the wire
format is decided. The §7's `challenge_attestations: Vec<...>` field
above is the forward-compat hook; v1 leaves it empty. Tracking note:
add a follow-up doc `docs/notes/ndn-cert-challenge-attestation-NEXT.md`
once the security UI is in flight.

---

## 8. Browser ≠ daemon — surface differences

| Surface                        | Desktop | In-browser (`?engine=local`)        |
|--------------------------------|---------|-------------------------------------|
| FilePib (filesystem)           | ✓       | ✗ (replaced by PIB-IDB / IndexedDB) |
| YubiKey                        | ✓       | ✗ (greyed out, reason shown)        |
| Drag-and-drop SafeBag from FS  | ✓       | ✓ (HTML5 file picker)               |
| Audit log persistence          | filesystem | IndexedDB                        |
| TLS WebSocket face management  | ✓       | n/a (no listener)                   |
| Trust anchor "from /etc/ndn/.." | ✓       | n/a (suggest "paste cert" instead)  |

The dashboard's top-bar shows a small "running where" pill so the
user always knows which surface they're on:
- **🖥  Desktop**    — green
- **🌐 Browser**     — amber (different threat surface)
- **🌐 Browser, ?engine=local** — blue (this tab IS the forwarder)

---

## 9. Education seams

Every NDN-jargon atom carries a one-line gloss + wiki link:

- "Trust anchor" → "A root certificate the forwarder treats as
  authoritative. Anything signed by a chain leading back to this
  cert is accepted." [wiki: trust-anchors]
- "Schema rule" → "A pattern that says *which key is allowed to sign
  data at this name*." [wiki: trust-schemas]
- "Identity" → "A named principal (like '/alice'). Owns keys and
  signs data and commands as itself." [wiki: identities]
- "Key" → "A key pair. Public part appears in certs; private part is
  used to sign." [wiki: keys]
- "Cert" → "A signed Data packet that binds an identity-key pair to
  a validity window and issuer." [wiki: certificates]
- "CA" → "A namespace authority — issues certs under its namespace
  via the NDNCERT protocol." [wiki: ndncert]
- "KeyLocator" → "The pointer inside a signed packet that says
  'this is the key that signed me'." [wiki: signed-data]
- "NDNCERT" → "The challenge-response protocol for getting a cert
  from a CA." [wiki: ndncert]
- "DigestSha256" → "Integrity-only signing — proves bytes weren't
  tampered with, doesn't prove who signed." [wiki: signatures]

Glosses appear on hover (tooltip) AND inline when the term first
appears in a flow (the gate, the wizard, the rejection sidesheet).

### 9.1 Glossary as a data file

The gloss list above is illustrative. The implementation stores it as
a single source-of-truth data file
(`crates/tooling/ndn-dashboard/glossary.toml`):

```toml
[[entries]]
term = "Trust anchor"
gloss = "A root certificate the forwarder treats as authoritative."
extended = "Anything signed by a chain leading back to this cert is accepted."
wiki_anchor = "trust-anchors"

[[entries]]
term = "KeyLocator"
gloss = "The pointer inside a signed packet that says 'this is the key that signed me'."
extended = "Validators follow the KeyLocator to fetch the signing cert."
wiki_anchor = "signed-data"
```

The dashboard's `EduGloss { term: "Trust anchor", … }` component
consumes the file at compile time (or at startup); the wiki
regenerates its glossary section from the same file; downstream UX
layers can inherit it.

#### CI guard

Add a small `dash-glossary check` tool that scans dashboard source for
every `EduGloss { term: "X", ... }` and verifies every `term` has a
matching `glossary.toml` entry. Fail the build on missing entries.
Lives next to the §4d `document::eval` grep guard in `ci.yml`.

This is editorial-quality work that compounds: as the dashboard's
coverage of NDN concepts grows, the glossary grows; future surfaces
inherit the prose; one place to maintain the language.

---

## 10. Threat model the design responds to

| Threat                                    | UX response |
|-------------------------------------------|-------------|
| Operator runs ephemeral forever by skipping config | First-run gate; persistent loud sidebar dot; per-session re-confirm |
| Attacker on localhost issues mgmt commands | §4.5 makes the absence of `require_signed_commands` a top-tier red state; audit log records every mgmt cmd |
| Attacker removes trust anchors | §2.4 TrustSchemaWeakened gate fires; schema journal shows *who* removed what when |
| Cert silently expires | §3.1 chip flips to red 7 days before expiry; gate fires at expiry; renewal is one click |
| User imports a malicious SafeBag | §5.1 modal performs trust check before accepting; refuses imports with unanchored issuers |
| User enrolls with a malicious CA | §4.4 marks unanchored CAs as untrusted; enrollment refuses to start |
| KeyLocator points at unknown key | §4.2 trust path renders the failure visually with a fix action |
| In-browser engine loses identity on cache clear | §8 surface pill + the in-browser gate warning |

---

## 11. Pinned decisions and open questions

### 11.1 Pinned — persistence on desktop

**Decision: JSON file, per-forwarder, signed-chain shape.** Path:

- Linux:   `$XDG_CONFIG_HOME/ndn-dashboard/journals/<forwarder-id>.json`
- macOS:   `~/Library/Application Support/ndn-dashboard/journals/<forwarder-id>.json`
- Windows: `%APPDATA%\ndn-dashboard\journals\<forwarder-id>.json`

Resolved via the `directories` crate. Web/IndexedDB uses the same
record shape inside an object store keyed by forwarder ID.

`<forwarder-id>` is the SHA-256 of the forwarder's signing identity
name (stable across reconnects; one journal per forwarder a dashboard
talks to over time). Records are signed per §1 principle 8 / §4.6.1.

### 11.2 Pinned — in-browser PIB encryption

**Decision: ship Option B (OS disk encryption + clear advice) in v1;
pin the v2 upgrade path explicitly.** v1 stores private keys in
IndexedDB without app-level encryption.

The honest in-browser-gate skip label is mandatory:

> "Keys are stored unencrypted in IndexedDB. Anyone who can read this
> site's storage — XSS, a malicious extension, or someone with profile
> access while you're logged in — can use them. Use this for research;
> for production identities use the desktop dashboard."

Add a "Threat surfaces this PIB does NOT protect against" subsection
right after the in-browser pill so users see it at first contact.

**Incremental over Option B:** on first PIB-IDB write, attempt to
detect OS-level full-disk-encryption. macOS exposes `FileVault` state
via `fdesetup status`; Linux disk-encryption detection is partial
(LUKS via `lsblk`, btrfs encryption is per-subvol, etc.); Windows has
`manage-bde`. Where detection is reliable AND FDE is OFF, surface a
warning banner. Where detection is unreliable or unsupported, skip
silently — don't false-positive.

**v2 path:** hybrid wrap-key. Long-lived issuer keys wrapped at rest
under a password-derived key (PBKDF2/Argon2id via SubtleCrypto);
short-lived session keys non-extractable in IndexedDB. Operational
signing happens on the session key; password entry only on session-key
issuance (not on every sign). The v1 API surface leaves the
session-key hooks in so v2 isn't a refactor.

### 11.3 Pinned — audit log scrubbing

**Decision: pin in the design.** The audit-log export modal carries
two checkboxes:

- "Include identity names (recommended for operator-internal use)"
- "Replace identity names with stable hashes (for sharing outside the
  operator)"

The privacy concern is real and the toggle is part of the trust
contract; not deferred to implementation.

### 11.4 Pinned — CA discovery via service discovery

**Decision: yes, with three concrete mitigations.**

1. **Fingerprint match at promotion (TOFU ceremony).** The
   "promote-to-trusted" gesture surfaces the CA's anchor fingerprint
   in hex AND BIP39-style words. The user verifies against an
   out-of-band channel (the CA operator's published fingerprint, a
   printed card, a signal-message). Same trust ceremony as SSH
   host-key trust-on-first-connect.

2. **Journal the trust decision.** Every "promote-to-trusted" event
   is recorded in the schema journal (§4.6.1) with the active
   identity that promoted, the timestamp, and the fingerprint. A
   user who later sees "trust anchor X added by you 3 weeks ago" can
   audit their own past trust decisions.

3. **Time-windowed visibility.** A discovered CA is shown only during
   the discovery session; if not promoted within N minutes (default
   10) or before the next refresh, it drops off. Prevents long-term
   accretion of "stranger CAs"; forces the trust decision to be
   active.

**Not in v1:** peer-of-peer signal ("3 of your trusted peers trust
this CA"); CT-log-style federated revocation. Both are interesting
downstream additions; not v1.

### 11.5 Pinned — mgmt-access bootstrap is structural, not temporal

**Decision: "first identity creation IS the bootstrap."** Replace the
60-second cold-boot window proposal with:

- If the PIB (FilePib or PIB-IDB) is **empty**, the forwarder
  accepts ONE of the following as the bootstrap action (whichever
  happens first):
  - The first SafeBag drop (the import becomes the bootstrap)
  - The first identity-generation command from the dashboard
- Once an identity exists in the PIB, mgmt-command signing is
  required for **all** subsequent operations, including future
  identity additions.
- The PIB-delete operation itself requires a signed mgmt command. An
  attacker who could delete the PIB could re-bootstrap; the
  PIB-delete refuse-without-signature closes that path.

For deployments wanting an out-of-band-only bootstrap (no in-band
first-identity-creation path), the file-emitted bootstrap token from
§4.5.2 is the documented alternative.

**Why structural beats temporal:** there's no implicit countdown the
user can miss; the bootstrap action is deliberate (the user wouldn't
accidentally drop a SafeBag or generate an identity); it piggybacks
on a trust action the user is going to do anyway in §2.2. The
60-second time window had none of these properties.

### 11.6 Pinned — schema rule editor (both, with effort on raw text)

**Decision: guided builder + raw text tab, with substantive effort on
the raw-text path.** Specifically:

- Guided builder is the default editor opened from "[ Edit ]" on a
  schema rule.
- "Edit as ConfigSchema text" tab is available always — not behind an
  advanced toggle.
- The raw text editor is **helpful**: syntax highlighting; structural
  validation with inline error markers (not just on submit); a "Show
  parsed result" pane that renders the same fields the guided builder
  would show. Even when the user prefers raw, the dashboard helps
  them understand what they wrote.

This matters because trust-schema syntax is non-trivial and getting
it wrong is a security regression; the editor's helpfulness is part
of the trust contract.

### 11.7 Pinned — visual language

**Decision: defer the circuit-board metaphor to Overview/Explorer.
Security uses tree + chain diagrams.** Trust paths render as a
literal cert-chain tree with broken-edge highlighting (§4.2). The
Overview view (Effort-B-next) carries the circuit-board metaphor.

### 11.8 Pinned — i18n

**Decision: defer i18n, mark all user-facing strings with a
`dash::txt!(…)` macro from day one** so a later extraction pass is
mechanical.

### 11.9 Pinned — operator-vs-user identity

The dashboard's user is an **operator** — someone managing a
forwarder. An identity model that's user-content-shaped (one identity
per principal across all roles) and an operator-role model
(separate operator identity for forwarder management, distinct from
the operator's primary identity) push the §5.2 enrollment wizard in
different directions.

Pinned at §5.2 step 1: support both — the wizard asks "is this a
personal identity or a separate operator role?" via the
`IdentityRole::{Operator, Primary}` radio. The dashboard records the
selection and groups operator-roles under their primary identity in
the §4.1 tree. The underlying cert-chain shape (distinct DID, distinct
cert under the same key, or `controller`-relationship in the DID
Document) stays unchanged in v1 — the operator-vs-user distinction is
UX-layer metadata that the wizard surfaces; the wire path is the
existing `security/ca-enroll` verb. v2 may deepen the chain shape
(e.g., a `controller`-relationship modelled directly in the DID
Document) without breaking the v1 UX contract.

Rationale for landing both branches: solo-operator deployments treat
the two as identical (default Operator), but household and
multi-operator deployments need the distinction surfaced before the
identity exists. Asking the question at enrollment time costs nothing
and the recorded answer informs the identity-tree grouping
immediately.

Status: PINNED 2026-05-19 with the §5.2 wizard's first step (commit
landing this section).

### 11.10 Open — mgmt-access posture as a signed declarative block

§4.5 implies the operator edits posture from the dashboard. The
runtime mechanism is unspecified.

- **Signed declarative block** (replicated as a signed Data object):
  auditable, transferable, replicatable cross-forwarder. Aligns with
  §1 principle 8.
- **Static config in TOML**: requires a forwarder restart and isn't
  auditable.

**Lean:** design the on-wire shape now (compatible with a future
signed declarative block); ship v1 with runtime-mutable but unsigned
posture (the §11.5 bootstrap gates the initial set); flip to
signed-block in v2 when the format is settled.

### 11.11 Open — `?engine=local` in-browser convergence with sibling apps

The browser-tab build has structural defenses (§11.2 / §8). Other
in-browser apps that might render in the same browser process are a
separate concern. How does the dashboard relate to a sibling app
sharing the same browser tab or origin? Not a v1 question, but worth
flagging so the `?engine=local` decisions don't paint into a corner.

### 11.12 Open — `challenge_attestation` cert field encoding

(See §7.1.) Pulled out of v1 scope; the wire encoding decision lives
in the `ndn-cert` design space and is flagged for after this security
UI lands.

---

## 12. Components to build (Dioxus shape)

The flagship components, with the signal/prop boundaries they need.
Implementation lives in a later session.

```
SecurityGate { posture: SecurityPosture, on_resolve: Callback<()> }
IdentityChip { active: ActiveIdentity, on_open: Callback<()> }
IdentityPanel { active: ActiveIdentity, anchors: Vec<Anchor>, schema: Vec<Rule> }
IdentityTree { identities: Signal<Vec<Identity>>, selected: Signal<Option<Name>> }
IdentityInspector { selected: Identity, on_action: Callback<IdentityAction> }
CertCard { cert: Cert, on_renew: Callback<()>, on_export: Callback<()>, … }
ValidityTimeline { window: (start_ts, end_ts), now: ts, alert_within: Duration }
TrustPathInspector { cert: Cert, on_close: Callback<()> }
TrustAnchorList { anchors: Signal<Vec<Anchor>>, on_add: Callback<File> }
TrustSchemaList { rules: Signal<Vec<Rule>>, on_edit: Callback<usize> }
LiveValidationChart { stats: Signal<ValidationStats> }
CaList { cas: Signal<Vec<Ca>>, on_enroll: Callback<Name> }
EnrollmentWizard { ca: Ca, on_done: Callback<Cert> }
MgmtAccessConfig { config: Signal<MgmtSecurityConfig>, on_save: Callback<…> }
AuditLogStream { filter: Signal<AuditFilter>, on_inspect: Callback<AuditEntry> }
SafeBagImportModal { file: File, on_import: Callback<SafeBag> }
KeyRotationModal { identity: Identity, on_done: Callback<()> }
EduGloss { term: &str, content: &str, wiki_anchor: &str }     // wraps any inline term

// §4.7 DID lens
DidInspector { identity: Identity, view: Signal<DidViewMode> }
DidResolveBox { on_resolve: Callback<String> }
DidResolutionTrace { steps: Vec<ResolutionStep> }

// §4.8 extension renderer registry
DidExtensionRegistry { renderers: HashMap<String, Box<dyn DidExtensionRenderer>> }
DidExtensionPanel { extensions: HashMap<String, serde_json::Value> }

// §5.5 device-approval challenge
DeviceApproverRegisterModal { principal: Identity, on_done: Callback<()> }
DeviceApprovalRequestPanel { request: ApprovalRequest, on_decide: Callback<bool> }

// §5.6 multi-challenge composition
ChallengeCombinatorView { combinator: ChallengeCombinator, on_progress: Callback<…> }

// §11.1 / §4.6.1 signed chain
SignedChainStore<T> { path: PathBuf, active_signer: Signer, … }   // schema journal + audit log share this
```

Reusable across other Effort-B views: `ValidityTimeline`,
`LiveValidationChart` (becomes the model for Coding/RateLimit live
charts), `EduGloss` (used dashboard-wide), `SignedChainStore` (any
audit-shaped surface), `DidExtensionRegistry` (any DID-rendering
surface).

---

## 13. Out of scope (this design pass)

- Implementation details (Dioxus 0.7 internals, signal granularity)
- Coding / Rate-Limit / Fleet / Overview / Onboarding design (separate notes)
- Concrete CSS / colors (TBD by visual-design pass; current dashboard
  palette is the starting point)
- Wiki content authoring (the wiki anchors are listed; the prose lives
  in `docs/wiki/src/`)
- Performance budget (chart refresh rates, stream backpressure)
