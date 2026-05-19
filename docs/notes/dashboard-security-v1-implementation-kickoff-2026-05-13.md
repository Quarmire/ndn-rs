# Prompt: ndn-dashboard v1 security-UI implementation kickoff

> **What this is.** A prompt for an ndn-rs Claude session (or a developer) to begin v1 implementation of the security-first dashboard. The design is committed; this prompt prioritizes the work, identifies the critical path, surfaces cross-stack design constraints, and flags what's explicitly NOT v1.
>
> **What this isn't.** Another design pass. If during implementation a design question surfaces that isn't covered in the committed doc or this prompt, raise it as an issue or follow-up note — don't redesign in this session.
>
> **Note on this revision (2026-05-13).** This prompt supersedes an earlier draft that contained file-shaped wire-shape recommendations (JSON-on-disk for audit log, schema journal, mgmt-access policy). Those were drift; the corrected substrate-grounded shape is below. If you read the earlier draft, discard it.

## Source-of-truth documents

Read in this order:

1. **`docs/notes/dashboard-security-design-2026-05-13.md`** — the committed design doc. Sections §1–§13. The §11 decisions are locked; §12 component list is the scaffolding map.
2. **`docs/notes/dashboard-security-design-update-prompt-2026-05-13.md`** — the cross-stack design partnership update prompt that produced the current design state. Read for understanding why §4.7 (DID lens), §4.8 (extension-renderer-registry), §5.5 (device-approval), §5.6 (multi-challenge combinator), and chain-shaped audit log are in v1 rather than v2.
3. **`docs/notes/ndn-cert-challenge-attestation-NEXT.md`** — out-of-scope for v1; opens after this implementation lands.

For the cross-stack context (optional, not required for implementation): the reciprocal NDF-side synthesis lives outside this repo at `ndf-rs/ndf-vault/40-implementation/cross-stack-security-synthesis-2026-05-13.md`. The committed design doc here is substrate-neutral; reading the synthesis is useful only if you want to understand "why these specific design choices."

## Cross-stack design constraints (the substrate-grounded shape)

These are the structural commitments the implementation honors. They reflect both NDN-native primitives (work for any ndn-rs operator) and NDF-substrate compatibility (work better when NDF is present without requiring it).

### 1. Declarative state lives as signed NDN Data packets, not files

Anything with **trust implications** — mgmt-access policy, audit log entries, schema journal entries — is a **signed NDN Data packet** with the dashboard's active identity. Not a JSON or TOML file on disk; not a SQLite blob; not an in-process struct alone. The Data packet is the substrate-correct wire artifact; everything else is presentation or storage.

**Pure ndn-rs path (no NDF substrate):** signed Data packet at a deterministic Name; dashboard's local store is just a cache of these Data packets keyed by Name + content_hash; chain semantics carried in the Content.

**NDF-substrate path (additive, not required):** the same Data packet is the payload of an NDF Block; the Block envelope adds parent_ref at the header level (redundant with payload-level prev_entry_hash, but consistent with NDF's chain-monotonicity gate); chains replicate cross-forwarder via F5.

**Both audiences see the same wire shape**; NDF substrate adds replication and the Block-level chain primitive on top.

### 2. Chain pattern: parent_ref-equivalent in Content + seq=N in Name

For each chained artifact (audit log, schema journal, etc.):

- **Name format**: `/<operator-namespace>/<chain-root-segment>/<seq>` where `<seq>` is a typed `SequenceNumber` component (NDN's typed-component encoding; the analog of NDF's `NameComponent::SequenceNumber(N)`)
- **Genesis**: `<seq>=0`, content's `prev_entry_hash` field is `Hash::zero()` (or absent — pick one and stick to it)
- **Subsequent entries**: `<seq>=N+1`, content's `prev_entry_hash` references the prior entry's content_hash (NDN's `ImplicitSha256DigestComponent`)
- **Chain identity** is derived from the genesis Name (matches NDF's chain-id-derivation pattern)
- **Chain ordering**: `seq` is authoritative for ordering, monotonic by 1, verified during chain construction
- **chain-walk** API: `walk(chain_root_name) -> Iterator<DataPacket>` walks from current head backward via `prev_entry_hash`

This is the vault-canonical pattern (per ndf-vault `prototype-chain.md` and `seq-and-chain-position.md`). NDF deployments inherit it; the dashboard implements the equivalent for non-NDF deployments using stock NDN primitives.

**Key invariants to enforce**:
- `seq = parent.seq + 1` (verified at chain construction, not just trusted)
- `prev_entry_hash` matches the prior entry's content_hash
- All entries signed by the same identity (or an explicit identity-rotation chain entry)
- Fork detection: two entries claiming the same parent are a fork; surface, don't silently pick one

### 3. Records are SIGNED, not just hash-chained

Each entry's Data packet is signed with the dashboard's currently-active identity. Not just an in-content hash linkage; a real signature over the Data packet (NDN's standard signature). This is the substrate-correct equivalent of D-30's `AuditDenial` pattern: chained AND signed AND verifiable.

Hash-chains alone don't defend against a local-rewrite attacker who can recompute hashes. Signatures bind each record to the signer; rewriting requires the private key.

### 4. Encoding inside the Data packet's Content: NDN-style TLV

For the Content payload of every chained signed Data packet (audit log entry, schema journal entry, etc.):

- **Encoding**: NDN-style TLV with explicit `u16` field-tag IDs (the same wire shape NDN uses for everything else in the stack). One TLV per struct field; field order is canonical ascending-type-number; forward-compat by adding new optional tags, never reusing tag IDs.
- **Implementation**: ndn-rs's existing TLV codec (already used for Names, SignatureInfo, ContentType, etc.). Define struct shapes with explicit per-field tag IDs; encode/decode via the same `TlvEncode`/`TlvDecode` traits the rest of ndn-rs uses. No new serialization dependency.
- **Reserved tags**: tag 0 = `schema_version: u16` (NDF substrate convention; always tag 0); tag 1 reserved for `authored_under: Option<Hash>` (NDF substrate convention; left empty by v1 chained entries since chain-identity dispatch already implies the type); tag 2 = `prev_entry_hash: Hash` (chain linkage); tags 3+ = type-defined.
- **Cross-stack interop**: NDF substrate uses NDN-TLV throughout (per `ndf-vault/10-substrate/block-foundation.md` §"Wire format" and `payload-foundation.md`; A8 codec discipline). Dashboard structs encoded with the same tag IDs as the NDF equivalent decode byte-for-byte through NDF's payload codec. NDF-substrate-bearing deployments see one wire shape across both stacks.
- **Cross-stack consumer documentation**: publish a `field-tag-mapping.toml` per type for non-Rust consumers (mapping `tag_id → field_name → type`) — same documentation discipline, different wire shape.

**Correction (supersedes earlier draft).** An earlier version of this section prescribed minicbor-CBOR, citing a "D-35 candidate" on the NDF side. That decision does not exist; NDF has no CBOR migration ratified or pending. The actual NDF substrate stance (ratified, in `block-foundation.md:89`) is *"NDF's wire format is NDN-style TLV throughout. The substrate does not use CBOR or any other serialization family at the wire level."* Aligning the dashboard with TLV restores the substrate-grounded claim the rest of this kickoff doc rests on; CBOR would have broken byte-for-byte interop and added a serialization family neither stack uses elsewhere.

If for any reason the dashboard implements its own struct without sharing with NDF, the field-set is the binding commitment. Tag IDs should be assigned with the expectation that they're permanent (once shipped, never reused).

### 5. Per-type SemanticManifest for renderer-agnostic interpretation (v2 path)

Per `nda_ext10 §BA.1`, **one SemanticManifest per type, not per-instance**. A SemanticManifest is itself a signed Data packet at `/<schema-authority>/schema/<type>/v=N`, containing all field definitions for blocks of that type plus version compatibility contracts.

**v1 dashboard implementation**:
- Hardcode rendering for the canonical block types the dashboard ships with knowledge of (MgmtAccessPolicy, audit log entry, schema journal entry)
- Reserve the `SemanticManifest` reference shape in the renderer trait (so v2 transition is mechanical)
- No SemanticManifest fetching in v1 (no manifests are published yet)

**v2+ transition**:
- Schema authorities (NDF for canonical types; deployments for deployment-specific types) publish manifests at `/<authority>/schema/<type>/v=N`
- Dashboard's renderer fetches the manifest once per type, caches, uses for all instances
- Hardcoded rendering remains as fallback for offline / first-fetch / unknown-type cases
- Renderer plugin registry (§4.8) handles DID Document extension fields specifically; the SemanticManifest mechanism handles general per-type rendering

**Critical clarification** (this is where the prior draft was wrong): a SemanticManifest is **per-type**, not per-instance. The dashboard fetches one manifest per type once; uses it for all blocks of that type. Don't fetch a manifest per Data packet.

### 6. The DID Document extension-renderer-registry (§4.8) stays substrate-neutral

The §4.8 trait + registry shape ships in v1. **Zero specific renderers ship with the dashboard's committed code.** Downstream teams (NDF or others) build their own renderer plugins that register at startup. The dashboard's responsibility is the trait + registration mechanism + the affordance for "this principal has a DID extension I don't know how to render" when no plugin is registered.

For NDF deployments, an NDF-side renderer plugin (currently being designed; see synthesis note A6) will register against this trait to consume the `ndnSovereignty` DID extension field (specified by D-34 on the NDF side). That plugin lives outside this repo.

## v1 scope — what ships

The committed §12 component list, plus the §4.7/§4.8/§5.5/§5.6 additions. Group by critical path.

### Tier 1 — blocks dashboard usability (must land first)

- **`SecurityGate`** (§2). The modal first-run gate. Three states: `NoIdentity` / `IdentityExpired` / `TrustSchemaWeakened`. Until resolved, no other view renders.
- **`IdentityChip`** (§3.1) + **sidebar `sec_dot`** (§3.2). Always-rendered. Reflect the current `SecurityPosture` state.
- **`SignedDataChainStore<T>`** primitive — substrate-correct storage for the schema journal (§2.4) and the audit log (§4.6). Each "T" instance is a signed NDN Data packet at `/<operator>/<chain-root>/<seq>`; chain walk via `prev_entry_hash` field in Content. Backed by ndn-rs's local store / ContentStore. Generic over T (the Content struct type). **NOT used for mgmt-access policy** — that's forwarder-internal config (per §11.10), not a substrate-shaped chain.
- **`AuditLogChain`** instantiation for §4.6.
- **`SchemaJournalChain`** instantiation for §2.4.

Ship when: the gate fires correctly on first connection; the chip reflects state; chain stores accept signed Data packets and walk correctly.

### Tier 2 — the security view itself (renders once Tier 1 lands)

- **`IdentityTree`** + **`IdentityInspector`** (§4.1). The Identities tab's left/right panes.
- **`CertCard`** + **`ValidityTimeline`** (§4.1.2). Cert details with the validity-window timeline.
- **`TrustPathInspector`** (§4.2). The sidesheet that renders cert chain + schema-rules-matched on `[ trace ↑ ]` click. Wires up the **NEW verb** `security/validate` (§7) returning the portable `TrustValidationResult` shape (with reserved `challenge_attestations: Vec<...>` field, empty in v1).
- **`TrustAnchorList`** + **`TrustSchemaList`** (§4.3). Live validation stats wire to the **new verb** `security/validation/stats`.
- **`CaList`** (§4.4). CA discovery (§11.4 decisions): two-tier UI (Trusted / Discovered) + fingerprint-match-at-promote ceremony + journaled trust decisions + time-windowed visibility.
- **`MgmtAccessConfig`** (§4.5). Implements §4.5.1's hardcoded-vs-configurable floor split with the "compiled-in floor" badge. Reads the forwarder's *current mgmt-access policy* via signed mgmt verb (`security/mgmt/get_policy`); presents an edit form; saves via signed mgmt verb (`security/mgmt/set_policy`). The forwarder stores the policy in its own internal storage (implementation detail — not a substrate-shaped chain; see §11.10). Bootstrap per §11.5: empty PIB + first identity creation accepts ONE unsigned action (the bootstrap); subsequent policy edits require signed mgmt commands. **Policy history lives in the §4.6 audit log** — each policy-change event is a signed chain entry, so the full edit history is reconstructable from the audit chain even though the policy itself isn't a substrate-shaped chain.
- **`AuditLogStream`** (§4.6). Renders the chain head walking backward. Filter UI; export modal per §11.3's two-checkbox scrubbing.

### Tier 3 — DID lens + challenges + extensibility (composes on top of Tier 2)

- **DID lens** (§4.7) — "DID" toggle on the identity inspector + "Resolve any DID" search box + DID-resolution-failure inspector.
- **Extension-renderer-registry** (§4.8). Trait + registration mechanism. **Zero specific renderers ship.** Document the registration API.
- **`SafeBagImportModal`** (§5.1). Drag-and-drop import flow.
- **`EnrollmentWizard`** (§5.2). NDNCERT three-stage seam: NamespacePolicy → ChallengeHandler → IssuancePolicy. Each stage's actual decision is rendered.
- **`DeviceApprovalChallengeHandler`** (§5.5). The Interest → signed-Data round-trip mechanism.
- **Multi-challenge combinator** (§5.6). `AllOf` and `AnyOf` are v1. `NofM` is v1.5.
- **`KeyRotationModal`** (§5.3).
- **`EduGloss`** wrapper component (§9). Reads from the glossary data file per §9.1.

### Tier 4 — surfaces that compose with everything

- **In-browser engine pill** (§8). The "running where" surface — Desktop / Browser / Browser-engine-local.
- **FDE detection-with-warning** (§11.2). On first PIB-IDB write, attempt to detect OS-level FDE; warn explicitly if verifiably OFF.
- **Glossary CI guard** (§9.1). Verifies every `EduGloss { term: "X", ... }` has a `glossary.toml` entry.

## v1 out-of-scope — do NOT build these

- **`challenge_attestation` cert field wire format.** Tracked at `ndn-cert-challenge-attestation-NEXT.md`. Opens after v1 ships.
- **`NofMCombinator`.** v1.5.
- **`WebAuthnChallengeHandler`.** v1.5.
- **F5-style chain replication across forwarders.** v1 ships chain-of-1-or-more on each individual dashboard's local store; cross-forwarder replication is the v2 feature gated on NDF substrate being available.
- **SemanticManifest fetching.** v1 hardcodes rendering for the types it knows; v2 transitions to manifest-driven once authorities publish manifests.
- **Specific extension-renderer plugins** (e.g. NDF's `ndnSovereignty` plugin). Plugins ship outside this repo and register at startup; the dashboard's committed code ships with zero specific plugins.
- **Constellations sibling surface.** Outside ndn-rs entirely.
- **Circuit-board metaphor visuals.** Deferred to Overview/Explorer per §11.7.
- **i18n string extraction.** Mark every user-facing string with `dash::txt!(…)` per §11.8 but don't run the extraction pass.

## §11 decisions to apply (locked)

These were ratified in the design-update conversation; lock in:

- **§11.1**: per-forwarder local store of signed Data packets keyed by `(name, content_hash)`. Storage backend can be sled / sqlite / fjall — implementation detail. Path conventions per platform: `$XDG_CONFIG_HOME/ndn-dashboard/<forwarder-id>/` (Linux) etc.
- **§11.2**: PIB encryption Option B (OS disk encryption + FDE detection-with-warning) for v1; pin Option E (hybrid wrap-key + non-extractable WebCrypto) as documented v2 path.
- **§11.3**: Audit log scrub: two-checkbox export modal (include identity names / replace with stable hashes).
- **§11.4**: CA discovery + TOFU fingerprint + journaled trust + time-windowed visibility.
- **§11.5**: Structural bootstrap — first identity creation IS the bootstrap; PIB-delete refuses without signed mgmt; file-emitted-token alternative documented for high-security deployments.
- **§11.6**: Schema editor: guided builder default + raw-text tab with syntax highlighting.
- **§11.7**: No circuit metaphor for Security view.
- **§11.8**: Defer i18n; mark strings with `dash::txt!(…)`.
- **§11.9** (was open): Operator-vs-user identity. Provisional: support both via §5.2 wizard's first step.
- **§11.10** (was open): MgmtAccessConfig wire shape — **resolved as forwarder-internal config, NOT a substrate primitive in v1**. The forwarder maintains its own runtime mgmt-policy in its own storage (implementation detail — sqlite row, in-memory, etc.; not a substrate-shaped chain). The dashboard reads/writes via signed mgmt verbs (`security/mgmt/{get_policy,set_policy}`). The §4.6 audit log records each policy-change event as a signed chain entry (the audit log IS substrate-correct as a signed chain); policy history is recoverable from the audit chain. Cross-forwarder policy coherence (if ever needed) is a future substrate decision, not v1 work.
- **§11.11**: `?engine=local` convergence with sibling browser apps — flagged, not v1.
- **§11.12**: `challenge_attestation` cert-field encoding — cross-references the deferred follow-up.

## Cross-stack open questions (informational; do not implement)

These are pending on the NDF side; the dashboard implementation does not depend on resolution for v1, but you may encounter references:

- **Encoding (settled, NDF-side)**: NDF substrate uses NDN-style TLV throughout for both Block headers and payload field-sets (ratified per A8; see `ndf-vault/10-substrate/payload-foundation.md`). No CBOR migration is planned. The dashboard encodes Content as NDN-TLV per §4; byte-for-byte cross-stack interop holds whenever the dashboard's tag IDs match the NDF struct's. (A prior draft of this kickoff cited a non-existent "D-35 candidate"; that reference is withdrawn.)
- **D-36 (NDF-side, in-progress)**: NDF migrating PresenceDeclaration, ContributionPolicy, ContributionLedgerEntry from `Kind::Sovereignty` sub-kinds to `Kind::Content` + per-type SemanticManifest. Matches the substrate's already-canonical pattern for application-level declarative artifacts (the ndf-rope semantic manifest establishes the precedent for domain primitives living as Content+manifest rather than under new umbrella kinds). The dashboard's wire shape (signed Data packet with Content carrying the struct + prev_entry_hash) is unaffected; the change is internal to NDF's block-kind tagging.
- **NDF SemanticManifests for canonical types** (NDF action item, part of D-36 execution): NDF will publish SemanticManifests for PresenceDeclaration v=1, ContributionPolicy v=1, ContributionLedgerEntry v=1 as part of D-36. The dashboard's v2 manifest-driven rendering will depend on these existing.

## Implementation order suggestion

Three phases. Each ships standalone (no half-states).

**Phase A — gate + chip + chain stores** (~1-2 weeks):
- `SignedDataChainStore<T>` primitive + the two instantiations (AuditLogChain, SchemaJournalChain). No MgmtAccessPolicyChain — mgmt-access policy is forwarder-internal config per §11.10, not a substrate-shaped chain in v1.
- `SecurityGate` modal with all three states
- `IdentityChip` + `sec_dot` always-rendered
- The §6 state machine
- The §7 mgmt verb shapes (`security/mgmt/{get_policy,set_policy}`, `security/validate`, `security/validation/stats`) — define and return stubs initially; wire to real data in Phase B. `set_policy` success writes a policy-change entry into AuditLogChain (the §11.10 audit bridge); the policy itself is forwarder-internal config, not a chain.
- Define struct shapes (`AuditLogEntry`, `SchemaJournalEntry`) using ndn-rs's existing TLV codec — explicit per-field `u16` tag IDs (tag 0 = `schema_version`, tag 1 = reserved `authored_under: Option<Hash>` (empty in v1), tag 2 = `prev_entry_hash`, tags 3+ = type-defined), `TlvEncode + TlvDecode` impls (hand-written or via whatever derive ndn-rs already ships). `MgmtAccessPolicy` struct also defined in Phase A but as a plain serializable type (not a chained signed Data packet) — it's the value type returned by `policy-get` and accepted by `policy-set`; lives in `ndn-mgmt/src/lib.rs` as forwarder-internal config per §11.10.

Ship when: gate fires correctly; chip reflects state; chain stores accept signed Data packets and walk correctly; new mgmt verbs respond with stub data.

**Phase B — Security view** (~2-3 weeks):
- Identities tab (`IdentityTree` + `IdentityInspector` + `CertCard` + `ValidityTimeline`)
- Trust anchors & Schema tab (`TrustAnchorList` + `TrustSchemaList` + `LiveValidationChart`)
- CAs tab (`CaList` + the CA-discovery flow per §11.4)
- Mgmt access tab (`MgmtAccessConfig` per §4.5.1) — full publish-new-policy flow on edit (writes new `MgmtAccessPolicy` via signed `policy-set` verb; the resulting audit-chain entry records the change)
- Audit log tab (`AuditLogStream`)
- `TrustPathInspector` sidesheet
- `EduGloss` everywhere + the `glossary.toml` data file + CI guard
- FDE detection-with-warning

Ship when: every cert/anchor/schema/CA/mgmt-config in the operator's forwarder is inspectable and editable from the dashboard; edits author new chain entries.

**Phase C — DID lens + challenges + extensibility** (~2-3 weeks):
- `EnrollmentWizard` (§5.2 NDNCERT 3-stage seam)
- `SafeBagImportModal` + `KeyRotationModal`
- `DeviceApprovalChallengeHandler` (§5.5)
- Multi-challenge `AllOf`/`AnyOf` combinator (§5.6)
- DID lens (§4.7)
- Extension-renderer-registry trait + registration mechanism (§4.8) — empty registry
- "Resolve any DID" search box

Ship when: a fresh user can enroll a cert via NDNCERT with device-approval; the DID lens renders DID Documents; the extension registry is the documented seam for future plugins.

## Encoding decisions ndn-rs owns

This implementation has decisions you own that affect both dashboard and substrate paths. Surface these as questions when you hit them:

- **Hash function for the chained signed Data packets**: SHA-256 (matches NDN's `ImplicitSha256DigestComponent` and NDF's D-3 commitment).
- **Signature algorithm for record signatures**: Ed25519 (matches NDN/NDF conventions).
- **Local store backend**: sled, sqlite, or fjall — pick whichever fits the cross-platform / wasm32 build constraints best. Wasm32 likely uses IndexedDB-backed.
- **Field-tag-mapping documentation format**: TOML or YAML; published per type for cross-stack consumers; lives in `docs/wire-formats/<type>.md` or similar. Document this once, maintain per-type-version.

## Common pitfalls to avoid

1. **Don't make the dashboard substrate-dependent.** ndn-rs operators without NDF substrate are first-class users. NDF support is additive (richer cross-forwarder replication when present); not required.

2. **Don't bake the §4.8 extension-renderer-registry's content.** Zero specific renderers in dashboard's committed code.

3. **Don't bake NDF Block envelopes into v1.** Pure ndn-rs deployments don't have NDF Blocks. The chain primitive at the dashboard layer is "signed Data packet with prev_entry_hash in Content + seq=N in Name." NDF deployments wrap these in Block envelopes; the dashboard doesn't need to know.

4. **Don't bake JSON or filesystem paths into wire formats.** Anything signed is a Data packet. JSON or TOML are fine for editorial source files (configs that ship with the binary, glossary.toml, build-time content); not for runtime trust-implicated state.

5. **Don't write a SemanticManifest per data block instance.** SemanticManifests are per-type. v1 hardcodes per-type rendering; v2 fetches one manifest per type.

6. **Don't sign mgmt verbs that should remain unsigned.** Per §11.5, the bootstrap is structural ("first identity creation IS the bootstrap"). Bootstrap commands accepted by an empty-PIB forwarder are unsigned by design; once an identity exists, all subsequent commands require signing.

7. **Don't add NDF-specific imports.** No `ndf-*` crates in the dashboard's Cargo.toml. The dashboard is stack-neutral.

8. **Don't try to construct an NDF-substrate-bearing test fixture.** v1 tests against pure ndn-rs primitives. NDF integration is downstream.

## When you're done

Update `docs/notes/dashboard-security-design-2026-05-13.md` with an "Implementation status" subsection at the top noting:
- Phase A landed (date, commit)
- Phase B landed (date, commit)
- Phase C landed (date, commit)
- Anything that surfaced as a deferred follow-up (with link to a new doc)
- Anything that surfaced as a §11 design question we hadn't anticipated (with proposed answer or "needs design pass")

Leave the design doc itself unchanged below that header — it's the historical design record. The status header tracks reality.

If during Phase C you find that the §4.8 registry shape is wrong, surface it; that's a design-doc revision rather than a silent implementation change.

## What's next after v1 ships

Reference, not requirement:

- The `ndn-cert-challenge-attestation-NEXT.md` follow-up opens
- v1.5 picks up `NofMCombinator` + `WebAuthnChallengeHandler`
- v2 manifest-driven rendering as NDF (and other authorities) publish SemanticManifests for canonical types
- v2 cross-forwarder policy replication when NDF substrate is present (depends on NDF's F5 chain wrapper supporting MgmtAccessPolicy chains)
- The NDF side's renderer plugin (consumes the §4.8 trait) is built independently

None of these gate v1's release. v1 ships as a stock ndn-rs operator tool the moment Phase C is green.
