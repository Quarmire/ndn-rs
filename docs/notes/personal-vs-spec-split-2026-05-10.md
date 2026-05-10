# Personal-vs-spec split — does the workspace need one, and if so, what shape?

**Date:** 2026-05-10
**Status:** analysis + recommendation; not yet enacted.

## The question

`ndn-rs` started as a Rust port of the NDN protocol stack. Through
the spec-compliance audit (Apr–May 2026) it pulled hard toward
strict conformance with the published specs (Packet Format v0.3,
NFD architecture, NDNCERT 0.3, did:ndn, NLSR, SVS, Certificate
Format v2). Alongside that, the codebase has accumulated work
that is *not* in any NDN community spec but is real engineering
the project needs:

- browser-tier transports (WebTransport, WebRTC, SharedWorker)
- IndexedDB-backed PIB
- a Dioxus demo, a dashboard
- an ACME-driven cert provisioner for WT listeners
- an NDNCERT `IssuancePolicy` hook driven by NDF (a downstream
  consumer)
- a docker-compose self-hosting story
- a TokenChallenge-driven onboarding-link UX with QR codes
- BLAKE3 SignatureType (registered on the TLV registry, but not
  in NDNCERT 0.3 itself)

The personal/research surface is now meaningfully large. The
question this note answers: **does the workspace need a
structural split between "spec-aligned core" and "personal /
research / extension" work, and if so, what shape?**

## Classification

Every crate, classified.

### Spec-aligned (NDN community has authoritative specs)

| Crate | Spec basis |
|---|---|
| `ndn-tlv` | NDN Packet Format §2 (TLV codec) |
| `ndn-packet` | NDN Packet Format v0.3 |
| `ndn-foundation-types` | Name / NameComponent algebra |
| `ndn-transport` | Face trait + FaceUri spec |
| `ndn-store` | PIT / CS / FIB / RIB (NFD architecture) |
| `ndn-engine` | Forwarding pipeline (NFD architecture) |
| `ndn-strategy` | Forwarding strategies (NFD strategies) |
| `ndn-discovery-core`, `ndn-discovery` | Link-layer discovery |
| `ndn-security` | KeyChain + Validator + TrustSchema + Cert Format v2 |
| `ndn-safebag` | SafeBag spec (ndn-cxx safe-bag.rst) |
| `ndn-cert` | NDNCERT 0.3 |
| `ndn-routing` | NLSR + autoconfig |
| `ndn-sync` | SVS, ndn-sync |
| `ndn-did` | W3C DID Core + did:ndn method |
| `ndn-identity` | Bridges KeyChain + DID + NDNCERT (no separate spec, but no novel surface either — it composes spec primitives) |
| `ndn-app` | Consumer / Producer (ndn-cxx app API) |
| `ndn-ipc` | Unix-socket app face (ndn-cxx pattern) |
| `ndn-faces` | UDP / TCP / Unix / Ether / SHM / etc. faces |
| `ndn-face-webtransport` | issue #14 / ndnd's WT shape |
| `binaries/ndn-fwd` | NFD-comparable forwarder |
| `binaries/ndn-tools` | ndn-tools-comparable utilities |
| `binaries/ndn-bench` | Benchmarks (no spec, but spec-shape behavior) |
| `binaries/did-ndn-driver` | DIF Universal Resolver target |
| `binaries/enroll-ndncert` | NDNCERT client CLI |

### Extension (no NDN spec; pragmatic engineering)

| Crate | Why extension |
|---|---|
| `ndn-acme` | TLS provisioning for WT listener; ACME (RFC 8555) is IETF, not NDN |
| `ndn-runtime` | Cross-platform async runtime abstraction (Rust idiom, no NDN spec) |
| `ndn-pib-idb` | Browser PIB persistence; no NDN spec for browser-side PIBs |
| `ndn-face-webtransport-wasm` | Browser-side WT client (phase 3) |
| `ndn-face-webrtc` | WebRTC datachannel face (phase 5) |
| `ndn-face-shared-worker` | Per-origin SharedWorker face (phase 6) |
| `ndn-config` | TOML config for ndn-fwd; NFD-shaped but Rust-idiom |
| `ndn-rtc-signaling-relay` | HTTP rendezvous for browser↔browser WebRTC |
| `binaries/ndn-fwd-tokens` | Onboarding-link operator CLI |
| `tools/ndn-dashboard` | Operator UI; pre-audit; due for refactor |
| `bindings/ndn-python`, `bindings/ndn-boltffi` | FFI to other languages |

### Research / experimental (author-led, no claim of stability)

| Crate | Why research |
|---|---|
| `crates/research/dioxus-demo` | In-browser ndn-rs demo |
| `crates/research/ndn-research` | Sandbox |
| `crates/research/ndn-compute` | In-network compute experiment |
| `crates/sim/ndn-sim` | Network simulation framework |
| `crates/sim/ndn-wasm`, `ndn-strategy-wasm` | Wasm simulation |
| `crates/support/ndn-tools-core` | Shared tooling libs |
| `crates/platform/ndn-embedded` | Bare-metal port |
| `crates/platform/ndn-mobile` | Android / iOS bindings |
| `examples/*` | Documentation-grade examples |

### Hybrid / boundary cases

A few items don't cleanly land in one bucket; flagged for explicit
classification when the policy is enacted:

- **BLAKE3 SignatureType (codes 6/7).** yoursunny registered both
  on the NDN TLV registry (issue #12 closed); the verifier corpus
  exercises Ed25519 only. Wire-level: spec. Issuance / KeyChain
  defaults: extension.
- **`ContextEnricher` + cross-layer-enricher example.** Rust-idiom
  surface added to the engine; not in NFD. Useful but personal.
- **`IssuancePolicy` hook in `ndn-cert`** (F7). Genuinely an NDNCERT
  0.3 generalization driven by NDF; the upstream NDN community may
  or may not adopt the surface. Keep as spec-extension until
  consensus emerges.
- **NDF-related compositions** (security-composition `compose_verify`
  shape in NDF, not in ndn-rs). These live downstream; ndn-rs only
  needs to keep its primitives composable. No ndn-rs crate is
  "NDF-tainted" today, and the seam should stay that way per the
  `feedback_dioxus_ndn_native` discipline.

## Why this matters now

Three signals make the split worth taking seriously:

1. **Memory `feedback_no_comparisons`** — "ndn-rs is not better than
   other NDN implementations; frame as clean best-practice Rust."
   The credible posture is "we implement the specs faithfully";
   that posture is harder to maintain when the surface area
   includes browser demos and dashboards in the same release set.

2. **Memory `feedback_witness_first_compliance`** — every claim
   needs an audit witness. Audit witnesses are spec-shaped (do we
   conform, yes/no, recipe). Personal/research work doesn't need
   that pressure; mixing the two means either over-pressure on
   research or under-pressure on spec work. A boundary lets each
   set its own bar.

3. **Memory `feedback_release_and_issue_workflow`** — releases need
   tests + CI + user approval; never auto-tag. v0.1.0 is unshipped;
   when it ships, what does it ship? Today: everything in
   `default-members`, which includes the demo and tooling. A
   credible v0.1.0 is the spec-aligned core; extensions ship as a
   sibling release stream.

## Three options

### A — Soft split (codify the current shape)

Keep one workspace, one repo, one release set. Add Cargo.toml
metadata classifying each crate. Document the soft boundary in a
new `docs/notes/scope-policy.md`. Don't move directories.

**Pro:** zero churn; the boundary is documented; easy to revert.
**Con:** doesn't actually change behavior. Spec crates can still
depend on extension crates (today they don't, but nothing prevents
it). v0.1.0 still ships everything together.

### B — Hard split inside one workspace

Reorganize the directory tree to make the boundary visible at a
glance: `crates/spec/...`, `crates/extension/...`,
`crates/research/...` (the existing `research/` tree partially does
this already). Add Cargo.toml metadata. Single workspace, single
CI, but the dependency direction is enforced (`extension` may
depend on `spec`; `spec` may not depend on `extension`).

**Pro:** clear signal to contributors; lint-checkable
"spec-doesn't-depend-on-extension" invariant; v0.1.0 ships only
spec crates by default.
**Con:** moderate churn (every Cargo.toml's `path` changes; every
`use ndn_x` is unaffected since paths in deps update only). A
one-day cost.

### C — Two workspaces / two repos

`ndn-rs` (spec-aligned core, the canonical Rust NDN stack;
publishes to crates.io as the citizen of the NDN ecosystem) +
`ndn-rs-extensions` (or a name reflecting the personal/research
direction; depends on the published spec crates).

**Pro:** strongest possible signal. Extensions can iterate without
spec-conformance pressure. Spec crates stay narrowly scoped and
reviewable. The published `ndn-rs` line gets a clean release story.
**Con:** heavy lift today. Cross-cutting changes (e.g. a new Face
trait method) require coordinated PRs across repos. Dev loop adds
a `cargo publish` step for every spec change downstream extensions
need. Premature before v0.1.0 is stable.

## Recommendation: B as a stepping stone toward C

**Now (this week):**

1. Add `[package.metadata.scope]` to every Cargo.toml: one of
   `"spec"`, `"extension"`, `"research"`, `"tooling"`. Pure
   informational; Cargo ignores it.
2. Write `docs/notes/scope-policy.md` defining the four categories,
   what each commits to, and what changes each accepts. Examples:
   - **spec** — accepts only spec-conformance fixes + new
     features that have a spec basis (RFC, ndn-cxx PR, accepted
     proposal). Witness-first per `feedback_witness_first_compliance`.
     Cross-referenced per `feedback_cross_reference_standard`.
     Breaking changes need an upstream-spec citation.
   - **extension** — accepts pragmatic additions that don't have
     a spec but the project needs (ACME, browser PIB, etc.).
     Compatibility bar: don't break the spec crates' public API
     contract. Releases can move faster than spec crates.
   - **research** — author-led; no API stability promise; can
     break freely. Ship-as-is; consumers track HEAD.
   - **tooling** — operator-facing CLIs and demos. Stable enough
     to use, but the contract is "convenient for operators",
     not "spec-implementing".
3. Update `default-members` in workspace `Cargo.toml` to surface
   the classification: maybe split into `default-members-spec`
   and `default-members-all`. Or just leave today's set and
   document.

**Next (when v0.1.0 of the spec set is ready):**

4. Reorganize directories into `crates/{spec,extension,research,tooling}/...`.
   The classification metadata becomes the directory name. Linting
   enforces the dependency-direction invariant. `cargo build
   --workspace` still works; the dev loop is unchanged.
5. v0.1.0 ships the spec crates only. v0.1.0-extensions ships the
   extension set, on its own cadence. Both from the same
   workspace.

**Eventually (after v0.1.0 is stable, if pressure warrants):**

6. Carve extensions into their own workspace / repo, depending on
   published `ndn-rs` crates. Dashboard, dioxus-demo, NDF hooks
   all live there. ndn-rs the repo becomes purely spec-aligned.

## Concrete first commit

Single small commit, fully reversible:

- `docs/notes/scope-policy.md` defining the four categories.
- `[package.metadata.scope]` field on every Cargo.toml.
- One paragraph in `ARCHITECTURE.md` pointing at the scope policy.

That's it. No dir moves, no Cargo features, no CI changes. A
contributor reading the metadata immediately knows which bar a
given crate is held to. A reviewer reading a PR can challenge
"this is a spec crate, where's the spec citation" or "this is a
research crate, ship it" with a one-line rule.

If after a month the soft signal turns out to be insufficient,
step 4 (the directory move) is the next escalation. If after that
the cross-pollination problem appears, step 6 splits the repos.
None of these steps invalidates earlier work; each is reversible
back to the prior step.

## What this enables

- **Honest v0.1.0.** Ships the spec set as the canonical Rust NDN
  stack. Extensions ship alongside but distinctly.
- **Cleaner contributor onboarding.** "I want to fix a spec bug"
  vs "I want to add a feature" route to different review bars.
- **Cleaner dependency hygiene.** Spec crates can't quietly drift
  into depending on browser-only or dashboard code.
- **Honest framing for downstream consumers.** A consumer building
  a Rust NDN application knows exactly which set of crates they're
  committing to.
- **Room for personal/research direction without constraint.** The
  Dioxus demo, the dashboard, the WebRTC face, the SharedWorker
  face — these are real engineering and worth shipping. They just
  shouldn't have to clear the spec-conformance bar.

## What this doesn't enable

- A `ndn-spec` Rust crate that's strict-spec-only with **zero**
  Rust idiom. The spec crates are still Rust-idiomatic; that's a
  Rust-port concern, not a spec-divergence. The boundary is
  "spec basis exists" vs "spec basis doesn't exist", not "spec
  text only".
- Removal of any current functionality. Everything that exists
  today still exists after the split; it just lives in a bucket
  with a clearer expectation.
- A versioned spec interface. Each spec crate still uses its own
  version; the split is organizational, not API-level.

## Open questions for review

1. **NDF-driven F7 IssuancePolicy.** Is that an extension or a
   spec primitive? My read: the *hook* is a spec extension (no
   NDNCERT spec text mandates it yet); the *NDF adapter* is
   downstream. The hook lives in `ndn-cert` (spec). If NDF later
   contributes the surface upstream to the NDNCERT spec, no move
   needed.

2. **`ndn-config`.** Operator-facing TOML schema for ndn-fwd. NFD
   uses `nfd.conf`; the schemas don't match. My read: extension
   (operator UX is project-specific; ours doesn't claim to mirror
   nfd.conf). Could go either way.

3. **`ndn-runtime`.** Pure Rust idiom, no spec basis. My read:
   extension. Borderline candidate for "infrastructure" — a fifth
   bucket — but four buckets is enough.

4. **Cross-cutting Phase-7 work** (WasmEngineBuilder + the wasm
   port of ndn-engine). The *modifications* to spec crates
   (ndn-engine) made wasm work possible; that's spec-aligned (the
   engine is spec). The *new* WasmEngineBuilder is a Rust-idiom
   constructor; arguably extension. My read: spec, because it's
   in the same crate as EngineBuilder and the dispatch logic is
   identical. Distinguishing "the spec engine you can run on
   wasm" from "an extension way of building it" feels like a
   distinction without a difference.

These are review-thread items for when the policy doc lands. None
of them should block the first commit.
