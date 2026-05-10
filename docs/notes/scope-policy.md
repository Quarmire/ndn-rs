# Scope policy — what each crate commits to

`ndn-rs` is one workspace but four kinds of work. The boundary
matters: a spec-conformance bug in `ndn-tlv` and a UX tweak in
`crates/tooling/ndn-dashboard` should not face the same review bar. This
document defines the four categories, what each commits to, and
the rule that decides which bucket a new crate or change lands in.

The companion analysis at
[`docs/notes/personal-vs-spec-split-2026-05-10.md`](./personal-vs-spec-split-2026-05-10.md)
walks the rationale and the path from this soft signal to a
hard directory / workspace split.

Each crate's `Cargo.toml` carries a `[package.metadata.scope]`
field — one of the values below. Cargo ignores it; reviewers and
contributors don't.

## The four scopes

### `spec` — implements an NDN community specification

**Examples:** `ndn-tlv`, `ndn-packet`, `ndn-engine`, `ndn-cert`,
`ndn-did`, `ndn-routing`, `ndn-safebag`, `binaries/spec/ndn-fwd`.

**What it commits to:**
- Wire-level conformance with the cited spec (NDN Packet Format
  v0.3, NFD architecture, NDNCERT 0.3, did:ndn, NLSR, SVS,
  Certificate Format v2, etc.).
- Witness-first claims: every "we conform to X" claim has an
  audit witness (`testbed/tests/audit/*.sh`) that exits 1 today
  and 0 after the conformance fix lands. Per
  `feedback_witness_first_compliance`.
- Cross-references against on-disk reference impls
  (`~/Documents/Dev/{ndn-cxx,NFD,ndnd,ndn-svs}`) for any finding.
  Per `feedback_cross_reference_standard`.
- Reverify recipes for every reported finding. Per
  `feedback_reverify_recipes`.

**What changes are accepted:**
- Spec-conformance fixes (with witness).
- New features with a spec basis: published RFC, accepted ndn-cxx
  PR, accepted NFD-RFC-equivalent, registry entry on
  `redmine.named-data.net`, public spec doc.
- API ergonomics that don't change wire behavior.

**What changes are rejected:**
- Novel wire formats or extensions to wire formats without an
  upstream-spec citation. (File the upstream proposal first.)
- Breakage of public API surface that would force ndn-cxx /
  ndnd interop consumers to fork.

**Release cadence:** slow + careful. Breaking changes require
upstream spec citation in the changelog.

### `extension` — pragmatic engineering, no NDN spec

**Examples:** `ndn-acme`, `ndn-runtime`, `ndn-pib-idb`,
`ndn-face-{webtransport-wasm,webrtc,shared-worker}`,
`ndn-rtc-signaling-relay`, `ndn-config`, `binaries/extension/ndn-fwd-tokens`,
`crates/tooling/ndn-dashboard`, `bindings/ndn-{python,boltffi}`.

**What it commits to:**
- Reasonable API stability *between releases*; not stability
  across major bumps.
- No surprise breakage of the `spec` crates it depends on.
- Documented threat model where security-sensitive (e.g.
  `ndn-pib-idb`'s "passphrase in IDB next to the bag" stance).

**What changes are accepted:**
- New features that don't have an NDN spec but the project needs:
  TLS provisioning, browser-tier transports, operator UX, FFI.
- Refactors that improve composability with the `spec` crates.
- Compatibility shims when underlying platforms shift (e.g.
  WebTransport API changes in browsers).

**What changes are rejected:**
- Code that bleeds extension-specific assumptions into a
  `spec` crate.
- Wire behavior that conflicts with what the `spec` crates
  produce.

**Release cadence:** medium. Faster than `spec`; major bumps
allowed when the platform demands.

### `draft` — author-led, no stability promise

**Examples:** `crates/draft/ndn-research`, `crates/draft/ndn-compute`.
A crate is in `draft` when it's exploratory and the author hasn't
yet decided what shape it should take. `examples/*` aren't formal
crates in the workspace classification but follow the same spirit.

**What it commits to:**
- Compiling. (Yes, that's the bar.)
- Honest README about what the crate currently does and doesn't.

**What changes are accepted:**
- Whatever the author decides.

**What changes are rejected:**
- Attempts to depend on `draft` crates from `spec` / `extension`
  / `tooling`. Draft crates are leaves in the dependency graph,
  never nodes.

**Release cadence:** ad-hoc. Consumers track HEAD; pinning to
versions is at consumer's risk.

### `tooling` — operator-facing CLIs and shared tool libs

**Examples:** `binaries/tooling/ndn-tools`, `binaries/tooling/ndn-bench`,
`binaries/tooling/did-ndn-driver`, `binaries/tooling/enroll-ndncert`,
`crates/tooling/ndn-tools-core`.

**What it commits to:**
- CLI surface stability between releases (operators write
  scripts).
- Sensible exit codes + help text.
- Cross-platform reasonableness (Linux + macOS at minimum).

**What changes are accepted:**
- New subcommands that match the existing tool's spirit.
- Output-format changes guarded by a `--format` flag (don't
  break stdout-parsing scripts unannounced).

**Release cadence:** medium. Tools evolve faster than spec but
slower than research-grade scratch.

## Decision rule

When adding a new crate or a substantial change to an existing
one, ask: **does an authoritative NDN spec describe what I'm
implementing?**

- **Yes** → `spec`. Cite the spec in the crate's `lib.rs` doc
  comment.
- **No, but the project needs it for serious deployment** →
  `extension`. Document the threat model and the API stability
  promise.
- **No, and it's exploratory** → `draft`. Ship as-is.
- **It's an operator-facing CLI** → `tooling`. Don't break stdout.

When the answer is "I don't know yet," default to `draft` and
revisit.

## Dependency direction

```text
   draft → tooling → extension → spec
```

A `draft` crate may depend on anything. A `tooling` crate may
depend on `extension` + `spec`. An `extension` crate may depend
on `spec`. A `spec` crate may depend only on other `spec` crates.

Today this rule is honored by convention; a future commit will
add a workspace-level lint that fails CI on a violation.

## How to change a classification

Filed as a small standalone PR titled `chore(scope): reclassify
<crate> from <old> to <new>`. The PR body cites why the
classification changed (e.g. "the W3C-DID spec adopted our
extension shape; promoting from extension to spec"). No code
changes in that PR — pure metadata + this doc.

## Forward path

This is **soft signal only**. If after a month it doesn't suffice,
the next escalations (in order) are:

1. Move directories to `crates/{spec,extension,draft,tooling}/...`.
2. Split `default-members` so `cargo build` defaults to spec set.
3. Carve `extension` + `draft` + `tooling` into a sibling
   workspace / repo, depending on published `spec` crates.

Each step is reversible to the previous one; none invalidates
the soft signal this doc establishes.
