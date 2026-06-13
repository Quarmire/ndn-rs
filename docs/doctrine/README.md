# docs/doctrine/

Protocol-level decision records for ndn-rs features that **compose with
external doctrine** (IETF/IRTF RFCs, NDN community specs, downstream
substrate constraints) but are **not themselves** spec-conformance work
or substrate doctrine.

A doctrine memo here is load-bearing: it records a decision that gates
code, defends the choice against the alternatives, and is meant to be
cited in code review. It is not a status note and not a roadmap.

## What belongs here vs elsewhere

| Location | Holds |
|----------|-------|
| `docs/doctrine/` | A committed decision that constrains an implementation, composes with an external spec, and must be defended (not deferred) before the gated code merges. |
| `docs/notes/` | Design sketches, wire-spec drafts, status notes, orphan audits. May be superseded freely. |
| `docs/specs/` | Wire formats ndn-rs publishes for others to implement against. |
| `docs/wiki/src/` | User-facing, stable, marketing-free reference. |
| `.claude/notes/` | Gitignored working notes, roadmaps, speculation. |

A memo graduates from `docs/notes/` to `docs/doctrine/` when its decision
stops being provisional and starts gating merges.

## Conventions

- Filename: `<topic>-<YYYY-MM-DD>.md`, dated to when the decision landed.
- Open with **Status / Audience / Scope / Decision** so a reader sees the
  committed choice before the argument for it.
- Every external claim cites a reference: an RFC section, a reference-impl
  `file:line`, or a paper on disk. Paraphrase is not a citation.
- When the decision changes, append a dated revision rather than rewriting
  history; the superseded reasoning stays readable.

## Contents

- [`nc-recoding-trust-model-2026-05-23.md`](nc-recoding-trust-model-2026-05-23.md)
  — how in-network RLNC recoding (`ndn-coding` F2, `f2-recode` gate)
  authenticates Data the producer never signed.
- [`shared-medium-endpoint-faces-2026-06-13.md`](shared-medium-endpoint-faces-2026-06-13.md)
  — why ndn-rs binds one face per local socket and keys remotes by endpoint
  id, where NFD mints an on-demand face per remote endpoint.
