# DVR ↔ ndnd `dv/` alignment — v0.2 options

Tracking note opened **2026-05-19** as part of the pre-v0.1.0 audit
honesty pass ([[project-audit-honesty-pass]]). Captures the alignment
options for `crates/spec/ndn-routing/src/protocols/dvr.rs` so the
choice is visible and revisitable before v0.2 work begins.

This is a tracking note, not a design. **Do not implement from this
alone — the chosen option needs a real design before code lands.**

## Background

ndn-rs's `DvrProtocol` was originally intended to be derived from
ndnd's `dv/` package (`~/Documents/Dev/ndnd/dv/`). The implementation
drifted from that intent without the drift being documented. The
G.05 audit finding (2026-05-19 honest closure) now records the drift
explicitly; this note tracks the v0.2 alignment work.

### Divergence summary

| Dimension      | ndn-rs (`dvr.rs`)                 | ndnd (`dv/`)                                     |
|----------------|-----------------------------------|--------------------------------------------------|
| Architecture   | 30 s Interest broadcast to `/ndn/local/dvr/adv` | SVS-driven advertisement sync; signed Data fetched on notification |
| Adv root TLV   | `T_DVR_UPDATE 0xD0` (AppParams)   | `Advertisement 0xC9` (Data content)              |
| Entry list     | inline                            | `Entries 0xCA`                                   |
| Identity       | `T_NODE_NAME 0xD1`                | `Destination 0xCC`                               |
| Next-hop       | (absent — prefix-vector)          | `NextHop 0xCE`                                   |
| Cost           | `T_DVR_COST 0xD4` (u32)           | `Cost 0xD0` + `OtherCost 0xD2`                   |
| Prefix ops     | (none — flat table)               | `PrefixOpList 0x12D` (Add/Remove/Reset packets)  |
| Sec model      | Unsigned Interest                 | Signed Advertisement Data via trust schema       |
| Algorithm      | Prefix-vector Bellman-Ford        | Destination-vector with SPT computation          |

Reference files (read these before any design work):

- ndnd: `~/Documents/Dev/ndnd/dv/tlv/definitions.go`,
  `~/Documents/Dev/ndnd/dv/dv/{router.go, advert_sync.go,
  advert_data.go, table_algo.go}`, `~/Documents/Dev/ndnd/dv/table/{rib.go,
  prefix_table.go}`.
- ndn-rs: `crates/spec/ndn-routing/src/protocols/dvr.rs`.

## Options

### A — Replace with ndnd-aligned implementation

Rewrite `dvr.rs` against ndnd's wire format and SVS-driven architecture.
ndn-rs's `crates/spec/ndn-sync/` already implements SVS, so the substrate
exists. The protocol type would adopt ndnd's TLV codes (0xC9 / 0xCA /
0xCC / 0xCE / 0xD0 / 0xD2 / 0x12D) and the SvsALO-based propagation
shape.

- **Pros:** Interop with ndnd's `dv/` router. One DV protocol in the
  NDN ecosystem to interop against. Honest naming (`DvrProtocol`
  actually does what ndnd's `dv/` does).
- **Cons:** Largest code change. ndnd's protocol carries a signed-Data
  trust-schema dependency that our current ad-hoc prefix-vector skips.
  Loses our split-horizon prefix-vector code path (small loss — it has
  no production deployments).
- **Effort estimate:** 1–2 weeks for an attentive Rust engineer with
  Go reading skill, plus interop witness against a containerised
  ndnd `dv/` instance.

### B — Rename + dual-stack

Rename the current implementation to `PrefixVectorProtocol` (honest
about what it is — prefix-vector, not full DV) and add a separate
`DvrProtocol` that implements ndnd's wire format. Both ship; users
choose at config time.

- **Pros:** Preserves the simpler prefix-vector path for ndn-rs-only
  deployments. Gives users a clean choice. Audit text becomes
  uncontroversial: the proprietary protocol is honestly named, and
  the interop protocol is honestly named.
- **Cons:** Two routing protocols to maintain. Risk of "use the wrong
  one in production" footgun. Docs need to be very clear about which
  is interop-compatible.
- **Effort estimate:** Option A's work, plus the rename + config
  surface for the prefix-vector path. Adds ~2 days of polish.

### C — Rename only; document drift; defer interop

Rename to `PrefixVectorProtocol` now (or leave the name and add a doc
banner). Do not add a real `DvrProtocol`. Mark ndnd interop as
"deferred indefinitely; use NLSR (G.04) for cross-implementation
routing."

- **Pros:** Smallest code change. Honest naming. Doesn't promise
  interop we don't deliver.
- **Cons:** Closes the door on DV interop in the ndn-rs roadmap.
  Users who want DV interop with ndnd are routed to NLSR, which is
  a different protocol with different operational characteristics.
- **Effort estimate:** Half a day (rename, doc update, config alias
  for backward compat).

## Recommendation

For v0.1.0: **none of the above** — the audit honesty pass (G.05
closure on 2026-05-19) documents the drift; that's enough to ship.

For v0.2: lean toward **Option A** unless a deeper review of ndnd's
trust-schema requirement turns up a real blocker. The ndnd `dv/`
design is the closest thing the NDN community has to a working DV
reference. Adopting it removes ambiguity about what "DVR" means in
the ndn-rs codebase.

If Option A's trust-schema dependency turns out to be heavier than
expected, fall back to Option B so the prefix-vector path remains
available without claiming the "DV" label.

## When to revisit

Triggers that should reopen this note:

1. A user reports they wanted ndn-rs DVR to interop with ndnd `dv/`
   and were surprised it doesn't.
2. NLSR (G.04) shows operational issues in production that DV would
   handle better.
3. ndnd `dv/` changes its wire format — affects which option remains
   the right call.
4. A non-ndnd third party publishes an NDN DV spec, which would shift
   the "what does DV mean in NDN?" question to that spec instead of
   ndnd.

The G.05 witness (`testbed/tests/audit/g05_dvr_wire_drift.sh`) flips
to FAIL if any partial alignment lands without updating the audit
text — that's the regression catch that keeps this note honest.
