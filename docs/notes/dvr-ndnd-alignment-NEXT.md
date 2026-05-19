# ndn-dv implementation plan (v0.2)

Tracking note opened **2026-05-19** as part of the pre-v0.1.0 audit
honesty pass ([[project-audit-honesty-pass]]). Captures the
implementation plan for bringing `crates/spec/ndn-routing/src/protocols/dvr.rs`
into compliance with the published ndn-dv specification.

This is a tracking note, not a design. **Do not implement from this
alone — write the design doc first.** The plan here exists to make
the scope visible during v0.1.0 disposition decisions, and to give
the future design doc a starting outline.

## Authoritative references

- **Spec:** `~/Documents/Dev/ndnd/dv/SPEC.md` — also at
  `https://github.com/named-data/ndnd/blob/main/dv/SPEC.md`.
  Read this end-to-end before the design doc.
- **Paper:** Patil, Theeranantachai, B. Zhang, L. Zhang,
  *Poster: Distance Vector Routing for Named Data Networking*,
  CoNEXT '24, ACM. DOI `10.1145/3680121.3699885`.
  Local copy at `~/Downloads/ndn-drv.pdf`.
- **Reference implementation:** `~/Documents/Dev/ndnd/dv/` —
  Go implementation by the spec authors. Use as ground truth
  for behavioural questions the spec does not cover.

## v0.1.0 disposition

The current `dvr.rs` does not implement the spec (see
audit finding G.05 for the gap enumeration). For v0.1.0 we
have two acceptable options; pick one before tag:

1. **Feature-flag.** Move `DvrProtocol` behind an
   `experimental-pvr` Cargo feature, off by default.
   Rename the type to `PrefixVectorProtocol` so the name no
   longer claims DV. Default builds ship without it.
2. **Remove.** Delete `dvr.rs` and references from the
   default build. Users who needed it run on a pre-v0.1.0
   tag until the spec-aligned implementation lands.

Either way, v0.1.0 ships **no** type called `DvrProtocol`
that claims to implement ndn-dv. Recommendation: option 1
(feature-flag + rename) — preserves the prefix-vector code
for ndn-rs-only experimentation without claiming DV.

## v0.2 implementation plan

Spec-aligned `DvrProtocol` lands in v0.2. The work breaks
down into five tracks; they can be staged.

### Track 1 — Wire format

Implement the TLV codec for ndn-dv's `Advertisement`,
`AdvEntry`, `Destination`, `NextHop`, `Cost`, `OtherCost`,
`PrefixOpList`, `PrefixOpReset`, `PrefixOpAdd`,
`PrefixOpRemove`, and the auxiliary `Status` / `Neighbor` /
`Interface` types (SPEC.md §3, decimal codes 201/202/204/206/208/210/301/302/304/306/...).

Lives under `crates/spec/ndn-routing/src/protocols/dv/tlv.rs`.
Mirror the structure of `~/Documents/Dev/ndnd/dv/tlv/definitions.go`.

Witness: a unit test that encodes a fixture Advertisement,
hashes the bytes, and compares against a fixture produced by
ndnd's `dv/tlv/zz_generated.go` over the same logical
structure.

### Track 2 — Advertisement Sync (SVS-ALO)

ndn-dv uses a per-router SVS-ALO group as its
Advertisement Sync transport. ndn-rs already has SVS in
`crates/spec/ndn-sync/`. The work is:

1. Build a thin adapter around the existing SVS impl that
   matches ndn-dv's "local variant of SVS v3" semantics
   (SPEC.md §4 *Advertisement Broadcast*): state vector
   contains only the router's own sequence; HopLimit=2;
   `/localhop` scope.
2. Active vs passive Sync Interest distinction. Active goes
   to explicitly-registered neighbors via FIB entry on
   `/localhop/<network>/32=DV/32=ADS/32=ACT`; passive goes
   on the incoming face of a neighbor's Sync Interest via
   FIB entry on `/localhop/<network>/32=DV/32=ADS/32=PSV`.
3. The fetch leg: when a neighbor's sequence advances,
   fetch their Advertisement Data from
   `/localhop/<router>/32=DV/32=ADV/t=<boot>/v=<seq>`.

Cross-check against `~/Documents/Dev/ndnd/dv/dv/advert_sync.go`
for behavioural detail.

### Track 3 — RIB / update processing

Implement the destination-vector update algorithm from
SPEC.md §4 *Update Processing*:

```
for n in neighbors:
  for entry in n.advertisement:
    cost = entry.cost + 1
    if entry.nexthop is self:
      cost = (entry.other + 1) if entry.other < INFINITY else INFINITY
    if cost >= INFINITY: continue
    rib[entry.destination][n.interface] = cost
```

`INFINITY = 16`. This replaces the current prefix-vector
`cost+1` logic. RIB key changes from `Name` (prefix) to
`(destination_router_name, interface)`.

Tie-breaking: lexicographically lowest next-hop name when
multiple next hops share a cost (SPEC.md §4 Notes).

Cross-check: `~/Documents/Dev/ndnd/dv/dv/table_algo.go`.

### Track 4 — Prefix Sync (separate global SVS group)

Spec separates prefix reachability from router reachability.
A second SVS group `/<network>/32=DV/32=PFS/32=svs` carries
`PrefixOpList` messages (Reset / Add / Remove), processed
in strict sequence order.

Implementation:

1. Each router publishes a `PrefixOpReset` on startup to
   clear stale entries at all peers.
2. RIB-to-FIB resolution becomes: for each prefix in the
   global prefix table, look up the destination router in
   the local RIB, install FIB entry for the lowest-cost
   interface to that router.
3. Multi-exit-router prefixes: resolve by lowest cost to
   the exit router (SPEC.md §4 *FIB Computation*).

Cross-check: `~/Documents/Dev/ndnd/dv/table/prefix_table.go`,
`~/Documents/Dev/ndnd/dv/dv/prefix.go` (if it exists).

### Track 5 — Security / trust schema

All Advertisement and PrefixOp Data must be signed under a
LightVerSec schema with a network trust anchor (SPEC.md §4
*Security*). The schema config lives at
`~/Documents/Dev/ndnd/dv/config/schema.trust` in the
reference; port it to ndn-rs's `ndn-security` schema
loader.

Open question for the design doc: does ndn-rs's LVS
implementation cover the pattern set ndn-dv needs? If gaps
are found, file them as `ndn-security` follow-ups before
this track lands.

## Witnesses

When the v0.2 implementation lands:

1. **Wire-format witness:** encode/decode round-trip plus
   byte-equality against ndnd-generated fixtures.
2. **Interop witness:** containerised ndn-rs DV router and
   ndnd DV router exchange Advertisements over a shared
   `/localhop` Ethernet bridge; both converge to the same
   FIB. This is the gating witness for closing G.05.
3. **Update existing G.05 drift witness**
   (`testbed/tests/audit/g05_dvr_wire_drift.sh`): currently
   asserts the spec's codes are NOT present in our code.
   When alignment lands, flip the assertions — spec codes
   MUST be present.

## Risks and unknowns

- **Trust-schema cost.** Track 5 may surface gaps in
  `ndn-security`'s LightVerSec implementation. Investigate
  before committing to a date.
- **SVS-ALO local-variant semantics.** SPEC.md describes
  ndn-dv's SVS use as "a local variant of SVS v3" — the
  divergence from canonical SVS (state vector contains only
  self) is unusual and may need a dedicated code path in
  `ndn-sync`, not a thin wrapper.
- **`ndn-sync` PSync gap.** G.03 documents PSync IBF
  incompatibility. ndn-dv does not depend on PSync, so this
  is not a blocker for G.05, but verify before assuming the
  SVS path is independent.

## When to revisit

The plan should be revised if:

- ndn-dv `SPEC.md` changes (watch the upstream commit
  history).
- A subsequent paper supersedes the CoNEXT '24 poster with
  a different design — the poster is preliminary.
- ndnd's `dv/` implementation diverges from `SPEC.md` —
  decide whether to follow code or spec.
