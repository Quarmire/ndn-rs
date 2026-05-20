# ndn-dv implementation plan

Tracking note for the spec-compliant ndn-dv implementation (G.05
closure). Opened 2026-05-19 as part of [[project-audit-honesty-pass]];
updated as stages land.

## Authoritative references

- **Spec:** `~/Documents/Dev/ndnd/dv/SPEC.md`, also at
  <https://github.com/named-data/ndnd/blob/main/dv/SPEC.md>. Read
  end-to-end before any non-trivial work.
- **Paper:** Patil, Theeranantachai, B. Zhang, L. Zhang, *Poster:
  Distance Vector Routing for Named Data Networking*, CoNEXT '24,
  DOI `10.1145/3680121.3699885`. Local copy at `~/Downloads/ndn-drv.pdf`.
- **Reference implementation:** `~/Documents/Dev/ndnd/dv/` (Go).
  Use for behavioural questions the spec does not cover.

## Status (2026-05-19)

| Stage | Subject | Status |
|---|---|---|
| 0 | Rename + feature-gate prior `DvrProtocol` | landed (commits 4a4bc54 + 09a6459) |
| 0.5 | Delete prefix-vector code outright | landed (bbbbf97) |
| 1 | TLV codec — `dv/tlv.rs` | landed (ae84968) |
| 2a | `SvsLocal` in `ndn-sync` | landed (9b818ca) |
| 2b | `DvSync` — Sync Interest + face/active | landed (b65f04d) |
| 3 | `DvRib` — destination-vector RIB | landed (7f5742c) |
| 4a | `SvsLocal::encode_full_state_vector` | landed (67822e5) |
| 4b | `PrefixTable` | landed (5cd3b38) |
| 4c | `compute_fib_updates` FIB-join | landed (5a54a16) |
| X3 | Routing protocol mgmt surface (NLSR + DV) | next |
| 6 | Engine wiring via `ndn-app` | after X3 |
| 5 | LightVerSec signing | after 6 |
| 7 | Docker interop witness vs ndnd `dv/` | gating witness for G.05 |

102 dv-related tests pass across the four landed modules (codec, sync,
rib, prefix+fib).

## Engine integration choice (Stage 6 design, captured 2026-05-19)

ndn-dv uses ndn-rs's `ndn-app` Consumer/Producer API rather than
NLSR's private-face loop. Decision details and the X1 audit findings
that supported it are in [[routing-engine-integration-2026-05-19]].

Summary:

| Operation | Mechanism |
|---|---|
| Send active Sync Interest | `Consumer::fetch` on `/localhop/<network>/32=DV/32=ADS/32=ACT`; `MulticastStrategy` at that prefix fans across configured neighbour faces |
| Receive Sync Interest | `Producer::serve` registered on the active/passive Sync prefixes |
| Passive Sync routing | Dynamic FIB entry per neighbour, set at receipt of their Sync Interest |
| Fetch Advertisement Data | `Consumer::fetch` to `/localhop/<peer>/32=DV/32=ADV/t=<boot>/v=<seq>`; per-router FIB entry from Stage 4c routes it to the correct neighbour face |
| Serve Advertisement Data | `Producer::serve` on `/localhop/<self>/32=DV/32=ADV/...` |
| Prefix Sync (full vector) | Same Consumer/Producer pattern with `SvsLocal::encode_full_state_vector` (Stage 4a) |

`MulticastStrategy` is installed at the active-sync prefix at engine
build time (the strategy table is fully runtime-mutable, but the
multicast strategy itself is the right default and shouldn't change).

## Stage 6 sub-stages

| Sub-stage | Subject |
|---|---|
| 6a | `DvProtocol` skeleton + `RoutingProtocol` impl, using `ndn-app`'s `InProcFace` for the producer/consumer endpoints |
| 6b | Adv-sync-tx + Adv-sync-rx via Consumer/Producer + active-prefix MulticastStrategy |
| 6c | Adv-fetch (Consumer) + Adv-producer (Producer) — the Advertisement Data round-trip |
| 6d | Prefix Sync send/recv via canonical SVS (full state vector) |
| 6e | FIB-updater task (calls `compute_fib_updates` from Stage 4c on RIB/prefix-table change) |
| 6f | Dead-neighbour ticker + face-binding TTL |
| 6g | Rust-level integration test: two `DvProtocol` instances on linked `InProcFace`s converge on RIB + FIB |

Stage 5 (LightVerSec signing of the inner Data) lands after Stage 6 —
Stage 6 ships unsigned-DigestSha256 placeholder; Stage 7 Docker
interop requires Stage 5.

## v0.1.0 disposition: already resolved

The previous version of this note proposed feature-flagging or
removing the prefix-vector code. Stage 0.5 (commit bbbbf97) chose
deletion. v0.1.0 ships **no** `DvrProtocol` until Stage 6 lands the
spec-compliant implementation. Until then ndn-rs has no DV
implementation; NLSR and StaticProtocol cover the gap.

## Open follow-ups (filed, not blocking)

- **Per-face Interest control in `ndn-app`.** NLSR's hello protocol
  needs it; ndn-dv doesn't. Tracked in [[routing-engine-integration-2026-05-19]].
- **Plugin strategy registration.** `create_strategy_by_name` is
  hardcoded today; needs a registry for WASM/operator strategies.
  Tracked in [[routing-as-wasm-NEXT]].
- **NLSR migration to `ndn-app`.** Independent of ndn-dv; can move
  after per-face control lands.

## Spec details to nail at implementation time

### Update Processing pseudocode (SPEC §4)

```
for each AdvEntry in peer's advertisement:
    cost = entry.cost + LOCAL_COST          # LOCAL_COST = 1
    if entry.next_hop == self:              # poison reverse
        cost = (entry.other_cost + LOCAL_COST)
               if entry.other_cost < INFINITY else INFINITY
    if cost >= INFINITY: skip               # INFINITY = 16
    rib[entry.destination][peer] = cost
```

Landed in `dv/rib.rs::DvRib::apply_advertisement` (Stage 3).

### Sync Interest construction

- Outer Interest: name = active/passive sync prefix; HopLimit = 2;
  AppParam = inner Data packet bytes (Stage 5 LVS-signed, Stage 6
  DigestSha256 placeholder).
- Inner Data: name = `/localhop/<self>/32=DV/32=ADV/32=SYNC`,
  content = SVS v3 state vector (self-only for Adv Sync; full
  vector for Prefix Sync).

Landed in `dv/sync.rs::DvSync::build_sync_interest` (Stage 2b).

### FIB computation

Two outputs per known router (other than self):

1. Per-router subscription prefix `<network>/32=DV/32=PFS/<router>`
   at cost = RIB cost to reach that router. Enables PrefixOpList
   Data fetches to be FIB-routable.
2. Every prefix that router announced in the global prefix table,
   at composed cost = `announce_cost + rib_cost`.

Landed in `dv/fib.rs::compute_fib_updates` (Stage 4c). Stage 6e
calls this on every RIB/prefix-table change.

### Risks and unknowns (still open)

- **SVS-ALO local-variant catch-up.** Stage 2 handles the steady-state
  "neighbour seq advanced by 1" case via the fetch trigger; the
  "missed many syncs" catch-up (snapshot fetch) isn't yet modelled.
  ndnd's `Snap()` pattern is what we'd extend to.

- **LightVerSec schema fit.** SPEC.md §4 *Security* references
  `dv/config/schema.trust`. Whether ndn-rs's existing LVS impl in
  `ndn-security/src/lvs.rs` covers the schema patterns ndn-dv uses
  needs verification before Stage 5 commits.

- **Dead-neighbour interval.** SPEC.md doesn't fix this; ndnd's
  config uses 60s. Will mirror.

## When to revisit

Revise if:

- SPEC.md changes (watch upstream commits).
- A paper supersedes the CoNEXT '24 poster.
- ndnd's `dv/` diverges from SPEC.md in a way that forces a
  follow-the-code vs follow-the-spec choice.
