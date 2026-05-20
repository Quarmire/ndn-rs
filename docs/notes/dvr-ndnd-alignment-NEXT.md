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
| 6a | DvProtocol skeleton + RoutingProtocol impl | landed (25ee611) |
| 6b | Adv Sync I/O via DiscoveryProtocol | landed (81752a7) |
| 6c | Adv Data fetch + serve via ndn-app | landed (5226440) |
| 6d | Pfx Sync canonical SVS + dispatch | landed (301b451) |
| 6e | FIB-updater task | landed (1886ead) |
| 6f | Dead-neighbour ticker | landed (dc9470b) |
| 6g | Two-engine integration witness | landed 2026-05-19 (`crates/spec/ndn-routing/tests/dv_integration.rs`) |
| 6h | Bootstrap FIB for Adv Data fetch on first sync | landed 2026-05-19 — `on_inbound` installs `/localhop/<peer>/DV/ADV → incoming_face` via `DiscoveryContext::add_fib_entry` on every face_change; witness no longer needs a test-side `/localhop` shim |
| 5a | Pluggable signer via `DvTrust` (`InsecureTrust` default → `DigestSha256`, `StaticTrust`/`LvsTrust` for keyed signing) | landed 2026-05-19 |
| 5b | Verifier on receive path — `DvTrust::validate` runs inside `DvSync::process_sync_interest`, `fetch_and_apply_adv`, and `fetch_and_apply_pfx`; `StaticTrust` accepts `DigestSha256` (configurable) and key-based sigs whose `KeyLocator` resolves in a trusted-keys map | landed 2026-05-19 — witness `forged_signed_peer_is_rejected_by_static_trust` (negative case: forged peer cannot inject state) + `ed25519_signed_routers_converge` (positive case: pre-shared keys round-trip) |
| 5c | `LvsTrust` — wraps an `LvsModel`; `validate` runs `model.check(data_name, key_name)` then dispatches `ndn_security::verify_by_sig_type` | landed 2026-05-19 — unit witness `lvs_trust_rejects_when_schema_walk_finds_no_signing_path` |
| 5c+ | LVS-walk-driven signer selection (ndnd `client.SuggestSigner`) — `LvsTrust::suggest_signer` currently returns the configured default; full schema walk requires a runtime keychain | deferred to v0.2 |
| M | Mount DV in `ndn-fwd` (`[routing.dv]` config section + `DvProtocol::with_io` + InProcFace pair + dual `DiscoveryProtocol`/`RoutingProtocol` registration; `[[routing.dv.neighbor]]` block opens a UDP face per peer, seeds the NeighborTable, installs `/<network>/DV/PFS` FIB) | landed 2026-05-19 |
| 7a + 7b | Docker interop witness vs ndnd `dv/` — full two-way convergence with `ghcr.io/named-data/ndnd:latest`. Closed three wire gaps: (1) rdr_2024 segmentation — Adv/Pfx Data published at `/.../t=/v=/seg=0` with `FinalBlockId=seg=0`; (2) NDN-LP reliability (TxSequence/Ack, type 0x0348/0x0344) defaulted **OFF** for UDP faces — ndnd's link-service rejects these as unknown critical fields; (3) bare-content Adv/Pfx encoding — content is the inner field sequence (no outer 0xC9 / 0x12D wrapper) per ndnd's `client.Produce` semantics, despite SPEC.md §3 showing the wrapper. Witness `testbed/tests/audit/g05_dv_interop.sh` PASSES in ~6 s; transcript at `testbed/tests/audit/transcripts/g05_dv_interop_after.txt`. | **landed + PASSING 2026-05-20** |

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
