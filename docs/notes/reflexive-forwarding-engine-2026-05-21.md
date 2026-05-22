# Reflexive forwarding — hardened engine primitive (design)

Status: design draft, 2026-05-21. Spec-scope (touches `ndn-packet` and
`ndn-engine`); needs sign-off before code. Motivated by compute wire spec §8
(see [`compute-reflexive-pull-2026-05-21.md`](compute-reflexive-pull-2026-05-21.md)),
but specified as a **general** forwarding capability, not a compute-only hack.

## 1. What it is, and why it's general

Reflexive forwarding lets a producer send an Interest *back toward a consumer*
along a temporary reverse path the consumer's original Interest established —
without the consumer holding any routable prefix. It is the primitive under
RICE's I1→I2→D2→D1 handshake, and it is independently useful for any
request/callback pattern (NDNCERT challenge exchange, authenticated/parameterized
compute, key exchange). Reference: `draft-oran-icnrg-reflexive-forwarding`.

## 2. The all-hops property (deployment contract)

Interests route by FIB; Data routes by PIT breadcrumbs. The reverse Interest
(I2) is a *new Interest* under the reflexive name, so it is FIB-routed — and no
hop has a route for it unless that hop installed one when it saw the forward
Interest. **Therefore every on-path forwarder between consumer and producer must
implement reflexive forwarding.** A non-supporting hop yields `NoRoute` for I2;
there is no transparent tunnel-through. Consequences:

- First-hop / edge compute (consumer directly attached to the reflexive-aware
  node) is the sweet spot: the only on-path forwarder is ours.
- Homogeneous ndn-rs meshes work end to end.
- A reverse path crossing a forwarder that lacks the feature does not traverse —
  a documented interop limitation, not a bug. Endpoints fall back to L1 (no
  reflexive params) per compute wire spec §8.

## 3. Wire

A top-level Interest element `REFLEXIVE_NAME` carrying an unpredictable Name `R`,
on the forward Interest. **Landed** in `ndn-packet` (provisional codepoint
`0x0402`, even/non-critical so non-implementing forwarders ignore it): the
`Interest::reflexive_name()` accessor, `InterestBuilder::reflexive_name()`, and
`random_reflexive_name()` (`/rfx/<16 CSPRNG bytes>`), with round-trip witnesses.

## 4. The reverse-FIB primitive

On an Interest carrying `R`, a forwarder installs a **reflexive route**
`R → incoming FaceId`, distinct from the normal FIB, scoped to the matching PIT
entry's lifetime. I2 (named under `R`) longest-prefix-matches the reflexive
route and is forwarded to that single face — the exact inverse of I1's path, hop
by hop. Producer-side, a face/handler gains the ability to **originate** an
Interest under `R` and await its Data (via a PIT token or a dedicated in-proc
consumer wired to the engine).

## 5. Hardening — witnessed requirements

The abuse surface reduces to "temporary reverse state that points only backward
and expires with the PIT," hardened with the disciplines the engine already
uses. Each is a binary witness (`testbed/tests/audit/rf*.sh`), exit 1 before /
0 after.

- **W-RF-1 Backward-only (structural anti-amplification).** A reflexive route
  points *only* at the exact face the forward Interest arrived on; it can never
  be set to an operator- or attacker-chosen face. Witness: attempt to steer a
  reflexive route elsewhere → rejected. This kills reflection: I2 can only reach
  whoever actually sent I1.
- **W-RF-2 Unpredictable, single-use names.** `R` must be ≥64-bit and rejected
  if reused while live (reuse the per-key replay discipline). Witness: a guessable
  / replayed `R` is refused.
- **W-RF-3 PIT-bound lifetime.** The reflexive route is created with the PIT
  entry and removed on satisfy *or* expiry — no orphaned reverse state. Witness:
  drive an Interest to expiry, assert the reflexive route is gone.
- **W-RF-4 Per-face state cap + rate limit.** Reflexive routes per incoming face
  are bounded and rate-limited through the existing `rate_limit_hook`; floods
  are shed, not buffered unbounded. Witness: flood beyond the cap → excess
  refused, established routes intact.
- **W-RF-5 Scope confinement.** A reverse Interest is forwarded only along
  reflexive routes, never re-injected into normal FIB forwarding, and does not
  itself spawn further reflexive state. Witness: a reverse Interest with no
  matching reflexive route is dropped, not FIB-routed.
- **W-RF-6 Monotonic face identity.** The reverse target is a `FaceId` that is
  never recycled (existing engine invariant), so a closed-then-reopened face
  cannot inherit a stale reverse route. Witness: reuse-after-close → no misroute.
- **W-RF-7 No privilege escalation.** Reflexive routes grant reachability only
  to the originating consumer face; they never widen FIB visibility or bypass
  scope/trust checks that a normal Interest from that face would face.

## Management surface (landed 2026-05-22)

Reflexive forwarding is operable at runtime via an ndn-rs-extension mgmt module
`/localhost/nfd/reflexive` (signed-command gated, like other non-NFD modules):

- `enable` / `disable` — toggle installing new reverse routes. `disable` is a
  **graceful drain**: existing routes keep being served until they expire, so
  in-flight handshakes complete; only new invocations lose the reflexive
  callback (spec-conformant L1 degradation — apps treat reflexive pull as
  best-effort).
- `config` — set the per-face cap (`Capacity`, W-RF-4) and lifetime ceiling
  (`ExpirationPeriod` ms, W-RF-3); echoes current settings.
- `flush` — immediately drop all routes (the abrupt stop; breaks in-flight).
- `info` — settings + live route count + counters (installs/refused/expired/
  lookup-hits).

Backed by runtime-mutable `ReflexiveTable` knobs (atomics) + an `enabled` flag +
counters; `EngineConfig.reflexive` carries the boot-time defaults, seeded from a
`[reflexive]` block in the forwarder TOML (`enabled` / `max_per_face` /
`max_lifetime_ms`; the live module overrides at runtime). Witnesses:
`ndn_engine::reflexive::tests` (knobs) + `ndn_mgmt::modules::reflexive::tests`
(dispatch) + `ndn_config` `reflexive_config_parses_and_defaults` + `rf_mgmt.sh` +
`rf_config.sh`.

## 6. API sketch

- `ndn-packet`: `ReflexiveName` TLV with encode/decode.
- `ndn-engine`: reflexive-route table (mirrors FIB ergonomics, PIT-lifetime
  bound); `EngineConfig` knobs for per-face cap + rate; a `reflexive_origin`
  capability for faces/handlers to emit an Interest under `R` and await Data.
- `ndn-compute` (later): a `job`/`function` variant whose handler pulls the
  declared parameter set over the reflexive path, then computes (realizes §8).

## 7. Phasing

1. **Landed.** `ndn-packet` `REFLEXIVE_NAME` + round-trip witness.
2a. **Landed.** `ndn-engine::ReflexiveTable` (reverse routes, LPM, expiry,
    per-face cap) with unit witnesses for W-RF-1/3/4/6.
2b. **Landed.** Wiring: `ReflexiveTable` in `EngineInner` (+ `reflexive()`
    accessor) and `PacketDispatcher` (native + wasm); install-on-ingress after
    the PIT check; expiry-task sweep. Witness `reflexive_route_installed_on_ingress`.
    (`remove`-on-satisfy / `remove_face`-on-teardown deferred — expiry GC bounds
    the table; routes to dead faces are harmless since FaceIds never recycle.)
3. **Landed.** Reverse routing: an Interest matching a live reflexive route is
    forwarded only along it (never FIB; W-RF-5 holds because reflexive names
    never appear in FIB), reusing the `Action::Send` path. Guarded by
    `ReflexiveTable::is_empty()` so the common path skips the lookup. Producer
    origination needs no new API — a node issues the reverse Interest via an
    in-process consumer and this routing delivers it. Witness
    `reflexive_reverse_routing_forwards_to_install_face`.
4. **Landed.** Hardening witnesses: W-RF-2 (unpredictable names, ndn-packet),
    W-RF-5 (`reflexive_no_route_is_not_reverse_routed`), W-RF-7
    (`reflexive_route_does_not_widen_reachability`), plus three
    `testbed/tests/audit/rf_*.sh` RUST-UNIT wrappers. (W-RF-2 single-use is
    generation-side; the engine refuses cross-face collisions but allows
    same-face refresh for retransmits.)
5. **Landed.** End-to-end I1→I2→D2→D1 against the embedded engine plus the
    `ndn-compute` §8 layer (`ComputeService::function_reflexive`): the node
    reads `R`, Interests `R/params` over the reverse path, computes, answers.
    Witness `reflexive_function_end_to_end` + `testbed/tests/audit/rf_compute_end_to_end.sh`.
6. **Authorization leg landed.** `ComputeService::function_reflexive_authenticated`
    validates the consumer's signed params Data (D2) against a `Validator`
    before computing, and surfaces the signer's key name. Witnesses
    `reflexive_authenticated_{validates_and_computes,rejects_unsigned}`.
    The **confidentiality** leg also landed: `function_reflexive_sealed` +
    `sealed` module (X25519 ECDH + HKDF-SHA256 + AES-256-GCM sealed box via
    ring, `sealed-params` feature) encrypt the params over the reverse path,
    forward-secret per request. Witnesses `sealed::tests::*` +
    `reflexive_sealed_end_to_end`.

All of §1–§5 plus the authorization, confidentiality, and combined
(`function_reflexive_secure` — validated **and** sealed, MITM-resistant) legs are
committed and witnessed. **Multi-hop** is also witnessed: two ndn-rs forwarders
joined by a link, with the reverse Interest traversing the intermediate hop
(`reflexive_multi_hop_traverses_intermediate_forwarder` + `rf_multi_hop.sh`),
exercising the §2 all-hops property. Remaining: **cross-implementation** interop —
a reverse path crossing a *non-ndn-rs* reflexive-aware forwarder — which depends
on another NDN implementation shipping reflexive forwarding (none does yet), so
it is a testbed/ecosystem item, not library work.
