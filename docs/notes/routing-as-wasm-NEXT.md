# Routing protocols as WASM modules — v0.2 capability

Opened 2026-05-19 during G.05 Stage 6 design-check while the
thinking is fresh. **Not a v0.1 design.** This note captures the
shape of a future WASM routing module capability so we have it
written down before we forget; v0.1 routing protocols ship as
native Rust crates implementing the `RoutingProtocol` trait.

## Why consider WASM routing at all

Operators benefit from:

- **Hot-swap.** Switch routing algorithm without restarting the
  forwarder (today: rebuild the binary).
- **Sandbox.** Operator-supplied routing logic can't violate
  memory safety, exhaust resources beyond a quota, or call out
  of bounds.
- **Cross-architecture.** A signed WASM module works on every
  host architecture, including the wasm32 target ndn-rs already
  ships for.
- **Operator-extensible.** Custom routing algorithms (e.g. for
  research deployments, application-specific overlays) without
  forking ndn-rs.

ndn-rs already ships `ndn-strategy-wasm` for forwarding strategies.
This proposal extends the same approach to routing protocols.

## Why this is harder than strategy-as-WASM

Forwarding strategies are pure-function-per-Interest:

```text
strategy(pit_entry, fib_entry, face_stats) -> {forward_to: [faces]}
```

No long-running state, no I/O, no time. Maps cleanly to a WASM
call boundary.

Routing protocols are **long-lived stateful daemons with I/O**:

- Hold LSDB / RIB / prefix table
- Exchange Hello / Sync packets on a timer
- Fetch Data packets by name (Advertisement, LSA)
- Manage neighbour state machines with timeouts
- Sign and verify outbound/inbound Data with LightVerSec
- Hot-reload trust schemas

The host API surface to support all that is non-trivial.

## Two shapes

### D1 — Whole protocol as WASM (full embedded routing daemon)

The WASM module owns the protocol state and its main loop. The
host (ndn-rs engine) provides system calls:

```text
host imports (ndn-rs provides → WASM consumes):
  ndn_express_interest(name, app_params, lifetime, hop_limit) → fetch_id
  ndn_await_data(fetch_id) → data | error | timeout
  ndn_produce(name, content, freshness, signer_id) → ok
  ndn_register_producer(prefix) → handle
  ndn_interest_stream(handle) → interest | none
  ndn_rib_install(prefix, face_id, origin, cost, flags, expires)
  ndn_rib_remove(prefix, face_id, origin)
  ndn_fib_lookup(prefix) → next_hops
  ndn_face_list() → [face_id]
  ndn_face_uri(face_id) → uri_string
  ndn_now_micros() → u64
  ndn_random(buf, len)
  ndn_log(level, target, message)
  ndn_sign(key_id, data) → signature
  ndn_verify(cert, signed_region, signature) → bool

guest exports (WASM provides → ndn-rs calls):
  init(config_bytes)
  tick(now_micros)
  shutdown()
```

This is essentially **WASI for NDN**. Big design effort. Pros:
maximum flexibility, the WASM author writes a complete routing
daemon. Cons: large host API surface to define, version, and
maintain.

### D2 — Per-event WASM hooks; native frame for state and I/O

The native protocol keeps state and I/O. The WASM module is
called for **specific decision points**:

```text
guest exports for an ndn-dv-style protocol:
  compute_cost(adv_entry_cost, adv_entry_other_cost, link_cost,
               is_poison_reverse) → cost
  pick_next_hop(candidates: [(name, cost)]) → name
  filter_advertisement(adv_entry) → keep | drop
  decide_prefix_admit(announcement: PrefixOpAdd) → admit | reject
```

Smaller surface, but the WASM module can't replace the whole
protocol — only fine-grained decisions. Useful for policy hooks,
research experiments, security filtering. Not a full "routing as
WASM" model.

## Recommendation: pick a shape after v0.1

The right time to commit to D1 vs D2 vs hybrid is after:

1. Native ndn-dv ships and is interop-tested against ndnd (G.05 close).
2. The native `RoutingProtocol` trait has been used by two protocols
   (NLSR + ndn-dv) and we know what host capabilities a protocol
   actually needs.
3. WASM strategies in `ndn-strategy-wasm` have shipped to enough
   deployments that we know how operators use them — what they
   want to customize, what they don't, what footguns exist.

Trying to design the host API before any of these is done would
be premature optimization. Worst case, we build D1 with a host
API that doesn't match what real protocols need; either we
break compat later or carry dead host calls forever.

## What to do now

1. **Land native ndn-dv (Stage 6).** Implement using the native
   `RoutingProtocol` trait. This validates the trait surface
   against a second protocol and surfaces what a "routing daemon"
   actually needs from the engine.

2. **Extract `create_strategy_by_name` into a registry.** Currently
   hardcoded match arms (`ndn-mgmt/src/lib.rs:1986`). Refactor to
   `StrategyRegistry::register(name, factory)` so the WASM strategy
   crate can plug new strategies in dynamically. Small, narrow
   refactor with clear value: tracked as a v0.1 → v0.2 stepping
   stone. (Roughly the same shape we'd need for routing-as-WASM.)

3. **After v0.1 ships**, draft a `routing-as-wasm` design doc
   referencing both NLSR's and ndn-dv's actual host-call usage as
   the API surface to support.

4. **Watch what `ndn-strategy-wasm` users want.** That signal will
   pre-validate the WASM routing host API shape.

## Cross-references

- ndn-rs's existing WASM strategy support: `crates/extension/ndn-strategy-wasm/`
- Native routing trait: `crates/spec/ndn-engine/src/routing.rs:25`
- Stage 6 design with native routing: [[routing-engine-integration-2026-05-19]]
- ndn-dv alignment plan: `docs/notes/dvr-ndnd-alignment-NEXT.md`
