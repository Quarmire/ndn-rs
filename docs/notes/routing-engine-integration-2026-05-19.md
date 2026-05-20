# Routing protocol ↔ engine integration in ndn-rs

Captured 2026-05-19 during G.05 Stage 6 design-check. Surfaces what
the engine actually offers to embedded routing protocols, corrects
a confidently-wrong audit finding, and pins the integration approach
for ndn-dv (Stage 6) and any future routing protocols.

## Background

NFD's model is "routing protocol as separate process" — NLSR is its
own binary, connects to NFD over IPC, uses the NDN application API
to exchange Hello/LSA/Sync packets, and calls `/localhost/nfd/rib/*`
mgmt verbs to install routes. NFD has zero NLSR-specific code.

ndnd's model is "routing protocol as embedded library" — the `dv`
package is linked into the `ndnd` binary by default and uses the
same `engine.Express(interest, callback)` API any application would
use. Can also be split into a separate process talking over IPC.

ndn-rs's current state (before this note): NLSR is embedded as a
crate, but it bypasses ndn-rs's application API and runs its own
private-face I/O loop with comments explaining the bypass:

```rust
// NLSR-private face for outgoing Hello Interests and their Data
// responses. ... This face must NOT be registered with the engine:
// if the engine's `run_face_reader` reads from the same socket it
// will steal the Hello Data responses before the Hello protocol can
// see them, causing every Hello to time out.
//                                  — crates/spec/ndn-routing/src/protocols/nlsr/protocol.rs:79-100
```

This is a workaround, not a design.

## What ndn-rs's engine actually offers

`ndn-app` (`crates/engine/ndn-app/`) provides Consumer and Producer
types that match the ndnd-style API:

- **Consumer::fetch(name) → Future<Data>** at `consumer.rs:55-60`.
  Expresses an Interest, awaits the matching Data via the engine's
  PIT. Analogous to ndnd's `engine.Express(interest, callback)`.

- **Producer::serve(handler)** at `producer.rs:69-89`. Registers a
  prefix and runs an async loop that calls `handler(Interest,
  Responder)` for each incoming Interest. Callback-only (no
  non-blocking stream).

- **InProcFace + InProcHandle** at `crates/spec/ndn-faces/src/local/mod.rs:34`.
  An in-process channel pair. `Consumer::from_handle(handle)` and
  `Producer::from_handle(handle)` wrap one as a client. The engine
  is built with `EngineBuilder::face(in_proc_face)` to install the
  other half into the FaceTable. Routing happens through the
  engine's FIB + strategy pipeline.

This is **sufficient for ndn-dv**:

| ndn-dv operation | Mechanism |
|---|---|
| Send active Sync Interest | `Consumer::fetch` to `/localhop/<network>/32=DV/32=ADS/32=ACT`; `MulticastStrategy` at that prefix fans it out across configured neighbour faces |
| Receive Sync Interest | `Producer::serve` on `/localhop/<network>/32=DV/32=ADS/{ACT,PSV}`; the engine's FIB routes incoming Sync Interests to ndn-dv's InProcFace |
| Send passive Sync Interest | Same Consumer, same FIB; the passive prefix's FIB entry is set dynamically to the incoming face of the most recent neighbour Sync Interest (FIB API write) |
| Fetch Advertisement Data | `Consumer::fetch` to `/localhop/<peer>/32=DV/32=ADV/t=<boot>/v=<seq>`; Stage 4c already installs the per-router FIB entry pointing at the right neighbour |
| Serve Advertisement Data | `Producer::serve` on `/localhop/<self>/32=DV/32=ADV/...` |
| Prefix Sync send/recv/fetch/produce | Same pattern, full-vector state (Stage 4a's `encode_full_state_vector`) |

### Per-face control: a real gap, but not blocking for ndn-dv

ndn-app routes everything through the engine's FIB. There's no
`send_on_face(face_id, interest)` API. NLSR works around this by
owning a private socket (`hello_face`) that's not in the engine
FaceTable.

ndn-dv doesn't need per-face control because all its Interests
target prefixes that the engine FIB + strategy can route correctly:

- Active Sync uses MulticastStrategy for fan-out → no per-face send
- Passive Sync uses a dynamic FIB binding (one face per neighbour)
  → no per-face send
- Advertisement fetches use per-router FIB entries from Stage 4c
  → no per-face send

NLSR-style per-neighbour Hello *does* need per-face control. Filing
as a future ndn-app extension; not blocking for ndn-dv Stage 6.

## What the X1 audit got wrong

The Stage 6 design check claimed:

> Strategy table is build-time only. `EngineBuilder::strategy()` and
> `strategy_table.insert()` only work before `engine.build()`
> returns. Runtime install isn't supported.

This is **false**. Verified by reading the code:

- `StrategyTable::insert(&prefix, strategy)` and
  `StrategyTable::remove(&prefix)` are public runtime methods
  (`crates/spec/ndn-store/src/strategy_table.rs:24, 28`).
- `ndn_mgmt::strategy_set` calls `engine.strategy_table().insert()`
  at `crates/spec/ndn-mgmt/src/lib.rs:2030` to wire the
  `/localhost/nfd/strategy-choice/set` verb.
- `strategy_unset` and `strategy_list_dataset` are also wired
  (`ndn-mgmt/src/lib.rs:1975-1976, 2047, 2069`).
- IPC client methods `strategy_set`, `strategy_unset`, `strategy_list`
  exist in `ndn-ipc/src/mgmt_client.rs:204, 215`.

Strategy management has full NFD-mgmt parity at runtime. The audit
agent confidently reported the opposite.

### Lesson

Subagent claims about "X is not in the codebase" need verification.
For audit work, treat "absent" claims as hypotheses to falsify,
not facts. (Already in the audit honesty pass program — restated
here because it bit us live.)

### The actual gap (smaller, deferred)

`create_strategy_by_name` (`ndn-mgmt/src/lib.rs:1986`) is a
hardcoded match arm — only `best-route` and `multicast` are
creatable via mgmt. Plugin strategies (e.g. WASM, custom Rust
crates loaded as cdylibs) require a registration mechanism. That's
a v0.2 capability tracked in [[routing-as-wasm-NEXT]]; not a v0.1
spec divergence.

## Updated Stage 6 plan

| Pre-Stage-6 | Subject | Status |
|---|---|---|
| ~~X2 runtime strategy mgmt~~ | — | Withdrawn; already works |
| **X3 routing protocol mgmt surface** | NLSR + DV mgmt verb parity | Pending |

| Stage 6 sub-stages | Subject |
|---|---|
| 6a | `DvProtocol` skeleton + `RoutingProtocol` impl using `ndn-app` |
| 6b | Adv Sync via `Consumer`/`Producer` + MulticastStrategy at active prefix |
| 6c | Advertisement Data producer + fetch loop |
| 6d | Prefix Sync send/recv via canonical SVS (full state vector) |
| 6e | FIB-update task (already drafted in Stage 4c) |
| 6f | Dead-neighbour ticker |
| 6g | Rust-level integration test (two engines, in-memory faces) |

Stage 7 = Docker interop witness against ndnd's `dv/` (depends on
Stage 5 LightVerSec signing).

## Open follow-ups (filed for later, not blocking Stage 6)

1. **`ndn-app` per-face Interest control.** NLSR's hello protocol
   needs it. Suggested API: `Consumer::fetch_on(face_id, name)` or
   `Interest::pin_face(face_id)`. Not blocking ndn-dv.

2. **Plugin strategy registration.** `create_strategy_by_name`
   hardcodes built-ins. Need a registry the operator can extend at
   runtime (and via mgmt for WASM strategies). See
   [[routing-as-wasm-NEXT]].

3. **NLSR migration to `ndn-app`.** Once per-face control lands,
   NLSR's private-face loop can move to the Consumer/Producer API
   for consistency. Independent of Stage 6.
