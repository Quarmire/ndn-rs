# PIT substrate-extension doctrine

**Status:** active doctrine, landed 2026-05-11.
**Audience:** ndn-rs contributors, persistent-attach substrate
implementers, future spec-compliance auditors.

This note records the design choices that govern signed-Interest
handling and persistent-attach semantics in the ndn-rs PIT, and the
constraints they impose on callers. It is the written form of an
agreement with the downstream substrate maintainers.

## What ndn-rs has chosen

### 1. Universal strip-at-insert

The PIT and Content Store key Interests at their **logical name** —
the wire name with a trailing
`ParametersSha256DigestComponent` (TLV type `0x02`, "PSDC") or
`ImplicitSha256DigestComponent` (TLV type `0x01`) removed.
Stripping is symmetric on both insert and match, and applies
universally, not just to marker-bearing Interests.

**PSDC is not a multiplexing key in ndn-rs.** Two signed Interests
at the same logical name with different PSDCs aggregate into one
PIT entry rather than occupying separate slots.

**Implication for callers.** Any future signed-Interest RPC pattern
where the only difference between two concurrent calls is the
`ApplicationParameters` payload (and hence the PSDC) must
disambiguate via an explicit name component — a request-id,
session-id, or sequence number — rather than relying on PSDC
distinctness.

All current callers already comply:

- `MgmtClient` (`crates/spec/ndn-ipc/src/mgmt_client.rs`) — no
  `ApplicationParameters`, so PSDC is absent on the wire; nothing
  to multiplex on.
- NDNCERT enrollment (`crates/research/dioxus-demo/src/enroll.rs`)
  — request-id components in the Name disambiguate concurrent
  challenges from different clients before any PSDC-bearing tail.

### 2. The persistent-attach marker is the *only* gate on persistent state

The marker is the existing `SubscriptionRequest` sub-TLV inside
`ApplicationParameters`. It does **not** gate strip-at-insert; it
gates only:

1. installation of `PersistentState` on the in-record, and
2. routing the Interest through the `PitKeyDiscriminator::PersistentAttach`
   variant of the PIT key tuple.

Marker-bearing and non-marker Interests at the same logical name
occupy distinct PIT entries (different keys). No semantic
collision between the two regimes.

### 3. Per-`InRecord` credit

`PersistentState` lives on each `InRecord`, not on the entry as a
whole.  Two subscribers attaching to the same prefix with different
`max_data_count` values aggregate into one entry but each tracks
its own credit pool, deadline, and lifecycle.

**Trust-model consequence.** Revocation, expiry, and ACL evaluation
are per-subscriber, not per-entry. One subscriber's credit
exhaustion does not silently terminate another's. Application-side
mediator policy code must scope these decisions per `InRecord`, not
per `PitEntry`.

A back-compat `PitEntry::persistent` field is retained and mirrored
on every decrement so existing callers that read entry-level credit
continue to see it. Per-`InRecord` is authoritative.

### 4. Replay guard is the integrity floor

`ndn_security::ReplayGuard` is a per-signer-key LRU of recently
seen `SignatureInfo` records. It rejects replays — duplicate
`SignatureNonce`, `SignatureTime`, or `SignatureSeqNum` under the
same key — before the PIT insert path runs.

**The replay guard is not optional.** Once PSDC is no longer a
multiplexing key, two replayed signed Interests with identical
`SignatureInfo` would silently coalesce into one PIT entry. The
guard prevents that. Treat it as a structural prerequisite of the
universal-strip choice, not as a best-practice add-on.

**Wired by default in production builders, native and wasm.** Both
`EngineBuilder::build()` (native) and `WasmEngineBuilder::build()`
(wasm) construct a `ReplayGuard` from `{Wasm,}EngineConfig.replay_guard`
and install it on `PitCheckStage`.  The default
([`ReplayGuardConfig::default()`]) is `enabled: true,
per_key_capacity: 64, monotonic: false` — the safe baseline for
general-purpose forwarders.

Wasm engines forward signed Interests just like native: NDNCERT
enrollment runs in the browser via `dioxus-demo`, dashboard
management commands run signed.  The integrity floor argument is
identical on both targets, so the wiring is too.  `PitCheckStage`'s
`replay_guard` field is ungated; the replay check in
`PitCheckStage::process` runs on both targets.

Rationale for `monotonic: false` as default: persistent-attach
subscribers, NDNCERT clients, and ndn-mgmt callers can legitimately
re-attach after clock skew, device sleep, or process restart.
Enforcing
monotonic timestamps at the engine level would reject those
re-attaches as replays.  Engines that know their callers emit
strictly monotonic signed Interests (a hardened CA setup, for
instance) can opt in via `ReplayGuardConfig::monotonic()`.

Escape hatches:

- `EngineBuilder::with_replay_guard(Some(arc))` — share a
  pre-built guard across multiple engines.
- `EngineBuilder::with_replay_guard(None)` /
  `EngineBuilder::replay_guard_disabled()` — turn the guard off.
  **Test-only.**  Production code should never reach for this; any
  call site that disables the guard should fail code review.

The doctrine witness is `default_build_has_replay_guard_active` in
`crates/spec/ndn-engine/src/builder.rs` — a default-config build
must observe `engine.replay_guard().is_some()`.

## What ndn-rs has explicitly *not* done

### Secondary-index PIT (the "posture 2" alternative)

The secondary-index design — primary store keyed at the wire name
(PSDC included), secondary by logical-name hash for Data matching
— would buy back NFD-style wire-name multiplexing for callers
that want it. It is **not** built. The cost (extra DashMap write
on insert, candidate-list scan on Data match) is acceptable in
isolation; the reason for not building it is that no current ndn-rs
caller consumes the property it would deliver.

If NFD-producer interop becomes a real requirement with a concrete
workload, the secondary index is the right local fix and remains
available. It is local to `ndn-store::pit` and does not touch
persistent-attach semantics.

### Sync-driven subscription as a replacement

`subscribe_sync` (engine-local subscription registry over PSync or
StateVectorSync) is the right shape for low-rate, fan-out-heavy,
late-join-tolerant streams. It is a roadmap item, **not** a
replacement for persistent-attach. The two coexist; workload
choice picks one.

## Reverify recipes

- **`testbed/tests/audit/`** — RUST-UNIT witnesses live in
  `crates/spec/ndn-engine/src/stages/pit.rs::persistent_tests` and
  `crates/spec/ndn-security/src/replay_guard.rs::tests`. Run with
  `cargo test -p ndn-engine persistent_` and
  `cargo test -p ndn-security replay_guard`.
- **Doctrine: persistent and classical are isolated** —
  `persistent_and_classical_same_name_isolated` in
  `crates/spec/ndn-engine/src/stages/pit.rs`.
- **Doctrine: per-`InRecord` credit** —
  `persistent_reissue_aggregates_without_revalidation` asserts each
  subscriber retains its own credit pool after aggregation.

## Cross-references

- `ARCHITECTURE.md` — short doctrine summary at the PIT section.
- `crates/spec/ndn-store/src/pit.rs` — `PersistentState`,
  `InRecord`, `PitKeyDiscriminator` definitions.
- `crates/spec/ndn-engine/src/stages/pit.rs` — `PitCheckStage`,
  `PitMatchStage` implementations with strip-at-insert, marker
  dispatch, and per-`InRecord` credit.
- `crates/spec/ndn-security/src/replay_guard.rs` — replay guard
  module.
- `docs/notes/persistent-interest-interop-flag-2026-05-09.md` —
  prior thinking on persistent-attach interop posture.
