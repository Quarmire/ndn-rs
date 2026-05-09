# Persistent Interest — Interop Review Flag

**Date:** 2026-05-09  
**Feature:** Persistent Interest / `SubscriptionRequest` sub-TLV  
**Status:** Unit-tested; no interop witness yet.

## What was built

A `SubscriptionRequest` sub-TLV (type `0x230`, experimental range) inside `ApplicationParameters` keeps a PIT entry alive across multiple Data deliveries. The forwarder decrements a credit counter (`max_data_count`) on each matching Data and reaps the entry at a hard deadline (`max_lifetime_secs`, capped at 3600 s). Invalid or unsigned requests degrade silently to classical Interest semantics.

Relevant code:
- `ndn-packet/src/subscription.rs` — TLV codec
- `ndn-store/src/pit.rs` — `PersistentState` on `PitEntry`
- `ndn-engine/src/stages/pit.rs` — `check_persistent`, `PitMatchStage` decrement logic

## Test coverage

9 unit tests in `ndn-engine/src/stages/pit.rs::persistent_tests` (native only):

- Happy path: 3-credit entry survives two Data, reaped on third
- Invalid sig → classical degradation
- `max_data_count=0` / `max_lifetime_secs=0` / over-cap / `version≠1` → `InvalidPersistentRequest`
- Same-name re-issue aggregates without re-validation
- No validator → classical degradation
- `drain_expired` reaps at `reap_at`

## What is missing for interop

No `testbed/tests/audit/` witness script exists. When an external implementation of this sub-TLV is available (or if ndn-cxx adds support), a witness should be added:

```
testbed/tests/audit/persistent_interest.sh
```

Expected checks:
1. ndn-rs forwarder receives a valid persistent Interest from an ndn-cxx consumer → forwards upstream, PIT entry survives multiple Data responses.
2. ndn-rs forwarder receives a persistent Interest without a signature → degrades to classical (only one Data satisfies the PIT entry).
3. Wire capture confirms `0x230` sub-TLV is present and correctly encoded in the forwarded Interest.

## Notes

- TLV type `0x230` is in the experimental/vendor range. If this feature is proposed for the NDN spec, the type code may change.
- The `MAX_PERSISTENT_LIFETIME_SECS = 3600` cap is an implementation policy, not a spec requirement — worth discussing with the NDN community.
