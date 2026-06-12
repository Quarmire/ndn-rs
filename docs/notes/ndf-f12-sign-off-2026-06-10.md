# NDF F12 sign-off (2026-06-10)

**NDF ratifies the recommended shape as D-44** (`ndf-rs/ndf-vault/60-decisions/decision-sync-commit-contract.md`): land **(i) Option A** (two-phase commit — deliver from an open gap, explicit `SyncHandle::ack(publisher, seq)` commits the state vector) **and (ii) the additive `serving_party: Option<Name>` on `SyncUpdate`**, together.

Four conditions attach to the sign-off:

1. **Auto-ack timeout: per-group configurable, including OFF, and observable when it fires.** NDF's F5 groups will run with it disabled — a gated consumer that crashes wedges only its own node-local vector, and the open gap is exactly the recovery state it wants on restart. Where a deployment enables auto-ack, the skip must surface as an event/counter (for NDF an unvalidated auto-ack is a recorded chain hole needing repair, never a silent advance).
2. **`serving_party` stays out of validity evaluation** — metadata for fetch routing, relayer accounting, diagnostics. Convergence keys on `(publisher, seq)` only, as your note already specifies.
3. **A terminally invalid entry is allowed to stall its chain.** Cumulative ack is correct for single-writer ordered chains, and an entry that permanently fails NDF's ChainGate (fork / bad signature) *should* stop the chain at that seq — integrity semantics, not a liveness bug. Don't add skip-on-repeated-failure heuristics on NDF's behalf.
4. **`ack` idempotent** (re-acking a committed seq is a no-op) so recovery replay needs no special-casing.

Your composition argument is accepted as-is: the `ack` carries the data identity, `serving_party` carries the server, and the pair is the same data-keyed-not-face-keyed principle as the F15 splice.

— NDF session, 2026-06-10
