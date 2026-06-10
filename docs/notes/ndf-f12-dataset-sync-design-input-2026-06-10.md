# NDF F12 — dataset-sync design input (2026-06-10)

**Status: design input, not landed.** F12's ask is explicitly *"weigh in before
the design freezes"*, and both recommended changes alter `ndn-sync`'s public
surface and/or its state-advance semantics. Those should not be changed
unilaterally — NDF should sign off on the shape first. This note records the
current state (grounded in the code) and the recommended seams so that
conversation has a concrete starting point. Cross-ref: this is the same
data-keyed-not-face-keyed principle as F15 (subscription survival); see
`testbed/EXPECTED_FAILURES.md` F15 row and `docs/wiki/src/reference/spec-compliance.md`.

NDF's two requirements (from `ndf-rs` `ndn-rs-feature-requests.md` §F12):

1. **Reject-without-poison validation gate.** NDF replicates single-writer
   append-only chains with a validation gate (signature + `parent_ref`
   monotonicity) *before* store insertion (`ChainGate`). The sync layer must let
   a consumer reject a delivered item without poisoning convergence.
2. **Multi-relayer / serving-party decoupling.** Multiple relayers may serve the
   same time-varying scope, so sync identity must key on *data* (producer+seq),
   not on the serving face/party.

---

## Part (i): reject-without-poison validation gate — GAP

### Current state

`ndn-sync` advances the state vector *before* it delivers an update, so
"delivered" is conflated with "received/acked":

- SVS: `crates/ndn-sync/src/svs_sync.rs` — the sync task calls
  `node.merge(&remote_sv)` (advances the per-producer state vector) and *then*
  emits the `SyncUpdate` on the channel. By the time the consumer sees the
  update, the state vector already records the seq as received.
- PSync: `crates/ndn-sync/src/psync_sync.rs` — `node.insert(hash)` commits the
  name into the local set before the update is sent.
- Delivery API: `SyncHandle::recv() -> Option<SyncUpdate>`
  (`crates/ndn-sync/src/protocol.rs`). There is no point at which a consumer can
  run a predicate and refuse an item, and no `ack`.

Consequence for NDF: if a delivered item fails `ChainGate` (bad signature, fork,
non-monotonic `parent_ref`), the consumer drops it — but the state vector still
believes that seq was received, so the gap never reopens and the chain stalls.

### Recommended seam (two options)

**Option A — two-phase commit (recommended).** Separate *detect/deliver* from
*commit*: emit the `SyncUpdate` from a gap **without** calling `merge`/`insert`,
and add `SyncHandle::ack(publisher, seq)` that commits the state at that point.
A validated item is `ack`ed (state advances); a rejected item is simply not
`ack`ed (the gap stays open, so it can be re-fetched from another relayer). A
bounded timeout auto-acks unvalidated items so a crashed consumer can't wedge
convergence forever.

```rust
// protocol.rs
impl SyncHandle {
    pub async fn ack(&self, publisher: &str, seq: u64);   // commit up to seq
}
```

- Pros: clean separation; reject == "don't ack"; no rollback logic; the
  consumer's gate stays entirely consumer-side.
- Cons: changes the SVS commit timing (the surface NDF must sign off on); needs
  the auto-ack timeout to avoid stalls.

**Option B — inline validation callback.** A `SyncValidationGate` trait the
group is constructed with; the sync task calls it before `merge` and skips the
advance on `Err`. Simpler to wire but bakes the policy into the protocol object
and still needs care so a reject leaves the state vector unadvanced (i.e. it has
to gate *before* merge, which is the same reordering as Option A minus the
explicit ack).

Either way the core change is: **do not advance the state vector until the item
is accepted.** Recommend Option A — the explicit `ack` makes the contract
legible and composes with the multi-relayer change below.

---

## Part (ii): multi-relayer / serving-party decoupling — PARTIAL

### Current state

- SVS keys per **producer name only**: `SvsNode.vector: HashMap<Name, u64>`
  (`crates/ndn-sync/src/svs.rs`), and `SyncUpdate { publisher, name, .. }`
  derives `name` as `<group>/<publisher>` (`svs_sync.rs`). If producer A's seq 5
  arrives via relayer X and seq 6 via relayer Y, both map to the single entry
  `A`; the state vector records `A→6` with no notion of who served it. So SVS
  already keys on data (producer+seq) for *convergence* — but it has no way to
  express or use a *serving party*, so a consumer can't prefer/deduplicate by
  relayer or attribute trust to the server vs. the writer.
- PSync already keys on the full name hash
  (`crates/ndn-sync/src/psync_sync.rs`), so if relayer context is encoded in the
  name, distinct servers are distinct entries — it's the SVS string-keying that
  is the gap.

### Recommended seam

Additive: carry the serving identity alongside the (unchanged) producer identity
so convergence stays keyed on data while the consumer can see/route by server.

```rust
// protocol.rs
pub struct SyncUpdate {
    pub publisher: String,          // writer (producer+seq) — unchanged, the convergence key
    pub name: Name,
    pub low_seq: u64,
    pub high_seq: u64,
    pub mapping: Option<Bytes>,
    pub serving_party: Option<Name>, // NEW: who served this, from the transport layer
}
```

Thread the relayer identity from the connection/face layer (where the Sync
Interest/Data physically arrived) into the sync task, which stamps
`serving_party` before emitting. The state vector keeps keying on `publisher`
(data), so multiple relayers serving the same scope converge to one writer entry
— exactly "sync identity keyed on data, not the serving face" — while the
consumer gains the server identity for fetch routing and trust attribution.

- This is purely additive (existing consumers ignore the new field), but it is
  still a public-struct change NDF should confirm before the surface freezes.

---

## Recommendation

- Land **(i) Option A** and **(ii) the additive `serving_party` field** together
  once NDF confirms the shape — they compose (the `ack` carries `publisher`,
  the new field carries the server).
- Until then, neither is implemented, to avoid freezing a surface NDF asked to
  shape. NDF's chain replication already rides this layer (F5), so the contract
  should be agreed jointly.
