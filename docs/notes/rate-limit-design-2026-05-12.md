# Rate limiting in ndn-rs — design memo

**Status:** draft, 2026-05-12. No code yet.
**Audience:** ndn-rs contributors, future spec-compliance auditors.
**Scope:** records the granularity, mechanism, and configuration
decisions for admission-control rate limiting in the forwarding
pipeline, and the place tc/eBPF holds (it isn't the primary
mechanism).

Related design: `docs/notes/nc-design-2026-05-11.md` — the same
configuration-surface pattern (policy table, three input channels,
NFD-style management) is reused here.

## 1. Three distinct jobs

Rate limiting is often discussed as one feature; in practice it is
three, and they want different keys.

| Job | Natural unit | Where the policy lives |
|---|---|---|
| Bandwidth shaping — cap egress on a metered link | per-face (BPS) | with the face (capacity is physical) |
| DDoS / interest-flood mitigation | per-prefix, often `(face × prefix)` | with the namespace being attacked |
| Fairness / QoS — `/alice/video` beats `/alice/backups` | per-prefix priority | with the namespace policy |

A face-only design covers job 1 well, jobs 2–3 poorly. A
prefix-only design is the inverse. The chosen model carries
**both keys** as a sparse `(face × prefix)` table; an unmaterialised
cell is unlimited. A packet must hold tokens in every cell it
matches; the most restrictive bucket wins.

## 2. Why not tc/eBPF as the primary mechanism

tc and XDP/eBPF are mature, well-understood, and operationally
familiar. They are nevertheless the wrong primary mechanism for
ndn-rs:

1. **Face surface mismatch.** ndn-rs faces include SHM,
   AppFace/IPC, Unix sockets, WebRTC, WebTransport, BLE, serial,
   and in-browser wasm faces. tc only sees IP-on-Linux faces. A
   primary mechanism that covers a minority of the surface is not
   primary.
2. **Names are TLV payload.** tc matchers work on IP 5-tuples. To
   rate-limit by name prefix, an XDP program must parse NDN TLVs
   (with NDNLPv2 fragmentation reassembly and possibly TCP
   reassembly) in the kernel. Custom, fragile.
3. **Platform fragmentation.** ndn-rs runs on macOS, Linux, browser
   (wasm32), and embedded MCUs. tc/eBPF would mean "rate limiting
   on Linux, approximated on macOS, absent elsewhere" — a
   permanent design tax.
4. **Invisible to management.** A tc-set limit doesn't show under
   `/localhost/nfd/rate-limit/list`. Operators would see no limits
   while packets silently dropped. The dual-source-of-truth is a
   future-ops regret.
5. **NACK semantics are lost.** In-engine limiting can return
   `NACK(reason=Congestion)`; kernel drops are silent — the
   consumer sees timeout, not a signal it can back off on.
6. **The pipeline already has the right seam.** `PipelineStage`
   runs in userspace, sees name + face + direction, and is the
   registered place for admission control.

### Where tc/eBPF still has a place

A Linux-only **XDP fast path** is a legitimate performance
optimisation under flood attack against a UDP/TCP face: drop
obvious floods before the syscall cost. Constraints:

- It is a *cache* in front of the in-engine policy, not the
  policy itself.
- The in-engine `RateLimitStage` remains the source of truth —
  same policy table, enforced twice, so the kernel layer can be
  lossy without correctness consequences.
- It belongs in an opt-in crate (proposed:
  `crates/extension/ndn-ratelimit-xdp`), Linux-only, with the rest
  of the workspace unaware. Precedent: nl80211 in `ndn-research`.

This memo does not design the XDP crate — it leaves the seam open.

## 3. Granularity

Policy cells are keyed by an optional FaceId and an optional name
prefix:

```
(face: Option<FaceId>, prefix: Option<Name>) → BucketSpec
```

- `(Some(f), None)` — bandwidth shaping for face `f`.
- `(None, Some(p))` — fairness / flood mitigation for prefix `p`.
- `(Some(f), Some(p))` — isolation of a specific source attacking a
  specific namespace.
- `(None, None)` — global default (probably unused; mentioned for
  completeness).

Lookup on a packet collects every matching cell (face cell +
longest-prefix-match for the name); the packet passes only if it
holds tokens in *all* of them. A drained bucket triggers the
overflow action defined on that cell.

## 4. Directions

Both directions carry policy:

- **Inbound.** Limit Interests and Data arriving on a face / for a
  prefix. Primary use: flood mitigation, capacity protection of
  downstream resources.
- **Outbound.** Limit Interests and Data emitted on a face / under
  a prefix. Primary use: shaping egress on a metered link,
  cooperative load-shedding upstream.

Direction is an axis on the policy key; the bucket primitive is
identical.

## 5. Overflow action

Per-cell, configurable:

- **`nack`** — return `NACK(reason=Congestion)`. Default for
  inbound Interests. Honest signal; well-behaved consumers back
  off.
- **`drop`** — silent drop, increment a metric. Default for Data
  overflow (an outbound face shaping past capacity). Honest about
  the loss; the buffer alternative hides the problem and grows
  latency.
- **`queue`** — bounded FIFO. Discouraged. Available for cells
  where short bursts are expected and the operator accepts the
  latency cost. Bound is mandatory; queue overflow falls back to
  `drop`.

Every overflow event increments a per-cell counter exposed via
the management `list` verb and the dashboard.

## 6. Pipeline insertion

Two stages, both new:

```
Interest: FaceCheck → RateLimitIn(face-only) → TlvDecode → RateLimitIn(prefix) → CsLookup → PitCheck → Strategy → RateLimitOut → Dispatch
Data:     FaceCheck → RateLimitIn(face-only) → TlvDecode → PitMatch → RateLimitIn(prefix) → Validation → CsInsert → RateLimitOut → Dispatch
```

- The first `RateLimitIn` runs before TLV decode and only consults
  face cells. Cheap; protects the decoder under flood.
- The second `RateLimitIn` runs after decode and consults
  prefix-matching cells.
- `RateLimitOut` consults both face and prefix cells in the
  outbound direction before handing to a face.

Strategy is downstream of inbound rate-limiting by design — a
strategy never sees an Interest that should have been
admission-controlled away.

## 7. Configuration surfaces

Identical pattern to the FEC policy table:

### Static (TOML, `ndn-config`)

```toml
[[rate-limit.policy]]
# Cell key — either or both, omitted = wildcard
face   = "udp4://203.0.113.10:6363"   # or face-id, or omitted
prefix = "/alice/video"                # or omitted
direction = "inbound"                  # inbound | outbound

# Limits (at least one)
interest_pps     = 100
interest_burst   = 200
data_bps         = "10MB/s"
data_burst_bytes = "1MB"

overflow = "nack"   # nack | drop | queue
queue_max = 32      # required iff overflow = "queue"
```

### Dynamic (NFD-style management)

New module at `/localhost/nfd/rate-limit/`:

| Verb    | Semantics                                         |
|---------|---------------------------------------------------|
| `set`   | Install or replace a cell.                        |
| `unset` | Remove a cell.                                    |
| `list`  | Status dataset: cells + current token level + overflow counter. |

Parallel to FIB and strategy-choice modules in `ndn-mgmt`. Wires
into the dashboard's Config view.

### Programmatic

```rust
engine.rate_limit().set(
    Cell { face: Some(face_id), prefix: None, direction: Inbound },
    BucketSpec::pps(100, /* burst */ 200),
    Overflow::Nack,
)?;
```

Priority order: explicit > management > TOML > none.

## 8. Crate placement

New crate `crates/extension/ndn-ratelimit`:

```
ndn-ratelimit/
  src/
    policy.rs       RateLimitPolicy, RateLimitPolicyTable, Cell, BucketSpec
    bucket.rs       Token bucket (likely wrapping the `governor` crate)
    stage.rs        RateLimitStage (inbound + outbound variants) : PipelineStage
    mgmt.rs         /localhost/nfd/rate-limit/{set,unset,list}
    config.rs       TOML [[rate-limit.policy]] shape
```

Dependencies: `ndn-engine`, `ndn-packet`, `ndn-transport`,
`ndn-mgmt`, `ndn-config`, `ndn-foundation-types`. Likely `governor`
for the bucket primitive (well-maintained, lock-free, async-aware).

`extension` scope rather than `draft` because the feature has
operational value the moment it ships — there is no spec exposure
and no protocol decision pending.

## 9. Open questions

1. **`governor` vs hand-rolled bucket.** `governor` is mature but
   adds a dep. Hand-rolling a token bucket is ~40 lines. Pick
   `governor` unless its dep tree is heavier than expected.
2. **Memory bound on the cell table.** With sparse `(face, prefix)`
   cells, an attacker who can register prefixes could grow the
   table. Mitigation: bound entry count; reject `set` past the
   bound with `NACK(reason=Overflow)`.
3. **Interaction with strategy timers.** Some strategies (ASF)
   schedule retransmissions; outbound rate limiting must not
   interact badly with retransmit budgets. Recommend: rate-limit
   counts retransmits, strategy receives back-pressure signal when
   its outbound budget is drained.
4. **Queue overflow vs cell overflow.** When `overflow = queue` and
   the queue itself fills, the fallback is `drop`; metric naming
   should distinguish these cases.

## 10. Out of scope

- IP-layer link-capacity shaping. That's a host-network concern,
  best handled outside the forwarder by whoever owns the host.
- Cryptographic rate limiting (e.g. proof-of-work admission). A
  separate design if/when interest-flooding research demands it.
- Per-application rate limits. AppFace already has IPC-level
  back-pressure; redundant here.

## 11. Witness

`testbed/tests/audit/rl01_interest_flood.sh` — single producer,
two consumers, one consumer floods at 10× a configured per-face
PPS limit; assert (a) honest consumer's latency is unaffected,
(b) attacker sees `NACK(Congestion)`, (c) `rate-limit/list`
counter for the offending cell reflects the flood.
