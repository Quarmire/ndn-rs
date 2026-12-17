# ndn-rs vs NFD/ndn-cxx — divergences found on a live Wi-Fi fleet

Field findings from running `ndn-fwd` as the production forwarder for a
3-airframe UAS fleet (miniMUAS), against `nfd` on the same hardware, same
radios, same application stack. Every item below was measured, not reasoned
about; each names the NFD source it diverges from.

Context: the two stacks are runtime-switchable per node, so NFD is always
available as a control on the same RF conditions minutes apart. That control
is what made these findings falsifiable.

## Fixed

### 1. `ReliabilityConfig::wifi()` was dead code
`LpLinkService::new()` — the default for every network face — handed out
`ReliabilityConfig::default()` with `max_retries: 1`. The tuned `wifi()`
profile (retries 3, unacked 512, retx/tick 16) was referenced only from a
unit test. NFD's LpReliability defaults to 3 retries.

On a link that fragments every multi-KB packet into six, giving up after ONE
retransmission lets a single unlucky fragment kill its whole group.

Measured on the GCS's face to the video source:
`complete=73.7%` → **`99.0%`**, `fragments-wasted` 256/1192 (21% of fragment
airtime) → 152/18580 (0.8%). Video 2.8 → 6.5 fps.

Note the loss model that misled us first: predicting from INDEPENDENT
per-fragment loss said one retry should already give ~1.5% group failure
against the 26% observed, so the retry count "couldn't" be the cause. Wi-Fi
loss is bursty/correlated, so extra retries recover far more than an
independent model predicts. When a loss model is off by >10x, doubt the
independence assumption before the mechanism.

### 2. The retransmit/Ack tick was reset by egress activity
The per-face send loop recreated its timer every iteration:

```rust
loop {
    let retx_sleep = runtime.sleep(retx_tick_dur);  // new timer each pass
    tokio::select! {
        biased;                                      // egress polled first
        item = ... => { send }                       // wins whenever queued
        _ = retx_sleep, if ... => { acks + retransmissions }
    }
}
```

Any packet restarted the timer, so the tick fired only during an idle gap >=
the interval — starved exactly when the link was busy, i.e. when recovery
matters. NFD has no such coupling: its LpReliability timers (idle-ack,
per-packet RTO) are scheduled independently of egress.

Diagnostic that proved it: busy faces read `rto=1000000µs`, the INITIAL
value, never updated — no RTT samples were being taken at all. After the fix
every face reads `rto=200000µs`, the RFC6298 floor, i.e. the estimator now
runs and is merely clamped.

Fix: hold an absolute deadline, advanced only when the tick fires. Also
explains why shortening the interval 50ms -> 10ms did nothing: a timer that
resets on every packet still never fires when packets arrive every ~10 ms.

### 3. Acks were emitted on the tick, not on receipt
A deferred Ack puts a floor under the PEER's RTT sample and therefore under
its RTO, so the peer's RTO can never track a 1-2 ms mesh. The two are also a
trap for each other: lowering the RTO below the tick (Quic's ~4.5 ms against
a 10 ms pump) lets the sender retransmit BEFORE an Ack is physically
possible. On the fleet that surfaced as NDNSF service calls timing out
wholesale — video ZERO, not merely slow — and had to be reverted.

`LpLinkService::recv` now Acks on receipt. `take_acks` drains all pending
Acks into one frame, so a burst of fragments costs one Ack frame.

### 4. No link-layer duplicate-frame suppression
NFD `LpReliability::processIncomingPacket` (`daemon/face/lp-reliability.cpp`)
queues the Ack, checks `m_recentRecvSeqs` for a duplicate, and returns
`!isDuplicate`; `GenericLinkService::decodeFragment` returns early on false —
so a retransmitted frame never reaches reassembly or forwarding. The window
is aged by the estimated RTO.

ndn-rs `on_receive` extracted Acks but tracked no received frames, so the
duplicate travelled up the pipeline.

### 5. No point-to-point same-face duplicate-nonce exemption
NFD `Forwarder::onIncomingInterest` masks off `DUPLICATE_NONCE_IN_SAME` when
`linkType == POINT_TO_POINT`: a duplicate nonce from the SAME face is a
RETRANSMISSION, not a loop, and reaches the strategy — which is the entire
reason `RetxSuppressionExponential::decidePerUpstream` exists.

ndn-rs treated every duplicate nonce as a loop:
```rust
if entry.nonces_seen.contains(&nonce) {
    entry.forward_cancelled = true;
    return CheckResult::Loop;
}
```

**4 and 5 compound, and that is the finding.** Either alone is benign.
Together, every LP retransmission of an Interest reached the PIT, was
misclassified as a forwarding loop, was dropped, AND set
`forward_cancelled = true` — tearing down a pending scheduled forward for an
Interest still outstanding. Every fleet face is point-to-point and the video
face measured `resent=140` per 180 s, so this fired ~0.8x/s on the video
path. Result after fixing: fragment completion 99.1% -> **100.0%** over 3560
groups, `timed-out` 16 -> **0**, `resent` 140 -> 25-52.

### 6. `ReassemblyBuffer::purge_expired` was never called on a timer
Its only call site was inside `process`, on the branch taken when a face's
table is FULL (`MAX_PENDING_PACKETS` = 1024). So the 5 s timeout was
effectively inert, and `timed_out` / `fragments_wasted` read ZERO however
many groups were being abandoned — the counters were actively misleading.
Now swept on `DEFAULT_REASSEMBLY_TIMEOUT`.

## Observability added

`faces/list` (TLV 0xE3..0xE9) and `ndn-ctl face list` now report:
- `reassembly:` fragments-in / completed / timed-out / fragments-wasted /
  rejected / evicted-groups / **complete=NN.N%**
- `reliability:` rto / resent / **gave-up** (retries exhausted) /
  **evicted** (dropped from the retransmit buffer by the max_unacked cap)

Multi-fragment delivery is all-or-nothing, so its completion rate is the
number that matters on a lossy link, and it is invisible in the byte and
packet counters. Diagnosing items 1-5 required external AF_PACKET capture
purely because the forwarder reported nothing about it.

## Latent, not currently biting

### Data-path validation has no NFD counterpart
NFD `Forwarder::onIncomingData` is synchronous and straight through: tag ->
/localhost scope -> PIT match -> CS insert -> strategy sends downstream. **No
signature verification anywhere.**

ndn-rs `data_pipeline` awaits `validation.process()` and `try_self_learn()`
before `cs_insert`. Validation there is cache-only; on `ValidationResult::Pending`
the validation stage spawns a background cert fetch (when an engine-backed
`CertFetcher` is attached, see `ndn_app::install_engine_cert_fetcher`), PARKS the
Data in a pending queue and returns `Drop`; the drain task releases it once the
cert lands — a stall-and-burst generator on the forwarding hot path.

Inert on this fleet only because the config sets `[security] profile =
"disabled"`. Anyone arming the validator on a lossy link should expect this
to dominate their latency profile.

### Answers to the asker: PitTokens issued to local producers
NFD only echoes a PitToken it received; it issues none and matches Data by
name alone. ndn-rs issues its own 13-octet answer token (kind `0x01`, PIT
key, nonce) as `PitToken` on every Interest it sends to a face that answers
its own Interests (in-process producers; Unix/Shm/App faces with the ndn-rs
`ANSWER_TOKENS` face flag, bit 16, which only that face or the management face
may change), does **not** aggregate a new local downstream's Interest onto an
entry already sent to such a face (network downstreams aggregate as in NFD),
resends a Nack failover to such a face once per waiting in-record, and delivers
a Data from it that carries the token **and** the `PrivateAnswer` marker (LP
0x0371) only to the Interest the token names, never caching it, passing the
marker on toward a downstream whose token is kind `0x01`. A marked Data that
fails those checks is dropped, never matched by name. Local faces only; packet
semantics do not change, and Data without the marker is matched as in NFD.
Spec: [specs/answers-to-asker.md](specs/answers-to-asker.md).

### Stage order is inverted relative to NFD
NFD inserts into the PIT FIRST and consults the CS only
`if (!pitEntry->hasInRecords())` — an aggregated Interest never touches the
CS. ndn-rs runs `cs_lookup` -> `pit_check` -> `strategy`, so every Interest,
including every parked prefetch and every retransmission, does a full awaited
CS lookup.

### RFC6298's floor is wrong for a local mesh
`Rfc6298` uses a 100 ms granularity and a 200 ms RTO floor — WAN-TCP numbers.
This mesh runs ~1-2 ms RTT, so the RTO pins at the floor (`rto=200000µs` read
straight off a live face: the clamp binding, not an estimate). Because a
predictive stream delivers in cursor order, every recovery
head-of-line-blocks the frames behind it for that whole window.

`Quic` (1 ms granularity/floor) computes ~5-10 ms on the same link. It is
deferred, not rejected: it needs the converging RTT estimator that items 2-3
provide, and must be demonstrated on hardware before the profile switches.
See `rfc6298_pins_at_its_floor_on_a_mesh_rtt_where_quic_tracks_the_link`.

## Method notes

- **Always keep the C++ stack as a same-window control.** RF conditions drift;
  a number without a control taken minutes apart is not evidence.
- **Never conclude from one window taken right after a service restart.** Two
  findings in this session were briefly mis-called because of this — once
  declaring a working fix broken, once declaring a broken fix working.
- **Pick a counter only the suspected mechanism can move.** "Does `rto` leave
  its initial value" settled item 2 in one reading; aggregate throughput would
  not have.

## Round 2 — systematic sweep of the async seams

The six items above were all in the link-service / reliability / reassembly
timing layer. That is not a coincidence: it is the part of the stack with **no
NFD design to copy**, because NFD is single-threaded and event-loop driven
while this is tokio. The well-known protocol constants are all correct
(InterestLifetime default 4 s, DeadNonceList 6 s, HopLimit decrement + drop at
0, /localhost ingress scope, CS serve/admit gates, MustBeFresh, CanBePrefix,
ImplicitSha256Digest verification against cached wire bytes). So this sweep
targeted the seams instead.

### Clean: the timer-reset class does not recur
Finding 2 (a `select!` timer recreated each iteration, reset by a competing
work branch) was checked against every `loop { … select! { … sleep … } }` in
the workspace. The other four — validation `drain_pending`, the discovery
tick, PIT expiry, RIB expiry — each have only `cancel` + `sleep` branches,
with no work branch to reset the timer. The bug was unique to the per-face
send loop. No further instances.

### Fixed: inbound pipeline drops were uncounted
`out_drops` existed; there was no `in_drops`. When the forwarding pipeline's
channel filled, `run_face_reader` discarded the packet behind a `debug!` and
nothing else, so the loss was indistinguishable from radio loss at every
level above it. NFD has no analogue because it forwards inline with no
inbound queue — the queue is ours, so the accounting has to be too. Added
`FaceCounters::in_drops`.

### NOT A FINDING — PIT keyed by a 64-bit name hash (corrected)

An earlier revision of this document listed the hash-keyed PIT as an open
divergence. That framing was wrong on both counts and is retracted here.

**It is documented design, not an oversight.** `docs/wiki/.../forwarding-pipeline.md`
lists the PIT key as "`PitToken` (name-hash + discriminator)"; the `PitToken`
doc comment sets out precisely what is excluded from the key (ForwardingHint,
selectors) and why, mirroring NFD's keying by name rather than hint; and the
DeadNonceList likewise keys on `(name_hash, nonce)` fingerprints. Hashed
identity keys are a consistent, witnessed choice across the tables, bought for
a `DashMap<u64, _>` on the forwarding hot path instead of a nametree walk.

**The consequence was overstated.** The claim was that a collision hands a
consumer "the wrong object under the right name". It cannot: Data carries its
own name, and the receiving application matches it against its pending
Interest (`Interest::matchesData` in ndn-cxx). A collision therefore
misdelivers a correctly-named Data to a face that did not ask for it, and the
app drops it as unsolicited. The narrower real risk is that `should_reap`
removes the shared entry and takes the colliding Interest's in-records with
it, turning that Interest into a timeout rather than a satisfied fetch.

**Probability**: ~N/2^64 per insert; ~5e-12/s at 10^4 entries. A targeted
second-preimage is 2^64. Not reachable by accident or by an attacker.

Left as designed. Recorded here only so the next reader does not re-derive
the same false alarm.

## Round 3 — guided by the audit ledger

`testbed/EXPECTED_FAILURES.md` is frozen with **zero open rows**, and its
coverage (A/B/C/D/E/F/G/N/X series, each with a witness) is genuinely broad.
Worth noting what that implies: every defect found in this session — the dead
`wifi()` profile, the egress-reset timer, tick-bound Acks, missing duplicate
suppression, `purge_expired` never on a timer — is a **runtime/wiring**
defect, not a spec-conformance one. A conformance matrix cannot catch them,
which is why they survived an otherwise rigorous audit. Hunt the seams, not
the spec.

### Checked clean this round
- `CongestionMarkingFeature` defaults to disabled; NFD's
  `allowCongestionMarking` also defaults to **false**. Match, not a gap.
- `set_base_cong_interval` is reachable in production via the `faces/update`
  `FaceOption` path (not test-only).
- Protocol constants re-confirmed: InterestLifetime 4 s, DNL 6 s, HopLimit
  decrement + drop-at-0, `/localhost` ingress scope, CS serve/admit,
  MustBeFresh, CanBePrefix, ImplicitSha256Digest verified against cached wire.

### OPEN — no retransmission suppression in any strategy
NFD gates every upstream through `RetxSuppressionExponential`
(`daemon/fw/retx-suppression-exponential.hpp`, default 10 ms initial, x2,
250 ms max) in BOTH `best-route` and `multicast`:

```cpp
auto suppressResult = m_retxSuppression->decidePerUpstream(*pitEntry, outFace);
if (suppressResult == RetxSuppressionResult::SUPPRESS) { continue; }
```

ndn-rs has no equivalent. `MulticastStrategy` is stateless
(`struct MulticastStrategy { name }`) and `decide` returns every nexthop
excluding the in-face, unconditionally. `best_route` prefers an untried
upstream but explicitly falls back to re-sending ("a retransmission should
still be re-sent") with no time gate.

**The state needed is already there**: `OutRecord` carries `sent_at: u64`.
What is missing is the gate — and a way for a strategy to see it, since
`StrategyContext` currently exposes `tried_faces` but no send timestamps.

**Disclosure — this gap is now more reachable because of a fix in this
session.** Before the point-to-point same-face nonce exemption (round 1,
item 5), a retransmitted Interest was dropped at the PIT as a loop and never
reached the strategy at all. It now does. NFD pairs that exemption with
suppression; ndn-rs currently has the exemption without it, so on a shared
medium each consumer retransmission fans out to every nexthop with no
backoff — the same airtime-amplification shape chased earlier in this
session.

Not biting on the fleet today (post-fix: `resent` 140 -> 25-52, 100%
fragment completion, ~10 fps), because the retransmission rate is low. It
would bite during a lossy burst or with a more aggressive consumer.

Left unimplemented deliberately: a faithful port needs per-(entry, upstream)
backoff state and a `StrategyContext` addition, i.e. a strategy-API change
that wants hardware validation rather than an append to a long session.

## Retx suppression: implemented, reverted from the fleet, NOT validated

`RetxSuppressionExponential` is ported (ndn-rs `a1021b7b`, NoRoute fix
`0156f643`) and unit-tested, but it is **reverted on the fleet** and should
not be redeployed without bench work. Two attempts, two problems:

**Attempt 1 — outage (my bug).** The suppressed-upstream filter fed the
strategy's existing `faces.is_empty()` branch, which meant "the FIB has no
usable nexthop" and answers `Nack(NoRoute)`. So a moment when every upstream
sat inside its 10 ms window told the consumer the name was unreachable.
Video ZERO, telemetry gapping on all three airframes, immediately. Fixed by
separating the two emptiness checks; `nacks=0` on every peer face confirms it
on hardware. Guard: `all_upstreams_suppressed_sends_nothing_not_noroute`.
*Changing what feeds a condition changes what the condition means.*

**Attempt 2 — reverted on a MIS-ATTRIBUTION (corrected).** With the NoRoute
fix in place: video 7.9-8.0 fps (baseline range), `nacks=0` on every peer
face, iuas-01 and wuas-01 telemetry clean — but iuas-02 at 2.59-2.67/s with
5 gaps>2 s in both runs. I attributed that to suppression and reverted.

**That attribution was wrong — and so were my next two.** Corrected in full:

1. I blamed suppression. After the revert the same gapping appeared on a
   DIFFERENT node (wuas-01 2.57/s, 6 gaps) while iuas-02 recovered, so it did
   not follow the change.
2. I then called it stack-specific, on a same-window A/B: NFD clean on all
   three, ndn-fwd gapping. But the ndn-fwd samples were taken minutes after
   deploys and the NFD sample after things had settled — the A/B was
   confounded by exactly the variable it was meant to control.
3. On the SAME binary (a070c93e, verified by store path) a later run showed
   all three airframes at 3.21-3.25/s with ZERO gaps, and a further one the
   same.

The gapping was **transient deploy churn** — four deploys and many service
restarts in quick succession — not suppression, not ndn-fwd, not RF. Same
binary, clean before and clean after.

The standing rule, now paid for three times in one session: after a fabric
switch or service restart this fleet needs to settle, and a measurement taken
inside that window is worthless — including as one arm of an A/B. Wait, then
measure, then compare arms taken under the same conditions.

The revert still stands, for a different and weaker reason: suppression's
benefit is unmeasurable at current loss rates, so there is no case for
carrying an unvalidated forwarding change on the fleet. It was not shown to
be harmful.

**A fidelity bug found while reasoning about it, still unfixed.** NFD grows
the per-entry window once per FORWARD DECISION (`decidePerPitEntry`); this
port grows it inside `add_out_record`, which multicast calls once per
upstream — so a 3-nexthop fan-out grows the window 2^3 per Interest instead
of 2x, pinning it at the 250 ms cap almost immediately. That only affects
best-route entries (multicast reads the fixed per-upstream window), so it is
not obviously the iuas-02 cause, but it is wrong and would have to be fixed
before any retry.

**Honest status of the benefit:** never demonstrated. At current loss rates
(`resent` 25-52 per 180 s) the fleet cannot show an improvement from
suppression — only the absence of harm. The case for it is conformance with
NFD and behaviour under lossy bursts, not measured gain. Next attempt belongs
on the two-node netns bench with induced loss (`/tmp/bench.sh` on
minidronesys-04), where retransmission rates can be driven high enough for
the effect to be visible at all.

---

## Round 4 — why ndn-fwd is less smooth than NFD

Framing: at comparable aggregate bitrate (3799 vs 4478 kbps, NFD ~18% ahead),
ndn-fwd's 3-stream video was *markedly choppier* — worst frame gap 6.00 s vs
2.62 s, 32 stutters vs 4. A gap that shows up in the latency tail but barely
in throughput is a specific signature: the same repairs happen, they just
happen late. Both findings below have that shape, and both were found by
reading NFD's `daemon/face/lp-reliability.cpp` against
`ndn-transport/src/reliability.rs`.

### 4.1 No fast retransmit — every loss cost at least an RTO (200 ms)

**NFD does not wait for the RTO to repair a loss.** `findLostLpPackets()`
(lp-reliability.cpp:245) counts, for each unacked frame, how many Acks for
*greater* TxSequences have gone by. At `Options::seqNumLossThreshold` — 3,
the 3-duplicate-ack analogue — the frame is declared lost and resent
immediately, from the receive path.

ndn-fwd had exactly one repair trigger: RTO expiry in `check_retransmit`. The
RFC 6298 floor is `RFC6298_MIN_RTO_US = 200_000`. So on a link whose RTT is
single-digit milliseconds, *every* lost frame waited 200 ms before a repair
was even attempted — 50-100x NFD's repair latency.

Aggregate throughput hides this completely: the same frames get retransmitted
either way. A sequential consumer does not hide it at all. A predictive NDNSF
stream delivers in cursor order, so one late repair stalls everything behind
it, and a handful of losses compound into the multi-second gaps measured.

Fixed by porting the mechanism: `UnackedEntry::n_greater_seq_acks`,
`SEQ_NUM_LOSS_THRESHOLD = 3`, and `take_fast_retransmits()` flushed from the
receive path next to the Ack flush, so recovery costs about an RTT rather
than a retransmit tick.

**Deliberate divergence retained:** NFD re-stamps a fresh TxSequence on every
retransmission (`assignTxSequence`, lp-reliability.cpp:316) and therefore
keys duplicate suppression on `Sequence`. This port keeps the TxSequence
stable and keys duplicate suppression on it instead (documented on
`on_receive`). Fast retransmit works either way; Karn's check still excludes
retransmits from RTT sampling via `is_retx`. Reassigning TxSequence per
retransmission remains an open divergence.

### 4.2 Retransmission picked an arbitrary subset, not the oldest

`check_retransmit` resends at most `max_retx_per_tick` frames per tick (16 on
the wifi profile). `unacked` was a `HashMap`, so when more frames were overdue
than the cap allowed, *which* ones got repaired was hash order — and an
individual lost fragment could be skipped tick after tick while others were
repaired repeatedly. NFD walks an ordered `std::map` and repairs oldest-first.

Same signature again: the retransmit *rate* is identical, so throughput barely
moves; the per-frame recovery latency grows a long tail. Fixed by making
`unacked` a `BTreeMap`, which also turns the `max_unacked` eviction from an
O(n) `keys().min()` scan into `pop_first()`.

The regression test is not vacuous — against the old map it repaired frames
`[1, 7, 6]` where it should have repaired `[0, 1, 2]`.

### 4.3 Not a defect: piggybacked Ack cap

`on_send` attaches at most `MAX_PIGGYBACKED_ACKS = 16`, which looked like it
might silently drop Acks and provoke spurious retransmissions. It does not —
`drain(..len.min(16))` leaves the remainder queued for the next outgoing
frame or for `flush_acks`. Checked and cleared.

### 4.4 Status

Both fixes are unit-tested and pinned to the fleet on branch
`fleet-transport-fixes` (a070c93e + these two commits only). They are
deliberately NOT shipped from `main`, which also carries the unvalidated
RetxSuppressionExponential port — shipping both together would make the
smoothness result unattributable, which is the mistake §3 already paid for.

Hardware validation of the smoothness claim is still outstanding.

---

## Round 5 — the round-4 fixes did NOT close the gap, and what the counters say

**The prediction in §4 was wrong.** Both fixes are real and correct, but a
controlled A/B on hardware (640px q50 15fps, 3 streams, 90 s, 150 s settle
after the fabric switch, two samples per stack) shows the gap essentially
intact:

| sample A, 3 streams | ndn-fwd (patched) | NFD |
|---|---|---|
| aggregate fps | 24.8 | 41.5 |
| aggregate kbps | 2834 | 4835 |
| stutters >1 s | 33 | 7 |
| p95 gap | 0.35-0.58 s | 0.14-0.16 s |
| p50 gap | 0.01-0.02 s | 0.04-0.06 s |

Sample B is discarded on both arms: `first_frame` went negative and iuas-02
reported 40 fps against a 15 fps request, i.e. the consumer was draining
backlog from sample A. A 40 s quiet gap does NOT stop the streams — they must
be stopped explicitly, and only runs with positive `first_frame` are usable.

Note the shape: ndn-fwd's **p50 is as good as or better than NFD's** while p95
and max are 3-4x worse. This is not general slowness.

### 5.1 The real divergence: ndn-fwd does not share capacity between streams

Matched 90 s runs, identical settings, Data delivered per drone at the GCS:

| drone | NFD | ndn-fwd |
|---|---|---|
| iuas-01 | 5226 (30.4 MB) | 6756 (32.4 MB) |
| wuas-01 | 4167 (21.9 MB) | **968 (1.0 MB)** |
| iuas-02 | 2965 (11.8 MB) | 3988 (12.0 MB) |

NFD holds the three within ~1.8x. ndn-fwd gives wuas-01 **1/22nd** of what NFD
gives it, while serving the other two slightly BETTER than NFD. Interests sent
were near-identical on both stacks (~14.5k per face), so the consumer asked
equally — ndn-fwd simply did not deliver.

It is erratic rather than a fixed victim: in an earlier ndn-fwd sample
wuas-01 was healthy (688 frames) and in the next it collapsed (256). NFD's
split was stable across every run. So the defect is unstable sharing, not a
deterministic starvation of one prefix.

This explains the aggregate throughput gap far better than repair latency
does, and it is where the next investigation belongs. The per-face egress loop
in `engine.rs` cannot be the cause — it is one task per face — so the
candidates are upstream of it: how Data reaches each face's queue, and the
sending node's own forwarder (minidronesys-02 delivered 968 Data under
ndn-fwd against 4167 under NFD, from a producer NFD proves capable).

### 5.2 Loss is small but its unrecoverable tail is not

Per-face on the GCS over 90 s under ndn-fwd:
`resent` 19/49/165, `gave-up` 0/1/**25**, reassembly groups timed out 25/3/11,
completion 99.6%/96.4%/99.6%.

Every face reports `rto=200000us` — the RFC 6298 floor, never adapted down. So
each retry ladder is 200/400/600 ms before give-up. A `gave-up` or a timed-out
reassembly group is a Data packet that never arrives, and a sequential
predictive stream stalls everything behind it. That is a plausible p95/max
mechanism, but at these volumes it cannot account for a 1.7x throughput gap.

### 5.3 Instrumentation gap, now closed

The fast-retransmit path counted its repairs but never exposed them, so
`ndn-ctl` showed only an aggregate `resent` and there was no way to tell
whether ack-ordering repair fires at all. Added TLV 0xEA, rendered as
`fast-retx=`. Whether §4.1 does anything on this fleet is still unmeasured.

---

## Round 6 — §5.1 RETRACTED: it was the producer, not the forwarder

**§5.1 ("ndn-fwd does not share capacity between streams") is wrong and is
withdrawn.** The evidence was a matched pair of runs in which wuas-01 received
1.0 MB under ndn-fwd against 21.9 MB under NFD. wuas-01's node was not being
starved by the forwarder — its PRODUCER was failing to publish. Every push was
rejected with:

    "flush group exceeds configured FEC source capacity"

The cause was in miniMUAS, introduced earlier the same day. Segmenting frames
across Data packets made one `flush()` bind N chunks, while BOTH declarations
of the stream's geometry stayed sized per FRAME: `_build_fec(source_items=
group_frames)` = 1, and `SampleClassProfile("video", 1, 1)`. Any frame needing
more than one chunk overflowed its group and never published.

Why it survived so long as a "forwarder" finding: the failure is
**scene-dependent**. A flat scene fits in one chunk and works; a busy scene
needs several and fails. So it presents as an intermittent, per-vehicle,
per-run fault — exactly the "erratic, not a fixed victim" pattern §5.1 cites as
evidence of unstable sharing. Telemetry and the NDN plane stay perfectly
healthy throughout, which points suspicion at scheduling rather than the
application.

After the fix (miniMUAS db7a4c3), on the SAME NFD cell:

| | before fix | after fix |
|---|---|---|
| aggregate | 36.5 fps / 4543 kbps | **42.2 fps / 5242 kbps** |
| stutters >1 s | 15 | **1** |
| per-stream frames | 1098 / 1064 / 903 | 768 / 758 / 767 (within 1.3%) |

Near-perfect fairness, and NFD's own numbers improved — the bug was
suppressing both stacks. Nothing here was ever evidence about either forwarder.

**Consequence for every other measurement in §4 and §5:** all of them ran at
640px or above through this bug, on whichever vehicles had busy scenes. The
ladder, the controlled A/B, and the NFD-vs-ndn-fwd comparison are all
contaminated and none of their numbers should be cited. The comparison is
UNMEASURED, not decided.

**Method lesson, the third instance today.** Two earlier "forwarder ceilings"
this session were also producer-side limits: a 7 KB frame cap and a 15 fps
clamp. Before building any theory from face counters, read the producer's
error log. A forwarder cannot deliver what was never published, and the
application says so plainly in its own journal.

---

## Round 7 — the rollback A/B, and where the remaining gap actually is

### 7.1 The §4 transport fixes: mechanism validated, application effect nil

Arm A (a070c93e + oldest-first repair + fast retransmit + an inert counter)
against Arm B (a070c93e), both on the ndn-fwd cell, same producer (miniMUAS
db7a4c3 with the FEC fix), 150 s settle, 90 s 3-stream sample:

| | Arm B (rollback) | Arm A (fixed) |
|---|---|---|
| aggregate | 30.6 fps / 3867 kbps | 31.1 fps / 3837 kbps |
| stutters >1 s | 8 | 6 |

Indistinguishable. But the counters show the repair mechanism completely
changed:

| face | B `resent` | A `resent` | A `fast-retx` | `gave-up` B→A |
|---|---|---|---|---|
| iuas-01 | 133 | 4 | 303 | 1 → 0 |
| wuas-01 | 538 | 13 | 797 | 3 → 1 |
| iuas-02 | 602 | 33 | 883 | 34 → 8 |

~97% of repairs moved off the RTO path (>=200 ms floor) onto ack ordering
(~1 RTT), and unrecoverable losses fell 4x on the worst face. So the fix does
exactly what it was written to do; the link simply has too little loss for it
to matter end-to-end — reassembly completion was 99.6-100% in BOTH arms.

Correct conclusion: a conformance and robustness improvement, not a throughput
or smoothness fix. Demonstrating its benefit needs induced loss (the netns
bench), and `fast-retx=` now exists to measure it.

### 7.2 NFD's lead is real, and it is NOT in the network

Matched protocol, working producer, same 90 s sample:

| | ndn-fwd B | ndn-fwd A | NFD |
|---|---|---|---|
| aggregate fps | 30.6 | 31.1 | **40.7** |
| aggregate kbps | 3867 | 3837 | **5021** |
| p95 gap | 0.29-0.35 s | 0.30-0.31 s | **0.12-0.17 s** |

NFD is ~31% ahead at roughly half the tail, repeatably (ndn-fwd measured at
31.1 / 28.0 / 29.2 fps across three runs).

The frames are not lost in flight: reassembly completion 99.6-100%, `gave-up`
<= 8, `evicted` 0. Counting what the producer actually published on node-01 —
4496 Data over 75 s, ~5.65 chunks/frame — gives ~10.6 fps published against
10.6 fps received. **The missing frames were never produced.** The same
producer reaches 13.1-14.2 fps under NFD.

The video publish loop is self-paced (`delay = 1/fps - cycle`), so a slower
push path directly lowers the achieved frame rate. That points at the cost of
handing a Data packet to ndn-fwd over the local unix face, relative to NFD —
not at anything on the wire. `agent.video.slow_frame` did not fire because its
threshold is 400 ms (2.5 fps) while the effect is tens of ms per frame; a
finer producer-side timing probe is the next step.

Caveat on method: the handoff delta in this run was unusable (it reported more
Data arriving than published — the local-face sum includes non-video traffic,
and the run was backlog-contaminated, `first_frame=-3.0s`). The conclusion
above rests on the chunk-rate arithmetic, not on that delta.

---

## Round 8 — the local-face handoff costs the SAME on both stacks

§7.2 proposed that NFD's throughput lead came from a cheaper handoff of Data to
the local face, since the video publish loop is self-paced and a slower handoff
lowers the frame rate directly. Measured directly (timing `stream.push()` per
Data packet and `stream.flush()` per frame in the producer, signing excluded,
90-100 s 3-stream runs on each cell):

| p50 | ndn-fwd | NFD |
|---|---|---|
| push, node-02 | 1917 us | 1916 us |
| push, node-04 | 2154 us | 2070 us |
| flush, node-02 | 11073 us | 11256 us |
| flush, node-04 | 12411 us | 12188 us |

The threshold for the hypothesis to hold was +4 ms/push or +23 ms/flush.
Observed: +0.08 ms and +0.2 ms, and on node-02 ndn-fwd is marginally FASTER.
**Hypothesis rejected.** The handoff is not where ndn-fwd loses. Its throughput
deficit versus NFD remains unexplained.

### 8.1 What the measurement found instead: a ~23 ms/frame publish tax

~2 ms per push and ~11-12 ms per flush, on BOTH stacks. At ~5.65 chunks/frame
that is ~23 ms of publish-path cost per frame against a 69 ms budget at 15 fps
-- a third of the frame period, before capture or encode. It is load- and
stack-insensitive, which points at fixed per-packet work.

`LiveStreamPublisher::publishSignedData` (Stream.cpp) calls
`verifyPredictiveSourceSignature` on EVERY push, which does
`getIdentity -> getKey -> getCertificate` against the PIB and then a full
`verifySignature`. So the producer signs a packet and NDNSF immediately
verifies the signature it just created, at roughly 5x the cost of creating it
(signing is 0.39 ms since the KeyChain-caching fix), with keychain access on
the hot path.

Same defect class as the per-call `ndn::KeyChain` in the Python binding fixed
earlier -- keychain work repeated per packet on a hot path -- but in NDNSF's
core rather than its wrapper. This is now the dominant producer-side cost and
is worth far more than the forwarder difference being chased.

Caveat: the NFD timing sample came from a run whose video was partly degraded
(one vehicle at 6.6 fps, another at zero), the ndn-fwd sample from a healthy
one. The push/flush medians are nearly identical across both despite that
difference in load, which is consistent with fixed per-packet cost, but a
matched-health repeat would firm it up.

---

## Round 9 — at the FABRIC level, ndn-fwd is ~2.7x FASTER than NFD

Every comparison in rounds 1-8 was measured through the miniMUAS video path.
`tools/fabric-bench` removes the application entirely: `ndn-iperf` with
`--sign-mode none` touches no keychain, no ABE, no NDNSF and no agent. Three
concurrent flows, 20 s, 8192 B Data, 150 s settle after each fleet-wide cell
switch, run in BOTH stack orderings to control for ordering:

| aggregate Mbps | ndn-fwd first | NFD first | mean |
|---|---|---|---|
| ndn-fwd | 75.02 | 67.75 | **71.4** |
| NFD | 25.12 | 27.32 | **26.2** |

**ndn-fwd sustains ~2.7x NFD's throughput**, reproduced in both orderings,
each stack self-consistent across runs. The forwarders' own Data counters
corroborate independently (client in_data delta 24333 vs 11176). Unloaded RTT
is equivalent (~4.3-4.6 ms avg, 0% loss on both).

This **inverts** the video-path result, where NFD led by ~31% (40.7 vs 31.1 fps
aggregate). Both are real, and together they localise the problem: ndn-fwd's
raw forwarding capacity is roughly triple NFD's on this link, so its video
deficit **cannot be a forwarding-throughput problem**. It has to come from an
interaction between ndn-fwd and how NDNSF drives it — the request pattern, the
local face under a stream of small signed Data, or predictive-stream Interest
pipelining — not from the forwarder's ability to move packets.

Scale worth keeping in view: the fabric carries ~71 Mbps while the video path
tops out near 5 Mbps. The wireless link was never the constraint, which
independently supports the producer-side findings of rounds 7-8 (the per-packet
KeyChain, and NDNSF re-verifying the producer's own signature on every push).

### 9.1 Fairness: inconclusive, earlier claim withdrawn

Run 1 showed ndn-fwd with a tighter per-flow spread (1.37x vs 2.2x); run 2
showed them equivalent (2.5x vs 2.6x). Two samples, contradictory. No fairness
difference is claimed in either direction. This also closes out the retracted
§5.1 "ndn-fwd starves streams": that was a producer bug, and there is no
positive evidence of a fairness defect at the fabric level either.

### 9.2 Loaded latency

Both stacks queue deeply under three saturating flows -- p50 rises from ~4 ms
unloaded to 38-170 ms, p95 to 480-880 ms, consistent with the AIMD window
driving deep buffers. ndn-fwd was lower in run 1 (p50 38-41 ms vs NFD's
151-170 ms) but this was not separately confirmed in run 2 and should not be
cited without a repeat.

---

## Round 10 — it is NOT multicast; it is the Content Store

Round 9 measured ndn-fwd 2.7x faster than NFD with `ndn-iperf`, while video
showed NFD 31% ahead. The obvious suspect was the STRATEGY: iperf ran under
`/fabricbench` -> `/` -> **best-route**, while NDNSF video lives under `/muas`
-> **multicast**, and every node's RIB has `/muas` -> every peer, so each
Interest floods the mesh and is contained only by duplicate-nonce suppression.

Tested directly: same harness, same load, same nodes, back to back, only the
prefix (and therefore the strategy) changed.

**The reported throughput under multicast is not a link measurement.** NFD
reported 2008-2362 Mbps on a ~70 Mbps link. Bracketing the run with the GCS's
wireless face counters showed only 4900 Data packets actually arrived — ~99%
of the "throughput" was served from NFD's Content Store at memory speed.
ndn-fwd's reported figures, by contrast, match its wire counters (67.3 Mbps
reported vs ~72.7 computed; 56.5 vs ~59.3).

Comparing on **wireless Data packets received**, the honest metric:

| | best-route | multicast | penalty |
|---|---|---|---|
| ndn-fwd | 22198 | 18085 | **-19%** |
| NFD | 11996 | 4900 | **-59%** |

**The multicast hypothesis is rejected.** ndn-fwd is hurt LESS by multicast
than NFD, and moves more packets in both strategies (1.85x best-route, 3.7x
multicast). NDNSF's use of multicast is not where ndn-fwd loses.

### 10.1 The divergence that is real: Content Store retention

Under identical video load: NFD reached `nCsEntries=9723`; ndn-fwd stayed
between 18 and 228 entries — a ~40x difference in what the cache retains, with
a 64 MB capacity that should hold ~10000 six-KB chunks.

One mechanism is proven empirically. `ndn-iperf` publishes with
`FreshnessPeriod=0` by default. ndn-fwd's `DefaultAdmissionPolicy` refuses to
cache it:

```rust
/// Admit only Data with a positive `FreshnessPeriod`. Matches NFD's default
/// `admit` policy: caching `FreshnessPeriod=0` Data churns evictions ...
```

That comment is **factually wrong about NFD**, and the 2008 Mbps cache-served
result is the proof: NFD cached the freshness-0 Data and served it. So NFD
caches Data that ndn-fwd discards outright.

**Resolved:** the default admission is now `AdmitAllPolicy`, which caches
every Data as NFD does; the freshness-only rule survives as the opt-in
`[cs] admission_policy = "admit-fresh-only"` (`AdmitFreshOnlyPolicy`).

Why this matters for NDNSF specifically: its pattern re-requests Data.
Prefetch runs ahead of production, Interests retransmit on a 500 ms lifetime,
and FEC recovery re-fetches. On NFD those repeats are cache hits costing no
airtime; on ndn-fwd they go back over the wireless link. That is consistent
with ndn-fwd being faster on the wire yet slower end to end.

### 10.2 Open, and the measurement needed

Video Data carries `freshness_ms=300`, which ndn-fwd's policy DOES admit, so
the freshness-0 rule alone does not explain ndn-fwd holding only ~200 entries
under sustained video (~255 chunks/s for 90 s). Lookup rejects stale entries
only when `MustBeFresh` is set, and eviction is byte-based LRU, so neither
explains it either. Not yet isolated.

Neither forwarder exposes CS hit/miss counters through `status`, so the direct
measurement — the cache hit RATE under video on each stack — could not be
taken. Exposing `nCsHits`/`nCsMisses` (LruCs already tracks both internally)
is the next step, and would settle how much of NDNSF's demand is repeat demand.

---

## Round 14 — the real bug: CanBePrefix+MustBeFresh picked a random stale version

Found by capturing packets instead of reading counters. Forty seconds of
`ndndump -v` showed what six rounds of counter analysis could not:

```
.13 > .11/.12/.14  INTEREST: /muas/v2/wuas-01/telemetry/live?CanBePrefix&MustBeFresh&Nonce=357d53f1
.11 > .13/.14/.12  DATA:     /muas/v2/wuas-01/telemetry/live/v=1789769525402/seg=0
```

Three facts no counter could reveal:
1. **Every** telemetry Interest is `CanBePrefix` + `MustBeFresh`.
2. The Data name is **versioned**, so it is strictly longer than the Interest
   name — every hit requires a prefix match against a versioned descendant.
3. A **peer** (.11) answers for wuas-01's telemetry from its own cache. That is
   what NFD's cache hits actually are.

### 14.1 The defect

`LruCs::lookup` took `first_descendant` for a CanBePrefix Interest, then
applied MustBeFresh to that single entry and returned a miss if it was stale,
**never examining any other descendant**. The trie's `children` is a `HashMap`,
so "first" is arbitrary.

A `LatestPublisher` mints a new version per publication, so each prefix
accumulates many versioned descendants of which exactly one is fresh. The
probability of answering was ~1/N — and **caching more made it worse**, which
is why admitting 13033 entries instead of 37 moved the hit rate not at all.
That inversion is the clue I kept failing to explain.

### 14.2 Measured effect (same telemetry workload, ndn-fwd)

| | before | after | NFD |
|---|---|---|---|
| absolute hits | 87 | **1015** | 1096 |
| lookups | 14385 | **1730** | 14670 |
| hit rate | 0.60% | **58.67%** | 7.47% |

Lookups collapsed 8x because a hit is satisfied locally: the Interest is never
forwarded, never re-flooded across the mesh, never retransmitted. The fix
removes the Interest amplification as a side effect.

Correctness holds — the fix returns the *freshest admissible* descendant, and
stale-only prefixes still miss (witness D.04 passes unmodified). Freshness is
confirmed end to end: telemetry runs at the full ~3.3/s publish rate with ZERO
gaps > 2 s, where stale hits would have shown as a collapsed sample rate.

**Provenance (2026-09-22).** The fix measured above was never committed; it
was re-implemented from this description. `LruCs` answers from
`ndn-store/src/fresh_index.rs` (each trie node tracks its subtree's freshest
entry, so the lookup is one walk down the name, not a scan of ~13k versions);
`FjallCs`/`SqliteCs` pick the freshest in their key range. Witnessed on all
three by `cs_conformance::only_the_fresh_version_answers_latest`.

### 14.3 Fleet-level consequences

- **Telemetry: FLIGHT-READY** for the first time in this investigation
  (3.25/3.27/3.33 per second, no gaps), up from 1.18-2.87/s with 5-10 s gaps.
- **Video control timeouts resolved.** Those service calls are themselves
  CanBePrefix+MustBeFresh fetches, starved by the same broken lookup and the
  congestion it caused. Video restored: 30.4 fps / 3830 kbps aggregate.

### 14.4 Still open

NFD remains ahead on video throughput (40.8 fps / 4898 kbps vs 30.4 / 3830).
The cache bug was real and large but is not the whole gap.

**Method note.** Six rounds inferred mechanisms from aggregate counters —
lookups, hits, entries, throughput — and six were wrong. The counters could
never have exposed this: a lookup that picks a random stale sibling and gives
up looks exactly like "a miss". The packet capture showed the selectors and
the versioned name structure in under a minute.

---

## Round 15 — ROOT CAUSE of the stack gap: ephemeral local port defeats loop prevention

Matched A/B under current conditions, with a packet capture on each arm:

| | ndn-fwd | NFD |
|---|---|---|
| video | 30.9 fps / 3887 kbps | **41.4 fps / 5066 kbps** |
| packets on the medium | **2866/s** | 2115/s |
| Interests | 133594 | 96044 |
| idle/ack | 62573 | 39481 |
| Interest:Data | 62.9:1 | 51.5:1 |

**ndn-fwd puts 35% more packets on a shared wireless medium while delivering
25% less video.** Unique Interests are nearly identical (11138 vs 10797), so
this is not extra demand — it is extra *copies* of the same Interests.

### 15.1 The copy count is quantised, which localises it exactly

| copies per Interest | ndn-fwd | NFD |
|---|---|---|
| mode | **12** (82% of nonces) | **9** (87%) |
| mean | 11.99 | 8.90 |

Exactly **3 extra copies**. With 4 nodes in full mesh, 9 = origin's 3 sends +
one clean re-forward round (3 peers x 2 others). The 3 extra are one additional
transmission per peer — and the capture shows precisely what they are:

```
NFD      .13 > .11/.12/.14         origin
         .11 > .12,.14             re-forward, EXCLUDES .13
         .12 > .11,.14             EXCLUDES .13
         .14 > .11,.12             EXCLUDES .13          = 9

ndn-fwd  .13 > .14                 origin
         .14 > .12,.11,.13   <-- sends it BACK to .13
         .12 > .14,.11,.13   <-- back to .13
         .11 > .12,.14,.13   <-- back to .13             = 12
```

**ndn-fwd forwards the Interest back to the node it came from.**

### 15.2 Why, in one line of code

`ndn-fwd/binaries/ndn-fwd/src/face_setup.rs`:

```rust
let local: std::net::SocketAddr = if peer.is_ipv4() {
    "0.0.0.0:0".parse().unwrap()      // ephemeral local port
```

Every configured `[[face]] remote = "192.168.1.x:6363"` binds an **ephemeral**
local port. Observed on the GCS:

```
persistent OUT: faceid=2  remote=192.168.1.11:6363   local=192.168.1.13:58437
on-demand  IN:  faceid=29 remote=192.168.1.11:40759  local=0.0.0.0:6363
```

So each peer occupies TWO face objects. An Interest from `.11` arrives on the
on-demand face (29); the `/muas` FIB nexthops are the persistent faces
(2, 3, 4); `nexthops_excluding(in_face=29)` excludes nothing from that set; the
Interest goes back out face 2 to `.11`.

NFD binds symmetrically (`local=udp4://192.168.1.13:6363`), so a peer's packet
matches the *existing* persistent face, `in_face` IS the face to that peer, and
exclusion works.

### 15.3 Impact and fix options

+33% Interest copies on a shared medium => +35% packets => ~30% less airtime
for video Data, which is the measured throughput gap. It also explains the
inflated idle/ack count: more frames to acknowledge.

1. **Symmetric port bind** (matches NFD). Bind pre-connected UDP faces to
   `:6363`. Needs `sockopt::bind_reuseport_udp` (already exists) since the
   listener holds `0.0.0.0:6363`, and the socket should be `connect()`ed so
   Linux prefers the 4-tuple match over the wildcard listener. Also requires
   the inbound demux to map a packet from `<ip>:6363` onto the existing
   persistent face instead of minting an on-demand one.
2. **Endpoint-based exclusion** in the strategy: exclude nexthops whose face
   remote IP equals the ingress face's remote IP — "never send an Interest back
   to the node it came from". Smaller and local to `multicast.rs`, but needs
   face-table access in the strategy, and conflates two forwarders sharing one
   host.

(1) is the correct architectural fix; (2) is the safer immediate mitigation.
Neither is implemented — this is a forwarding-semantics change and the session
had already destabilised the fleet once.

### 15.4 Method

Six rounds of counter-level inference produced six wrong mechanisms. The
answer came from `ndndump -v`: tracking ONE nonce across the mesh showed the
extra copies going back to the originator, and the face table then showed why
in a single line of setup code. **Capture packets before theorising.**

---

## Round 16 — the permanent fix: symmetric port + connected peer sockets

§15 identified the root cause (ephemeral local port splits each peer across two
face objects, so `nexthops_excluding(in_face)` misses one and Interests are
forwarded back to their origin) and shipped a mitigation. This is the repair.

Peer faces now bind the listener's port with `SO_REUSEADDR`/`SO_REUSEPORT` and
`connect()` to the peer. Symmetric source port means the neighbour recognises
the face it already has; the connected 4-tuple outscores the wildcard listener
so the peer's datagrams land on that face. Per-peer RX parallelism and socket
buffers are preserved.

**Verified on all four nodes:** exactly 3 UDP faces per node, one per peer,
every one `local=…:6363`, zero on-demand duplicates, zero bind errors.

### 16.1 Three things that had to be disproved or fixed, each by measurement

1. **The `EPIPE` warning that blocked this route is false.** `UdpFace`
   documented a connected UDP socket as wedging permanently after an ICMP
   port-unreachable. Measured against a real peer on Linux aarch64 AND macOS:
   `['ok','ECONNREFUSED','ok','ECONNREFUSED',…]` — one-shot per ICMP, and
   re-pointing the same socket at a live port succeeds. Not permanent on
   either platform.
2. **Those `ECONNREFUSED`s were the real hazard.** `handle_send_error` closes a
   face on any send error, so a neighbour restarting its forwarder would cost a
   route. ICMP-derived errors are now transient (logged, face kept) — correct
   independently of this change.
3. **The listener bound without `SO_REUSEPORT`.** Peer faces would have failed
   with `EADDRINUSE` and nodes would have come up with NO fabric. Caught by
   binding `:6363` beside the live forwarder BEFORE deploying.

### 16.2 A bug this introduced, and how it was caught

`udp-recvmmsg` is a DEFAULT feature, so Linux runs `recv_bytes_batched`, not
`recv_bytes_single`. Only the latter was patched. The batched path compares each
datagram's source against the peer — but a connected socket is filtered by the
kernel, which need not populate that source, so every datagram was dropped and
faces went silent on healthy links. Fleet telemetry fell from ~3.3/s to ~0.42/s.

The face-table check looked perfect throughout; only the traffic check exposed
it. **Patch the path that executes, not the path you happened to read.**

### 16.3 Measured effect, with its confound stated

| | before | after |
|---|---|---|
| copies per Interest | mean 11.99, mode 12 | **mean 2.37, max 4** |
| NFD reference | mean 8.90, mode 9 | — |

**Not a like-for-like comparison.** The "before" ran under 3-stream video
(2866 pkt/s); video is currently broken by an unrelated control-timeout fault,
so the "after" ran at 55 pkt/s. Fewer concurrent Interests means less flooding
overlap, and some of the drop belongs to the lighter load. The structural claim
that stands on its own is the face table: one face per peer, which is what made
the return-to-origin forwarding possible.

### 16.4 Open

* **Video control times out fleet-wide** — predates the socket work (first seen
  after an `admission_policy=admit-all` experiment was reverted, and not
  restored by rolling back to the known-good build). Blocks any matched
  throughput comparison against NFD.
* **iuas-02 telemetry sits at ~1.0/s** where iuas-01 runs 3.27/s clean. Its
  agent is healthy (0 errors, 36 routes, 3 faces). Node-04 also logs
  `morse_spi_probe failed`, so this may be hardware rather than forwarding.
* Nacks are fleet-wide (12-84 per face) on every node including healthy ones,
  so they are not the cause of the above.

### 16.5 Share the port only with our own listener

Peer faces bound `:6363` with `SO_REUSEPORT` whether or not their forwarder
listened there. `SO_REUSEPORT` admits any socket of the same user, so two
forwarders on one host, each with only `[[face]] remote = <hub>`, both bound
`127.0.0.1:6363` and connected to the hub: one 4-tuple, one on-demand face on
the hub, and the kernel delivered every reply to one of them. The other's
Interests were answered into the void (hub face `in: interests=7, out:
data=7`; device A `out: interests=1, in: data=0`; device B `in: data=7` for 6
Interests).

Now a peer face shares the port of its own forwarder's UDP listener (the
symmetric port above, unchanged for nodes that listen); without a listener it
binds an ephemeral port, and a `bind` port no listener holds is bound
exclusively. Regression test: `face_setup::tests::two_forwarders_on_one_ip_each_get_their_replies`
in ndn-fwd.
---

## Round 17 — found in simulation, now that the sim runs the fleet's code path

Until this round ndn-sim linked nodes with in-process `Internal` faces (no
NDNLPv2, local scope), bypassed ndn-fwd's config startup, and let the CS, LP
and SVS timers read the wall clock while the sim advanced virtual time. None of
rounds 1-16's bugs could appear there. ndn-sim now defaults node links to the
production UDP profile (LP reliability on, `Permanent`), boots nodes from
ndn-fwd TOML through `ndn_config::boot` (the functions ndn-fwd itself calls),
models each node's UDP socket demux (a peer face binds as
`ndn_config::boot::udp_peer_binding`, the one decision ndn-fwd also realises;
a listener mints an on-demand face for a source no face matches), and
`tests/fleet.rs` replays the fleet: four forwarders on a lossy shared
channel. Each of these bugs, when reintroduced, fails one of its assertions: LP
re-condemnation, config strategies not applied, a CanBePrefix+MustBeFresh CS
lookup that doesn't return the freshest version, and §15's ephemeral peer port
(two faces per neighbour; with the §15 same-node check in the strategy also
removed, the sim's capture shows the fleet's 12 wire copies per Interest, 9
with the symmetric binding). These defects were found and fixed in ndn-rs:

| Defect | Evidence | Fix |
|---|---|---|
| A retransmitted LP frame keeps its TxSequence, so acks for frames sent *before* the resend re-condemned it: one loss became `max_retries` resends plus a give-up for a frame the peer had received | throwaway repro: 3 copies, 2 duplicates, gave-up=1 for one loss | `UnackedEntry::evidence_floor`: only acks for frames sent after the latest copy count (NFD re-stamps TxSequence for the same effect) |
| Receiver dedup window of one RTO was shorter than the peer's resend (its RTO + up to one pump tick), so duplicates escaped and reached the PIT | per-frame LP trace: 67 of 130 duplicates escaped at gaps of ~244 ms | dedup window 2×RTO (reliability.rs `on_receive`) |
| LP MTU 1452 vs UdpFace `send_mtu` 1400: a 1401-1452 B frame took LpLinkService's re-fragment branch and its TxSequence was never on the wire, so it was only ever "repaired" by RTO | 1290 B telemetry: TxSequence 0 (1407 B) orphaned, RTO resent twice | LP MTU capped at `transport.send_mtu()` (engine.rs `run_face_sender`), as NFD fragments at `Transport::getMtu()` |
| Equal-cost nexthop order came from `HashMap` iteration, so WHICH `/muas` peer best-route used changed on every forwarder restart | seeded fleet run not reproducible | RIB emits nexthops in RIB order (rib.rs `effective_nexthops`) |
| ndn-sync compared a wall-clock `Instant` against a deadline it slept to on tokio's clock; under a paused clock the periodic Sync Interest was never sent, starving re-advertisement on lossy links | bisected to 7bee1514; ndn-sim CI red since 2026-07-06 | `ndn_sync::rt::Instant` is tokio's clock natively |
| CS freshness, LP RTO/dedup, congestion marking and reassembly timeout read the wall clock, not the engine Runtime | virtual-time runs never aged Data; LP timing host-speed dependent | all take the engine's Runtime clock (production unchanged: its clock is wall time) |
| `[[strategy]] strategy = "multicast"` (the documented short form) was rejected, and a malformed prefix silently became `/` | boot tests | bare names resolve to `/localhost/nfd/strategy/<name>`; bad prefixes are logged and skipped |

Fixed, and reproduced first: under `[security] profile = "default"` or
`"accept-signed"`, forwarded Data signed by a peer whose certificate was not
already cached was dropped after the pending-cert timeout. The engine builder
gave `default` a no-op CertFetcher (its comment said "the router wires a real
one"; nothing did) and `accept-signed` none, so no certificate Interest ever
left the forwarder. `ndn-sim/crates/ndn-sim/tests/data_path_security.rs` boots
`gcs` <-udp-> `relay` <-udp-> `uav` from ndn-fwd configs, `uav` signs telemetry
with an Ed25519 key and serves its cert: on the old builder the consumer got
nothing and the cert was never requested; the engine-level twin
(`ndn-engine/tests/data_path_cert_fetch.rs`) logged `validation: DROPPED —
cert fetch timed out` 4 s after `pending, queuing`. Four changes:

* The engine fetches the certificates its Data path needs, for every profile
  that validates (ndn-engine `cert_fetch.rs`): an Interest for the KeyLocator
  name from an internal face, through the FIB like any other Interest; the
  answering cert is validated on arrival. The fetch runs off the pipeline (the
  validator holds no fetcher), since awaiting it in the pipeline would block on
  the very cert Data it waits for. ndn-fwd's localhop validator uses the same
  fetcher (`ForwarderEngine::cert_fetcher`), replacing its own.
* A KeyLocator naming a KEY (`/<id>/KEY/<key-id>`, as ndn-cxx producers emit)
  is fetched with CanBePrefix + MustBeFresh, as ndn-cxx's
  CertificateFetcherFromNetwork does; the cert cache and the anchor lookup
  answer to a certificate's KEY name as well as its full name
  (`/<id>/KEY/<key-id>/<issuer>/<version>`). A full cert name is fetched exactly.
* `accept-signed` now means what its docs say, "signature only, no chain walk":
  the signature must verify against the signer's cert, whoever issued it. It
  used to walk to an anchor with a one-hop limit, which dropped any Data not
  signed directly by one of the node's own anchors. `default` always walks to
  an anchor; with none (no SecurityManager) it fails closed for key-signed Data.
* A self-signed cert verifies against the key it carries instead of waiting on
  a fetch for itself (it parked behind its own fetch until both timed out);
  under `default` a self-signed cert that is not an anchor is rejected at once.

A sim node now gets its SecurityManager the way ndn-fwd does:
`ndn_config::boot::load_identity` (`[security] identity` and the PIB's anchors)
or, with no identity, `boot::ephemeral_identity` (a fresh key that is its own
only anchor, so `default` drops everyone else's key-signed Data). ndn-fwd calls
both. The fleet runs `profile = "disabled"` and is unaffected.
`ndn-fwd/testbed/configs/ndn-fwd-dv.toml` has `profile = "accept_signed"`
(underscore), which is not a recognised value, so that config silently gets
full `default` validation.

Merged with the trust-consolidation line (2026-10): the data-path fetcher is
the one that line already had, `ndn_app::install_engine_cert_fetcher`
(installed after the engine is built by ndn-fwd and by any embedder whose
engine validates; the validation stage fetches off the pipeline through it),
so the engine-built
`ndn-engine/src/cert_fetch.rs` and its `ChainWalk` switch were dropped;
`accept-signed` is the validator's `accept_signed()` mode (the walk ends at the
verified signer). KEY-name KeyLocators resolve through the cert cache's key
index, and a self-signed certificate (cert-v2 or legacy key-named) verifies
against the key it carries. For a while the merged line ran `default` with no
SecurityManager signature-only (as `accept_signed`), contradicting the bullet
above, `SecurityProfile::Default`'s docs and its own startup log line.

**Owner decision (2026-10-19): `default` with no SecurityManager fails
closed.** It refuses everything it would have to validate: the engine builds
its validator with `Validator::refuse_without_anchors()`, so every Data from a
non-local face that names a signer is refused at once, before any certificate
fetch, with the final local refusal `untrusted-root`
(`TrustError::NoTrustAnchors`), while the trust context governing its name
holds no anchor. DigestSha256 Data still passes its digest check, local faces
stay unvalidated, and anchors added to the engine's validator later (or a
context adopted into its keyring) are honoured. The engine logs one WARN at
build. Anyone wanting less chooses `accept-signed` (signature only) or
`disabled` explicitly. ndn-fwd is unaffected in practice (it always has a
SecurityManager, ephemeral at worst); a config with no `[security]` table
still runs `disabled`, and the daemon now says so at startup.
