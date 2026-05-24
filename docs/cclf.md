# CCLF — content-aware, density-suppressed forwarding

`ndn-strategy-cclf` (`crates/ndn-strategy-cclf`) implements **CCLF** (Chowdhury,
Khan & Wang, ICN '20): a forwarding strategy for broadcast wireless / MANETs
that elects forwarders by *content connectivity* rather than picking a unicast
next hop. It is a research-derived extension — it plugs into the `Strategy`
seam and never forks the forwarder.

The decision is a single pure kernel shared verbatim by the native engine and
the embedded forwarder, mirroring the `ndn-fwd-core` / `ndn-crypto-core`
conformance-pinning pattern. The math is `no_std` (+`alloc`); state and I/O live
in thin adapters.

## The algorithm

For each Interest a node computes:

- **Content Connectivity Score (CCS)** — a per-prefix measure of how well this
  node has historically returned content under the prefix:
  `CCS_j = (D_j + Σ_desc D_i) / (I_j + Σ_desc I_i)`, EMA-smoothed (α = 0.125,
  6 s window) and rolled up over the namespace subtree. A node on the path to
  (or holding) the content scores high; a node that only emits Interests stays
  low. (`cltree.rs`.)
- **Location Score (LS)** — optional: `1 − Dist(n,d)/max(Dist(n,d), Dist(p,d))`,
  rewarding geographic progress toward the destination. (`geo.rs`.)
- **Weight** `w = β·CCS + (1−β)·LS` (β = 1 ⇒ CCS-only, the default and the
  paper's documented graceful degradation when no position fix is present).
- **Election timer** `t = T/w`, jittered uniformly over `[0.5t, 1.5t]`. Higher
  quality forwards first; lower-quality nodes wait, then **cancel on overhear**.
- **Density suppression** `p = min(K·n, 1)` (K = 0.12): independently of the
  timer, suppress with probability proportional to the neighbor count `n`, so a
  dense neighborhood thins its forwarders and an isolated node (n = 0) always
  forwards. (`election.rs`.)

## Neighbor count is a network-layer signal

`n` is the count of distinct **NDN-named** neighbors — *not* a MAC/host address
count. In a mobile / monitor-mode / connectionless-broadcast setting, link-layer
identity rotates, spoofs, and churns, so a density built on it is fragile and
manipulable. Instead a neighbor counts when its signed presence is observed at
the network layer, keyed by node name, aged by freshness, scoped **per egress
radio** (`neighbors.rs`). A `face` here is a *local* radio, never a remote-host
identity.

Presence is learned the airtime-efficient way: **piggybacked on forwarded
traffic** via the A-LAL presence header (below), so density rides existing
packets for free. Dedicated beacons are only a fallback for an idle node.

## A-LAL — the Ad-hoc Link Adaptation Layer

Three **non-critical** experimental NDNLP TLVs (peers without A-LAL ignore
them; `crates/ndn-packet/src/lp/al_lal.rs`):

| Header | TLV-TYPE | Carries |
| --- | --- | --- |
| Presence | `0x0360` | the forwarding node's encoded `Name` (network-layer neighbor identity → density) |
| Previous-hop location | `0x0362` | 12-byte `GeoFix` (→ Location Score) |
| Data (destination) location | `0x0364` | 12-byte `GeoFix` (→ Location Score) |

These codes are **ndn-rs-experimental, not NDN-standard.** The `AlalFeature`
(`crates/ndn-transport`) splices presence onto LP-wrapped egress frames and, on
ingress, hands the extracted `(face, name)` to a sink the app wires to the
strategy's neighbor observer — after trust-schema validation, which is the
app's responsibility. The feature is composed into every network face but is
**disabled by default** (both hooks early-return), so it adds nothing until
configured.

## Overhear-cancel — the broadcast-storm defense

The timer election is only useful if a node that loses the race actually stays
quiet. When a node has a `ForwardAfter` (the elected delay) pending and
overhears a neighbor forwarding the *same* Interest instance, it must cancel.
Forwarders preserve the nonce, so the overheard copy arrives as a **duplicate
nonce**; the engine's PIT stage sets `PitEntry.forward_cancelled` on that path,
and the `ForwardAfter` timer task checks it on wake and skips the redundant
transmission (`ndn-store`, `ndn-engine`). The flag defaults false, so
immediate-forward strategies (best-route, multicast) are unaffected.

## Architecture

```
            cclf_elect()  ← pure kernel: CCS, LS, n → ForwardAfter | Suppress
           /            \
  CclfStrategy        Cclf<F>
  (native, async)     (embedded, sans-IO)
  Mutex state         RefCell state
  ForwardingAction    ForwardAction
```

Both adapters observe Interests/Data to maintain CCS, count named neighbors per
egress radio for density, and emit a jittered scheduled forward (or a
suppression). The kernel is identical; only the platform plumbing differs.

## Selecting CCLF

CCLF registers as `/localhost/nfd/strategy/cclf/v=1`. Set it per-prefix through
the standard strategy-choice management protocol, the same as any other
strategy. It is signal-aware but degrades cleanly: with no signals it elects on
CCS alone, and with no neighbors observed it forwards without suppression.

## Scope and status

Implemented and witnessed (`testbed/tests/audit/nc22`–`nc25`):

- CCS / C-L tree, Location Score, density suppression, timer election (kernel).
- Engine overhear-cancel seam.
- Native and embedded strategy adapters.
- A-LAL wire TLVs + the presence-piggyback `LinkServiceFeature`.

Native A-LAL wiring: `CclfStrategy::new()` installs the process-global A-LAL
ingress sink (`trace_context` pattern) routing observed presence into its own
per-radio neighbor table — no downcast or engine seam needed. End-to-end (egress
splice → ingress extract → decode → neighbor count) is pinned by
`native::tests::alal_presence_feeds_strategy_neighbor_count`.

Operator wiring (`binaries/ndn-fwd`, `cclf` build feature):

- `[cclf] presence_name = "/ndn/<node>"` — the node advertises this as its
  network-layer identity (`CclfStrategy::advertise_presence`), so neighbors count
  it for density. Unset → the node observes neighbors but is not itself counted.

Location Score: per-Interest PL/DL A-LAL headers are decoded into
`StrategyContext::extensions` (`PrevHopLocation` / `DataLocation`); the native
election computes LS from them plus this node's `signals.node()` position and
weights it with CCS at β = 0.5. With no fix present it is CCS-only (β = 1) — the
paper's documented default. The egress side attaches PL/DL via the same global
presence/position seam.

Idle-fallback beacon: the per-face engine send loop drives
`AlalFeature::due_beacon()` on its tick; a face silent for the configured
interval emits an (app-supplied, signed) beacon wire via `set_beacon`.
Piggybacked presence covers active faces, so the beacon only fires on a
genuinely idle face; disabled (interval 0) by default.
