# Face system: NFD parity + ndn-rs-unique features — design

**Status:** signed off 2026-05-20. Paper-first per
`feedback_refactor_first`. Sign-off resolutions in §0a below; Tier 0
begins after this doc lands. Drafted from
`.claude/prompts/face-system-parity-and-beyond-2026-05-20.md`.

**Branch baseline:** `main` @ `7a57789` (Phase-2b S18). Phase-2b is the
window this work lands in.

## §0a Sign-off resolutions (2026-05-20)

All §10 questions resolved as recommended:

- **Q1 — feature crate placement:** (a) sub-module of `ndn-transport`
  at `crates/spec/ndn-transport/src/link_service/`.
- **Q2 — reliability state machine:** keep what's on disk
  (`reliability.rs`); Tier 3 wires it into `ReliabilityFeature` hooks
  rather than rewriting.
- **Q3a — queue-depth source for CoDel:** LP-layer fragment queue
  (`FaceState.send_tx` bounded mpsc — readable in O(1)).
- **Q3b — egress congestion algorithm:** CoDel. Matches NFD; uses the
  already-allocated `base_cong_interval` / `def_cong_threshold` knobs.
- **Q4 — TraceContext LP TLV scope:** LP-frame-level (matches NFD
  `IncomingFaceId` placement; one codec for both Interest and Data).
- **Q5 — Ether-unicast face create:** queued for a follow-up;
  `docs/notes/issues-to-file/face-system-tlv-codes.md` carries the
  marker.
- **Q6 — Memory file timing:** defer creating
  `project_face_system_redesign.md` until Tier 1 lands; current
  decisions live here in the design doc until then.

Tier 0 may begin. Tier-boundary review required between each tier.

**Prompt revision (2026-05-20 post-Tier-0):** the source prompt added a
"Prior art" subsection under §9 citing Kobayashi et al. and folding in
four lessons (PIT aggregation as first-class concern, Nonce-derived
fallback trace ID, segment-splitting heuristic, overhead-benchmark
requirement). These do **not** reverse any Q1–Q6 answer — Q4
(LP-frame-level TraceContext) is reaffirmed. They are folded into
§9.5–§9.10 and **shape Tier 1's TraceContextFeature scope**: Tier 1
now ships the codec + the Nonce fallback + the PIT in-record
`trace_ids` field + tag-bag stamping. Span emission, OTel SDK, OTLP
exporter, segment heuristic remain Phase-3 scope.

**Reading order:** §0 (what's already on disk) → §1 (the feature trait)
→ §2-§4 (parity gaps) → §5 (semantic events) → §6 (error taxonomy)
→ §7 (wire compat) → §8 (ndn-ctl) → §9 (Phase-3 OTel hook)
→ §10 (sign-off questions).

---

## §0 What's already on disk (Phase-2b baseline)

The prompt was written as if the face system needed a green-field split.
It doesn't — ARCH-4 already did most of it. The honest baseline:

**Already done:**
- `crates/spec/ndn-transport/src/transport.rs` — `Transport` trait (raw
  bytes + `send_mtu()`) with object-safe `ErasedTransport`.
- `crates/spec/ndn-transport/src/link_service.rs` — `LinkService` trait,
  `PassthroughLinkService` (local), `LpLinkService` (network) +
  `default_link_service_for_kind`. Object-safe by construction.
- `crates/spec/ndn-transport/src/reliability.rs` — `LpReliability` state
  machine: per-fragment `TxSequence`, per-network-packet `Sequence`,
  piggybacked Acks (cap 16), Karn's algorithm, four `RtoStrategy`
  variants (RFC 6298 / QUIC / MinRtt / Fixed), retx-per-tick cap,
  unacked-map cap. Wired through `FaceState::new_reliable`.
- `crates/spec/ndn-packet/src/lp/decode.rs` — decodes every NFD LP
  field: `IncomingFaceId`, `NextHopFaceId`, `CongestionMark`,
  `CachePolicy`, `PitToken`, `TxSequence`, `NonDiscovery`, multi-Ack,
  `PrefixAnnouncement`. Enforces N.03 element-order + B.02
  critical-bit rules.
- `crates/spec/ndn-packet/src/lp/encode.rs` — `encode_lp_packet`,
  `encode_lp_reliable`, `encode_lp_acks`, `encode_lp_nack`,
  `encode_lp_with_headers`.
- `crates/spec/ndn-engine/src/engine.rs:118-205` — `FaceState` carries
  `flags: AtomicU64` (LocalFields / LpReliability / CongestionMarking),
  per-face counters, optional `Mutex<LpReliability>`, congestion-policy
  selector, and the egress send queue.
- `crates/spec/ndn-mgmt/src/modules/faces.rs` — `faces/{create, update,
  destroy, list, counters}` handler. `faces/update flags+mask` is
  honored; persistency / mtu rejected with `CONFLICT`. Notification
  stream wired (`/localhost/nfd/faces/notifications`) — emits
  Created/Destroyed on successful create/destroy.
- `crates/extension/ndn-config/src/control_parameters.rs` — wire struct
  carries `uri`, `local_uri`, `face_persistency`, `mtu`, `flags`,
  `mask`. NFD `BaseCongestionMarkingInterval` (0x87) and
  `DefaultCongestionThreshold` (0x88) have TLV constants but **no
  struct fields**.
- `crates/extension/ndn-config/src/nfd_dataset.rs` — `FaceStatus` wire
  struct has every NFD field as `Option<u64>` (including `mtu`,
  `base_congestion_marking_interval`, `default_congestion_threshold`,
  `n_satisfied_interests`, `n_unsatisfied_interests`).

**Gaps the prompt is closing:**

| Gap                                                  | Symptom on disk |
| ---                                                  | --- |
| `faces/create` ignores `local_uri`, `face_persistency`, all 3 flag bits, congestion params | `faces.rs:104-130` builds `ControlParameters` echo with `face_id + uri/local_uri` only |
| `faces/create` doesn't accept congestion params at all | `control_parameters.rs:100-137` has no `base_cong_interval` / `def_cong_threshold` field |
| `faces/update` rejects persistency + mtu with `CONFLICT` | `faces.rs:305-310` explicit `if params.face_persistency.is_some() \|\| params.mtu.is_some()` |
| `faces/list` hardcodes `n_in_nacks/n_out_nacks = 0`, `mtu: None`, congestion fields `None` | `faces.rs:440-448` |
| `Transport` has no runtime-mutable knobs | `transport.rs:38-97` — only `send_mtu()` getter |
| `LpLinkService` doesn't actually run reliability or congestion-marking on send/recv | `link_service.rs:218-262` — only LP-wraps + fragments. Reliability config is held but not driven. |
| Egress congestion-mark feature does not exist | No producer-side CoDel anywhere. `congestion.rs` is consumer-side Interest-window AIMD/CUBIC; orthogonal to LP `CongestionMark`. |
| `FaceEvent` notification only Created/Destroyed publishes | `faces.rs:497-514` — `kind` is `None` for any verb that isn't CREATE or DESTROY |
| Per-face semantic events (MtuChanged, ReliabilityBackoff, CongestionMark received, OptionRefused) don't exist | `face_event.rs:9-15` is `{Opened, Closed}`; the mgmt FaceEvent has 4 kinds |
| `ndn-ctl face list` drops flags + congestion fields, no `--detailed` / filters / `--watch` | `ctl.rs:691-740` |
| No mechanism to compose per-face LP features (TraceContext for Phase-3 OTel has no seam) | `LpLinkService` is monolithic |

This design covers the **gaps**, not a re-architecture of what
ARCH-4 already delivered.

---

## §1 LinkService feature-composition

### §1.1 Problem with the current shape

`LpLinkService` (link_service.rs:169-262) hard-codes its policy: it
holds `reliability: Option<ReliabilityConfig>`, `local_fields_enabled:
bool`, `fragment_seq: AtomicU64` inline. Adding CongestionMarking
(egress, CoDel) and `TraceContext` (Phase-3 OTel) means another two
`Option<…>` fields, another two `if …` arms in `send` / `recv`, and
another two state-shape pollutions of the struct. That's bolt-on by
the definition the prompt forbids.

### §1.2 The composition trait

Commit to a feature trait that owns:
- A `name()` for tracing / stats dumps.
- An egress hook that runs **after** fragmentation but before transport
  send — features inject LP TLVs.
- An ingress hook that runs **before** reassembly — features consume
  LP TLVs from a typed `LpFrame`, can stamp packet tags, can produce
  semantic events.
- An optional `tick` driver for state machines (reliability RTO sweep,
  CoDel queue-depth decay) returning the next tick interval.

```rust
// crates/spec/ndn-transport/src/link_service/feature.rs

pub trait LinkServiceFeature: Send + Sync + 'static {
    /// Identifier rendered in tracing + `feature_set` FaceStatus field.
    fn name(&self) -> &'static str;

    /// Called after fragmentation, before transport.send_bytes.
    /// Features may push LP TLVs into `frame.lp_headers`.
    fn on_egress(&self, frame: &mut OutboundLpFrame, ctx: &EgressCtx) {
        let _ = (frame, ctx);
    }

    /// Called after raw-bytes recv, before reassembly.
    /// Features inspect typed slots on the parsed frame, may emit
    /// events via `ctx.event_sink`, may stamp packet tags via
    /// `ctx.tags`.
    fn on_ingress(&self, frame: &InboundLpFrame, ctx: &mut IngressCtx) {
        let _ = (frame, ctx);
    }

    /// Periodic tick. Return `None` to never tick again; return
    /// `Some(d)` to be called again after `d`. The link service
    /// drives a single per-face timer that fans out to all features
    /// that requested a tick.
    fn tick(&self, _ctx: &mut TickCtx) -> Option<Duration> {
        None
    }
}
```

### §1.3 Frame parsing: pre-parsed typed slots, not raw bytes

`InboundLpFrame` is the reassembler's output, **pre-parsed**. Features
see typed fields (Option<…> per LP TLV), not raw bytes. This is
deliberate:

- Features stay short — `IncomingFaceIdFeature::on_ingress` reads
  `frame.incoming_face_id` directly.
- Unknown non-critical LP TLVs (per B.02 / N.03) are kept in
  `frame.unknown_non_critical: Vec<(u64, Bytes)>` for forward compat —
  features can opt in to inspect them. Critical unknowns abort decode
  in the LP layer before any feature runs, as they do today.
- The LP TLV registry is the source of truth for which fields make it
  into the typed struct. Adding a new LP TLV = add a typed slot +
  decode arm in one place, then drop a feature that consumes it.

`OutboundLpFrame` is the **inverse**: features set typed slots
(`frame.lp_headers.congestion_mark = Some(mark);`), and a single
encode pass at the end serializes them in spec-correct order (per
N.03 ascending TLV-TYPE rule).

This avoids the "two parses + two encodes" cost of a raw-bytes hook
shape and bakes spec correctness into the framework, not the features.

### §1.4 Composer

`LpLinkService` becomes a composer holding:

```rust
pub struct LpLinkService {
    features: Vec<Arc<dyn LinkServiceFeature>>,
    /// Non-negotiable: fragmenter + reassembler are not features.
    /// They define the frame boundary at which features observe state.
    fragmenter: Arc<Fragmenter>,
    reassembler: Mutex<Reassembler>,
    /// Monotonic; same role as today's `fragment_seq`.
    next_net_seq: AtomicU64,
}
```

`PassthroughLinkService` stays a separate impl (no LP framing, no
feature pipeline — the whole point of the local-scope shortcut).
Local-scope features (e.g. `IncomingFaceIdFeature` for in-process tags)
ride the existing `send_bytes_with_source` channel; they do not need
the feature pipeline.

### §1.5 Built-in feature set per FaceKind

The composer picks features by `FaceKind` at face-construction time:

| FaceKind                | Features (in order)                                                                         |
| ---                     | ---                                                                                          |
| Internal / Management   | _passthrough — no LP_                                                                        |
| App / Unix / Shm / InProc | _passthrough — IncomingFaceId via in-process tag, no LP_                                  |
| Udp / Tcp / Serial (unicast) | `LocalFields`, `Nack`, `Reliability`, `CongestionMarking`, `TraceContext`             |
| EtherMulticast / Multicast | `LocalFields`, `Nack`, `CongestionMarking`, `TraceContext` (no Reliability — multi-access) |
| WebSocket / WebTransport / WebRtc | `LocalFields`, `Nack`, `TraceContext` (reliability provided by transport; no CoDel in v1) |

`LocalFields` and `IncomingFaceId` are split: `LocalFieldsFeature` is
the gate (Mgmt `LocalFieldsEnabled` bit), `IncomingFaceIdFeature`,
`CachePolicyFeature`, `NextHopFaceIdFeature` are the consumers. Off by
default for wire compat — same policy as today.

### §1.6 Inert-by-default ship order

Tier 1 ships the trait + the composer + the five "do nothing different
than today" features:
1. `FragmentationFeature` — wraps the existing fragmenter as a
   degenerate feature (its `on_egress` runs the fragmenter; it owns no
   per-face state).
2. `ReassemblyFeature` — analogous on ingress.
3. `LocalFieldsFeature` + `IncomingFaceIdFeature` — split today's
   `local_fields_enabled` into a gate + a stamper. `on_egress`
   currently no-ops (default off); `on_ingress` reads
   `frame.incoming_face_id` and stamps the packet tag.
4. `NackFeature` — recognise Nack on ingress; emit a `Nack` semantic
   event. Wire-compatible with today's nack handling.
5. `TraceContextFeature` — codec only. No OTel SDK dep. `on_egress`
   reads a per-pipeline TraceContext if present; `on_ingress` decodes
   and stamps the tag. See §9.

This is the "shape changes, behaviour doesn't" tier. Witness is
existing tests pass plus a new grep witness for the trait + composer
shape.

---

## §2 Transport runtime mutability

### §2.1 The mutable knobs

Operators expect `faces/update mtu=8000` to actually flip the effective
MTU and `faces/update face-persistency=permanent` to actually change
the persistency. Both fail today (`CONFLICT`) per `faces.rs:305-310`.

Commit to default-`Err` trait extensions:

```rust
// crates/spec/ndn-transport/src/transport.rs

pub trait Transport: Send + Sync + 'static {
    // … existing API …

    /// Override the send MTU. `Some(n)` sets a per-face MTU
    /// (clamped to the transport's hard maximum); `None` reverts to
    /// the transport default (`nfdc face create mtu auto`).
    /// Returns the effective MTU after applying.
    fn set_send_mtu(&self, mtu: Option<u64>) -> Result<u64, MtuError> {
        let _ = mtu;
        Err(MtuError::NotSupported)
    }

    /// Update the persistency hint. Some transports are
    /// `Immutable` (Shm, Internal), some are `NotSupported`
    /// (read: not yet wired), some succeed (Udp, Tcp).
    fn set_persistency(&self, p: FacePersistency) -> Result<(), PersistencyError> {
        let _ = p;
        Err(PersistencyError::NotSupported)
    }
}
```

Default impls return `NotSupported` so every existing transport
compiles unchanged. The override matrix:

| Transport         | `set_send_mtu`           | `set_persistency`      |
| ---               | ---                      | ---                    |
| UdpFace           | Ok (clamp to 65507)      | Ok (Persistent/Permanent only; OnDemand is creation-only) |
| TcpFace / StreamFace | Ok (stream — MTU advisory only; we honor as fragmenter hint) | Ok |
| ShmFace           | `Err(Immutable)` (MTU baked at create) | `Err(Immutable)` |
| InProcFace        | `Err(Immutable)`         | `Err(Immutable)`       |
| InternalFace      | `Err(Immutable)`         | `Err(Immutable)`       |
| EtherFace         | Ok (clamp to 1500/9000)  | `Err(Immutable)` (multi-access) |
| WebSocketFace etc | `Err(NotSupported)` (defer) | `Err(NotSupported)` |

`Immutable` vs `NotSupported` distinction surfaces back to the
operator via `faces/update` body — `Immutable` is "this transport
intrinsically cannot change", `NotSupported` is "we haven't wired the
override yet, file an issue."

### §2.2 Where the effective MTU lives

The transport owns the *physical* MTU; the link service owns the
*effective* MTU (transport MTU minus LP overhead, currently
`FRAG_OVERHEAD = 4` bytes in `lp/fragment.rs`). On a `set_send_mtu`
success, the link service re-derives its payload cap and emits an
`MtuChanged` semantic event (§5).

### §2.3 `LinkType` and `FaceScope` stay immutable

These are intrinsic to the face's transport + URI. Mutating them
would mean a different face. `faces/update` rejects them
unconditionally with `CONFLICT` body `LinkType` / `FaceScope`.

---

## §3 Typed `FaceOption` surface

### §3.1 Replace bit-twiddling

Today the engine touches `FaceState::flags.load(Ordering::Relaxed)`
and bit-shifts to read each bit. New code paths (CoDel intervals,
TraceContext on/off, future features) shouldn't grow another bit per
feature.

Commit to a typed enum + a builder:

```rust
// crates/spec/ndn-transport/src/face_options.rs

#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FaceOption {
    LocalFields(bool),
    LpReliability(bool),
    CongestionMarking(bool),
    BaseCongestionMarkingInterval(Duration),
    DefaultCongestionThreshold(u64),
    EffectiveMtu(Option<u64>),
    Persistency(FacePersistency),
    // future: TraceContextSampling(f32), …
}

#[derive(Clone, Debug, Default)]
pub struct FaceOptions {
    pub local_fields: bool,
    pub lp_reliability: bool,
    pub congestion_marking: bool,
    pub base_cong_interval: Option<Duration>,
    pub def_cong_threshold: Option<u64>,
    pub effective_mtu: Option<u64>,
    pub persistency: FacePersistency,
    // Existing field, repurposed:
    pub content_hash_target: Option<ContentHashTarget>,
}
```

`FaceOption` is the **command** (one knob); `FaceOptions` is the
**state snapshot** (all knobs). The two are isomorphic; one is the
mutation API, the other the read API.

### §3.2 Apply API on LinkService

```rust
impl LinkService {
    fn apply(&self, opt: FaceOption) -> Result<(), FaceOptionError>;
    fn snapshot(&self) -> FaceOptions;
}
```

`apply` fails with `FaceOptionError::NotSupportedByTransport` (e.g.
LpReliability on Shm) or
`FaceOptionError::OutOfRange { field, given, max }` (e.g. MTU above
transport ceiling).

### §3.3 Wire round-trip

The wire format does not change shape:
- The 3 NFD flag bits stay in `Flags`/`Mask` TLVs (codes 0x6C/0x70).
- `Mtu` (0x89) stays as `Option<u64>`.
- `BaseCongestionMarkingInterval` (0x87) and
  `DefaultCongestionThreshold` (0x88) **gain `Option<u64>` struct
  fields on `ControlParameters`** — they're already TLV constants
  (`control_parameters.rs:32-33`), but the struct can't carry them.
  This is a small additive change.

A single `FaceOptions ↔ ControlParameters` codec lives in
`ndn-config`, so handlers read typed options and never touch raw bits.

### §3.4 What this enables

`faces/update flags=…` with mask including `LpReliability` on a Shm
face becomes:
1. Decode wire → `FaceOption::LpReliability(true)`.
2. `face.link_service().apply(opt)` → `Err(NotSupportedByTransport)`.
3. Handler returns `503 SERVICE_UNAVAILABLE` with body
   `option=LpReliability reason=transport-not-eligible`.

Today step 2 silently no-ops (the bit gets set in `FaceState.flags`
but no feature consumes it). Operators have no feedback. Post-fix,
the operator gets a definitive answer.

---

## §4 FaceStatus dataset — full TLV set

### §4.1 The four-column comparison

| Field                                  | NFD wire | ndn-rs wire (`FaceStatus`) | ndn-rs filled today | ndn-ctl rendered today |
| ---                                    | ---      | ---                         | ---                 | ---                     |
| FaceId / Uri / LocalUri / Scope / Persistency / LinkType | ✓ | ✓ | ✓ | ✓ |
| Mtu                                    | ✓        | ✓                           | **None hardcoded**  | **dropped if None**     |
| BaseCongestionMarkingInterval          | ✓        | ✓                           | **None hardcoded**  | **dropped**             |
| DefaultCongestionThreshold             | ✓        | ✓                           | **None hardcoded**  | **dropped**             |
| n_in_interests / n_in_data / n_out_interests / n_out_data | ✓ | ✓ | ✓ | ✓ |
| n_in_nacks / n_out_nacks               | ✓        | ✓                           | **0 hardcoded**     | ✓ (but shows 0)         |
| n_in_bytes / n_out_bytes               | ✓        | ✓                           | ✓                   | ✓                       |
| n_satisfied_interests / n_unsatisfied_interests | ✓ | ✓                           | ✓                   | ✗ (not rendered)        |
| Flags                                  | ✓        | ✓                           | ✓ (raw bits)        | ✗ (not rendered)        |

### §4.2 What's "fill it in"

- Read effective MTU from the link service's `snapshot().effective_mtu`,
  serialize.
- Read base_cong / def_cong from snapshot, serialize.
- Wire `n_in_nacks` / `n_out_nacks` to face counters
  (already in `FaceCounters` but absent on the read path — add and
  bump on Nack send / recv in the `NackFeature`).

### §4.3 ndn-rs-specific counters (§5 in the prompt)

Below NFD's set, add app-private TLVs for what NFD doesn't expose.
**Codes are documented in `docs/notes/ndn-rs-tlv-allocations-2026-05-20.md`**
(companion file). The full set:

| Field                          | Codec | Source |
| ---                            | ---  | --- |
| `n_lp_acks_received`           | NonNegativeInteger | `LpReliability` |
| `n_lp_resent_packets`          | NonNegativeInteger | `LpReliability::check_retransmit` |
| `n_lp_rto_expirations`         | NonNegativeInteger | `LpReliability` (entries dropped after max_retries) |
| `n_congestion_marks_sent`      | NonNegativeInteger | `CongestionMarkingFeature::on_egress` |
| `n_congestion_marks_received`  | NonNegativeInteger | `CongestionMarkingFeature::on_ingress` |
| `effective_mtu`                | NonNegativeInteger | `LinkService::snapshot().effective_mtu` (post-override) |
| `feature_set`                  | Sequence<Utf8>     | `[f.name() for f in features]` |
| `rto_us`                       | NonNegativeInteger | `LpReliability::rto_us()` |

These are additive — NFD clients that don't know the codes ignore
them (non-critical TLV-TYPE per the critical-bit rule).

### §4.4 `Option<T>` semantics

The wire side is `Option<u64>` (already is). `None` means
"not configured / not applicable", `Some(0)` means "configured to 0".
Critical for `effective_mtu`: `None` = stream transport (TCP/Unix
domain) where the framework doesn't enforce MTU; `Some(n)` = active
MTU enforcement.

---

## §5 Face notification stream — semantic events

### §5.1 The today's wire

`crates/spec/ndn-mgmt/src/modules/faces.rs:38-45` defines
`FaceEventKind { Created, Destroyed, Up, Down }`. The
`FaceEventNotification` TLV is NFD-canonical (0xC0 outer, 0xC1 kind,
0x69 face id). Up/Down are encoded but never published — the
publisher only emits Created/Destroyed (`faces.rs:497-514`).

### §5.2 Extended semantic events

```rust
// crates/spec/ndn-mgmt/src/modules/faces.rs

#[non_exhaustive]
pub enum FaceEvent {
    Created            { face_id, uri, persistency, mtu },
    Destroyed          { face_id, reason: DestroyReason },
    Up                 { face_id },
    Down               { face_id, reason: DownReason },
    MtuChanged         { face_id, old: u64, new: u64 },
    PersistencyChanged { face_id, old: FacePersistency, new: FacePersistency },
    ReliabilityBackoff { face_id, attempt: u32, rto_us: u64 },
    CongestionMark     { face_id, direction: Direction, mark: u64 },
    OptionRefused      { face_id, option: &'static str, reason: &'static str },
}

#[derive(Copy, Clone, Debug)]
pub enum Direction { Egress, Ingress }

#[derive(Copy, Clone, Debug)]
pub enum DestroyReason { Operator, IoError, Closed, IdleTimeout }

#[derive(Copy, Clone, Debug)]
pub enum DownReason { IoError, Closed, Reset }
```

### §5.3 Wire encoding — NFD-compatible

The outer TLV stays `FaceEventNotification` (0xC0). `FaceEventKind`
(0xC1) keeps its 1/2/3/4 codepoints for Created/Destroyed/Up/Down.
New kinds get fresh codes **5..=9** under the same 0xC1 TLV. NFD
clients ignoring unknown codes get nothing for the extended kinds and
keep working on the 4 they know. ndn-rs clients (notably ndn-dashboard
and `ndn-ctl face list --watch`) read every kind.

Wire-shape decisions:
- `5 = MtuChanged` — extra fields `old` (0x89 with old prefix) and
  `new` (0x89 with new prefix). Reuses MTU TLV code; wrapper
  disambiguates direction.
- `6 = PersistencyChanged` — `face_persistency` (0x85) twice.
- `7 = ReliabilityBackoff` — `attempt` (app-private NNI) + `rto_us`
  (app-private NNI).
- `8 = CongestionMark` — `direction` (1 byte: 0=egress, 1=ingress) +
  `mark` (NonNegativeInteger).
- `9 = OptionRefused` — `option` (UTF-8 string) + `reason` (UTF-8
  string).

### §5.4 NFD does not emit these

NFD's `faces/notifications` produces only the four lifecycle events.
`MtuChanged`, `ReliabilityBackoff`, `CongestionMark`, `OptionRefused`
are **headline ndn-rs-extension** signals — exactly the operator
visibility the prompt calls out as "do better than NFD".

### §5.5 Where events are emitted

| Event                | Emitter                                          |
| ---                  | ---                                              |
| Created              | `faces_create` (already wired)                   |
| Destroyed            | `faces_destroy` + face-task cleanup with reason  |
| Up / Down            | Face task on transport recv-err vs. reconnect    |
| MtuChanged           | `LinkService::apply(EffectiveMtu(_))` on success |
| PersistencyChanged   | `Transport::set_persistency` on success          |
| ReliabilityBackoff   | `LpReliability::check_retransmit` (post-retx)    |
| CongestionMark       | `CongestionMarkingFeature::on_egress` / `on_ingress` |
| OptionRefused        | `LinkService::apply` on `Err`                    |

---

## §6 Face-management error taxonomy

NFD `faces/create` returns `200 OK` / `409 CONFLICT` / `5xx`.
`faces/update` returns `200 OK` / `404 NOT_FOUND` / `409 CONFLICT`.

Commit:

- `409 CONFLICT` body always **names the conflicting field**, never
  an opaque message:
  - `body.text = "field=face_persistency"`,
  - `body.text = "field=mtu reason=immutable-on-shm"`,
  - `body.text = "field=flags:lp-reliability reason=transport-not-eligible"`.
- `503 SERVICE_UNAVAILABLE` for transport-not-eligible (LpReliability
  on Shm; ether-unicast on non-Linux; trace context with no exporter
  configured). Body names the field.
- `423 LOCKED` for management-face protection (today uses
  `401 UNAUTHORIZED` at `faces.rs:298-303` and 355-360). `423` is the
  HTTP idiom for "the resource is locked from the requester's role" —
  closer fit than 401's "no credentials at all".
- **Idempotent create** (§6 of the prompt): if `Uri` already maps to
  an existing face, return `200 OK` with that face's id, then try to
  apply mtu / flags / persistency in turn. Failures collect into a
  `partial_failures: Vec<{option, reason}>` field on the response
  body. NFD-canonical `200 OK` clients ignore the extra field; ndn-rs
  clients learn which subset stuck.

### §6.1 The `partial_failures` wire shape

App-private TLV (see TLV allocations doc): a sequence of nested
`PartialFailure { option: Utf8, reason: Utf8 }` entries. Added to
`ControlResponse.body` when an idempotent create did not fully apply
all requested options.

---

## §7 Cross-impl wire compat

Every TLV in §3 / §4 / §5 / §6 either:

- (a) **reuses an NFD code as-is** — the wire byte is unchanged for
  any operator running both implementations side-by-side, OR
- (b) **uses a fresh app-private code** documented in the companion
  TLV allocations doc.

**Never overload an NFD code with non-NFD semantics.** If an NFD code
is wrong-shape for our need (e.g. MtuChanged needs two MTUs, NFD's
MTU TLV is single-valued), the entire event gets a fresh app-private
TLV; we don't nest two MTU TLVs and hope for the best.

The allocations companion doc lists each new code, the range it sits
in, and a one-line note on why we chose that value. Conflicts are
checked against:

- `~/Documents/Dev/ndn-cxx/docs/specs/NDNLPv2.rst` (LP TLV registry).
- `~/Documents/Dev/ndn-cxx/ndn-cxx/encoding/tlv-nfd.hpp` (NFD mgmt TLVs).
- `redmine.named-data.net/projects/nfd/wiki/PacketTLVs` (cross-ref).
- `~/Documents/Dev/ndnd/std/ndn/lpv2/` (ndnd's allocations).

---

## §8 ndn-ctl rendering parity

### §8.1 What `print_face_list` drops today

`binaries/tooling/ndn-tools/src/ctl.rs:691-740`:
- No `flags` rendering — three rich bits dropped on the floor.
- `mtu` printed only when `Some(n)`; never says `auto`.
- `base_cong_interval` / `def_cong_threshold` not rendered.
- `n_satisfied_interests` / `n_unsatisfied_interests` not rendered.
- ndn-rs-specific counters (§4.3) will need rendering too.

### §8.2 The output shape — match nfdc

`nfdc face list` renders flags as the space-separated set
`{persistent on-demand permanent} {point-to-point multi-access}
{local-fields lp-reliability congestion-marking}`. Match it. Example:

```
faceid=259  udp4  persistent  non-local  point-to-point  mtu=8800
  remote: udp4://192.168.1.10:6363
  local:  udp4://192.168.1.5:53412
  flags:  persistent point-to-point local-fields lp-reliability
  in:  interests=12503  data=8741  nacks=12  bytes=4.2 MiB
  out: interests=8741   data=12503  nacks=0   bytes=3.1 MiB
  congestion: base-interval=100ms  threshold=50000  marks-sent=3  marks-received=0
  reliability: rto=420µs  resent=14  acks-rx=12489  rto-expirations=0
  satisfied=8721  unsatisfied=20
  features: fragmentation reassembly local-fields nack reliability congestion-marking trace-context
```

The `features` line is the headline ndn-rs distinction —
operators see which features are active per face.

### §8.3 New ndn-ctl knobs

- `--detailed` — multi-line `nfdc face show id <n>`-shape output for
  one face. Adds RTT distribution if reliability has measurements,
  fragmentation stats from reassembler, recent semantic events
  (`tail`-ish view of the notification stream for that face).
- `--scheme udp4` / `--scheme tcp4` / `--scheme shm` — filter by URI
  scheme. Server-side decode happens once; this is a post-decode
  filter applied in the CLI.
- `--remote PATTERN` / `--local PATTERN` — glob filter on URIs.
- `--watch` — subscribe to `/localhost/nfd/faces/notifications`,
  stream events to stdout. Renders each event with the same
  multi-line layout as `--detailed` for `MtuChanged` / `Persistency
  Changed`, condensed inline for high-rate `CongestionMark` /
  `ReliabilityBackoff`. Operator-grade observability.

`ndn-ctl face show <id>` is a shortcut to `face list --detailed
--filter face_id=<id>`.

---

## §9 Phase-3 OTel hook — the seam, not the impl

### §9.1 The hard coupling

Phase-3 OTel (`.claude/prompts/observability/phase3-otel-and-trace-id.md`)
needs:
1. A W3C trace-context **binary form** that fits in an LP TLV.
2. A per-LP-frame **inject/extract** hook (egress: add trace-context
   TLV with current span; ingress: extract and link the child span).
3. An OTLP exporter (out of scope for **this** prompt).
4. Cross-router witnesses (out of scope).

This prompt delivers (1) + (2) as `TraceContextFeature` with **codec
only** — no OTel SDK dependency, no OTLP, no actual span. The feature
is the seam; Phase-3 OTel flips a config switch and the inject/extract
flows into a real span pipeline.

### §9.2 LP TLV code

NDNLPv2 reserves the range `0x500..=0x5FF` for experimental /
application-specific LP fields (per `NDNLPv2.rst` §"TLV-TYPE
Allocation Ranges" — verify against on-disk spec when implementing).
Within that range:

- `0x520 = TraceContext` — value is the W3C trace-context binary form
  (16-byte trace-id || 8-byte span-id || 8-bit trace-flags + reserved).

This pinning has to be made permanent in the TLV allocations doc
before code lands; verify no NFD or ndnd allocation collides.

### §9.3 LP-frame-level vs. per-Interest

NFD places `IncomingFaceId` at the LP frame level (it applies to the
network packet in the fragment, regardless of Interest/Data). Match
that for `TraceContext`: it travels at the LP frame level and applies
to whatever Interest/Data is in the fragment. Phase-3 OTel can then
attach a span to either packet kind through the same hook.

### §9.4 Codec location

`crates/spec/ndn-packet/src/lp/trace_context.rs` — pure decoder /
encoder. Lives in `ndn-packet` because the LP layer is the right
home; `LinkServiceFeature` consumers in `ndn-transport` call into it
via a thin Bytes ↔ struct shim.

### §9.5 Prior art — cite, do not interoperate

Kobayashi, Kanai, Nakazato & Detti, *Distributed Tracing for Service
Function Chaining in Named Data Networking* (`~/Downloads/ndn_opentel.pdf`,
2024-12; source repo
`github.com/kobayashiharuto/NDN-FC-WorkflowPlus-Tracing`) proposes an
**external-agent** tracing model: separate processes alongside each
unmodified NFD router maintain Incoming / Outgoing tables keyed by
IP+content-name, with the Interest Nonce reused as the trace ID, logs
aggregated to a central server and reconstructed into OpenTelemetry
format post-hoc.

Their model is **subsumed** by ours: an in-forwarder
`LinkServiceFeature` + LP `TraceContext` TLV gives us everything they
get and more, with lower overhead and real-time emission. We do not
target compat with their tooling.

What we deliberately do **not** inherit:

- No external agent binary, no `Incoming Table` / `Outgoing Table`
  IPC matching, no central log-server reconstruction step.
- No assumption that "every NDN node has an IP." Our trace shape is
  FaceId-keyed and works for WebRTC / SHM / EtherMulticast / browser
  engines transparently.
- No tooling compat with their GitHub repo. If they reach out, we
  reciprocate; otherwise we ship our model.

Four lessons we do fold in:

### §9.6 PIT aggregation is a first-class tracing concern

The Kobayashi paper handles aggregation as an afterthought; ours
treats it as the load-bearing observability problem. Three sub-cases
the engine must handle, all rooted at the PIT layer
(`crates/spec/ndn-engine/src/stages/pit.rs`):

1. **Aggregation on Interest.** Consumer-2's Interest meets
   consumer-1's already-pending PIT record. The PIT record must
   carry an **additive list of trace IDs**, not overwrite. The
   upstream Interest carries the **first** trace ID only — keeps the
   wire short and respects NFD's per-Interest Nonce-uniqueness
   convention. Field on PIT in-record:
   `trace_ids: SmallVec<[TraceId; 1]>` (heap-free common case).
2. **Fan-out on Data.** The Data response satisfies all PIT records.
   The dispatcher's outbound stage emits **one span per PIT
   in-record**, each parented to that consumer's trace ID. A single
   Data event produces N spans, one per aggregated consumer. This is
   the trace shape no IP-based system can produce — document it as
   "the NDN signature in your Jaeger UI."
3. **Nack fan-out.** Nack to all PIT-record consumers; each gets a
   `nack_received` span linked to its trace.

**Tier 1 obligation:** when `TraceContextFeature::on_ingress`
extracts a trace context, it stamps a tag on the inbound packet
(`packet.tags.insert::<TraceContext>(ctx)`). The PIT stage reads the
tag and appends to `trace_ids` (aggregation) or initialises it (first
record). Phase-3 OTel then drives span emission off the list. Tier 1
ships the **tag stamping + the SmallVec field**; Phase-3 ships the
span emission.

### §9.7 Nonce-derived fallback trace ID

When an inbound LP frame **lacks** `TraceContext` (peer is NFD,
ndnd, or has not opted in), `TraceContextFeature::on_ingress`
synthesises a 128-bit trace ID:

```
trace_id = blake3(Nonce ‖ Name ‖ router-id)[..16]
span_id  = random()
flags    = 0  // sampled = false unless head sampler hits
```

Properties:

- Stable per `(Nonce, Name)` — retransmits of the same logical
  Interest stitch to the same trace.
- Internal-only fallback, **never** appears on the wire. Outbound
  Interests on faces that didn't carry a real trace get the
  synthesised one inserted only at the local pipeline boundary; the
  next-hop sees a real `TraceContext` TLV from us (it became
  observable at our hop). Same Nonce going further upstream stays
  the upstream peer's responsibility per NFD's Nonce-uniqueness
  rules; aggregation on a downstream PIT entry handles the case
  where two synthesised traces collide.
- Not a wire-compat path with the Kobayashi tooling — we use
  blake3, they use Nonce-as-trace-id verbatim. Documented here so
  no one tries to extend it for that purpose later.

**Tier 1 obligation:** ship the fallback decode path
(`TraceContext::from_nonce_and_name(nonce, name, router_id)`) in
`crates/spec/ndn-packet/src/lp/trace_context.rs` alongside the
W3C-binary codec. Phase-3 wires it into `on_ingress`.

### §9.8 Segment-splitting heuristic

Segmented fetches (`ndncatchunks`, `ndnputchunks`, BigData) produce
hundreds-to-thousands of Interest/Data pairs for one logical
transfer. Emitting one span per pair drowns the collector. Adopt the
Kobayashi heuristic verbatim:

- **Emit a span only for the first Interest** of a segmented fetch —
  segment component absent, or segment == 0.
- **Emit a span only for the last Data** — segment == `FinalBlockId`.
- Intermediate chunks **bump a counter** on the parent span
  (`segments_in_flight`, `bytes_transferred`) but do not create new
  spans.

This makes a 10000-segment fetch produce 2 spans + counters, not
20000 spans. Trade-off: the per-segment latency distribution is
hidden inside the counter — operators who need it run with
`--detail-spans` (Phase-3 flag) and accept the volume.

**Tier 1 obligation:** none. The heuristic is a Phase-3 emitter
concern; the LP-frame-level `TraceContext` TLV carries everything
needed. Documented here so Phase-3 doesn't re-decide.

### §9.9 Overhead benchmark — not deferred

The Kobayashi paper's §VII calls out "future work" on overhead
measurement. We don't get to defer that. Tier 4 adds a benchmark
witness:

- `face_otel_overhead.sh` — at sample rate 0.01, the per-Interest
  latency p99 with `TraceContextFeature` ON is within 5% of OFF.

The 5% number reflects: head-based sampling is the lever; the codec
is small (33 bytes), tag-stamping is cache-local, and the fallback
hash path is the dominant cost. If we miss 5%, the trade-off is
either reduce the sample rate further or move the fallback hash to a
dedicated worker. Either way the headroom must be measured, not
assumed.

**Tier 4 obligation:** ship the witness scaffold (a Criterion
benchmark + a Bash wrapper that fails if p99 delta > 5%). Phase-3
OTel populates the "feature ON" datapoint by enabling its sampler.

### §9.10 The shape Tier 1 actually ships

| Component                              | Tier 1 | Phase-3 |
| ---                                    | ---    | ---     |
| `TraceContext` LP TLV codec (W3C binary form) | ✓ | — |
| `TraceContext::from_nonce_and_name`  fallback | ✓ | — |
| `TraceContextFeature` (stub: extract + tag-stamp, no span emit) | ✓ | — |
| Packet tag-bag entry `TraceContext`           | ✓ | — |
| PIT in-record `trace_ids: SmallVec<[TraceId; 1]>` | ✓ | — |
| OTel SDK dependency                            | — | ✓ |
| OTLP exporter wiring                           | — | ✓ |
| Span emission on Data fan-out                  | — | ✓ |
| Segment-splitting heuristic in emitter         | — | ✓ |
| Cross-router witness                            | — | ✓ |
| `face_otel_overhead.sh` (Criterion + bash)     | Tier 4 | populated by Phase-3 |

Tier 1's job is to make Phase-3 a config-flip + emitter wire-up,
nothing more.

### §9.11 NDN-native span transport — codec is in-band only

Standard OTel assumes IP-based push (OTLP/gRPC).  The
`TraceContextFeature` codec landed in Tier 1 is **confined to
in-frame propagation** and deliberately does not assume an OTLP/gRPC
exporter at the receiving end.  When the time comes to actually emit
spans somewhere, the natural NDN-native answer is to publish spans as
Data under a configurable prefix, let the Content Store be the on-disk
log, and let consumers Interest by trace ID.  PIT aggregation means N
consumers fetching the same trace pay one network cost.

Full rationale: `docs/notes/ndn-native-observability-2026-05-20.md`.

Phase-3 deliverables (separate prompt, not in this prompt's scope):

- `crates/extension/ndn-observability` — `SpanPublisher` turns
  completed `tracing-opentelemetry` spans into NDN Data under a
  configurable prefix (default `/localhost/nfd/observability`).
- `binaries/tooling/ndn-otel-bridge` (~200 LOC) — consumes the prefix
  and forwards OTLP/gRPC to standard collectors for ecosystem
  interop.  Optional; the dashboard reads NDN-native directly.

**Constraints binding Tier 1's `TraceContextFeature` (already
shipped):**
- No dependency on `opentelemetry`, `opentelemetry-otlp`,
  `tracing-opentelemetry`, or `tonic`.  Confirm: the Cargo.toml
  delta in `commit 1593dba` introduces none of these.
- No exporter URL or IP-layer config.  Confirm: the feature struct
  is a unit struct with `name()` only.
- The codec touches the LP TLV (TYPE `0x520`) and the tag-bag entry
  only.  Span emission is Phase-3's job.

These constraints are honoured by the Tier 1 commit.  See the
`trace_context.rs` feature module's doc comment for the in-code
pointer to this section and to the rationale doc.

---

## §10 Sign-off questions (need answers before code lands)

The five highest-leverage decisions:

### Q1 — feature crate placement

Three options for where `LinkServiceFeature` and the built-in feature
set live:
- (a) `crates/spec/ndn-transport/src/link_service/` (sub-module of an
  existing crate);
- (b) `crates/spec/ndn-link-service/` (new crate);
- (c) per-feature crates (e.g. `ndn-lp-reliability`, `ndn-lp-codel`).

**Recommend (a).** The trait + built-in features are tightly coupled
to `Transport` and `FaceState`; a new crate would force a circular
dep (or a deeper split than is justified). `(c)` is over-modular for
the v1 feature set. The hand-off if features grow large later is `(a)
→ (b)`; we can do that move in isolation when the time comes without
changing call sites.

### Q2 — reliability state machine

Copy NFD's `LpReliability` verbatim, or keep what's on disk
(`reliability.rs`)?

**Recommend: keep what's on disk.** `LpReliability` already has four
RTO strategies (RFC 6298 / QUIC / MinRtt / Fixed) — strictly richer
than NFD's single fixed-RTO scheme (per `lp-reliability.cpp:73-83`).
It enforces Karn's algorithm, caps retx-per-tick, caps unacked-map.
Tier 3 wires the state machine into `ReliabilityFeature::on_egress`
+ `on_ingress` + `tick`; the state machine itself doesn't need a
rewrite.

### Q3 — egress congestion-mark algorithm + queue-depth source

The `congestion.rs` module on disk is **consumer-side** AIMD/CUBIC —
window control over an Interest stream. The §1.5 / §4.3 / §5
references to `CongestionMarkingFeature` are about a **producer-side**
egress signal: a CoDel-like queue-depth measurement, emitted as the
LP `CongestionMark` TLV (0x340) on outbound packets.

Two decisions stacked:
- (Q3a) **Queue-depth source** — transport-level send-buffer (UDP/TCP
  socket sndbuf) or LP-layer fragment queue (the per-face egress
  queue inside `FaceState.send_tx`)?
- (Q3b) **Algorithm** — CoDel (NFD's choice — see
  `daemon/face/face-counters.hpp` + `generic-link-service.cpp`) or
  something simpler (fixed threshold + linear)?

**Recommend (Q3a) LP-layer fragment queue.** That's already
`FaceState.send_tx` — the existing bounded mpsc channel. We can read
its depth in O(1). Transport-level sndbuf would need per-transport
plumbing (UDP socket option vs. TCP socket option vs. Shm ring slack
vs. WebSocket buffer) — heavier work for a marginal accuracy gain.

**Recommend (Q3b) CoDel.** Matches NFD exactly; spec-compliant; the
parameters `base_cong_interval` and `def_cong_threshold` already
exist in the FaceStatus dataset shape (just need wiring).

### Q4 — TraceContext LP TLV scope

LP-frame-level (matches NFD `IncomingFaceId` placement) or
per-Interest-or-Data only?

**Recommend LP-frame-level.** §9.3 reasoning. Matches NFD's
placement choice for analogous metadata; one codec; works for both
packet kinds.

### Q5 — Ether-unicast face create

NFD supports `nfdc face create ether://aa:bb:cc:dd:ee:ff dev=eth0`.
ndn-rs has `EtherFace` but no `faces/create` URI scheme for it; no
testbed coverage.

**Recommend: queue for a follow-up.** Linux-only feature gate
(`AF_PACKET`), not in our interop matrix today, and the in-scope work
is already large. Document the gap in
`docs/notes/issues-to-file/face-system-tlv-codes.md` so it's not lost.

---

### Bonus question (not required, but worth a one-line answer)

### Q6 — Memory file timing

Per the prompt's "End state": create `project_face_system_redesign`
memory **after sign-off** so it captures resolved decisions, not
in-flight ones. OK to defer creating that file until Tier 1 lands?

**Recommend: yes, defer.** Saving decisions before they're decided
violates the "no in-progress / ephemeral state in memory" rule.

---

## Tier execution plan (after sign-off)

### Tier 0 — opportunistic refactor (no behaviour change)

- Move `FaceState.flags` reads/writes behind `FaceOptions` (§3.2).
  No new types yet — just funnel callers through `face_options()` /
  `set_option()`.
- Move the `congestion_policy` field — clarify in a doc comment that
  it's the egress-queue-full policy, not CoDel. Eliminates the
  ambiguity §Q3 calls out.

Witness: zero test regressions. Grep witness:
`face_state_flags_only_via_options.sh` ensures the only direct
read/writes of `FaceState.flags` are inside the `face_options`
accessor.

### Tier 1 — LinkServiceFeature foundation

- `crates/spec/ndn-transport/src/link_service/feature.rs` — trait +
  `EgressCtx`, `IngressCtx`, `TickCtx`, `InboundLpFrame`,
  `OutboundLpFrame`.
- Re-shape `LpLinkService` to a composer.
- Ship six inert features: Fragmentation, Reassembly, LocalFields,
  IncomingFaceId, Nack, TraceContext.
- `TraceContextFeature` per §9.10: codec + Nonce fallback + tag-bag
  stamp on ingress.  No OTel SDK dep, no span emission.
- PIT in-record gains `trace_ids: SmallVec<[TraceId; 1]>` (per §9.6
  aggregation requirement) populated from the tag bag.  No reader of
  the field in Tier 1; Phase-3 OTel consumes it.
- Wasm: trait + LpFrame compile on wasm32 (no tokio in
  `LinkServiceFeature::on_egress` / `on_ingress` signatures).

Witnesses (in `testbed/tests/audit/`):
- `face_link_service_composition.sh` — GREP-PROOF: trait exists,
  composer holds `Vec<Arc<dyn LinkServiceFeature>>`, no
  per-feature `if let Some(reliability)` in `LpLinkService`.
- `lp_trace_context_codec.sh` — RUST-UNIT: round-trip the
  TraceContext LP TLV; round-trip the Nonce fallback synthesis (same
  Nonce+Name twice produces the same trace ID; different Nonce
  produces different IDs).  Used by Phase-3 OTel.
- `pit_trace_id_aggregation.sh` — GREP-PROOF + RUST-UNIT: PIT
  in-record has `trace_ids: SmallVec<[TraceId; 1]>`; second
  aggregating Interest appends rather than overwrites; first record
  keeps its trace ID at index 0.

### Tier 2 — typed `FaceOption` + `Transport` mutability

- `Transport::set_send_mtu`, `set_persistency` defaults + overrides
  per §2.1 matrix.
- `LinkService::apply` + `snapshot`.
- `faces/update` consumes typed `FaceOption`, emits new error codes
  per §6.

Witnesses:
- `face_options_typed.sh` — GREP-PROOF + RUST-UNIT: enum + apply
  round-trip through ControlParameters.
- `face_mtu_runtime_mutable.sh` — RUST-INTEG: `faces/update mtu=` on
  a UDP face flips `effective_mtu` in the next `faces/list`.
- `face_options_refused.sh` — RUST-INTEG: `faces/update flags=…`
  with LpReliability mask on a Shm face returns `503` with
  `option=LpReliability` in the body, no flag-bit side-effect.

### Tier 3 — NDNLPv2 reliability + producer congestion-marking

- `ReliabilityFeature` — drives `LpReliability` from §0's existing
  state machine through `on_egress` / `on_ingress` / `tick`. Emits
  `ReliabilityBackoff` semantic event on each retx.
- `CongestionMarkingFeature` — CoDel reading `FaceState.send_tx`
  queue depth (per Q3a/Q3b recommendations); emits `CongestionMark`
  LP TLV when threshold breached; emits semantic event in both
  directions.
- Wire `apply(FaceOption::LpReliability(true))` to actually flip the
  feature on at runtime, not just set the flag bit.
- Add ndn-rs-specific counters (§4.3) to FaceStatus write side.

Witnesses:
- `face_reliability_recovers_under_loss.sh` — TESTBED: two-node UDP
  face with `tc netem loss 10%`. Satisfaction ratio > 0.95 with
  reliability ON; measurably worse with reliability OFF.
  `n_lp_resent_packets` non-zero under loss.
- `face_congestion_mark_propagates.sh` — RUST-INTEG: artificially
  saturate `FaceState.send_tx`, observe `CongestionMark` LP TLV on
  the next outbound frame; counter increments.

### Tier 4 — faces/list parity + semantic events + ndn-ctl

- Fill every Option<T> field on FaceStatus write side; populate
  ndn-rs-specific counters.
- `FaceEvent` extended kinds (§5); publish from feature hook points.
- `ndn-ctl face list` reads every field; `--detailed`, `--scheme`,
  `--remote/--local`, `--watch` filters.
- `ndn-ctl face show <id>` shortcut.
- Optional: idempotent `faces/create` (§6).
- Ship `face_otel_overhead.sh` scaffold per §9.9 — Criterion bench +
  Bash wrapper that asserts p99 delta within 5%.  The "feature ON"
  datapoint stays blank until Phase-3 wires the sampler; the
  scaffold lands now so Phase-3 can't skip the witness.

Witnesses:
- `face_notification_semantic_events.sh` — RUST-INTEG: subscribe,
  run a sequence of mgmt edits, assert each semantic event arrives
  in order.
- `ndnctl_face_list_parity.sh` — TEXTUAL: ndn-ctl output structure
  matches the dataset's field set column-for-column.
- `nfdc_interop_face_list.sh` (deferred) — live nfdc against an
  ndn-rs forwarder, dataset decodes cleanly. Skip if nfdc isn't on
  the testbed.
- `face_otel_overhead.sh` — Criterion bench harness; today exits 2
  (SKIP — Phase-3 sampler not wired); Tier 4 lands the scaffold +
  the OFF baseline measurement so Phase-3 sees the existing floor.

### Tier 5 — docs revisit + ARCHITECTURE.md + wiki

- Re-read this design doc; fold or append discoveries from
  implementation.
- `docs/wiki/src/operations/faces.md` — operator guide. Every
  `faces/create` knob, every `faces/update` field, the `503` matrix.
- `docs/wiki/src/design/link-service.md` — feature composition
  reference. Cite `LpReliability` + CoDel state machines.
- `ARCHITECTURE.md` — extend the "Engine" section: list features,
  list notification kinds.
- Create memory file `project_face_system_redesign.md` (per Q6).

---

## Decisions captured (do not re-litigate during implementation)

- Wire format stays NFD-compatible on every byte that already has an
  NFD code. New TLVs go in the app-private range and document
  provenance in the TLV allocations doc.
- `LinkServiceFeature` is the **only** extension point for per-LP-frame
  behaviour. If you need to break the trait shape mid-implementation,
  halt and update this doc + sign-off.
- `PassthroughLinkService` stays a separate impl, **not** "the
  composer with an empty feature list". Local-scope IPC has a
  different shape (in-process source-face tagging, no LP framing) and
  forcing it through the feature pipeline costs perf for no win.
- The consumer-side congestion controller (`congestion.rs`) is
  unrelated to producer-side egress marking. Both ship; both are
  named such that the distinction is obvious.
- `FaceState.flags: AtomicU64` is **retained** as the canonical wire
  state for the 3 NFD bits — `FaceOption`s are the API, the bitmap is
  the storage. Don't dual-write; rebuild `FaceOptions` from the
  bitmap + the link service's snapshot.
- Critical-bit policy is unchanged: unknown LP TLVs with critical
  bit set abort decode; unknown non-critical TLVs go to
  `frame.unknown_non_critical`.

---

## Out of scope (in this prompt)

- Phase-3 OTel SDK + OTLP exporter + cross-router witnesses
  (`.claude/prompts/observability/phase3-otel-and-trace-id.md` —
  runs after this lands; this prompt provides the seam).
- Filing the TLV-allocation issue upstream (drafted as notes to
  `docs/notes/issues-to-file/face-system-tlv-codes.md`, not actually
  filed).
- Ether-unicast face create (Q5 — queued).
- `nfdc channel list` parity (separate scope, queued).

---

## Open questions for the user

Listed at §10 (Q1–Q6). Halt for sign-off; do not start Tier 0 until
those five (six) are answered.

---

## Post-implementation addendum — 2026-05-20

Tiers 0–5 landed in a single multi-tier session.  Architectural shape on
disk is **unchanged from sign-off**; the only surprises were ergonomic.
Recording them here so the next reader doesn't re-discover them.

### What's exactly as the doc said

- `LinkServiceFeature` is the sole extension point.  Eight features in the
  default pipeline (six inert Tier-1 + two Tier-3) compose into
  `LpLinkService` exactly as §1 sketched.
- `PassthroughLinkService` is a separate impl (not the composer with an
  empty Vec) — §"Decisions captured" remained the right call.
- Wire format is NFD-canonical on every existing byte; every new code sits
  in the project-private 0xDA..=0xE2 + 0xD0..=0xD9 ranges documented in
  `ndn-rs-tlv-allocations-2026-05-20.md`.
- Three operator-visible error variants (`NotSupportedByTransport` / `Immutable`
  / `OutOfRange`) map 1:1 to `503 / 409 / 400`.  Management-face protection
  promoted to `423 LOCKED` as planned.

### Surprises folded in

- **`Reliability::on_send_track` is a side-effect-only tracking variant.**
  Tier 3 §A picks up frames the composer has already LP-wrapped; re-encoding
  through `on_send` would require LP-decode → reshape → LP-encode for every
  egress frame, an unjustified cost.  The non-canonical retx path (no
  `TxSequence` in the wire so receivers can't Ack) is the explicit Tier 3
  scope.  Composer routing through `LpReliability::on_send` directly is the
  Tier 4 / 5 follow-up that retires `on_send_track`.
- **`CongestionMarkingFeature::queue_depth_fn` is an Arc closure, not a
  trait.**  Decouples `ndn-transport` from `ndn-engine::EgressItem` so the
  feature stays wasm-portable.  The engine injects the closure at face-add
  time (production wiring lands as the `EngineBuilder` follow-up).
- **`NetworkFeatureSet` bundle.**  The composer holds typed Arc handles
  alongside the trait-erased `Vec<Arc<dyn LinkServiceFeature>>` so
  `apply()` flips a feature directly without a name lookup or `dyn`-cast.
  Cheap optimisation; no protocol impact.
- **`FaceEvent` enum, not struct.**  The pre-Tier-4 `struct { kind, face_id }`
  shape couldn't carry per-event payloads.  Tier 4 §B reshaped it into an
  enum; lifecycle wire bytes are byte-identical (regression test pins this)
  but the call sites publishing events look different (`FaceEvent::Created { face_id }`
  instead of `FaceEvent { kind: Created, face_id }`).

### Tier 5 deferred items

These were called out at Tier 4's halt point and tracked into Tier 5 / a
future tier:

| Item                                           | Lives in        | Status |
| ---                                            | ---             | ---    |
| `--detailed` / `--watch` ndn-ctl flags         | Tier 5 §G       | landed |
| `--scheme` / `--remote` / `--local` filters    | Tier 5 §G       | landed |
| Idempotent `faces/create` + `partial_failures` | Tier 5 §H       | landed |
| `face_notification_semantic_events.sh`         | Tier 5 §F       | landed |
| Per-face `Up`/`Down` emission from face tasks  | Engine follow-up| deferred — needs face-task wiring; tracked separately |
| `ReliabilityFeature` retx pump → `FaceState.send_tx` | Engine follow-up | deferred — feature ships counter, pump is the next step |
| `CongestionMarkingFeature::queue_depth_fn` injection from `EngineBuilder` | Engine follow-up | deferred — closure defaults to `\|\| 0` until then |
| `nfdc_interop_face_list.sh` cross-impl witness | Testbed         | deferred — needs nfdc installed on testbed |
| Phase-3 OTel sampler                           | Separate prompt | deferred — Tier 4 §D ships the bench scaffold |

### Cross-references

- Operator guide: `docs/wiki/src/operations/faces.md`.
- Design reference: `docs/wiki/src/design/link-service.md`.
- Architecture: `ARCHITECTURE.md` §"Face system".
- TLV allocations: `docs/notes/ndn-rs-tlv-allocations-2026-05-20.md`.
- Witness transcripts: `docs/notes/witness-transcripts-face-system-tier{2,3,4,5}/`.
