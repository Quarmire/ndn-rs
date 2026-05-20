# ndn-rs TLV allocations — face-system extension

Companion to `face-system-design-2026-05-20.md`. Provisional. Codes
**not** registered upstream yet — they are draft choices verified
against on-disk NFD / ndn-cxx / ndnd allocations to avoid collisions
inside ndn-rs's interop matrix. A separate notes-to-file at
`docs/notes/issues-to-file/face-system-tlv-codes.md` drafts the
registry submission for after sign-off.

## Range strategy

| Range            | Use                                                        | Source                                      |
| ---              | ---                                                        | ---                                         |
| `0x000..=0x0FF`  | Core packet TLVs — already allocated, **never reuse**     | `ndn-cxx/encoding/tlv.hpp`                  |
| `0x100..=0x2FF`  | Routing / NLSR / ChronoSync — already allocated           | NLSR repo, NDN-Tools, ndnd                  |
| `0x300..=0x3FF`  | NDNLPv2 — already allocated                                | `ndn-cxx/docs/specs/NDNLPv2.rst`            |
| `0x400..=0x4FF`  | NDN-NAC / NDN-MPS / NDNCERT — partially allocated         | ndn-cxx, NDNCERT spec                       |
| `0x500..=0x5FF`  | **LP application-specific / experimental** — our seam      | NDNLPv2 §"TLV-TYPE Allocation Ranges"       |
| `0xC0..=0xCF`    | NFD mgmt — FaceEventNotification (0xC0), FaceEventKind (0xC1) | `ndn-cxx/mgmt/nfd/face-event-notification.hpp` |
| `0xD0..=0xDF`    | **ndn-rs mgmt extensions** — our seam                      | ndn-rs project-private; verify no collision |

The two ndn-rs-private seams are `0x500..=0x5FF` (LP-layer) and
`0xD0..=0xDF` (NFD mgmt-layer). All new codes below sit in those
ranges; all are subject to change before code lands.

## LP-layer codes

### `0x520 — TraceContext` (LP TLV)

- **Value:** 33 bytes. W3C Trace-Context binary form:
  - 16 bytes trace-id (random, big-endian)
  - 8 bytes parent span-id (random, big-endian)
  - 1 byte trace-flags (bit 0 = sampled; others reserved 0)
  - 8 bytes timestamp (microseconds since face's epoch — included so
    receivers can compute single-hop latency without a separate
    timestamp TLV)
- **Direction:** symmetric — appears on Interest and Data LP frames.
- **Criticality:** even (non-critical). Receivers that don't know
  the code skip it; receivers that know it extract the context and
  link the child span.
- **Site of consumption:** `TraceContextFeature::on_ingress` in
  `ndn-transport`, codec lives at
  `crates/spec/ndn-packet/src/lp/trace_context.rs`.
- **Collision check:** NDNLPv2.rst reserves `0x500..=0x5FF` for
  experimental / application-specific use; `0x520` is unused in
  `ndn-cxx`, `NFD`, `ndnd` as of 2026-05-20 (grepped manually).
- **Rationale:** picks the **middle** of the experimental range so
  there's symmetric headroom for related codes (e.g. a future
  baggage TLV at `0x521`).

### `0x522 — BaggageItem` (LP TLV) — reserved, not implemented

Reserved for Phase-3 OTel baggage (W3C baggage spec) so we don't have
to renumber later. **Not** wired in this prompt.

## NFD mgmt-layer codes

### FaceEventKind extensions (under `FaceEventKind = 0xC1`)

Existing values from `ndn-cxx`:
- `1 = Created` (kept)
- `2 = Destroyed` (kept)
- `3 = Up` (kept)
- `4 = Down` (kept)

New values, **same parent TLV `0xC1`**:
- `5 = MtuChanged`
- `6 = PersistencyChanged`
- `7 = ReliabilityBackoff`
- `8 = CongestionMark`
- `9 = OptionRefused`

NFD clients reading kind > 4 either ignore the entire notification
(strict-mode) or pass it through opaquely (permissive-mode); ndn-rs
clients decode the new kinds.

### `0xD0 — OldMtu` / `0xD1 — NewMtu` (FaceEvent payload)

Used inside `MtuChanged` event body:
- `0xD0` — old MTU (NonNegativeInteger).
- `0xD1` — new MTU (NonNegativeInteger).

Rationale: NFD's `0x89 = Mtu` is single-valued; emitting two `0x89`s
in the same event body is ambiguous. The pair `0xD0`/`0xD1`
disambiguates.

### `0xD2 — OldPersistency` / `0xD3 — NewPersistency` (FaceEvent payload)

Inside `PersistencyChanged`. Same reasoning as the MTU pair: NFD's
`0x85 = FacePersistency` is single-valued.

### `0xD4 — ReliabilityAttempt` (FaceEvent payload)

NonNegativeInteger. Attempt count (1, 2, 3, …) at the moment the
backoff event was emitted. Inside `ReliabilityBackoff`.

### `0xD5 — Rto` (FaceEvent payload)

NonNegativeInteger. Current RTO in microseconds at backoff time.
Inside `ReliabilityBackoff`. (Distinct from anything in NFD's mgmt
namespace.)

### `0xD6 — MarkDirection` (FaceEvent payload)

1 byte. `0 = egress`, `1 = ingress`. Inside `CongestionMark`.

### `0xD7 — Mark` (FaceEvent payload)

NonNegativeInteger. The congestion-mark value carried on the
LP-layer `CongestionMark` (NFD `0x340`) — duplicated into the event
for the convenience of subscribers who don't decode LP. Inside
`CongestionMark`.

### `0xD8 — OptionName` / `0xD9 — RefusalReason` (FaceEvent payload)

UTF-8 strings. Inside `OptionRefused`.

## FaceStatus extension TLVs (under the existing dataset segment)

Append at the end of the existing FaceStatus inner TLV list. NFD
clients stop reading at the last code they know; ndn-rs clients
continue.

### `0xDA — NLpAcksReceived`

NonNegativeInteger. Count of LP `Ack` TLVs received on this face.

### `0xDB — NLpResentPackets`

NonNegativeInteger. Count of LP packets retransmitted (per
`LpReliability::check_retransmit` returning a non-empty Vec).

### `0xDC — NLpRtoExpirations`

NonNegativeInteger. Count of LP packets dropped after `max_retries`
exceeded.

### `0xDD — NCongestionMarksSent`

NonNegativeInteger. Egress mark emissions
(`CongestionMarkingFeature::on_egress` mark-emit path).

### `0xDE — NCongestionMarksReceived`

NonNegativeInteger. Ingress observations of NFD `0x340`
CongestionMark.

### `0xDF — EffectiveMtu`

NonNegativeInteger. Post-override MTU at the LinkService layer
(transport MTU minus LP overhead, minus any per-face override).
Distinct from NFD's `0x89 = Mtu` which is the transport's raw MTU.

### `0xE0 — FeatureSet`

Nested sequence of `0xE1` — `FeatureName` (UTF-8 string).
Renders as `[fragmentation, reassembly, local-fields, …]` — the
headline ndn-rs distinction in face-list rendering.

### `0xE2 — RtoMicros`

NonNegativeInteger. Current RTO in microseconds (mirrors the
reliability state machine's `rto_us`). Renders as `rto=420µs`.

## ControlParameters extensions

Two new struct fields on `ControlParameters` in
`crates/extension/ndn-config/src/control_parameters.rs`:

- `pub base_cong_interval: Option<u64>` — uses existing
  `tlv::BASE_CONG_INTERVAL = 0x87` (NFD code, already a constant in
  the file). Microseconds.
- `pub def_cong_threshold: Option<u64>` — uses existing
  `tlv::DEF_CONG_THRESHOLD = 0x88` (NFD code, already a constant).

**These reuse NFD codes 1:1.** No new TLV-TYPE assignment needed —
just struct fields + encode/decode arms.

## PartialFailures (for idempotent `faces/create` body)

### `0xE4 — PartialFailures`

Nested sequence of `0xE5 — PartialFailure` entries.

### `0xE5 — PartialFailure` (nested)

- `0xD8 — OptionName` (UTF-8, reused from FaceEvent layer)
- `0xD9 — RefusalReason` (UTF-8, reused)

Reusing `0xD8` / `0xD9` across event payload and partial-failures
payload is intentional — they're the same semantic field
("which option, what error"), and the parent TLV (`0xC0 FaceEvent
Notification` vs `0x65 ControlResponse`) disambiguates.

## Collision audit checklist (run before merging Tier 1)

For each new code listed above, grep:
- `~/Documents/Dev/ndn-cxx/ndn-cxx/encoding/tlv-nfd.hpp`
- `~/Documents/Dev/ndn-cxx/ndn-cxx/encoding/tlv.hpp`
- `~/Documents/Dev/ndn-cxx/docs/specs/NDNLPv2.rst`
- `~/Documents/Dev/NFD/daemon/mgmt/`
- `~/Documents/Dev/ndnd/` (full tree; the Go side has its own codes)
- `~/Documents/Dev/ndn-svs/` (sync — separate code range mostly,
  but verify)

If any code conflicts, pick the next available in the same range and
update this doc. Do not silently re-use a conflicting code.

## Provisional caveat

Every code in this document is **provisional** until the registry
issue (see `docs/notes/issues-to-file/face-system-tlv-codes.md`,
to be drafted) lands or until ndn-rs ships v0.1.0 with these codes
baked in. Pre-v0.1.0 we may renumber if we discover a collision; the
single source of truth for then-current codes is the code itself
(`tlv-type` modules in `ndn-config` and `ndn-packet`).
