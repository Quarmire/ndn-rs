# NDN spec scrape and witness replacement plan

Date: 2026-05-27

This note records a fresh pass over the NDN Project specifications index and the
linked protocol documents, then maps that surface against ndn-rs's current
audit tracker. It intentionally treats grep-only witnesses as provisional: a
grep can prove that a string is absent, but it cannot prove protocol behavior.

## Source map

The upstream index at <https://named-data.net/project/specifications/> is the
entry point. The index itself was last updated on 2020-07-04, while some linked
specifications are newer; for example, the current Packet Format v0.3 page was
last updated on 2026-02-27. The index groups specifications into:

- General protocol: packet format, NDNLPv2, namespace scope control, naming
  conventions, Wi-Fi Direct.
- Auto-configuration: local hub discovery, NDN-FCH, local routable prefix
  discovery.
- Forwarding strategies: BestRoute/NCC/AccessRouter/Multicast and ASF.
- Application protocols: RDR, file publishing/fetching, KITE.
- Security: Certificate v2, configuration-based validator, trust schema,
  name-based access control, SafeBag, certificate bundle, NDNCERT.
- Management: status datasets, notification streams, control commands, NFD
  management protocols.
- Synchronization: PSync and StateVectorSync.
- File/multimedia/app-specific protocols: ChronoShare, embedded manifests,
  ndnrtc, NFD/NLSR/repo-ng/NDN-SCI management.
- Registries: name component types, content types, packet tags, signature
  types.

The ndn-rs v0.1 stable boundary should not claim all of these. The realistic
v0.1 compliance boundary is packet/TLV, NDNLPv2 link adaptation, NFD-compatible
forwarder behavior, NFD management subsets, Certificate v2, SafeBag, NDNCERT
core, SVS/PSync as advertised, and explicit transport/interop claims. RDR,
repo-ng, ChronoShare, ndnrtc, NDN-SCI, KITE, NAC, and Wi-Fi Direct should be
tracked as out-of-scope unless a crate or guide advertises them.

## Normative points scraped

The current packet format spec is v0.3 and was last updated on 2026-02-27. The
important compliance requirements for ndn-rs are:

- TLV-TYPE uses VAR-NUMBER-1/3/5, while TLV-LENGTH may use
  VAR-NUMBER-1/3/5/9; numbers must use the shortest form; unknown critical or
  out-of-order elements abort decoding.
- Name components are TLVs in the range [1, 65535]; implicit digest and
  parameters digest components are fixed 32-octet values; URI rendering must
  preserve typed components.
- Interest order is Name, CanBePrefix, MustBeFresh, ForwardingHint, Nonce,
  InterestLifetime, HopLimit, ApplicationParameters, InterestSignature. Network
  Interests require a 4-octet Nonce before forwarding. AppParameters require a
  ParametersSha256DigestComponent.
- Data order is Name, optional MetaInfo, optional Content, SignatureInfo,
  SignatureValue. Freshness and MustBeFresh semantics matter at Content Store
  lookup, not only packet decode.
- SignatureInfo identifies SignatureType and optional KeyLocator; specific
  signature algorithms constrain KeyLocator presence and fixed-width
  SignatureValue lengths.
- Certificate v2 is a Data packet named
  `/<IdentityName>/KEY/<KeyId>/<IssuerId>/<Version>`, with ContentType KEY,
  explicit FreshnessPeriod, DER SubjectPublicKeyInfo content, KeyLocator, and
  ValidityPeriod.

NDNLPv2 requirements relevant to ndn-rs:

- LP header fields appear in increasing TLV-TYPE order, except repeatable
  fields such as Ack; unknown LP headers are dropped unless they are in the
  ignorable range with the low two bits clear.
- Fragmentation uses Sequence, FragIndex, and FragCount. Reassembly is keyed by
  the first-fragment sequence and, on multi-access links, by endpoint identity.
- Nack is an LP header over an Interest. NackReason is optional; unknown
  reasons must be treated as no reason, not as decode failure.
- PitToken is opaque 1..32 octets and must be echoed on Data/Nack return.
- NextHopFaceId, IncomingFaceId, and CachePolicy are local-field features with
  direction and packet-kind restrictions.
- Reliability uses TxSequence and Ack, distinct from fragment Sequence.
- PrefixAnnouncement is a signed Data carried in an LP header and consumed by
  self-learning forwarding.

NFD management requirements relevant to ndn-rs:

- Management is Interest/Data exchange.
- Status datasets are segmented Data.
- Notification streams publish event Data under event sequence components.
- Control commands have a command-parameter wire shape and must be signed and
  authenticated according to the management trust model.
- NFD modules include forwarder status, face management, FIB, CS,
  strategy-choice, measurements, and RIB.

Synchronization/security requirements relevant to ndn-rs:

- SVS v3 names state-vector Data as `/<group-prefix>/v=3` and sync Interests as
  `/<group-prefix>/v=3/<parameters-digest>` with the state vector in
  ApplicationParameters. State-vector entries are sorted by NDN canonical name
  order; sequence numbers are 1-indexed.
- PSync is the C++ partial/full sync library built around IBLT/IBF state.
  ndn-rs's PSync claims require C++ PSync interop, not only local hash-vector
  tests.
- SafeBag is TLV type 128 containing a CertificateV2 Data packet and an
  EncryptedKeyBag type 129 containing encrypted PKCS#8 private key bytes.
- Configuration-based validator rules are ordered. A packet matching no rule is
  invalid, and matching stops at the first qualifying rule.
- NDNCERT has PROBE/NEW/CHALLENGE/DOWNLOAD flows, signed commands after NEW,
  request IDs, challenge parameters, and CA-issued certificates.

Auto-configuration requirements relevant to ndn-rs:

- `ndn-autoconfig` tries local multicast `/localhop/ndn-autoconf/hub`, DNS SRV
  lookup, NDN-FCH HTTP lookup, and home-hub discovery from the default
  certificate. After connecting, it registers `/` and `/localhop/nfd`.

## Current gaps or under-proven areas

These are the areas that were under-proven during the scrape, including the
ones closed by the witness-replacement follow-up:

| Area | Current state | Why it matters | Better proof |
|---|---|---|---|
| RSA/ECDSA validation | `C.01` now has real RSA/ECDSA verifier witnesses. | Packet spec lists RSA and ECDSA as standard signature types. | Keep live ndn-cxx cert interop on the backlog, but the release-blocking grep proof has been replaced by valid/wrong-signature/bad-key Rust behavior. |
| PSync | DONE 2026-05-28: the Docker interop image builds upstream C++ PSync, ships a deterministic C++ FullProducer fixture, and `g03_psync_interop.sh` drives it against ndn-rs `ndn-psync-consumer`; local run observed five distinct updates, user-0 through user-4. The Rust PSync consumer now folds received Sync Data names into its local IBF state before emitting them, preventing duplicate re-discovery from satisfying the witness. | Local Murmur3 tests do not prove PSync protocol interoperability. | Keep the deterministic Docker live witness in regression; next PSync proof should cover Rust producer -> C++ consumer or segmented multi-packet Sync Data. |
| NLSR | DONE 2026-05-28 for the release-blocking G.04 proof: `g04_nlsr_interop.sh` runs C++ NLSR against ndn-rs NLSR through the Docker NFD sidecar topology and requires bidirectional route convergence. Local run observed ndn-fwd-nlsr installing `/test/r1/data` and C++ NLSR/NFD installing `/test/r2/data` with `origin=nlsr`; the script saves both a concise transcript and a pcap. | The specs index points at NLSR management/routing status; ndn-rs advertises NLSR. | Keep this live route-convergence witness in regression; deeper follow-up can assert NLSR status datasets and individual LSA fetch/install counters. |
| Auto-configuration | DONE 2026-05-28 for the release-blocking G.06 proof: the witness runs Rust hub-discovery tests and a live upstream `ndn-autoconfig` FCH/reference-client route-registration leg. `Dockerfile.interop` builds the generated NFD version files plus the `ndn-autoconfig` / `ndn-autoconfig-server` targets. While preparing that leg, reference `nfdc face create` exposed a prerequisite ndn-fwd compatibility gap: `faces/create` ControlResponse bodies omitted `Flags`; the local fix now echoes `Flags` and `FacePersistency` for new and idempotent create responses. The live run served an NDN-FCH fixture returning `nfd:6363`, connected to NFD, and registered `/` plus `/localhop/nfd` routes with `origin=autoconf`. | The upstream procedure has multiple discovery stages. The FCH fallback path and route-registration outcome are now proven against the reference client; DNS SRV and successful multicast-stage fixtures remain useful follow-up depth, not release blockers. | Keep the FCH live witness in regression; add DNS SRV and multicast-stage success fixtures after the v0.1 release gate if deeper AutoConfig matrix coverage is desired. |
| Management security defaults | PARTIAL DONE 2026-05-28: `ndn-fwd` now mounts management with a command replay cache by default; E.01 signed/unsigned trust-anchor cases and N.12 response validation already have witnesses. The Docker testbed also boots ndn-fwd with a persistent ECDSA-P256 PIB identity for management-response signing. | A stable forwarder should not advertise NFD-compatible secure management while unsigned/default-weak paths remain the common path. | Combine E.01/N.10/N.12 into one production-profile script that proves unsigned fails, signed passes, exact replay fails, and response Data validates with `require_signed_commands=true`. |
| Management datasets/events | DONE 2026-05-28 for the release-blocking NFD-compatible surfaces: the Docker interop image ships reference NFD `nfdc`; `nfdc status` and `nfdc face list` both decode live ndn-fwd management Data. FaceStatus keeps NFD-required `Flags` in the reference dataset shape and omits GeneralStatus-only satisfied/unsatisfied counters from `faces/list`. `NotificationStream<T>` now has Rust publisher/subscriber and semantic face-event witnesses, and `e05_notification_streams.sh` mutates `strategy-choice` through live ndn-fwd then fetches `/localhost/nfd/strategy-choice/notifications/seq=<n>` with `ndn-mgmt-notification-fetch`. | NFD management clients care about actual segmented fetch and event streams. | Keep `nfdc status`/`face list` and the live strategy-choice notification witness in regression; broaden notification coverage to canonical face/RIB TLV event payloads after v0.1 if compatibility requires it. |
| Content Store freshness | DONE 2026-05-28: `d04_pit_aggregation_selectors.sh` now includes store and engine-stage witnesses for `MustBeFresh` stale-cache misses. | Packet spec says non-fresh Data must not satisfy MustBeFresh. | Keep this in regression coverage; broader live CS interop can follow after NFD dataset/event interop. |
| Dead Nonce List | DONE 2026-05-28: engine owns a DNL, inserts retiring PIT nonces on satisfaction/expiry, purges on the PIT expiry tick, and consults before PIT aggregation. | Nonce loop detection is a forwarding semantic, not a table unit. | Keep the engine unit witness; add a three-forwarder loop topology later to prove the same behavior over live faces. |
| Multi-access LP reassembly | DONE 2026-05-28: packet and engine witnesses prove endpoint-id keying, and the live UDP fixture sends colliding LP fragment sequences from two real socket source addresses into one shared-medium face; both packets reassemble independently. | NDNLPv2 multi-access links need per-peer reassembly isolation. | Keep live UDP in regression; add Ethernet/BLE captures only when those environments are available. |
| Ad-hoc/multi-access Nack policy | DONE 2026-05-28: `n09_multiaccess_nack_policy.sh` proves Nacks are point-to-point feedback. Locally generated Nacks are suppressed on multi-access ingress, incoming Nacks from multi-access faces are ignored, propagated Nacks skip shared-medium downstream faces, and the live UDP fixture injects a real socket-originated LP Nack that is not propagated to the downstream consumer. | Nacks on ad-hoc broadcast links can be harmful or mis-scoped. | Keep dispatcher + live UDP witnesses in regression; add Ethernet/BLE captures only when those environments are available. |
| Self-learning PrefixAnnouncement | DONE 2026-05-28: `g09_prefix_announcement_consume.sh` now pairs the LP-header decode witness with a self-learning forwarding-path witness. A validated PrefixAnnouncement installs `/learned`; a later `/learned/item` Interest reaches the announcing face. Tampered and untrusted announcements remain fail-closed. | LP PrefixAnnouncement is only meaningful if validated and route-install behavior works in an actual forwarding path. | Keep this Rust integration witness in regression; add cross-implementation NFD self-learning interop only if ndn-rs later advertises NFD self-learning deployment parity. |
| NDNCERT | DONE 2026-05-28 for NEW/CHALLENGE/issued-cert fetch against upstream `ndncert-ca-server`. | NDNCERT compliance is exchange-level: PROBE/NEW/CHALLENGE/DOWNLOAD, signatures, request IDs, and cert validation. | Keep PROBE and renewal/revoke as separate follow-up coverage; the release-blocking live CA interop witness now passes. |
| SafeBag | DONE 2026-05-28: `c09_safebag_ndnsec_interop.sh` exports an ndn-rs ECDSA-P256 SafeBag, base64-armors it for reference `ndnsec import`, asks `ndnsec export` to re-emit the imported identity, then has ndn-rs decrypt and verify the C++-emitted SafeBag. The work found and fixed a real compatibility issue: the default RustCrypto PKCS#8 encryption was PBES2+scrypt, while ndn-cxx accepts the PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC profile now used explicitly. | SafeBag is explicitly a portability format. | Keep the two-direction ndnsec witness in regression; add RSA SafeBag coverage later if RSA identity export becomes a supported operator path. |
| Validator config | DONE 2026-05-28 for the release boundary: `ConfigPolicy` now has behavior tests for ordered first-match rules, no-match invalid, exact KeyLocator-prefix checking, and hierarchical checking. | The spec index lists configuration-based validator as current implementation baseline. | Treat this as a behavior model, not a full ndn-cxx `validator.conf` parser claim; add representative parser fixtures only if ndn-rs later advertises validator.conf compatibility. |
| Unsolicited Data policy | DONE 2026-05-28: `n08_unsolicited_data_policy.sh` drives a real `ForwarderEngine` through all four policy shapes: drop-all, admit-all, admit-local, and admit-network. | Stable docs must match code behavior exactly. | Keep the four-policy engine witness in regression; admitted unsolicited Data remains cache-only and still subject to the verified-Data CS gate. |
| Trust-anchor validity | DONE 2026-05-28: `n14_trust_anchor_validity.sh` proves expired and not-yet-valid anchors are rejected before insertion into anchor sets or cert caches; valid anchors still insert. PIB trust-anchor writes also fail closed. | Trust anchors outside validity should not silently authorize packets. | Keep the flat API witness in regression; add named-context anchor fixture if context-specific anchor management becomes operator-facing. |

## Live baseline from this audit pass

This pass replaced several grep-primary witnesses with behavioral checks and ran
the Docker testbed baseline:

- `a01_blake3_name_component.sh` now uses packet URI behavior as the primary
  proof. It confirms TLV-TYPE 3 is rendered as opaque `/3=...` and that
  `blake3digest=` has no special URI semantics.
- `c12_mgmt_sign_digest.sh` now runs `ndn-ipc` unit tests that decode generated
  command Interests and verify DigestSha256 over the signed region.
- `d13_localhost_unvalidated.sh` now runs an engine validation test that drops
  forged `/localhost/nfd/...` Data with an invalid DigestSha256 value.
- `d02_localhop_scope.sh` now exits `2` when live interop is skipped and exits
  `0` only after both the Rust unit and live local/remote face checks pass.
- The initial interop suite passed all ndn-cxx/NFD paths and failed all NDNts
  paths because `ndncat` crashed in `@zenfs/core` on Node 20.20.2 before
  meaningful packet exchange. The follow-up interop image now installs Node
  24, smoke-checks `ndncat --help` at build time, and the NDNts rows run.
- The original compliance-suite failure was closed in the follow-up pass:
  `ndn-ctl status` now renders NFD-compatible `status: 200 OK`, `version`,
  `startTime`, `currentTime`, and `uptime` lines while preserving the table and
  packet counters. The suite now reports 12 passed, 0 failed.
- The Content Store compliance script now generates a unique prefix per run, so
  repeated suite runs cannot satisfy the first fetch from stale cached Data.
- The 2026-05-28 interop image follow-up produced 8 PASS / 0 FAIL / 0 SKIP.
  The previously blocked NDNts legs now pass in both directions:
  `fwd/ndnts-consumer`, `fwd/ndnts-producer`,
  `app/yanfd-ndnts-producer`, and `app/yanfd-ndnts-consumer`. This closes the
  `@ndn/cat` / ZenFS / Node runtime blocker as image/tooling debt, not an
  ndn-rs protocol defect.
- `d01_hoplimit_decrement.sh` now has a passing live interop leg: HopLimit=2
  reaches the NFD producer through ndn-fwd, while HopLimit=1 times out after
  ndn-fwd drops the post-decrement zero-hop Interest. The witness route/probe
  names were corrected to use `/d01-probe/hl{1,2}` under the installed
  `/d01-probe` route.
- `e04_dataset_segmentation.sh` now has a passing live interop leg: fetching
  `/localhost/nfd/faces/list` through ndn-fwd returns Data with version and
  segment name components plus FinalBlockId.
- `nfdc_interop_face_list.sh` now runs as a Docker live witness: the interop
  image carries reference `nfdc`, and `nfdc face list` decodes ndn-fwd's
  `/localhost/nfd/faces/list` FaceStatus dataset.
- `n12_mgmt_response_signing.sh` now has a Docker live trust-anchor witness:
  ndn-fwd auto-initializes `/testbed/ndn-fwd` as an ECDSA-P256 identity in the
  shared PIB, reference `nfdc status` decodes live management Data, and
  `ndn-mgmt-response-verify` verifies the `/localhost/nfd/cs/config`
  ControlResponse Data signature against that PIB anchor.
- `e05_notification_streams.sh` now has a Docker live event-stream witness:
  after a real `strategy-choice` mutation through ndn-fwd, the ndn-rs
  `ndn-mgmt-notification-fetch` helper retrieves the corresponding
  `/localhost/nfd/strategy-choice/notifications/seq=<n>` Data and checks the
  event body.
- `g04_nlsr_interop.sh` now has a Docker live C++ NLSR witness: the ndn-rs
  NLSR router and the reference C++ NLSR router converge on each other's
  advertised prefixes, and the script saves both a pcap and a concise transcript
  under `testbed/tests/audit/transcripts/`.
- `c09_safebag_ndnsec_interop.sh` now has a Docker live SafeBag portability
  witness: ndn-rs export -> reference `ndnsec import/export` -> ndn-rs
  import/verify. This also locked ndn-rs SafeBag encryption to the ndn-cxx
  compatible PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC profile.
- `validator_config_behavior.sh` replaces validator-config grep/inventory with
  Rust behavior tests for ordered first match, no-match denial, and
  hierarchical checking. Full ndn-cxx `validator.conf` parsing remains an
  explicit non-claim unless a later guide advertises it.
- `n08_unsolicited_data_policy.sh` closes the unsolicited-Data policy row with
  engine-level coverage for drop-all, admit-all, admit-local, and
  admit-network.
- `n14_trust_anchor_validity.sh` closes the trust-anchor validity row by
  rejecting expired and not-yet-valid anchors before insertion.
- `n09_multiaccess_nack_policy.sh` closes the shared-medium Nack policy row by
  suppressing generated Nacks on multi-access ingress and ignoring incoming
  Nacks from multi-access faces.
- Remaining `BLOCKED-BY-INTEROP` classifications after this baseline no longer
  include `G.06`: upstream `ndn-autoconfig` now proves the NDN-FCH fallback and
  route-registration outcome against ndn-fwd.
- G.06 follow-up note: the scripted live leg now covers an FCH response and
  reference-client route-registration outcome. A first attempt to build the
  narrowed NFD target set exposed that `core/version.cpp` / `version.hpp` must
  be generated first; the Dockerfile now builds those generated files before
  `--targets=ndn-autoconfig,ndn-autoconfig-server`. Host GitHub/GHCR egress was
  restored and the compose rebuild progressed into the reference-tool build;
  the final blocker was Docker Desktop storage exhaustion, not a code-side
  interop failure. `NDN_TESTBED_BUILD_JOBS` defaults to `2` and
  `testbed/tools/up-g06-low-memory.sh` builds `ndn-fwd` and `interop`
  sequentially before starting the services with `--no-build`.

## Grep-proof replacement matrix

Use this policy going forward:

- A grep-only witness is acceptable for docs wording, archive inventory, or
  deletion/absence where no runtime behavior exists.
- A grep-only witness is not acceptable for a protocol-compliance claim.
- If a grep remains, it should be paired with at least one RUST-UNIT,
  RUST-INTEG, INTEROP-SCRIPT, or WIRE-CAPTURE witness.

Priority replacements:

| Existing grep-heavy witness | Better witness |
|---|---|
| `a01_blake3_name_component.sh` | Add behavior tests proving type 3 is only an opaque typed component (`/3=...`) and that `blake3digest=` has no URI/parser semantics. Keep grep as an absence guard only. |
| `a11_nack_reason_documented.sh` | Add LP interop or unit test: registered reasons round-trip; `NotYet` encodes only under an explicit ndn-rs extension mode or is never emitted on standard faces. |
| `a12_nack_lp_only.sh` | Keep current RUST-UNIT as primary; remove "grep proof" language from tracker. |
| `a17_blake3_registered.sh` / `c04_blake3_sig_type_registry.sh` | Replace with registry-vector or decode/encode tests for type 6/7 plus validator behavior. Grep can remain docs hygiene only. |
| `c01_rsa_ecdsa_verifiers.sh` | DONE 2026-05-28: struct/dispatch grep removed; the script now runs RSA/ECDSA valid-signature, wrong-signature, bad-key, and validator-dispatch Rust witnesses. |
| `c12_mgmt_sign_digest.sh` | DONE 2026-05-28: source grep removed; the script now decodes generated command Interests and proves DigestSha256 over the spec signed region. |
| `c12_mgmt_sign_key.sh` | DONE 2026-05-28: host-NFD skip replaced with Docker NFD interop; the script registers a key-backed signed route and verifies it through `nfdc route list`. |
| `c12_mgmt_dataset_fresh.sh` | DONE 2026-05-28: follow-up witness added for stale management dataset reads. MgmtClient dataset Interests now set CanBePrefix+MustBeFresh, and the Docker NFD leg proves `ndn-ctl route rib-list` sees the route immediately after `route add`. |
| `c13_ndncert_live_interop.sh` | DONE 2026-05-28: Docker witness builds/runs upstream `ndncert-ca-server`, ndn-rs `enroll-ndncert` completes NEW + PIN CHALLENGE, fetches the issued Certificate v2 Data, decodes it, and checks the issuer prefix. |
| `d04_pit_aggregation_selectors.sh` | DONE 2026-05-28: witness now covers PIT aggregation plus Content Store `MustBeFresh` stale-cache misses at store and engine lookup level. |
| `a09_signed_interest_verify.sh` | DONE 2026-05-28: helper/python placeholder removed; the script now runs ndn-packet and ndn-security signed-region verification witnesses. |
| `d02_localhop_scope.sh` | DONE 2026-05-28: source grep removed; the script now uses Rust behavior plus the live local-vs-remote face interop split. |
| `d03_nexthop_faceid.sh` | DONE 2026-05-28: source grep removed; the script now relies on the NextHopFaceId decision-helper quartet. |
| `d13_localhost_unvalidated.sh` | DONE 2026-05-28: source grep removed; the script now relies on the forged `/localhost/nfd/...` validation-stage drop witness. |
| `c14_ndncert_error_names.sh` | DONE 2026-05-28: source grep removed; the script now relies on the canonical-name/numeric-code Rust round-trip. |
| `a01_blake3_name_component.sh` | DONE 2026-05-28: source grep removed; the script now proves TLV-TYPE 3 remains an opaque typed component without BLAKE3 URI semantics. |
| `c14_ndncert_error_names.sh` | Keep numeric round-trip as primary; grep for old enum names should be secondary docs/API hygiene. |
| `c16_lvs_user_fn_failsafe.sh` | DONE 2026-05-28: source grep removed; the script now runs C.16 Rust witnesses proving parser detection, import rejection, and direct policy denial for unsupported user functions. |
| `c17_keychain_default_policy.sh` | Replace grep with behavior: default KeyChain rejects unsigned/untrusted Data and accepts chain rooted in configured anchor. |
| `d02_localhop_scope.sh` | Replace grep with two-face engine test and one interop test: non-local `/localhop` does not escape, local producer satisfaction is handled according to the intended NFD-compatible semantics. |
| `d03_nexthop_faceid.sh` | Existing unit tests are useful; add engine integration proving CS miss forwards to the requested face and CS hit ignores the hint. |
| `d13_localhost_unvalidated.sh` | Add forged `/localhost/nfd/...` Data test that must fail validation unless signed by trusted mgmt identity. |
| `e02_source_face_from_handle.sh` | Add management command integration: command source face in ControlParameters equals the authenticated ingress handle and cannot be spoofed in the name/body. |
| `e07_faces_update_verb.sh` | Replace dispatch grep with `ndn-ctl face update` against a live forwarder; assert flags/MTU/persistency changed. |
| `f02_multicast_port_56363.sh` | Replace constant grep with socket bind or packet-send witness proving multicast face uses UDP/56363. |
| `f04_lp_wrap_nonlocal_egress.sh` | Wire capture: network face egress is LP-wrapped when local fields/features require it; app/local paths stay correct. |
| `f10_l2_wire_constants.sh` | Packet-capture or mock-link test for EtherType and multicast MAC, not only constants. |
| `f11_l2_single_lp_wrap.sh` | Mock face/link-service composition test proving exactly one LP wrapper on egress. |
| `f12_ether_unicast_first_class.sh` | Live config + management create/list test for Ethernet unicast face. |
| `f13_face_provisioner_reusable.sh` | Unit/integration test for provisioner over fake interface watcher; no binary-only behavior. |
| `f14_udp_socket_tuning.sh` | Keep socket-buffer unit; add runtime benchmark/witness for recvmmsg path when enabled. |
| `f15_route_face_index.sh` | Config-load integration: route face index resolves to created FaceId and forwards traffic to the intended face. |
| `g04_nlsr_absent.sh` / `g04_nlsr_skeleton.sh` | DONE 2026-05-28: retired as release proofs; `g04_nlsr_interop.sh` now proves C++ NLSR and ndn-rs NLSR bidirectional route convergence and stores a pcap. |
| `g05_dvr_wire_drift.sh` | Use ndnd `dv run` interop; grep drift pinning is only a regression note for ndn-rs's private format. |
| `g06_swim_deleted.sh` / `g06_swim_vs_autoconfig.sh` | Replace with upstream autoconfig procedure tests: multicast probe, DNS SRV, FCH mock, route registration. |
| `h02_ping_prefix_ndnping_compat.sh` | Use ndn-cxx `ndnping` client/server against ndn-rs peer in both directions. |
| `ndnctl_face_list_*` | Use `ndn-ctl` against live ndn-fwd and decode `faces/list` Data; compare with `nfdc` where applicable. |
| `x01_face_id_monotonic.sh` | Existing unit is primary; grep is secondary. Add stress/integration close-create loop to prove no ABA reuse. |
| `x02_incoming_face_id_local_fields.sh` / `x03_next_hop_face_id_local_fields.sh` | These already claim WIRE-CAPTURE; run and promote their capture artifacts into transcripts. |

Architecture/docs witnesses (`arch*`, `phase*`, `emb*`, `sig*`, `compute*`,
`nc*`, `face_*`) should be split into two categories:

- Design hygiene: grep is acceptable but should not be counted as NDN spec
  compliance.
- Behavioral claims: add unit/integration tests over the shared core or live
  management/forwarding surface.

## Recommended next sequence

1. Keep the newly-added live UDP shared-medium fixtures in regression. The next
   shared-medium expansion should be platform-specific Ethernet/BLE capture
   coverage, not another synthetic table/unit test.
2. Add deeper optional AutoConfig fixtures only if needed after the release
   gate: DNS TXT/SRV and successful multicast-stage coverage. The release-
   blocking G.06 FCH fixture and reference `ndn-autoconfig` route-registration
   witness now pass.
3. Keep the Docker testbed resource-friendly: `NDN_TESTBED_BUILD_JOBS=2` and
   sequential build/start via `testbed/tools/up-g06-low-memory.sh` are useful
   even though the last hard blocker was Docker storage exhaustion.
4. Split `EXPECTED_FAILURES.md` into "spec compliance" and "architecture/design
   hygiene" tables. This prevents grep-only design checks from diluting the
   meaning of protocol compliance.
5. Update the wiki only after the stronger witnesses exist. Until then, describe
   code-resolved-but-not-interoperability-proven rows honestly.
