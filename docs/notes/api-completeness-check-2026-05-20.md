# ndn-rs API completeness check — 2026-05-20

Private cross-impl survey. Output of Phase-4 step 4.2. Not user-facing.
Wiki pages cite none of this; only `docs/notes/` and follow-up issue
filings reference it.

## Reading set

**ndn-cxx — examples / public face**
- `~/Documents/Dev/ndn-cxx/examples/consumer.cpp`
- `~/Documents/Dev/ndn-cxx/examples/consumer-with-timer.cpp`
- `~/Documents/Dev/ndn-cxx/examples/producer.cpp`
- (indirect verbs from `Face::expressInterest` / `Face::setInterestFilter`
  / `Face::put` / `KeyChain::sign` / `Validator::validate` /
  `Scheduler::schedule`)

**NDN_Service_Framework — public surface + call sites**
- `~/Documents/Dev/NDN_Service_Framework/ndn-service-framework/Service.hpp`
- `~/Documents/Dev/NDN_Service_Framework/ndn-service-framework/ServiceProvider.hpp`
- `~/Documents/Dev/NDN_Service_Framework/ndn-service-framework/ServiceUser.hpp`
- `~/Documents/Dev/NDN_Service_Framework/ndn-service-framework/ServiceProvider.cpp`
  (svs publish / face wiring / signing setup)
- `~/Documents/Dev/NDN_Service_Framework/ndn-service-framework/ServiceUser.cpp`
- `~/Documents/Dev/NDN_Service_Framework/examples/App_Provider.cpp`,
  `App_User.cpp`, `App_ServiceController.cpp`

**ndnd `std/object/`**
- `client.go`, `client_consume.go`, `client_produce.go`,
  `client_announce.go`, `client_trust.go`, `client_local.go`,
  `client_cmd.go`

**ndn-svs public headers**
- `~/Documents/Dev/ndn-svs/ndn-svs/svspubsub.hpp`
- `~/Documents/Dev/ndn-svs/ndn-svs/svsync-base.hpp`
- `~/Documents/Dev/ndn-svs/ndn-svs/svsync.hpp`, `svsync-shared.hpp`
- `~/Documents/Dev/ndn-svs/ndn-svs/core.hpp` (verb shape only)
- `~/Documents/Dev/ndn-svs/ndn-svs/security-options.hpp` (verb shape only)
- `~/Documents/Dev/ndn-svs/examples/chat.cpp`,
  `chat-pubsub.cpp`, `core.cpp`, `confidence-svs.cpp`

**ndn-rs Phase-3 surface (for comparison)**
- `crates/spec/ndn-app/src/consumer.rs:36,63,80,201,234,247,291,346,384`
- `crates/spec/ndn-app/src/producer.rs:27,32,77,141,208`
- `crates/spec/ndn-app/src/queryable.rs:44,56,108`
- `crates/spec/ndn-app/src/responder.rs:46,51,60`
- `crates/spec/ndn-app/src/subscriber.rs:83,91,120,353`
- `crates/spec/ndn-app/src/security.rs` → `crates/spec/ndn-security/src/keychain.rs:72,83,143,270,288,302,328,353,371`
- `crates/spec/ndn-rs-prelude/src/lib.rs`
- `docs/notes/tiered-api-design-2026-05-20.md`

## API verb table

Legend: ✓ = present and idiomatic, partial = exists but limited /
indirect, ✗ = absent. "Develop" = `ndn-rs-prelude` re-exports, "Extend" =
reachable from `ndn-engine`/`ndn-security`/`ndn-faces` without
`experimental-instrument`.

| Verb | ndn-cxx | NSF | ndnd Client | ndn-svs | ndn-rs Develop | ndn-rs Extend | Notes |
|---|---|---|---|---|---|---|---|
| Express single Interest with cb/timeout | ✓ `Face::expressInterest` (`examples/consumer.cpp:51`) | ✓ via face | ✓ `ExpressR` (called from `client_trust.go:52`) | n/a | ✓ `Consumer::fetch` (`consumer.rs:63`) | ✓ | Develop tier mirrors verb shape. |
| Express + retry | n/a | n/a | ✓ `ExpressR.Retries` | n/a | ✓ `Consumer::fetch_with_retry` (`consumer.rs:247`) | ✓ | |
| Send Interest pinned to face/nexthop | partial (lp NextHopFaceId via builder) | ✗ | ✓ `Config.NextHopId` (`client_trust.go:51`) | ✗ | ✓ `Consumer::fetch_on` (`consumer.rs:80`) | ✓ ARCH-1/S1 | |
| Fetch named segmented object (RDR) | partial (`SegmentFetcher` utility) | partial (NAC fetches encapsulated) | ✓ `Client.Consume` (`client_consume.go:22`) | ✓ implicit via `subscribe` | ✓ `Consumer::fetch_object` (`consumer.rs:291`) | ✓ | |
| Multi-source / round-robin segmented fetch | ✗ | ✗ | ✓ `rrSegFetcher` (`client.go:20`) | ✗ | ✗ | ✗ | **GAP-1** below. |
| Verify-on-fetch | ✓ `Validator::validate` (`consumer.cpp:66`) | ✓ via `ValidatorConfig` | ✓ `Client.Validate` (`client_trust.go:22`) | ✓ via `SecurityOptions` | partial `Consumer::fetch_verified` (`consumer.rs:201`) | ✓ | Develop helper exists but requires `Validator` passed in; no implicit policy. |
| Register prefix and serve callback-style | ✓ `Face::setInterestFilter` (`producer.cpp:39`) | ✓ via `addService`+SVS | ✓ `AttachCommandHandler` (`client_cmd.go:15`) implicit | n/a | ✓ `Producer::serve` (`producer.rs:77`) / `Queryable::serve` (`queryable.rs:108`) / `Responder` | ✓ | |
| Publish multi-segment object | partial (manual segmentation) | partial (hybrid crypto wrapper) | ✓ `Client.Produce` (`client_produce.go:118`) | ✓ via store insert | ✓ `Producer::publish_object` (`producer.rs:141`) | ✓ | |
| Reply to one Interest (single Data) | ✓ `Face::put` (`producer.cpp:86`) | ✓ | partial (via store + Produce) | n/a | ✓ `Responder::respond` (`responder.rs:51`) | ✓ | |
| Send NACK | ✓ via `lp::Nack` | partial | ✓ via engine | n/a | ✓ `Responder::nack` (`responder.rs:60`) | ✓ | |
| Announce prefix to RIB (NFD `rib/register`) | ✓ (via `setInterestFilter` auto-reg) | implicit | ✓ `AnnouncePrefix` (`client_announce.go:17`) | n/a | partial: served by `Producer::serve` registering implicitly; **no standalone `announce()` verb** | ✓ via `ndn-mgmt` directly | **GAP-2**. |
| Withdraw prefix | ✓ scoped handle drop | implicit | ✓ `WithdrawPrefix` (`client_announce.go:27`) | n/a | partial (drop of `Producer`) | ✓ via mgmt | |
| Re-announce on face up | ✗ (manual) | ✗ | ✓ `onFaceUp` (`client_announce.go:91`) | n/a | ✗ | partial (engine restart) | **GAP-3**. |
| Sign Data with default identity | ✓ `KeyChain::sign(data)` (`producer.cpp:78`) | ✓ via SigningInfo | ✓ `SuggestSigner` (`client_trust.go:13`) | ✓ via SecurityOptions | ✓ `KeyChain::sign_data` (`keychain.rs:353`) | ✓ | |
| Sign by identity / key / cert / sha256 | ✓ `signingByIdentity / signingByKey / signingByCertificate / signingWithSha256` (commented in `producer.cpp:78-82`) | ✓ `SigningInfo` | ✓ `SuggestSigner` per-name | ✓ `SecurityOptions::dataSigner` | partial (`SigningInfo` exists but Develop-tier sign helpers are id-only) | ✓ via `SignerSelection` | |
| Sign signed-Interest v0.3 | ✓ `SignedInterestFormat::V03` (`ServiceProvider.cpp:317`) | ✓ | ✓ | partial | ✓ `KeyChain::sign_interest` (`keychain.rs:371`) | ✓ | |
| Set trust schema at runtime | partial (`Validator::load`) | partial (config-driven) | ✓ `SetTrustSchema` (`client_trust.go:65`) | partial | ✗ Develop | ✓ via `Validator` ctor / `LvsTrust` | **GAP-4**. |
| Promote trust anchor | partial | partial | ✓ `PromoteTrustAnchor` (`client_trust.go:74`) | partial | partial `KeyChain::add_trust_anchor` (`keychain.rs:302`) | ✓ | |
| Load trust schema from config file | ✓ `Validator::load("trust-schema.conf")` (`consumer.cpp:37`) | ✓ | ✓ | ✓ `ConfigLoader` | partial (`LvsTrust` from disk) | ✓ | |
| Build / parse Name | ✓ | ✓ | ✓ | ✓ | ✓ `ndn::Name` | ✓ | |
| Build Interest (must-be-fresh, lifetime, app-params) | ✓ | ✓ | ✓ `InterestConfig` | ✓ | ✓ `InterestBuilder` | ✓ | |
| Build Data (freshness, content, finalblock) | ✓ | ✓ | ✓ | ✓ | ✓ `DataBuilder` | ✓ | |
| Schedule delayed callback (app-level timer) | ✓ `Scheduler::schedule` (`consumer-with-timer.cpp:53`) | ✓ uses `Scheduler` | ✓ Go goroutines | n/a | ✗ (use `tokio::time::sleep` directly) | partial (engine has internal scheduler — Instrument tier) | Not a verb to expose; tokio covers it idiomatically. |
| SVS sync — publish under group | n/a | ✓ `m_svsps->publish` (`ServiceProvider.cpp:1486`) | ✗ | ✓ `SVSPubSub::publish` (`svspubsub.hpp:113`) | partial (`Subscriber` is read-only; **no `Publisher::publish_sample`**) | ✗ | **GAP-5**. |
| SVS sync — subscribe by prefix | n/a | ✓ `subscribeWithRegex` (`ServiceProvider.cpp:3340`) | ✗ | ✓ `SVSPubSub::subscribe` (`svspubsub.hpp:128`) | ✓ `Subscriber::connect` (`subscriber.rs:83`) | ✓ | |
| SVS sync — subscribe to producer | n/a | partial | ✗ | ✓ `subscribeToProducer` (`svspubsub.hpp:140`) | partial (filter happens client-side) | ✓ | |
| SVS sync — unsubscribe | n/a | ✓ via handle | ✗ | ✓ `unsubscribe` (`svspubsub.hpp:150`) | partial (drop of `Subscriber`) | ✓ | |
| Sync — update seq / read seq | n/a | n/a | ✗ | ✓ `updateSeqNo` / `getSeqNo` (`core.hpp:161,171`) | ✗ | partial (sync layer not Develop-exposed) | Instrument-tier only. |
| Service-discovery — advertise service | n/a | ✓ NDNSD via `Details` callback (`ServiceProvider.cpp:2029`) | ✗ | n/a | ✗ Develop | partial (NDNSD adapter is `InstallableProtocol`) | See tier doc §6.2; **GAP-6**. |
| Service-discovery — browse services | n/a | ✓ NDNSD callback | ✗ | n/a | ✗ Develop | partial (via discovery crate) | **GAP-6**. |
| Issue command Interest (NFD-style) | ✓ via `ControlCommand` | partial | ✓ `ExpressCommand` / `ExecMgmtCmd` (`client_cmd.go:69`, `client_announce.go:50`) | n/a | partial (`ndn-mgmt` client side via raw `Consumer::fetch_with`) | ✓ via `ndn-mgmt` | **GAP-7**. |
| Attach command handler (server-side) | ✓ via setInterestFilter | ✓ | ✓ `AttachCommandHandler` (`client_cmd.go:15`) | n/a | ✓ `Queryable` / `Producer::serve` | ✓ | |
| Local store get / put (no fetch) | ✗ | ✗ | ✓ `GetLocal` / `LatestLocal` (`client_local.go:12,35`) | ✓ `getDataStore` | ✗ | partial (raw `Cs` via Instrument) | **GAP-8**. |
| Process events / spin loop | ✓ `Face::processEvents` (`consumer.cpp:57`) | ✓ same | implicit (engine goroutines) | ✓ same | implicit (`tokio::main`) | implicit | Not a verb to add. |
| Get default identity / list identities | ✓ `KeyChain::getPib` (`producer.cpp:44`) | ✓ | ✓ | ✓ | partial (`KeyChain::name` / `KeyChain::key_name`) | ✓ via `ndn-security` PIB | |
| Generate identity / key | ✓ `ndnsec key-gen` (out-of-process) | ✓ via ndnsec | ✓ via signer pkg | ✓ via ndnsec | ✓ `KeyChain::ephemeral` (`keychain.rs:72`) / `open_or_create` (`keychain.rs:143`) | ✓ | |
| Issue / install certificate (NDNCERT client) | partial (external) | ✓ via controller flow | ✓ via `ndn-tools/ca` | partial | partial (`ndn-cert` client is Extend; not in Develop umbrella) | ✓ `ndn-cert` | **GAP-9**. |
| Pub key cert serving (auto cert-serve) | ✓ `m_face.setInterestFilter` on cert prefix (`producer.cpp:45`) | ✓ `CertificatePublisher` | partial | partial | ✗ (must be wired manually) | partial | **GAP-10**. |
| Inspect face / route state | partial via mgmt | partial | ✓ `ExecMgmtCmd("rib"...)` | n/a | ✗ Develop | ✓ via `ndn-mgmt` | Tier choice (mgmt is Extend). |
| Tap / record packets for tracing | ✗ (use ndndump) | ✓ `TimelineTrace` (NSF-specific) | ✗ | ✗ | ✗ Develop | ✓ Instrument (`TapFace`) | Correctly classified as Instrument. |

37 verbs.

## Gaps — v0.1.x follow-ups

### GAP-1. Multi-source round-robin segmented fetch
- **Where it shows up:** ndnd only. `ndnd/std/object/client.go:20`
  (`fetcher rrSegFetcher`), `ndnd/std/object/client_consume_seg.go`.
- **Why it matters:** today `Consumer::fetch_object` is single-source.
  Robust deployments (mobile w/ multiple uplinks, multicast LANs) fan
  segment fetches across faces to ride out per-face loss spikes.
- **Proposed tier:** Develop (`Consumer::fetch_object_multisource`),
  Extend if the parallelism strategy needs to be pluggable. Already
  listed as item 1 in tier-design §6.

### GAP-2. First-class prefix announcement verb
- **Where it shows up:** ndnd `Client.AnnouncePrefix` /
  `WithdrawPrefix` (`client_announce.go:17,27`). NFD/RIB protocol on
  the wire.
- **Why it matters:** today an app announces a prefix only as a side
  effect of `Producer::serve`. Apps that want to advertise a prefix
  served by a *different* producer object, or by a tier-2 protocol
  module, have to drop to `ndn-mgmt`. That puts the easiest Develop-tier
  story (one Producer per prefix) at odds with real apps (e.g. an app
  that serves N prefixes from one logical service).
- **Proposed tier:** Develop (`Connection::announce(name, cost)` /
  `Connection::withdraw(name)`).

### GAP-3. Auto re-announce on face up
- **Where it shows up:** ndnd `Client.onFaceUp` (`client_announce.go:91`)
  fires `announcePrefix_` for every stored announcement when the face
  reconnects.
- **Why it matters:** any long-running app on a flaky network (mobile,
  ad-hoc Wi-Fi) silently stops serving when the face flaps. ndn-cxx
  defers this to the host application; ndnd builds it in. The
  re-announce store is also the foundation for the GAP-2 verb.
- **Proposed tier:** Develop, paired with GAP-2.

### GAP-4. Runtime trust-schema swap
- **Where it shows up:** ndnd `Client.SetTrustSchema`
  (`client_trust.go:65`) and `PromoteTrustAnchor` (`client_trust.go:74`).
- **Why it matters:** trust roots rotate; a long-lived process today
  has to be restarted to pick up a new LVS schema or trust anchor. The
  raw seams exist (`Validator`, `KeyChain::add_trust_anchor`), but
  nothing on the Develop tier swaps them atomically.
- **Proposed tier:** Develop (`KeyChain::set_trust_policy(...)`,
  `KeyChain::promote_anchor(...)`).

### GAP-5. SVS publish from app code (read/write `Subscriber`)
- **Where it shows up:** every NSF call site (e.g.
  `ServiceProvider.cpp:1486,1734,1859,1998`); ndn-svs example
  `chat-pubsub.cpp:136`; `svspubsub.hpp:113`.
- **Why it matters:** today `Subscriber` only reads. NSF's pattern —
  publish a request, subscribe to the matching reply prefix — is the
  defining SVS use case across the survey and cannot be written using
  Develop-tier ndn-rs at all. This is the largest concrete missing
  feature.
- **Proposed tier:** Develop (`Publisher::publish_sample(name, bytes)`
  or `Subscriber::handle().publish(...)`).

### GAP-6. NDNSD service-discovery verbs in the Develop tier
- **Where it shows up:** NSF — `processNDNSDServiceInfoCallback`
  (`ServiceProvider.cpp:2504`); `UpdateUPTWithServiceMetaInfo`
  (`ServiceProvider.cpp:2029`); `ndnsd::discovery::Details` is the call
  shape.
- **Why it matters:** NDNSD is the only verb across the survey that
  asks "who else on the network advertises service `/foo`?". ndn-rs
  ships an `NdnsdAdapter` as an `InstallableProtocol` but exposes no
  app-facing equivalent. Tier-design §6.2 already flags this; this
  survey confirms NSF treats it as a baseline.
- **Proposed tier:** Develop (`ServiceBrowser::browse(svc_name)` →
  stream of `ServiceInfo`).

### GAP-7. Issue NFD/forwarder management commands
- **Where it shows up:** ndnd `Client.ExpressCommand`
  (`client_cmd.go:69`) and `engine.ExecMgmtCmd` (called from
  `client_announce.go:50`).
- **Why it matters:** apps that need to add a route, set a strategy, or
  query forwarder state have to hand-construct command Interests today.
  ndnd ships the "talk to the forwarder" verb as a Client method.
- **Proposed tier:** Extend (it talks to mgmt) but with a thin Develop
  helper `Connection::mgmt().rib_register(...)`. The `ndn-mgmt` crate
  already has the wire codecs.

### GAP-8. Local store get
- **Where it shows up:** ndnd `Client.LatestLocal` / `Client.GetLocal`
  (`client_local.go:12,35`). ndn-svs `getDataStore`.
- **Why it matters:** apps that produce + consume on one engine (the
  embedded-engine path the Phase-3 design highlights) hit the CS pump
  on every loopback fetch. A short-circuit `get_local(name)` skips the
  pipeline. Smaller win on native; bigger win on wasm/mobile.
- **Proposed tier:** Develop, only if it does not require Instrument
  feature; otherwise file as Instrument.

### GAP-9. NDNCERT client in the Develop umbrella
- **Where it shows up:** every survey impl wraps cert issuance: NSF's
  `CertificatePublisher`, ndnd's `ndn-tools/ca`, ndn-cxx's `ndnsec`
  out-of-process.
- **Why it matters:** Phase-3 demos an embedded engine; new identities
  need certs. The `ndn-cert` crate ships a client, but nothing in the
  umbrella reaches it.
- **Proposed tier:** Develop (`KeyChain::request_cert(ca_prefix,
  challenge)` returning a future).

### GAP-10. Auto cert-serve on prefix register
- **Where it shows up:** ndn-cxx `producer.cpp:45-49` registers a
  filter at the identity prefix that returns the local cert; NSF's
  `CertificatePublisher` does the same.
- **Why it matters:** without this, every consumer that validates the
  producer's signature has to fetch the cert from somewhere else. The
  pattern is universal in the survey — and easy to bolt onto
  `Producer::new` / `Producer::connect`.
- **Proposed tier:** Develop, default-on behaviour of `Producer`.

## Example seeds — guides/ promotions

### Pattern A. "Sign a producer, validate a consumer, share a trust schema"
- **Seen in:** ndn-cxx (`consumer.cpp:37`+`producer.cpp:78`, with
  `trust-schema.conf`), NSF (`ServiceProvider.cpp:309`+
  `ServiceUser.cpp:309`, both pulling a controller cert), ndnd
  (`client_trust.go` with `TrustConfig`+`LvsTrust`). 3/4 impls.
- **Maps to existing wiki guide?** Yes — `building-an-app.md` /
  `ndncert-setup.md`.
- **Recommendation:** the canonical "5-minute path" in
  `building-an-app.md` should walk producer-sign → consumer-validate
  using a real `LvsTrust` schema. Today's example uses
  `KeyChain::ephemeral` only; that hides validation entirely.

### Pattern B. "Publish under a sync group, subscribe to peers"
- **Seen in:** NSF (`ServiceProvider.cpp:1486` + `subscribeWithRegex` at
  `:3340`), ndn-svs (`chat-pubsub.cpp:64,136`), ndn-svs
  (`chat.cpp:104`+`updateCallback`). 3 impls.
- **Maps to existing wiki guide?** No — there's no
  `sync.md` / `pub-sub.md` in the planned set.
- **Recommendation:** this is the single strongest signal in the
  survey; every multi-party impl uses it. Promote to a
  `docs/wiki/src/guides/sync-pubsub.md` page as soon as **GAP-5**
  (publish-side `Subscriber`) lands. Until then it cannot be written
  honestly in ndn-rs.

### Pattern C. "Register a prefix, answer Interests with a closure"
- **Seen in:** ndn-cxx (`producer.cpp:39`), NSF (`addService`+
  `addHandler` family, `App_Provider.cpp:277`), ndnd (implicit via
  `AttachCommandHandler` then engine routing). 3 impls.
- **Maps to existing wiki guide?** Yes — `building-an-app.md`.
- **Recommendation:** keep as the lead example in `building-an-app.md`;
  it already aligns with `Producer::serve`. Worth contrasting
  `Producer::serve` (open-ended stream) with `Responder` (one-shot) so
  newcomers see both call shapes.

### Pattern D. "Announce a prefix to the forwarder; re-announce on
reconnect"
- **Seen in:** ndnd (`client_announce.go:17,91`), NSF (implicit via
  setInterestFilter auto-reg), ndn-cxx (manual host code). 2-3 impls.
- **Maps to existing wiki guide?** No.
- **Recommendation:** when **GAP-2** + **GAP-3** land, add a brief
  "long-running producers" section to `building-an-app.md`. Not a
  separate guide.

### Pattern E. "Embedded forwarder + in-process producer/consumer"
- **Seen in:** ndnd (`Client` with `engine` field, `client.go:13`), the
  Phase-3 ndn-rs umbrella, NSF tests. 2 impls + ndn-rs's own design.
- **Maps to existing wiki guide?** Yes — `running-the-dashboard.md`
  partially; the wasm story is implicit.
- **Recommendation:** add a short `embedded-engine.md` page (or fold
  into `building-an-app.md`) showing `EngineBuilder` + `InProcFace` +
  `InProcConnection`. This is the most distinctive ndn-rs surface and
  the prompt's wasm-in-browser story relies on it.
