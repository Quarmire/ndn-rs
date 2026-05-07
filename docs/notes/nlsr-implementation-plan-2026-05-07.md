# NLSR Implementation Plan

**Date:** 2026-05-07  
**Audit finding:** G.04 — `docs/notes/spec-compliance-audit-2026-04-20.md § G.04`  
**C++ reference:** `~/Documents/Dev/NLSR/` (named-data/NLSR)  
**Phase prompts:** `.claude/prompts/nlsr/`

---

## Phase Table

| # | Prompt | Purpose | Key C++ source → Rust path | Phase-boundary surface |
|---|--------|---------|---------------------------|------------------------|
| 0 | `phase0-scope-and-skeleton.md` | Plan + module skeleton | All → `protocols/nlsr/` | Module tree compiles; no logic |
| 1 | `phase1-lsa-tlv.md` | LSA TLV codecs | `lsa/lsa.hpp`, `adj-lsa.hpp`, `name-lsa.hpp`, `coordinate-lsa.hpp` → `lsa/` | `Lsa` enum + `WireEncode`/`WireDecode` impls; round-trip unit tests |
| 2 | `phase2-lsdb.md` | Link-state database | `lsdb.hpp/cpp` → `lsdb.rs` | `Lsdb::install`, `expire_or_refresh`, `processInterest` stub; `LsdbModified` channel |
| 3 | `phase3-hello.md` | Hello / neighbor discovery | `hello-protocol.hpp/cpp` → `hello.rs` | **DONE 2026-05-07** — `HelloProtocol::start`; `AdjacencySnapshot` watch; `Lsdb::build_own_adj_lsa`; 5 unit tests pass |
| 4 | `phase4-psync.md` | PSync IBF sync (G.03 blocker) | `~/Dev/PSync/` + `communication/sync-*.{hpp,cpp}` → `ndn-sync` add-on | `SyncAdapter` trait; PSync `FullProducer`/`Consumer` standalone |
| 5 | `phase5-sync-and-routing.md` | Wire LSDB+sync; Dijkstra | `route/routing-calculator-link-state.cpp`, `route/{routing-table,name-prefix-table,fib}.{cpp,hpp}` → `routing_table.rs`, `name_prefix_table.rs` | `RoutingTable::calculate`; FIB `update`; NPT → RIB writes |
| 6 | `phase6-engine-and-interop.md` | `RoutingProtocol` impl; config; testbed interop | `nlsr.hpp/cpp`, `conf-parameter.hpp` → `protocol.rs`, `ndn-config` | `NlsrProtocol: RoutingProtocol`; full interop witness exit 0 |

---

## Phase 0 — Skeleton (this phase)

**Purpose:** Survey C++ NLSR and produce a grounded plan. Stub Rust module tree so all downstream phases have a target to compile against.

**C++ files → Rust modules:**

| C++ file | Rust module |
|----------|-------------|
| `nlsr.hpp/cpp` | `protocol.rs` |
| `lsdb.hpp/cpp` | `lsdb.rs` |
| `hello-protocol.hpp/cpp` | `hello.rs` |
| `lsa/lsa.hpp` + type HPPs | `lsa/mod.rs`, `lsa/adjacency.rs`, `lsa/name.rs`, `lsa/coordinate.rs` |
| `route/routing-table.{hpp,cpp}` | `routing_table.rs` |
| `route/name-prefix-table.{hpp,cpp}` | `name_prefix_table.rs` |
| `route/fib.{hpp,cpp}` | (bridges to existing `ndn-engine` `Fib`; no new file) |
| `communication/sync-logic-handler.{hpp,cpp}` | `sync.rs` |
| `communication/sync-protocol-adapter.{hpp,cpp}` | `sync.rs` (inner `SyncAdapter` trait) |

**Named risks:**

- PSync has no Rust port yet (G.03 is itself a blocker). Phase 4 must land before phase 5 can wire sync. If PSync is unexpectedly hard, a polling-LSA-fetch fallback may be needed for the phase 5 testbed witness.
- CoordinateLsa / hyperbolic routing (HR) is a large sub-system. Phases 1–3 should be HR-agnostic where possible; phase 5 can add a `#[cfg(feature = "hyperbolic")]` gate.
- NLSR expects `SegmentFetcher`-style multi-segment LSA retrieval. ndn-rs currently has no segment-fetcher abstraction; phase 2 must design one.
- ndn-cxx `Validator` async integration: NLSR validates every incoming LSA. ndn-rs has `ndn-cert` and the BLAKE3/ECDSA validators but no "async validate this Data" callback plumbed into RoutingProtocol yet.

**Witness strategy:** `testbed/tests/audit/g04_nlsr_skeleton.sh` — GREP-PROOF that the `NlsrProtocol` struct and `mod nlsr` exist in ndn-routing (exit 1 before this phase; exit 0 after).

**Phase-boundary surface:** `protocols/nlsr/mod.rs` re-exports `NlsrProtocol` (stub). `cargo build -p ndn-routing` clean.

---

## Phase 1 — LSA TLV Codecs

**Purpose:** Implement wire-exact TLV encode/decode for all three LSA types, with round-trip tests against ndn-cxx encoding.

**C++ → Rust mapping:**

| C++ | Rust |
|-----|------|
| `lsa/lsa.hpp` (base `Lsa`) | `lsa/mod.rs` — `LsaBase` struct + `Lsa` enum wrapping it |
| `lsa/adj-lsa.hpp` | `lsa/adjacency.rs` — `AdjacencyLsa` |
| `lsa/name-lsa.hpp` | `lsa/name.rs` — `NameLsa` |
| `lsa/coordinate-lsa.hpp` | `lsa/coordinate.rs` — `CoordinateLsa` |

**Named risks:**

- ExpirationTime encoding: C++ uses `ndn::time::system_clock::time_point` serialized as milliseconds since epoch. Confirm the TLV encoding matches the test vectors in `NLSR/tests/lsa/`.
- Double encoding for hyperbolic angles: IEEE 754 big-endian in a TLV VALUE. Rust's `f64::to_be_bytes()` is correct; confirm with C++ test vectors.

**Witness:** `testbed/tests/audit/g04_nlsr_lsa_tlv.sh` — `cargo test -p ndn-routing lsa::` passes against known-good TLV hex from `NLSR/tests/lsa/`.

**Phase-boundary surface:** `Lsa` enum with `wire_encode() → Bytes` and `wire_decode(Bytes) → Result<Lsa>` (traits TBD in this phase).

---

## Phase 2 — LSDB

**Purpose:** Storage, LSA lifetime management (age-out + refresh), sequence number tracking, and Interest handler for serving cached LSAs.

**C++ → Rust mapping:**

| C++ | Rust |
|-----|------|
| `lsdb.hpp/cpp` | `lsdb.rs` |
| `Lsdb::m_lsdb` (boost::multi_index) | `HashMap<(Name, LsaType), LsaEntry>` — two HashMaps (by-key, by-type) replace the multi_index |
| `m_sequencingManager` | `lsdb.rs` inline `SequencingState` |
| `m_fetchers` (set of SegmentFetchers) | `FetchSet` — `JoinSet<()>` of tokio tasks |
| `m_segmentFifo` / `m_lsaStorage` | `HashMap<Name, Data>` with bounded LRU |
| `ScopedEventId` timers | `tokio::time::sleep` in per-LSA tasks; cancellation via `CancellationToken` |

**Signals → channels:**
- `onLsdbModified(lsa, LsdbUpdate, added, removed)` → `tokio::sync::broadcast::Sender<LsdbEvent>` returned by `Lsdb::event_stream()`

**Named risks:**

- Segment fetching: C++ uses `ndn::SegmentFetcher`. ndn-rs has no equivalent. Phase 2 must design a minimal async fetch loop: send Interest, await Data, collect segments by version+segment-number, reassemble. Keep it internal to `lsdb.rs` until a cleaner abstraction emerges.
- Concurrent LSA age-out: per-LSA timer tasks that cancel on install or refresh. Must not create unbounded task growth; use a `JoinSet` with explicit entry removal.

**Witness:** `testbed/tests/audit/g04_nlsr_lsdb.sh` — `cargo test -p ndn-routing lsdb::` passes; own-LSA build + seq increment + expiry tested in isolation.

**Phase-boundary surface:** `Lsdb::new(…) → Lsdb`, `Lsdb::install(Lsa)`, `Lsdb::event_stream() → Receiver<LsdbEvent>`, `Lsdb::build_own_name_lsa(prefixes)`.

---

## Phase 3 — Hello Protocol

**Purpose:** Neighbor liveness detection, adjacency state machine (ACTIVE/INACTIVE), periodic hello exchange, AdjacencyLsa population trigger.

**C++ → Rust mapping:**

| C++ | Rust |
|-----|------|
| `hello-protocol.hpp/cpp` | `hello.rs` |
| `ndn::Scheduler` for timers | tokio `interval` + `sleep` inside `HelloProtocol::run()` |
| `boost.signals2` `onInitialHelloDataValidated` | `tokio::sync::watch::Sender<AdjacencySnapshot>` |
| Neighbor `STATUS_ACTIVE`/`INACTIVE` | `enum NeighborState { Active, Inactive }` in `hello.rs` |

**Interest/Data name patterns** (from `hello-protocol.cpp:expressInterest`):
```
Hello Interest:  /<neighbor>/NLSR/INFO/<router>
Hello Data:      /<neighbor>/NLSR/INFO/<router>/<version>
```

**Named risks:**

- Signing Hello Data: NLSR signs responses with the router identity key. Phase 3 needs access to a `Signer` handle from `ndn-cert`. The `RoutingHandle` currently only provides `rib`/`fib`/`faces`/`neighbors`; it may need a `signer` field added.
- Validation of incoming Hello Data: requires the neighbor's cert chain. Provide a `Validator: Send + Sync` parameter to `HelloProtocol::new()` so tests can inject a stub.

**Witness:** `testbed/tests/audit/g04_nlsr_hello.sh` — two in-process HelloProtocol instances exchange Interests/Data over a loopback `ShmFace`; both reach ACTIVE within 2 s.

**Phase-boundary surface:** `HelloProtocol::new(…) → HelloProtocol`, `HelloProtocol::run(cancel) -> JoinHandle<()>`, `HelloProtocol::adjacency_watch() -> watch::Receiver<AdjacencySnapshot>`.

---

## Phase 4 — PSync (G.03 and G.04 shared)

**Purpose:** PSync IBF set-reconciliation as a standalone add-on crate (`ndn-sync`). Also closes audit G.03 BLOCKED-BY-INTEROP.

**C++ → Rust mapping:**

| C++ | Rust |
|-----|------|
| `~/Dev/PSync/lib/full-producer.{hpp,cpp}` | `ndn-sync/src/psync/full_producer.rs` |
| `~/Dev/PSync/lib/partial-producer.{hpp,cpp}` | `ndn-sync/src/psync/partial_producer.rs` |
| `~/Dev/PSync/lib/consumer.{hpp,cpp}` | `ndn-sync/src/psync/consumer.rs` |
| IBF encoding in `~/Dev/PSync/lib/iblt.{hpp,cpp}` | `ndn-sync/src/psync/iblt.rs` |

**Named risks:**

- The IBF hash function (Murmur3) must produce bit-exact output vs ndn-cxx's PSync. `ndn-sync` already has `murmur3.rs` — verify it matches the C++ version in `~/Dev/PSync/lib/iblt.cpp`.
- PSync wire format: bloom-filter encoded as a TLV Component value with XOR-coded IBF cells. Needs careful byte-for-byte cross-check.

**Witness:** `testbed/tests/audit/g03_psync_interop.sh` — currently fails; must exit 0 after this phase by exchanging a sync update with a running C++ PSync FullProducer.

**Phase-boundary surface:** `SyncAdapter` trait (`publish(prefix, seq)`, `subscribe(prefix) → Receiver<SeqUpdate>`); PSync impl behind `feature = "psync"`.

---

## Phase 5 — Sync + Routing

**Purpose:** Wire LSDB through PSync adapter; implement link-state Dijkstra → RoutingTable → NamePrefixTable → RIB writes.

**C++ → Rust mapping:**

| C++ | Rust |
|-----|------|
| `communication/sync-logic-handler.{hpp,cpp}` | `sync.rs` — `SyncLogicHandler::run()` |
| `communication/sync-protocol-adapter.{hpp,cpp}` | `sync.rs` — `SyncAdapter` trait dispatch |
| `route/routing-calculator-link-state.cpp` | `routing_table.rs` — `LinkStateCalculator` |
| `route/routing-table.hpp/cpp` | `routing_table.rs` — `RoutingTable` |
| `route/name-prefix-table.hpp/cpp` | `name_prefix_table.rs` — `NamePrefixTable` |
| `route/fib.hpp/cpp` | bridges to `ndn-engine::Rib + Fib` via `RoutingHandle` |

**Dijkstra note:** C++ uses a custom Dijkstra in `routing-calculator-link-state.cpp:135–260`. Reuse Rust's standard BFS or a crate like `petgraph` (commented dep in Cargo.toml). The graph input is the AdjacencyLSA set from LSDB.

**Named risks:**

- HyperbolicState: `route/routing-calculator-hyperbolic.cpp` is a full second calculator. Gate it behind `feature = "hyperbolic"` to keep phases 1–5 manageable.
- NamePrefixTable pool pattern: C++ uses `shared_ptr` pools for routing table entries re-used across prefixes. Replace with `Arc<RoutingTableEntry>` keyed by router name.

**Witness:** `testbed/tests/audit/g04_nlsr_routing.sh` — three-node in-process topology converges routes via Dijkstra; each node's RIB contains correct nexthops.

**Phase-boundary surface:** Full data-plane path from LSA install → route in RIB.

---

## Phase 6 — Engine Integration + Testbed Interop

**Purpose:** `NlsrProtocol: RoutingProtocol`; config parsing; testbed interop witness against running C++ NLSR.

**C++ → Rust mapping:**

| C++ | Rust |
|-----|------|
| `nlsr.hpp/cpp` | `protocol.rs` — `NlsrProtocol` |
| `conf-parameter.hpp` | `ndn-config/src/config.rs` — `NlsrConfig` struct added to `ForwarderConfig` |

**Witness:** `testbed/tests/audit/g04_nlsr_interop.sh` — ndn-rs NLSR instance exchanges LSAs with a C++ NLSR node over UDP; both converge on the same routing table; exit 0.

**Phase-boundary surface:** `NlsrProtocol: RoutingProtocol` re-exported from `ndn-routing::lib`. `doc(hidden)` removed. Wiki entry added.

---

## Transform, Don't Port: C++ Idioms → Rust Redesigns

| C++ pattern | File:line | Rust replacement |
|-------------|-----------|-----------------|
| `boost.signals2` `onInitialHelloDataValidated` | `hello-protocol.hpp:57` | `tokio::sync::watch::Sender<AdjacencySnapshot>` — explicit channel, no dynamic subscriber list |
| `boost.signals2` `onLsdbModified` | `lsdb.hpp:98` | `tokio::sync::broadcast::Sender<LsdbEvent>` — multiple subscribers (RoutingTable, NamePrefixTable) each hold a `Receiver` |
| `boost.signals2` `afterRoutingChange` | `routing-table.hpp:72` | `tokio::sync::watch::Sender<Arc<RoutingSnapshot>>` — single latest value, not a queue |
| `boost.signals2` `onNewLsa` | `lsdb.hpp:103` | Folded into `LsdbEvent::Installed` on the broadcast channel |
| `ndn::Scheduler` event IDs | `lsdb.hpp:116`, `hello-protocol.hpp:85` | Per-resource `CancellationToken` + `tokio::time::sleep`; drop-cancels the task |
| `boost::multi_index_container` | `lsdb.hpp:73` | Two plain `HashMap`s: `by_key: HashMap<(Name,LsaType), LsaEntry>` and a secondary index `by_type: HashMap<LsaType, BTreeSet<Name>>` |
| `shared_ptr<Lsa>` cycles (Lsdb → RoutingTable → Lsdb via signals) | `routing-table.cpp:45` | Break the cycle: RoutingTable holds a `broadcast::Receiver` cloned from Lsdb at construction; no back-reference to Lsdb |
| `ndn::SegmentFetcher` | `lsdb.cpp:291` | Inline async loop: `loop { send Interest; await Data segment; if final_block_id → break; }` inside a `tokio::spawn` |
| `ndn::InMemoryStorageFifo` + `InMemoryStoragePersistent` | `lsdb.hpp:127-131` | `HashMap<Name, Bytes>` with a bounded VecDeque of recent keys for eviction |
| `ndn::nfd::Controller` RIB registration | `fib.cpp:35` | `RoutingHandle::rib.add(…)` + `rib.apply_to_fib(…)` — already present in ndn-rs |
| `shared_ptr<RoutingTablePoolEntry>` in NPT | `name-prefix-table.hpp:82` | `Arc<RoutingTableEntry>` keyed by router name in `HashMap<Name, Arc<RoutingTableEntry>>` |
| Virtual `Lsa` base + polymorphism | `lsa.hpp:43` | `enum Lsa { Adjacency(AdjacencyLsa), Name(NameLsa), Coordinate(CoordinateLsa) }` — no heap allocation per variant |
| `ndn::security::Validator` async callback chain | `lsdb.cpp:340` | `trait Validator: Send + Sync { async fn validate(&self, data: &Data) -> Result<()>; }` — inject at construction |
| `boost::asio::signal_set` for SIGTERM | `nlsr.cpp:89` | `tokio::signal::ctrl_c()` in the top-level `run()` future; `CancellationToken::cancel()` propagates down |
| Inheritance: `RoutingTableStatus` base | `routing-table.hpp:20` | Plain struct `RoutingTable`; remove the base class entirely |

---

## What DvrProtocol Got Right (Reuse)

- **Dual-trait registration** (`DiscoveryProtocol` + `RoutingProtocol`): NLSR should do the same. `NlsrProtocol` implements `RoutingProtocol` for RIB lifecycle; the Hello interest handler runs inside its `start()` future rather than via `on_inbound`, since NLSR's network scope differs from DVR's link-local multicast.
- **`Arc<Inner>` split**: `NlsrProtocol` wraps `Arc<NlsrInner>` so it can be cheaply cloned for the two registrations and for management handles.
- **`OnceLock<RoutingHandle>`**: accept the handle in `start()`, store in `OnceLock`; background tasks borrow it directly.
- **`RibRoute` with `expires_at: None`**: NLSR routes don't expire via TTL; the LSDB age-out removes the source LSA and the NPT withdraws the RIB entry explicitly.
- **`CancellationToken` propagation**: NLSR will have several sub-tasks (hello loop, LSDB expiry loop, sync loop, routing-calc loop); each gets a child token from the one passed to `start()`.

## What Must Differ

- DVR has no persistent state; NLSR must write sequence numbers to a state file (matching `conf-parameter.hpp::getStateFileDir()`). Phase 0 stubs this as a `todo!()`.
- DVR uses link-local Interest multicasts; NLSR uses unicast Hello to each configured neighbor and PSync for LSA flooding — no `DiscoveryProtocol::on_inbound` fan-out needed.
- DVR's RIB writes are per-received-advertisement; NLSR's RIB writes happen only after Dijkstra converges, not on every LSA install.
- DVR has no signature validation; NLSR must validate every LSA and Hello Data against a trust schema. The `Validator` trait injection point described above is critical.
- DVR has one config knob (`update_interval`); NLSR has ~15 (see config table below).

---

## NLSR Config Knobs → ndn-config

All knobs will live in a new `NlsrConfig` struct added to `ndn-config/src/config.rs`, embedded in `ForwarderConfig` under `[routing.nlsr]`.

| C++ name (conf-parameter.hpp) | Rust field | Type | Default | Notes |
|-------------------------------|------------|------|---------|-------|
| `getLsaRefreshTime()` | `lsa_refresh_time` | `u32` (sec) | 1800 | range 240–7200 |
| `getLsaInterestLifetime()` | `lsa_interest_lifetime` | `u64` (ms) | 4000 | range 1000–60000 ms |
| `getAdjLsaBuildInterval()` | `adj_lsa_build_interval` | `u32` (sec) | 10 | range 5–30 |
| `getRoutingCalcInterval()` | `routing_calc_interval` | `u32` (sec) | 15 | range 0–15 |
| `getInterestRetryNumber()` | `hello_retries` | `u32` | 3 | range 1–15; "interest retry number" |
| `getInterestResendTime()` | `hello_timeout` | `u32` (sec) | 1 | range 1–15 |
| `getInfoInterestInterval()` | `hello_interval` | `u32` (sec) | 60 | range 30–90 |
| `getFaceDatasetFetchTries()` | `face_dataset_fetch_tries` | `u32` | 3 | range 1–10 |
| `getFaceDatasetFetchInterval()` | `face_dataset_fetch_interval` | `u32` (sec) | 3600 | range 1800–5400 |
| `getMaxFacesPerPrefix()` | `max_faces_per_prefix` | `u32` | 0 (no limit) | range 0–60 |
| `getSyncInterestLifetime()` | `sync_interest_lifetime` | `u64` (ms) | 60000 | range 1000–120000 ms |
| `getHyperbolicState()` | `hyperbolic_state` | `HyperbolicState` (enum) | `Off` | Off / On / DryRun |
| hyperbolic radius | `hyperbolic_radius` | `f64` | 0.0 | only if hyperbolic_state != Off |
| hyperbolic angles | `hyperbolic_angles` | `Vec<f64>` | `[]` | theta values |
| `getStateFileDir()` | `state_file_dir` | `PathBuf` | `""` | sequence numbers persisted here |
| `getSyncProtocol()` | `sync_protocol` | `SyncProtocol` (enum) | `PSyncFull` | PSyncFull / SVS; ChronoSync omitted |
| network name | `network` | `Name` | (required) | top-level NDN network prefix |
| router name | `router_name` | `Name` | (required) | unique router name component |
| site name | `site_name` | `Name` | (required) | site component |
| adjacency list | `adjacencies` | `Vec<NeighborConfig>` | `[]` | neighbors with face URI and cost |
| name prefix list | `name_prefixes` | `Vec<Name>` | `[]` | prefixes to advertise |

`NeighborConfig` mirrors C++ `Adjacent`: `name: Name`, `face_uri: String`, `link_cost: u32`.

`HyperbolicState` and `SyncProtocol` enums will live in `ndn-config/src/config.rs` alongside `NlsrConfig`.

---

## Stop Conditions Reached During Survey

**CoordinateLsa is still present and used.** C++ NLSR `lsdb.cpp` builds and syncs CoordinateLsa when `hyperbolicState != OFF`. It is not dropped in the current codebase. Plan retains it, gated behind `feature = "hyperbolic"` from phase 1 onward.

**PSync is the default sync protocol.** `SyncProtocolAdapter` defaults to PSync (`psync::FullProducer`). ChronoSync is retained as a compile-time option but should be considered legacy; SVS is experimental. The Rust port will implement PSync first (phase 4) and SVS as a follow-on (existing `ndn-sync/src/svs.rs` may already cover the SVS wire format).

**The seven-phase split in README.md remains valid.** No structural surprises found in the C++ codebase that would require a different split.
