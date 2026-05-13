# ndn-dashboard correctness floor — 2026-05-13

Tier 1 of the dashboard overhaul (see analysis 2026-05-13 conversation).
Goal: make the dashboard's web build *truthful* — every button does what
its label says, against both a remote `ndn-fwd` and the in-page engine.

Scope is deliberately narrow: no view redesigns, no new features.
Re-design work (Coding/Rate-Limit interactive UIs, Fleet topology,
Security identity tree, Onboarding-as-join-client, Overview/Explorer)
is Effort B and lives in a separate note.

## Work items

### 1. Unify the mgmt client (kill the hand-rolled TLV codec)

- [ ] **1a.** Audit `ws_mgmt.rs` against `ndn-tlv` + `ndn-packet`. Confirm
  both build for wasm32 (they do; `ndn-packet/std-wasm` already gates
  the web build) and that `Interest`/`Data` encoders match what the
  hand-rolled `encode_mgmt_interest` / `parse_mgmt_response` produces.
- [ ] **1b.** Add `MgmtClient` transport abstraction in `ndn-ipc`
  (or a new sibling crate if `ndn-ipc` shouldn't depend on `gloo-net`).
  Variants: `UnixSocket(path)`, `WebSocket(url)`, `Local(channels)`.
  Wire protocol is identical TLV Interest/Data on `/localhost/nfd/...`.
- [ ] **1c.** Delete `WsMgmtClient` from `ndn-dashboard`. Replace call
  sites in `app_web.rs` and `browser_engine.rs` with the unified client.
- [ ] **1d.** Sanity-check that `coding/list` and `rate-limit/list`
  still parse — they use `nfd_dataset::*::decode_all`, the unified
  client returns the same `body: Bytes`.

### 2. ControlParameters encoding for web mutations (the actual bug fix)

- [ ] **2a.** Rewrite `run_cmd_web` (currently `app_web.rs:532-579`) to
  build `ndn_config::ControlParameters` and call `.encode()` instead of
  shoving `prefix\0face_id\0cost` strings as `ApplicationParameters`.
- [ ] **2b.** Audit the per-verb param layout against
  `ndn-mgmt/src/lib.rs::handle_*` (rib, faces, fib, strategy-choice,
  cs, security, coding, rate-limit). For each web-supported `DashCmd`,
  document which CP fields are required.
- [ ] **2c.** Add a witness under `testbed/tests/audit/` that exercises
  faces/create, rib/register, strategy-choice/set from the web client
  against `ndn-fwd` and asserts the ControlResponse status is 200.
  Exit 1 today, exit 0 after fix. (Witness-first compliance.)
- [ ] **2d.** Surface mgmt errors to the user via `error_msg` instead
  of the current silent `tracing::warn!`.

### 3. Browser-engine path: full MgmtHandles  ✅ landed 2026-05-13

- [x] **3a.** ~~Extract a reusable builder in `ndn-mgmt`.~~ Skipped —
  the in-page config diverges enough from `ndn-fwd`'s (no TOML, no
  FilePib, no DVR/discovery cfg, no daemon-identity signer) that a
  shared builder would mostly carry `None`s. In-page construction is
  ~30 lines and lives in `browser_engine.rs::init`. Revisit if a
  third caller appears.
- [x] **3b.** `MgmtHandles` is now populated with coding/rate-limit
  handlers + replay cache.
- [x] **3c.** Added `ndn-coding` + `ndn-ratelimit` to the
  `browser-engine` feature; rate-limit hook attached to the wasm
  engine via `WasmEngineBuilder::with_rate_limit_hook`.
- [x] **3d.** Documented: `security_is_ephemeral=true`,
  `require_signed_commands=false`, replay cache enabled (cheap; only
  consulted on validated signed commands, which is never in default
  in-page config). Trust-anchor support is a one-line flip if the
  dashboard grows a trust-anchor flow.

#### 3 — follow-ups (not blockers for correctness floor)

- [ ] **3e.** FEC encode/decode pipeline stages aren't wired on wasm
  yet. The mgmt handler now installs policies into the table, but the
  engine doesn't consult the table on the data path. Tracking under
  Effort B (Coding view redesign).
- [ ] **3f.** Wasm-friendly `log_inspector` — `tracing_subscriber`
  reload isn't a thing in the page; a small ring buffer + filter
  setter behind the same `LogInspector` trait would let the in-page
  engine answer `log/*` verbs. Effort B.

### 4. Eliminate hand-written JS strings  ✅ landed 2026-05-13

- [x] **4a.** Dark-mode toggle — CSS rewritten `html.light-mode` →
  `.light-mode`; reactive `class:` binding on the layout root div in
  both `app.rs` and `app_web.rs`. Six `document::eval` sites deleted.
- [x] **4b.** Logs autoscroll — zero-height sentinel div at the bottom
  of the list, `onmounted` captures `Rc<MountedData>`, `use_effect`
  watching `filtered` calls `sentinel.scroll_to(ScrollBehavior::Instant)`.
  Pure Dioxus — no `document::eval`, no JS string.
- [x] **4c.** Tools clipboard — `arboard` (OS clipboard crate, added
  as a desktop-only optional dep). Errors surface via toast.
- [x] **4d.** CI grep guard added to `.github/workflows/ci.yml`:
  greps `crates/tooling/ndn-dashboard/src` for `document::eval`,
  fails on any non-comment match.

### 5. AppCtx hygiene  ✅ landed 2026-05-13

- [x] **5a.** Took the lighter approach: cfg-gate `router_cmd` and
  `tool_cmd` *fields* on `AppCtx` directly with
  `#[cfg(feature = "desktop")]`, rather than splitting into two
  structs. All callers were already in desktop-only views; no view
  code changes were needed. Web build dropped the two no-op
  stub coroutines.
- [x] **5b.** Deleted the `pub enum ToolCmd {}` web stub (no longer
  reachable). `RouterCmd` declaration in `app_shared.rs` cfg-gated
  to desktop (duplicate declaration in `app.rs` predates workspace
  split; out of scope to dedupe here).

### 6. Pre-push verification  ✅ landed 2026-05-13

- [x] **6a.** Three-target build matrix green: desktop, web (wasm32),
  browser-engine (wasm32), witness-export (wasm32).
- [x] **6b.** Native witness — `crates/spec/ndn-mgmt/tests/web_wire_e2e.rs`
  exercises CP-in-AppParameters mutation, ControlResponse-shape, and
  dataset-shape replies against an in-process `mount_management`.
  Three cases, 110 ms total. Runs on every `cargo test` invocation.
- [x] **6c.** Browser witness — `testbed/tests/browser/wsmgmt_wire.spec.ts`
  drives `WsMgmtClient` (real dashboard code, wasm-bindgen-exposed
  via the `witness-export` feature) against a live `ndn-fwd` over real
  Chromium WebSocket. Five cases: `status/general`, `faces/list`,
  `cs/config`, `rib/register`, `faces/create`. Caught a real bug
  during development (the original `WsMgmtClient` didn't strip
  `LpPacket` from incoming Data — fix: `ws_mgmt.rs::strip_lp`).
- [x] **6d.** CI integration — `.github/workflows/browser.yml`:
  added build step + extended `paths:` filter to include
  `crates/spec/ndn-mgmt/**` and `crates/tooling/ndn-dashboard/**`.
  The doc-eval grep guard from §4d lives in `ci.yml`.
- [x] **6e.** Existing `mgmt_on_wasm` 12-case contract not modified;
  the new wsmgmt_wire spec is additive.

### 7. Bonus bug found by the browser witness

Pre-this-session, `WsMgmtClient::parse_response` called
`Data::decode` directly on the WebSocket frame. ndn-fwd's WebSocket
face LP-wraps every outgoing packet (`ndn-faces/src/net/websocket.rs:182`),
so the bytes arriving at the client are an `LpPacket` whose fragment
is the real Data. `Data::decode` would have failed on every reply.
The native witness (in-proc `mount_management` via `InProcFace`) didn't
catch this because `InProcFace` doesn't LP-wrap. The browser witness
*did* catch it. Fix: inline `strip_lp` in `ws_mgmt.rs`. **This is
exactly the marginal value (b′) was supposed to provide over (a)** —
gloo-net + real WebSocket transport coverage.

## Out of scope (Effort B — separate notes)

- Coding interactive UI (K/N tuner, recovery curve)
- Rate-limit token-bucket gauges
- Fleet topology graph
- Security identity tree + NDNCERT issuance wizard
- Onboarding as in-browser join client (camera/QR)
- Overview → Explorer (per-stage pipeline timing, replay-guard counters)
- `?engine=local` becoming the default

## Reference impl pointers

- Mgmt verb handlers: `crates/spec/ndn-mgmt/src/lib.rs:1094-3554`
- CP encoder: `crates/extension/ndn-config/src/control_parameters.rs:139`
- CR parser: `crates/extension/ndn-config/src/control_response.rs:71`
- Wasm engine builder: `crates/spec/ndn-engine/src/engine.rs:520+`
- Wasm-witness contract: `testbed/tests/audit/` (`mgmt_on_wasm` memory)

## Risks / unknowns

- `ndn-ipc` currently is desktop-only (Unix socket). Adding a
  `Transport` enum may pull `gloo-net`/`web-sys` into its dep graph;
  may need a parallel crate (`ndn-mgmt-client`?) instead.
- Replay cache for the in-page engine: needs a wasm-friendly time
  source (`web-time::Instant` already used elsewhere).
- Some `DashCmd` variants (`SecurityEnroll`, `YubikeyDetect`,
  `SchemaSet`) have no obvious web equivalent — leave them
  desktop-only with a typed compile-time guard, not a runtime warn.
