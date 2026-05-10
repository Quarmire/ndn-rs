# Dashboard ↔ multi-forwarder interop — design note

**Date:** 2026-05-10
**Status:** design recommendation; wiring partially landed in this session.

## The question

`crates/tooling/ndn-dashboard` was conceived before the audit work
and assumes it manages an `ndn-fwd` process specifically. The
NDN community ships three production-grade forwarders that all
speak the *same* NFD management protocol (a published spec):

| Project | Forwarder binary | Repo |
|---------|------------------|------|
| ndn-rs  | `ndn-fwd`        | this workspace |
| ndn-cxx | `NFD`            | `named-data/NFD` |
| ndnd    | `YaNFD`          | `named-data/ndnd` |

The dashboard should be able to manage *any* of them. The
question this note answers: how is the multi-forwarder boundary
expressed — at compile time, at runtime, or via auto-detect?
And: with Phase 7 landed (ndn-engine compiles to wasm32), can the
dashboard *be* the forwarder when it's running in a browser tab?

## Recommendation: runtime, with auto-detect fallback

**Pick:** runtime, via a `ForwarderProfile` enum selected by
`--forwarder=<name>` CLI flag, defaulting to auto-detect.

Three reasons:

1. **Operators don't recompile** to switch forwarders. A single
   `ndn-dashboard` binary that works against any of the four is
   strictly more useful than four binaries that each only work
   against one.

2. **The NFD mgmt protocol is the same wire format across all
   four.** Per `feedback_nfd_mgmt_compat`: ndn-rs's mgmt
   protocol explicitly follows the NFD spec, not a custom
   protocol. NFD, ndnd, and YaNFD all speak the same protocol
   for the same reason. The differences are configuration
   (socket paths, default identity names) and capability
   (which face kinds available, which strategies present), not
   wire format.

3. **Capability differences are discovered, not hardcoded.**
   `/localhost/nfd/status/general` returns the running
   forwarder's feature set; the dashboard reads this at connect
   and adapts the UI surface accordingly. Compile-time gates
   would force operators to know in advance what the forwarder
   supports — fragile and unnecessary.

When *is* compile-time gating appropriate? Only for genuinely
incompatible code paths — e.g., an `ndn-rs`-specific
`/ndn-rs/demo-ca/tokens/list` endpoint that NFD literally
can't serve. Those are gated behind a Cargo feature
(`ndn-rs-extensions`) that hides UI panels but doesn't fork the
core mgmt path. The dashboard ships with that feature on by
default; turning it off produces a build that works against
NFD/ndnd/YaNFD with a slimmer UI.

## Connection mode — orthogonal to profile

The profile says *which forwarder*. The connection mode says
*how the dashboard reaches it*. Four modes:

| Mode | Target | Notes |
|------|--------|-------|
| `Spawn { profile, socket }` | desktop | Dashboard launches the binary as a child; Start/Stop controls visible. |
| `Attach { profile, socket }` | desktop | Dashboard connects to an already-running forwarder over its mgmt Unix socket. No Start/Stop. |
| `WebSocket { profile, url }` | web | Dashboard speaks NFD-mgmt over a WebSocket. Forwarder runs `[listeners.websocket]`. |
| `BrowserEngine` | web | Dashboard hosts an in-page `ndn_engine::ForwarderEngine` via `WasmEngineBuilder`. Profile implicitly `NdnFwd`; mgmt Interests dispatch in-page without leaving the tab. |

`BrowserEngine` is the new path enabled by Phase 7
(`project_phase7_engine_in_browser` memory): ndn-engine compiles
to wasm32 and the dispatcher / PIT / FIB / CS all run in-browser.
The reference implementation lives in
`crates/tooling/dioxus-demo/src/engine.rs` (~200 lines), proven
by the cache-hit witness on 2026-05-09. Bringing it into
ndn-dashboard means the browser tab IS the forwarder — useful
for browser-only deployments, demos, and self-hosters who'd
rather not run a separate `ndn-fwd` process.

Today this is wired as a **stub** behind a `?engine=local` query
string switch — the resolution path picks the mode but the
init function (`browser_engine::init_browser_engine`) returns an
error pointing at the integration recipe. Promoting from stub to
working is mechanical (copy `DynFace` + channel-actor wrapper from
dioxus-demo, add a `MockWsMgmtClient` that intercepts mgmt
Interests and round-trips them through the in-page engine instead
of a WebSocket) but not yet done — the cargo-feature gating
(`browser-engine`) is documented at the top of
`browser_engine.rs`.

## What `ForwarderProfile` carries

```rust,ignore
pub enum ForwarderProfile {
    /// ndn-rs's forwarder. Default socket
    /// `/run/ndn-fwd/ndn-fwd.sock`; binary `ndn-fwd`.
    NdnFwd,
    /// ndn-cxx's NFD. Default socket `/var/run/nfd.sock`;
    /// binary `nfd`.
    Nfd,
    /// ndnd's YaNFD. Default socket `/run/nfd/nfd.sock`;
    /// binary `yanfd`.
    YaNfd,
}

impl ForwarderProfile {
    pub fn default_socket(self) -> &'static Path { ... }
    pub fn binary_name(self) -> &'static str { ... }
    pub fn human_label(self) -> &'static str { ... }
    /// Capabilities the dashboard should *expect* before doing
    /// runtime discovery. Discovery overrides this list.
    pub fn known_extensions(self) -> &'static [Extension] { ... }
}
```

Auto-detect tries each profile's default socket in order: `NdnRs`
first (we're shipping in the same workspace), then `Nfd`, then
`Ndnd`, then `YaNfd`. First socket that responds to a
`/localhost/nfd/status/general` Interest wins; the response
identifies the forwarder.

CLI surface (desktop):

```text
ndn-dashboard                          # auto-detect
ndn-dashboard --forwarder=nfd          # force NFD (ndn-cxx)
ndn-dashboard --forwarder=yanfd        # force YaNFD (ndnd)
ndn-dashboard --forwarder=ndn-fwd --socket=/var/run/foo.sock
                                       # force ndn-fwd profile but custom path
```

CLI parsing accepts both project name and binary name —
`--forwarder=ndn-rs` ≡ `--forwarder=ndn-fwd`,
`--forwarder=ndn-cxx` ≡ `--forwarder=nfd`,
`--forwarder=ndnd` ≡ `--forwarder=yanfd`.

Web surface (query string on the dashboard URL):

```text
?forwarder=nfd&ws=ws://nfd.example:9696/ws/   # force NFD over WS
?engine=local                                  # in-page engine (stubbed)
```

Feature flag (compile-time):

```toml
# Default: ndn-rs extensions visible.
[features]
default = ["desktop", "ndn-rs-extensions"]
ndn-rs-extensions = []
```

Building without `ndn-rs-extensions` produces a dashboard with no
demo-CA / SafeBag-export / TokenChallenge UI — strictly the
panels that any NFD-mgmt forwarder serves.

## What lives in the runtime profile vs the wire layer

Three layers:

| Layer | Common to all forwarders | Per-forwarder |
|---|---|---|
| Wire (mgmt Interest/Data) | NFD spec — TLV encoding, request/response shape, status codes | — |
| Connection | Unix socket / TCP / WebSocket | Socket path |
| Capability | `/localhost/nfd/status/general` | Which extensions present (e.g. ndn-rs's demo CA) |

The dashboard's wire layer is already correct (the `ws_mgmt`
client in `src/ws_mgmt.rs` and the `ndn-ipc::ForwarderClient`
both speak NFD-shape mgmt). This refactor adds the connection
+ capability layers.

## What's landing in this session

1. `src/forwarder_profile.rs` — `ForwarderProfile` (3 variants)
   + `Extension` + `ConnectionMode` (4 variants) + `resolve_static`
   / `auto_detect` / `resolve_web`. `OnceLock`-backed
   `install_selected` / `selected` / `selected_profile` so
   process-wide call sites can read the resolved selection
   without threading it through every call.
2. `src/forwarder_proc.rs::find_binary_for(profile)` — profile-
   aware `$PATH` lookup; the legacy `find_binary()` shim was
   removed.
3. `src/main.rs` — parses `--forwarder=` / `--socket=`, resolves
   via `resolve_static` → `auto_detect` → `NdnFwd` fallback,
   logs the selection, installs it via `install_selected`.
4. `src/app.rs` — Start-router coroutine reads
   `selected_profile()` and calls `find_binary_for(prof)`;
   `default_socket_path()` uses `selected().1`. Existing
   socket_path text input is still operator-overridable.
5. `src/app_web.rs` — `default_ws_url()` calls `resolve_web()`
   on the page query string and logs the selection.
6. `src/browser_engine.rs` (new) — stub for the in-page
   `ndn_engine` integration, with the cargo-feature wiring
   recipe documented at the top and a `Result::Err` returned
   from `init_browser_engine` until the recipe lands.

What's *not* landing in this session:

- **In-page engine implementation.** Stub today; the recipe is
  documented (`browser_engine.rs` doc-comment + this note).
  Mechanical port from `crates/tooling/dioxus-demo/src/engine.rs`.
- **`/localhost/nfd/status/general` capability discovery** at
  connect. The profile returns a *static* expected-extensions
  list today; promoting to dynamic discovery is the natural
  next step.
- **Compile-time `ndn-rs-extensions` feature.** The flag is
  documented here; gating the actual UI panels behind it is
  follow-on (touches every view that surfaces an ndn-rs-only
  feature).
- **NFD / YaNFD-specific quirks.** Each has small divergences
  from the spec (e.g. NFD's older route-add encoding variants)
  that the dashboard will discover only by running against
  them. Tests TBD.
- **The broader UI-quality refresh** per
  `feedback_explorer_quality_bar`,
  `feedback_explorer_circuit_analogy`,
  `feedback_dioxus_ndn_native`, `feedback_config_management`.
  ~14 kLOC of view-layer work; separate, focused refactor.

## Versioning + interop matrix

The dashboard advertises its supported forwarders + tested
versions in the README:

```
| Forwarder | Project | Tested versions | Status   |
|-----------|---------|-----------------|----------|
| ndn-fwd   | ndn-rs  | this workspace  | primary  |
| NFD       | ndn-cxx | 22.12, 24.07    | untested |
| YaNFD     | ndnd    | latest          | untested |
```

"Untested" means we shipped the profile but haven't run the
witness against it. Operators are explicitly invited to file
issues with their forwarder version in the title.

## What this enables

- A single `ndn-dashboard` binary works against the four major
  Rust/Go/C++ NDN forwarders.
- ndn-rs operators get the full feature set (demo CA, SafeBag
  export, TokenChallenge invite tokens) automatically.
- NFD/ndnd/YaNFD operators get the spec-baseline UI
  automatically.
- Future forwarders can be added by appending one variant to
  `ForwarderProfile` + a default socket — no architectural
  change.

## What this doesn't enable

- Cross-forwarder federation (running a dashboard that sees
  *multiple* forwarders simultaneously). Each dashboard
  instance owns one forwarder connection. Federation is a
  view-layer concern that's out of scope here.
- Live forwarder switching (changing `--forwarder` without
  restart). Possible as future work; the connection layer
  needs reconnect logic that doesn't exist today.
- Mgmt-protocol version negotiation. NFD's mgmt protocol has
  evolved over major releases; older forwarders may reject
  newer command shapes. The dashboard sends the spec-canonical
  shape; reception of error codes is left to the caller to
  surface as "operation not supported on this forwarder."
