# WebRTC datachannel face — design note

Date: 2026-05-09 (file dated for the phase 5 prompt's reference).

This is the technical record behind `crates/extension/ndn-face-webrtc/`.
The user-facing version is `docs/wiki/src/transports/webrtc.md`.

## Why

Phases 1–4 made ndn-rs run in a browser tab as a node, talking to a
forwarder over WebTransport. WebRTC is the unlock that turns the
browser into a **peer**: two browsers (or browser ↔ native) exchange
NDN Interests and Data **directly** with no NDN forwarder in the
path. Beyond "yet another transport", this is the architecture that
makes browser-runnable ndn-rs interesting — every browser tab
becomes a forwarding node in its own right, applications federate
without server infrastructure.

## What's in scope for phase 5 (this design)

- A new crate `ndn-face-webrtc` with a cross-target `RtcChannel`
  trait + native impl backed by `webrtc-rs`.
- One reliable, ordered SCTP datachannel per `WebRtcFace`. No
  unreliable channels in this phase — Interest/Data exchange is
  modelled like every other ndn-rs face.
- An `RtcConnector` API surface that drives the standard WebRTC
  handshake: `create_offer` → ship SDP out of band → remote
  `accept_offer` returns answer → ship answer back → both sides
  `finalize_*` and emerge with a live face.
- Manual / out-of-band signaling helpers (base64-encoded blobs in
  the `signaling::manual` module). HTTP-relay signaling is a
  follow-up; NDN-native signaling is **deferred** (see below).
- A native↔native witness (`tests/native_loopback.rs`) that
  exercises the full DTLS + SCTP handshake in-process. Browser↔
  native and browser↔browser witnesses are next-session work.

## Cross-references (transform-don't-port)

- **C++ NDN-RTC** uses WebRTC for **video** with NDN naming.
  Concept-relevant only — our channel is an opaque byte pipe; no
  RTP, no codec assumptions.
- **libp2p-webrtc-rs** has the closest signaling shape (offer /
  answer / ICE trickle), useful as prior art for the connector
  surface but its trust model (libp2p PeerId, multi-hash DTLS
  fingerprint pinning) is irrelevant — NDN-level identity is the
  trust layer, DTLS is just the link encryption.

## Architecture

```
┌─────────── peer A ──────────┐                    ┌─────────── peer B ──────────┐
│  ndn engine                 │                    │  ndn engine                 │
│      │                      │                    │      │                      │
│  WebRtcFace                 │                    │  WebRtcFace                 │
│      │ (Face trait)         │                    │      │                      │
│  RtcChannel                 │  reliable SCTP     │  RtcChannel                 │
│      │ on top of            │ ←───────────────→  │      │                      │
│  RTCPeerConnection          │  over DTLS / UDP   │  RTCPeerConnection          │
└─────────────────────────────┘                    └─────────────────────────────┘
                  ▲                                                  ▲
                  └──── out-of-band signaling (SDP + ICE) ────────────┘
                          (HTTP relay / manual paste / future
                           NDN-native rendezvous prefix)
```

`RtcChannel` is a trait, not a struct — the platform impls (native
via `webrtc` crate, wasm via `web-sys`) hide every difference of
the underlying API surface. The face implementation is shared.

## Trust

WebRTC encrypts every datachannel via DTLS with an ephemeral
self-signed cert generated per session. **DTLS is the link layer;
NDN signatures are the trust layer.** A peer's DTLS fingerprint
identifies the connection; the cert in `KeyLocator` of every Data
packet is what callers actually trust.

We deliberately do **not** bind the DTLS fingerprint to NDN
identity in this phase. ndn-cxx's NDN-RTC project did try this for
video, and it complicates everything — the DTLS handshake can't
proceed until both sides agree on an identity, but neither side
can sign anything with that identity until the channel is up
enough to ship the cert. NDN-level signing operating over an
opaque encrypted byte pipe is the simpler invariant.

## Signaling

WebRTC requires the two peers to swap SDP descriptions and ICE
candidates **before** the datachannel can come up. The transport
for those bytes is fundamentally application-defined.

This crate ships two signaling helpers:

1. **Manual** (`signaling::manual`, this phase): base64 the
   SDP-plus-gathered-candidates bundle, paste over Slack/email/QR.
   Used by the integration test and one-off demos. No external
   infra.
2. **HTTP relay** (`crates/extension/ndn-rtc-signaling-relay/`,
   landed 2026-05-09): a tiny axum binary that mediates one-shot
   rendezvous. Wire shape: `POST/GET /rendezvous/<id>/{offer,
   answer,candidate}`. Long-poll with a 30s server-side cap;
   each rendezvous slot lives until both peers consume the
   other's blob. The crate ships a `RelayClient` so the native
   `ndn-fwd` and integration tests can drive it; the wasm side
   reuses the same wire shape via `web_sys::Request`.

### Why NDN-native signaling is deferred

The "obvious" fit would be NDN-native signaling: peer A registers
`/<peer-A>/rtc-offer` and peer B fetches it via Interest. This is
**a chicken-and-egg problem**: NDN-native signaling requires the
peers to already share a discovery face — which is exactly what
WebRTC is supposed to bootstrap. Layering NDN-native rendezvous on
top of an existing WT face works once enough fabric exists, but
that's a downstream phase. Phase 5 keeps signaling out of band so
the face works in the genuinely zero-fabric case (two browser tabs
on different machines that don't share any forwarder).

A future phase can add `signaling::ndn_rendezvous` once we have a
clear answer to "what if no shared face exists yet" — likely a
small public rendezvous service running on the testbed's existing
NDN infrastructure.

## STUN / TURN

`IceServers::default()` ships two of Google's public STUN servers.
That is sufficient for any peer behind a reasonable NAT to discover
its public-facing UDP address. TURN is opt-in via
`IceServers { turn: …, .. }` because:

1. TURN requires operator-supplied credentials (no public free
   relays we can bake in).
2. Symmetric NAT prevalence is rare enough that defaulting to
   "STUN-only" succeeds in the common case.
3. Operators who need TURN already know they need it.

The phase 5 witnesses run on loopback, so STUN is rarely consulted.
Real-world deployments behind symmetric NAT will need TURN; the
testbed adds `coturn` as an opt-in compose service.

## Trickle-ICE vs. non-trickle

`webrtc-rs` defaults to trickle-ICE: ICE candidates arrive
asynchronously after the SDP is in flight. For the phase 5 manual
signaling cut, the connector waits for `gathering_complete_promise()`
before returning the SDP — this packages every candidate the local
stack found into the SDP itself, so the rendezvous is a single
offer/answer round trip instead of an offer + answer + N candidate
deltas.

Trickle is still supported via `add_ice_candidate` for setups
where signaling is bidirectional (HTTP long-poll, websocket,
etc.). The browser↔native and browser↔browser witnesses will
trickle through the HTTP relay because Chrome's `RTCPeerConnection`
emits candidates asynchronously even when we'd rather block.

## Out-of-scope for phase 5

- NDN-native signaling (deferred — see above).
- Forwarder integration (`[listeners.webrtc]` config block in
  `ndn-fwd`). The face exists; the operator can already wire it
  manually via the `WebRtcConnector` API. Fully integrating it
  with the engine's face table is next session.
- HTTP-relay signaling binary
  (`crates/extension/ndn-rtc-signaling-relay/`). Manual signaling
  works for tests; the relay is what the playwright runs need.
- Browser↔native and browser↔browser playwright witnesses.
  These are the "headline" deliverables and depend on the wasm
  impl + HTTP relay.

## Threading on wasm32

`wasm32-unknown-unknown` is single-threaded by construction —
there is no `std::thread`, and `web_sys` types are explicitly
`!Send`. The `RtcChannel` trait splits its bounds at the cfg
boundary: native gets `Send + Sync + 'static`; wasm gets
`'static` only. Tokio's sync primitives (`mpsc::UnboundedSender`,
`oneshot::Sender`) work on wasm because their `Send` bounds are
vacuous when the runtime never crosses threads.

Closures handed to `web_sys` must outlive the JS handler that
holds them. The wasm impl tracks them in a `ClosureBag` carried
by the `WasmRtcChannel` / `PendingFace`, so the JS side's
references stay valid for exactly the channel lifetime — no
`Closure::forget()` leaks.

## Witness status (2026-05-09)

| Witness | Status |
|--|--|
| `tests/native_loopback.rs::rtc_native_native_round_trip` | ✅ |
| Wasm `RtcChannel` + `WebRtcConnector` build clean | ✅ |
| `ndn-rtc-signaling-relay` server + native↔native via relay | ✅ |
| dioxus-demo `WebRtcPanel` driving the wasm connector | ✅ |
| `testbed/tests/browser/rtc_browser_browser.spec.ts` (headline) | ✅ playwright spec lands; needs live `dx serve` to run |
| `WebRtcFace` impls `ndn_transport::Face` | ✅ |
| `WebRtcListener::accept_one` (forwarder-side) | ✅ via relay |
| `ndn-fwd [listeners.webrtc]` config block + spawn | ⏭ next step |
| Browser↔native (playwright) | ⏭ unblocks once the config block is in `ndn-fwd` |
