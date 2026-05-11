# Candidate wasm-friendly discovery — `BroadcastChannelDiscovery`

Status: design sketch, no code landed yet.

The wasm engine ships `NoDiscovery` only.  Link-layer multicast
hello (`ndn-discovery`'s `UdpHello`, `EtherHello`) has no
browser-tier analogue — there is no UDP multicast and no L2.
This note sketches what a real wasm `DiscoveryProtocol` would
look like, with the rationale for why it's tabled until a
consumer needs it.

## The DiscoveryProtocol trait

```rust,ignore
pub trait DiscoveryProtocol: Send + Sync + 'static {
    fn on_face_up(&self, face_id: FaceId, ctx: &dyn DiscoveryContext);
    fn on_face_down(&self, face_id: FaceId, ctx: &dyn DiscoveryContext);
    fn on_tick(&self, now: Instant, ctx: &dyn DiscoveryContext);
}
```

Three hooks; the implementation owns however it learns about
neighbors and feeds them through `ctx` (which updates the
`NeighborTable` and triggers RIB propagation as appropriate).

## Browser-tier hello surfaces

| Surface              | Reach            | Notes |
| -------------------- | ---------------- | ----- |
| `BroadcastChannel`   | same origin      | All tabs / workers of one origin |
| `SharedWorker`       | same origin      | Already shared — discovery is moot |
| `localStorage` event | same origin      | Storage-event hack; older browsers |
| WebRTC signaling     | arbitrary peers  | Signaling is the discovery channel |
| WebTransport peer    | arbitrary server | Server already known by URL |

`BroadcastChannel` is the cleanest in-origin candidate.  WebRTC
discovery already lives *outside* the engine (the signaling
server tells each peer who to dial); the engine doesn't need a
hello protocol there.  WebTransport is a known-server transport;
no discovery needed.

So the only place a wasm `DiscoveryProtocol` impl helps is
**cross-tab discovery within an origin**, and even there
SharedWorker collapses the case — every tab joins the same
engine instance.  The only remaining scenario is "multiple
SharedWorker instances inside one browser without a unifying
worker", which is a rare configuration.

## Sketch: `BroadcastChannelDiscovery`

```rust,ignore
use std::sync::{Arc, RwLock};
use std::time::Duration;
use web_time::Instant;
use ndn_discovery_core::{DiscoveryContext, DiscoveryProtocol, NeighborState};
use ndn_packet::Name;
use ndn_transport::FaceId;

pub struct BroadcastChannelDiscovery {
    channel_name: String,
    own_router: Name,
    advertise: RwLock<Vec<Name>>,
    last_hello: RwLock<Instant>,
    hello_period: Duration,
    // `web_sys::BroadcastChannel` handle held by the implementation
    // (wasm32 only — cfg-gated).
    #[cfg(target_arch = "wasm32")]
    bc: web_sys::BroadcastChannel,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct HelloMsg {
    router: String,
    prefixes: Vec<String>,
    timestamp_ms: u64,
}

impl DiscoveryProtocol for BroadcastChannelDiscovery {
    fn on_face_up(&self, _face_id: FaceId, _ctx: &dyn DiscoveryContext) {
        // Faces aren't peer-discovered here — `on_tick` does the work.
    }
    fn on_face_down(&self, _face_id: FaceId, _ctx: &dyn DiscoveryContext) {}

    fn on_tick(&self, now: Instant, ctx: &dyn DiscoveryContext) {
        // Send periodic hello.
        if now.duration_since(*self.last_hello.read().unwrap()) > self.hello_period {
            *self.last_hello.write().unwrap() = now;
            let msg = HelloMsg {
                router: self.own_router.to_string(),
                prefixes: self.advertise.read().unwrap().iter().map(|n| n.to_string()).collect(),
                timestamp_ms: web_time::SystemTime::now()
                    .duration_since(web_time::SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
            };
            #[cfg(target_arch = "wasm32")]
            {
                let json = serde_json::to_string(&msg).unwrap_or_default();
                let _ = self.bc.post_message(&JsValue::from_str(&json));
            }
        }
        // Receiver side: `bc.onmessage` calls `ctx.upsert_neighbor(...)`
        // with `NeighborState::Established { last_seen: now }`.  Wiring
        // the closure into `bc.set_onmessage` is the wasm-glue piece
        // omitted from this sketch.
    }
}
```

## Why this is tabled

1. **No demand.**  Today every wasm consumer (dioxus-demo,
   dashboard `?engine=local`) runs a single SharedWorker engine
   per origin.  No two engines in the same origin need to
   discover each other.
2. **WebRTC peering does its own discovery.**  When two browsers
   peer via WebRTC, the signaling channel tells each side who to
   dial — that *is* the discovery layer.  The engine's
   `DiscoveryProtocol` would add a redundant hello loop.
3. **Origin isolation is by design.**  `BroadcastChannel` is
   origin-scoped — it can't discover peers on other origins.
   Cross-origin discovery requires a deliberate signaling
   server, which lives outside the engine.
4. **Cost of half-built abstractions.**  Adding a partial impl
   risks giving callers an API that doesn't actually mean what
   they think it means (e.g. they assume cross-host discovery
   and get cross-tab-same-origin).

## When to revive

- Multi-origin browser federations (rare) want hello-equivalent.
- The `BroadcastChannel` scenario gains a real consumer (e.g.
  inter-worker discovery if SharedWorker isolation evolves).
- A wasm-buildable routing protocol (NLSR-style) lands and
  expects discovery to populate its neighbor table.

Until then, `NoDiscovery` is the right answer — explicit, cheap,
and honest about what the wasm engine knows about its peers.
