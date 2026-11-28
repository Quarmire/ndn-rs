# ndn-ipc

Connects application processes to the NDN forwarder over Unix sockets, with an optional shared-memory SPSC ring buffer for high-throughput data paths. Provides chunked transfer for objects larger than a single NDN packet, and a local service registry for prefix advertisement and lookup.

## Key Types

| Type / Trait | Role |
|---|---|
| `IpcClient` | Unix-socket client endpoint for app-to-forwarder communication |
| `IpcServer` | Unix-socket server endpoint (used by the forwarder) |
| `RouterClient` | Ergonomic wrapper around `IpcClient` for common app operations |
| `MgmtClient` | Control-plane client — sends NFD management commands to the forwarder |
| `events::EventSubscription` | Follows the daemon's trust or links change notifications in order, on a connection of its own (resync on a gap; see `docs/specs/mgmt-trust.md` § Notifications) |
| `ChunkedProducer` | Segments a large object and serves it over NDN |
| `ChunkedConsumer` | Reassembles a segmented object from multiple Data packets |
| `ServiceRegistry` | Local service advertisement and prefix lookup |
| `forwarder_client::DataPlane` / `DataPlaneFactory` | The seam for a data plane beside the unix socket (the shared-memory ring of `ndn-ipc-shm` plugs in here): packets, and channel frames through `side_frame_max`, `open_side`, `send_side`, `try_send_side`, `side_ready`, `recv_side`, `side_dropped` |

## Data planes and channel frames

A `ForwarderClient` reaches the daemon over the unix socket (management always; packets and channel frames there when no other plane is installed) or over a **data plane** installed with `ndn_ipc_shm::install()` (the shared-memory ring, in ndn-ext). One plane carries a node's NDN packets and its channel frames (`emit`/`get` of `ndn-heap`, `docs/specs/channel.md` §14.10): over the unix socket as side records beside the NDN packets, over shared memory on lanes of the ring beside the NDN rings, one per frame class (§14.14). `side_frame_max()` says what the client can carry (0: nothing, a plane that predates channel frames), `open_side()` says to the forwarder that the client reads channel frames (it sends none otherwise), a stream frame waits for room and a datagram frame is refused `Full` and kept by the node, so the first hop holds back and drops nothing. `connect_unix_only` keeps a client on the socket.

## Feature Flags

| Flag | Default | Description |
|---|---|---|
| `spsc-shm` | yes | Enables SPSC shared-memory ring-buffer transport via `ndn-face-local` |

## Usage

```rust
use ndn_ipc::RouterClient;

let client = RouterClient::connect("/run/nfd/nfd.sock").await?;
client.register_prefix(&"/myapp/data".parse()?).await?;
```

Part of the [ndn-rs](../../README.md) workspace.
