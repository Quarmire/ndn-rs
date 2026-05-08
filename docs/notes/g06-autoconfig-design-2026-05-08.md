# G.06 Design: NDN AutoConfig + Neighbor Liveness

Date: 2026-05-08  
Status: COMPLETED 2026-05-08  
Audit finding: `docs/notes/spec-compliance-audit-2026-04-20.md § G.06`

## Problem

`ndn-discovery` uses SWIM-style gossip (epidemic membership + probe/ack failure
detection) for both hub discovery and neighbor liveness.  SWIM is not an NDN
protocol: it has no NDN semantics, runs over NDN packets as a transport, and is
not interoperable with any standard NDN forwarder.

The wiki's "NDN-native discovery" claim is false while SWIM is in place.

## SWIM responsibilities and their NDN-native counterparts

| SWIM responsibility | NDN-native counterpart |
|---------------------|------------------------|
| Hub discovery (find a WAN forwarder when no static config given) | NDN AutoConfig (`/localhop/ndn-autoconf/hub` Interest via multicast, then NDN-FCH) |
| Neighbor liveness (are configured neighbors reachable?) | Per-neighbor probe Interest exchange, three-strikes liveness |
| Epidemic membership gossip (spread neighbor lists) | Deleted; reachability is carried by the routing protocol (NLSR/DV), not a separate gossip layer |

## NDN AutoConfig — wire protocol

Reference: `NFD/tools/ndn-autoconfig/procedure.cpp:72-76` (four-stage pipeline).

**Stage 1: Multicast hub discovery** — `NFD/tools/ndn-autoconfig/multicast-discovery.cpp`

Interest: `/localhop/ndn-autoconf/hub`  
Flags: CanBePrefix=true, MustBeFresh=true, InterestLifetime=4 s  
(`multicast-discovery.cpp:38,131-133`)

The hub's autoconfig server (ndn-autoconfig-server) pre-creates a versioned Data:
- Name: `/localhop/ndn-autoconf/hub/<version>` (`ndn-autoconfig-server/program.cpp:53`)
- Content: TLV `{ type=0x72 (nfd::Uri), value=<UTF-8 FaceUri string> }`  
  (`ndn-autoconfig-server/program.cpp:56`)
- FreshnessPeriod: 1 h
- NOT JSON — TLV with nfd::Uri element type 0x72

**Stage 2: DNS SRV** (`NFD/tools/ndn-autoconfig/guess-from-search-domains.cpp`)  
DNS `_ndn._udp.<search-domain>` SRV record → hub hostname.

**Stage 3: NDN-FCH** (`NFD/tools/ndn-autoconfig/ndn-fch-discovery.cpp`)  
HTTP GET to configured NDN-FCH URL; response body is the hub hostname (plain text).  
Client prepends `udp://` to form the FaceUri.

**Stage 4: Identity name** (`NFD/tools/ndn-autoconfig/guess-from-identity-name.cpp`)  
Derives hub hostname from the local signing identity's name.

**Phase 3 scope**: Implement stages 1 (multicast) and 3 (NDN-FCH).  
Stages 2 and 4 require OS DNS resolver integration and keychain access respectively;
deferred to a follow-up.

## Neighbor liveness — probe protocol

There is no standardized "link-local neighbor probe" protocol in NDN separate
from NLSR's Hello protocol.  NLSR Hello (`/<neighbor>/nlsr/INFO/<own_name_tlv>`)
is routing-protocol-specific.  ndn-rs uses an ndn-rs convention:

Probe Interest: `/ndn/local/nd/probe/ping/<neighbor_name>/<nonce>`  
- Link-local scope (under `/ndn/local/`), does not leave the local segment
- `<nonce>` is a 4-byte big-endian random value for pending-Interest matching
- InterestLifetime = 4 s; no CanBePrefix

Probe Data: same name as Interest  
- DigestSha256 signed (no trust chain needed for liveness check)
- FreshnessPeriod = 0 (never cached)

Why `/ndn/local/nd/probe/ping` and not `/localhop/<neighbor>/probe`:  
The `DiscoveryProtocol` trait routes inbound packets by claimed prefix
(`CompositeDiscovery`).  Using `/localhop/<neighbor>` would require the protocol
to claim a different prefix per neighbor, which isn't supported.  Using
`/ndn/local/nd/probe/ping` as a fixed prefix covers both outgoing probe Data
responses and incoming probe Interests in one claimed scope.

## What to PRESERVE from the SWIM implementation

- `DiscoveryProtocol` trait — unchanged
- `NeighborTable` / `NeighborEntry` / `NeighborState` — reused by probe protocol
- `DiscoveryContext` — unchanged
- `tokio::sync::watch<NeighborView>` pattern — probe protocol emits state changes
- Timing constants: probe_interval → reuses `hello_interval_base` from config

## What to DELETE

- `gossip/epidemic.rs` (`EpidemicGossip`) — no NDN-native analog; membership
  is conveyed by routing LSAs, not gossip.  No external callers.
- Note: `gossip/svs_gossip.rs` (`SvsServiceDiscovery`) is NDN-native (SVS sync);
  keep it.

## Migration completed 2026-05-08

All external coupling removed:
- `ndn-faces/src/l2/ether_nd.rs` (orphan) deleted.
- `crates/engine/ndn-discovery/src/ether_nd.rs` added — `EtherNeighborDiscovery`
  wraps `NeighborProbeProtocol`.
- `ndn-mobile/src/engine.rs` migrated from `UdpNeighborDiscovery` to
  `NeighborProbeProtocol`.
- `hello/` directory and `strategy/swim.rs` deleted from `ndn-discovery`.
- `DiscoveryConfig` fields `swim_indirect_fanout` and `gossip_fanout` removed.
- Example (`discovery-lan`) and router binary (`ndn-fwd`) updated.

## Commit sequence

```
docs(notes): G.06 AutoConfig design plan
feat(ndn-discovery): AutoConfig client + neighbor probe modules
refactor(ndn-discovery): wire DiscoveryProtocol trait to new impls
refactor(ndn-discovery): remove epidemic gossip (no external callers)
test(testbed): G.06 hub-discovery + neighbor-probe witnesses
docs(audit, wiki, architecture): G.06 RESOLVED 2026-05-08
refactor(ndn-faces, ndn-mobile): migrate to NeighborProbeProtocol
refactor(ndn-discovery): delete SWIM hello/ tree
test(testbed): G.06 SWIM-deletion + ethernet-probe witnesses
docs(audit, wiki, architecture): G.06 SWIM migration complete 2026-05-08
```
