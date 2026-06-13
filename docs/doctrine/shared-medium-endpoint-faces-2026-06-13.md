# Shared-medium faces — one face, many endpoints

**Status:** decision, 2026-06-13. Gates the `ndn-transport` face model and
the `faces/*` management surface.
**Audience:** face/transport maintainers, `ndn-mgmt` maintainers,
NFD-interop auditors, operators wiring `nfdc`-style tooling against ndn-fwd.
**Scope:** why ndn-rs binds **one face per local socket** and distinguishes
remote peers by endpoint id, where NFD creates **one on-demand face per
remote endpoint**. Records the accepted consequences and the NFD-compat
boundary so the divergence is defended, not silently carried.

**Decision (read this first):**

1. **One face per local datagram socket.** A UDP/shared-medium face in
   ndn-rs owns a local socket and serves every remote that sends to it. The
   remote is identified by a `FaceAddr`-derived **endpoint id**, used for
   LP-reassembly keying and source attribution — *not* by minting a new
   face per remote.
2. **NFD diverges here deliberately.** NFD's `UdpChannel` keeps a
   `m_channelFaces` map keyed by remote endpoint and, on a datagram from an
   unknown source, creates an on-demand face
   (`NFD/daemon/face/udp-channel.cpp:150` `createFace`, persistency
   `FACE_PERSISTENCY_ON_DEMAND` at `:126`). ndn-rs collapses that map into a
   single face plus an endpoint axis inside the transport.

## Why

NDN is data-centric: a face is a packet conduit, not a connection to a
peer. On a genuinely shared medium (Wi-Fi/NAN/BLE/multicast — the mobile
mesh targets) "a face per remote" is an IP-host-centric abstraction that
doesn't map onto a broadcast L2 where there is no per-peer link to begin
with. Keying reassembly and Nack policy by endpoint id gives the
correctness that actually matters on shared media without manufacturing
per-peer face objects the medium doesn't have.

## Consequences accepted

- **No per-remote persistency / counters / `faces/list` rows** for UDP
  peers. `faces/update` options apply to the shared face, not one remote.
- **No on-demand → persistent upgrade** path per remote via management.

## Consequences mitigated (witnessed)

- **Reassembly collision** across remotes on one face: `pending` is keyed by
  `(endpoint_id, seq)` per NFD's `(EndpointId, Sequence)` key — audit
  **N.02** (RUST-UNIT + LIVE-UDP).
- **Nack policy on shared media**: Nacks treated as point-to-point and not
  propagated across a multi-access face — audit **N.09** (RUST-UNIT +
  LIVE-UDP).

## NFD-compat boundary

Management clients that expect to **enumerate or destroy per-remote UDP
faces** will see one face. The supported pattern for NFD-shaped per-remote
faces is explicit `faces/create` of unicast faces toward known peers (as
the DV neighbor config already does).

## Revisit trigger

If interop tooling (`nfdc`-driven workflows, autoreg-style readvertise
tools) is found to require per-remote face rows, implement an
**endpoint → virtual-face projection above the transport** (synthesising
`faces/list` rows and per-endpoint counters from the endpoint table) rather
than changing the transport to mint real faces. That keeps the shared-medium
core intact while presenting the NFD shape where operators need it.

## Revisions

- 2026-06-13 — initial decision.
