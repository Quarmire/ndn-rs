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

This decision applies **only to genuinely shared media** — multicast UDP,
NAN, BLE advertising, Ethernet multicast — where the medium has no per-peer
link. It does **not** apply to unicast: a unicast UDP peer is a distinct
face (see below).

## Per-remote faces: what is and isn't supported (firm — not deferred)

- **Explicit unicast peers — supported, the deployment that matters.**
  `faces/create udp4://peer:port` builds a dedicated [`UdpFace`] with its
  own `peer: SocketAddr` (`crates/ndn-face-native/src/net/udp.rs:31,51`),
  its own `FaceId`, and its own counters — a full NFD-shaped per-remote
  face that `faces/list` enumerates and `faces/update`/`faces/destroy`
  target individually. This is how operators wire known peers and how the
  DV neighbor config already works. **No gap here.**
- **On-demand auto-creation — deliberately declined.** NFD's `UdpChannel`
  spawns a face when a datagram arrives from an *unknown* source on a
  listening socket (`udp-channel.cpp:150`, persistency `ON_DEMAND`). ndn-rs
  does not: an inbound datagram on a shared socket is attributed by endpoint
  id, not promoted to a face. This is a **committed choice, not a TODO** —
  it is the legacy NFD tunnel-discovery behaviour, and emulating it would
  require per-endpoint counter accumulation **on the receive hot path** plus
  synthetic `FaceId`/`faces/list` rows, paying a steady datapath cost to
  serve a behaviour modern deployments replace with explicit `faces/create`
  or multicast. The endpoint-id model already gives the correctness that
  matters (reassembly keying, Nack policy — below); per-remote *visibility*
  for anonymous senders is the only thing forgone, and it is not worth the
  hot-path tax.

So there is no soft "revisit when tooling needs it": per-remote faces for
named peers exist today; per-remote faces for anonymous senders are declined
on purpose. Should a concrete interop requirement for on-demand faces ever
land, the *implementation shape* would be an endpoint→virtual-face
projection above the transport (synthesising rows + per-endpoint counters)
rather than minting transport faces — but that is an implementation note for
a hypothetical, not an outstanding obligation.

## Consequences mitigated (witnessed)

- **Reassembly collision** across remotes on one shared face: `pending` is
  keyed by `(endpoint_id, seq)` per NFD's `(EndpointId, Sequence)` key —
  audit **N.02** (RUST-UNIT + LIVE-UDP).
- **Nack policy on shared media**: Nacks treated as point-to-point and not
  propagated across a multi-access face — audit **N.09** (RUST-UNIT +
  LIVE-UDP).

[`UdpFace`]: ../../crates/ndn-face-native/src/net/udp.rs

## Revisions

- 2026-06-13 — initial decision; sharpened the per-remote-face section from
  a deferral with a "revisit trigger" into a firm decision (explicit unicast
  supported; on-demand auto-creation declined with rationale).
