# VMAC lessons + the NDN/RF layering design (2026-06-12)

Sources: `~/Downloads/vmac` — Elbadry et al., "Pub/Sub in the Air: A Novel
Data-centric Radio Supporting Robust Multicast in Edge Environments" (SEC
2020) + its implementation (userspace daemon + a **modified rtl8812au
driver**, the same chip family as our dongles). Prior position (reaffirmed):
VMAC is a real step toward data-centric L2 but not the destination — it is
**single-hop multicast** with no forwarding plane, and its name filter is
exact-match (no prefixes). We learn its tricks; we do not adopt its shape.

## What VMAC actually is

Monitor-mode + injection on commodity NICs (no association/BSSID), frames
carry a 10-byte header: a 64-bit SipHash of the data name + a type
(INTEREST/DATA/DACK/ANNOUNCEMENT). Receivers filter on the hash in a patched
kernel driver and deliver matches to a userspace daemon over netlink.
Reliability is **DACK** (Data-oriented ACK): receivers detect sequence holes
in a sliding window (~700 frames) and, after a randomized, loss-proportional
delay (`2·α·(loss+rand)`), broadcast ONE feedback frame listing missing
*ranges*; the sender retransmits from a ring buffer. Rate control is
per-frame radiotap MCS chosen in userspace from RSSI + DACK loss feedback.
Results: 1–4% multicast loss where ad-hoc WiFi multicast loses 45–90%.

## Lessons we take (and how they map — learn, not copy)

1. **Aggregated, randomized, loss-proportional feedback — but feed FEC, not
   ARQ.** DACK's real insight is the *feedback discipline*: hole-ranges not
   per-frame ACKs, one frame per burst regardless of receiver count,
   randomized timers against implosion. We already chose FEC (RLNC K-of-N)
   over ARQ for bulk — on-metal we needed systematic(8,32) parity, chosen
   statically. The graft: a **per-name-group loss report** (DACK-shaped:
   ranges over coded-segment indices within a generation, randomized
   suppression timer à la CCLF) that tunes the producer's **parity rate and
   MCS** for the *next* generation instead of triggering retransmits. Same
   trick, data-centric ending: the Content Store + coded parity is our
   retransmission buffer.
2. **Sliding-window loss detection as a first-class signal.** VMAC measures
   loss as ground truth and treats RSSI as a hint (high RSSI + high loss =
   interference → back off anyway). Map: per-group RX windows in the
   monitor face feeding `ndn-signals` (loss-rate signal alongside RSSI), so
   strategies/PipeProducer make rate AND parity decisions from loss, not
   RSSI alone.
3. **Deferred adaptation loop in userspace.** VMAC adapts frame N+1 from
   frame N's feedback; nothing adapts in flight. Keeps the radio path dumb
   and fast. Our pipes already work this way (PUI/per-generation) — keep it.
4. **Coarse name filtering belongs in hardware; fine matching belongs in the
   engine.** VMAC hashes the *full name* to 64 bits and filters exact-match
   in the kernel — losing prefixes, gaining early drop. Our DCNLA name-group
   MAC is the aligned version: hash the *namespace/coupling* into the group
   MAC address, let RCR/MAC-CAM filter at line rate, keep hierarchical names
   inside the NDN packet for real prefix matching. (The 8822E RCR + MACID
   CAM can pre-filter on group MACs — see the radio-knobs note, bucket C.)
5. **Per-frame TX control is the whole ballgame on commodity silicon** —
   VMAC's entire performance story is "broadcast frames at a real MCS instead
   of the legacy-rate floor." We already do this; the addition from their
   experience + the kernel radiotap survey: model **rate + bandwidth + SGI +
   LDPC + STBC + no-retry** per frame, not MCS alone.
6. **The antipattern to avoid: protocol logic inside one chipset's kernel
   driver.** VMAC's DACK/encoding tables live in a patched rtl8812au module —
   every new chip means re-porting the protocol. That's the inverse of what
   we want.

## Why VMAC stops at one hop — and why we don't

VMAC has no forwarding plane: no PIT/FIB, no strategy, no loop suppression —
names select receivers, nothing *forwards*. Our engine above the face IS the
multi-hop machinery (PIT reverse paths, MulticastStrategy, CCLF
overhear-suppression, GHL hop accounting in pipes). The architectural
conclusion: **keep L2 thin and broadcast-dumb so that multi-hop stays an
engine concern.** Anything VMAC put in the driver (loss tables, feedback
scheduling) we put in a chip-independent layer.

## The layering (softmac/nl80211-inspired seam placement, NDN-shaped)

The kernel's split (chip driver ↔ mac80211 softmac ↔ nl80211 ↔ userspace)
earns its keep by putting *protocol* above the chip seam and *capabilities*
metadata at the seam. Ours, already mostly in place — named here so we keep
it deliberate:

```
T3  ndn-engine + strategies + ndn-pipes        ← multi-hop, names, PIT/CS,
    (PUI, GHL, teardown, CCLF election)          FEC policy decisions
T2  LpLinkService / NDNLPv2                    ← fragmentation, link reliability
T1  named-radio link layer (chip-independent)  ← "our softmac":
    crates/ndn-face-monitor-wifi                 802.11 framing, name-group MAC
    + per-group RX loss windows [NEW]            (DCNLA), FrameFormat, loss
    + loss-report scheduling [NEW, DACK-shaped]  telemetry → ndn-signals
T0  RawFrameIo backend trait                   ← "our nl80211": inject(frame,
    AfPacket | LibUsbRtl88xx | Loopback | …      tx-params) / recv(frame, meta)
    + RadioCapabilities [NEW]                    + capability discovery
```

Decisions this implies:

- **T0 grows `RadioCapabilities`** (analogue of mac80211 hw flags): per-frame
  rate? bandwidth control? HW timestamps (TSF)? HW queues with EDCA classes?
  narrowband 5/10 MHz? max frame size? Upper layers adapt by capability, not
  by backend identity. Device-specific code stays *inside* a backend
  (unavoidable for the userspace USB driver — closed silicon, open seam).
- **T0 `InjectFrame` grows radiotap-parity TX params** (rate/MCS+NSS, BW,
  SGI, LDPC, STBC, no-retry) and `CapturedFrame` grows RX meta (RSSI per
  antenna, rate, TSF when available). Both backends can honor these today —
  AfPacket via radiotap, libusb via the TX descriptor we now control fully.
- **T1 owns the VMAC-derived machinery**: sliding-window loss accounting per
  name-group, DACK-shaped aggregated loss reports (randomized suppression
  timers, range encoding), exposed as signals + as input to FEC/MCS policy
  in T3. Never in a backend, never in the engine.
- **No L2 routing, no L2 ARQ.** Reliability = FEC tuned by loss reports
  (bulk) and Interest retransmission (control); multi-hop = engine.

## Commodity ceiling (when SDR becomes necessary)

Squeezing Realtek + monitor mode covers: per-frame rate/BW, EDCCA/CCA
politeness dials, narrowband 5/10 MHz, HW timestamps, HW queue classes,
group-MAC RX filtering, ~6 dB-class link-budget plays. What commodity silicon
will NOT give us (the SDR boundary): custom PHY preambles/waveforms,
RX-during-TX, slot-synchronous TDMA tighter than EDCA, PHY-layer network
coding, per-symbol control. The plan stays: exhaust the left column on
$10 dongles; reach for SDR only for the right column.

## Pointers

- VMAC code: `~/Downloads/vmac/vmac/rtl8812au/core/{dack.c,tx.c,rx.c,vmac.h}`;
  paper in the same folder. DACK timing: `dack.c:prepDACK` (~line 222).
- Our seam today: `crates/ndn-face-monitor-wifi/src/lib.rs` (`RawFrameIo`,
  `InjectFrame`, `CapturedFrame`), `MonitorWifiFace`, `with_name_group`.
- Radio knobs survey: `docs/notes/rtl8812eu-radio-knobs-2026-06-12.md`.
- Thesis substrate this aligns with: NDN-Pipes v2 (PUI, GHL, couplings →
  name-group MACs), CCLF suppression timers, `ndn-coding` RLNC.
