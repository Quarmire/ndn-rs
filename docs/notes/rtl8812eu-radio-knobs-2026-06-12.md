# RTL8812EU radio knobs for named-data networking (2026-06-12)

A survey of capabilities found in the vendor driver (`svpcom/rtl8812eu`, the
`rtl88x2eu` module the OPi testbed runs; local clone `~/Documents/Dev/rtl8812eu`)
while porting the userspace driver. Three buckets: (A) usable **today** on the
Linux/AfPacket deployment without touching the driver, (B) usable with a module
rebuild or parameter change, (C) features to design into the ndn-rs userspace
driver and the named-radio stack.

## A. Usable today (runtime, per-packet or procfs — no driver rebuild)

- **Per-packet TX control via radiotap** (`core/rtw_xmit.c`
  `rtw_monitor_xmit_entry`): the injection path honors, *per frame*: legacy
  rate, HT MCS 0–31, VHT MCS/NSS, **short GI**, **LDPC**, **STBC**,
  **bandwidth 20/40/80 MHz** (radiotap MCS/VHT bandwidth fields), and
  **no-retry** (TX_FLAGS bit 0x08 → retry_ctrl off). Implication for ndn-rs:
  the AfPacket face can do per-Interest/per-Data rate AND bandwidth adaptation
  (e.g. control plane at MCS0/20 MHz long-range, bulk pipe segments at
  VHT-MCS7/80 MHz) purely by varying the radiotap header. Our `InjectFrame`
  should model all of these fields, not just MCS.
- **EDCCA threshold override** — `/proc/net/rtl88x2eu/wlu1u1/`
  `edcca_threshold_jaguar3_override` (writable; "jaguar3" is exactly the
  8812EU/8822E BB family). Raising the energy-detect threshold makes the radio
  transmit over weak interferers instead of deferring — a *carrier-sense
  aggressiveness* dial for broadcast named-radio in congested bands.
- **`dis_cca`** (writable) — disable CCA entirely (test feature). With
  `edcca_threshold` it brackets the full politeness spectrum; useful for
  controlled-environment experiments on collision-vs-suppression (CCLF).
- **`ack_timeout`** (writable) — extends the ACK/slot wait: the classic
  long-range/extended-distance knob for unicast frames.
- **`monitor_chan_override`** (writable) — retune the monitor interface's
  channel without reassociating/restarting; cheap FHSS-within-segments
  experiments (NDN-Pipes v2.5) on the kernel path.
- **TX power visibility/tuning** — `target_tx_power`, `tx_power_idx`,
  `tx_power_by_rate`, `tx_power_limit`, `antenna_gain`, `tpc_settings` proc
  nodes (mostly readable; by-rate tables show what the chip will do per MCS).
- **Per-antenna link telemetry** — `rssi_a`/`rssi_b`, `snr_a`/`snr_b`, plus
  per-STA `sta_tx_stat`/`macid_info`: two-path RSSI/SNR feeds `ndn-signals`
  (cross-layer strategies) and is the measurement layer for the distributed
  diversity reception idea.
- **TX packet lifetime (`tx_aclt_*`)** — admission-control lifetime: drop
  frames that sat in the TX queue too long. Aligning this with PIT/Interest
  lifetimes gives bounded staleness for real-time named data (don't radiate
  data nobody waits for anymore).
- **Queue/FIFO introspection** — `mac_qinfo`, `tx_buf_stat`, `fifo_dump`,
  `rx_stat`/`tx_stat`, `trx_info_debug` for debugging both drivers.

## B. One rebuild / module-param away (Linux driver improvements)

- **Narrowband 5/10 MHz PHY** (`rtw_nb_config` module param, 0644 so also
  sysfs-writable; `CONFIG_NARROWBAND_SUPPORTING`, `RTW_NB_CONFIG_WIDTH_5/10`,
  plus a dedicated `fw_10M` firmware blob in `hal/rtl8822e/hal8822e_fw_10M.c`).
  Quartering the bandwidth buys ~6 dB link budget ≈ 2× range and slices the
  band into more orthogonal channels — exactly the regime for drone/IoT
  named-radio links. Caveats: whether the 8822E section of `hal_ic_cfg.h`
  compiles it in by default needs checking; both ends must match; interaction
  with monitor-mode injection untested. halmac plumbs it into power-on
  (`HALMAC_BW_5/10` → `WLAN_PHY_REQ_DELAY_5M/10M`), so the userspace driver
  can support it too.
- **WOWLAN firmware variant** (`fw_wowlan`, 156 KB) — on-chip pattern-match
  wake. Speculative but tasty: a sleepy node whose radio wakes the host on a
  *name-prefix pattern* in an incoming frame = hardware-assisted Interest
  wakeup for battery named-data nodes.
- **MP (manufacturing/test) mode** (`hal_mp.c`, `single_tone`, continuous TX)
  — raw RF control (fixed rate/power/continuous transmission) for antenna and
  link-budget characterization of the testbed dongles.
- **USB RX aggregation** (`dynamic_agg_enable`, halmac RX-agg modes) — batch
  many frames per USB transfer; the knob that matters once RX throughput on
  the userspace driver becomes the bottleneck (same idea as our
  recvmmsg/sendmmsg work on UDP faces).
- **Channel-plan override** (`chan_plan`, `country_code` proc + chplan tables)
  — within regulatory limits, unlock the full 5 GHz channel set for the mesh
  (DFS channels etc.).

## C. To design into the ndn-rs userspace driver / named-radio stack

- **Hardware free-running counter + RX TSF** (`HALMAC_HW_FREE_CNT_EN`,
  `rx_tsf_filter`, TSF regs): hardware timestamps on RX frames. Feeds
  time-of-flight/ranging experiments, tighter CCLF timer election, and PUI
  (Promised Use Interval) accounting in NDN-Pipes without host-clock jitter.
- **Security CAM (64-entry hardware AES engine)** (`sec_cam`, `sec_info`):
  NDN does app-layer crypto, but the engine could accelerate a link-local
  AEAD layer (encrypt-then-code already keeps relays content-blind; HW CCMP
  could make per-hop group encryption ~free on weak hosts).
- **H2C/C2H mailbox** (`halmac_fw_offload_h2c/c2h_nic.h`): the fw accepts
  commands (rate config, scan offload, keep-alive templates, rsvd-page
  templates) and reports events. Long-term: offload periodic NDN beacons
  (presence piggyback) to the radio fw — the host sleeps, the radio beacons.
- **Per-queue DMA mapping + 3 bulk-OUT endpoints** (`0x05/0x06/0x08`,
  RQPN/`HALMAC_PQ_MAP_*`): genuine hardware TX priority classes. Map NDN
  traffic classes (Interest control vs Data bulk vs CCLF beacons) onto
  distinct hardware queues with different EDCA parameters — priority without
  software queuing.
- **EDCA tuning per queue** (`edca_params`, `dis_turboedca`): contention
  window control per AC; CCLF/density-aware suppression could modulate CW
  instead of (or with) timer election.
- **Beamforming/MU caps** (`txbf_cap`): 2T2R TXBF exists in silicon; far
  future for point-to-point pipe segments.
- **RX filter (RCR) fine control**: the monitor RCR config the kernel driver
  uses is the model for our stage-5 MAC init; it can also *selectively*
  accept (e.g. only data frames to the name-group MAC) to cut host load —
  a hardware pre-filter for name-group addressing (DCNLA).

## Pointers

- Radiotap TX parsing: `core/rtw_xmit.c:4916` (`rtw_monitor_xmit_entry`).
- Proc registry: `os_dep/linux/rtw_proc.c` (~line 6400 onward, adapter nodes).
- Narrowband: `include/hal_ic_cfg.h` (`CONFIG_NB_VALUE`), `os_dep/linux/os_intfs.c:115`.
- Golden node currently exposes all of `A.` at
  `/proc/net/rtl88x2eu/wlu1u1/` on mds-o5p-0.
