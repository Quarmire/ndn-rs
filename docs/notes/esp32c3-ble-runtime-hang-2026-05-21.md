# ESP32-C3 BLE runtime hang — diagnosis 2026-05-21

## RESOLVED — root cause was esp-radio 0.17 (fixed by upgrade)

The hang was a bug in the **esp-radio 0.17 / esp-rtos 0.2** revision pinned
via the lulf/esp-hal fork. Upgrading both examples to the current published
release set — **esp-hal 1.1.1 / esp-radio 0.18 / esp-rtos 0.3 / esp-alloc
0.10 / esp-printf 0.17 / esp-backtrace 0.19 / esp-bootloader-esp-idf 0.5,
with NO `[patch.crates-io]`** — fixed it. Both the WeAct ESP32-C3 and the
Seeed XIAO ESP32-S3 now advertise the NDN service, accept the Android
central, and round-trip Interest → Data.

The C3 was never a hardware fault: the upstream trouble reference also hung
at the old pin (it carried the same lulf rev), and the same code worked on
the S3 — both pointed at the esp-radio revision, which the version bump
confirmed. The diagnostic narrative below is preserved for reference.

API deltas the upgrade required: embassy-executor 0.9 → 0.10 (the `#[task]`
macro now returns `Result<SpawnToken, _>` and `Spawner::spawn` takes the
bare token, so `spawner.spawn(task().unwrap())`); `must_spawn` removed.

## Status (ESP32-C3)

`examples/ble/esp32c3` ships a complete firmware that builds, links, and
flashes cleanly. On a **WeAct ESP32-C3 Core Board** (May 2026) the firmware
boots far enough to spawn one embassy task and run one iteration, then
freezes inside `esp_radio::ble::controller::BleConnector::new()`. The bug
is not in our integration code — see "Upstream reference also fails" below.

## Hardware

- Board: WeAct Studio ESP32-C3 Core Board (github.com/WeActStudio/WeActStudio.ESP32C3CoreBoard)
- SoC: ESP32-C3FH4, revision v0.3, 4 MB internal flash, 40 MHz crystal
- USB connection: native USB-Serial/JTAG (port `/dev/cu.usbmodem1401` in BOOT mode,
  `/dev/cu.usbmodemR5CW...` while running)
- UART0 bridge: external CP210x-style adapter wired to GPIO20 (RX) / GPIO21 (TX)

## Reproduction matrix

Three diagnostic binaries live in `examples/ble/esp32c3/src/bin/`:

| Binary | Adds | Observed on this board |
|---|---|---|
| `blink-only` | bare GPIO + `Delay::delay_millis` | blinks ✓ |
| `blink-rtos` | `esp_rtos::start` + embassy executor + `Timer::after` | blinks ✓ |
| `blink-radio` | the above + one `BleConnector::new()` call after a 2 s yield | blinks for 2 s, then freezes ✗ |
| `ndn-ble-esp32c3` | full firmware | one toggle then frozen ✗ |

`blink-radio` is the smallest possible reproduction: blink-rtos plus a single
`BleConnector::new(peripherals.BT, Default::default()).ok()` call.

## Upstream reference also fails

Cloned `embassy-rs/trouble` at HEAD, built
`examples/esp32 --bin ble_bas_peripheral --features esp32c3` exactly as
documented (which uses the same `[patch.crates-io]` to `lulf/esp-hal @
49ba429e34266bcac867b968e0a55b433d5a7c37` that we use). Flashed unmodified
to this board: **also fails to advertise**. The Android scan never sees
`Trouble Example`. So the failure mode is in the
*board × esp-radio revision* interaction, not in our crate.

## Boot-strap quirk (separate)

This board's USB-Serial bridge latches GPIO9 low across `espflash`'s reset
signal, leaving the C3 in ROM DOWNLOAD mode (`rst:0x15 boot:0x7
(DOWNLOAD(USB/UART0/1))`) after every flash. Workaround: physical
unplug-replug clears the strap latch — confirmed working with all three
diagnostic binaries. Document at the firmware module docs in `main.rs`.

## Serial-output quirk (separate)

esp-println output is unreadable on the UART0 bridge regardless of:
- whether `esp-println` uses `auto` / `jtag-serial` / `uart` feature
- whether `esp_hal::init` is called with `CpuClock::max()` or default
- bridge baud (tested 9600, 19200, 38400, 57600, 115200, 230400, 460800,
  921600, 1500000, 2000000)

ROM bootloader output is readable cleanly at 115200, so the bridge is
fine and the C3's UART0 is wired correctly. After `esp_hal::init()` the
output becomes a consistent garbled byte pattern (`R~�g�f_rfg…`), suggesting
either a non-standard clock divisor or a tight reset loop mixing ROM and
firmware output.

Explicit `Uart::new(peripherals.UART0, Config::default().with_baudrate(115200)).with_tx(GPIO21).with_rx(GPIO20)`
does not fix this. Likely needs probe-rs over JTAG to get reliable
diagnostic output on this board.

## Next steps when resuming

1. **Try a different ESP32-C3 dev board.** ESP32-C3-DevKitM-1 (Espressif
   official) is the hardware the upstream trouble example team tests on
   and is more likely to be quirk-free.
2. **Try a different esp-radio revision** — the lulf `49ba429e` rev is from
   mid-May 2025; bumping forward may have fixes for radio init on this
   variant.
3. **Probe-rs JTAG** to capture the panic inside `BleConnector::new`'s
   critical section. The C3 exposes SWD-style pins; a CMSIS-DAP or ESP-Prog
   probe + `probe-rs run` will give RTT output bypassing the UART/USB-CDC
   issues entirely.
4. **Disable coexistence in the BLE Config** — try
   `let mut cfg = ble::controller::Config::default(); cfg.qa_test_mode = true;`
   or other knobs that bypass radio coexistence init. esp-radio's `init()`
   function (`/esp-radio/src/lib.rs:271`) is the relevant code path.

## ESP32-S3 resolution (2026-05-21, same session)

Switched to a Seeed XIAO ESP32-S3 (Xtensa LX7, native atomic CAS — no
portable-atomic needed). Toolchain via `espup install --targets esp32s3`
(esp Rust fork). New crate `examples/ble/esp32s3` mirrors the C3 one minus
the portable-atomic feature and the GPIO heartbeat (XIAO S3 has no user LED;
its native USB-Serial/JTAG gives reliable `esp-println` output instead).

Three real bugs surfaced and were fixed while bringing the S3 up — all
also apply to (and are now fixed in) the C3 example:

1. **`esp_rtos::start` arg cfg-gate** — the upstream trouble esp32 example
   guards the `software_interrupt0` arg with `cfg(target_arch = "riscv32")`,
   but `esp_rtos::start` takes it on Xtensa too. Pass it unconditionally.

2. **Advertising payload overflow** — 128-bit service UUID (18 B) + full
   local name (16 B) + flags (3 B) = 37 B > the 31-byte BLE adv limit, so
   `AdStructure::encode_slice` errored and `advertise()` silently retried
   forever. Fix: service UUID in the adv packet, local name in the
   scan-response packet.

3. **UUID byte order** — trouble-host's `Uuid::new_long([u8;16])` stores
   bytes little-endian (matching the BLE wire / `new_short`'s `to_le_bytes`).
   We were passing canonical big-endian bytes, so the GATT table registered
   a byte-reversed service UUID; the central connected (advertising was
   separately reversed and matched the scan filter) but service discovery
   failed with "NDN BLE service not found". Fix: a `const fn le()` reverses
   the canonical bytes for both the GATT macros and the adv packet.

After these three fixes the XIAO S3 advertises `ndn-rs-esp32s3`, the Android
NDN BLE Test app (ESP32/NDNts framing mode) discovers it, connects, and
Interest → Data exchange works.
