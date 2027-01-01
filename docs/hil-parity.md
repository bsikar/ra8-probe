# HIL Parity Verification & Soak Specification

This document tracks the 8 J-Link parity acceptance gates required before migrating downstream repositories (`RA8FW-2678`, `RA8CI-547`) away from SEGGER binaries onto `ra8_probe`.

> **Honesty invariant:** Software/mock integration results and physical `star-hil` silicon results are tracked separately below. `RA8FW-2678` and `RA8CI-547` remain `blocked` until all 8 gates pass on physical silicon (`EK-RA8D2`, `FPB-RA8E1`, `FPB-RA4T1`) with zero SEGGER binaries installed.

## 1. Eight M7 Acceptance Gates

| Gate | Requirement | Automated Harness / Test | Software/Mock Status | Physical `star-hil` Status |
| :--- | :--- | :--- | :--- | :--- |
| **1. Multi-Probe Discovery & Pinning** | Enumerate all 3 J-Link OB probes (`1366:0105`/`1366:1024`) + CMSIS-DAP v2 by 12-digit serial; fail closed on duplicate/ambiguous serials (exit `4`); resolve VCOM by USB serial without positional fallback. | `src/discovery.zig`, `src/live_transport.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **PASS** (3 live `1366:1024` probes + VCOM symlinks enumerated; ambiguity exited `4`) |
| **2. Read-Only Health & Identity** | Non-halting `VTref >= 2.5 V`, `DPIDR == 0x6BA02477`, exact `CPUID` (`0x411FD231` / `0x410FD232` / `0x410FD214`), `DHCSR.S_LOCKUP == 0`, and factory `PNR0..3` match without halting firmware. | `src/swd/health.zig`, `src/live/sim_jlink.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **BLOCKED (bench udev/custodian ACL)** — `/dev/bus/usb/002/045,046,048` are `root:ra8-probe` (`0660`), held by `ra8-custodian` `ra8-ci board-agent`; SSH user `star` is not in group `ra8-probe` (`PermissionDenied`) |
| **3. Anti-Recovery & Option-Setting Safety Fence** | Refuse non-`0xFF` writes to Secure+NS Option-Setting, Extra-MRAM, GP-OTP (`0x02E0_76A0..76DF`), ARC (`0x02F2_7E00..7E0F`), Factory RO, and unconfirmed DLM transitions with exit `3` before touching SWD; strip benign `.option_setting*` by default; preserve GP-OTP bit-for-bit. | `src/safety.zig`, `src/image/segment.zig`, `src/boot/dlm.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **PASS (pre-SWD negative fence)** — all 8 protected `erase`/`memprobe write32`/`boot dlm` commands exited `3` before SWD; silicon GP-OTP readback pending custodian USB access |
| **4. Full MRAM & Flash Program + Verify + Erase** | Program `.elf`, `.hex`, and `.bin` images (including RA8 `PRCR` + `LPSCR=0` clear) via embedded compiled Thumb-2 `.bin` SRAM loaders (`ra8_mram.bin`, `ra8e1_faci.bin`, `ra4t1_faci.bin`) with byte-exact readback verify and erase across raw J-Link OB USB and CMSIS-DAP v2. | `src/loaders/root.zig`, `src/live/loader_bridge.zig`, `src/live/root.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **PENDING** (requires `ra8-probe` / custodian lease on `star-hil`) |
| **5. HIL Suite End-to-End Parity** | `memprobe` JSON receipt, `rtt` live `_SEGGER_RTT` + `--buf-symbol`, `wake` Deep Software Standby POR recovery, and `info` post-run check match `ra8-firmware` / `ra8-ci` schemas. | `src/cli/memprobe.zig`, `src/cli/rtt_cmd.zig`, `src/live/root.zig` | **PASS** | **PENDING** (requires `ra8-probe` / custodian lease on `star-hil`) |
| **6. GDB RSP & Dual-Core Debug** | `arm-none-eabi-gdb` and VS Code Cortex-Debug connect to `ra8_probe gdb` (`127.0.0.1:2331`), run `monitor reset halt`, `load` (`vFlash*` with safety fence), FPB breakpoints, DWT watchpoints, single-step, and dual-core CM85 + CM33 thread inspection on `ek-ra8d2`. | `src/gdb/`, `src/live/gdb_target.zig`, `src/live_backend.zig` (real loopback TCP test), `scripts/hil_parity_soak.sh` | **PASS** | **PENDING** (requires `ra8-probe` / custodian lease on `star-hil`) |
| **7. ROM Boot & DLM Recovery (`MD=0`)** | Inspect DLM state, security flags, and TrustZone IDAU boundaries (`boot info`) and execute guarded factory Initialize / flash / erase over USB-CDC (`045b:0261`) or SCI UART. | `src/boot/session.zig`, `src/boot/dlm.zig`, `src/live/session.zig` | **PASS** | **PENDING** (requires bench board strapped into `MD=0` boot mode) |
| **8. Reliability & Concurrency Soak** | 20+ (target 50) consecutive flash+verify+health cycles across `ek-ra8d2`, `fpb-ra8e1`, and `fpb-ra4t1` with 0 hangs, 0 leaked USB handles, and clean `ra8-ci` custodian interop. | `scripts/hil_parity_soak.sh` (`SOAK_CYCLES=20`, `ALLOW_FLASH=1`) | **N/A (hardware soak)** | **PENDING** (requires `ra8-probe` / custodian lease on `star-hil`) |

## 2. Running the Parity & Soak Harness on `star-hil`

Build a ReleaseSafe `aarch64-linux` binary (or native Linux binary on the bench):

```sh
zig build -Dtarget=aarch64-linux -Doptimize=ReleaseSafe
```

Run safe read-only + negative safety-fence checks (default `ALLOW_FLASH=0`):

```sh
PROBE_BIN=/tmp/ra8-probe ./scripts/hil_parity_soak.sh
```

Run the 20-cycle non-OTP flash+verify+health soak (requires custodian board lease / `ra8-probe` USB group membership and prebuilt safe Code-MRAM/Flash ELFs):

```sh
PROBE_BIN=/tmp/ra8-probe \
ALLOW_FLASH=1 \
SOAK_CYCLES=20 \
RA8D2_ELF=/path/to/ek_ra8d2_blink.elf \
RA8E1_ELF=/path/to/fpb_ra8e1_blink.elf \
RA4T1_ELF=/path/to/fpb_ra4t1_blink.elf \
./scripts/hil_parity_soak.sh
```

## 3. Verbatim Physical `star-hil` Bench Log

Captured from `star-desktop` (`Linux 6.8.0-1068-raspi aarch64`) running cross-compiled `ra8_probe` (`ReleaseSafe`, `aarch64-linux`) as user `star` (without bypassing `ra8-custodian` / `ra8-probe` USB group ACLs):

```text
=== VERSION ===
ra8_probe 0.1.0 (linux)

=== TARGETS ===
ra8d2 (ek-ra8d2, R7KA8D2KFLCAC, cores=2, nv=mram)
ra8p1 (ra8p1, R7KA8P1KFLCAC, cores=2, nv=mram)
ra8e1 (fpb-ra8e1, R7FA8E1AFDCFB, cores=1, nv=faci_flash)
ra4t1 (fpb-ra4t1, R7FA4T1BB3CFM, cores=1, nv=faci_flash)

=== LIST_JSON ===
{"status":"OK","count":3,"probes":[{"vid":"1366","pid":"1024","serial":"001083322193","transport":"jlink_ob_usb","product":"J-Link","vcom_path":"/dev/serial/by-id/usb-SEGGER_J-Link_001083322193-if00"},{"vid":"1366","pid":"1024","serial":"001086567198","transport":"jlink_ob_usb","product":"J-Link","vcom_path":"/dev/serial/by-id/usb-SEGGER_J-Link_001086567198-if00"},{"vid":"1366","pid":"1024","serial":"001088957027","transport":"jlink_ob_usb","product":"J-Link","vcom_path":"/dev/serial/by-id/usb-SEGGER_J-Link_001088957027-if00"}]}

=== AMBIGUITY_CHECK (no --serial with 3 probes) ===
info: AmbiguousProbe
EXIT=4

=== SAFETY_FENCE_NEGATIVES (pre-SWD, expect exit 3) ===
erase: safety fence refused 0x02C9F000 (OptionMemoryProtected)   -> EXIT=3
erase: safety fence refused 0x02E076A0 (PermanentOtpProtected)   -> EXIT=3
erase: safety fence refused 0x02F27E00 (MonotonicArcProtected)   -> EXIT=3
erase: safety fence refused 0x0300A100 (OptionMemoryProtected)   -> EXIT=3
erase: safety fence refused 0x0100A100 (OptionMemoryProtected)   -> EXIT=3
memprobe write32: safety fence refused (PermanentOtpProtected)   -> EXIT=3
boot dlm: safety fence refused (DlmTransitionProtected)          -> EXIT=3
boot dlm: safety fence refused (DlmTransitionProtected)          -> EXIT=3

=== USB DEVICE ACL OBSERVATION ===
crw-rw---- 1 root ra8-probe 189, 172 /dev/bus/usb/002/045
crw-rw---- 1 root ra8-probe 189, 173 /dev/bus/usb/002/046
crw-rw---- 1 root ra8-probe 189, 175 /dev/bus/usb/002/048
Active services: 3x `/usr/local/bin/ra8-ci board-agent` (user `ra8-custodian`) + `Runner.Listener`
Result for `/tmp/ra8-probe info --serial <sn> --json` as `star`: PermissionDenied (EXIT=1)
```

To complete Gates 2–8 on physical `star-hil` silicon, run `scripts/hil_parity_soak.sh` under the `ra8-custodian` / `ra8-probe` lease path (or via a `star-hil` CI workflow job that acquires board leases cleanly).
