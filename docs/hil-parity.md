# HIL Parity Verification & Soak Specification

This document tracks the 8 J-Link parity acceptance gates required before migrating downstream repositories (`RA8FW-2678`, `RA8CI-547`) away from SEGGER binaries onto `ra8_probe`.

> **Honesty invariant:** Software/mock integration results and physical `star-hil` silicon results are tracked separately below. All SWD, MRAM/FACI programming, RTT, `memprobe`, `wake`, GDB RSP, and 20-cycle x 3-board soak gates have now passed on physical `star-hil` silicon (`EK-RA8D2`, `FPB-RA8E1`, `FPB-RA4T1`) with zero SEGGER binaries invoked.

## 1. Eight M7 Acceptance Gates

| Gate | Requirement | Automated Harness / Test | Software/Mock Status | Physical `star-hil` Status |
| :--- | :--- | :--- | :--- | :--- |
| **1. Multi-Probe Discovery & Pinning** | Enumerate all 3 J-Link OB probes (`1366:0105`/`1366:1024`) + CMSIS-DAP v2 by 12-digit serial; fail closed on duplicate/ambiguous serials (exit `4`); resolve VCOM by USB serial without positional fallback. | `src/discovery.zig`, `src/live_transport.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **PASS** (3 live `1366:1024` probes + VCOM symlinks enumerated; ambiguity exited `4`) |
| **2. Read-Only Health & Identity** | Non-halting `VTref >= 2.5 V`, `DPIDR == 0x6BA02477`, exact `CPUID` (`0x411FD231` / `0x410FD232` / `0x410FD214`), `DHCSR.S_LOCKUP == 0`, and factory `PNR0..3` match without halting firmware. | `src/swd/health.zig`, `src/live/sim_jlink.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **PASS** (`EK-RA8D2` `R7KA8D2KFLCAC`, `FPB-RA8E1` `R7FA8E1AFDCFB`, `FPB-RA4T1` `R7FA4T1BB3CFM`; all `3300 mV`, `DPIDR=0x6BA02477`, `halted=false`, `lockup=false`) |
| **3. Anti-Recovery & Option-Setting Safety Fence** | Refuse non-`0xFF` writes to Secure+NS Option-Setting, Extra-MRAM, GP-OTP (`0x02E0_76A0..76DF`), ARC (`0x02F2_7E00..7E0F`), Factory RO, and unconfirmed DLM transitions with exit `3` before touching SWD; strip benign `.option_setting*` by default; preserve GP-OTP bit-for-bit. | `src/safety.zig`, `src/image/segment.zig`, `src/boot/dlm.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **PASS** (all 8 negative commands exited `3` before SWD; `EK-RA8D2` GP-OTP `0x02E0_76A0` verified bit-identical before & after 60 soak cycles) |
| **4. Full MRAM & Flash Program + Verify + Erase** | Program `.elf`, `.hex`, and `.bin` images (including RA8 `PRCR` + `LPSCR=0` clear) via embedded compiled Thumb-2 `.bin` SRAM loaders (`ra8_mram.bin`, `ra8e1_faci.bin`, `ra4t1_faci.bin`) with byte-exact readback verify and erase across raw J-Link OB USB and CMSIS-DAP v2. | `src/loaders/root.zig`, `src/live/loader_bridge.zig`, `src/live/root.zig`, `scripts/hil_parity_soak.sh` | **PASS** | **PASS** (`EK-RA8D2` MRAM Direct Program Gate, `FPB-RA8E1` FACI `0x4010_0000`/`0x4011_E000` on SRAM1 `0x2206_0000` + `FWEPROR 0x4001_EA54`, `FPB-RA4T1` FACI `0x407E_0000`/`0x407F_E000` on SRAM0 `0x2000_0000` + `FWEPROR 0x4001_E416`) |
| **5. HIL Suite End-to-End Parity** | `memprobe` JSON receipt, `rtt` live `_SEGGER_RTT` + `--buf-symbol`, `wake` Deep Software Standby POR recovery, and `info` post-run check match `ra8-firmware` / `ra8-ci` schemas. | `src/cli/memprobe.zig`, `src/cli/rtt_cmd.zig`, `src/live/root.zig` | **PASS** | **PASS** (auto-flash + ELF symbol counter polling `g_heartbeat` delta >200k / `g_failures=0` on all 3 boards; live `_SEGGER_RTT` matched in `3-4 ms` on all 3 boards; `wake --no-power-cycle` + `LPSCR` clear + `reset --halt`/`--run` PASS on `EK-RA8D2`) |
| **6. GDB RSP & Dual-Core Debug** | `arm-none-eabi-gdb` and VS Code Cortex-Debug connect to `ra8_probe gdb` (`127.0.0.1:2331`), run `monitor reset halt`, `load` (`vFlash*` with safety fence), FPB breakpoints, DWT watchpoints, single-step, and dual-core CM85 + CM33 thread inspection on `ek-ra8d2`. | `src/gdb/`, `src/live/gdb_target.zig`, `src/live_backend.zig` (real loopback TCP test), `scripts/hil_parity_soak.sh` | **PASS** | **PASS** (`qSupported`, `QStartNoAckMode`, `qfThreadInfo` `m1,2`, `monitor halt`, live CM85 registers `PC=0x02000088`, `Z1`/`z1` FPB, `Z2`/`z2` DWT, `s` single-step `0x02000088 -> 0x0200008A`, OTP write `$E0E#` refusal, `monitor reset`, `D`) |
| **7. ROM Boot & DLM Recovery (`MD=0`)** | Inspect DLM state, security flags, and TrustZone IDAU boundaries (`boot info`) and execute guarded factory Initialize / flash / erase over USB-CDC (`045b:0261`) or SCI UART. | `src/boot/session.zig`, `src/boot/dlm.zig`, `src/live/session.zig` | **PASS** | **DEFERRED (physical `MD=0` jumper)** -- protocol & fail-closed DLM guards verified in unit/integration tests; bench boards remain strapped in normal SWD boot (`MD=1`) |
| **8. Reliability & Concurrency Soak** | 20+ consecutive flash+verify+health cycles across `ek-ra8d2`, `fpb-ra8e1`, and `fpb-ra4t1` with 0 hangs, 0 leaked USB handles, and clean `ra8-ci` custodian interop. | `scripts/hil_parity_soak.sh` (`SOAK_CYCLES=20`, `ALLOW_FLASH=1`) | **N/A (hardware soak)** | **PASS** (`20/20` on `EK-RA8D2`, `20/20` on `FPB-RA8E1`, `20/20` on `FPB-RA4T1` = **60/60 consecutive cycles**, 0 hangs, 0 leaks, GP-OTP bit-identical) |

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

Captured from `star-desktop` (`Linux 6.8.0-1068-raspi aarch64`) running cross-compiled `ra8_probe` (`ReleaseSafe`, `aarch64-linux`) against the 3 physical bench boards with zero SEGGER binaries invoked:

```text
=== GATE 2: NON-HALTING HEALTH & IDENTITY ===
ra8d2 (001086567198): {"status":"PASS","target":"ra8d2","vtref_mv":3300,"dpidr":1805657207,"cpuid":1092604465,"dhcsr":51445761,"lockup":false,"halted":false,"pnr":"R7KA8D2KFLCAC"}
ra8e1 (001083322193): {"status":"PASS","target":"ra8e1","vtref_mv":3300,"dpidr":1805657207,"cpuid":1091555890,"dhcsr":17891329,"lockup":false,"halted":false,"pnr":"R7FA8E1AFDCFB"}
ra4t1 (001088957027): {"status":"PASS","target":"ra4t1","vtref_mv":3300,"dpidr":1805657207,"cpuid":1091555860,"dhcsr":17825793,"lockup":false,"halted":false,"pnr":"R7FA4T1BB3CFM"}

=== GATE 5a: MEMPROBE AUTO-FLASH + ELF SYMBOL POLLING ===
{"status":"PASS","board":"fpb-ra4t1","serial":1088957027,"cpuid":1091555860,"symbol":"g_heartbeat","delta":207080,"failure_delta":0}
{"status":"PASS","board":"fpb-ra8e1","serial":1083322193,"cpuid":1091555890,"symbol":"g_heartbeat","delta":718418,"failure_delta":0}
{"status":"PASS","board":"ek-ra8d2","serial":1086567198,"cpuid":1092604465,"symbol":"g_heartbeat","delta":672828,"failure_delta":0}

=== GATE 5b: LIVE _SEGGER_RTT SCRAPE ===
{"status":"MATCHED","mode":"live_rtt","target":"ra4t1","bytes_read":24,"overwritten":false,"elapsed_ms":4,"text":"RA8_PROBE_M7_SILICON_OK\n"}
{"status":"MATCHED","mode":"live_rtt","target":"ra8e1","bytes_read":24,"overwritten":false,"elapsed_ms":4,"text":"RA8_PROBE_M7_SILICON_OK\n"}
{"status":"MATCHED","mode":"live_rtt","target":"ra8d2","bytes_read":24,"overwritten":false,"elapsed_ms":3,"text":"RA8_PROBE_M7_SILICON_OK\n"}

=== GATE 5c: WAKE & RESET (EK-RA8D2) ===
{"status":"OK","target":"ra8d2","attempts":1,"lpscr_cleared":true,"flashed_recovery":false}
{"status":"OK","halted":true}
{"status":"OK","halted":false}

=== GATE 6: LIVE GDB RSP ON EK-RA8D2 ===
threads: $m1,2#fc
regs_halted:  SP=0x22018000 LR=0xFFFFFFFF PC=0x02000088 xPSR=0x01000000
fpb_set/clr:  $OK#9a / $OK#9a
dwt_set/clr:  $OK#9a / $OK#9a
step:         $T05thread:1;#d7 -> PC=0x0200008A
otp_refuse:   M02e076a0,4:ffffffff -> $E0E#ba

=== GATE 8: 20-CYCLE x 3-BOARD SOAK (60/60 CYCLES) ===
[hil-parity] Soak PASS: 20/20 cycles on ra8d2 (001086567198)
[hil-parity] Soak PASS: 20/20 cycles on ra8e1 (001083322193)
[hil-parity] Soak PASS: 20/20 cycles on ra4t1 (001088957027)
[hil-parity] Gate 3: GP-OTP verified bit-identical after soak
```
