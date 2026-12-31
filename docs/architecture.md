# Architecture & Parity Specification

`ra8-probe` is a standalone MIT-licensed Zig 0.17.0 host tool for flashing, debugging, inspecting, and recovering Renesas RA microcontrollers (`RA8D2`, `RA8P1`, `RA8E1`, `RA4T1`) without SEGGER binaries or external C USB libraries (`libusb`).

<img src="diagrams/probe_architecture.svg" alt="ra8-probe layered architecture: host CLI, GDB RSP, and RTT adapters; core engine with ra8-target-model catalog, Option-Setting safety fence, CoreSight SWD stack, freestanding SRAM loaders, and wire drivers; src/host OS USB/HID/serial boundary; and physical probes and Renesas RA8/RA4 targets" width="100%">

## 1. Layering & Host Isolation

- **Core (`ra8_probe`, `src/root.zig`):** Zero direct OS syscalls. Owns the chip catalog (via [`bsikar/ra8-target-model`](https://github.com/bsikar/ra8-target-model)), ELF/Intel-HEX/BIN image loading, Option-Setting/OTP safety fence, CoreSight ADIv5.2/ADIv6-ready SWD engine, freestanding Thumb SRAM loader blobs, wire framing for CMSIS-DAP, J-Link OB USB, and RA ROM Bootloader, SEGGER RTT parser, and GDB RSP server state. Every layer is unit-testable against mock transports.
- **Host OS boundary (`ra8_probe_host`, `src/host/`):** Sole layer invoking OS APIs:
  - USB bulk: Linux `usbdevfs` + `sysfs`, macOS `IOKit`, Windows `SetupAPI` + `WinUSB`.
  - HID (CMSIS-DAP v1): Linux `hidraw`, macOS `IOHIDManager`, Windows `hid.dll`.
  - Serial VCOM & ROM boot: Linux `termios`, macOS `IOKit`, Windows `CreateFile`/`DCB`, resolved strictly by USB serial number (never positional COM/tty fallback).
  - TCP sockets for GDB RSP.
- **Optional upstream OpenOCD C driver:** Any GPL-2.0 C `renesas_mram.c` patch for upstream OpenOCD stays strictly outside this repository and blocked until the Zig SWD + MRAM/FACI implementation is silicon-verified across physical `star-hil` boards.

## 2. Target Memory Maps & Chip Identity

Geometry is consumed from `ra8_target_model` (`v0.1.3`) rather than duplicated:

| Target | Cores & Verified CPUID | Non-Volatile Memory | SRAM Work Area | Identity & Bus Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`ra8d2`** (`R7KA8D2KFLCAC`) | Dual: CM85 r1p1 (`0x411FD231`) @ 1 GHz + CM33 r0p4 @ 250 MHz | 1 MiB Code MRAM `@ 0x0200_0000` (CPU0 `0x0200_0000`, CPU1 `0x020C_0000`/`0x020F_0000`) | 1,664 KiB SRAM `@ 0x2200_0000` (4 banks) | SW-DP `0x6BA02477`, IDAU NS alias `+0x1000_0000`, `SYSC.PRCR = 0x4001_E3FA`, PNR `@ 0x02C1_EC38`, VCOM on SCI8 |
| **`ra8p1`** (`R7KA8P1KFLCAC`) | Dual: CM85 r1p1 @ 1 GHz + CM33 r0p4 @ 250 MHz + Ethos-U55 | 1 MiB Code MRAM `@ 0x0200_0000` (CPU0 `0x0200_0000`, CPU1 `0x020F_0000`) | 1,664 KiB SRAM `@ 0x2200_0000` (2 banks) | Same Code-MRAM / MACI Option-Setting layout as RA8D2; IDAU NS alias `+0x1000_0000` |
| **`ra8e1`** (`R7FA8E1AFDCFB`) | Single: CM85 r0p2 (`0x410FD232`) @ 360 MHz | 1 MiB Code Flash `@ 0x0200_0000`, 12 KiB Data Flash `@ 0x2700_0000` | **512 KiB SRAM1 `@ 0x2206_0000`** (no SRAM0 at `0x2200_0000`) | SW-DP `0x6BA02477`, IDAU NS alias `+0x1000_0000`, factory PNR0..3 `@ 0x0300_80F0`, VCOM on SCI9 |
| **`ra4t1`** (`R7FA4T1BB3CFM`) | Single: CM33 r0p4 (`0x410FD214`) @ 100 MHz | 256 KiB Code Flash `@ 0x0000_0000`, 4 KiB Data Flash `@ 0x0800_0000` | 40 KiB SRAM0 `@ 0x2000_0000` | SW-DP `0x6BA02477`, no IDAU NS alias, `SYSC.PRCR = 0x4001_E3FE`, factory PNR0..3 `@ 0x0100_80F0`, VCOM unwired on FPB PCB |

## 3. Non-Volatile Programming Protocols

Freestanding `thumb-freestanding-eabi` position-independent SRAM loaders are compiled directly by `zig build` (`-Doptimize=ReleaseSmall`) and verified inside [`bsikar/ra8-emulator`](https://github.com/bsikar/ra8-emulator) in CI before touching silicon:

1. **RA8D2 / RA8P1 Code MRAM (`0x0200_0000..0x020F_FFFF`) -- Direct Program Gate (`R_MRMS`), NOT MACI:**
   - Base `R_MRMS = 0x4013_C000`, code-program page `0x4013_F000`. No erase cycle required (32-byte write granularity; logical erase writes `0xFF`).
   - Runs from SRAM (`0x2200_0000`) with IRQs masked and MPU disabled: configure `MRCPFB`/`MRCFREQ`/`MREFREQ`/`MRCEECC`/`MRCDECC`, poll `MRCPS` (`PRGBSYC=0x80 | ABUFFULL=0x40`), assert `MRPSC (0x4013_E800)=0x01`, unlock `MRCBPROT0/1`, open `MRCPC0/1`, store `<= 32 B` within one 32-byte line, clean D-cache (`DCCMVAC 0xE000_EF68`) + `DSB`, flush `MRCFLR (0x4013_F030)=0xC301`, poll `ABUFEMP (0x20)==1 && PRGBSYC==0`, close gate, and invalidate D/I-cache (`DCIMVAC`, `ICIALLU`).
2. **RA8D2 / RA8P1 Extra-MRAM (`OFS_CFG` / OTP / ARC) -- MACI Sequencer:**
   - Regs `0x4013_E000` (`MASTAT`, `MSADDR`, `MSTATR`, `MENTRYR=0xAA80`/`0xAA00`), port `0x4012_0000` (opcodes `0xE8` Program, `0x40` Config Set, `0x50` Status Clear, `0xB3` Forced Stop, `0x35`/`0x39` ARC). **Blocked by default by the safety fence.**
3. **RA8E1 & RA4T1 Code/Data Flash -- FACI Sequencer:**
   - Cmd port `0x407E_0000`, regs `0x407F_E000` (`FASTAT`, `FSADDR`, `FEADDR`, `FMEPROT`, `FSTATR`, `FENTRYR`, `FPCKAR`). Opcodes `0x20`/`0xD0` Block Erase, `0xE8`/`0xD0` Program (128 B Code / 4 B Data), `0x71`/`0xD0` Blank Check, `0x50` Status Clear, `0xB3` Forced Stop.
   - `RA8E1` loader work area MUST reside in SRAM1 (`0x2206_0000`); `RA4T1` loader resides in SRAM0 (`0x2000_0000`).
4. **RA8 Pre-Flash Sleep/Standby Unlock:**
   - Before SWD flashing on RA8: unlock `PRCR` (`0x4001_E3FA = 0xA502`), clear `LPSCR` (`0x4001_EA90 = 0x00`), relock `PRCR` (`0xA500`), with bounded POR retry for Deep Software Standby recovery.

## 4. Transports & CoreSight SWD

- **CMSIS-DAP v2 (Bulk USB) & v1 (64 B HID):** Open Arm protocol; works out of the box across Linux, macOS, and Windows (WCID WinUSB) with $12 debug probes and ESP32-C6 bridges.
- **J-Link OB raw USB (`0x1366`):** Vendor bulk protocol (`0xE8`/`0xED` caps, `0x01` version, `0xC7` select SWD, `0x05` speed, `0xCF` `HW_JTAG3` bitstreams, `0xDC`/`0xDD` nSRST) replacing `JLinkExe` on EK-RA8D2, FPB-RA8E1, and FPB-RA4T1 eval kits with zero SEGGER binaries installed. Handles `OB-RA4M2` 4000 kHz SWD detection, stale-IN drain on startup timeout, `len % mps == 0` read-length quirk, and excludes PID `0x1008` (CMSIS-DAP mode). *Windows note:* WinUSB-native PIDs work directly; legacy `jlink.sys` PIDs require Zadig (or use CMSIS-DAP / ROM boot).
- **RA Standard Boot Firmware (USB-CDC & SCI UART, `MD=0`):** Renesas `SOH`/`SOD` framing (`0x3A` signature, `0x3B` area inquiry, `0x34` baud, `0x12` erase, `0x13` write, `0x15` read, `0x30` auth, IDAU/DLM inspection) for probeless recovery and factory flashing.
- **Renesas E2 Lite (`045b:82a0`):** Proprietary, undocumented, EULA-restricted USB protocol; explicitly out of scope.
- **CoreSight SWD:** ADIv5.2 DP (`DPIDR` v2, JEP106 `cc=0x4, id=0x23`) with APv1 MEM-AP behind an `ApAddress = union(enum) { v1: u8, v2: u64 }` seam ready for ADIv6. Live AP/ROM-table scan on physical `EK-RA8D2` pins exact CPU0 (CM85) and CPU1 (CM33) AP indices.

## 5. Option-Setting & OTP Safety Fence

By default, `ra8_probe` refuses (or strips via default `--strip-option-memory`) any image segment or write overlapping the following Secure **and** Non-Secure (`+0x1000_0000`) ranges:

| Target | Protected Windows (Secure & NS Alias) | Hazard Prevented |
| :--- | :--- | :--- |
| **RA8D2 / RA8P1** | `0x02C0_0000..0x02FF_FFFF` & `0x12C0_0000..0x12FF_FFFF` (including `0x02C9_F000..FFFF` OFS_CFG, `0x02E0_7600..0x02E1_79FF` OTP, `0x02F2_7E00..7E2F` ARC) and `0x0300_A000..0x0300_B0FF` (& NS `0x1300_A000..`) | `OFS0..3`, `BPS`/`BPS_SEC`, irreversible `PBPS`/`PBPS_SEC`/`POFSPS`/`FSBLCTRL0..2`/`REVOKE`/`ZHUK`/monotonic `ARC_*`, and Table 59.15 unmapped-hole BusFaults |
| **RA8E1** | `0x0300_A000..0x0300_B0FF` (& NS `0x1300_A000..`), `0x2703_0050..0x2703_0877` (& NS `0x3703_0050..`), `0x0300_8000..0x0300_8FFF` (RO factory) | `OFS0/1`, `BPS`/`PBPS`, `OSIS`, `SAS`, TrustZone/DLM/AWL lockouts |
| **RA4T1** | `0x0100_A000..0x0100_B0FF`, `0x0100_8000..0x0100_8FFF` (RO factory) | `OFS0/1`, `BPS`/`PBPS`, `AWL`, `SAS`, `OSIS` |
| **All (ROM Boot)** | DLM transitions (`SSD -> DPL -> LCK_DBG -> LCK_BOOT`) | Irreversible debug/boot lockout if keys are lost |

Unlocking option memory requires `--allow-option-memory`; irreversible OTP/PBPS/POFSPS/ARC/DLM-lock operations additionally require `--confirm-permanent-otp`.

## 6. J-Link Parity Gate (Required Before Ecosystem Migration)

Ecosystem migration (`ra8-firmware`, `ra8-emulator`, `ra8-ci`, `ra8-espresso-controller`, `ra8-dap-ereader`) stays blocked until all 8 gates pass on physical `star-hil` silicon (`ek-ra8d2`, `fpb-ra8e1`, `fpb-ra4t1`) with zero SEGGER binaries installed:

1. **Multi-probe discovery & serial pinning:** Simultaneous enumeration of all 3 J-Link OB probes + CMSIS-DAP v2, fail-closed on duplicate/ambiguous serials, identity-pinned VCOM resolution.
2. **Read-only health & identity:** Non-halting `VTref >= 2.5 V`, exact `CPUID`, `DHCSR.S_LOCKUP == 0`, and factory `PNR0..3` match.
3. **Safety fence proof:** Offline + silicon tests refuse non-`0xFF` writes to protected OFS/OTP/ARC ranges, strip benign `.option_setting*` by default, and leave GP-OTP (`0x02E0_76A0..76DF`) bit-identical.
4. **Full MRAM & Flash program + verify + erase:** Byte-exact `.elf`/`.hex`/`.bin` flash+verify+erase across `ek-ra8d2` (including dual-core CPU0+CPU1), `fpb-ra8e1`, and `fpb-ra4t1` over both raw J-Link OB USB and CMSIS-DAP v2.
5. **HIL suite parity:** Full `run_main_hil.sh` / `run_hil_suite.sh` green (`memprobe`, `uart_scrape`, `rtt_scrape`, `encrypted_boot_hil_test.py`, `exit_low_power`, `post_run_check.py --mode swd`).
6. **GDB RSP & dual-core debug:** `arm-none-eabi-gdb` and VS Code Cortex-Debug (`monitor reset halt`, `load` via `vFlash*`, FPB breakpoints, DWT watchpoints, CPU0+CPU1 threads on `ek-ra8d2`).
7. **ROM boot & DLM recovery:** Inspect DLM/IDAU state and recover via USB-CDC/SCI ROM bootloader (`MD=0`).
8. **Reliability soak:** 50 consecutive flash+verify+memprobe cycles across all 3 boards with zero hangs, zero leaked USB handles, and clean `ra8-emulator` `probe_host` / `ra8-ci` interop.
