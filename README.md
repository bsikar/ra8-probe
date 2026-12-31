<!--
Copyright (c) 2026 Brighton Sikarskie
SPDX-License-Identifier: MIT
-->

# ra8_probe

[![CI](https://img.shields.io/github/actions/workflow/status/bsikar/ra8-probe/ci.yml?branch=main&label=CI)](https://github.com/bsikar/ra8-probe/actions/workflows/ci.yml)
![Hosts](https://img.shields.io/badge/Hosts-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blue)
![Targets](https://img.shields.io/badge/Targets-RA8D2%20%C2%B7%20RA8P1%20%C2%B7%20RA8E1%20%C2%B7%20RA4T1-blue)
![Zig 0.17.0](https://img.shields.io/badge/Zig-0.17.0-f7a41d)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

SWD debugger, MRAM/flash programmer, GDB RSP server, and RTT host tool written in Zig for Renesas RA microcontrollers (`RA8D2`, `RA8P1`, `RA8E1`, `RA4T1`). Talks directly over native OS USB/HID/serial backends to CMSIS-DAP v2/v1 probes, J-Link OB hardware, and the Renesas RA USB-CDC/SCI ROM bootloader with zero SEGGER runtime binaries or `libusb`, sharing chip geometry from [`bsikar/ra8-target-model`](https://github.com/bsikar/ra8-target-model).

<img src="docs/diagrams/probe_architecture.svg" alt="ra8-probe architecture: CLI, GDB RSP, and RTT adapters over a transport-agnostic CoreSight SWD, Option-Setting safety fence, and SRAM loader core isolated from native OS USB/HID/serial I/O in src/host" width="100%">

> **Status:** Architecture blueprint and Zig 0.17.0 scaffold. See [`docs/architecture.md`](docs/architecture.md) for the silicon-verified programming specification, Option-Setting/OTP safety fences, and physical HIL parity gates.

## Install

Requires **Zig 0.17.0**:

```sh
zig build  # builds zig-out/bin/ra8_probe
```

## Planned CLI

```sh
ra8_probe targets                                       # list supported targets from ra8_target_model (available now)
ra8_probe list --json                                   # enumerate CMSIS-DAP & J-Link OB probes by USB serial
ra8_probe info --target ra8d2 --serial 001086567198     # non-halting VTref, CPUID, DHCSR, and PNR check
ra8_probe flash --target ra8d2 app.elf --verify         # MRAM/flash program + readback (option memory fenced)
ra8_probe rtt --target ra8d2 --elf app.elf              # non-halting _SEGGER_RTT stream over SWD
ra8_probe gdb --target ra8d2 --port 3333                # multi-core CM85 + CM33 GDB RSP server
ra8_probe boot --port /dev/ttyACM0 flash app.hex        # probeless RA Standard Boot Firmware (MD=0)
```

## Targets & Transports

| Target | Cores | Non-Volatile Memory | SRAM Work Area |
| :--- | :--- | :--- | :--- |
| `ra8d2` | Cortex-M85 + Cortex-M33 | 1 MiB Code MRAM (`0x0200_0000`, direct `R_MRMS` gate) | 1,664 KiB (`0x2200_0000`) |
| `ra8p1` | Cortex-M85 + Cortex-M33 + Ethos-U55 | 1 MiB Code MRAM (`0x0200_0000`, direct `R_MRMS` gate) | 1,664 KiB (`0x2200_0000`) |
| `ra8e1` | Cortex-M85 | 1 MiB Code Flash (`0x0200_0000`), 12 KiB Data Flash (FACI) | 512 KiB SRAM1 (`0x2206_0000`) |
| `ra4t1` | Cortex-M33 | 256 KiB Code Flash (`0x0000_0000`), 4 KiB Data Flash (FACI) | 40 KiB SRAM0 (`0x2000_0000`) |

- **Supported transports:** CMSIS-DAP v2 (USB bulk) & v1 (HID), raw J-Link OB USB (`0x1366`, zero SEGGER binaries on Linux/macOS; WinUSB or Zadig on Windows), and Renesas RA USB-CDC/SCI ROM bootloader (`MD=0`).
- **Out of scope:** Renesas E2 Lite (`045b:82a0`) uses a proprietary, undocumented USB protocol and is not supported.
- **Option-Setting & OTP safety fence:** Writes overlapping Secure or Non-Secure (`+0x1000_0000`) Option-Setting, Extra-MRAM, OTP, and ARC windows (`0x02C0_0000..0x02FF_FFFF`, `0x0300_A000..0x0300_B0FF`, `0x2703_0050..0x2703_0877`, `0x0100_A000..0x0100_B0FF`) are stripped or refused by default unless `--allow-option-memory` is passed; irreversible OTP/PBPS/POFSPS/ARC/DLM-lock operations additionally require `--confirm-permanent-otp`.

## Build & Test

```sh
zig fmt --check build.zig build.zig.zon src
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
zig build
```

See [`docs/architecture.md`](docs/architecture.md) and [`AGENTS.md`](AGENTS.md) for module boundaries, hardware safety rules, and parity gates.

Part of the [RA8 ecosystem](https://github.com/search?q=user%3Absikar+topic%3Ara8&type=repositories).

## License

MIT. See [`LICENSE`](LICENSE).
