# AGENTS.md

House conventions for `ra8-probe`. Read this before writing code here.

## Layout & Module Boundaries

`ra8-probe` separates protocol/core logic from host OS I/O so every protocol
layer (SWD/ADIv5.2-6, target catalog, Option-Setting safety fence, MRAM/FACI
loader images, ROM bootloader framing, RTT parser, GDB RSP) is unit-testable
against deterministic mock transports without physical hardware.

```
ra8_probe_host  src/host/       std only: OS USB/HID/serial/socket adapters
ra8_probe       src/root.zig    ra8_target_model: pure core protocols, safety fence, loaders
cli             src/main.zig    ra8_probe, ra8_probe_host: CLI entrypoint (`ra8_probe`)
tests/          cross-module integration & fixture tests (when added)
```

Rules:

- Nothing inside `ra8_probe` opens USB handles, serial ports, sockets, or host
  files directly. Core code declares explicit transport/byte interfaces, and
  `src/main.zig` injects concrete backends from `src/host/`.
- Consume `ra8_target_model` (`bsikar/ra8-target-model`) for Renesas RA memory
  maps, device capabilities, SRAM bank geometry, SYSC bases, and seam symbols;
  never duplicate chip tables.
- Keep `bsikar/ra8-probe` MIT-licensed Zig 0.17.0 with zero external C
  libraries (`libusb` is not used) and zero GPL-2.0 or C source files.
- There is no `@cImport` in the tree.

## Hardware Safety Fence

Never relax Option-Setting Memory or OTP write protections by default:

- Refuse or strip writes overlapping Secure and Non-Secure (`+0x1000_0000`)
  Option-Setting, Extra-MRAM, OTP, and ARC windows (`0x02C0_0000..0x02FF_FFFF`,
  `0x0300_A000..0x0300_B0FF`, `0x2703_0050..0x2703_0877`,
  `0x0100_A000..0x0100_B0FF`, and factory RO `0x0300_8000..0x0300_8FFF` /
  `0x0100_8000..0x0100_8FFF`) unless explicitly unlocked by opt-in CLI flags.
- Irreversible OTP/PBPS/POFSPS/ARC/DLM-lock writes require an explicit
  confirmation flag in addition to option-memory unlock.
- Verify target identity (`CPUID` + `PNR0..3` where available) before any
  non-volatile write.

## One File, One Purpose

- Keep files and functions concise (target **<= 400 lines/file** production code
  and **<= 80 lines/function**; split before a file sprawls).
- Do not repeat a directory's name in its file name (`host/usb/linux.zig`, not
  `host/usb/usb_linux.zig`).
- Idiomatic Zig: slices and fat pointers, `pub const` namespaces, explicit error
  sets.

## Inline Unit Tests & Test Contract

- Single-module unit tests live inline in `test "..."` blocks at the bottom of
  their `src/` file and are discovered via `std.testing.refAllDeclsRecursive`.
- Never name files `*_test.zig`.
- Keep `.zig-test-contract.json` synchronized with all `src/**/*.zig` files and
  minimum test counts.

## Terminology & Style

- Use inclusive hardware vocabulary: `bus initiator`, `controller`/`peripheral`
  for SPI/I2C roles, `CS` (chip select), and `COPI`/`CIPO` for data lines.
- Keep docs, comments, and descriptions strictly factual -- avoid marketing
  adjectives.
- Use ASCII `--` and `->` in docs and diagrams; keep all SVG diagrams in the
  house monospace wireframe style on `#fdfdfb` paper.

## Validation & PR Workflow

Before opening or merging a PR:

```sh
zig fmt --check build.zig build.zig.zon src
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
zig build
```

One commit per slice, concise descriptive subject, authored as the repository
owner. Every slice uses a short-lived branch and pull request, rebase-merged
with the head branch deleted.
