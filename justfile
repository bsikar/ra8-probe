# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Root justfile for ra8-probe.

# Show help menu
default:
    @echo "ra8-probe - SWD debugger, MRAM/flash programmer, GDB RSP, and RTT tool for Renesas RA MCUs"
    @echo ""
    @echo "COMMANDS:"
    @echo "  just build          Build ra8_probe (ReleaseSafe)"
    @echo "  just fmt            Verify Zig source formatting"
    @echo "  just test           Run unit tests (Debug and ReleaseSafe)"
    @echo "  just gate           Run formatting, tests, and cross-target host build"
    @echo ""
    @echo "Run 'just --list' for the machine-readable recipe list."

# Build the ra8_probe binary
build:
    zig build -Doptimize=ReleaseSafe

# Verify Zig formatting
fmt:
    zig fmt --check build.zig build.zig.zon src

# Run unit tests in Debug and ReleaseSafe modes
test:
    zig build test --summary all
    zig build test -Doptimize=ReleaseSafe --summary all

# Run full local validation gate
gate: fmt test
    zig build -Dtarget=x86_64-linux
    zig build -Dtarget=aarch64-macos
    zig build -Dtarget=x86_64-windows
