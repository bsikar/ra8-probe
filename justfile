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
    @echo "  just check          Run formatting, tests, loaders, and cross-target host builds"
    @echo ""
    @echo "Run 'just --list' for the machine-readable recipe list."

# Build the ra8_probe binary
build:
    zig build -Doptimize=ReleaseSafe

# Verify Zig formatting
fmt:
    zig build fmt-check

# Run unit tests in Debug and ReleaseSafe modes
test:
    zig build test --summary all
    zig build test -Doptimize=ReleaseSafe --summary all

# Run full local validation
check: fmt test
    zig build check-loaders
    zig build -Dtarget=x86_64-linux -Doptimize=ReleaseSafe
    zig build -Dtarget=aarch64-linux -Doptimize=ReleaseSafe
    zig build -Dtarget=aarch64-macos -Doptimize=ReleaseSafe
    zig build -Dtarget=x86_64-windows -Doptimize=ReleaseSafe
