#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Physical star-hil parity and 20-cycle soak verification harness for ra8_probe
# covering EK-RA8D2, FPB-RA8E1, and FPB-RA4T1 across all 8 M7 parity gates.
#
# SAFETY: NEVER writes Option-Setting, Extra-MRAM, GP-OTP, ARC, or DLM windows.
# Negative fence tests verify ra8_probe refuses protected writes with exit 3
# before opening SWD.

set -euo pipefail

PROBE_BIN="${PROBE_BIN:-./zig-out/bin/ra8_probe}"
SOAK_CYCLES="${SOAK_CYCLES:-20}"
ALLOW_FLASH="${ALLOW_FLASH:-0}"

# Default star-hil J-Link OB serials (override via env for other benches).
RA8D2_SERIAL="${RA8D2_SERIAL:-001086567198}"
RA8E1_SERIAL="${RA8E1_SERIAL:-001083322193}"
RA4T1_SERIAL="${RA4T1_SERIAL:-001088957027}"

# Optional prebuilt safe firmware images (Code MRAM/Flash only, no OTP).
RA8D2_ELF="${RA8D2_ELF:-}"
RA8E1_ELF="${RA8E1_ELF:-}"
RA4T1_ELF="${RA4T1_ELF:-}"
BOOT_PORT="${BOOT_PORT:-}"
GDB_BIN="${GDB_BIN:-arm-none-eabi-gdb}"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

log() {
  printf '[hil-parity] %s\n' "$*"
}

fail() {
  printf '[hil-parity] FAIL: %s\n' "$*" >&2
  exit 1
}

require_exit() {
  local expected="$1"
  shift
  local rc=0
  "$@" >/dev/null 2>&1 || rc=$?
  if [[ "$rc" -ne "$expected" ]]; then
    fail "expected exit $expected, got $rc for: $*"
  fi
}

log "Using binary: $PROBE_BIN"
"$PROBE_BIN" --version
"$PROBE_BIN" targets --json >/dev/null

# Gate 1: Multi-probe discovery & serial pinning (fail closed on ambiguity).
log "Gate 1: Multi-probe discovery & serial pinning"
LIST_JSON="$("$PROBE_BIN" list --json)"
printf '%s\n' "$LIST_JSON"
PROBE_COUNT="$(printf '%s' "$LIST_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["count"])')"
if [[ "$PROBE_COUNT" -lt 1 ]]; then
  fail "Gate 1: no probes discovered"
fi
if [[ "$PROBE_COUNT" -ge 2 ]]; then
  # Ambiguous multi-probe invocation without --serial must exit 4.
  require_exit 4 "$PROBE_BIN" info --target ra8d2 --json
  log "Gate 1: multi-probe ambiguity fail-closed verified (exit 4)"
fi

# Gate 3 (offline pre-SWD negative fence tests -- safe to run always).
log "Gate 3: Option-Setting / GP-OTP / ARC / DLM negative fence checks"
require_exit 3 "$PROBE_BIN" erase --target ra8d2 --addr 0x02C9F000 --len 64 --serial "$RA8D2_SERIAL"
require_exit 3 "$PROBE_BIN" erase --target ra8d2 --addr 0x02E076A0 --len 64 --serial "$RA8D2_SERIAL"
require_exit 3 "$PROBE_BIN" erase --target ra8d2 --addr 0x02F27E00 --len 16 --serial "$RA8D2_SERIAL"
require_exit 3 "$PROBE_BIN" erase --target ra8e1 --addr 0x0300A100 --len 64 --serial "$RA8E1_SERIAL"
require_exit 3 "$PROBE_BIN" erase --target ra4t1 --addr 0x0100A100 --len 64 --serial "$RA4T1_SERIAL"
require_exit 3 "$PROBE_BIN" memprobe write32 0x02E076A0 0x12345678 --target ra8d2 --serial "$RA8D2_SERIAL"
require_exit 3 "$PROBE_BIN" boot dlm --transition LCK_DBG
require_exit 3 "$PROBE_BIN" boot dlm --initialize
log "Gate 3: all protected Option-Setting / OTP / ARC / DLM writes refused with exit 3"

# Gate 2: Read-only non-halting health & chip identity across attached boards.
log "Gate 2: Read-only non-halting health & identity"
check_board_info() {
  local target="$1"
  local serial="$2"
  if printf '%s' "$LIST_JSON" | grep -q "$serial"; then
    local out
    out="$("$PROBE_BIN" info --target "$target" --serial "$serial" --json)"
    printf '  %s (%s): %s\n' "$target" "$serial" "$out"
    printf '%s' "$out" | grep -q '"status":"PASS"' || fail "Gate 2: $target ($serial) health failed"
  else
    log "Gate 2: skipping $target ($serial not attached)"
  fi
}
check_board_info ra8d2 "$RA8D2_SERIAL"
check_board_info ra8e1 "$RA8E1_SERIAL"
check_board_info ra4t1 "$RA4T1_SERIAL"

# Gate 3 (silicon GP-OTP snapshot before any flash operations).
GP_OTP_BEFORE=""
if printf '%s' "$LIST_JSON" | grep -q "$RA8D2_SERIAL"; then
  GP_OTP_BEFORE="$("$PROBE_BIN" memprobe read32 0x02E076A0 16 --target ra8d2 --serial "$RA8D2_SERIAL" --json)"
  log "Gate 3: captured pre-run GP-OTP snapshot on ra8d2"
fi

# Gate 4, 5, 8: Non-OTP flash/verify/memprobe/RTT + soak (opt-in via ALLOW_FLASH=1).
if [[ "$ALLOW_FLASH" == "1" ]]; then
  log "Gates 4/5/8: running $SOAK_CYCLES-cycle flash+verify+health soak (ALLOW_FLASH=1)"
  run_board_soak() {
    local target="$1"
    local serial="$2"
    local elf="$3"
    [[ -n "$elf" && -f "$elf" ]] || { log "Skipping soak for $target (no ELF configured)"; return 0; }
    for cycle in $(seq 1 "$SOAK_CYCLES"); do
      "$PROBE_BIN" flash "$elf" --target "$target" --serial "$serial" --verify --reset --run --json >/dev/null
      "$PROBE_BIN" verify "$elf" --target "$target" --serial "$serial" --json >/dev/null
      "$PROBE_BIN" info --target "$target" --serial "$serial" --json | grep -q '"status":"PASS"' \
        || fail "Soak cycle $cycle health failed on $target"
    done
    log "Soak PASS: $SOAK_CYCLES/$SOAK_CYCLES cycles on $target ($serial)"
  }
  run_board_soak ra8d2 "$RA8D2_SERIAL" "$RA8D2_ELF"
  run_board_soak ra8e1 "$RA8E1_SERIAL" "$RA8E1_ELF"
  run_board_soak ra4t1 "$RA4T1_SERIAL" "$RA4T1_ELF"

  # Verify GP-OTP is bit-identical after soak.
  if [[ -n "$GP_OTP_BEFORE" ]]; then
    GP_OTP_AFTER="$("$PROBE_BIN" memprobe read32 0x02E076A0 16 --target ra8d2 --serial "$RA8D2_SERIAL" --json)"
    [[ "$GP_OTP_BEFORE" == "$GP_OTP_AFTER" ]] || fail "Gate 3: GP-OTP changed during soak!"
    log "Gate 3: GP-OTP verified bit-identical after soak"
  fi
else
  log "Gates 4/5/8: ALLOW_FLASH=0 (read-only mode); set ALLOW_FLASH=1 with safe ELFs to run flash soak"
fi

# Gate 6: GDB RSP smoke check (if arm-none-eabi-gdb is installed and RA8D2 attached).
if command -v "$GDB_BIN" >/dev/null 2>&1 && printf '%s' "$LIST_JSON" | grep -q "$RA8D2_SERIAL"; then
  log "Gate 6: GDB RSP single-connection smoke check on ra8d2"
  "$PROBE_BIN" gdb --target ra8d2 --serial "$RA8D2_SERIAL" --host 127.0.0.1 --port 2339 --once >/dev/null 2>&1 &
  GDB_PID=$!
  sleep 0.5
  "$GDB_BIN" -batch -ex "target extended-remote 127.0.0.1:2339" -ex "info threads" -ex "detach" >/dev/null || {
    kill "$GDB_PID" 2>/dev/null || true
    fail "Gate 6: GDB smoke check failed"
  }
  wait "$GDB_PID" || true
  log "Gate 6: GDB RSP smoke check PASS"
else
  log "Gate 6: skipping live GDB check ($GDB_BIN or ra8d2 unavailable)"
fi

# Gate 7: ROM boot read-only DLM/IDAU check (if BOOT_PORT is provided in MD=0 mode).
if [[ -n "$BOOT_PORT" ]]; then
  log "Gate 7: ROM boot read-only inspection on $BOOT_PORT"
  "$PROBE_BIN" boot info --port "$BOOT_PORT" --json
else
  log "Gate 7: skipping live MD=0 ROM boot check (BOOT_PORT not set)"
fi

log "Completed HIL parity harness successfully."
