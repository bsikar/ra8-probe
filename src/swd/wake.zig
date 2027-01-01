//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Pre-flash RA8 low-power standby unlock (`SYSC.PRCR_S = 0xA503`, `LPSCR = 0`,
//! `PRCR_S = 0xA500`) and bounded Deep Software Standby POR wake recovery
//! (`exit_low_power` parity at 1000 kHz recovery SWD clock).

const std = @import("std");
const target = @import("../target.zig");
const cortex_m = @import("cortex_m.zig");
const dp_mod = @import("dp.zig");
const mem_ap_mod = @import("mem_ap.zig");
const types = @import("types.zig");
const mock_bus = @import("mock_bus.zig");

pub const DebugPort = dp_mod.DebugPort;
pub const MemAp = mem_ap_mod.MemAp;
pub const SwdError = types.SwdError;

/// Safe 1000 kHz SWD clock for flash and recovery (RA8D2 boots on ~4 MHz HOCO).
pub const recovery_clock_hz: u32 = 1_000_000;

/// `SYSC.PRCR` key + `PRC0|PRC1` unlock for clock and low-power registers.
pub const prcr_unlock_value: u16 = 0xA503;
/// `SYSC.PRCR` key + all protect bits cleared (relock).
pub const prcr_lock_value: u16 = 0xA500;

/// Configuration for bounded Deep Software Standby POR recovery.
pub const WakeConfig = struct {
    max_attempts: u32 = 20,
    clock_hz: u32 = recovery_clock_hz,
    assert_reset: bool = true,
    use_dormant: bool = false,
};

/// Outcome of a successful Deep Software Standby recovery sequence.
pub const WakeResult = struct {
    attempts: u32,
    dpidr: u32,
    lpscr_cleared: bool,
};

/// Clear RA8 `SYSC.LPSCR` (`0x4001_EA90 = 0x00`) under `SYSC.PRCR_S` protection
/// (`0x4001_E3FA = 0xA503` -> relock `0xA500`) so SWD flashing cannot be
/// interrupted by Software/Deep Software Standby. Returns `false` on MCUs
/// without `LPSCR` (e.g. `ra4t1`).
pub fn clearLowPowerStandby(mem: *MemAp, device: target.DeviceId) SwdError!bool {
    const info = target.forDevice(device);
    const lpscr_addr = info.sysc_lpscr orelse return false;
    try mem.write16(info.sysc_prcr, prcr_unlock_value);
    try mem.write8(lpscr_addr, 0x00);
    try mem.write16(info.sysc_prcr, prcr_lock_value);
    return true;
}

/// Recover an RA8/RA4 target from Deep Software Standby via bounded connect-
/// under-reset retries at 1000 kHz, catching reset vector halt and atomically
/// clearing `LPSCR` before firmware can re-enter standby.
pub fn recoverDeepStandby(
    dp: *DebugPort,
    ap: types.ApAddress,
    device: target.DeviceId,
    cfg: WakeConfig,
) SwdError!WakeResult {
    if (cfg.max_attempts == 0) return error.InvalidArgument;

    var attempt: u32 = 0;
    while (attempt < cfg.max_attempts) : (attempt += 1) {
        if (trySingleRecovery(dp, ap, device, cfg)) |res| {
            return .{
                .attempts = attempt + 1,
                .dpidr = res.dpidr,
                .lpscr_cleared = res.lpscr_cleared,
            };
        } else |err| switch (err) {
            error.Timeout, error.AckWait, error.AckFault, error.StickyError, error.ProtocolError => {
                if (cfg.assert_reset) dp.wire.setReset(false) catch {};
                continue;
            },
            else => {
                if (cfg.assert_reset) dp.wire.setReset(false) catch {};
                return err;
            },
        }
    }
    return error.Timeout;
}

const AttemptOutcome = struct {
    dpidr: u32,
    lpscr_cleared: bool,
};

fn trySingleRecovery(
    dp: *DebugPort,
    ap: types.ApAddress,
    device: target.DeviceId,
    cfg: WakeConfig,
) SwdError!AttemptOutcome {
    if (cfg.assert_reset) try dp.wire.setReset(true);
    errdefer if (cfg.assert_reset) dp.wire.setReset(false) catch {};

    const dpidr = try dp.connect(cfg.clock_hz, cfg.use_dormant);
    var core = cortex_m.Core.init(MemAp.init(dp, ap));

    // Arm VC_CORERESET + C_DEBUGEN while nSRST is held, then release nSRST.
    try core.mem.write32(cortex_m.reg_dhcsr, cortex_m.dhcsr_dbgkey | cortex_m.dhcsr_c_debugen | cortex_m.dhcsr_c_halt);
    try core.mem.write32(cortex_m.reg_demcr, cortex_m.demcr_vc_corereset);
    if (cfg.assert_reset) try dp.wire.setReset(false);

    try core.halt();
    try core.mem.write32(cortex_m.reg_demcr, 0);
    const cleared = try clearLowPowerStandby(&core.mem, device);
    return .{ .dpidr = dpidr.toRaw(), .lpscr_cleared = cleared };
}

test "clearLowPowerStandby performs exact PRCR_S unlock -> LPSCR=0 -> relock on RA8D2 and no-ops on RA4T1" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    bus.putWord(0x4001_EA90, 0x0000_00FF); // simulate non-zero LPSCR
    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(recovery_clock_hz, false);
    var mem = MemAp.init(&dp, .{ .v1 = 0 });

    try std.testing.expect(try clearLowPowerStandby(&mem, .ra8d2));
    try std.testing.expectEqual(@as(usize, 3), bus.writes_len);
    // Write 0: PRCR_S (0x4001_E3FA) = 0xA503 shifted into upper halfword lane (addr & 2 == 2).
    try std.testing.expectEqual(@as(u32, 0x4001_E3FA), bus.writes[0].addr);
    try std.testing.expectEqual(@as(u32, @as(u32, prcr_unlock_value) << 16), bus.writes[0].val);
    // Write 1: LPSCR (0x4001_EA90) = 0x00.
    try std.testing.expectEqual(@as(u32, 0x4001_EA90), bus.writes[1].addr);
    try std.testing.expectEqual(@as(u32, 0), bus.writes[1].val);
    // Write 2: PRCR_S (0x4001_E3FA) = 0xA500 relock.
    try std.testing.expectEqual(@as(u32, 0x4001_E3FA), bus.writes[2].addr);
    try std.testing.expectEqual(@as(u32, @as(u32, prcr_lock_value) << 16), bus.writes[2].val);
    try std.testing.expectEqual(@as(u32, 0x0000_0000), bus.getWord(0x4001_EA90) & 0xFF);

    // RA4T1 has no LPSCR -> returns false and performs no additional writes.
    try std.testing.expect(!(try clearLowPowerStandby(&mem, .ra4t1)));
    try std.testing.expectEqual(@as(usize, 3), bus.writes_len);
}

test "recoverDeepStandby succeeds after transient Deep Standby connect failures and enforces retry bound" {
    var bus = mock_bus.MockSwdBus{ .inject_connect_fails = 3 };
    bus.setAp(0, 0x8477_0001, 0);
    var dp = DebugPort.init(bus.wire());

    const res = try recoverDeepStandby(&dp, .{ .v1 = 0 }, .ra8d2, .{ .max_attempts = 5 });
    try std.testing.expectEqual(@as(u32, 4), res.attempts);
    try std.testing.expectEqual(types.expected_swdp_dpidr, res.dpidr);
    try std.testing.expect(res.lpscr_cleared);
    try std.testing.expect(!bus.reset_asserted);
    try std.testing.expectEqual(@as(u32, recovery_clock_hz), bus.clock_hz);

    // Exhausting max_attempts fails cleanly with Timeout and releases nSRST.
    bus.inject_connect_fails = 10;
    try std.testing.expectError(
        error.Timeout,
        recoverDeepStandby(&dp, .{ .v1 = 0 }, .ra8d2, .{ .max_attempts = 3 }),
    );
    try std.testing.expect(!bus.reset_asserted);
}
