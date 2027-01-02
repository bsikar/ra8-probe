//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Strictly read-only, non-halting SWD health and chip-identity probe matching
//! `post_run_check.py --mode swd` and `identifyPart()`: verifies `VTref >= 2.5V`,
//! `DPIDR == 0x6BA02477`, `CPUID`, `DHCSR.S_LOCKUP == 0`, and factory `PNR0..3`.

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

/// Minimum acceptable target supply voltage (2.5 V) when probe reports VTref.
pub const min_vtref_mv: u16 = 2500;

pub const HealthError = SwdError || error{
    LowVtref,
    UnexpectedDpidr,
    TargetLockedUp,
    UnknownTarget,
    TargetMismatch,
};

/// Non-halting read-only snapshot of target supply, CoreSight identity, and lockup state.
pub const HealthReport = struct {
    vtref_mv: ?u16 = null,
    dpidr: u32 = 0,
    cpuid: u32 = 0,
    dhcsr: u32 = 0,
    pnr_bytes: [16]u8 = @splat(0),
    pnr_len: u8 = 0,
    identified: ?target.TargetInfo = null,
    halted: bool = false,
    sleeping: bool = false,
    locked_up: bool = false,

    pub fn pnrText(self: *const HealthReport) []const u8 {
        var end: usize = self.pnr_len;
        while (end > 0 and (self.pnr_bytes[end - 1] == 0 or
            self.pnr_bytes[end - 1] == 0xFF or
            self.pnr_bytes[end - 1] == ' '))
        {
            end -= 1;
        }
        return self.pnr_bytes[0..end];
    }

    pub fn isHealthy(self: *const HealthReport, expected: ?target.DeviceId) bool {
        if (self.vtref_mv) |mv| {
            if (mv < min_vtref_mv) return false;
        }
        if (self.dpidr != types.expected_swdp_dpidr) return false;
        if (self.locked_up) return false;
        const info = self.identified orelse return false;
        if (expected) |exp| {
            if (info.id != exp) return false;
        }
        return true;
    }
};

/// Gather target health & identity strictly read-only without writing `DHCSR`
/// or halting running firmware.
pub fn probeReadOnly(
    dp: *DebugPort,
    ap: types.ApAddress,
    expected: ?target.DeviceId,
) SwdError!HealthReport {
    var report = HealthReport{};
    report.vtref_mv = try dp.wire.readVtrefMv();
    report.dpidr = (try dp.readDpidr()).toRaw();

    var mem = MemAp.init(dp, ap);
    report.cpuid = try mem.read32(cortex_m.reg_cpuid);
    report.dhcsr = try mem.read32(cortex_m.reg_dhcsr);
    report.halted = (report.dhcsr & cortex_m.dhcsr_s_halt) != 0;
    report.sleeping = (report.dhcsr & cortex_m.dhcsr_s_sleep) != 0;
    report.locked_up = (report.dhcsr & cortex_m.dhcsr_s_lockup) != 0;

    if (resolvePnrAddr(expected, report.cpuid)) |pnr_addr| {
        var words: [4]u32 = undefined;
        try mem.readWords(pnr_addr, &words);
        for (words, 0..) |w, i| {
            std.mem.writeInt(u32, report.pnr_bytes[i * 4 ..][0..4], w, .little);
        }
        report.pnr_len = 16;
        report.identified = target.identify(report.cpuid, report.pnr_bytes[0..16]);
    } else {
        report.identified = target.identify(report.cpuid, null);
    }
    return report;
}

/// Run `probeReadOnly` and enforce all health and identity gates.
pub fn verifyReadOnly(
    dp: *DebugPort,
    ap: types.ApAddress,
    expected: ?target.DeviceId,
) HealthError!HealthReport {
    const report = try probeReadOnly(dp, ap, expected);
    if (report.vtref_mv) |mv| {
        if (mv < min_vtref_mv) return error.LowVtref;
    }
    if (report.dpidr != types.expected_swdp_dpidr) return error.UnexpectedDpidr;
    if (report.locked_up) return error.TargetLockedUp;
    const info = report.identified orelse return error.UnknownTarget;
    if (expected) |exp| {
        if (info.id != exp) return error.TargetMismatch;
    }
    return report;
}

fn resolvePnrAddr(expected: ?target.DeviceId, cpuid: u32) ?u32 {
    if (expected) |id| {
        const exp_info = target.forDevice(id);
        if (exp_info.matchesCpuid(cpuid)) return exp_info.pnr_addr;
    }
    return switch (target.byCpuid(cpuid)) {
        .exact => |info| info.pnr_addr,
        .ambiguous => |ids| target.forDevice(ids[0]).pnr_addr,
        .unknown => if (expected) |id| target.forDevice(id).pnr_addr else null,
    };
}

test "verifyReadOnly identifies RA8D2, RA8P1, RA8E1, and RA4T1 without writing DHCSR" {
    const cases = [_]struct {
        dev: target.DeviceId,
        cpuid: u32,
        pnr: []const u8,
    }{
        .{ .dev = .ra8d2, .cpuid = 0x411F_D231, .pnr = "R7KA8D2KFLCAC   " },
        .{ .dev = .ra8p1, .cpuid = 0x411F_D231, .pnr = "R7KA8P1KFLCAC   " },
        .{ .dev = .ra8e1, .cpuid = 0x410F_D232, .pnr = "R7FA8E1AFDCFB   " },
        .{ .dev = .ra4t1, .cpuid = 0x410F_D214, .pnr = "R7FA4T1BB3CFM   " },
    };

    for (cases) |tc| {
        var bus = mock_bus.MockSwdBus{ .vtref_mv = 3310 };
        bus.setAp(0, 0x8477_0001, 0);
        bus.putApWord(0, cortex_m.reg_cpuid, tc.cpuid);
        bus.putApWord(0, cortex_m.reg_dhcsr, 0x0000_0001); // running, not locked up
        bus.putBytes(target.forDevice(tc.dev).pnr_addr, tc.pnr);

        var dp = DebugPort.init(bus.wire());
        _ = try dp.connect(1_000_000, false);

        const rep = try verifyReadOnly(&dp, .{ .v1 = 0 }, tc.dev);
        try std.testing.expect(rep.isHealthy(tc.dev));
        try std.testing.expectEqual(tc.dev, rep.identified.?.id);
        try std.testing.expect(!rep.halted);
        try std.testing.expect(!rep.locked_up);
        // Strictly non-halting: zero writes to DHCSR or any target memory.
        try std.testing.expect(!bus.wroteAddr(cortex_m.reg_dhcsr));
        try std.testing.expectEqual(@as(usize, 0), bus.writes_len);
    }
}

test "verifyReadOnly rejects low VTref, bad DPIDR, lockup, and mismatched target" {
    var bus = mock_bus.MockSwdBus{ .vtref_mv = 1800 };
    bus.setAp(0, 0x8477_0001, 0);
    bus.putApWord(0, cortex_m.reg_cpuid, 0x410F_D232);
    bus.putBytes(target.ra8e1.pnr_addr, "R7FA8E1AFDCFB   ");

    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    try std.testing.expectError(error.LowVtref, verifyReadOnly(&dp, .{ .v1 = 0 }, .ra8e1));

    bus.vtref_mv = 3300;
    bus.putApWord(0, cortex_m.reg_dhcsr, cortex_m.dhcsr_s_lockup);
    try std.testing.expectError(error.TargetLockedUp, verifyReadOnly(&dp, .{ .v1 = 0 }, .ra8e1));

    bus.putApWord(0, cortex_m.reg_dhcsr, 0);
    try std.testing.expectError(error.TargetMismatch, verifyReadOnly(&dp, .{ .v1 = 0 }, .ra4t1));

    bus.dpidr = 0x2BA0_1477;
    try std.testing.expectError(error.UnexpectedDpidr, verifyReadOnly(&dp, .{ .v1 = 0 }, .ra8e1));
}

test "verifyReadOnly identifies RA8D2 and RA8P1 via CPU1 CM33 MEM-AP using factory PNR" {
    for ([_]struct { dev: target.DeviceId, pnr: []const u8 }{
        .{ .dev = .ra8d2, .pnr = "R7KA8D2KFLCAC   " },
        .{ .dev = .ra8p1, .pnr = "R7KA8P1KFLCAC   " },
    }) |tc| {
        var bus = mock_bus.MockSwdBus{ .vtref_mv = 3300 };
        bus.setAp(2, 0x8477_0001, 0);
        bus.putApWord(2, cortex_m.reg_cpuid, 0x410F_D214); // CPU1 CM33 r0p4
        bus.putApWord(2, cortex_m.reg_dhcsr, 0x0000_0001);
        bus.putBytes(target.forDevice(tc.dev).pnr_addr, tc.pnr);

        var dp = DebugPort.init(bus.wire());
        _ = try dp.connect(1_000_000, false);

        const rep = try verifyReadOnly(&dp, .{ .v1 = 2 }, tc.dev);
        try std.testing.expect(rep.isHealthy(tc.dev));
        try std.testing.expectEqual(tc.dev, rep.identified.?.id);
        try std.testing.expectEqual(@as(u32, 0x410F_D214), rep.cpuid);
        try std.testing.expectEqual(@as(usize, 0), bus.writes_len);
    }
}
