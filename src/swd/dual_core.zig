//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Dual-core RA8D2 / RA8P1 debug session coordinator managing CPU0 (Cortex-M85)
//! and CPU1 (Cortex-M33) MEM-APs independently and holding CPU1 safely during
//! Code-MRAM SRAM loader execution.

const std = @import("std");
const cortex_m = @import("cortex_m.zig");
const dp_mod = @import("dp.zig");
const mem_ap_mod = @import("mem_ap.zig");
const rom_table = @import("rom_table.zig");
const types = @import("types.zig");
const mock_bus = @import("mock_bus.zig");

pub const Core = cortex_m.Core;
pub const DebugPort = dp_mod.DebugPort;
pub const MemAp = mem_ap_mod.MemAp;
pub const SwdError = types.SwdError;

pub const CoreIndex = enum(u1) {
    cpu0 = 0,
    cpu1 = 1,
};

/// State captured when pausing CPU1 for safe Code-MRAM programming.
pub const FlashHoldState = struct {
    cpu1_present: bool,
    cpu1_was_halted: bool,
};

/// Coordinates single-core (RA8E1/RA4T1) or dual-core (RA8D2/RA8P1) sessions.
pub const DualCoreSession = struct {
    cpu0: Core,
    cpu1: ?Core = null,

    pub fn initSingle(cpu0: Core) DualCoreSession {
        return .{ .cpu0 = cpu0, .cpu1 = null };
    }

    pub fn initDual(cpu0: Core, cpu1: Core) DualCoreSession {
        return .{ .cpu0 = cpu0, .cpu1 = cpu1 };
    }

    /// Construct a session from `rom_table.scanAps`, ordering Cortex-M85
    /// (`partno 0xD23`) as CPU0 and Cortex-M33 (`partno 0xD21`) as CPU1 when
    /// both cores are discovered regardless of hardware AP numbering.
    pub fn fromScanResult(dp: *DebugPort, scan: rom_table.ScanResult) SwdError!DualCoreSession {
        if (scan.core_count == 0) return error.Disconnected;
        if (scan.core_count == 1) {
            return initSingle(coreFromDiscovered(dp, scan.cores[0]));
        }

        var primary_idx: usize = 0;
        for (scan.coreSlice(), 0..) |c, i| {
            if (isCortexM85(c.cpuid)) {
                primary_idx = i;
                break;
            }
        }
        const secondary_idx: usize = if (primary_idx == 0) 1 else 0;
        return initDual(
            coreFromDiscovered(dp, scan.cores[primary_idx]),
            coreFromDiscovered(dp, scan.cores[secondary_idx]),
        );
    }

    pub fn coreCount(self: *const DualCoreSession) u8 {
        return if (self.cpu1 != null) 2 else 1;
    }

    pub fn core(self: *DualCoreSession, idx: CoreIndex) ?*Core {
        return switch (idx) {
            .cpu0 => &self.cpu0,
            .cpu1 => if (self.cpu1) |*c1| c1 else null,
        };
    }

    pub fn haltAll(self: *DualCoreSession) SwdError!void {
        if (self.cpu1) |*c1| try c1.halt();
        try self.cpu0.halt();
    }

    pub fn resumeAll(self: *DualCoreSession) SwdError!void {
        try self.cpu0.resumeCore();
        if (self.cpu1) |*c1| try c1.resumeCore();
    }

    pub fn haltCore(self: *DualCoreSession, idx: CoreIndex) SwdError!void {
        const c = self.core(idx) orelse return error.InvalidArgument;
        try c.halt();
    }

    pub fn resumeCore(self: *DualCoreSession, idx: CoreIndex) SwdError!void {
        const c = self.core(idx) orelse return error.InvalidArgument;
        try c.resumeCore();
    }

    pub fn stepCore(self: *DualCoreSession, idx: CoreIndex, mask_ints: bool) SwdError!void {
        const c = self.core(idx) orelse return error.InvalidArgument;
        try c.step(mask_ints);
    }

    /// Safely halt CPU1 first (preventing concurrent Code-MRAM bus fetches),
    /// reset-halt CPU0 into clean architectural state (clocks, NVIC, SysTick,
    /// MPU, caches, `MSPLIM`, `CONTROL`), and clear any stray `DEMCR` vector
    /// catch bits before uploading and executing an SRAM flash/MRAM loader.
    pub fn prepareForMramFlash(self: *DualCoreSession) SwdError!FlashHoldState {
        var hold = FlashHoldState{ .cpu1_present = false, .cpu1_was_halted = true };
        if (self.cpu1) |*c1| {
            hold.cpu1_present = true;
            hold.cpu1_was_halted = try c1.isHalted();
            if (!hold.cpu1_was_halted) try c1.halt();
        }
        try self.cpu0.resetHalt();
        try self.cpu0.clearVectorCatch();
        return hold;
    }

    /// Release cores after MRAM flashing: either trigger a full system reset or
    /// resume CPU1 only if it was running prior to flashing.
    pub fn releaseAfterMramFlash(
        self: *DualCoreSession,
        hold: FlashHoldState,
        reset_run: bool,
    ) SwdError!void {
        if (reset_run) {
            try self.cpu0.resetRun();
            return;
        }
        try self.cpu0.resumeCore();
        if (hold.cpu1_present and !hold.cpu1_was_halted) {
            if (self.cpu1) |*c1| try c1.resumeCore();
        }
    }
};

fn coreFromDiscovered(dp: *DebugPort, info: rom_table.DiscoveredCore) Core {
    var c = Core.init(MemAp.init(dp, info.ap));
    if (info.scs_base) |s| c.scs_base = s;
    if (info.fpb_base) |f| c.fpb_base = f;
    if (info.dwt_base) |d| c.dwt_base = d;
    if (info.itm_base) |itm| c.itm_base = itm;
    return c;
}

fn isCortexM85(cpuid: u32) bool {
    return ((cpuid >> 4) & 0xFFF) == 0xD23;
}

test "DualCoreSession orders CM85 as CPU0 and CM33 as CPU1 and holds CPU1 for MRAM flash" {
    var bus = mock_bus.MockSwdBus{};
    // Place CM33 on AP0 and CM85 on AP1 to verify canonical CM85->CPU0 ordering.
    bus.setAp(0, 0x8477_0001, 0);
    bus.setAp(1, 0x8477_0001, 0);
    bus.putApWord(0, cortex_m.reg_cpuid, 0x410F_D214); // CM33
    bus.putApWord(1, cortex_m.reg_cpuid, 0x411F_D231); // CM85

    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);

    const scan = try rom_table.scanAps(&dp, 4);
    try std.testing.expectEqual(@as(u8, 2), scan.core_count);

    var sess = try DualCoreSession.fromScanResult(&dp, scan);
    try std.testing.expectEqual(@as(u8, 2), sess.coreCount());
    try std.testing.expectEqual(@as(?u8, 1), sess.cpu0.mem.ap.apSel());
    try std.testing.expectEqual(@as(?u8, 0), sess.cpu1.?.mem.ap.apSel());

    // Independent register access on CPU0 and CPU1.
    const hold = try sess.prepareForMramFlash();
    try std.testing.expect(hold.cpu1_present);
    try std.testing.expect(!hold.cpu1_was_halted);
    try std.testing.expect(try sess.cpu0.isHalted());
    try std.testing.expect(try sess.cpu1.?.isHalted());

    try sess.cpu0.writeReg(.r0, 0xAAAA_0000);
    try sess.cpu1.?.writeReg(.r0, 0xBBBB_1111);
    try std.testing.expectEqual(@as(u32, 0xAAAA_0000), try sess.cpu0.readReg(.r0));
    try std.testing.expectEqual(@as(u32, 0xBBBB_1111), try sess.cpu1.?.readReg(.r0));

    try sess.stepCore(.cpu1, true);
    try std.testing.expect(try sess.cpu1.?.isHalted());

    try sess.releaseAfterMramFlash(hold, false);
    try std.testing.expect(!(try sess.cpu0.isHalted()));
    try std.testing.expect(!(try sess.cpu1.?.isHalted()));
}

test "prepareForMramFlash reset-halts CPU0 and clears stray DEMCR vector catch bits" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    bus.putApWord(0, cortex_m.reg_cpuid, 0x411F_D231); // CM85
    bus.putApWord(0, cortex_m.reg_demcr, cortex_m.demcr_trcena | cortex_m.demcr_vc_mask);

    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var sess = DualCoreSession.initSingle(Core.init(MemAp.init(&dp, .{ .v1 = 0 })));

    const hold = try sess.prepareForMramFlash();
    try std.testing.expect(!hold.cpu1_present);
    try std.testing.expect(try sess.cpu0.isHalted());
    try std.testing.expect(bus.wroteAddr(cortex_m.reg_aircr));
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, cortex_m.reg_demcr) & cortex_m.demcr_vc_mask);
    try std.testing.expectEqual(cortex_m.demcr_trcena, bus.getApWord(0, cortex_m.reg_demcr) & cortex_m.demcr_trcena);
}
