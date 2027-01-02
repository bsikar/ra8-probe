//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Armv8-M / Armv8.1-M (Cortex-M85 and Cortex-M33) CoreSight debug control:
//! `DHCSR`, `DCRSR`/`DCRDR` core and FPU registers, `DEMCR` vector catch,
//! `AIRCR.SYSRESETREQ`, FPB v2 breakpoints, DWT watchpoints, and TrustZone
//! `DSCSR`/`DAUTHSTATUS` inspection.

const std = @import("std");
const tm = @import("ra8_target_model");
const dp_mod = @import("dp.zig");
const mem_ap_mod = @import("mem_ap.zig");
const types = @import("types.zig");
const mock_bus = @import("mock_bus.zig");

pub const MemAp = mem_ap_mod.MemAp;
pub const SwdError = types.SwdError;

pub const reg_cpuid: u32 = tm.bus.core_scb_base + 0x00;
pub const reg_aircr: u32 = tm.bus.core_scb_base + 0x0C;
pub const reg_ccr: u32 = tm.bus.core_scb_base + 0x14;
pub const reg_dfsr: u32 = tm.bus.core_scb_base + 0x30;
pub const reg_ctr: u32 = tm.bus.core_scb_base + 0x7C;
pub const reg_dhcsr: u32 = tm.bus.core_dcb_base + 0x00;
pub const reg_dcrsr: u32 = tm.bus.core_dcb_base + 0x04;
pub const reg_dcrdr: u32 = tm.bus.core_dcb_base + 0x08;
pub const reg_demcr: u32 = tm.bus.core_dcb_base + 0x0C;
pub const reg_dscsr: u32 = tm.bus.core_dcb_base + 0x18;
pub const reg_dccmvac: u32 = tm.bus.core_scs_base + 0xF68;
pub const reg_dccimvac: u32 = tm.bus.core_scs_base + 0xF70;
pub const reg_dauthstatus: u32 = tm.bus.core_scs_base + 0xFB8;

pub const ccr_dc_bit: u32 = 1 << 16;
pub const sram_region_base: u32 = 0x2000_0000;
pub const sram_region_end: u32 = 0x4000_0000;

pub const dhcsr_dbgkey: u32 = 0xA05F_0000;
pub const dhcsr_c_debugen: u32 = 1 << 0;
pub const dhcsr_c_halt: u32 = 1 << 1;
pub const dhcsr_c_step: u32 = 1 << 2;
pub const dhcsr_c_maskints: u32 = 1 << 3;
pub const dhcsr_s_regrdy: u32 = 1 << 16;
pub const dhcsr_s_halt: u32 = 1 << 17;
pub const dhcsr_s_sleep: u32 = 1 << 18;
pub const dhcsr_s_lockup: u32 = 1 << 19;

pub const aircr_vectkey: u32 = 0x05FA_0000;
pub const aircr_sysresetreq: u32 = 1 << 2;
pub const demcr_vc_corereset: u32 = 1 << 0;
/// All `DEMCR` vector-catch enable bits (`VC_CORERESET`..`VC_HARDERR`, bits `[10:0]`).
pub const demcr_vc_mask: u32 = 0x0000_07FF;
pub const demcr_trcena: u32 = 1 << 24;
pub const dcrsr_write: u32 = 1 << 16;

pub const dfsr_halted: u32 = 1 << 0;
pub const dfsr_bkpt: u32 = 1 << 1;
pub const dfsr_dwttrap: u32 = 1 << 2;
pub const dfsr_vcatch: u32 = 1 << 3;
pub const dfsr_external: u32 = 1 << 4;
pub const dwt_func_matched: u32 = 1 << 24;

/// `DCRSR.REGSEL` selectors for Armv8-M core and single-precision VFP registers.
pub const CoreReg = enum(u7) {
    r0 = 0,
    r1 = 1,
    r2 = 2,
    r3 = 3,
    r4 = 4,
    r5 = 5,
    r6 = 6,
    r7 = 7,
    r8 = 8,
    r9 = 9,
    r10 = 10,
    r11 = 11,
    r12 = 12,
    sp = 13,
    lr = 14,
    pc = 15,
    xpsr = 16,
    msp = 17,
    psp = 18,
    special = 20,
    msp_ns = 24,
    psp_ns = 25,
    msp_s = 26,
    psp_s = 27,
    msplim_s = 28,
    psplim_s = 29,
    msplim_ns = 30,
    psplim_ns = 31,
    fpscr = 33,
    special_s = 34,
    special_ns = 35,
    vpr = 36,
    s0 = 64,
    s1 = 65,
    s2 = 66,
    s3 = 67,
    s4 = 68,
    s5 = 69,
    s6 = 70,
    s7 = 71,
    s8 = 72,
    s9 = 73,
    s10 = 74,
    s11 = 75,
    s12 = 76,
    s13 = 77,
    s14 = 78,
    s15 = 79,
    _,

    pub fn fpuS(index: u5) CoreReg {
        return @fromBackingInt(@intCast(64 + @as(u7, index)));
    }
};

/// Armv8-M / Armv8.1-M `DWT_FUNCTIONn.MATCH[3:0]` data address match codes.
pub const WatchpointKind = enum(u4) {
    read_write = 0x4,
    write = 0x5,
    read = 0x6,
};

/// Armv8-M `DWT_FUNCTIONn.ACTION[5:4] = 0b01`: generate Debug event (halt/DebugMonitor).
pub const dwt_action_debug_event: u32 = 1 << 4;

/// Decoded Armv8-M TrustZone debug authentication & domain state.
pub const TrustZoneStatus = struct {
    dscsr: u32,
    dauthstatus: u32,

    pub fn currentSecure(self: TrustZoneStatus) bool {
        return (self.dscsr & (1 << 16)) != 0;
    }

    pub fn secureInvasiveEnabled(self: TrustZoneStatus) bool {
        return ((self.dauthstatus >> 4) & 0x3) == 0x3;
    }

    pub fn nonSecureInvasiveEnabled(self: TrustZoneStatus) bool {
        return (self.dauthstatus & 0x3) == 0x3;
    }
};

/// Cortex-M debug controller operating over one core's MEM-AP.
pub const Core = struct {
    mem: MemAp,
    scs_base: u32 = tm.bus.core_scs_base,
    fpb_base: u32 = tm.bus.core_fpb_base,
    dwt_base: u32 = tm.bus.core_dwt_base,
    itm_base: u32 = tm.bus.core_itm_base,
    poll_limit: u32 = 128,

    pub fn init(mem: MemAp) Core {
        return .{ .mem = mem };
    }

    pub fn readCpuid(self: *Core) SwdError!u32 {
        return self.mem.read32(self.scs_base + 0xD00);
    }

    pub fn readDhcsr(self: *Core) SwdError!u32 {
        return self.mem.read32(self.scs_base + 0xDF0);
    }

    pub fn readDfsr(self: *Core) SwdError!u32 {
        return self.mem.read32(self.scs_base + 0xD30);
    }

    pub fn clearDfsr(self: *Core, bits: u32) SwdError!void {
        if (bits != 0) try self.mem.write32(self.scs_base + 0xD30, bits);
    }

    pub fn isHalted(self: *Core) SwdError!bool {
        return ((try self.readDhcsr()) & dhcsr_s_halt) != 0;
    }

    pub fn isLockedUp(self: *Core) SwdError!bool {
        return ((try self.readDhcsr()) & dhcsr_s_lockup) != 0;
    }

    pub fn halt(self: *Core) SwdError!void {
        try self.mem.write32(self.scs_base + 0xDF0, dhcsr_dbgkey | dhcsr_c_debugen | dhcsr_c_halt);
        try self.waitForHalted();
    }

    pub fn resumeCore(self: *Core) SwdError!void {
        try self.mem.write32(self.scs_base + 0xDF0, dhcsr_dbgkey | dhcsr_c_debugen);
    }

    pub fn step(self: *Core, mask_ints: bool) SwdError!void {
        var cmd: u32 = dhcsr_dbgkey | dhcsr_c_debugen | dhcsr_c_step;
        if (mask_ints) cmd |= dhcsr_c_maskints;
        try self.mem.write32(self.scs_base + 0xDF0, cmd);
        try self.waitForHalted();
    }

    /// Arm `VC_CORERESET`, trigger `AIRCR.SYSRESETREQ`, and wait for halt at reset vector.
    /// Gracefully retries transient SWD bus errors while `SYSRESETREQ` resets the SoC.
    pub fn resetHalt(self: *Core) SwdError!void {
        try self.mem.write32(self.scs_base + 0xDF0, dhcsr_dbgkey | dhcsr_c_debugen | dhcsr_c_halt);
        const demcr = try self.mem.read32(self.scs_base + 0xDFC);
        try self.mem.write32(self.scs_base + 0xDFC, demcr | demcr_vc_corereset);
        self.mem.write32(self.scs_base + 0xD0C, aircr_vectkey | aircr_sysresetreq) catch |err| {
            if (!isTransientResetError(err)) return err;
        };
        try self.waitForHaltedAfterReset();
        try self.mem.write32(self.scs_base + 0xDFC, demcr & ~demcr_vc_corereset);
    }

    /// Clear all `DEMCR` vector-catch bits while preserving `TRCENA` and other debug enables.
    pub fn clearVectorCatch(self: *Core) SwdError!void {
        const demcr = try self.mem.read32(self.scs_base + 0xDFC);
        if ((demcr & demcr_vc_mask) != 0) {
            try self.mem.write32(self.scs_base + 0xDFC, demcr & ~demcr_vc_mask);
        }
    }

    pub fn resetRun(self: *Core) SwdError!void {
        const demcr = try self.mem.read32(self.scs_base + 0xDFC);
        try self.mem.write32(self.scs_base + 0xDFC, demcr & ~demcr_vc_corereset);
        try self.mem.write32(self.scs_base + 0xDF0, dhcsr_dbgkey);
        try self.mem.write32(self.scs_base + 0xD0C, aircr_vectkey | aircr_sysresetreq);
    }

    /// Execute reset according to `mode` (`sysresetreq`, `nsrst`, or
    /// `connect_under_reset`), optionally leaving the core halted at reset vector.
    pub fn resetWithMode(self: *Core, mode: types.ResetMode, halt_after: bool) SwdError!void {
        switch (mode) {
            .sysresetreq => {
                if (halt_after) try self.resetHalt() else try self.resetRun();
            },
            .nsrst, .connect_under_reset => {
                try self.resetHardwarePin(halt_after);
            },
        }
    }

    fn resetHardwarePin(self: *Core, halt_after: bool) SwdError!void {
        const demcr_saved = self.mem.read32(self.scs_base + 0xDFC) catch 0;
        if (halt_after) {
            self.mem.write32(self.scs_base + 0xDF0, dhcsr_dbgkey | dhcsr_c_debugen | dhcsr_c_halt) catch {};
            self.mem.write32(self.scs_base + 0xDFC, demcr_saved | demcr_vc_corereset) catch {};
        } else {
            self.mem.write32(self.scs_base + 0xDFC, demcr_saved & ~demcr_vc_corereset) catch {};
            self.mem.write32(self.scs_base + 0xDF0, dhcsr_dbgkey) catch {};
        }

        try self.mem.dp.wire.setReset(true);
        errdefer self.mem.dp.wire.setReset(false) catch {};
        if (halt_after) {
            // Re-arm VC_CORERESET while nSRST is held when DP stays responsive under reset.
            self.mem.write32(self.scs_base + 0xDF0, dhcsr_dbgkey | dhcsr_c_debugen | dhcsr_c_halt) catch {};
            self.mem.write32(self.scs_base + 0xDFC, demcr_saved | demcr_vc_corereset) catch {};
        }
        try self.mem.dp.wire.setReset(false);
        self.mem.invalidateCache();
        self.mem.dp.invalidateSelectCache();

        if (halt_after) {
            try self.waitForHaltedAfterReset();
            self.mem.write32(self.scs_base + 0xDFC, demcr_saved & ~demcr_vc_corereset) catch {};
        }
    }

    pub fn readReg(self: *Core, reg: CoreReg) SwdError!u32 {
        try self.mem.write32(self.scs_base + 0xDF4, @backingInt(reg));
        try self.waitForRegReady();
        return self.mem.read32(self.scs_base + 0xDF8);
    }

    pub fn writeReg(self: *Core, reg: CoreReg, val: u32) SwdError!void {
        try self.mem.write32(self.scs_base + 0xDF8, val);
        try self.mem.write32(self.scs_base + 0xDF4, dcrsr_write | @backingInt(reg));
        try self.waitForRegReady();
    }

    pub fn breakpointCount(self: *Core) SwdError!u8 {
        const ctrl = try self.mem.read32(self.fpb_base);
        const low: u8 = @truncate((ctrl >> 4) & 0xF);
        const high: u8 = @truncate((ctrl >> 12) & 0x7);
        return (high << 4) | low;
    }

    /// Program an FPB v2 hardware breakpoint at `addr` in comparator `slot`.
    pub fn setBreakpoint(self: *Core, slot: u8, addr: u32) SwdError!void {
        if ((addr & 1) != 0) return error.InvalidArgument;
        try self.mem.write32(self.fpb_base, 0x3); // KEY | ENABLE
        try self.mem.write32(self.fpb_base + 0x08 + @as(u32, slot) * 4, addr | 0x1);
    }

    pub fn clearBreakpoint(self: *Core, slot: u8) SwdError!void {
        try self.mem.write32(self.fpb_base + 0x08 + @as(u32, slot) * 4, 0);
    }

    pub fn watchpointCount(self: *Core) SwdError!u8 {
        const ctrl = try self.mem.read32(self.dwt_base);
        return @truncate((ctrl >> 28) & 0xF);
    }

    /// Program an Armv8-M DWT hardware watchpoint in comparator `slot`.
    pub fn setWatchpoint(self: *Core, slot: u8, addr: u32, kind: WatchpointKind, size: types.AccessSize) SwdError!void {
        const demcr = try self.mem.read32(self.scs_base + 0xDFC);
        try self.mem.write32(self.scs_base + 0xDFC, demcr | demcr_trcena);
        const base = self.dwt_base + 0x20 + @as(u32, slot) * 0x10;
        try self.mem.write32(base, addr);
        const func: u32 = (@as(u32, @backingInt(size)) << 10) | dwt_action_debug_event | @backingInt(kind);
        try self.mem.write32(base + 0x08, func);
    }

    pub fn clearWatchpoint(self: *Core, slot: u8) SwdError!void {
        try self.mem.write32(self.dwt_base + 0x28 + @as(u32, slot) * 0x10, 0);
    }

    pub fn readWatchpointFunction(self: *Core, slot: u8) SwdError!u32 {
        return self.mem.read32(self.dwt_base + 0x28 + @as(u32, slot) * 0x10);
    }

    pub fn readTrustZoneStatus(self: *Core) SwdError!TrustZoneStatus {
        return .{
            .dscsr = try self.mem.read32(self.scs_base + 0xE08),
            .dauthstatus = try self.mem.read32(self.scs_base + 0xFB8),
        };
    }

    /// True when `[addr, addr + len)` lies strictly inside the Arm Cortex-M SRAM
    /// window (`0x2000_0000..0x3FFF_FFFF`), excluding Code/MRAM, peripherals, and SCS.
    pub fn isCacheableSramRange(addr: u32, len: usize) bool {
        if (len == 0) return false;
        const end_excl: u64 = @as(u64, addr) + @as(u64, len);
        return addr >= sram_region_base and end_excl <= sram_region_end;
    }

    /// Clean L1 D-Cache lines covering `[addr, addr + len)` to Point of Coherency
    /// (`SCB.DCCMVAC`) when the range is in SRAM and `SCB.CCR.DC == 1`.
    /// Non-halting: safe while the core is running or halted.
    pub fn cleanDcacheRange(self: *Core, addr: u32, len: usize) SwdError!void {
        try self.dcacheMaintainRange(self.scs_base + 0xF68, addr, len);
    }

    /// Clean and invalidate L1 D-Cache lines covering `[addr, addr + len)`
    /// (`SCB.DCCIMVAC`) when the range is in SRAM and `SCB.CCR.DC == 1`.
    /// Non-halting: safe while the core is running or halted.
    pub fn cleanInvalidateDcacheRange(self: *Core, addr: u32, len: usize) SwdError!void {
        try self.dcacheMaintainRange(self.scs_base + 0xF70, addr, len);
    }

    fn dcacheMaintainRange(self: *Core, maint_reg: u32, addr: u32, len: usize) SwdError!void {
        if (!isCacheableSramRange(addr, len)) return;
        const ccr = try self.mem.read32(self.scs_base + 0xD14);
        if ((ccr & ccr_dc_bit) == 0) return;

        const ctr = try self.mem.read32(self.scs_base + 0xD7C);
        const dminline: u5 = @truncate((ctr >> 16) & 0x0F);
        const line_size: u32 = if (dminline == 0) 32 else (@as(u32, 4) << dminline);

        var cur: u32 = addr & ~(line_size - 1);
        const end_excl: u64 = @as(u64, addr) + @as(u64, len);
        while (@as(u64, cur) < end_excl) : (cur +%= line_size) {
            try self.mem.write32(maint_reg, cur);
        }
    }

    fn isTransientResetError(err: SwdError) bool {
        return switch (err) {
            error.AckWait,
            error.AckFault,
            error.StickyError,
            error.StickyOverrun,
            error.ProtocolError,
            error.Timeout,
            => true,
            else => false,
        };
    }

    fn waitForHalted(self: *Core) SwdError!void {
        for (0..self.poll_limit) |_| {
            if (try self.isHalted()) return;
        }
        return error.Timeout;
    }

    fn waitForHaltedAfterReset(self: *Core) SwdError!void {
        self.mem.invalidateCache();
        self.mem.dp.invalidateSelectCache();
        for (0..self.poll_limit) |_| {
            const dhcsr = self.readDhcsr() catch |err| {
                if (!isTransientResetError(err)) return err;
                self.mem.invalidateCache();
                self.mem.dp.invalidateSelectCache();
                self.mem.dp.clearStickyErrors() catch {};
                continue;
            };
            if ((dhcsr & dhcsr_s_halt) != 0) return;
        }
        return error.Timeout;
    }

    fn waitForRegReady(self: *Core) SwdError!void {
        for (0..self.poll_limit) |_| {
            if (((try self.readDhcsr()) & dhcsr_s_regrdy) != 0) return;
        }
        return error.Timeout;
    }
};

test "Core supports halt, resume, step, resetHalt, and DCRSR/DCRDR core+FPU regs" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    bus.putApWord(0, reg_cpuid, 0x411F_D231);
    var dp = dp_mod.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var core = Core.init(MemAp.init(&dp, .{ .v1 = 0 }));

    try std.testing.expectEqual(@as(u32, 0x411F_D231), try core.readCpuid());
    try core.halt();
    try std.testing.expect(try core.isHalted());

    try core.writeReg(.pc, 0x0200_0100);
    try std.testing.expectEqual(@as(u32, 0x0200_0100), bus.getApWord(0, reg_dcrdr));
    try std.testing.expectEqual(dcrsr_write | 15, bus.getApWord(0, reg_dcrsr));
    try std.testing.expectEqual(@as(u32, 0x0200_0100), try core.readReg(.pc));

    try core.writeReg(CoreReg.fpuS(4), 0x3F80_0000);
    try std.testing.expectEqual(dcrsr_write | 68, bus.getApWord(0, reg_dcrsr));

    try core.step(true);
    try std.testing.expect(try core.isHalted());

    try core.resumeCore();
    try std.testing.expect(!(try core.isHalted()));

    try core.resetHalt();
    try std.testing.expect(try core.isHalted());
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, reg_demcr) & demcr_vc_corereset);
}

test "Core programs FPB v2 breakpoints, DWT watchpoints, and decodes TrustZone status" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    bus.putApWord(0, tm.bus.core_fpb_base, (1 << 28) | (8 << 4)); // FPB v2, 8 comparators
    bus.putApWord(0, tm.bus.core_dwt_base, 4 << 28); // 4 DWT comparators
    bus.putApWord(0, reg_dscsr, 1 << 16); // CDS = Secure
    bus.putApWord(0, reg_dauthstatus, 0x0000_00FF); // all debug enabled

    var dp = dp_mod.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var core = Core.init(MemAp.init(&dp, .{ .v1 = 0 }));

    try std.testing.expectEqual(@as(u8, 8), try core.breakpointCount());
    try core.setBreakpoint(2, 0x0200_1234);
    try std.testing.expectEqual(@as(u32, 0x0200_1235), bus.getApWord(0, tm.bus.core_fpb_base + 0x10));
    try core.clearBreakpoint(2);
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, tm.bus.core_fpb_base + 0x10));

    try std.testing.expectEqual(@as(u8, 4), try core.watchpointCount());
    try core.setWatchpoint(1, 0x2200_0400, .write, .word32);
    try std.testing.expectEqual(@as(u32, 0x2200_0400), bus.getApWord(0, tm.bus.core_dwt_base + 0x30));
    try std.testing.expectEqual(@as(u32, (2 << 10) | dwt_action_debug_event | 0x5), bus.getApWord(0, tm.bus.core_dwt_base + 0x38));
    try core.clearWatchpoint(1);

    const tz = try core.readTrustZoneStatus();
    try std.testing.expect(tz.currentSecure());
    try std.testing.expect(tz.secureInvasiveEnabled());
    try std.testing.expect(tz.nonSecureInvasiveEnabled());
}

test "Core resetHalt recovers from transient SWD WAIT/FAULT during SYSRESETREQ and clears vector catch" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    // Pre-populate DEMCR with TRCENA + stray VC_HARDERR (bit 10) to verify preservation/clearing.
    bus.putApWord(0, reg_demcr, demcr_trcena | (1 << 10));
    var dp = dp_mod.DebugPort.init(bus.wire());
    dp.max_wait_retries = 2;
    _ = try dp.connect(1_000_000, false);
    var core = Core.init(MemAp.init(&dp, .{ .v1 = 0 }));

    // Inject both AckWait->Timeout (5 waits > max_wait_retries=2) and StickyError right after AIRCR write.
    bus.post_reset_waits = 5;
    bus.post_reset_faults = 1;
    try core.resetHalt();
    try std.testing.expect(try core.isHalted());
    try std.testing.expect(bus.wroteAddr(reg_aircr));
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, reg_demcr) & demcr_vc_corereset);

    try core.clearVectorCatch();
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, reg_demcr) & demcr_vc_mask);
    try std.testing.expectEqual(demcr_trcena, bus.getApWord(0, reg_demcr) & demcr_trcena);
}

test "Core D-Cache maintenance cleans/invalidates SRAM lines only when CCR.DC is enabled" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    var dp = dp_mod.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var core = Core.init(MemAp.init(&dp, .{ .v1 = 0 }));

    // CCR.DC == 0 -> zero maintenance writes even for SRAM.
    try core.cleanDcacheRange(0x2200_0490, 4);
    try core.cleanInvalidateDcacheRange(0x2200_0490, 4);
    try std.testing.expectEqual(@as(usize, 0), bus.writes_len);

    // Enable D-Cache (CCR.DC = 1) with CTR.DminLine = 3 (32-byte line).
    bus.putApWord(0, reg_ccr, ccr_dc_bit);
    bus.putApWord(0, reg_ctr, 3 << 16);

    // Non-SRAM addresses (Code MRAM, peripherals, SCS) are never touched.
    try core.cleanDcacheRange(0x0200_0000, 64);
    try core.cleanDcacheRange(0x4001_E3FA, 4);
    try core.cleanDcacheRange(0xE000_ED00, 4);
    try core.cleanInvalidateDcacheRange(0x0200_0000, 64);
    try std.testing.expectEqual(@as(usize, 0), bus.writes_len);

    // Single-line SRAM read clean writes DCCMVAC with 32-byte aligned line base.
    try core.cleanDcacheRange(0x2200_0490, 4);
    try std.testing.expectEqual(@as(usize, 1), bus.writes_len);
    try std.testing.expectEqual(reg_dccmvac, bus.writes[0].addr);
    try std.testing.expectEqual(@as(u32, 0x2200_0480), bus.writes[0].val);

    // Cross-line SRAM clean+invalidate writes DCCIMVAC for both covered lines.
    try core.cleanInvalidateDcacheRange(0x2200_049E, 4);
    try std.testing.expectEqual(@as(usize, 3), bus.writes_len);
    try std.testing.expectEqual(reg_dccimvac, bus.writes[1].addr);
    try std.testing.expectEqual(@as(u32, 0x2200_0480), bus.writes[1].val);
    try std.testing.expectEqual(reg_dccimvac, bus.writes[2].addr);
    try std.testing.expectEqual(@as(u32, 0x2200_04A0), bus.writes[2].val);

    // CTR == 0 falls back safely to 32-byte line size.
    bus.putApWord(0, reg_ctr, 0);
    try core.cleanDcacheRange(0x3200_0014, 4);
    try std.testing.expectEqual(@as(usize, 4), bus.writes_len);
    try std.testing.expectEqual(reg_dccmvac, bus.writes[3].addr);
    try std.testing.expectEqual(@as(u32, 0x3200_0000), bus.writes[3].val);
}

test "Core resetWithMode supports nsrst halt and run using wire setReset" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    var dp = dp_mod.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var core = Core.init(MemAp.init(&dp, .{ .v1 = 0 }));

    try core.resetWithMode(.nsrst, true);
    try std.testing.expectEqual(@as(u32, 1), bus.reset_count);
    try std.testing.expect(!bus.reset_asserted);
    try std.testing.expect(try core.isHalted());
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, reg_demcr) & demcr_vc_corereset);

    try core.resetWithMode(.nsrst, false);
    try std.testing.expectEqual(@as(u32, 2), bus.reset_count);
    try std.testing.expect(!bus.reset_asserted);
}
