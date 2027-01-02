//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Armv8-M / Armv8.1-M (Cortex-M85 and Cortex-M33) CoreSight fault-dump
//! capture and status register bitfield decoder (`R0..R12,SP,LR,PC,xPSR`,
//! `MSP/PSP/SPECIAL`, `CFSR,HFSR,DFSR,MMFAR,BFAR,AFSR,SHCSR,CPACR,CCR,DHCSR`).

const std = @import("std");
const cortex_m = @import("cortex_m.zig");
const dp_mod = @import("dp.zig");
const mem_ap_mod = @import("mem_ap.zig");
const mock_bus = @import("mock_bus.zig");
const types = @import("types.zig");

pub const SwdError = types.SwdError;

/// SCB / DCB byte offsets relative to `Core.scs_base` (`0xE000_E000`).
pub const Offset = struct {
    pub const cpuid: u32 = 0xD00;
    pub const ccr: u32 = 0xD14;
    pub const shcsr: u32 = 0xD24;
    pub const cfsr: u32 = 0xD28;
    pub const hfsr: u32 = 0xD2C;
    pub const dfsr: u32 = 0xD30;
    pub const mmfar: u32 = 0xD34;
    pub const bfar: u32 = 0xD38;
    pub const afsr: u32 = 0xD3C;
    pub const cpacr: u32 = 0xD88;
    pub const dhcsr: u32 = 0xDF0;
    pub const demcr: u32 = 0xDFC;
};

/// Which core(s) to inspect in `fault-dump`.
pub const CoreSelect = enum {
    cpu0,
    cpu1,
    all,

    pub fn parse(raw: []const u8) ?CoreSelect {
        if (std.mem.eql(u8, raw, "0") or std.ascii.eqlIgnoreCase(raw, "cpu0")) return .cpu0;
        if (std.mem.eql(u8, raw, "1") or std.ascii.eqlIgnoreCase(raw, "cpu1")) return .cpu1;
        if (std.ascii.eqlIgnoreCase(raw, "all")) return .all;
        return null;
    }

    pub fn label(self: CoreSelect) []const u8 {
        return switch (self) {
            .cpu0 => "0",
            .cpu1 => "1",
            .all => "all",
        };
    }
};

/// Decoded fault summary derived from `CFSR`, `HFSR`, `DFSR`, `DHCSR`, and `xPSR`.
pub const DecodedFaults = struct {
    mmfsr: u8,
    bfsr: u8,
    ufsr: u16,
    mmfar_valid: bool,
    bfar_valid: bool,
    hardfault_vecttbl: bool,
    hardfault_forced: bool,
    hardfault_debugevt: bool,
    lockup: bool,
    active_exception: u9,
    has_fault: bool,
};

/// Complete register and fault-status snapshot for one Cortex-M core.
pub const CoreFaultSnapshot = struct {
    core_index: u8 = 0,
    cpuid: u32 = 0,
    was_halted: bool = false,
    r: [13]u32 = @splat(0),
    sp: u32 = 0,
    lr: u32 = 0,
    pc: u32 = 0,
    xpsr: u32 = 0,
    msp: u32 = 0,
    psp: u32 = 0,
    special: u32 = 0,
    dhcsr: u32 = 0,
    demcr: u32 = 0,
    cfsr: u32 = 0,
    hfsr: u32 = 0,
    dfsr: u32 = 0,
    mmfar: u32 = 0,
    bfar: u32 = 0,
    afsr: u32 = 0,
    shcsr: u32 = 0,
    cpacr: u32 = 0,
    ccr: u32 = 0,

    pub fn decode(self: CoreFaultSnapshot) DecodedFaults {
        const mmfsr: u8 = @truncate(self.cfsr & 0xFF);
        const bfsr: u8 = @truncate((self.cfsr >> 8) & 0xFF);
        const ufsr: u16 = @truncate((self.cfsr >> 16) & 0xFFFF);
        const lockup = (self.dhcsr & cortex_m.dhcsr_s_lockup) != 0;
        const vecttbl = (self.hfsr & (1 << 1)) != 0;
        const forced = (self.hfsr & (1 << 30)) != 0;
        const debugevt = (self.hfsr & (1 << 31)) != 0;
        return .{
            .mmfsr = mmfsr,
            .bfsr = bfsr,
            .ufsr = ufsr,
            .mmfar_valid = (mmfsr & (1 << 7)) != 0,
            .bfar_valid = (bfsr & (1 << 7)) != 0,
            .hardfault_vecttbl = vecttbl,
            .hardfault_forced = forced,
            .hardfault_debugevt = debugevt,
            .lockup = lockup,
            .active_exception = @truncate(self.xpsr & 0x1FF),
            .has_fault = self.cfsr != 0 or vecttbl or forced or lockup,
        };
    }

    /// Format active fault/debug status bits as a deterministic comma-separated list.
    pub fn formatFlags(self: CoreFaultSnapshot, buf: []u8) []const u8 {
        var pos: usize = 0;
        const Flag = struct { mask: u32, name: []const u8 };
        const cfsr_flags = [_]Flag{
            .{ .mask = 1 << 0, .name = "IACCVIOL" },
            .{ .mask = 1 << 1, .name = "DACCVIOL" },
            .{ .mask = 1 << 3, .name = "MUNSTKERR" },
            .{ .mask = 1 << 4, .name = "MSTKERR" },
            .{ .mask = 1 << 5, .name = "MLSPERR" },
            .{ .mask = 1 << 7, .name = "MMARVALID" },
            .{ .mask = 1 << 8, .name = "IBUSERR" },
            .{ .mask = 1 << 9, .name = "PRECISERR" },
            .{ .mask = 1 << 10, .name = "IMPRECISERR" },
            .{ .mask = 1 << 11, .name = "UNSTKERR" },
            .{ .mask = 1 << 12, .name = "STKERR" },
            .{ .mask = 1 << 13, .name = "LSPERR" },
            .{ .mask = 1 << 15, .name = "BFARVALID" },
            .{ .mask = 1 << 16, .name = "UNDEFINSTR" },
            .{ .mask = 1 << 17, .name = "INVSTATE" },
            .{ .mask = 1 << 18, .name = "INVPC" },
            .{ .mask = 1 << 19, .name = "NOCP" },
            .{ .mask = 1 << 20, .name = "STKOF" },
            .{ .mask = 1 << 24, .name = "UNALIGNED" },
            .{ .mask = 1 << 25, .name = "DIVBYZERO" },
        };
        for (cfsr_flags) |f| {
            if ((self.cfsr & f.mask) != 0) appendFlag(buf, &pos, f.name);
        }
        if ((self.hfsr & (1 << 1)) != 0) appendFlag(buf, &pos, "HFSR.VECTTBL");
        if ((self.hfsr & (1 << 30)) != 0) appendFlag(buf, &pos, "HFSR.FORCED");
        if ((self.hfsr & (1 << 31)) != 0) appendFlag(buf, &pos, "HFSR.DEBUGEVT");
        if ((self.dfsr & (1 << 0)) != 0) appendFlag(buf, &pos, "DFSR.HALTED");
        if ((self.dfsr & (1 << 1)) != 0) appendFlag(buf, &pos, "DFSR.BKPT");
        if ((self.dfsr & (1 << 2)) != 0) appendFlag(buf, &pos, "DFSR.DWTTRAP");
        if ((self.dfsr & (1 << 3)) != 0) appendFlag(buf, &pos, "DFSR.VCATCH");
        if ((self.dfsr & (1 << 4)) != 0) appendFlag(buf, &pos, "DFSR.EXTERNAL");
        if ((self.dhcsr & cortex_m.dhcsr_s_lockup) != 0) appendFlag(buf, &pos, "LOCKUP");
        if (pos == 0) return "NONE";
        return buf[0..pos];
    }
};

fn appendFlag(buf: []u8, pos: *usize, name: []const u8) void {
    const need = (if (pos.* > 0) @as(usize, 1) else 0) + name.len;
    if (pos.* + need > buf.len) return;
    if (pos.* > 0) {
        buf[pos.*] = ',';
        pos.* += 1;
    }
    @memcpy(buf[pos.* .. pos.* + name.len], name);
    pos.* += name.len;
}

/// Halt `core` if running, capture all core and CoreSight fault-status
/// registers, and optionally resume if the core was running before capture.
pub fn captureCore(
    core: *cortex_m.Core,
    core_index: u8,
    resume_if_running: bool,
) SwdError!CoreFaultSnapshot {
    const dhcsr_before = try core.readDhcsr();
    const was_halted = (dhcsr_before & cortex_m.dhcsr_s_halt) != 0;
    if (!was_halted) try core.halt();
    errdefer if (resume_if_running and !was_halted) core.resumeCore() catch {};

    var snap = CoreFaultSnapshot{
        .core_index = core_index,
        .was_halted = was_halted,
        .cpuid = try core.readCpuid(),
    };

    const gpr = [_]cortex_m.CoreReg{
        .r0, .r1, .r2, .r3, .r4, .r5, .r6, .r7, .r8, .r9, .r10, .r11, .r12,
    };
    for (gpr, 0..) |reg, idx| {
        snap.r[idx] = try core.readReg(reg);
    }
    snap.sp = try core.readReg(.sp);
    snap.lr = try core.readReg(.lr);
    snap.pc = try core.readReg(.pc);
    snap.xpsr = try core.readReg(.xpsr);
    snap.msp = try core.readReg(.msp);
    snap.psp = try core.readReg(.psp);
    snap.special = try core.readReg(.special);

    const scs = core.scs_base;
    snap.ccr = try core.mem.read32(scs + Offset.ccr);
    snap.shcsr = try core.mem.read32(scs + Offset.shcsr);
    snap.cfsr = try core.mem.read32(scs + Offset.cfsr);
    snap.hfsr = try core.mem.read32(scs + Offset.hfsr);
    snap.dfsr = try core.mem.read32(scs + Offset.dfsr);
    snap.mmfar = try core.mem.read32(scs + Offset.mmfar);
    snap.bfar = try core.mem.read32(scs + Offset.bfar);
    snap.afsr = try core.mem.read32(scs + Offset.afsr);
    snap.cpacr = try core.mem.read32(scs + Offset.cpacr);
    snap.dhcsr = try core.readDhcsr();
    snap.demcr = try core.mem.read32(scs + Offset.demcr);

    if (resume_if_running and !was_halted) {
        try core.resumeCore();
    }
    return snap;
}

test "captureCore reads all core and SCB fault registers and decodes fault flags" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    bus.putApWord(0, cortex_m.reg_cpuid, 0x411F_D231);
    bus.putApWord(0, 0xE000_ED14, 0x0003_0201); // CCR (IC|DC)
    bus.putApWord(0, 0xE000_ED24, 0x0007_0000); // SHCSR
    bus.putApWord(0, 0xE000_ED28, (1 << 9) | (1 << 15) | (1 << 20)); // PRECISERR|BFARVALID|STKOF
    bus.putApWord(0, 0xE000_ED2C, 1 << 30); // HFSR.FORCED
    bus.putApWord(0, 0xE000_ED30, 1 << 0); // DFSR.HALTED
    bus.putApWord(0, 0xE000_ED34, 0x2200_1000); // MMFAR
    bus.putApWord(0, 0xE000_ED38, 0x4001_0004); // BFAR
    bus.putApWord(0, 0xE000_ED3C, 0x0000_0000); // AFSR
    bus.putApWord(0, 0xE000_ED88, 0x00F0_0000); // CPACR

    var dp = dp_mod.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var core = cortex_m.Core.init(mem_ap_mod.MemAp.init(&dp, .{ .v1 = 0 }));

    try core.halt();
    try core.writeReg(.pc, 0x0200_1234);
    try core.writeReg(.lr, 0x0200_1101);
    try core.writeReg(.sp, 0x2201_FF00);
    try core.writeReg(.xpsr, 0x6100_0003); // HardFault IPSR=3

    const snap = try captureCore(&core, 0, false);
    try std.testing.expectEqual(@as(u8, 0), snap.core_index);
    try std.testing.expectEqual(@as(u32, 0x411F_D231), snap.cpuid);
    try std.testing.expectEqual(@as(u32, 0x0200_1234), snap.pc);
    try std.testing.expectEqual(@as(u32, 0x0200_1101), snap.lr);
    try std.testing.expectEqual(@as(u32, 0x2201_FF00), snap.sp);
    try std.testing.expectEqual(@as(u32, 0x4001_0004), snap.bfar);
    try std.testing.expectEqual(@as(u32, 0x00F0_0000), snap.cpacr);
    try std.testing.expectEqual(@as(u32, 0x0003_0201), snap.ccr);

    const dec = snap.decode();
    try std.testing.expect(dec.has_fault);
    try std.testing.expect(dec.bfar_valid);
    try std.testing.expect(!dec.mmfar_valid);
    try std.testing.expect(dec.hardfault_forced);
    try std.testing.expectEqual(@as(u9, 3), dec.active_exception);

    var fbuf: [256]u8 = undefined;
    const flags = snap.formatFlags(&fbuf);
    try std.testing.expect(std.mem.indexOf(u8, flags, "PRECISERR") != null);
    try std.testing.expect(std.mem.indexOf(u8, flags, "BFARVALID") != null);
    try std.testing.expect(std.mem.indexOf(u8, flags, "STKOF") != null);
    try std.testing.expect(std.mem.indexOf(u8, flags, "HFSR.FORCED") != null);
    try std.testing.expect(std.mem.indexOf(u8, flags, "DFSR.HALTED") != null);
}
