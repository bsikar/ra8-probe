//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Target MCU catalog backed by `ra8_target_model` for RA8D2, RA8P1, RA8E1, and
//! RA4T1: non-volatile memory maps, SRAM work areas, CoreSight CPUID/DPIDR
//! identities, factory PNR addresses, SYSC.PRCR, and IDAU bit[28] NS offsets.

const std = @import("std");
const tm = @import("ra8_target_model");
const swd_types = @import("swd/types.zig");

pub const DeviceId = tm.device.DeviceId;
pub const Region = tm.board.Region;

/// Non-volatile storage programming protocol family.
pub const NvKind = enum {
    /// RA8D2 / RA8P1 Code MRAM direct program gate (`R_MRMS = 0x4013_C000`).
    mram,
    /// RA8E1 / RA4T1 Code and Data Flash FACI sequencer (`0x407E_0000`).
    faci_flash,
};

/// Result of matching a target solely by Arm Cortex-M `SCB.CPUID`.
pub const CpuidMatch = union(enum) {
    exact: TargetInfo,
    ambiguous: []const DeviceId,
    unknown,
};

/// Complete target descriptor derived from `ra8_target_model` plus debug/probe
/// identity constants (CPUID, SW-DP DPIDR, factory PNR address, ROM target ID).
pub const TargetInfo = struct {
    id: DeviceId,
    name: []const u8,
    board_name: []const u8,
    part_number: []const u8,
    part_prefix: []const u8,
    jlink_name: []const u8,
    nv_kind: NvKind,
    code_nv: Region,
    data_nv: ?Region,
    ospi_cs0: ?Region = null,
    ospi_cs1: ?Region = null,
    sram_work_area: Region,
    sram_total_bytes: u32,
    expected_dpidr: u32,
    cpu0_cpuid: u32,
    cpu1_cpuid: ?u32,
    core_count: u8,
    pnr_addr: u32,
    pnr_len: u8,
    sysc_prcr: u32,
    sysc_lpscr: ?u32,
    idau_ns_alias_offset: ?u32,
    nv_write_granularity: u32,
    data_nv_write_granularity: ?u32,
    rom_target_id: u16,

    /// True if this MCU implements the RA8 bit[28] (`+0x1000_0000`) IDAU alias.
    pub fn hasIdauNsAlias(self: TargetInfo) bool {
        return self.idau_ns_alias_offset != null;
    }

    /// Translate a Secure address below `0x6000_0000` into its NS alias, if any.
    pub fn toNonSecureAlias(self: TargetInfo, addr: u32) ?u32 {
        const off = self.idau_ns_alias_offset orelse return null;
        if (addr >= tm.bus.idau_low_space_limit or (addr & off) != 0) return null;
        return addr | off;
    }

    /// Strip the IDAU bit[28] NS alias bit when applicable to yield physical addr.
    pub fn canonicalSecureAddr(self: TargetInfo, addr: u32) u32 {
        const off = self.idau_ns_alias_offset orelse return addr;
        if (addr >= tm.bus.idau_low_space_limit) return addr;
        return addr & ~off;
    }

    /// True if `[addr, addr + len)` lies inside writable Code or Data NV memory
    /// (accepting Secure addresses and valid IDAU NS aliases on RA8).
    pub fn isWritableNv(self: TargetInfo, addr: u32, len: u32) bool {
        if (len == 0) return false;
        const end_addr: u64 = @as(u64, addr) + len;
        if (end_addr > tm.board.address_space_end) return false;
        const phys = self.canonicalSecureAddr(addr);
        if (self.hasIdauNsAlias() and addr < tm.bus.idau_low_space_limit) {
            const last: u32 = @intCast(end_addr - 1);
            if ((addr >> 28) != (last >> 28)) return false;
        }
        const span = Region{ .base = phys, .size = len };
        if (withinRegion(span, self.code_nv)) return true;
        if (self.data_nv) |df| {
            if (withinRegion(span, df)) return true;
        }
        return false;
    }

    /// True if `[addr, addr + len)` lies within an OSPI-B external XIP window.
    pub fn isOspiAddress(self: TargetInfo, addr: u32, len: u32) bool {
        if (len == 0) return false;
        const end_addr: u64 = @as(u64, addr) + len;
        if (end_addr > tm.board.address_space_end) return false;
        const span = Region{ .base = addr, .size = len };
        if (self.ospi_cs0) |r| {
            if (withinRegion(span, r)) return true;
        }
        if (self.ospi_cs1) |r| {
            if (withinRegion(span, r)) return true;
        }
        return false;
    }

    /// True if `[addr, addr + len)` lies within this target's user SRAM space.
    pub fn isSramAddress(self: TargetInfo, addr: u32, len: u32) bool {
        if (len == 0) return false;
        const end_addr: u64 = @as(u64, addr) + len;
        if (end_addr > tm.board.address_space_end) return false;
        const phys = self.canonicalSecureAddr(addr);
        const sram_full = Region{ .base = self.sram_work_area.base, .size = self.sram_total_bytes };
        return withinRegion(.{ .base = phys, .size = len }, sram_full);
    }

    /// True if `cpuid` matches CPU0 (or CPU1 on dual-core parts).
    pub fn matchesCpuid(self: TargetInfo, cpuid: u32) bool {
        if (cpuid == self.cpu0_cpuid) return true;
        if (self.cpu1_cpuid) |c1| return cpuid == c1;
        return false;
    }
};

fn withinRegion(inner: Region, outer: Region) bool {
    return @as(u64, inner.base) >= outer.base and inner.end() <= outer.end();
}

const ra8_lpscr_addr: u32 = 0x4001_EA90;
const cpuid_cm85_r1p1: u32 = 0x411F_D231;
const cpuid_cm85_r0p2: u32 = 0x410F_D232;
const cpuid_cm33_r0p4: u32 = 0x410F_D214;

pub const ra8d2 = TargetInfo{
    .id = .ra8d2,
    .name = DeviceId.ra8d2.name(),
    .board_name = "ek-ra8d2",
    .part_number = "R7KA8D2KFLCAC",
    .part_prefix = "R7KA8D2",
    .jlink_name = "R7KA8D2KF_CPU0",
    .nv_kind = .mram,
    .code_nv = tm.board.ek_ra8d2.mram,
    .data_nv = null,
    .ospi_cs0 = .{ .base = tm.device.mem.ospi_cs0_base, .size = tm.device.capacity.ospi_cs_window_bytes },
    .ospi_cs1 = .{ .base = tm.device.mem.ospi_cs1_base, .size = tm.device.capacity.ospi_cs_window_bytes },
    .sram_work_area = tm.board.ek_ra8d2.sram,
    .sram_total_bytes = @intCast(tm.device.sram_banks.totalBytes(DeviceId.ra8d2.sramBanks())),
    .expected_dpidr = swd_types.expected_swdp_dpidr,
    .cpu0_cpuid = cpuid_cm85_r1p1,
    .cpu1_cpuid = cpuid_cm33_r0p4,
    .core_count = DeviceId.ra8d2.coreCount(),
    .pnr_addr = 0x02C1_EC38,
    .pnr_len = 16,
    .sysc_prcr = tm.sysc.prcrFor(.ra8d2),
    .sysc_lpscr = ra8_lpscr_addr,
    .idau_ns_alias_offset = tm.bus.forDevice(.ra8d2).idau_ns_alias_offset,
    .nv_write_granularity = 32,
    .data_nv_write_granularity = null,
    .rom_target_id = 0x0500,
};

pub const ra8p1 = TargetInfo{
    .id = .ra8p1,
    .name = DeviceId.ra8p1.name(),
    .board_name = "ek-ra8p1",
    .part_number = "R7KA8P1KFLCAC",
    .part_prefix = "R7KA8P1",
    .jlink_name = "R7KA8P1KF_CPU0",
    .nv_kind = .mram,
    .code_nv = tm.board.ra8p1.mram,
    .data_nv = null,
    .ospi_cs0 = .{ .base = tm.device.mem.ospi_cs0_base, .size = tm.device.capacity.ospi_cs_window_bytes },
    .ospi_cs1 = .{ .base = tm.device.mem.ospi_cs1_base, .size = tm.device.capacity.ospi_cs_window_bytes },
    .sram_work_area = tm.board.ra8p1.sram,
    .sram_total_bytes = @intCast(tm.device.sram_banks.totalBytes(DeviceId.ra8p1.sramBanks())),
    .expected_dpidr = swd_types.expected_swdp_dpidr,
    .cpu0_cpuid = cpuid_cm85_r1p1,
    .cpu1_cpuid = cpuid_cm33_r0p4,
    .core_count = DeviceId.ra8p1.coreCount(),
    .pnr_addr = 0x02C1_EC38,
    .pnr_len = 16,
    .sysc_prcr = tm.sysc.prcrFor(.ra8p1),
    .sysc_lpscr = ra8_lpscr_addr,
    .idau_ns_alias_offset = tm.bus.forDevice(.ra8p1).idau_ns_alias_offset,
    .nv_write_granularity = 32,
    .data_nv_write_granularity = null,
    .rom_target_id = 0x0500,
};

pub const ra8e1 = TargetInfo{
    .id = .ra8e1,
    .name = DeviceId.ra8e1.name(),
    .board_name = "fpb-ra8e1",
    .part_number = "R7FA8E1AFDCFB",
    .part_prefix = "R7FA8E1",
    .jlink_name = "R7FA8E1AF",
    .nv_kind = .faci_flash,
    .code_nv = tm.board.fpb_ra8e1.code_flash,
    .data_nv = tm.board.fpb_ra8e1.data_flash,
    .sram_work_area = tm.board.fpb_ra8e1.sram,
    .sram_total_bytes = @intCast(tm.device.sram_banks.totalBytes(DeviceId.ra8e1.sramBanks())),
    .expected_dpidr = swd_types.expected_swdp_dpidr,
    .cpu0_cpuid = cpuid_cm85_r0p2,
    .cpu1_cpuid = null,
    .core_count = DeviceId.ra8e1.coreCount(),
    .pnr_addr = tm.board.fpb_ra8e1.factory.?.base,
    .pnr_len = 16,
    .sysc_prcr = tm.sysc.prcrFor(.ra8e1),
    .sysc_lpscr = ra8_lpscr_addr,
    .idau_ns_alias_offset = tm.bus.forDevice(.ra8e1).idau_ns_alias_offset,
    .nv_write_granularity = 128,
    .data_nv_write_granularity = 4,
    .rom_target_id = 0x03B0,
};

pub const ra4t1 = TargetInfo{
    .id = .ra4t1,
    .name = DeviceId.ra4t1.name(),
    .board_name = "fpb-ra4t1",
    .part_number = "R7FA4T1BB3CFM",
    .part_prefix = "R7FA4T1",
    .jlink_name = "R7FA4T1BB",
    .nv_kind = .faci_flash,
    .code_nv = tm.board.fpb_ra4t1.code_flash,
    .data_nv = tm.board.fpb_ra4t1.data_flash,
    .sram_work_area = tm.board.fpb_ra4t1.sram,
    .sram_total_bytes = @intCast(tm.device.sram_banks.totalBytes(DeviceId.ra4t1.sramBanks())),
    .expected_dpidr = swd_types.expected_swdp_dpidr,
    .cpu0_cpuid = cpuid_cm33_r0p4,
    .cpu1_cpuid = null,
    .core_count = DeviceId.ra4t1.coreCount(),
    .pnr_addr = tm.board.fpb_ra4t1.factory.?.base,
    .pnr_len = 16,
    .sysc_prcr = tm.sysc.prcrFor(.ra4t1),
    .sysc_lpscr = null,
    .idau_ns_alias_offset = tm.bus.forDevice(.ra4t1).idau_ns_alias_offset,
    .nv_write_granularity = 128,
    .data_nv_write_granularity = 4,
    .rom_target_id = 0x04D0,
};

pub const all = [_]TargetInfo{ ra8d2, ra8p1, ra8e1, ra4t1 };
const dual_m85_ids = [_]DeviceId{ .ra8d2, .ra8p1 };

/// Return canonical target metadata for `id`.
pub fn forDevice(id: DeviceId) TargetInfo {
    return switch (id) {
        .ra8d2 => ra8d2,
        .ra8p1 => ra8p1,
        .ra8e1 => ra8e1,
        .ra4t1 => ra4t1,
    };
}

/// Lookup target by canonical device name, board name, full part number, or
/// J-Link device name (ASCII case-insensitive).
pub fn byName(query: []const u8) ?TargetInfo {
    const trimmed = std.mem.trim(u8, query, " \t\r\n");
    if (trimmed.len == 0) return null;
    for (all) |info| {
        if (std.ascii.eqlIgnoreCase(trimmed, info.name) or
            std.ascii.eqlIgnoreCase(trimmed, info.board_name) or
            std.ascii.eqlIgnoreCase(trimmed, info.part_number) or
            std.ascii.eqlIgnoreCase(trimmed, info.jlink_name))
        {
            return info;
        }
    }
    return byPartNumber(trimmed);
}

/// Lookup target from factory PNR0..3 bytes (ASCII prefix match after trimming
/// trailing spaces, NULs, and `0xFF` erased flash filler).
pub fn byPartNumber(raw_pnr: []const u8) ?TargetInfo {
    var end: usize = raw_pnr.len;
    while (end > 0 and (raw_pnr[end - 1] == 0 or raw_pnr[end - 1] == 0xFF or raw_pnr[end - 1] == ' ')) {
        end -= 1;
    }
    const clean = raw_pnr[0..end];
    if (clean.len < 7) return null;
    for (all) |info| {
        if (std.ascii.startsWithIgnoreCase(clean, info.part_prefix)) {
            return info;
        }
    }
    return null;
}

/// Match a target by CPU0 `SCB.CPUID`. Returns `.ambiguous` for `0x411FD231`
/// because RA8D2 and RA8P1 share Cortex-M85 r1p1 and require PNR disambiguation.
pub fn byCpuid(cpuid: u32) CpuidMatch {
    return switch (cpuid) {
        cpuid_cm85_r1p1 => .{ .ambiguous = &dual_m85_ids },
        cpuid_cm85_r0p2 => .{ .exact = ra8e1 },
        cpuid_cm33_r0p4 => .{ .exact = ra4t1 },
        else => .unknown,
    };
}

/// Authoritative identity verification combining `SCB.CPUID` and optional
/// factory `PNR0..3` bytes. Fails closed (`null`) if PNR and CPUID disagree.
pub fn identify(cpuid: u32, pnr_bytes: ?[]const u8) ?TargetInfo {
    if (pnr_bytes) |pnr| {
        const from_pnr = byPartNumber(pnr) orelse return null;
        if (!from_pnr.matchesCpuid(cpuid)) return null;
        return from_pnr;
    }
    return switch (byCpuid(cpuid)) {
        .exact => |info| info,
        .ambiguous, .unknown => null,
    };
}

test "target catalog derives exact silicon geometry from ra8_target_model" {
    try std.testing.expectEqual(@as(u32, 0x0200_0000), ra8d2.code_nv.base);
    try std.testing.expectEqual(@as(u32, 0x0010_0000), ra8d2.code_nv.size);
    try std.testing.expectEqual(@as(u32, 0x2200_0000), ra8d2.sram_work_area.base);
    try std.testing.expectEqual(@as(u32, 1664 * 1024), ra8d2.sram_total_bytes);
    try std.testing.expectEqual(@as(u32, 0x4001_E3FA), ra8d2.sysc_prcr);
    try std.testing.expectEqual(@as(?u32, 0x1000_0000), ra8d2.idau_ns_alias_offset);
    try std.testing.expectEqual(@as(u32, 0x02C1_EC38), ra8d2.pnr_addr);

    // RA8E1: SRAM1 at 0x2206_0000 (NO SRAM0 at 0x2200_0000!).
    try std.testing.expectEqual(@as(u32, 0x2206_0000), ra8e1.sram_work_area.base);
    try std.testing.expectEqual(@as(u32, 512 * 1024), ra8e1.sram_total_bytes);
    try std.testing.expect(!ra8e1.isSramAddress(0x2200_0000, 4));
    try std.testing.expect(ra8e1.isSramAddress(0x2206_0000, 4));
    try std.testing.expectEqual(@as(u32, 0x0300_80F0), ra8e1.pnr_addr);

    // RA4T1: Code Flash @ 0x0000_0000, Data Flash @ 0x0800_0000, SRAM0 @ 0x2000_0000, no IDAU NS.
    try std.testing.expectEqual(@as(u32, 0x0000_0000), ra4t1.code_nv.base);
    try std.testing.expectEqual(@as(u32, 0x0800_0000), ra4t1.data_nv.?.base);
    try std.testing.expectEqual(@as(u32, 0x2000_0000), ra4t1.sram_work_area.base);
    try std.testing.expectEqual(@as(u32, 0x4001_E3FE), ra4t1.sysc_prcr);
    try std.testing.expectEqual(@as(?u32, null), ra4t1.idau_ns_alias_offset);
    try std.testing.expectEqual(@as(u32, 0x0100_80F0), ra4t1.pnr_addr);
}

test "target lookups resolve by name, board, part, CPUID, and PNR safely" {
    try std.testing.expectEqual(DeviceId.ra8d2, byName("RA8D2").?.id);
    try std.testing.expectEqual(DeviceId.ra8d2, byName("ek-ra8d2").?.id);
    try std.testing.expectEqual(DeviceId.ra8d2, byName("R7KA8D2KFLCAC").?.id);
    try std.testing.expectEqual(DeviceId.ra8p1, byName("ra8p1").?.id);
    try std.testing.expectEqual(DeviceId.ra8p1, byName("ek-ra8p1").?.id);
    try std.testing.expectEqual(DeviceId.ra8p1, byName("EK-RA8P1").?.id);
    try std.testing.expectEqual(DeviceId.ra8p1, byName("R7KA8P1KFLCAC").?.id);
    try std.testing.expectEqual(DeviceId.ra8e1, byName("fpb-ra8e1").?.id);
    try std.testing.expectEqual(DeviceId.ra4t1, byName("fpb-ra4t1").?.id);
    try std.testing.expectEqual(DeviceId.ra4t1, byName("R7FA4T1BB").?.id);
    try std.testing.expect(byName("unknown") == null);

    try std.testing.expectEqual(DeviceId.ra8e1, byPartNumber("R7FA8E1AFDCFB   ").?.id);
    try std.testing.expectEqual(DeviceId.ra4t1, byPartNumber("R7FA4T1BB3CFM\x00\xFF\xFF").?.id);

    try std.testing.expectEqual(DeviceId.ra8e1, byCpuid(0x410F_D232).exact.id);
    try std.testing.expectEqual(DeviceId.ra4t1, byCpuid(0x410F_D214).exact.id);
    try std.testing.expectEqual(@as(usize, 2), byCpuid(0x411F_D231).ambiguous.len);
    try std.testing.expect(byCpuid(0xDEAD_BEEF) == .unknown);

    // Combined identify disambiguates RA8D2 vs RA8P1 and fails closed on mismatch.
    try std.testing.expectEqual(DeviceId.ra8d2, identify(0x411F_D231, "R7KA8D2KFLCAC   ").?.id);
    try std.testing.expectEqual(DeviceId.ra8p1, identify(0x411F_D231, "R7KA8P1KFLCAC   ").?.id);
    try std.testing.expect(identify(0x411F_D231, null) == null);
    try std.testing.expect(identify(0x410F_D214, "R7FA8E1AFDCFB   ") == null);
}

test "IDAU NS alias helpers and writable NV checks respect per-device boundaries" {
    try std.testing.expectEqual(@as(?u32, 0x1208_0000), ra8d2.toNonSecureAlias(0x0208_0000));
    try std.testing.expectEqual(@as(?u32, null), ra4t1.toNonSecureAlias(0x0000_0000));
    try std.testing.expect(ra8d2.isWritableNv(0x0200_0000, 0x1000));
    try std.testing.expect(ra8d2.isWritableNv(0x1208_0000, 0x1000));
    try std.testing.expect(!ra8d2.isWritableNv(0x02C9_F000, 0x100));
    try std.testing.expect(ra8e1.isWritableNv(0x2700_0000, 0x100));
    try std.testing.expect(!ra4t1.isWritableNv(0x1000_0000, 0x100));
}
