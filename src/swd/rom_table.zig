//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Arm CoreSight Class 0x1 and Class 0x9 ROM table walker and AP scanner.
//! Dynamically discovers Cortex-M85 and Cortex-M33 SCS, FPB, DWT, and ITM
//! component bases and MEM-AP indices (e.g. dual-core EK-RA8D2 bring-up).

const std = @import("std");
const tm = @import("ra8_target_model");
const dp_mod = @import("dp.zig");
const mem_ap_mod = @import("mem_ap.zig");
const types = @import("types.zig");
const mock_bus = @import("mock_bus.zig");

pub const DebugPort = dp_mod.DebugPort;
pub const MemAp = mem_ap_mod.MemAp;
pub const SwdError = types.SwdError;

pub const class_rom_v1: u4 = 0x1;
pub const class_coresight: u4 = 0x9;
pub const class_generic_ip: u4 = 0xE;
pub const archid_rom_v9: u16 = 0x0AF7;

const max_rom_entries: u32 = 256;
const max_rom_depth: u8 = 4;

/// Decoded CoreSight component identification registers (`CIDR` / `PIDR` / `DEVARCH`).
pub const ComponentId = struct {
    cidr: u32,
    pidr: u64,
    devarch: u32,

    pub fn cidClass(self: ComponentId) u4 {
        return @truncate((self.cidr >> 12) & 0xF);
    }

    pub fn isValidPreamble(self: ComponentId) bool {
        return (self.cidr & 0xFFFF_0FFF) == 0xB105_000D;
    }

    pub fn partNumber(self: ComponentId) u12 {
        return @truncate(self.pidr & 0xFFF);
    }

    pub fn isClass9RomTable(self: ComponentId) bool {
        return self.cidClass() == class_coresight and
            (self.devarch & (1 << 20)) != 0 and
            @as(u16, @truncate(self.devarch & 0xFFFF)) == archid_rom_v9;
    }
};

/// Discovered Cortex-M debug core attached to a MEM-AP.
pub const DiscoveredCore = struct {
    ap: types.ApAddress,
    rom_base: u32 = 0,
    scs_base: ?u32 = null,
    fpb_base: ?u32 = null,
    dwt_base: ?u32 = null,
    itm_base: ?u32 = null,
    cpuid: u32 = 0,
    components_seen: u16 = 0,
};

/// Output of scanning APs on an SW-DP.
pub const ScanResult = struct {
    cores: [4]DiscoveredCore = undefined,
    core_count: u8 = 0,
    mem_ap_count: u8 = 0,

    pub fn coreSlice(self: *const ScanResult) []const DiscoveredCore {
        return self.cores[0..self.core_count];
    }
};

/// Read `CIDR0..3`, `PIDR0..7`, and optional `DEVARCH` for a CoreSight 4 KiB block.
pub fn readComponentId(mem: *MemAp, base: u32) SwdError!ComponentId {
    const c0 = try mem.read32(base + 0xFF0);
    const c1 = try mem.read32(base + 0xFF4);
    const c2 = try mem.read32(base + 0xFF8);
    const c3 = try mem.read32(base + 0xFFC);
    const cidr: u32 = (c0 & 0xFF) | ((c1 & 0xFF) << 8) | ((c2 & 0xFF) << 16) | ((c3 & 0xFF) << 24);

    const p0 = try mem.read32(base + 0xFE0);
    const p1 = try mem.read32(base + 0xFE4);
    const p2 = try mem.read32(base + 0xFE8);
    const p3 = try mem.read32(base + 0xFEC);
    const p4 = try mem.read32(base + 0xFD0);
    const pidr: u64 = @as(u64, p0 & 0xFF) |
        (@as(u64, p1 & 0xFF) << 8) |
        (@as(u64, p2 & 0xFF) << 16) |
        (@as(u64, p3 & 0xFF) << 24) |
        (@as(u64, p4 & 0xFF) << 32);

    const devarch: u32 = if (((cidr >> 12) & 0xF) == class_coresight)
        try mem.read32(base + 0xFBC)
    else
        0;
    return .{ .cidr = cidr, .pidr = pidr, .devarch = devarch };
}

/// Recursively walk a Class 0x1 or Class 0x9 CoreSight ROM table and populate `out`.
pub fn walkRomTable(mem: *MemAp, table_base: u32, depth: u8, out: *DiscoveredCore) SwdError!void {
    if (depth >= max_rom_depth) return;
    const id = try readComponentId(mem, table_base);
    if (!id.isValidPreamble()) return;

    const is_v1 = id.cidClass() == class_rom_v1;
    const is_v9 = id.isClass9RomTable();
    if (!is_v1 and !is_v9) {
        classifyComponent(table_base, id, out);
        return;
    }

    var idx: u32 = 0;
    while (idx < max_rom_entries) : (idx += 1) {
        const entry = try mem.read32(table_base + idx * 4);
        if (entry == 0) break;
        const present = if (is_v1) (entry & 0x3) == 0x3 else (entry & 0x3) == 0x3;
        if (!present) continue;

        const signed_off: i32 = @bitCast(entry & 0xFFFF_F000);
        const child_base: u32 = @bitCast(@as(i32, @bitCast(table_base)) +% signed_off);
        const child_id = readComponentId(mem, child_base) catch continue;
        if (!child_id.isValidPreamble()) continue;

        if (child_id.cidClass() == class_rom_v1 or child_id.isClass9RomTable()) {
            walkRomTable(mem, child_base, depth + 1, out) catch {};
        } else {
            classifyComponent(child_base, child_id, out);
        }
    }
}

fn classifyComponent(base: u32, id: ComponentId, out: *DiscoveredCore) void {
    out.components_seen +|= 1;
    const part = id.partNumber();
    if (base == tm.bus.core_scs_base or part == 0x00C or part == 0xD21 or part == 0xD23) {
        if (base == tm.bus.core_scs_base or out.scs_base == null) out.scs_base = base;
    }
    if (base == tm.bus.core_fpb_base or part == 0x003) {
        out.fpb_base = base;
    } else if (base == tm.bus.core_dwt_base or part == 0x002) {
        out.dwt_base = base;
    } else if (base == tm.bus.core_itm_base or part == 0x001) {
        out.itm_base = base;
    }
}

/// Scan ADIv5 APv1 slots `0..max_aps`, walk each MEM-AP's CoreSight ROM table,
/// and read `SCB.CPUID` to identify all CPU cores (e.g. CM85 + CM33 on RA8D2).
pub fn scanAps(dp: *DebugPort, max_aps: u8) SwdError!ScanResult {
    var result = ScanResult{};
    const saved_wait = dp.max_wait_retries;
    defer dp.max_wait_retries = saved_wait;
    dp.max_wait_retries = @min(saved_wait, 4);
    for (0..max_aps) |idx_usize| {
        const ap_idx: u8 = @intCast(idx_usize);
        const ap = types.ApAddress{ .v1 = ap_idx };
        var mem = MemAp.init(dp, ap);
        const idr = mem.readIdr() catch continue;
        if (!MemAp.isAhbMemApIdr(idr)) continue;
        result.mem_ap_count += 1;

        const base_reg = mem.readBase() catch continue;
        var core = DiscoveredCore{ .ap = ap };
        if ((base_reg & 0x1) != 0 and base_reg != 0xFFFF_FFFF) {
            core.rom_base = base_reg & 0xFFFF_F000;
            walkRomTable(&mem, core.rom_base, 0, &core) catch {};
        }

        const scs = core.scs_base orelse tm.bus.core_scs_base;
        const cpuid = mem.read32(scs + 0xD00) catch 0;
        if (cpuid != 0 and cpuid != 0xFFFF_FFFF) {
            core.scs_base = scs;
            core.cpuid = cpuid;
            if (result.core_count < result.cores.len) {
                result.cores[result.core_count] = core;
                result.core_count += 1;
            }
        }
    }
    return result;
}

fn writeComponentId(bus: *mock_bus.MockSwdBus, base: u32, cidr: u32, pid_part: u12, devarch: u32) void {
    bus.putWord(base + 0xFF0, cidr & 0xFF);
    bus.putWord(base + 0xFF4, (cidr >> 8) & 0xFF);
    bus.putWord(base + 0xFF8, (cidr >> 16) & 0xFF);
    bus.putWord(base + 0xFFC, (cidr >> 24) & 0xFF);
    bus.putWord(base + 0xFE0, pid_part & 0xFF);
    bus.putWord(base + 0xFE4, (pid_part >> 8) & 0xF);
    if (devarch != 0) bus.putWord(base + 0xFBC, devarch);
}

test "walkRomTable parses Class 0x1 and Class 0x9 ROM tables and discovers SCS/FPB/DWT/ITM" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);

    // Class 0x9 ROM table at 0xE00F_F000 pointing to SCS, FPB, DWT, ITM.
    const rom: u32 = 0xE00F_F000;
    writeComponentId(&bus, rom, 0xB105_900D, 0x4C9, (@as(u32, 1) << 20) | archid_rom_v9);
    bus.putWord(rom + 0x00, (@as(u32, @bitCast(@as(i32, @bitCast(tm.bus.core_scs_base)) -% @as(i32, @bitCast(rom)))) & 0xFFFF_F000) | 0x3);
    bus.putWord(rom + 0x04, (@as(u32, @bitCast(@as(i32, @bitCast(tm.bus.core_fpb_base)) -% @as(i32, @bitCast(rom)))) & 0xFFFF_F000) | 0x3);
    bus.putWord(rom + 0x08, (@as(u32, @bitCast(@as(i32, @bitCast(tm.bus.core_dwt_base)) -% @as(i32, @bitCast(rom)))) & 0xFFFF_F000) | 0x3);
    bus.putWord(rom + 0x0C, (@as(u32, @bitCast(@as(i32, @bitCast(tm.bus.core_itm_base)) -% @as(i32, @bitCast(rom)))) & 0xFFFF_F000) | 0x3);
    bus.putWord(rom + 0x10, 0);

    writeComponentId(&bus, tm.bus.core_scs_base, 0xB105_E00D, 0xD23, 0);
    writeComponentId(&bus, tm.bus.core_fpb_base, 0xB105_E00D, 0x003, 0);
    writeComponentId(&bus, tm.bus.core_dwt_base, 0xB105_E00D, 0x002, 0);
    writeComponentId(&bus, tm.bus.core_itm_base, 0xB105_E00D, 0x001, 0);
    bus.putWord(tm.bus.core_scs_base + 0xD00, 0x411F_D231); // CM85 r1p1

    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);

    const scan = try scanAps(&dp, 4);
    try std.testing.expectEqual(@as(u8, 1), scan.mem_ap_count);
    try std.testing.expectEqual(@as(u8, 1), scan.core_count);
    const c0 = scan.cores[0];
    try std.testing.expectEqual(@as(?u32, tm.bus.core_scs_base), c0.scs_base);
    try std.testing.expectEqual(@as(?u32, tm.bus.core_fpb_base), c0.fpb_base);
    try std.testing.expectEqual(@as(?u32, tm.bus.core_dwt_base), c0.dwt_base);
    try std.testing.expectEqual(@as(?u32, tm.bus.core_itm_base), c0.itm_base);
    try std.testing.expectEqual(@as(u32, 0x411F_D231), c0.cpuid);
}

test "walkRomTable handles Class 0x1 ROM tables with nested sub-tables" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_E003);

    const top_rom: u32 = 0xE00F_E000;
    const sub_rom: u32 = 0xE00F_F000;
    writeComponentId(&bus, top_rom, 0xB105_100D, 0x4C0, 0);
    bus.putWord(top_rom + 0x00, 0x0000_1003); // +0x1000 -> sub_rom
    bus.putWord(top_rom + 0x04, 0);

    writeComponentId(&bus, sub_rom, 0xB105_100D, 0x4C1, 0);
    const scs_off = (@as(u32, @bitCast(@as(i32, @bitCast(tm.bus.core_scs_base)) -% @as(i32, @bitCast(sub_rom)))) & 0xFFFF_F000) | 0x3;
    bus.putWord(sub_rom + 0x00, scs_off);
    bus.putWord(sub_rom + 0x04, 0);
    writeComponentId(&bus, tm.bus.core_scs_base, 0xB105_E00D, 0xD21, 0);

    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var mem = MemAp.init(&dp, .{ .v1 = 0 });
    var core = DiscoveredCore{ .ap = .{ .v1 = 0 } };
    try walkRomTable(&mem, top_rom, 0, &core);
    try std.testing.expectEqual(@as(?u32, tm.bus.core_scs_base), core.scs_base);
    try std.testing.expectEqual(@as(u16, 1), core.components_seen);
}
