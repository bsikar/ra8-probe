//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Bridges CoreSight SWD (`src/swd/`) to the compiled Thumb-2 PIC SRAM loader
//! runner (`src/loaders/runner.zig`) with pre-flash Option-Setting/OTP safety
//! enforcement and dual-core CPU1 hold on RA8D2/RA8P1.

const std = @import("std");
const cli_session = @import("../cli/session.zig");
const loaders = @import("../loaders/root.zig");
const safety = @import("../safety.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");

const flm = loaders.flm_abi;
const runner = loaders.runner;

pub const BridgeError = error{
    SafetyRefused,
    UnsupportedAddress,
    LoaderFailed,
    SwdError,
    Timeout,
};

/// Adapts a CoreSight `swd.Core` to `loaders.runner.TargetCore`.
pub const SwdTargetCore = struct {
    core: *swd.Core,

    pub fn targetCore(self: *SwdTargetCore) runner.TargetCore {
        return .{
            .ctx = self,
            .vtable = &.{
                .writeMem = writeMemImpl,
                .readMem = readMemImpl,
                .writeReg = writeRegImpl,
                .readReg = readRegImpl,
                .halt = haltImpl,
                .resumeCore = resumeCoreImpl,
                .isHalted = isHaltedImpl,
            },
        };
    }

    fn mapReg(reg: runner.CoreReg) swd.cortex_m.CoreReg {
        return switch (reg) {
            .r0 => .r0,
            .r1 => .r1,
            .r2 => .r2,
            .r3 => .r3,
            .r9 => .r9,
            .sp => .sp,
            .lr => .lr,
            .pc => .pc,
            .xpsr => .xpsr,
            .msp => .msp,
            .special => .special,
        };
    }

    fn writeMemImpl(ctx: *anyopaque, addr: u32, data: []const u8) anyerror!void {
        const self: *SwdTargetCore = @ptrCast(@alignCast(ctx));
        return self.core.mem.writeBytes(addr, data);
    }

    fn readMemImpl(ctx: *anyopaque, addr: u32, out: []u8) anyerror!void {
        const self: *SwdTargetCore = @ptrCast(@alignCast(ctx));
        return self.core.mem.readBytes(addr, out);
    }

    fn writeRegImpl(ctx: *anyopaque, reg: runner.CoreReg, value: u32) anyerror!void {
        const self: *SwdTargetCore = @ptrCast(@alignCast(ctx));
        return self.core.writeReg(mapReg(reg), value);
    }

    fn readRegImpl(ctx: *anyopaque, reg: runner.CoreReg) anyerror!u32 {
        const self: *SwdTargetCore = @ptrCast(@alignCast(ctx));
        return self.core.readReg(mapReg(reg));
    }

    fn haltImpl(ctx: *anyopaque) anyerror!void {
        const self: *SwdTargetCore = @ptrCast(@alignCast(ctx));
        return self.core.halt();
    }

    fn resumeCoreImpl(ctx: *anyopaque) anyerror!void {
        const self: *SwdTargetCore = @ptrCast(@alignCast(ctx));
        return self.core.resumeCore();
    }

    fn isHaltedImpl(ctx: *anyopaque) anyerror!bool {
        const self: *SwdTargetCore = @ptrCast(@alignCast(ctx));
        return self.core.isHalted();
    }
};

/// Return the default NV controller clock rate passed to loader `Init`.
pub fn loaderClockHz(device: target.DeviceId) u32 {
    return switch (device) {
        .ra8d2, .ra8p1 => 250_000_000,
        .ra8e1 => 60_000_000,
        .ra4t1 => 50_000_000,
    };
}

/// Return the erase sector size covering `addr` for `device`.
pub fn sectorSizeFor(device: target.DeviceId, addr: u32) u32 {
    const info = target.forDevice(device);
    if (info.isOspiAddress(addr, 1)) return loaders.ra8_ospi_b.sector_size;
    if (info.nv_kind == .mram) return loaders.ra8_mram.sector_size;
    if (info.data_nv) |df| {
        if (addr >= df.base and addr < df.base + df.size) return 64;
    }
    const off = addr -% info.code_nv.base;
    return if (off < 0x0001_0000) 0x2000 else 0x8000;
}

/// Return the write-alignment granularity for `addr` on `device`.
pub fn writeGranularityFor(device: target.DeviceId, addr: u32) u32 {
    const info = target.forDevice(device);
    if (info.isOspiAddress(addr, 1)) return loaders.ra8_ospi_b.write_granularity;
    if (info.data_nv) |df| {
        if (addr >= df.base and addr < df.base + df.size) {
            return info.data_nv_write_granularity orelse 4;
        }
    }
    return info.nv_write_granularity;
}

/// Program one contiguous non-volatile segment using the embedded compiled
/// Thumb-2 SRAM loader for `device`. Enforces `safety.checkWrite` first and
/// holds CPU1 on dual-core parts during Code-MRAM programming.
pub fn programSegment(
    dual: *swd.DualCoreSession,
    device: target.DeviceId,
    addr: u32,
    data: []const u8,
    policy: safety.Policy,
) BridgeError!void {
    if (data.len == 0) return;
    const decision = safety.checkWrite(device, addr, data, policy) catch return error.SafetyRefused;
    if (decision != .allow) return error.SafetyRefused;

    const info = target.forDevice(device);
    const is_ospi = info.isOspiAddress(addr, @intCast(data.len));
    const phys_addr = if (is_ospi) addr else info.canonicalSecureAddr(addr);
    const img = loaders.forDeviceAndAddr(device, phys_addr);
    if (!img.profile.allows(phys_addr, @intCast(data.len))) return error.UnsupportedAddress;

    _ = dual.prepareForMramFlash() catch return error.SwdError;
    var core_wrap = SwdTargetCore{ .core = &dual.cpu0 };
    const sess = runner.Session.create(core_wrap.targetCore(), img.profile, img.bin) catch return error.LoaderFailed;
    sess.upload() catch |e| return mapRunnerErr(e);

    if (info.nv_kind == .faci_flash or is_ospi) {
        _ = try eraseCoveredSectors(&sess, device, phys_addr, @intCast(data.len));
    }

    const init_base = if (is_ospi) phys_addr else info.code_nv.base;
    sess.init(init_base, loaderClockHz(device), .program) catch |e| return mapRunnerErr(e);
    defer sess.uninit(.program) catch {};

    try programAlignedChunks(&sess, &dual.cpu0, device, phys_addr, data);
}

/// Erase a Code MRAM (`0xFF` fill), Code Flash, or Data Flash region via the
/// embedded compiled Thumb-2 SRAM loader for `device`.
pub fn eraseRegion(
    dual: *swd.DualCoreSession,
    device: target.DeviceId,
    kind: cli_session.EraseKind,
    addr_opt: ?u32,
    len_opt: ?u32,
    policy: safety.Policy,
) BridgeError!cli_session.EraseReport {
    const info = target.forDevice(device);
    const is_ospi = if (addr_opt) |a| info.isOspiAddress(a, len_opt orelse 1) else false;
    const region = if (kind == .data_flash)
        (info.data_nv orelse return error.UnsupportedAddress)
    else
        info.code_nv;
    const start = if (is_ospi) addr_opt.? else info.canonicalSecureAddr(addr_opt orelse region.base);
    const len = len_opt orelse region.size;
    if (len == 0) return error.UnsupportedAddress;

    try checkEraseSafety(device, start, len, policy);

    const img = loaders.forDeviceAndAddr(device, start);
    if (!img.profile.allows(start, len)) return error.UnsupportedAddress;

    _ = dual.prepareForMramFlash() catch return error.SwdError;
    var core_wrap = SwdTargetCore{ .core = &dual.cpu0 };
    const sess = runner.Session.create(core_wrap.targetCore(), img.profile, img.bin) catch return error.LoaderFailed;
    sess.upload() catch |e| return mapRunnerErr(e);

    const erased = try eraseCoveredSectors(&sess, device, start, len);
    const label = if (is_ospi) "ospi_sector_erase" else if (info.nv_kind == .mram) "mram_ff_fill" else switch (kind) {
        .code_chip => "flash_chip_erase",
        .code_range => "flash_sector_erase",
        .data_flash => "data_flash_erase",
    };
    return .{ .kind = label, .addr = start, .bytes = erased };
}

fn eraseCoveredSectors(
    sess: *const runner.Session,
    device: target.DeviceId,
    start: u32,
    len: u32,
) BridgeError!u32 {
    const info = target.forDevice(device);
    const init_base = if (info.isOspiAddress(start, 1)) start else info.code_nv.base;
    sess.init(init_base, loaderClockHz(device), .erase) catch |e| return mapRunnerErr(e);
    defer sess.uninit(.erase) catch {};

    const end_excl: u64 = @as(u64, start) + len;
    var cur = alignDown(start, sectorSizeFor(device, start));
    var total: u32 = 0;
    while (@as(u64, cur) < end_excl) {
        const sec = sectorSizeFor(device, cur);
        sess.eraseSector(cur) catch |e| return mapRunnerErr(e);
        cur +%= sec;
        total +%= sec;
    }
    return total;
}

fn programAlignedChunks(
    sess: *const runner.Session,
    core: *swd.Core,
    device: target.DeviceId,
    start_addr: u32,
    data: []const u8,
) BridgeError!void {
    const info = target.forDevice(device);
    const gran = writeGranularityFor(device, start_addr);
    const aligned_start = alignDown(start_addr, gran);
    const end_excl = start_addr +% @as(u32, @intCast(data.len));
    const aligned_end = alignUp(end_excl, gran);
    const max_chunk = @min(@as(u32, 4096), alignDown(sess.layout.buf_size, gran));
    if (max_chunk == 0) return error.LoaderFailed;

    var chunk_buf: [4096]u8 = undefined;
    var cur = aligned_start;
    while (cur < aligned_end) {
        const chunk_len = @min(max_chunk, aligned_end - cur);
        const dst = chunk_buf[0..chunk_len];
        @memset(dst, 0xFF);
        if (info.nv_kind == .mram and (cur < start_addr or cur + chunk_len > end_excl)) {
            core.mem.readBytes(cur, dst) catch return error.SwdError;
        }
        const ov_start = @max(cur, start_addr);
        const ov_end = @min(cur + chunk_len, end_excl);
        if (ov_end > ov_start) {
            const dst_off = ov_start - cur;
            const src_off = ov_start - start_addr;
            const copy_len = ov_end - ov_start;
            @memcpy(dst[dst_off .. dst_off + copy_len], data[src_off .. src_off + copy_len]);
        }
        sess.programPage(cur, dst) catch |e| return mapRunnerErr(e);
        cur +%= chunk_len;
    }
}

fn checkEraseSafety(device: target.DeviceId, addr: u32, len: u32, policy: safety.Policy) BridgeError!void {
    const probe_byte = [_]u8{0x00};
    for (safety.windowsFor(device)) |win| {
        const ov = win.overlap(addr, len) orelse continue;
        const decision = safety.checkWrite(device, @intCast(ov.start), &probe_byte, policy) catch return error.SafetyRefused;
        if (decision != .allow) return error.SafetyRefused;
    }
}

fn mapRunnerErr(err: anyerror) BridgeError {
    return switch (err) {
        error.AddressProtected => error.SafetyRefused,
        error.LoaderTimeout, error.Timeout => error.Timeout,
        else => error.LoaderFailed,
    };
}

fn alignDown(val: u32, alignment: u32) u32 {
    return val & ~(alignment - 1);
}

fn alignUp(val: u32, alignment: u32) u32 {
    return (val + (alignment - 1)) & ~(alignment - 1);
}

test "loader_bridge refuses protected option/OTP writes before SWD and validates sector geometry" {
    var bus = swd.mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    var dp = swd.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var dual = swd.DualCoreSession.initSingle(swd.Core.init(swd.MemAp.init(&dp, .{ .v1 = 0 })));

    try std.testing.expectError(
        error.SafetyRefused,
        programSegment(&dual, .ra8d2, 0x02E0_76A0, &.{ 0x00, 0x01, 0x02, 0x03 }, .{}),
    );
    try std.testing.expectError(
        error.SafetyRefused,
        programSegment(&dual, .ra8d2, 0x02E0_76A0, &.{ 0xFF, 0xFF, 0xFF, 0xFF }, .{}),
    );
    try std.testing.expectError(
        error.SafetyRefused,
        eraseRegion(&dual, .ra8e1, .code_range, 0x0300_A100, 0x100, .{}),
    );
    try std.testing.expectEqual(@as(usize, 0), bus.writes_len);

    try std.testing.expectEqual(@as(u32, 0x1000), sectorSizeFor(.ra8d2, 0x0200_0000));
    try std.testing.expectEqual(@as(u32, 0x2000), sectorSizeFor(.ra8e1, 0x0200_0000));
    try std.testing.expectEqual(@as(u32, 0x8000), sectorSizeFor(.ra8e1, 0x0201_0000));
    try std.testing.expectEqual(@as(u32, 64), sectorSizeFor(.ra8e1, 0x2700_0000));
    try std.testing.expectEqual(@as(u32, 32), writeGranularityFor(.ra8d2, 0x0200_0000));
    try std.testing.expectEqual(@as(u32, 128), writeGranularityFor(.ra4t1, 0x0000_0000));
    try std.testing.expectEqual(@as(u32, 4), writeGranularityFor(.ra4t1, 0x0800_0000));
}
