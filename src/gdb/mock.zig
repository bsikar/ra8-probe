//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Deterministic in-memory dual-core `MockDebugTarget` for hardware-free GDB
//! RSP unit tests (per-core register banks, shared SRAM/NV + per-core private
//! PPB windows, per-core breakpoints/watchpoints, async halt countdowns,
//! flash callbacks, stepping, reset, and RTT status).

const std = @import("std");
const target_mod = @import("../target.zig");
const types = @import("types.zig");

pub const BreakpointEntry = struct {
    active: bool = false,
    kind: types.BreakpointKind = .hardware,
    addr: u32 = 0,
    len: u32 = 0,
};

/// Deterministic dual-core mock implementing `types.DebugTarget`.
pub const MockDebugTarget = struct {
    device: types.DeviceId,
    core_count: u8,
    halted: [2]bool = .{ true, true },
    halt_after_polls: [2]u32 = .{ 0, 0 },
    pending_stop: [2]?types.StopReason = .{ null, null },
    regs: [2][types.reg.total_count]u64 = .{
        @splat(0),
        @splat(0),
    },
    sram_base: u32,
    sram: [4096]u8 = @splat(0),
    nv_base: u32,
    nv: [4096]u8 = @splat(0xFF),
    /// Per-core private PPB/TCM scratch window at `0xE000_E000..0xE000_E0FF`.
    core_ppb: [2][256]u8 = .{ @splat(0), @splat(0) },
    last_mem_core: u8 = 0,
    breakpoints: [2][16]BreakpointEntry = .{ @splat(.{}), @splat(.{}) },
    flash_erase_count: u32 = 0,
    flash_write_count: u32 = 0,
    reset_run_count: u32 = 0,
    reset_halt_count: u32 = 0,
    step_count: u32 = 0,
    detached: bool = false,
    killed: bool = false,
    rtt_message: []const u8 = "RTT: control block @ 0x22000000 (up=1, down=1)",

    pub fn init(device: types.DeviceId) MockDebugTarget {
        const info = target_mod.forDevice(device);
        var mt = MockDebugTarget{
            .device = device,
            .core_count = info.core_count,
            .sram_base = info.sram_work_area.base,
            .nv_base = info.code_nv.base,
        };
        mt.regs[0][types.reg.pc] = info.code_nv.base + 0x100;
        mt.regs[0][types.reg.sp] = info.sram_work_area.base + 0x1000;
        mt.regs[0][types.reg.xpsr] = 0x0100_0000;
        if (info.core_count > 1) {
            mt.regs[1][types.reg.pc] = info.code_nv.base + 0x000C_0100;
            mt.regs[1][types.reg.sp] = info.sram_work_area.base + 0x0019_0800;
            mt.regs[1][types.reg.xpsr] = 0x0100_0000;
        }
        return mt;
    }

    pub fn target(self: *MockDebugTarget) types.DebugTarget {
        return .{ .ptr = self, .vtable = &.{
            .deviceId = deviceIdImpl,
            .halt = haltImpl,
            .resumeCore = resumeImpl,
            .step = stepImpl,
            .reset = resetImpl,
            .isHalted = isHaltedImpl,
            .pollStop = pollStopImpl,
            .readReg = readRegImpl,
            .writeReg = writeRegImpl,
            .readMem = readMemImpl,
            .writeMem = writeMemImpl,
            .setBreakpoint = setBpImpl,
            .removeBreakpoint = removeBpImpl,
            .flashErase = flashEraseImpl,
            .flashWrite = flashWriteImpl,
            .rttStatus = rttStatusImpl,
            .detach = detachImpl,
            .kill = killImpl,
        } };
    }

    pub fn activeBreakpointCount(self: *const MockDebugTarget) usize {
        return self.activeBreakpointCountForCore(0) + self.activeBreakpointCountForCore(1);
    }

    pub fn activeBreakpointCountForCore(self: *const MockDebugTarget, core: u8) usize {
        if (core >= 2) return 0;
        var n: usize = 0;
        for (self.breakpoints[core]) |bp| {
            if (bp.active) n += 1;
        }
        return n;
    }

    /// Schedule an asynchronous stop on `core` after `polls` calls to `pollStop`.
    pub fn scheduleAsyncStop(self: *MockDebugTarget, core: u8, polls: u32, reason: types.StopReason) void {
        if (core >= 2) return;
        self.halt_after_polls[core] = polls;
        self.pending_stop[core] = reason;
    }

    fn deviceIdImpl(ptr: *anyopaque) types.DeviceId {
        return @as(*MockDebugTarget, @ptrCast(@alignCast(ptr))).device;
    }
    fn haltImpl(ptr: *anyopaque, core: u8) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        self.halted[core] = true;
    }
    fn resumeImpl(ptr: *anyopaque, core: u8) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        self.halted[core] = false;
    }
    fn stepImpl(ptr: *anyopaque, core: u8) types.TargetError!types.StopReason {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        self.regs[core][types.reg.pc] += 2;
        self.halted[core] = true;
        self.step_count += 1;
        return .{ .sig = types.signal.trap, .thread_id = core + 1 };
    }
    fn resetImpl(ptr: *anyopaque, halt_after: bool) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (halt_after) self.reset_halt_count += 1 else self.reset_run_count += 1;
        self.halted[0] = halt_after;
        if (self.core_count > 1) self.halted[1] = halt_after;
        self.regs[0][types.reg.pc] = self.nv_base;
    }
    fn isHaltedImpl(ptr: *anyopaque, core: u8) bool {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return false;
        return self.halted[core];
    }
    fn pollStopImpl(ptr: *anyopaque, core: u8) ?types.StopReason {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return null;
        if (!self.halted[core]) {
            if (self.pending_stop[core] != null) {
                if (self.halt_after_polls[core] > 0) {
                    self.halt_after_polls[core] -= 1;
                    return null;
                }
                self.halted[core] = true;
            } else {
                return null;
            }
        }
        if (self.pending_stop[core]) |reason| {
            self.pending_stop[core] = null;
            return reason;
        }
        return .{ .sig = types.signal.trap, .thread_id = core + 1 };
    }
    fn readRegImpl(ptr: *anyopaque, core: u8, reg_id: u16) types.TargetError!u64 {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        if (reg_id >= types.reg.total_count) return error.InvalidRegister;
        return self.regs[core][reg_id];
    }
    fn writeRegImpl(ptr: *anyopaque, core: u8, reg_id: u16, value: u64) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        if (reg_id >= types.reg.total_count) return error.InvalidRegister;
        self.regs[core][reg_id] = value;
    }
    fn resolveWindow(self: *MockDebugTarget, core: u8, addr: u32, len: usize) ?[]u8 {
        const ppb_base: u32 = 0xE000_E000;
        if (core < self.core_count and addr >= ppb_base and addr - ppb_base + len <= self.core_ppb[core].len) {
            const off = addr - ppb_base;
            return self.core_ppb[core][off .. off + len];
        }
        if (addr >= self.sram_base and addr - self.sram_base + len <= self.sram.len) {
            const off = addr - self.sram_base;
            return self.sram[off .. off + len];
        }
        if (addr >= self.nv_base and addr - self.nv_base + len <= self.nv.len) {
            const off = addr - self.nv_base;
            return self.nv[off .. off + len];
        }
        return null;
    }
    fn readMemImpl(ptr: *anyopaque, core: u8, addr: u32, buf: []u8) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        self.last_mem_core = core;
        const slice = self.resolveWindow(core, addr, buf.len) orelse return error.MemoryFault;
        @memcpy(buf, slice);
    }
    fn writeMemImpl(ptr: *anyopaque, core: u8, addr: u32, data: []const u8) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        self.last_mem_core = core;
        const slice = self.resolveWindow(core, addr, data.len) orelse return error.MemoryFault;
        @memcpy(slice, data);
    }
    fn setBpImpl(ptr: *anyopaque, core: u8, kind: types.BreakpointKind, addr: u32, len: u32) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        for (&self.breakpoints[core]) |*bp| {
            if (bp.active and bp.kind == kind and bp.addr == addr) return;
        }
        for (&self.breakpoints[core]) |*bp| {
            if (!bp.active) {
                bp.* = .{ .active = true, .kind = kind, .addr = addr, .len = len };
                return;
            }
        }
        return error.BreakpointLimit;
    }
    fn removeBpImpl(ptr: *anyopaque, core: u8, kind: types.BreakpointKind, addr: u32, _: u32) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        if (core >= self.core_count) return error.InvalidCore;
        for (&self.breakpoints[core]) |*bp| {
            if (bp.active and bp.kind == kind and bp.addr == addr) {
                bp.active = false;
                return;
            }
        }
        return error.NotFound;
    }
    fn flashEraseImpl(ptr: *anyopaque, addr: u32, len: u32) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        const slice = self.resolveWindow(0, addr, len) orelse return error.FlashError;
        @memset(slice, 0xFF);
        self.flash_erase_count += 1;
    }
    fn flashWriteImpl(ptr: *anyopaque, addr: u32, data: []const u8) types.TargetError!void {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        const slice = self.resolveWindow(0, addr, data.len) orelse return error.FlashError;
        @memcpy(slice, data);
        self.flash_write_count += 1;
    }
    fn rttStatusImpl(ptr: *anyopaque, out: []u8) usize {
        const self: *MockDebugTarget = @ptrCast(@alignCast(ptr));
        const n = @min(out.len, self.rtt_message.len);
        @memcpy(out[0..n], self.rtt_message[0..n]);
        return n;
    }
    fn detachImpl(ptr: *anyopaque) void {
        @as(*MockDebugTarget, @ptrCast(@alignCast(ptr))).detached = true;
    }
    fn killImpl(ptr: *anyopaque) void {
        @as(*MockDebugTarget, @ptrCast(@alignCast(ptr))).killed = true;
    }
};

test "MockDebugTarget models dual-core registers, private PPB, per-core breakpoints, and stepping" {
    var mt = MockDebugTarget.init(.ra8d2);
    const dt = mt.target();
    try std.testing.expectEqual(@as(u64, 0x0200_0100), try dt.readReg(0, types.reg.pc));
    try std.testing.expectEqual(@as(u64, 0x020C_0100), try dt.readReg(1, types.reg.pc));
    const stop = try dt.step(1);
    try std.testing.expectEqual(@as(u8, 2), stop.thread_id);
    try std.testing.expectEqual(@as(u64, 0x020C_0102), try dt.readReg(1, types.reg.pc));

    try dt.setBreakpoint(0, .hardware, 0x0200_0100, 2);
    try dt.setBreakpoint(1, .hardware, 0x020C_0100, 2);
    try std.testing.expectEqual(@as(usize, 1), mt.activeBreakpointCountForCore(0));
    try std.testing.expectEqual(@as(usize, 1), mt.activeBreakpointCountForCore(1));
    try dt.removeBreakpoint(0, .hardware, 0x0200_0100, 2);
    try std.testing.expectEqual(@as(usize, 0), mt.activeBreakpointCountForCore(0));
    try std.testing.expectEqual(@as(usize, 1), mt.activeBreakpointCountForCore(1));

    try dt.writeMem(0, 0xE000_E010, &.{ 1, 2, 3, 4 });
    try dt.writeMem(1, 0xE000_E010, &.{ 5, 6, 7, 8 });
    var b0: [4]u8 = undefined;
    var b1: [4]u8 = undefined;
    try dt.readMem(0, 0xE000_E010, &b0);
    try dt.readMem(1, 0xE000_E010, &b1);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &b0);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, &b1);
}
