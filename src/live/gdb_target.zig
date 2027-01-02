//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `LiveDebugTarget`: implements `gdb.types.DebugTarget` over a live CoreSight
//! `swd.DualCoreSession` (CPU0 Cortex-M85 + optional CPU1 Cortex-M33), embedded
//! Thumb-2 SRAM loaders (`loader_bridge`), and `src/safety.zig` fences.

const std = @import("std");
const gdb = @import("../gdb/root.zig");
const loader_bridge = @import("loader_bridge.zig");
const safety = @import("../safety.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");

const TargetError = gdb.types.TargetError;
const BreakpointKind = gdb.types.BreakpointKind;
const StopReason = gdb.types.StopReason;
const reg = gdb.types.reg;

const max_fpb_slots: usize = 8;
const max_dwt_slots: usize = 4;

const WatchSlot = struct {
    addr: u32,
    kind: BreakpointKind,
};

/// Live CoreSight SWD + SRAM loader target adapter for the GDB RSP server.
pub const LiveDebugTarget = struct {
    device: target.DeviceId,
    dual: *swd.DualCoreSession,
    policy: safety.Policy = .{},
    fpb_slots: [max_fpb_slots]?u32 = @splat(null),
    dwt_slots: [max_dwt_slots]?WatchSlot = @splat(null),
    max_bp: u8 = max_fpb_slots,
    max_wp: u8 = max_dwt_slots,
    rtt_addr: ?u32 = null,

    pub fn init(device: target.DeviceId, dual: *swd.DualCoreSession, policy: safety.Policy) LiveDebugTarget {
        var self = LiveDebugTarget{
            .device = device,
            .dual = dual,
            .policy = policy,
        };
        if (dual.cpu0.breakpointCount()) |n| {
            if (n > 0 and n <= max_fpb_slots) self.max_bp = n;
        } else |_| {}
        if (dual.cpu0.watchpointCount()) |n| {
            if (n > 0 and n <= max_dwt_slots) self.max_wp = n;
        } else |_| {}
        return self;
    }

    pub fn debugTarget(self: *LiveDebugTarget) gdb.types.DebugTarget {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = gdb.types.DebugTarget.VTable{
        .deviceId = deviceIdImpl,
        .halt = haltImpl,
        .resumeCore = resumeCoreImpl,
        .step = stepImpl,
        .reset = resetImpl,
        .isHalted = isHaltedImpl,
        .readReg = readRegImpl,
        .writeReg = writeRegImpl,
        .readMem = readMemImpl,
        .writeMem = writeMemImpl,
        .setBreakpoint = setBreakpointImpl,
        .removeBreakpoint = removeBreakpointImpl,
        .flashErase = flashEraseImpl,
        .flashWrite = flashWriteImpl,
        .rttStatus = rttStatusImpl,
        .detach = detachImpl,
        .kill = killImpl,
    };

    fn coreFor(self: *LiveDebugTarget, core_idx: u8) TargetError!*swd.Core {
        return switch (core_idx) {
            0 => &self.dual.cpu0,
            1 => if (self.dual.cpu1) |*c1| c1 else error.InvalidCore,
            else => error.InvalidCore,
        };
    }

    fn deviceIdImpl(ptr: *anyopaque) target.DeviceId {
        return @as(*LiveDebugTarget, @ptrCast(@alignCast(ptr))).device;
    }

    fn haltImpl(ptr: *anyopaque, core_idx: u8) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        c.halt() catch return error.TargetIo;
    }

    fn resumeCoreImpl(ptr: *anyopaque, core_idx: u8) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        c.resumeCore() catch return error.TargetIo;
    }

    fn stepImpl(ptr: *anyopaque, core_idx: u8) TargetError!StopReason {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        c.step(true) catch return error.TargetIo;
        return .{ .sig = gdb.types.signal.trap, .thread_id = core_idx + 1 };
    }

    fn resetImpl(ptr: *anyopaque, halt_after: bool) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        if (halt_after) {
            self.dual.cpu0.resetHalt() catch return error.TargetIo;
        } else {
            self.dual.cpu0.resetRun() catch return error.TargetIo;
        }
    }

    fn isHaltedImpl(ptr: *anyopaque, core_idx: u8) bool {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = self.coreFor(core_idx) catch return false;
        return c.isHalted() catch false;
    }

    fn readRegImpl(ptr: *anyopaque, core_idx: u8, reg_id: u16) TargetError!u64 {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        if (reg_id <= reg.xpsr) {
            return c.readReg(@fromBackingInt(@as(u7, @intCast(reg_id)))) catch return error.TargetIo;
        }
        return switch (reg_id) {
            reg.msp => c.readReg(.msp) catch return error.TargetIo,
            reg.psp => c.readReg(.psp) catch return error.TargetIo,
            reg.primask => (c.readReg(.special) catch return error.TargetIo) & 0xFF,
            reg.basepri => ((c.readReg(.special) catch return error.TargetIo) >> 8) & 0xFF,
            reg.faultmask => ((c.readReg(.special) catch return error.TargetIo) >> 16) & 0xFF,
            reg.control => ((c.readReg(.special) catch return error.TargetIo) >> 24) & 0xFF,
            reg.fpscr => c.readReg(.fpscr) catch return error.TargetIo,
            reg.d0...reg.d15 => blk: {
                const pair: u5 = @intCast((reg_id - reg.d0) * 2);
                const lo = c.readReg(swd.cortex_m.CoreReg.fpuS(pair)) catch return error.TargetIo;
                const hi = c.readReg(swd.cortex_m.CoreReg.fpuS(pair + 1)) catch return error.TargetIo;
                break :blk (@as(u64, hi) << 32) | lo;
            },
            else => error.InvalidRegister,
        };
    }

    fn writeRegImpl(ptr: *anyopaque, core_idx: u8, reg_id: u16, value: u64) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        if (reg_id <= reg.xpsr) {
            c.writeReg(@fromBackingInt(@as(u7, @intCast(reg_id))), @truncate(value)) catch return error.TargetIo;
            return;
        }
        switch (reg_id) {
            reg.msp => c.writeReg(.msp, @truncate(value)) catch return error.TargetIo,
            reg.psp => c.writeReg(.psp, @truncate(value)) catch return error.TargetIo,
            reg.primask, reg.basepri, reg.faultmask, reg.control => {
                const shift: u5 = @intCast((reg_id - reg.primask) * 8);
                const cur = c.readReg(.special) catch return error.TargetIo;
                const next = (cur & ~(@as(u32, 0xFF) << shift)) | ((@as(u32, @truncate(value)) & 0xFF) << shift);
                c.writeReg(.special, next) catch return error.TargetIo;
            },
            reg.fpscr => c.writeReg(.fpscr, @truncate(value)) catch return error.TargetIo,
            reg.d0...reg.d15 => {
                const pair: u5 = @intCast((reg_id - reg.d0) * 2);
                c.writeReg(swd.cortex_m.CoreReg.fpuS(pair), @truncate(value)) catch return error.TargetIo;
                c.writeReg(swd.cortex_m.CoreReg.fpuS(pair + 1), @truncate(value >> 32)) catch return error.TargetIo;
            },
            else => return error.InvalidRegister,
        }
    }

    fn readMemImpl(ptr: *anyopaque, addr: u32, buf: []u8) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        self.dual.cpu0.cleanDcacheRange(addr, buf.len) catch return error.MemoryFault;
        self.dual.cpu0.mem.readBytes(addr, buf) catch return error.MemoryFault;
    }

    fn writeMemImpl(ptr: *anyopaque, addr: u32, data: []const u8) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const decision = safety.checkWrite(self.device, addr, data, self.policy) catch return error.InvalidAddress;
        if (decision != .allow) return error.InvalidAddress;
        self.dual.cpu0.cleanDcacheRange(addr, data.len) catch return error.MemoryFault;
        self.dual.cpu0.mem.writeBytes(addr, data) catch return error.MemoryFault;
        self.dual.cpu0.cleanInvalidateDcacheRange(addr, data.len) catch return error.MemoryFault;
    }

    fn setBreakpointImpl(ptr: *anyopaque, kind: BreakpointKind, addr: u32, len: u32) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        switch (kind) {
            .software, .hardware => {
                const clean = addr & ~@as(u32, 1);
                for (self.fpb_slots[0..self.max_bp]) |slot| {
                    if (slot != null and slot.? == clean) return;
                }
                for (self.fpb_slots[0..self.max_bp], 0..) |*slot, i| {
                    if (slot.* == null) {
                        self.dual.cpu0.setBreakpoint(@intCast(i), clean) catch return error.TargetIo;
                        slot.* = clean;
                        return;
                    }
                }
                return error.BreakpointLimit;
            },
            .write_watchpoint, .read_watchpoint, .access_watchpoint => {
                const wp_kind = mapWatchKind(kind);
                const size = mapWatchSize(len);
                for (self.dwt_slots[0..self.max_wp], 0..) |*slot, i| {
                    if (slot.* == null) {
                        self.dual.cpu0.setWatchpoint(@intCast(i), addr, wp_kind, size) catch return error.TargetIo;
                        slot.* = .{ .addr = addr, .kind = kind };
                        return;
                    }
                }
                return error.BreakpointLimit;
            },
        }
    }

    fn removeBreakpointImpl(ptr: *anyopaque, kind: BreakpointKind, addr: u32, _: u32) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        switch (kind) {
            .software, .hardware => {
                const clean = addr & ~@as(u32, 1);
                for (self.fpb_slots[0..self.max_bp], 0..) |*slot, i| {
                    if (slot.* != null and slot.*.? == clean) {
                        self.dual.cpu0.clearBreakpoint(@intCast(i)) catch return error.TargetIo;
                        slot.* = null;
                        return;
                    }
                }
                return error.NotFound;
            },
            .write_watchpoint, .read_watchpoint, .access_watchpoint => {
                for (self.dwt_slots[0..self.max_wp], 0..) |*slot, i| {
                    if (slot.*) |s| {
                        if (s.addr == addr and s.kind == kind) {
                            self.dual.cpu0.clearWatchpoint(@intCast(i)) catch return error.TargetIo;
                            slot.* = null;
                            return;
                        }
                    }
                }
                return error.NotFound;
            },
        }
    }

    fn flashEraseImpl(ptr: *anyopaque, addr: u32, len: u32) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        _ = loader_bridge.eraseRegion(self.dual, self.device, .code_range, addr, len, self.policy) catch |e| {
            return if (e == error.SafetyRefused) error.InvalidAddress else error.FlashError;
        };
    }

    fn flashWriteImpl(ptr: *anyopaque, addr: u32, data: []const u8) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        loader_bridge.programSegment(self.dual, self.device, addr, data, self.policy) catch |e| {
            return if (e == error.SafetyRefused) error.InvalidAddress else error.FlashError;
        };
    }

    fn rttStatusImpl(ptr: *anyopaque, out: []u8) usize {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const text = if (self.rtt_addr) |a|
            std.fmt.bufPrint(out, "RTT: active @ 0x{X:0>8}", .{a}) catch return 0
        else
            std.fmt.bufPrint(out, "RTT: ready ({s})", .{@tagName(self.device)}) catch return 0;
        return text.len;
    }

    fn detachImpl(ptr: *anyopaque) void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        self.clearAllComparators();
        self.dual.resumeAll() catch {};
    }

    fn killImpl(ptr: *anyopaque) void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        self.clearAllComparators();
        self.dual.cpu0.resetRun() catch {};
    }

    fn clearAllComparators(self: *LiveDebugTarget) void {
        for (self.fpb_slots[0..self.max_bp], 0..) |*slot, i| {
            if (slot.* != null) {
                self.dual.cpu0.clearBreakpoint(@intCast(i)) catch {};
                slot.* = null;
            }
        }
        for (self.dwt_slots[0..self.max_wp], 0..) |*slot, i| {
            if (slot.* != null) {
                self.dual.cpu0.clearWatchpoint(@intCast(i)) catch {};
                slot.* = null;
            }
        }
    }
};

fn mapWatchKind(kind: BreakpointKind) swd.cortex_m.WatchpointKind {
    return switch (kind) {
        .write_watchpoint => .write,
        .read_watchpoint => .read,
        else => .read_write,
    };
}

fn mapWatchSize(len: u32) swd.types.AccessSize {
    return switch (len) {
        1 => .byte8,
        2 => .half16,
        else => .word32,
    };
}

test "LiveDebugTarget bridges dual-core GDB RSP to CoreSight SWD FPB/DWT and safety fence" {
    var bus = swd.mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    bus.setAp(1, 0x8477_0001, 0);
    bus.putApWord(0, swd.cortex_m.reg_cpuid, 0x411F_D231); // CM85
    bus.putApWord(1, swd.cortex_m.reg_cpuid, 0x410F_D214); // CM33
    bus.putApWord(0, 0xE000_2000, (1 << 28) | (4 << 4)); // FPB: 4 comparators
    bus.putApWord(0, 0xE000_1000, 2 << 28); // DWT: 2 comparators

    var dp = swd.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var dual = swd.DualCoreSession.initDual(
        swd.Core.init(swd.MemAp.init(&dp, .{ .v1 = 0 })),
        swd.Core.init(swd.MemAp.init(&dp, .{ .v1 = 1 })),
    );
    try dual.haltAll();

    var live_tgt = LiveDebugTarget.init(.ra8d2, &dual, .{});
    var io_mock = gdb.server.MockByteStream{};
    try io_mock.feedPacket("QStartNoAckMode");
    try io_mock.feedPacket("qfThreadInfo");
    try io_mock.feedPacket("Hg2");
    try io_mock.feedPacket("Pf=00010c02");
    try io_mock.feedPacket("pf");
    try io_mock.feedPacket("M22000010,4:78563412");
    try io_mock.feedPacket("m22000010,4");
    try io_mock.feedPacket("Z1,2000100,2");
    try io_mock.feedPacket("Z2,22000010,4");
    try io_mock.feedPacket("M2e076a0,4:01020304"); // GP-OTP non-FF refused
    try io_mock.feedPacket("M2e076a0,4:ffffffff"); // GP-OTP all-FF (Decision.strip) also refused
    try io_mock.feedPacket("D");

    try gdb.server.serveConnection(std.testing.allocator, io_mock.stream(), live_tgt.debugTarget(), .{});
    const wire = io_mock.sent();
    try std.testing.expect(std.mem.indexOf(u8, wire, "$m1,2#") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "$00010c02#") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "$78563412#") != null);
    const first_err = std.mem.indexOf(u8, wire, "$E0E#").?;
    try std.testing.expect(std.mem.indexOfPos(u8, wire, first_err + 5, "$E0E#") != null);
    try std.testing.expect(!bus.wroteAddr(0x02E0_76A0));
    try std.testing.expectEqual(@as(u32, 0x1234_5678), bus.getWord(0x2200_0010));
}
