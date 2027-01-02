//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `LiveDebugTarget`: implements `gdb.types.DebugTarget` over a live CoreSight
//! `swd.DualCoreSession` (CPU0 Cortex-M85 + optional CPU1 Cortex-M33), per-core
//! FPB/DWT comparators, DFSR stop decoding, TrustZone banked SP/LIM & CM85 MVE
//! `vpr`, embedded Thumb-2 SRAM loaders (`loader_bridge`), and safety fences.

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

const CoreDebugSlots = struct {
    fpb: [max_fpb_slots]?u32 = @splat(null),
    dwt: [max_dwt_slots]?WatchSlot = @splat(null),
    max_bp: u8 = max_fpb_slots,
    max_wp: u8 = max_dwt_slots,
};

/// Live CoreSight SWD + SRAM loader target adapter for the GDB RSP server.
pub const LiveDebugTarget = struct {
    device: target.DeviceId,
    dual: *swd.DualCoreSession,
    policy: safety.Policy = .{},
    slots: [2]CoreDebugSlots = .{ .{}, .{} },
    rtt_addr: ?u32 = null,

    pub fn init(device: target.DeviceId, dual: *swd.DualCoreSession, policy: safety.Policy) LiveDebugTarget {
        var self = LiveDebugTarget{
            .device = device,
            .dual = dual,
            .policy = policy,
        };
        probeCoreSlots(&dual.cpu0, &self.slots[0]);
        if (dual.cpu1) |*c1| probeCoreSlots(c1, &self.slots[1]);
        return self;
    }

    fn probeCoreSlots(c: *swd.Core, cs: *CoreDebugSlots) void {
        if (c.breakpointCount()) |n| {
            if (n > 0 and n <= max_fpb_slots) cs.max_bp = n;
        } else |_| {}
        if (c.watchpointCount()) |n| {
            if (n > 0 and n <= max_dwt_slots) cs.max_wp = n;
        } else |_| {}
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
        .pollStop = pollStopImpl,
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
            if (self.dual.cpu1) |*c1| {
                c1.halt() catch {};
                c1.clearVectorCatch() catch {};
            }
        } else {
            if (self.dual.cpu1) |*c1| c1.clearVectorCatch() catch {};
            self.dual.cpu0.resetRun() catch return error.TargetIo;
            if (self.dual.cpu1) |*c1| {
                if (c1.isHalted() catch false) c1.resumeCore() catch {};
            }
        }
    }

    fn isHaltedImpl(ptr: *anyopaque, core_idx: u8) bool {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = self.coreFor(core_idx) catch return false;
        return c.isHalted() catch false;
    }

    fn pollStopImpl(ptr: *anyopaque, core_idx: u8) ?StopReason {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = self.coreFor(core_idx) catch return null;
        if (!(c.isHalted() catch return null)) return null;

        const dfsr = c.readDfsr() catch 0;
        if (dfsr != 0) c.clearDfsr(dfsr) catch {};

        const tid: u8 = core_idx + 1;
        const cs = &self.slots[core_idx];

        if ((dfsr & swd.cortex_m.dfsr_dwttrap) != 0) {
            if (findMatchedWatchpoint(c, cs)) |ws| {
                return .{
                    .sig = gdb.types.signal.trap,
                    .thread_id = tid,
                    .watch_kind = mapWatchStopKind(ws.kind),
                    .watch_addr = ws.addr,
                };
            }
            return .{ .sig = gdb.types.signal.trap, .thread_id = tid };
        }

        if ((dfsr & swd.cortex_m.dfsr_bkpt) != 0) {
            const pc = (c.readReg(.pc) catch 0) & ~@as(u32, 1);
            for (cs.fpb[0..cs.max_bp]) |slot| {
                if (slot != null and slot.? == pc) {
                    return .{ .sig = gdb.types.signal.trap, .thread_id = tid, .hwbreak = true };
                }
            }
            return .{ .sig = gdb.types.signal.trap, .thread_id = tid, .swbreak = true };
        }

        return .{ .sig = gdb.types.signal.trap, .thread_id = tid };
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
            reg.msp_s => c.readReg(.msp_s) catch return error.TargetIo,
            reg.psp_s => c.readReg(.psp_s) catch return error.TargetIo,
            reg.msp_ns => c.readReg(.msp_ns) catch return error.TargetIo,
            reg.psp_ns => c.readReg(.psp_ns) catch return error.TargetIo,
            reg.msplim => blk: {
                const tz = c.readTrustZoneStatus() catch return error.TargetIo;
                const sel: swd.cortex_m.CoreReg = if (tz.currentSecure()) .msplim_s else .msplim_ns;
                break :blk c.readReg(sel) catch return error.TargetIo;
            },
            reg.psplim => blk: {
                const tz = c.readTrustZoneStatus() catch return error.TargetIo;
                const sel: swd.cortex_m.CoreReg = if (tz.currentSecure()) .psplim_s else .psplim_ns;
                break :blk c.readReg(sel) catch return error.TargetIo;
            },
            reg.msplim_s => c.readReg(.msplim_s) catch return error.TargetIo,
            reg.psplim_s => c.readReg(.psplim_s) catch return error.TargetIo,
            reg.msplim_ns => c.readReg(.msplim_ns) catch return error.TargetIo,
            reg.psplim_ns => c.readReg(.psplim_ns) catch return error.TargetIo,
            reg.vpr => blk: {
                if (gdb.target_xml.CoreProfile.forDeviceCore(self.device, core_idx) != .cm85) {
                    return error.InvalidRegister;
                }
                break :blk c.readReg(.vpr) catch return error.TargetIo;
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
            reg.msp_s => c.writeReg(.msp_s, @truncate(value)) catch return error.TargetIo,
            reg.psp_s => c.writeReg(.psp_s, @truncate(value)) catch return error.TargetIo,
            reg.msp_ns => c.writeReg(.msp_ns, @truncate(value)) catch return error.TargetIo,
            reg.psp_ns => c.writeReg(.psp_ns, @truncate(value)) catch return error.TargetIo,
            reg.msplim => {
                const tz = c.readTrustZoneStatus() catch return error.TargetIo;
                const sel: swd.cortex_m.CoreReg = if (tz.currentSecure()) .msplim_s else .msplim_ns;
                c.writeReg(sel, @truncate(value)) catch return error.TargetIo;
            },
            reg.psplim => {
                const tz = c.readTrustZoneStatus() catch return error.TargetIo;
                const sel: swd.cortex_m.CoreReg = if (tz.currentSecure()) .psplim_s else .psplim_ns;
                c.writeReg(sel, @truncate(value)) catch return error.TargetIo;
            },
            reg.msplim_s => c.writeReg(.msplim_s, @truncate(value)) catch return error.TargetIo,
            reg.psplim_s => c.writeReg(.psplim_s, @truncate(value)) catch return error.TargetIo,
            reg.msplim_ns => c.writeReg(.msplim_ns, @truncate(value)) catch return error.TargetIo,
            reg.psplim_ns => c.writeReg(.psplim_ns, @truncate(value)) catch return error.TargetIo,
            reg.vpr => {
                if (gdb.target_xml.CoreProfile.forDeviceCore(self.device, core_idx) != .cm85) {
                    return error.InvalidRegister;
                }
                c.writeReg(.vpr, @truncate(value)) catch return error.TargetIo;
            },
            else => return error.InvalidRegister,
        }
    }

    fn readMemImpl(ptr: *anyopaque, core_idx: u8, addr: u32, buf: []u8) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        c.cleanDcacheRange(addr, buf.len) catch return error.MemoryFault;
        c.mem.readBytes(addr, buf) catch return error.MemoryFault;
    }

    fn writeMemImpl(ptr: *anyopaque, core_idx: u8, addr: u32, data: []const u8) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const decision = safety.checkWrite(self.device, addr, data, self.policy) catch return error.InvalidAddress;
        if (decision != .allow) return error.InvalidAddress;
        const c = try self.coreFor(core_idx);
        c.cleanDcacheRange(addr, data.len) catch return error.MemoryFault;
        c.mem.writeBytes(addr, data) catch return error.MemoryFault;
        c.cleanInvalidateDcacheRange(addr, data.len) catch return error.MemoryFault;
    }

    fn setBreakpointImpl(ptr: *anyopaque, core_idx: u8, kind: BreakpointKind, addr: u32, len: u32) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        const cs = &self.slots[core_idx];
        switch (kind) {
            .software, .hardware => {
                const clean = addr & ~@as(u32, 1);
                for (cs.fpb[0..cs.max_bp]) |slot| {
                    if (slot != null and slot.? == clean) return;
                }
                for (cs.fpb[0..cs.max_bp], 0..) |*slot, i| {
                    if (slot.* == null) {
                        c.setBreakpoint(@intCast(i), clean) catch return error.TargetIo;
                        slot.* = clean;
                        return;
                    }
                }
                return error.BreakpointLimit;
            },
            .write_watchpoint, .read_watchpoint, .access_watchpoint => {
                const wp_kind = mapWatchKind(kind);
                const size = mapWatchSize(len);
                for (cs.dwt[0..cs.max_wp], 0..) |*slot, i| {
                    if (slot.* == null) {
                        c.setWatchpoint(@intCast(i), addr, wp_kind, size) catch return error.TargetIo;
                        slot.* = .{ .addr = addr, .kind = kind };
                        return;
                    }
                }
                return error.BreakpointLimit;
            },
        }
    }

    fn removeBreakpointImpl(ptr: *anyopaque, core_idx: u8, kind: BreakpointKind, addr: u32, _: u32) TargetError!void {
        const self: *LiveDebugTarget = @ptrCast(@alignCast(ptr));
        const c = try self.coreFor(core_idx);
        const cs = &self.slots[core_idx];
        switch (kind) {
            .software, .hardware => {
                const clean = addr & ~@as(u32, 1);
                for (cs.fpb[0..cs.max_bp], 0..) |*slot, i| {
                    if (slot.* != null and slot.*.? == clean) {
                        c.clearBreakpoint(@intCast(i)) catch return error.TargetIo;
                        slot.* = null;
                        return;
                    }
                }
                return error.NotFound;
            },
            .write_watchpoint, .read_watchpoint, .access_watchpoint => {
                for (cs.dwt[0..cs.max_wp], 0..) |*slot, i| {
                    if (slot.*) |s| {
                        if (s.addr == addr and s.kind == kind) {
                            c.clearWatchpoint(@intCast(i)) catch return error.TargetIo;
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
        clearCoreComparators(&self.dual.cpu0, &self.slots[0]);
        if (self.dual.cpu1) |*c1| clearCoreComparators(c1, &self.slots[1]);
    }
};

fn clearCoreComparators(c: *swd.Core, cs: *CoreDebugSlots) void {
    for (cs.fpb[0..cs.max_bp], 0..) |*slot, i| {
        if (slot.* != null) {
            c.clearBreakpoint(@intCast(i)) catch {};
            slot.* = null;
        }
    }
    for (cs.dwt[0..cs.max_wp], 0..) |*slot, i| {
        if (slot.* != null) {
            c.clearWatchpoint(@intCast(i)) catch {};
            slot.* = null;
        }
    }
}

fn findMatchedWatchpoint(c: *swd.Core, cs: *const CoreDebugSlots) ?WatchSlot {
    var first_active: ?WatchSlot = null;
    for (cs.dwt[0..cs.max_wp], 0..) |slot, i| {
        const ws = slot orelse continue;
        if (first_active == null) first_active = ws;
        const func = c.readWatchpointFunction(@intCast(i)) catch continue;
        if ((func & swd.cortex_m.dwt_func_matched) != 0) return ws;
    }
    return first_active;
}

fn mapWatchKind(kind: BreakpointKind) swd.cortex_m.WatchpointKind {
    return switch (kind) {
        .write_watchpoint => .write,
        .read_watchpoint => .read,
        else => .read_write,
    };
}

fn mapWatchStopKind(kind: BreakpointKind) gdb.types.WatchStopKind {
    return switch (kind) {
        .write_watchpoint => .write,
        .read_watchpoint => .read,
        else => .access,
    };
}

fn mapWatchSize(len: u32) swd.types.AccessSize {
    return switch (len) {
        1 => .byte8,
        2 => .half16,
        else => .word32,
    };
}

test "LiveDebugTarget routes dual-core CPU1 mem/FPB/DWT/reset, TrustZone/VPR regs, and DFSR stops" {
    var bus = swd.mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    bus.setAp(1, 0x8477_0001, 0);
    bus.putApWord(0, swd.cortex_m.reg_cpuid, 0x411F_D231); // CPU0 CM85
    bus.putApWord(1, swd.cortex_m.reg_cpuid, 0x410F_D214); // CPU1 CM33
    bus.putApWord(0, 0xE000_2000, (1 << 28) | (4 << 4)); // CPU0 FPB: 4 comparators
    bus.putApWord(0, 0xE000_1000, 2 << 28); // CPU0 DWT: 2 comparators
    bus.putApWord(1, 0xE000_2000, (1 << 28) | (4 << 4)); // CPU1 FPB: 4 comparators
    bus.putApWord(1, 0xE000_1000, 2 << 28); // CPU1 DWT: 2 comparators
    // Distinct per-AP PPB values for CPU0 vs CPU1.
    bus.putApWord(0, 0xE000_ED08, 0x0200_0000); // CPU0 VTOR
    bus.putApWord(1, 0xE000_ED08, 0x0208_0000); // CPU1 VTOR
    bus.putApWord(0, swd.cortex_m.reg_dscsr, 1 << 16); // CPU0 Secure

    var dp = swd.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var dual = swd.DualCoreSession.initDual(
        swd.Core.init(swd.MemAp.init(&dp, .{ .v1 = 0 })),
        swd.Core.init(swd.MemAp.init(&dp, .{ .v1 = 1 })),
    );
    try dual.haltAll();

    var live_tgt = LiveDebugTarget.init(.ra8d2, &dual, .{});
    const dt = live_tgt.debugTarget();

    // 1. Thread-aware memory read/write hits CPU1 AP1 vs CPU0 AP0.
    var vtor0: [4]u8 = undefined;
    var vtor1: [4]u8 = undefined;
    try dt.readMem(0, 0xE000_ED08, &vtor0);
    try dt.readMem(1, 0xE000_ED08, &vtor1);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), std.mem.readInt(u32, &vtor0, .little));
    try std.testing.expectEqual(@as(u32, 0x0208_0000), std.mem.readInt(u32, &vtor1, .little));

    // 2. Breakpoint & watchpoint on CPU1 program AP1's FPB/DWT, NOT AP0's.
    try dt.setBreakpoint(1, .hardware, 0x020C_0100, 2);
    try dt.setBreakpoint(1, .write_watchpoint, 0x2200_0080, 4);
    try std.testing.expectEqual(@as(u32, 0x020C_0101), bus.getApWord(1, 0xE000_2008));
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, 0xE000_2008));
    try std.testing.expectEqual(@as(u32, 0x2200_0080), bus.getApWord(1, 0xE000_1020));
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, 0xE000_1020));

    // 3. DFSR decoding on CPU1: FPB hit -> T05hwbreak:;thread:2; and DWT hit -> T05thread:2;watch:22000080;
    try dt.writeReg(1, reg.pc, 0x020C_0100);
    bus.putApWord(1, swd.cortex_m.reg_dfsr, swd.cortex_m.dfsr_bkpt);
    const bp_stop = dt.pollStop(1).?;
    try std.testing.expect(bp_stop.hwbreak);
    try std.testing.expectEqual(@as(u8, 2), bp_stop.thread_id);

    bus.putApWord(1, swd.cortex_m.reg_dfsr, swd.cortex_m.dfsr_dwttrap);
    bus.putApWord(1, 0xE000_1028, bus.getApWord(1, 0xE000_1028) | swd.cortex_m.dwt_func_matched);
    const wp_stop = dt.pollStop(1).?;
    try std.testing.expectEqual(@as(?gdb.types.WatchStopKind, .write), wp_stop.watch_kind);
    try std.testing.expectEqual(@as(u32, 0x2200_0080), wp_stop.watch_addr);

    // 4. TrustZone banked SP/LIM and CM85-only MVE VPR registers.
    try dt.writeReg(0, reg.msp_s, 0x2200_4000);
    try dt.writeReg(0, reg.msplim, 0x2200_1000);
    try dt.writeReg(0, reg.vpr, 0x0012_00FF);
    try std.testing.expectEqual(@as(u64, 0x2200_4000), try dt.readReg(0, reg.msp_s));
    try std.testing.expectEqual(@as(u64, 0x2200_1000), try dt.readReg(0, reg.msplim_s));
    try std.testing.expectEqual(@as(u64, 0x0012_00FF), try dt.readReg(0, reg.vpr));
    // CPU1 is CM33 (no MVE) -> VPR returns InvalidRegister.
    try std.testing.expectError(error.InvalidRegister, dt.readReg(1, reg.vpr));

    // 5. Reset-halt synchronizes both CPU0 and CPU1 halt state.
    try dual.cpu1.?.resumeCore();
    try std.testing.expect(!dt.isHalted(1));
    try dt.reset(true);
    try std.testing.expect(dt.isHalted(0));
    try std.testing.expect(dt.isHalted(1));

    // 6. Full RSP session over MockByteStream verifies Hg2 + safety fence + detach clears CPU1 comparators.
    var io_mock = gdb.server.MockByteStream{};
    try io_mock.feedPacket("QStartNoAckMode");
    try io_mock.feedPacket("qfThreadInfo");
    try io_mock.feedPacket("Hg2");
    try io_mock.feedPacket("Pf=00010c02");
    try io_mock.feedPacket("pf");
    try io_mock.feedPacket("M22000010,4:78563412");
    try io_mock.feedPacket("m22000010,4");
    try io_mock.feedPacket("M2e076a0,4:01020304"); // GP-OTP non-FF refused
    try io_mock.feedPacket("M2e076a0,4:ffffffff"); // GP-OTP all-FF (Decision.strip) also refused
    try io_mock.feedPacket("D");

    try gdb.server.serveConnection(std.testing.allocator, io_mock.stream(), dt, .{});
    const wire = io_mock.sent();
    try std.testing.expect(std.mem.indexOf(u8, wire, "$m1,2#") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "$00010c02#") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "$78563412#") != null);
    const first_err = std.mem.indexOf(u8, wire, "$E0E#").?;
    try std.testing.expect(std.mem.indexOfPos(u8, wire, first_err + 5, "$E0E#") != null);
    try std.testing.expect(!bus.wroteAddr(0x02E0_76A0));
    try std.testing.expectEqual(@as(u32, 0x1234_5678), bus.getWord(0x2200_0010));
    // Detach cleared CPU1 FPB/DWT comparators too.
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(1, 0xE000_2008));
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(1, 0xE000_1028));
}
