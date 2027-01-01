//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Comptime-selectable MMIO backend: volatile hardware accesses and Arm Thumb-2
//! barriers on freestanding targets, and a deterministic mockable MMIO bus and
//! trace recorder on host builds for unit testing.

const std = @import("std");
const builtin = @import("builtin");

pub const is_freestanding = builtin.os.tag == .freestanding;

/// Direct volatile MMIO backend used on freestanding Arm Cortex-M targets.
pub const HwMmio = struct {
    pub inline fn read8(addr: u32) u8 {
        return @as(*const volatile u8, @ptrFromInt(@as(usize, addr))).*;
    }

    pub inline fn read16(addr: u32) u16 {
        return @as(*const volatile u16, @ptrFromInt(@as(usize, addr))).*;
    }

    pub inline fn read32(addr: u32) u32 {
        return @as(*const volatile u32, @ptrFromInt(@as(usize, addr))).*;
    }

    pub inline fn write8(addr: u32, val: u8) void {
        @as(*volatile u8, @ptrFromInt(@as(usize, addr))).* = val;
    }

    pub inline fn write16(addr: u32, val: u16) void {
        @as(*volatile u16, @ptrFromInt(@as(usize, addr))).* = val;
    }

    pub inline fn write32(addr: u32, val: u32) void {
        @as(*volatile u32, @ptrFromInt(@as(usize, addr))).* = val;
    }

    pub inline fn dsb() void {
        if (comptime builtin.cpu.arch == .thumb) {
            asm volatile ("dsb 0xF" ::: .{ .memory = true });
        }
    }

    pub inline fn isb() void {
        if (comptime builtin.cpu.arch == .thumb) {
            asm volatile ("isb 0xF" ::: .{ .memory = true });
        }
    }

    pub inline fn irqDisable() u32 {
        if (comptime builtin.cpu.arch == .thumb) {
            var primask: u32 = 0;
            asm volatile (
                \\mrs %[pm], primask
                \\cpsid i
                : [pm] "=r" (primask),
                :
                : .{ .memory = true });
            return primask;
        }
        return 0;
    }

    pub inline fn irqRestore(primask: u32) void {
        if (comptime builtin.cpu.arch == .thumb) {
            asm volatile ("msr primask, %[pm]"
                :
                : [pm] "r" (primask),
                : .{ .memory = true });
        }
    }
};

pub const OpKind = enum(u8) {
    read,
    write,
    dsb,
    isb,
    irq_disable,
    irq_restore,
};

pub const TraceOp = struct {
    kind: OpKind,
    width: u8,
    addr: u32,
    value: u32,
};

pub const MemWindow = struct {
    base: u32,
    data: []u8,
};

pub const RegSlot = struct {
    addr: u32 = 0,
    value: u32 = 0,
    used: bool = false,
};

pub const PollSeq = struct {
    addr: u32 = 0,
    values: [8]u32 = @splat(0),
    len: u8 = 0,
    index: u8 = 0,
};

pub const WriteHook = *const fn (bus: *MockBus, addr: u32, width: u8, val: u32) void;

/// Host-side deterministic MMIO bus, register bank, memory backing, and trace log.
pub const MockBus = struct {
    pub const max_ops: usize = 8192;
    pub const max_regs: usize = 64;
    pub const max_polls: usize = 8;
    pub const max_windows: usize = 4;

    ops: [max_ops]TraceOp = undefined,
    op_count: usize = 0,
    overflowed: bool = false,
    record_mem_ops: bool = true,
    regs: [max_regs]RegSlot = @splat(.{}),
    polls: [max_polls]PollSeq = @splat(.{}),
    windows: [max_windows]?MemWindow = @splat(null),
    write_hook: ?WriteHook = null,
    user_ctx: ?*anyopaque = null,
    irq_masked: bool = false,

    pub fn setReg(self: *MockBus, addr: u32, value: u32) void {
        for (&self.regs) |*slot| {
            if (slot.used and slot.addr == addr) {
                slot.value = value;
                return;
            }
        }
        for (&self.regs) |*slot| {
            if (!slot.used) {
                slot.* = .{ .addr = addr, .value = value, .used = true };
                return;
            }
        }
    }

    pub fn getReg(self: *const MockBus, addr: u32) u32 {
        for (self.regs) |slot| {
            if (slot.used and slot.addr == addr) return slot.value;
        }
        return 0;
    }

    pub fn setPollSeq(self: *MockBus, addr: u32, values: []const u32) void {
        for (&self.polls) |*p| {
            if (p.len == 0 or p.addr == addr) {
                p.* = .{ .addr = addr, .len = @intCast(@min(values.len, p.values.len)), .index = 0 };
                for (values[0..p.len], 0..) |v, i| p.values[i] = v;
                return;
            }
        }
    }

    pub fn mapWindow(self: *MockBus, base: u32, data: []u8) void {
        for (&self.windows) |*slot| {
            if (slot.* == null) {
                slot.* = .{ .base = base, .data = data };
                return;
            }
        }
    }

    pub fn trace(self: *const MockBus) []const TraceOp {
        return self.ops[0..self.op_count];
    }

    pub fn clearTrace(self: *MockBus) void {
        self.op_count = 0;
        self.overflowed = false;
    }

    pub fn hasWriteInRange(self: *const MockBus, lo: u32, hi_excl: u32) bool {
        for (self.trace()) |op| {
            if (op.kind == .write and op.addr >= lo and op.addr < hi_excl) return true;
        }
        return false;
    }

    pub fn countWritesAt(self: *const MockBus, addr: u32) usize {
        var n: usize = 0;
        for (self.trace()) |op| {
            if (op.kind == .write and op.addr == addr) n += 1;
        }
        return n;
    }

    pub fn findWrite(self: *const MockBus, addr: u32, val: u32) ?usize {
        for (self.trace(), 0..) |op, i| {
            if (op.kind == .write and op.addr == addr and op.value == val) return i;
        }
        return null;
    }

    fn record(self: *MockBus, op: TraceOp) void {
        if (self.op_count < max_ops) {
            self.ops[self.op_count] = op;
            self.op_count += 1;
        } else {
            self.overflowed = true;
        }
    }

    fn readMem(self: *const MockBus, addr: u32, width: u8) ?u32 {
        for (self.windows) |win_opt| {
            const win = win_opt orelse continue;
            if (addr >= win.base) {
                const off: u64 = addr - win.base;
                if (off + width <= win.data.len) {
                    const idx: usize = @intCast(off);
                    return switch (width) {
                        1 => win.data[idx],
                        2 => std.mem.readInt(u16, win.data[idx..][0..2], .little),
                        4 => std.mem.readInt(u32, win.data[idx..][0..4], .little),
                        else => 0,
                    };
                }
            }
        }
        return null;
    }

    fn writeMem(self: *MockBus, addr: u32, width: u8, val: u32) bool {
        for (self.windows) |win_opt| {
            const win = win_opt orelse continue;
            if (addr >= win.base) {
                const off: u64 = addr - win.base;
                if (off + width <= win.data.len) {
                    const idx: usize = @intCast(off);
                    switch (width) {
                        1 => win.data[idx] = @truncate(val),
                        2 => std.mem.writeInt(u16, win.data[idx..][0..2], @truncate(val), .little),
                        4 => std.mem.writeInt(u32, win.data[idx..][0..4], val, .little),
                        else => {},
                    }
                    return true;
                }
            }
        }
        return false;
    }

    pub fn readRaw(self: *MockBus, addr: u32, width: u8) u32 {
        if (self.readMem(addr, width)) |val| {
            if (self.record_mem_ops) self.record(.{ .kind = .read, .width = width, .addr = addr, .value = val });
            return val;
        }
        for (&self.polls) |*p| {
            if (p.len > 0 and p.addr == addr) {
                const v = p.values[p.index];
                if (p.index + 1 < p.len) p.index += 1;
                self.record(.{ .kind = .read, .width = width, .addr = addr, .value = v });
                return v;
            }
        }
        const v = self.getReg(addr);
        self.record(.{ .kind = .read, .width = width, .addr = addr, .value = v });
        return v;
    }

    pub fn writeRaw(self: *MockBus, addr: u32, width: u8, val: u32) void {
        const in_mem = self.writeMem(addr, width, val);
        if (!in_mem or self.record_mem_ops) {
            self.record(.{ .kind = .write, .width = width, .addr = addr, .value = val });
        }
        if (!in_mem) {
            self.setReg(addr, val);
            if (self.write_hook) |hook| hook(self, addr, width, val);
        }
    }
};

const HostBridge = struct {
    threadlocal var active: ?*MockBus = null;

    pub fn set(bus: ?*MockBus) void {
        active = bus;
    }

    fn require() *MockBus {
        return active orelse @panic("mmio.MockBus not attached on host build");
    }

    pub fn read8(addr: u32) u8 {
        return @truncate(require().readRaw(addr, 1));
    }

    pub fn read16(addr: u32) u16 {
        return @truncate(require().readRaw(addr, 2));
    }

    pub fn read32(addr: u32) u32 {
        return require().readRaw(addr, 4);
    }

    pub fn write8(addr: u32, val: u8) void {
        require().writeRaw(addr, 1, val);
    }

    pub fn write16(addr: u32, val: u16) void {
        require().writeRaw(addr, 2, val);
    }

    pub fn write32(addr: u32, val: u32) void {
        require().writeRaw(addr, 4, val);
    }

    pub fn dsb() void {
        require().record(.{ .kind = .dsb, .width = 0, .addr = 0, .value = 0 });
    }

    pub fn isb() void {
        require().record(.{ .kind = .isb, .width = 0, .addr = 0, .value = 0 });
    }

    pub fn irqDisable() u32 {
        const bus = require();
        const prev: u32 = if (bus.irq_masked) 1 else 0;
        bus.irq_masked = true;
        bus.record(.{ .kind = .irq_disable, .width = 0, .addr = 0, .value = prev });
        return prev;
    }

    pub fn irqRestore(primask: u32) void {
        const bus = require();
        bus.irq_masked = (primask & 1) != 0;
        bus.record(.{ .kind = .irq_restore, .width = 0, .addr = 0, .value = primask });
    }
};

/// Active MMIO backend selected at comptime: hardware pointers on freestanding,
/// `HostBridge` -> `MockBus` on hosted targets.
pub const Bus = if (is_freestanding) HwMmio else HostBridge;

/// Attach a `MockBus` for the current host test thread.
pub fn attachMock(bus: ?*MockBus) void {
    if (comptime !is_freestanding) {
        HostBridge.set(bus);
    }
}

test "MockBus records register writes, poll sequences, and mapped memory" {
    var bus = MockBus{};
    var mem: [16]u8 = @splat(0xFF);
    bus.mapWindow(0x0200_0000, &mem);
    bus.setPollSeq(0x4013_F010, &.{ 0x80, 0x20 });
    attachMock(&bus);
    defer attachMock(null);

    try std.testing.expectEqual(@as(u8, 0x80), Bus.read8(0x4013_F010));
    try std.testing.expectEqual(@as(u8, 0x20), Bus.read8(0x4013_F010));
    try std.testing.expectEqual(@as(u8, 0x20), Bus.read8(0x4013_F010));

    Bus.write32(0x0200_0004, 0xCAFE_BABE);
    try std.testing.expectEqual(@as(u32, 0xCAFE_BABE), Bus.read32(0x0200_0004));
    try std.testing.expect(bus.hasWriteInRange(0x0200_0000, 0x0200_0010));
    try std.testing.expect(!bus.hasWriteInRange(0x4012_0000, 0x4012_0010));
}
