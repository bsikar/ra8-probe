//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Shared GDB RSP target interface (`DebugTarget`), register numbering,
//! breakpoint/watchpoint kinds, and stop reason types.

const std = @import("std");
const target = @import("../target.zig");

pub const DeviceId = target.DeviceId;

/// GDB target description register numbers matching `target_xml.zig`.
pub const reg = struct {
    pub const r0: u16 = 0;
    pub const r12: u16 = 12;
    pub const sp: u16 = 13;
    pub const lr: u16 = 14;
    pub const pc: u16 = 15;
    pub const xpsr: u16 = 16;
    pub const core_count: u16 = 17;

    pub const msp: u16 = 17;
    pub const psp: u16 = 18;
    pub const primask: u16 = 19;
    pub const basepri: u16 = 20;
    pub const faultmask: u16 = 21;
    pub const control: u16 = 22;

    pub const d0: u16 = 23;
    pub const d15: u16 = 38;
    pub const fpscr: u16 = 39;

    pub const msp_s: u16 = 40;
    pub const psp_s: u16 = 41;
    pub const msp_ns: u16 = 42;
    pub const psp_ns: u16 = 43;
    pub const msplim: u16 = 44;
    pub const psplim: u16 = 45;
    pub const msplim_s: u16 = 46;
    pub const psplim_s: u16 = 47;
    pub const msplim_ns: u16 = 48;
    pub const psplim_ns: u16 = 49;
    pub const vpr: u16 = 50;
    pub const total_count: u16 = 51;

    /// Byte width of register `id` (8 bytes for VFP `d0..d15`, 4 bytes otherwise).
    pub fn byteWidth(id: u16) ?u8 {
        if (id >= total_count) return null;
        if (id >= d0 and id <= d15) return 8;
        return 4;
    }
};

/// POSIX signal numbers used in GDB RSP stop replies.
pub const signal = struct {
    pub const int: u8 = 2;
    pub const trap: u8 = 5;
    pub const segv: u8 = 11;
};

/// GDB `Z0..Z4` / `z0..z4` breakpoint and watchpoint categories.
pub const BreakpointKind = enum(u8) {
    software = 0,
    hardware = 1,
    write_watchpoint = 2,
    read_watchpoint = 3,
    access_watchpoint = 4,

    pub fn fromCode(code: u8) ?BreakpointKind {
        return switch (code) {
            0 => .software,
            1 => .hardware,
            2 => .write_watchpoint,
            3 => .read_watchpoint,
            4 => .access_watchpoint,
            else => null,
        };
    }
};

/// Watchpoint stop annotation emitted in `T` stop packets.
pub const WatchStopKind = enum {
    write,
    read,
    access,

    pub fn tag(self: WatchStopKind) []const u8 {
        return switch (self) {
            .write => "watch",
            .read => "rwatch",
            .access => "awatch",
        };
    }
};

/// Reason the target halted, formatted into a GDB `T<sig>...;` stop reply.
pub const StopReason = struct {
    sig: u8 = signal.trap,
    thread_id: u8 = 1,
    hwbreak: bool = false,
    swbreak: bool = false,
    watch_kind: ?WatchStopKind = null,
    watch_addr: u32 = 0,

    pub fn formatReply(self: StopReason, out: []u8) error{BufferTooSmall}![]u8 {
        if (self.watch_kind) |wk| {
            return std.fmt.bufPrint(
                out,
                "T{x:0>2}thread:{x};{s}:{x};",
                .{ self.sig, self.thread_id, wk.tag(), self.watch_addr },
            ) catch error.BufferTooSmall;
        }
        if (self.hwbreak) {
            return std.fmt.bufPrint(
                out,
                "T{x:0>2}hwbreak:;thread:{x};",
                .{ self.sig, self.thread_id },
            ) catch error.BufferTooSmall;
        }
        if (self.swbreak) {
            return std.fmt.bufPrint(
                out,
                "T{x:0>2}swbreak:;thread:{x};",
                .{ self.sig, self.thread_id },
            ) catch error.BufferTooSmall;
        }
        return std.fmt.bufPrint(
            out,
            "T{x:0>2}thread:{x};",
            .{ self.sig, self.thread_id },
        ) catch error.BufferTooSmall;
    }
};

/// Errors returned by `DebugTarget` implementations.
pub const TargetError = error{
    InvalidCore,
    InvalidRegister,
    InvalidAddress,
    MemoryFault,
    FlashError,
    BreakpointLimit,
    NotFound,
    Unsupported,
    TargetIo,
};

/// Transport-agnostic debug target vtable consumed by the GDB RSP dispatcher.
pub const DebugTarget = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        deviceId: *const fn (*anyopaque) DeviceId,
        halt: *const fn (*anyopaque, u8) TargetError!void,
        resumeCore: *const fn (*anyopaque, u8) TargetError!void,
        step: *const fn (*anyopaque, u8) TargetError!StopReason,
        reset: *const fn (*anyopaque, bool) TargetError!void,
        isHalted: *const fn (*anyopaque, u8) bool,
        readReg: *const fn (*anyopaque, u8, u16) TargetError!u64,
        writeReg: *const fn (*anyopaque, u8, u16, u64) TargetError!void,
        readMem: *const fn (*anyopaque, u8, u32, []u8) TargetError!void,
        writeMem: *const fn (*anyopaque, u8, u32, []const u8) TargetError!void,
        setBreakpoint: *const fn (*anyopaque, u8, BreakpointKind, u32, u32) TargetError!void,
        removeBreakpoint: *const fn (*anyopaque, u8, BreakpointKind, u32, u32) TargetError!void,
        flashErase: *const fn (*anyopaque, u32, u32) TargetError!void,
        flashWrite: *const fn (*anyopaque, u32, []const u8) TargetError!void,
        pollStop: ?*const fn (*anyopaque, u8) ?StopReason = null,
        rttStatus: ?*const fn (*anyopaque, []u8) usize = null,
        detach: ?*const fn (*anyopaque) void = null,
        kill: ?*const fn (*anyopaque) void = null,
    };

    pub fn deviceId(self: DebugTarget) DeviceId {
        return self.vtable.deviceId(self.ptr);
    }
    pub fn halt(self: DebugTarget, core: u8) TargetError!void {
        return self.vtable.halt(self.ptr, core);
    }
    pub fn resumeCore(self: DebugTarget, core: u8) TargetError!void {
        return self.vtable.resumeCore(self.ptr, core);
    }
    pub fn step(self: DebugTarget, core: u8) TargetError!StopReason {
        return self.vtable.step(self.ptr, core);
    }
    pub fn reset(self: DebugTarget, halt_after: bool) TargetError!void {
        return self.vtable.reset(self.ptr, halt_after);
    }
    pub fn isHalted(self: DebugTarget, core: u8) bool {
        return self.vtable.isHalted(self.ptr, core);
    }
    pub fn pollStop(self: DebugTarget, core: u8) ?StopReason {
        if (self.vtable.pollStop) |func| return func(self.ptr, core);
        if (self.isHalted(core)) return .{ .sig = signal.trap, .thread_id = core + 1 };
        return null;
    }
    pub fn readReg(self: DebugTarget, core: u8, reg_id: u16) TargetError!u64 {
        return self.vtable.readReg(self.ptr, core, reg_id);
    }
    pub fn writeReg(self: DebugTarget, core: u8, reg_id: u16, value: u64) TargetError!void {
        return self.vtable.writeReg(self.ptr, core, reg_id, value);
    }
    pub fn readMem(self: DebugTarget, core: u8, addr: u32, buf: []u8) TargetError!void {
        return self.vtable.readMem(self.ptr, core, addr, buf);
    }
    pub fn writeMem(self: DebugTarget, core: u8, addr: u32, data: []const u8) TargetError!void {
        return self.vtable.writeMem(self.ptr, core, addr, data);
    }
    pub fn setBreakpoint(self: DebugTarget, core: u8, kind: BreakpointKind, addr: u32, len: u32) TargetError!void {
        return self.vtable.setBreakpoint(self.ptr, core, kind, addr, len);
    }
    pub fn removeBreakpoint(self: DebugTarget, core: u8, kind: BreakpointKind, addr: u32, len: u32) TargetError!void {
        return self.vtable.removeBreakpoint(self.ptr, core, kind, addr, len);
    }
    pub fn flashErase(self: DebugTarget, addr: u32, len: u32) TargetError!void {
        return self.vtable.flashErase(self.ptr, addr, len);
    }
    pub fn flashWrite(self: DebugTarget, addr: u32, data: []const u8) TargetError!void {
        return self.vtable.flashWrite(self.ptr, addr, data);
    }
    pub fn rttStatus(self: DebugTarget, out: []u8) []const u8 {
        if (self.vtable.rttStatus) |func| {
            return out[0..func(self.ptr, out)];
        }
        return "RTT: inactive";
    }
    pub fn detach(self: DebugTarget) void {
        if (self.vtable.detach) |func| func(self.ptr);
    }
    pub fn kill(self: DebugTarget) void {
        if (self.vtable.kill) |func| func(self.ptr);
    }
};

test "reg widths, BreakpointKind codes, and StopReason formatting" {
    try std.testing.expectEqual(@as(?u8, 4), reg.byteWidth(reg.pc));
    try std.testing.expectEqual(@as(?u8, 4), reg.byteWidth(reg.xpsr));
    try std.testing.expectEqual(@as(?u8, 8), reg.byteWidth(reg.d0));
    try std.testing.expectEqual(@as(?u8, 8), reg.byteWidth(reg.d15));
    try std.testing.expectEqual(@as(?u8, 4), reg.byteWidth(reg.fpscr));
    try std.testing.expectEqual(@as(?u8, 4), reg.byteWidth(reg.msp_s));
    try std.testing.expectEqual(@as(?u8, 4), reg.byteWidth(reg.msplim));
    try std.testing.expectEqual(@as(?u8, 4), reg.byteWidth(reg.vpr));
    try std.testing.expectEqual(@as(?u8, null), reg.byteWidth(reg.total_count));

    try std.testing.expectEqual(BreakpointKind.hardware, BreakpointKind.fromCode(1).?);
    try std.testing.expectEqual(BreakpointKind.access_watchpoint, BreakpointKind.fromCode(4).?);
    try std.testing.expect(BreakpointKind.fromCode(5) == null);

    var buf: [64]u8 = undefined;
    const trap_reply = try (StopReason{ .sig = signal.trap, .thread_id = 2 }).formatReply(&buf);
    try std.testing.expectEqualStrings("T05thread:2;", trap_reply);

    const hwbp_reply = try (StopReason{ .sig = signal.trap, .thread_id = 1, .hwbreak = true }).formatReply(&buf);
    try std.testing.expectEqualStrings("T05hwbreak:;thread:1;", hwbp_reply);

    const swbp_reply = try (StopReason{ .sig = signal.trap, .thread_id = 2, .swbreak = true }).formatReply(&buf);
    try std.testing.expectEqualStrings("T05swbreak:;thread:2;", swbp_reply);

    const wp_reply = try (StopReason{
        .sig = signal.trap,
        .thread_id = 1,
        .watch_kind = .write,
        .watch_addr = 0x2200_0100,
    }).formatReply(&buf);
    try std.testing.expectEqualStrings("T05thread:1;watch:22000100;", wp_reply);
}
