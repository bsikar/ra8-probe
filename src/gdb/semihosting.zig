//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Armv8-M / Armv8.1-M Thumb ARM semihosting (`BKPT #0xAB`, opcode `0xBEAB`)
//! detector and host-console handler for GDB RSP sessions.

const std = @import("std");
const mock = @import("mock.zig");
const monitor = @import("monitor.zig");
const packet = @import("packet.zig");
const types = @import("types.zig");

/// 16-bit Thumb `BKPT #0xAB` instruction encoding (little-endian `0xAB, 0xBE`).
pub const bkpt_ab_opcode: u16 = 0xBEAB;

pub const Op = struct {
    pub const sys_writec: u32 = 0x03;
    pub const sys_write0: u32 = 0x04;
    pub const sys_write: u32 = 0x05;
    pub const sys_exit: u32 = 0x18;
    pub const sys_exit_extended: u32 = 0x20;
};

pub const Outcome = enum {
    /// Halted instruction is not `BKPT #0xAB`.
    not_semihosting,
    /// Semihosting call handled, `PC` advanced past `BKPT`, and core resumed.
    resumed,
    /// Target requested `SYS_EXIT` / `SYS_EXIT_EXTENDED`; keep core halted.
    exited,
};

const max_console_bytes: usize = 512;

/// Inspect the halted instruction at `PC` on `core`. When it is Thumb
/// `BKPT #0xAB`, service the semihosting operation over `sink` and either
/// advance `PC += 2` + resume (`.resumed`) or keep halted on exit (`.exited`).
pub fn tryHandle(
    debug_target: types.DebugTarget,
    core: u8,
    sink: monitor.OutputSink,
) Outcome {
    const pc_raw = debug_target.readReg(core, types.reg.pc) catch return .not_semihosting;
    const pc: u32 = @as(u32, @truncate(pc_raw)) & ~@as(u32, 1);

    var insn: [2]u8 = undefined;
    debug_target.readMem(core, pc, &insn) catch return .not_semihosting;
    if (std.mem.readInt(u16, &insn, .little) != bkpt_ab_opcode) return .not_semihosting;

    const op: u32 = @truncate(debug_target.readReg(core, types.reg.r0) catch return .not_semihosting);
    const arg: u32 = @truncate(debug_target.readReg(core, 1) catch return .not_semihosting);

    return switch (op) {
        Op.sys_writec => handleWriteC(debug_target, core, pc, arg, sink),
        Op.sys_write0 => handleWrite0(debug_target, core, pc, arg, sink),
        Op.sys_write => handleWrite(debug_target, core, pc, arg, sink),
        Op.sys_exit => handleExit(arg, null, sink),
        Op.sys_exit_extended => handleExitExtended(debug_target, core, arg, sink),
        else => finishAndResume(debug_target, core, pc, 0xFFFF_FFFF),
    };
}

fn handleWriteC(
    debug_target: types.DebugTarget,
    core: u8,
    pc: u32,
    char_ptr: u32,
    sink: monitor.OutputSink,
) Outcome {
    var ch: [1]u8 = undefined;
    debug_target.readMem(core, char_ptr, &ch) catch return finishAndResume(debug_target, core, pc, 0xFFFF_FFFF);
    sink.emitConsoleText(&ch) catch {};
    return finishAndResume(debug_target, core, pc, 0);
}

fn handleWrite0(
    debug_target: types.DebugTarget,
    core: u8,
    pc: u32,
    str_ptr: u32,
    sink: monitor.OutputSink,
) Outcome {
    var buf: [max_console_bytes]u8 = undefined;
    var len: usize = 0;
    while (len < buf.len) {
        var b: [1]u8 = undefined;
        debug_target.readMem(core, str_ptr +% @as(u32, @intCast(len)), &b) catch break;
        if (b[0] == 0) break;
        buf[len] = b[0];
        len += 1;
    }
    if (len > 0) sink.emitConsoleText(buf[0..len]) catch {};
    return finishAndResume(debug_target, core, pc, 0);
}

fn handleWrite(
    debug_target: types.DebugTarget,
    core: u8,
    pc: u32,
    block_ptr: u32,
    sink: monitor.OutputSink,
) Outcome {
    var args_raw: [12]u8 = undefined;
    debug_target.readMem(core, block_ptr, &args_raw) catch return finishAndResume(debug_target, core, pc, 0xFFFF_FFFF);
    const fd = std.mem.readInt(u32, args_raw[0..4], .little);
    const data_ptr = std.mem.readInt(u32, args_raw[4..8], .little);
    const req_len = std.mem.readInt(u32, args_raw[8..12], .little);

    if (fd != 1 and fd != 2) return finishAndResume(debug_target, core, pc, req_len);
    const take: usize = @min(req_len, max_console_bytes);
    if (take > 0) {
        var buf: [max_console_bytes]u8 = undefined;
        debug_target.readMem(core, data_ptr, buf[0..take]) catch return finishAndResume(debug_target, core, pc, req_len);
        sink.emitConsoleText(buf[0..take]) catch {};
    }
    return finishAndResume(debug_target, core, pc, req_len - @as(u32, @intCast(take)));
}

fn handleExit(reason: u32, status: ?u32, sink: monitor.OutputSink) Outcome {
    var msg: [96]u8 = undefined;
    const text = if (status) |st|
        std.fmt.bufPrint(&msg, "Semihosting SYS_EXIT_EXTENDED (reason=0x{X:0>8}, code={d})\n", .{ reason, st }) catch ""
    else
        std.fmt.bufPrint(&msg, "Semihosting SYS_EXIT (reason=0x{X:0>8})\n", .{reason}) catch "";
    if (text.len > 0) sink.emitConsoleText(text) catch {};
    return .exited;
}

fn handleExitExtended(
    debug_target: types.DebugTarget,
    core: u8,
    block_ptr: u32,
    sink: monitor.OutputSink,
) Outcome {
    var args_raw: [8]u8 = undefined;
    debug_target.readMem(core, block_ptr, &args_raw) catch return handleExit(0, 0, sink);
    const reason = std.mem.readInt(u32, args_raw[0..4], .little);
    const status = std.mem.readInt(u32, args_raw[4..8], .little);
    return handleExit(reason, status, sink);
}

fn finishAndResume(debug_target: types.DebugTarget, core: u8, pc: u32, ret_r0: u32) Outcome {
    debug_target.writeReg(core, types.reg.r0, ret_r0) catch return .exited;
    debug_target.writeReg(core, types.reg.pc, pc +% 2) catch return .exited;
    debug_target.resumeCore(core) catch return .exited;
    return .resumed;
}

test "semihosting services BKPT 0xAB SYS_WRITE0, SYS_WRITEC, SYS_WRITE, and SYS_EXIT" {
    var mt = mock.MockDebugTarget.init(.ra8d2);
    const dt = mt.target();

    const Capture = struct {
        buf: [256]u8 = undefined,
        len: usize = 0,
        fn emit(ptr: *anyopaque, payload: []const u8) error{BufferTooSmall}!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const dec = packet.decodeHex(payload[1..], self.buf[self.len..]) catch return error.BufferTooSmall;
            self.len += dec.len;
        }
        fn sink(self: *@This()) monitor.OutputSink {
            return .{ .ptr = self, .emitFn = emit };
        }
    };
    var cap = Capture{};

    // Install Thumb BKPT #0xAB (0xBEAB) at NV base + 0x100.
    mt.nv[0x100] = 0xAB;
    mt.nv[0x101] = 0xBE;
    // Install NUL-terminated string at SRAM base + 0x20.
    @memcpy(mt.sram[0x20 .. 0x20 + 6], "hi!\n\x00\x00");

    // 1. SYS_WRITE0 emits "hi!\n", sets R0=0, advances PC by 2, and resumes core.
    mt.regs[0][types.reg.pc] = mt.nv_base + 0x100;
    mt.regs[0][types.reg.r0] = Op.sys_write0;
    mt.regs[0][1] = mt.sram_base + 0x20;
    mt.halted[0] = true;
    try std.testing.expectEqual(Outcome.resumed, tryHandle(dt, 0, cap.sink()));
    try std.testing.expectEqualStrings("hi!\n", cap.buf[0..cap.len]);
    try std.testing.expectEqual(@as(u64, 0), mt.regs[0][types.reg.r0]);
    try std.testing.expectEqual(@as(u64, mt.nv_base + 0x102), mt.regs[0][types.reg.pc]);
    try std.testing.expect(!mt.halted[0]);

    // 2. SYS_WRITE (fd=1) reads parameter block and emits exact byte count.
    cap.len = 0;
    @memcpy(mt.sram[0x40..0x44], "ok\n!");
    std.mem.writeInt(u32, mt.sram[0x60..0x64], 1, .little);
    std.mem.writeInt(u32, mt.sram[0x64..0x68], mt.sram_base + 0x40, .little);
    std.mem.writeInt(u32, mt.sram[0x68..0x6C], 3, .little);
    mt.regs[0][types.reg.pc] = mt.nv_base + 0x100;
    mt.regs[0][types.reg.r0] = Op.sys_write;
    mt.regs[0][1] = mt.sram_base + 0x60;
    mt.halted[0] = true;
    try std.testing.expectEqual(Outcome.resumed, tryHandle(dt, 0, cap.sink()));
    try std.testing.expectEqualStrings("ok\n", cap.buf[0..cap.len]);
    try std.testing.expectEqual(@as(u64, 0), mt.regs[0][types.reg.r0]);

    // 3. SYS_EXIT leaves core halted and reports .exited.
    cap.len = 0;
    mt.regs[0][types.reg.pc] = mt.nv_base + 0x100;
    mt.regs[0][types.reg.r0] = Op.sys_exit;
    mt.regs[0][1] = 0x0002_0026;
    mt.halted[0] = true;
    try std.testing.expectEqual(Outcome.exited, tryHandle(dt, 0, cap.sink()));
    try std.testing.expect(std.mem.indexOf(u8, cap.buf[0..cap.len], "SYS_EXIT") != null);
    try std.testing.expect(mt.halted[0]);

    // 4. Non-semihosting BKPT #0x00 returns .not_semihosting.
    mt.nv[0x100] = 0x00;
    mt.nv[0x101] = 0xBE;
    try std.testing.expectEqual(Outcome.not_semihosting, tryHandle(dt, 0, cap.sink()));
}
