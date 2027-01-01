//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! GDB `qRcmd` (`monitor`) command handler (`reset`, `reset halt`, `halt`,
//! `info`, `rtt`, `reg`, `help`) emitting hex-encoded `O<hex>` console output
//! packets followed by `OK`.

const std = @import("std");
const packet = @import("packet.zig");
const target = @import("../target.zig");
const types = @import("types.zig");

/// Sink callback receiving zero or more intermediate `O<hex>` RSP payloads.
pub const OutputSink = struct {
    ptr: *anyopaque,
    emitFn: *const fn (*anyopaque, []const u8) error{BufferTooSmall}!void,

    pub fn emitConsoleText(self: OutputSink, text: []const u8) error{BufferTooSmall}!void {
        var hex_buf: [packet.max_packet_size]u8 = undefined;
        var off: usize = 0;
        const max_chunk = (packet.max_packet_size - 16) / 2;
        while (off < text.len) {
            const take = @min(max_chunk, text.len - off);
            hex_buf[0] = 'O';
            const hex = packet.encodeHex(text[off .. off + take], hex_buf[1..]) catch
                return error.BufferTooSmall;
            try self.emitFn(self.ptr, hex_buf[0 .. 1 + hex.len]);
            off += take;
        }
    }
};

/// Execute a hex-encoded `qRcmd,<hex>` payload, emitting `O<hex>` console
/// chunks to `sink` and returning `"OK"` or an RSP error reply in `reply_buf`.
pub fn execute(
    hex_cmd: []const u8,
    debug_target: types.DebugTarget,
    active_core: u8,
    sink: OutputSink,
    reply_buf: []u8,
) []const u8 {
    var cmd_buf: [256]u8 = undefined;
    const raw_cmd = packet.decodeHex(hex_cmd, &cmd_buf) catch return writeStr(reply_buf, "E22");
    const cmd = std.mem.trim(u8, raw_cmd, " \t\r\n");

    var text_buf: [1024]u8 = undefined;
    const text = runCommand(cmd, debug_target, active_core, &text_buf) catch {
        return writeStr(reply_buf, "E01");
    };
    sink.emitConsoleText(text) catch return writeStr(reply_buf, "E01");
    return writeStr(reply_buf, "OK");
}

fn runCommand(
    cmd: []const u8,
    debug_target: types.DebugTarget,
    active_core: u8,
    out: []u8,
) (types.TargetError || error{BufferTooSmall})![]const u8 {
    if (std.ascii.eqlIgnoreCase(cmd, "reset")) {
        try debug_target.reset(false);
        return "Target reset and running\n";
    }
    if (std.ascii.eqlIgnoreCase(cmd, "reset halt") or std.ascii.eqlIgnoreCase(cmd, "reset init")) {
        try debug_target.reset(true);
        return "Target reset and halted\n";
    }
    if (std.ascii.eqlIgnoreCase(cmd, "halt")) {
        try debug_target.halt(active_core);
        return "Target halted\n";
    }
    if (std.ascii.eqlIgnoreCase(cmd, "info")) {
        return formatInfo(debug_target, active_core, out);
    }
    if (std.ascii.eqlIgnoreCase(cmd, "rtt")) {
        var rtt_buf: [256]u8 = undefined;
        const status = debug_target.rttStatus(&rtt_buf);
        return std.fmt.bufPrint(out, "{s}\n", .{status}) catch error.BufferTooSmall;
    }
    if (std.ascii.eqlIgnoreCase(cmd, "reg")) {
        return formatRegs(debug_target, active_core, out);
    }
    if (cmd.len == 0 or std.ascii.eqlIgnoreCase(cmd, "help")) {
        return "Commands: reset, reset halt, halt, info, rtt, reg, help\n";
    }
    return std.fmt.bufPrint(
        out,
        "Unknown monitor command: {s}\n",
        .{cmd},
    ) catch error.BufferTooSmall;
}

fn formatInfo(debug_target: types.DebugTarget, active_core: u8, out: []u8) error{BufferTooSmall}![]const u8 {
    const info = target.forDevice(debug_target.deviceId());
    const state_str: []const u8 = if (debug_target.isHalted(active_core)) "halted" else "running";
    return std.fmt.bufPrint(
        out,
        "target={s} part={s} cores={d} active_core={d} ({s}) nv=0x{x:0>8}+0x{x} sram=0x{x:0>8}+0x{x}\n",
        .{
            info.name,
            info.part_number,
            info.core_count,
            active_core,
            state_str,
            info.code_nv.base,
            info.code_nv.size,
            info.sram_work_area.base,
            info.sram_total_bytes,
        },
    ) catch error.BufferTooSmall;
}

fn formatRegs(
    debug_target: types.DebugTarget,
    active_core: u8,
    out: []u8,
) (types.TargetError || error{BufferTooSmall})![]const u8 {
    var pos: usize = 0;
    const names = [_][]const u8{
        "r0",   "r1", "r2",  "r3",  "r4",  "r5", "r6", "r7",
        "r8",   "r9", "r10", "r11", "r12", "sp", "lr", "pc",
        "xpsr",
    };
    for (names, 0..) |name, idx| {
        const val: u32 = @truncate(try debug_target.readReg(active_core, @intCast(idx)));
        const sep: u8 = if ((idx % 4) == 3 or idx + 1 == names.len) '\n' else ' ';
        const chunk = std.fmt.bufPrint(out[pos..], "{s}=0x{x:0>8}{c}", .{ name, val, sep }) catch
            return error.BufferTooSmall;
        pos += chunk.len;
    }
    return out[0..pos];
}

fn writeStr(buf: []u8, s: []const u8) []const u8 {
    @memcpy(buf[0..s.len], s);
    return buf[0..s.len];
}

test "monitor executes reset halt, halt, info, rtt, reg, and unknown commands with O<hex> + OK" {
    const mock = @import("mock.zig");
    var mt = mock.MockDebugTarget.init(.ra8d2);
    mt.regs[0][types.reg.pc] = 0x0200_0400;
    mt.regs[0][types.reg.sp] = 0x2201_0000;

    const Capture = struct {
        buf: [1024]u8 = undefined,
        len: usize = 0,
        packets: usize = 0,

        fn emit(ptr: *anyopaque, payload: []const u8) error{BufferTooSmall}!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (payload.len == 0 or payload[0] != 'O') return error.BufferTooSmall;
            const decoded = packet.decodeHex(payload[1..], self.buf[self.len..]) catch
                return error.BufferTooSmall;
            self.len += decoded.len;
            self.packets += 1;
        }
        fn sink(self: *@This()) OutputSink {
            return .{ .ptr = self, .emitFn = emit };
        }
        fn text(self: *const @This()) []const u8 {
            return self.buf[0..self.len];
        }
        fn resetCap(self: *@This()) void {
            self.len = 0;
            self.packets = 0;
        }
    };

    var cap = Capture{};
    var reply: [32]u8 = undefined;
    var hex_buf: [128]u8 = undefined;

    const r1 = execute(try packet.encodeHex("reset halt", &hex_buf), mt.target(), 0, cap.sink(), &reply);
    try std.testing.expectEqualStrings("OK", r1);
    try std.testing.expectEqual(@as(usize, 1), cap.packets);
    try std.testing.expectEqualStrings("Target reset and halted\n", cap.text());
    try std.testing.expectEqual(@as(u32, 1), mt.reset_halt_count);

    cap.resetCap();
    const r2 = execute(try packet.encodeHex("info", &hex_buf), mt.target(), 0, cap.sink(), &reply);
    try std.testing.expectEqualStrings("OK", r2);
    try std.testing.expect(std.mem.indexOf(u8, cap.text(), "target=ra8d2") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap.text(), "R7KA8D2KFLCAC") != null);

    cap.resetCap();
    const r3 = execute(try packet.encodeHex("rtt", &hex_buf), mt.target(), 0, cap.sink(), &reply);
    try std.testing.expectEqualStrings("OK", r3);
    try std.testing.expect(std.mem.indexOf(u8, cap.text(), "RTT:") != null);

    cap.resetCap();
    mt.regs[0][types.reg.pc] = 0x0200_0400;
    const r4 = execute(try packet.encodeHex("reg", &hex_buf), mt.target(), 0, cap.sink(), &reply);
    try std.testing.expectEqualStrings("OK", r4);
    try std.testing.expect(std.mem.indexOf(u8, cap.text(), "pc=0x02000400") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap.text(), "sp=0x22010000") != null);

    cap.resetCap();
    const r5 = execute(try packet.encodeHex("bogus", &hex_buf), mt.target(), 0, cap.sink(), &reply);
    try std.testing.expectEqualStrings("OK", r5);
    try std.testing.expect(std.mem.indexOf(u8, cap.text(), "Unknown monitor command") != null);
}
