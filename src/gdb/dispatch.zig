//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Core GDB Remote Serial Protocol (RSP) command dispatcher over
//! `types.DebugTarget` (`g`/`G`, `p`/`P`, `m`/`M`, `X`, `c`/`s`/`vCont`,
//! `Z0..Z4`/`z0..z4`, `?`, `k`, `D`, `qSupported`, `qAttached`, `qXfer`,
//! `vFlash*`, `qRcmd`), including async halt polling and ARM semihosting.

const std = @import("std");
const safety = @import("../safety.zig");
const memory_map = @import("memory_map.zig");
const mock = @import("mock.zig");
const monitor = @import("monitor.zig");
const packet = @import("packet.zig");
const semihosting = @import("semihosting.zig");
const target_xml = @import("target_xml.zig");
const threads = @import("threads.zig");
const types = @import("types.zig");
const vflash = @import("vflash.zig");

pub const DebugTarget = types.DebugTarget;
pub const MockDebugTarget = mock.MockDebugTarget;

pub const DispatchResult = struct {
    reply: []const u8 = "",
    close_session: bool = false,
    no_reply: bool = false,
};

const supported_reply =
    "PacketSize=1000;QStartNoAckMode+;qXfer:features:read+;qXfer:memory-map:read+;" ++
    "vContSupported+;swbreak+;hwbreak+";

/// Stateful per-connection GDB RSP command dispatcher.
pub const Dispatcher = struct {
    debug_target: types.DebugTarget,
    thread_state: threads.ThreadState,
    flash: vflash.FlashSession,
    last_stop: types.StopReason = .{ .sig = types.signal.trap, .thread_id = 1 },
    no_ack_mode: bool = false,
    running_cores: u2 = 0,
    semihosting_enabled: bool = false,

    pub fn init(allocator: std.mem.Allocator, debug_target: types.DebugTarget, policy: safety.Policy) Dispatcher {
        const dev = debug_target.deviceId();
        return .{
            .debug_target = debug_target,
            .thread_state = threads.ThreadState.init(dev),
            .flash = vflash.FlashSession.init(allocator, dev, policy),
        };
    }

    pub fn deinit(self: *Dispatcher) void {
        self.flash.deinit();
    }

    pub fn isRunning(self: *const Dispatcher) bool {
        return self.running_cores != 0;
    }

    /// Poll running core(s) for asynchronous hardware breakpoint, watchpoint,
    /// `BKPT`, semihosting, or fault stops. Returns a formatted `T05...` stop
    /// reply when a core halts, or `null` if still running.
    pub fn pollStop(self: *Dispatcher, sink: monitor.OutputSink, out: []u8) ?[]const u8 {
        if (self.running_cores == 0) return null;
        var core: u8 = 0;
        while (core < self.thread_state.core_count) : (core += 1) {
            const bit: u2 = @as(u2, 1) << @intCast(core);
            if ((self.running_cores & bit) == 0) continue;
            const stop = self.debug_target.pollStop(core) orelse continue;

            if (self.semihosting_enabled) {
                switch (semihosting.tryHandle(self.debug_target, core, sink)) {
                    .resumed => continue,
                    .exited => {
                        self.running_cores = 0;
                        self.last_stop = .{ .sig = types.signal.trap, .thread_id = core + 1 };
                        self.thread_state.stop_thread = core + 1;
                        self.thread_state.general_thread = core + 1;
                        return self.last_stop.formatReply(out) catch copyOut(out, "S05");
                    },
                    .not_semihosting => {},
                }
            }

            self.running_cores = 0;
            self.last_stop = stop;
            self.thread_state.stop_thread = stop.thread_id;
            self.thread_state.general_thread = stop.thread_id;
            return stop.formatReply(out) catch copyOut(out, "S05");
        }
        return null;
    }

    /// Handle an out-of-band `0x03` Ctrl-C interrupt by halting the active core.
    pub fn handleInterrupt(self: *Dispatcher, out: []u8) []const u8 {
        self.running_cores = 0;
        const core = self.thread_state.activeCoreIndex();
        self.debug_target.halt(core) catch {};
        self.last_stop = .{ .sig = types.signal.int, .thread_id = core + 1 };
        self.thread_state.stop_thread = core + 1;
        return self.last_stop.formatReply(out) catch copyOut(out, "S02");
    }

    /// Dispatch a single decoded RSP packet payload and format its reply.
    pub fn handlePacket(self: *Dispatcher, payload: []const u8, sink: monitor.OutputSink, out: []u8) DispatchResult {
        if (payload.len == 0) return .{ .reply = "" };
        return switch (payload[0]) {
            '?' => .{ .reply = self.last_stop.formatReply(out) catch copyOut(out, "S05") },
            'g' => .{ .reply = self.handleReadRegs(out) },
            'G' => .{ .reply = self.handleWriteRegs(payload[1..], out) },
            'p' => .{ .reply = self.handleReadReg(payload[1..], out) },
            'P' => .{ .reply = self.handleWriteReg(payload[1..], out) },
            'm' => .{ .reply = self.handleReadMem(payload[1..], out) },
            'M' => .{ .reply = self.handleWriteMem(payload[1..], out) },
            'X' => .{ .reply = self.handleWriteMemBin(payload[1..], out) },
            'c' => self.handleExec(.cont, payload[1..], sink, out),
            's' => self.handleExec(.step, payload[1..], sink, out),
            'Z' => .{ .reply = self.handleBreakpoint(true, payload[1..], out) },
            'z' => .{ .reply = self.handleBreakpoint(false, payload[1..], out) },
            'H' => .{ .reply = self.handleSelectThread(payload[1..], out) },
            'T' => .{ .reply = copyOut(out, if (self.thread_state.isAliveStr(payload[1..])) "OK" else "E01") },
            'D' => blk: {
                self.running_cores = 0;
                self.debug_target.detach();
                break :blk .{ .reply = copyOut(out, "OK"), .close_session = true };
            },
            'k' => blk: {
                self.running_cores = 0;
                self.debug_target.kill();
                break :blk .{ .reply = "", .close_session = true, .no_reply = true };
            },
            'q' => .{ .reply = self.handleQuery(payload, sink, out) },
            'Q' => .{ .reply = self.handleSetQuery(payload, out) },
            'v' => self.handleVCommand(payload, sink, out),
            else => .{ .reply = "" },
        };
    }

    fn handleReadRegs(self: *Dispatcher, out: []u8) []const u8 {
        const core = self.thread_state.activeCoreIndex();
        const total = @as(usize, types.reg.core_count) * 8;
        if (out.len < total) return copyOut(out, "E01");
        for (0..types.reg.core_count) |idx| {
            const val = self.debug_target.readReg(core, @intCast(idx)) catch return copyOut(out, "E01");
            const hex = packet.encodeU32LeHex(@truncate(val));
            @memcpy(out[idx * 8 .. (idx + 1) * 8], &hex);
        }
        return out[0..total];
    }

    fn handleWriteRegs(self: *Dispatcher, hex: []const u8, out: []u8) []const u8 {
        const core = self.thread_state.activeCoreIndex();
        if (hex.len < @as(usize, types.reg.core_count) * 8 or (hex.len % 8) != 0) return copyOut(out, "E16");
        for (0..types.reg.core_count) |idx| {
            const val = packet.decodeU32LeHex(hex[idx * 8 .. (idx + 1) * 8]) catch return copyOut(out, "E16");
            self.debug_target.writeReg(core, @intCast(idx), val) catch return copyOut(out, "E01");
        }
        return copyOut(out, "OK");
    }

    fn handleReadReg(self: *Dispatcher, arg: []const u8, out: []u8) []const u8 {
        const reg_u32 = packet.parseHexU32(arg) catch return copyOut(out, "E16");
        if (reg_u32 >= types.reg.total_count) return copyOut(out, "E16");
        const reg_id: u16 = @intCast(reg_u32);
        const width = types.reg.byteWidth(reg_id) orelse return copyOut(out, "E16");
        const val = self.debug_target.readReg(self.thread_state.activeCoreIndex(), reg_id) catch return copyOut(out, "E01");
        if (width == 8) {
            const hex = packet.encodeU64LeHex(val);
            return copyOut(out, &hex);
        }
        const hex = packet.encodeU32LeHex(@truncate(val));
        return copyOut(out, &hex);
    }

    fn handleWriteReg(self: *Dispatcher, arg: []const u8, out: []u8) []const u8 {
        const eq = std.mem.indexOfScalar(u8, arg, '=') orelse return copyOut(out, "E16");
        const reg_u32 = packet.parseHexU32(arg[0..eq]) catch return copyOut(out, "E16");
        if (reg_u32 >= types.reg.total_count) return copyOut(out, "E16");
        const reg_id: u16 = @intCast(reg_u32);
        const width = types.reg.byteWidth(reg_id) orelse return copyOut(out, "E16");
        const val_hex = arg[eq + 1 ..];
        const val: u64 = if (width == 8)
            packet.decodeU64LeHex(val_hex) catch return copyOut(out, "E16")
        else
            packet.decodeU32LeHex(val_hex) catch return copyOut(out, "E16");
        self.debug_target.writeReg(self.thread_state.activeCoreIndex(), reg_id, val) catch return copyOut(out, "E01");
        return copyOut(out, "OK");
    }

    fn handleReadMem(self: *Dispatcher, arg: []const u8, out: []u8) []const u8 {
        const comma = std.mem.indexOfScalar(u8, arg, ',') orelse return copyOut(out, "E16");
        const addr = packet.parseHexU32(arg[0..comma]) catch return copyOut(out, "E16");
        const len = packet.parseHexUsize(arg[comma + 1 ..]) catch return copyOut(out, "E16");
        if (len * 2 > out.len or len > packet.max_packet_size / 2) return copyOut(out, "E16");
        var raw: [packet.max_packet_size / 2]u8 = undefined;
        const core = self.thread_state.activeCoreIndex();
        self.debug_target.readMem(core, addr, raw[0..len]) catch return copyOut(out, "E0E");
        return packet.encodeHex(raw[0..len], out) catch copyOut(out, "E01");
    }

    fn handleWriteMem(self: *Dispatcher, arg: []const u8, out: []u8) []const u8 {
        const comma = std.mem.indexOfScalar(u8, arg, ',') orelse return copyOut(out, "E16");
        const colon = std.mem.indexOfScalarPos(u8, arg, comma + 1, ':') orelse return copyOut(out, "E16");
        const addr = packet.parseHexU32(arg[0..comma]) catch return copyOut(out, "E16");
        const len = packet.parseHexUsize(arg[comma + 1 .. colon]) catch return copyOut(out, "E16");
        if (len > packet.max_packet_size / 2) return copyOut(out, "E16");
        var raw: [packet.max_packet_size / 2]u8 = undefined;
        const data = packet.decodeHex(arg[colon + 1 ..], raw[0..len]) catch return copyOut(out, "E16");
        if (data.len != len) return copyOut(out, "E16");
        const core = self.thread_state.activeCoreIndex();
        self.debug_target.writeMem(core, addr, data) catch return copyOut(out, "E0E");
        return copyOut(out, "OK");
    }

    fn handleWriteMemBin(self: *Dispatcher, arg: []const u8, out: []u8) []const u8 {
        const comma = std.mem.indexOfScalar(u8, arg, ',') orelse return copyOut(out, "E16");
        const colon = std.mem.indexOfScalarPos(u8, arg, comma + 1, ':') orelse return copyOut(out, "E16");
        const addr = packet.parseHexU32(arg[0..comma]) catch return copyOut(out, "E16");
        const len = packet.parseHexUsize(arg[comma + 1 .. colon]) catch return copyOut(out, "E16");
        if (len == 0) return copyOut(out, "OK");
        if (len > packet.max_packet_size) return copyOut(out, "E16");
        var raw: [packet.max_packet_size]u8 = undefined;
        const data = packet.decodeBinary(arg[colon + 1 ..], raw[0..len]) catch return copyOut(out, "E16");
        if (data.len != len) return copyOut(out, "E16");
        const core = self.thread_state.activeCoreIndex();
        self.debug_target.writeMem(core, addr, data) catch return copyOut(out, "E0E");
        return copyOut(out, "OK");
    }

    fn handleExec(self: *Dispatcher, kind: threads.VContKind, arg: []const u8, sink: monitor.OutputSink, out: []u8) DispatchResult {
        const core = self.thread_state.continueCoreIndex();
        if (arg.len > 0) {
            const pc = packet.parseHexU32(arg) catch return .{ .reply = copyOut(out, "E16") };
            self.debug_target.writeReg(core, types.reg.pc, pc) catch return .{ .reply = copyOut(out, "E01") };
        }
        return self.execCore(kind, core, sink, out);
    }

    fn execCore(self: *Dispatcher, kind: threads.VContKind, core: u8, sink: monitor.OutputSink, out: []u8) DispatchResult {
        const tid = core + 1;
        switch (kind) {
            .step => {
                self.running_cores = 0;
                const stop = self.debug_target.step(core) catch return .{ .reply = copyOut(out, "E01") };
                self.last_stop = stop;
                self.thread_state.stop_thread = stop.thread_id;
                return .{ .reply = stop.formatReply(out) catch copyOut(out, "S05") };
            },
            .stop => {
                self.running_cores = 0;
                self.debug_target.halt(core) catch return .{ .reply = copyOut(out, "E01") };
                self.last_stop = .{ .sig = types.signal.int, .thread_id = tid };
                return .{ .reply = self.last_stop.formatReply(out) catch copyOut(out, "S02") };
            },
            .cont => {
                self.debug_target.resumeCore(core) catch return .{ .reply = copyOut(out, "E01") };
                self.running_cores |= (@as(u2, 1) << @intCast(core));
                if (self.pollStop(sink, out)) |reply| return .{ .reply = reply };
                return .{ .no_reply = true };
            },
        }
    }

    fn handleBreakpoint(self: *Dispatcher, insert: bool, arg: []const u8, out: []u8) []const u8 {
        const c1 = std.mem.indexOfScalar(u8, arg, ',') orelse return copyOut(out, "E16");
        const c2 = std.mem.indexOfScalarPos(u8, arg, c1 + 1, ',') orelse return copyOut(out, "E16");
        const code = packet.parseHexU32(arg[0..c1]) catch return copyOut(out, "E16");
        if (code > 255) return copyOut(out, "E16");
        const kind = types.BreakpointKind.fromCode(@intCast(code)) orelse return "";
        const addr = packet.parseHexU32(arg[c1 + 1 .. c2]) catch return copyOut(out, "E16");
        const len_end = std.mem.indexOfScalarPos(u8, arg, c2 + 1, ';') orelse arg.len;
        const len = packet.parseHexU32(arg[c2 + 1 .. len_end]) catch return copyOut(out, "E16");
        const core = self.thread_state.activeCoreIndex();
        const res = if (insert)
            self.debug_target.setBreakpoint(core, kind, addr, len)
        else
            self.debug_target.removeBreakpoint(core, kind, addr, len);
        res catch |err| return copyOut(out, if (err == error.BreakpointLimit) "E0C" else "E01");
        return copyOut(out, "OK");
    }

    fn handleSelectThread(self: *Dispatcher, arg: []const u8, out: []u8) []const u8 {
        if (arg.len < 2) return copyOut(out, "E16");
        const ok = switch (arg[0]) {
            'g' => self.thread_state.setGeneralThread(arg[1..]),
            'c' => self.thread_state.setContinueThread(arg[1..]),
            else => false,
        };
        return copyOut(out, if (ok) "OK" else "E16");
    }

    fn handleQuery(self: *Dispatcher, payload: []const u8, sink: monitor.OutputSink, out: []u8) []const u8 {
        if (std.mem.startsWith(u8, payload, "qSupported")) return copyOut(out, supported_reply);
        if (std.mem.eql(u8, payload, "qAttached")) return copyOut(out, "1");
        if (std.mem.eql(u8, payload, "qC")) return self.thread_state.formatCurrentThread(out) catch copyOut(out, "E01");
        if (std.mem.eql(u8, payload, "qfThreadInfo")) return self.thread_state.formatThreadInfoFirst(out) catch copyOut(out, "E01");
        if (std.mem.eql(u8, payload, "qsThreadInfo")) return threads.ThreadState.formatThreadInfoNext(out) catch copyOut(out, "E01");
        if (std.mem.startsWith(u8, payload, "qThreadExtraInfo,")) {
            const tid_str = payload["qThreadExtraInfo,".len..];
            const tid = packet.parseHexU32(tid_str) catch return copyOut(out, "E16");
            if (tid < 1 or tid > self.thread_state.core_count) return copyOut(out, "E16");
            return self.thread_state.formatExtraInfo(tid_str, self.debug_target.isHalted(@intCast(tid - 1)), out) catch copyOut(out, "E16");
        }
        if (std.mem.startsWith(u8, payload, "qRcmd,")) {
            const ctx = monitor.Context{
                .debug_target = self.debug_target,
                .thread_state = &self.thread_state,
                .semihosting_enabled = &self.semihosting_enabled,
            };
            return monitor.execute(payload["qRcmd,".len..], ctx, sink, out);
        }
        if (std.mem.startsWith(u8, payload, "qXfer:features:read:")) {
            const profile = target_xml.CoreProfile.forDeviceCore(self.debug_target.deviceId(), self.thread_state.activeCoreIndex());
            return target_xml.handleFeaturesRead(profile, payload["qXfer:features:read:".len..], out) catch copyOut(out, "E00");
        }
        if (std.mem.startsWith(u8, payload, "qXfer:memory-map:read:")) {
            return memory_map.handleRead(self.debug_target.deviceId(), payload["qXfer:memory-map:read:".len..], out) catch copyOut(out, "E00");
        }
        return "";
    }

    fn handleSetQuery(self: *Dispatcher, payload: []const u8, out: []u8) []const u8 {
        if (std.mem.eql(u8, payload, "QStartNoAckMode")) {
            self.no_ack_mode = true;
            return copyOut(out, "OK");
        }
        return "";
    }

    fn handleVCommand(self: *Dispatcher, payload: []const u8, sink: monitor.OutputSink, out: []u8) DispatchResult {
        if (std.mem.eql(u8, payload, "vCont?")) return .{ .reply = copyOut(out, "vCont;c;C;s;S;t") };
        if (std.mem.startsWith(u8, payload, "vCont;")) {
            var actions: [threads.max_vcont_actions]threads.VContAction = undefined;
            const parsed = threads.parseVCont(payload["vCont;".len..], &actions) catch return .{ .reply = copyOut(out, "E16") };
            const tid = parsed[0].thread_id orelse self.thread_state.general_thread;
            if (!self.thread_state.isValidThread(tid)) return .{ .reply = copyOut(out, "E16") };
            return self.execCore(parsed[0].kind, tid - 1, sink, out);
        }
        if (std.mem.startsWith(u8, payload, "vFlashErase:")) {
            const arg = payload["vFlashErase:".len..];
            const comma = std.mem.indexOfScalar(u8, arg, ',') orelse return .{ .reply = copyOut(out, "E16") };
            const addr = packet.parseHexU32(arg[0..comma]) catch return .{ .reply = copyOut(out, "E16") };
            const len = packet.parseHexU32(arg[comma + 1 ..]) catch return .{ .reply = copyOut(out, "E16") };
            self.flash.queueErase(addr, len) catch return .{ .reply = copyOut(out, "E0D") };
            return .{ .reply = copyOut(out, "OK") };
        }
        if (std.mem.startsWith(u8, payload, "vFlashWrite:")) {
            const arg = payload["vFlashWrite:".len..];
            const colon = std.mem.indexOfScalar(u8, arg, ':') orelse return .{ .reply = copyOut(out, "E16") };
            const addr = packet.parseHexU32(arg[0..colon]) catch return .{ .reply = copyOut(out, "E16") };
            var raw: [packet.max_packet_size]u8 = undefined;
            const data = packet.decodeBinary(arg[colon + 1 ..], &raw) catch return .{ .reply = copyOut(out, "E16") };
            self.flash.queueWrite(addr, data) catch return .{ .reply = copyOut(out, "E0D") };
            return .{ .reply = copyOut(out, "OK") };
        }
        if (std.mem.eql(u8, payload, "vFlashDone")) {
            self.flash.commit(self.debug_target) catch return .{ .reply = copyOut(out, "E0D") };
            return .{ .reply = copyOut(out, "OK") };
        }
        return .{ .reply = "" };
    }
};

fn copyOut(out: []u8, src: []const u8) []const u8 {
    @memcpy(out[0..src.len], src);
    return out[0..src.len];
}

test "Dispatcher runs full dual-core GDB session: attach, XML, vFlash+OTP fence, BP, step, threads, monitor" {
    var mt = MockDebugTarget.init(.ra8d2);
    var disp = Dispatcher.init(std.testing.allocator, mt.target(), .{});
    defer disp.deinit();

    const SinkCap = struct {
        buf: [512]u8 = undefined,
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
    var cap = SinkCap{};
    var out: [packet.max_packet_size]u8 = undefined;

    // 1. Attach, qSupported, QStartNoAckMode, target.xml, memory-map.
    try std.testing.expectEqualStrings("1", disp.handlePacket("qAttached", cap.sink(), &out).reply);
    try std.testing.expect(std.mem.indexOf(u8, disp.handlePacket("qSupported", cap.sink(), &out).reply, "vContSupported+") != null);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("QStartNoAckMode", cap.sink(), &out).reply);
    try std.testing.expect(disp.no_ack_mode);
    try std.testing.expectEqualStrings("T05thread:1;", disp.handlePacket("?", cap.sink(), &out).reply);
    try std.testing.expect(std.mem.indexOf(u8, disp.handlePacket("qXfer:features:read:target.xml:0,fff", cap.sink(), &out).reply, "org.gnu.gdb.arm.vfp") != null);
    try std.testing.expect(std.mem.indexOf(u8, disp.handlePacket("qXfer:memory-map:read::0,fff", cap.sink(), &out).reply, "start=\"0x2000000\"") != null);

    // 2. vFlash*: OTP refused by safety fence (0 hardware writes); valid Code MRAM commits.
    try std.testing.expectEqualStrings("E0D", disp.handlePacket("vFlashWrite:2e076a0:\x01\x02\x03\x04", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("E0D", disp.handlePacket("vFlashErase:2e076a0,40", cap.sink(), &out).reply);
    try std.testing.expectEqual(@as(u32, 0), mt.flash_write_count);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("vFlashErase:2000000,40", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("vFlashWrite:2000000:\xde\xad\xbe\xef", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("vFlashDone", cap.sink(), &out).reply);
    try std.testing.expectEqual(@as(u32, 1), mt.flash_erase_count);
    try std.testing.expectEqual(@as(u32, 1), mt.flash_write_count);
    try std.testing.expectEqualSlices(u8, &.{ 0xDE, 0xAD, 0xBE, 0xEF }, mt.nv[0..4]);

    // 3. Breakpoints/watchpoints (Z0..Z4 / z0..z4) and memory read/write (M/m/X).
    try std.testing.expectEqualStrings("OK", disp.handlePacket("Z1,2000100,2", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("Z2,22000010,4", cap.sink(), &out).reply);
    try std.testing.expectEqual(@as(usize, 2), mt.activeBreakpointCount());
    try std.testing.expectEqualStrings("OK", disp.handlePacket("z1,2000100,2", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("M22000000,4:11223344", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("11223344", disp.handlePacket("m22000000,4", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("X22000004,2:}\x04\x55", cap.sink(), &out).reply);
    try std.testing.expectEqualSlices(u8, &.{ '$', 0x55 }, mt.sram[4..6]);

    // 4. Dual-core thread switching, register read/write, and per-core vCont single-step.
    try std.testing.expectEqualStrings("m1,2", disp.handlePacket("qfThreadInfo", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("OK", disp.handlePacket("Hg2", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("QC2", disp.handlePacket("qC", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("00010c02", disp.handlePacket("pf", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("T05thread:2;", disp.handlePacket("vCont;s:2", cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("02010c02", disp.handlePacket("pf", cap.sink(), &out).reply);

    // 5. monitor reset halt via qRcmd + continue + Ctrl-C interrupt + Detach.
    var hex_buf: [64]u8 = undefined;
    const rcmd = try std.fmt.bufPrint(&hex_buf, "qRcmd,{s}", .{try packet.encodeHex("reset halt", out[0..32])});
    try std.testing.expectEqualStrings("OK", disp.handlePacket(rcmd, cap.sink(), &out).reply);
    try std.testing.expectEqualStrings("Target reset and halted\n", cap.buf[0..cap.len]);
    try std.testing.expect(disp.handlePacket("c", cap.sink(), &out).no_reply);
    try std.testing.expect(disp.isRunning());
    try std.testing.expectEqualStrings("T02thread:2;", disp.handleInterrupt(&out));
    try std.testing.expect(!disp.isRunning());
    const det = disp.handlePacket("D", cap.sink(), &out);
    try std.testing.expectEqualStrings("OK", det.reply);
    try std.testing.expect(det.close_session);
    try std.testing.expect(mt.detached);
}
