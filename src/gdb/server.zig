//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Transport-agnostic GDB RSP session runner over an explicit `ByteStream`
//! interface (zero OS socket syscalls inside core `ra8_probe`). Handles wire
//! framing, ACK/NACK retransmission, `QStartNoAckMode`, `0x03` Ctrl-C, and
//! concurrent async halt polling during `c`/`vCont;c`.

const std = @import("std");
const safety = @import("../safety.zig");
const target_mod = @import("../target.zig");
const dispatch = @import("dispatch.zig");
const mock = @import("mock.zig");
const monitor = @import("monitor.zig");
const packet = @import("packet.zig");
const types = @import("types.zig");

pub const StreamError = error{
    EndOfStream,
    IoError,
    Disconnected,
    Timeout,
};

/// Abstract full-duplex byte stream implemented by `src/host/tcp.zig` adapters
/// and in-memory test mocks.
pub const ByteStream = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        read: *const fn (*anyopaque, []u8) StreamError!usize,
        readTimeout: ?*const fn (*anyopaque, []u8, u32) StreamError!usize = null,
        writeAll: *const fn (*anyopaque, []const u8) StreamError!void,
        close: *const fn (*anyopaque) void,
    };

    pub fn read(self: ByteStream, buf: []u8) StreamError!usize {
        return self.vtable.read(self.ptr, buf);
    }
    pub fn readTimeout(self: ByteStream, buf: []u8, timeout_ms: u32) StreamError!usize {
        if (self.vtable.readTimeout) |func| return func(self.ptr, buf, timeout_ms);
        return self.vtable.read(self.ptr, buf);
    }
    pub fn writeAll(self: ByteStream, data: []const u8) StreamError!void {
        return self.vtable.writeAll(self.ptr, data);
    }
    pub fn close(self: ByteStream) void {
        self.vtable.close(self.ptr);
    }
};

const default_poll_timeout_ms: u32 = 10;

/// Run one complete GDB RSP client session over `stream` until `D`, `k`, or EOF.
pub fn serveConnection(
    allocator: std.mem.Allocator,
    stream: ByteStream,
    debug_target: types.DebugTarget,
    policy: safety.Policy,
) StreamError!void {
    var disp = dispatch.Dispatcher.init(allocator, debug_target, policy);
    defer disp.deinit();

    var decoder = packet.FrameDecoder{};
    var rx_buf: [512]u8 = undefined;
    var reply_buf: [packet.max_packet_size]u8 = undefined;
    var last_tx_buf: [packet.max_packet_size + 8]u8 = undefined;
    var last_tx_len: usize = 0;

    const StreamSink = struct {
        out_stream: ByteStream,
        err: ?StreamError = null,

        fn emit(ptr: *anyopaque, payload: []const u8) error{BufferTooSmall}!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            var frame: [packet.max_packet_size + 8]u8 = undefined;
            const wired = packet.formatPacket(payload, &frame) catch return error.BufferTooSmall;
            self.out_stream.writeAll(wired) catch |e| {
                self.err = e;
                return error.BufferTooSmall;
            };
        }
        fn sink(self: *@This()) monitor.OutputSink {
            return .{ .ptr = self, .emitFn = emit };
        }
    };
    var out_sink = StreamSink{ .out_stream = stream };

    while (true) {
        if (disp.isRunning()) {
            if (disp.pollStop(out_sink.sink(), &reply_buf)) |stop_reply| {
                if (out_sink.err) |e| return e;
                const wired = packet.formatPacket(stop_reply, &last_tx_buf) catch continue;
                last_tx_len = wired.len;
                try stream.writeAll(wired);
                continue;
            }
            if (out_sink.err) |e| return e;
        }

        const n = (if (disp.isRunning())
            stream.readTimeout(&rx_buf, default_poll_timeout_ms)
        else
            stream.read(&rx_buf)) catch |err| switch (err) {
            error.Timeout => continue,
            error.EndOfStream => return,
            else => return err,
        };
        if (n == 0) return;

        for (rx_buf[0..n]) |byte| {
            switch (decoder.feed(byte)) {
                .none, .ack => {},
                .nack => {
                    if (!disp.no_ack_mode and last_tx_len > 0) {
                        try stream.writeAll(last_tx_buf[0..last_tx_len]);
                    }
                },
                .bad_checksum, .overflow => {
                    if (!disp.no_ack_mode) try stream.writeAll(&.{packet.nack_byte});
                },
                .interrupt => {
                    const stop_reply = disp.handleInterrupt(&reply_buf);
                    const wired = packet.formatPacket(stop_reply, &last_tx_buf) catch continue;
                    last_tx_len = wired.len;
                    try stream.writeAll(wired);
                },
                .packet => |payload| {
                    if (!disp.no_ack_mode) try stream.writeAll(&.{packet.ack_byte});
                    const res = disp.handlePacket(payload, out_sink.sink(), &reply_buf);
                    if (out_sink.err) |e| return e;
                    if (!res.no_reply) {
                        const wired = packet.formatPacket(res.reply, &last_tx_buf) catch continue;
                        last_tx_len = wired.len;
                        try stream.writeAll(wired);
                    }
                    if (res.close_session) return;
                },
            }
        }
    }
}

/// Deterministic in-memory `ByteStream` for wire-level GDB RSP server tests.
pub const MockByteStream = struct {
    rx: [4096]u8 = undefined,
    rx_head: usize = 0,
    rx_tail: usize = 0,
    tx: [8192]u8 = undefined,
    tx_len: usize = 0,
    closed: bool = false,
    /// Optional read chunk cap (0 = deliver all available bytes at once).
    max_read_chunk: usize = 0,
    /// Number of `readTimeout` calls that return `error.Timeout` before reading.
    timeouts_before_rx: u32 = 0,
    timeout_count: u32 = 0,

    pub fn feedRaw(self: *MockByteStream, bytes: []const u8) error{BufferFull}!void {
        if (self.rx_tail + bytes.len > self.rx.len) return error.BufferFull;
        @memcpy(self.rx[self.rx_tail .. self.rx_tail + bytes.len], bytes);
        self.rx_tail += bytes.len;
    }

    pub fn feedPacket(self: *MockByteStream, payload: []const u8) error{BufferFull}!void {
        var frame: [packet.max_packet_size + 8]u8 = undefined;
        const wired = packet.formatPacket(payload, &frame) catch return error.BufferFull;
        try self.feedRaw(wired);
    }

    pub fn sent(self: *const MockByteStream) []const u8 {
        return self.tx[0..self.tx_len];
    }

    pub fn stream(self: *MockByteStream) ByteStream {
        return .{ .ptr = self, .vtable = &.{
            .read = readImpl,
            .readTimeout = readTimeoutImpl,
            .writeAll = writeAllImpl,
            .close = closeImpl,
        } };
    }

    fn readImpl(ptr: *anyopaque, buf: []u8) StreamError!usize {
        const self: *MockByteStream = @ptrCast(@alignCast(ptr));
        if (self.closed) return error.Disconnected;
        const avail = self.rx_tail - self.rx_head;
        if (avail == 0) return error.EndOfStream;
        const limit = if (self.max_read_chunk > 0) @min(self.max_read_chunk, buf.len) else buf.len;
        const n = @min(avail, limit);
        @memcpy(buf[0..n], self.rx[self.rx_head .. self.rx_head + n]);
        self.rx_head += n;
        return n;
    }

    fn readTimeoutImpl(ptr: *anyopaque, buf: []u8, _: u32) StreamError!usize {
        const self: *MockByteStream = @ptrCast(@alignCast(ptr));
        if (self.closed) return error.Disconnected;
        if (self.timeouts_before_rx > 0) {
            self.timeouts_before_rx -= 1;
            self.timeout_count += 1;
            return error.Timeout;
        }
        return readImpl(ptr, buf);
    }

    fn writeAllImpl(ptr: *anyopaque, data: []const u8) StreamError!void {
        const self: *MockByteStream = @ptrCast(@alignCast(ptr));
        if (self.closed) return error.Disconnected;
        if (self.tx_len + data.len > self.tx.len) return error.IoError;
        @memcpy(self.tx[self.tx_len .. self.tx_len + data.len], data);
        self.tx_len += data.len;
    }

    fn closeImpl(ptr: *anyopaque) void {
        @as(*MockByteStream, @ptrCast(@alignCast(ptr))).closed = true;
    }
};

test "serveConnection handles ACK, NACK retransmit, QStartNoAckMode, Ctrl-C, and detach" {
    var mt = mock.MockDebugTarget.init(.ra8d2);
    var io_mock = MockByteStream{};

    try io_mock.feedRaw("$?#00");
    try io_mock.feedPacket("?");
    try io_mock.feedRaw("-");
    try io_mock.feedPacket("QStartNoAckMode");
    try io_mock.feedPacket("c");
    try io_mock.feedRaw(&.{packet.ctrl_c});
    try io_mock.feedPacket("D");

    try serveConnection(std.testing.allocator, io_mock.stream(), mt.target(), .{});

    const wire = io_mock.sent();
    try std.testing.expect(std.mem.startsWith(u8, wire, "-+$T05thread:1;#"));
    try std.testing.expect(std.mem.indexOf(u8, wire, "$OK#9a$T02thread:1;#") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "$OK#9a"));
    try std.testing.expect(mt.detached);
}

test "serveConnection polls async FPB breakpoint, DWT watchpoint, and semihosting while running" {
    // 1. Async FPB hardware breakpoint hit after 3 poll cycles during `c`.
    {
        var mt = mock.MockDebugTarget.init(.ra8d2);
        mt.scheduleAsyncStop(0, 3, .{ .sig = types.signal.trap, .thread_id = 1, .hwbreak = true });
        var io_mock = MockByteStream{ .max_read_chunk = 8, .timeouts_before_rx = 10 };
        try io_mock.feedPacket("QStartNoAckMode");
        try io_mock.feedPacket("c");
        try io_mock.feedPacket("D");
        try serveConnection(std.testing.allocator, io_mock.stream(), mt.target(), .{});
        const wire = io_mock.sent();
        try std.testing.expect(std.mem.indexOf(u8, wire, "$T05hwbreak:;thread:1;#") != null);
        try std.testing.expect(io_mock.timeout_count >= 2);
    }

    // 2. Async DWT write watchpoint hit on CPU1 during `vCont;c:2`.
    {
        var mt = mock.MockDebugTarget.init(.ra8p1);
        mt.scheduleAsyncStop(1, 2, .{
            .sig = types.signal.trap,
            .thread_id = 2,
            .watch_kind = .write,
            .watch_addr = 0x2200_0040,
        });
        var io_mock = MockByteStream{ .max_read_chunk = 16, .timeouts_before_rx = 10 };
        try io_mock.feedPacket("QStartNoAckMode");
        try io_mock.feedPacket("vCont;c:2");
        try io_mock.feedPacket("D");
        try serveConnection(std.testing.allocator, io_mock.stream(), mt.target(), .{});
        const wire = io_mock.sent();
        try std.testing.expect(std.mem.indexOf(u8, wire, "$T05thread:2;watch:22000040;#") != null);
    }

    // 3. Semihosting enabled via monitor: services BKPT 0xAB SYS_WRITE0 and resumes until Ctrl-C.
    {
        var mt = mock.MockDebugTarget.init(.ra8d2);
        mt.nv[0x100] = 0xAB;
        mt.nv[0x101] = 0xBE;
        @memcpy(mt.sram[0x30 .. 0x30 + 5], "semi\x00");
        mt.regs[0][types.reg.pc] = mt.nv_base + 0x100;
        mt.regs[0][types.reg.r0] = 0x04; // SYS_WRITE0
        mt.regs[0][1] = mt.sram_base + 0x30;
        mt.scheduleAsyncStop(0, 1, .{ .sig = types.signal.trap, .thread_id = 1, .swbreak = true });

        var io_mock = MockByteStream{ .max_read_chunk = 1, .timeouts_before_rx = 4 };
        var hex_buf: [64]u8 = undefined;
        var enc_buf: [64]u8 = undefined;
        const mon_sh = try std.fmt.bufPrint(&hex_buf, "qRcmd,{s}", .{try packet.encodeHex("semihosting enable", &enc_buf)});
        try io_mock.feedPacket("QStartNoAckMode");
        try io_mock.feedPacket(mon_sh);
        try io_mock.feedPacket("c");
        try io_mock.feedRaw(&.{packet.ctrl_c});
        try io_mock.feedPacket("D");
        try serveConnection(std.testing.allocator, io_mock.stream(), mt.target(), .{});
        const wire = io_mock.sent();
        // Hex encoding of "semi" is 73656d69.
        try std.testing.expect(std.mem.indexOf(u8, wire, "$O73656d69#") != null);
        try std.testing.expect(std.mem.indexOf(u8, wire, "$T02thread:1;#") != null);
        try std.testing.expectEqual(@as(u64, mt.nv_base + 0x102), mt.regs[0][types.reg.pc]);
    }
}

test "serveConnection verifies g/G, 64-bit VFP P/p, Z0..Z4, kill, and all 4 board targets" {
    const cases = [_]struct {
        board: []const u8,
        expected_threads: []const u8,
        expected_vpr: bool,
        safe_nv_addr_hex: []const u8,
        fenced_addr_hex: []const u8,
    }{
        .{ .board = "ek-ra8d2", .expected_threads = "$m1,2#", .expected_vpr = true, .safe_nv_addr_hex = "2000000", .fenced_addr_hex = "2e076a0" },
        .{ .board = "ek-ra8p1", .expected_threads = "$m1,2#", .expected_vpr = true, .safe_nv_addr_hex = "2000000", .fenced_addr_hex = "2e076a0" },
        .{ .board = "fpb-ra8e1", .expected_threads = "$m1#", .expected_vpr = true, .safe_nv_addr_hex = "2000000", .fenced_addr_hex = "300a100" },
        .{ .board = "fpb-ra4t1", .expected_threads = "$m1#", .expected_vpr = false, .safe_nv_addr_hex = "0", .fenced_addr_hex = "100a100" },
    };

    for (cases) |tc| {
        const info = target_mod.byName(tc.board).?;
        var mt = mock.MockDebugTarget.init(info.id);
        var io_mock = MockByteStream{};

        try io_mock.feedPacket("QStartNoAckMode");
        try io_mock.feedPacket("qfThreadInfo");
        try io_mock.feedPacket("qXfer:features:read:target.xml:0,fff");
        try io_mock.feedPacket("qXfer:memory-map:read::0,fff");
        try io_mock.feedPacket("P17=efcdab8967452301");
        try io_mock.feedPacket("p17");
        try io_mock.feedPacket("g");
        try io_mock.feedPacket("Z1,2000100,2");

        var pkt_buf: [64]u8 = undefined;
        try io_mock.feedPacket(try std.fmt.bufPrint(&pkt_buf, "vFlashWrite:{s}:\x00\x01\x02\x03", .{tc.fenced_addr_hex}));
        try io_mock.feedPacket(try std.fmt.bufPrint(&pkt_buf, "vFlashErase:{s},20", .{tc.safe_nv_addr_hex}));
        try io_mock.feedPacket(try std.fmt.bufPrint(&pkt_buf, "vFlashWrite:{s}:\xaa\xbb\xcc\xdd", .{tc.safe_nv_addr_hex}));
        try io_mock.feedPacket("vFlashDone");
        try io_mock.feedPacket("k");

        try serveConnection(std.testing.allocator, io_mock.stream(), mt.target(), .{});

        const wire = io_mock.sent();
        try std.testing.expect(std.mem.indexOf(u8, wire, tc.expected_threads) != null);
        try std.testing.expectEqual(tc.expected_vpr, std.mem.indexOf(u8, wire, "name=\"vpr\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, wire, "$efcdab8967452301#") != null);
        try std.testing.expect(std.mem.indexOf(u8, wire, "$E0D#") != null);
        try std.testing.expectEqual(@as(u64, 0x0123_4567_89AB_CDEF), mt.regs[0][types.reg.d0]);
        try std.testing.expectEqual(@as(u32, 1), mt.flash_erase_count);
        try std.testing.expectEqual(@as(u32, 1), mt.flash_write_count);
        try std.testing.expectEqualSlices(u8, &.{ 0xAA, 0xBB, 0xCC, 0xDD }, mt.nv[0..4]);
        try std.testing.expect(mt.killed);
    }
}
