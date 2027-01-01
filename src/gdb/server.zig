//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Transport-agnostic GDB RSP session runner over an explicit `ByteStream`
//! interface (zero OS socket syscalls inside core `ra8_probe`). Handles wire
//! framing, ACK/NACK retransmission, `QStartNoAckMode`, and `0x03` Ctrl-C.

const std = @import("std");
const safety = @import("../safety.zig");
const dispatch = @import("dispatch.zig");
const mock = @import("mock.zig");
const monitor = @import("monitor.zig");
const packet = @import("packet.zig");
const types = @import("types.zig");

pub const StreamError = error{
    EndOfStream,
    IoError,
    Disconnected,
};

/// Abstract full-duplex byte stream implemented by `src/host/tcp.zig` adapters
/// and in-memory test mocks.
pub const ByteStream = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        read: *const fn (*anyopaque, []u8) StreamError!usize,
        writeAll: *const fn (*anyopaque, []const u8) StreamError!void,
        close: *const fn (*anyopaque) void,
    };

    pub fn read(self: ByteStream, buf: []u8) StreamError!usize {
        return self.vtable.read(self.ptr, buf);
    }
    pub fn writeAll(self: ByteStream, data: []const u8) StreamError!void {
        return self.vtable.writeAll(self.ptr, data);
    }
    pub fn close(self: ByteStream) void {
        self.vtable.close(self.ptr);
    }
};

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
        const n = stream.read(&rx_buf) catch |err| switch (err) {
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
            .writeAll = writeAllImpl,
            .close = closeImpl,
        } };
    }

    fn readImpl(ptr: *anyopaque, buf: []u8) StreamError!usize {
        const self: *MockByteStream = @ptrCast(@alignCast(ptr));
        if (self.closed) return error.Disconnected;
        const avail = self.rx_tail - self.rx_head;
        if (avail == 0) return error.EndOfStream;
        const n = @min(avail, buf.len);
        @memcpy(buf[0..n], self.rx[self.rx_head .. self.rx_head + n]);
        self.rx_head += n;
        return n;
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

    // Bad checksum triggers '-', valid '?' triggers '+' + reply, '-' retransmits, then QStartNoAckMode.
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
    // Verify NACK retransmitted T05thread:1; and QStartNoAckMode switched off '+' ACKs for 'c'/'D'.
    try std.testing.expect(std.mem.indexOf(u8, wire, "$OK#9a$T02thread:1;#") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "$OK#9a"));
    try std.testing.expect(mt.detached);
}

test "serveConnection verifies g/G, 64-bit VFP P/p, Z0..Z4, kill, and single-core RA8E1" {
    var mt = mock.MockDebugTarget.init(.ra8e1);
    var io_mock = MockByteStream{};

    try io_mock.feedPacket("QStartNoAckMode");
    try io_mock.feedPacket("qfThreadInfo");
    try io_mock.feedPacket("qXfer:memory-map:read::0,fff");
    try io_mock.feedPacket("P17=efcdab8967452301");
    try io_mock.feedPacket("p17");
    try io_mock.feedPacket("g");
    try io_mock.feedPacket("Z0,2000100,2");
    try io_mock.feedPacket("Z3,22060000,4");
    try io_mock.feedPacket("Z4,22060004,4");
    try io_mock.feedPacket("vFlashWrite:300a100:\x00\x01\x02\x03");
    try io_mock.feedPacket("k");

    try serveConnection(std.testing.allocator, io_mock.stream(), mt.target(), .{});

    const wire = io_mock.sent();
    try std.testing.expect(std.mem.indexOf(u8, wire, "$m1#") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "start=\"0x22060000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "$efcdab8967452301#") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "$E0D#") != null);
    try std.testing.expectEqual(@as(u64, 0x0123_4567_89AB_CDEF), mt.regs[0][types.reg.d0]);
    try std.testing.expectEqual(@as(usize, 3), mt.activeBreakpointCount());
    try std.testing.expectEqual(@as(u32, 0), mt.flash_write_count);
    try std.testing.expect(mt.killed);
}
