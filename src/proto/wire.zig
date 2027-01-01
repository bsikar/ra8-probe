//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Packet transport bridge adapting `transport.UsbBulkDevice` and deterministic
//! mock packet transcripts for CMSIS-DAP and J-Link OB protocol codecs.

const std = @import("std");
const transport = @import("../transport.zig");
const swd_types = @import("../swd/types.zig");

pub const PacketError = error{
    TransferFailed,
    Timeout,
    Stall,
    Disconnected,
    BufferTooSmall,
    ShortResponse,
};

pub const PacketTransport = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        write: *const fn (ptr: *anyopaque, data: []const u8, timeout_ms: u32) PacketError!usize,
        read: *const fn (ptr: *anyopaque, buf: []u8, timeout_ms: u32) PacketError!usize,
        max_packet_size: *const fn (ptr: *anyopaque) u16,
    };

    pub fn write(self: PacketTransport, data: []const u8, timeout_ms: u32) PacketError!usize {
        return self.vtable.write(self.ptr, data, timeout_ms);
    }

    pub fn read(self: PacketTransport, buf: []u8, timeout_ms: u32) PacketError!usize {
        return self.vtable.read(self.ptr, buf, timeout_ms);
    }

    pub fn maxPacketSize(self: PacketTransport) u16 {
        return self.vtable.max_packet_size(self.ptr);
    }
};

pub fn mapPacketError(err: PacketError) swd_types.SwdError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.Disconnected => error.Disconnected,
        error.ShortResponse => error.ProtocolError,
        error.TransferFailed, error.Stall, error.BufferTooSmall => error.TransportIo,
    };
}

pub fn mapUsbError(err: transport.UsbError) PacketError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.Stall => error.Stall,
        error.Disconnected => error.Disconnected,
        else => error.TransferFailed,
    };
}

pub fn checkAck(ack: swd_types.Ack) swd_types.SwdError!void {
    return switch (ack) {
        .ok => {},
        .wait => error.AckWait,
        .fault => error.AckFault,
        _ => error.ProtocolError,
    };
}

/// Adapts a `transport.UsbBulkDevice` endpoint pair to `PacketTransport`.
pub const BulkPacketAdapter = struct {
    device: transport.UsbBulkDevice,
    ep_in: u8,
    ep_out: u8,

    pub fn packetTransport(self: *BulkPacketAdapter) PacketTransport {
        return .{
            .ptr = self,
            .vtable = &.{
                .write = writeFn,
                .read = readFn,
                .max_packet_size = mpsFn,
            },
        };
    }

    fn writeFn(ptr: *anyopaque, data: []const u8, timeout_ms: u32) PacketError!usize {
        const self: *BulkPacketAdapter = @ptrCast(@alignCast(ptr));
        return self.device.bulkWrite(self.ep_out, data, timeout_ms) catch |e| mapUsbError(e);
    }

    fn readFn(ptr: *anyopaque, buf: []u8, timeout_ms: u32) PacketError!usize {
        const self: *BulkPacketAdapter = @ptrCast(@alignCast(ptr));
        return self.device.bulkRead(self.ep_in, buf, timeout_ms) catch |e| mapUsbError(e);
    }

    fn mpsFn(ptr: *anyopaque) u16 {
        const self: *BulkPacketAdapter = @ptrCast(@alignCast(ptr));
        return self.device.maxPacketSize(self.ep_in);
    }
};

pub const MockRxStep = union(enum) {
    bytes: []const u8,
    err: PacketError,
};

/// Deterministic in-memory packet transcript used by protocol unit tests.
pub const MockPacketTransport = struct {
    mps: u16 = 64,
    rx_steps: []const MockRxStep = &.{},
    rx_index: usize = 0,
    tx_log: [32][512]u8 = undefined,
    tx_lens: [32]usize = @splat(0),
    tx_count: usize = 0,

    pub fn transport(self: *MockPacketTransport) PacketTransport {
        return .{
            .ptr = self,
            .vtable = &.{
                .write = writeFn,
                .read = readFn,
                .max_packet_size = mpsFn,
            },
        };
    }

    pub fn txPacket(self: *const MockPacketTransport, index: usize) []const u8 {
        return self.tx_log[index][0..self.tx_lens[index]];
    }

    fn writeFn(ptr: *anyopaque, data: []const u8, _: u32) PacketError!usize {
        const self: *MockPacketTransport = @ptrCast(@alignCast(ptr));
        if (self.tx_count >= self.tx_log.len or data.len > self.tx_log[0].len) {
            return error.BufferTooSmall;
        }
        @memcpy(self.tx_log[self.tx_count][0..data.len], data);
        self.tx_lens[self.tx_count] = data.len;
        self.tx_count += 1;
        return data.len;
    }

    fn readFn(ptr: *anyopaque, buf: []u8, _: u32) PacketError!usize {
        const self: *MockPacketTransport = @ptrCast(@alignCast(ptr));
        if (self.rx_index >= self.rx_steps.len) return error.Timeout;
        const step = self.rx_steps[self.rx_index];
        self.rx_index += 1;
        switch (step) {
            .err => |e| return e,
            .bytes => |src| {
                if (src.len > buf.len) return error.BufferTooSmall;
                @memcpy(buf[0..src.len], src);
                return src.len;
            },
        }
    }

    fn mpsFn(ptr: *anyopaque) u16 {
        const self: *MockPacketTransport = @ptrCast(@alignCast(ptr));
        return self.mps;
    }
};

test "checkAck and error mappers translate wire statuses to swd_types.SwdError" {
    try checkAck(.ok);
    try std.testing.expectError(error.AckWait, checkAck(.wait));
    try std.testing.expectError(error.AckFault, checkAck(.fault));
    try std.testing.expectError(error.ProtocolError, checkAck(swd_types.Ack.fromBits(0b111)));
    try std.testing.expectEqual(swd_types.SwdError.Timeout, mapPacketError(error.Timeout));
    try std.testing.expectEqual(swd_types.SwdError.Disconnected, mapPacketError(error.Disconnected));
}

test "MockPacketTransport records outgoing packets and replays responses" {
    const steps = [_]MockRxStep{
        .{ .bytes = &.{ 0x00, 0x02, 0x40, 0x00 } },
        .{ .err = error.Timeout },
    };
    var mock = MockPacketTransport{ .rx_steps = &steps };
    const xfer = mock.transport();

    _ = try xfer.write(&.{ 0x00, 0xFF }, 100);
    var rx: [16]u8 = undefined;
    const n = try xfer.read(&rx, 100);
    try std.testing.expectEqual(@as(usize, 4), n);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0xFF }, mock.txPacket(0));
    try std.testing.expectError(error.Timeout, xfer.read(&rx, 100));
}
