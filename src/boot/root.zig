//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Renesas RA8/RA4 Standard Boot Firmware protocol over USB-CDC and SCI UART.
//! Transport-agnostic protocol layer with zero direct OS I/O; host serial and
//! USB-CDC adapters inject `session.ByteStream` or wrap `transport.SerialPort`.

const std = @import("std");
const transport = @import("../transport.zig");

pub const framing = @import("framing.zig");
pub const dlm = @import("dlm.zig");
pub const commands = @import("commands.zig");
pub const session = @import("session.zig");
pub const mock_rom = @import("mock_rom.zig");

pub const PacketKind = framing.PacketKind;
pub const StatusCode = framing.StatusCode;
pub const Frame = framing.Frame;
pub const DlmState = dlm.DlmState;
pub const SecurityFlags = dlm.SecurityFlags;
pub const IdauBoundaries = dlm.IdauBoundaries;
pub const InspectionReport = dlm.InspectionReport;
pub const SafetyPolicy = dlm.SafetyPolicy;
pub const CommandCode = commands.CommandCode;
pub const AddressRange = commands.AddressRange;
pub const SignatureResponse = commands.SignatureResponse;
pub const AreaInfo = commands.AreaInfo;
pub const StatusResponse = commands.StatusResponse;
pub const ByteStream = session.ByteStream;
pub const LinkMode = session.LinkMode;
pub const BootSession = session.BootSession;

/// Adapts a core `transport.SerialPort` (with per-read timeout) to `session.ByteStream`.
pub const SerialPortAdapter = struct {
    port: transport.SerialPort,
    timeout_ms: u32 = 1000,

    pub fn stream(self: *SerialPortAdapter) ByteStream {
        return .{
            .ctx = self,
            .vtable = &.{
                .readExact = readExactImpl,
                .writeAll = writeAllImpl,
                .setBaud = setBaudImpl,
                .flush = flushImpl,
            },
        };
    }

    fn mapErr(err: transport.SerialError) session.TransportError {
        return switch (err) {
            error.Timeout => error.Timeout,
            error.Disconnected => error.Disconnected,
            error.InvalidBaud, error.Unsupported => error.UnsupportedBaudRate,
            error.IoError, error.FramingError => error.IoError,
        };
    }

    fn readExactImpl(ctx: *anyopaque, buf: []u8) session.TransportError!void {
        const self: *SerialPortAdapter = @ptrCast(@alignCast(ctx));
        self.port.readExact(buf, self.timeout_ms) catch |err| return mapErr(err);
    }

    fn writeAllImpl(ctx: *anyopaque, data: []const u8) session.TransportError!void {
        const self: *SerialPortAdapter = @ptrCast(@alignCast(ctx));
        self.port.writeAll(data) catch |err| return mapErr(err);
    }

    fn setBaudImpl(ctx: *anyopaque, baud_rate: u32) session.TransportError!void {
        const self: *SerialPortAdapter = @ptrCast(@alignCast(ctx));
        self.port.setBaud(baud_rate) catch |err| return mapErr(err);
    }

    fn flushImpl(ctx: *anyopaque) session.TransportError!void {
        const self: *SerialPortAdapter = @ptrCast(@alignCast(ctx));
        self.port.flush() catch |err| return mapErr(err);
    }
};

test "SerialPortAdapter bridges transport.SerialPort into BootSession" {
    var serial = transport.MockSerialPort{};
    var adapter = SerialPortAdapter{ .port = serial.port(), .timeout_ms = 100 };
    var sess = BootSession.init(adapter.stream(), .usb_cdc, .default_safe);

    // Pre-feed USB-CDC handshake ACK (0xC3) and Inquiry OK response packet.
    try serial.feedRx(&.{commands.generic_boot_ack});
    var ack_buf: [16]u8 = undefined;
    const ack_wire = try framing.encode(.data, @backingInt(CommandCode.inquiry), &.{0x00}, &ack_buf);
    try serial.feedRx(ack_wire);

    try sess.handshake();
    try sess.inquiry();
    try std.testing.expectEqual(@as(u32, 2), serial.flush_count);
    try std.testing.expectEqual(@as(u8, commands.generic_boot_request), serial.written()[0]);
}

test {
    _ = framing;
    _ = dlm;
    _ = commands;
    _ = session;
    _ = mock_rom;
}
