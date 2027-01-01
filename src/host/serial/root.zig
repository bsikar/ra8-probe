//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Cross-platform native serial port and identity-pinned VCOM resolution
//! (`std` only). Never uses positional COM/tty fallback.

const builtin = @import("builtin");
const std = @import("std");

pub const linux = @import("linux.zig");
pub const macos = @import("macos.zig");
pub const windows = @import("windows.zig");

pub const SerialError = error{
    UnsupportedPlatform,
    ForbiddenSerialPort,
    SerialOpenFailed,
    SerialConfigFailed,
    SerialReadFailed,
    SerialWriteFailed,
    DeviceListFailed,
    DuplicateSerial,
    BadPortName,
    InvalidSerial,
    Timeout,
    Canceled,
    OutOfMemory,
};

pub const Config = struct {
    baud_rate: u32 = 115_200,
    read_timeout_ms: u32 = 250,
};

pub const Port = struct {
    impl: Impl,

    const Impl = switch (builtin.os.tag) {
        .linux => linux.Port,
        .macos => macos.Port,
        .windows => windows.Port,
        else => UnsupportedPort,
    };

    pub fn open(path: []const u8, cfg: Config) SerialError!Port {
        return .{ .impl = try Impl.open(path, cfg) };
    }

    pub fn close(self: *Port) void {
        self.impl.close();
    }

    pub fn write(self: *Port, data: []const u8) SerialError!usize {
        return self.impl.write(data);
    }

    pub fn read(self: *Port, buf: []u8, timeout_ms: u32) SerialError!usize {
        return self.impl.read(buf, timeout_ms);
    }

    pub fn readBounded(
        self: *Port,
        io: std.Io,
        out: []u8,
        timeout_ms: u32,
        idle_ms: u32,
        cancel: ?*const std.atomic.Value(bool),
    ) SerialError!usize {
        return self.impl.readBounded(io, out, timeout_ms, idle_ms, cancel);
    }

    pub fn setBaud(self: *Port, baud_rate: u32) SerialError!void {
        return self.impl.setBaud(baud_rate);
    }

    pub fn flush(self: *Port) void {
        self.impl.flush();
    }
};

/// Resolves the J-Link VCOM path strictly from the probe's USB serial number.
pub fn resolveVcomBySerial(io: std.Io, serial: []const u8, out: []u8) SerialError!?[]const u8 {
    var norm_buf: [12]u8 = undefined;
    const norm = formatSerial12(serial, &norm_buf) orelse return error.InvalidSerial;
    return switch (builtin.os.tag) {
        .linux => linux.findVcom(io, norm, out),
        .macos => macos.findVcom(io, norm, out),
        .windows => windows.findVcom(norm, out),
        else => error.UnsupportedPlatform,
    };
}

/// Formats a numeric USB serial as a 12-digit zero-padded string (e.g. `001083322193`).
pub fn formatSerial12(raw: []const u8, out: *[12]u8) ?[]const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0 or trimmed.len > 12) return null;
    for (trimmed) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
    }
    const pad = 12 - trimmed.len;
    @memset(out[0..pad], '0');
    @memcpy(out[pad..12], trimmed);
    return out[0..12];
}

const UnsupportedPort = struct {
    pub fn open(_: []const u8, _: Config) SerialError!UnsupportedPort {
        return error.UnsupportedPlatform;
    }
    pub fn close(_: *UnsupportedPort) void {}
    pub fn write(_: *UnsupportedPort, _: []const u8) SerialError!usize {
        return error.UnsupportedPlatform;
    }
    pub fn read(_: *UnsupportedPort, _: []u8, _: u32) SerialError!usize {
        return error.UnsupportedPlatform;
    }
    pub fn readBounded(
        _: *UnsupportedPort,
        _: std.Io,
        _: []u8,
        _: u32,
        _: u32,
        _: ?*const std.atomic.Value(bool),
    ) SerialError!usize {
        return error.UnsupportedPlatform;
    }
    pub fn setBaud(_: *UnsupportedPort, _: u32) SerialError!void {
        return error.UnsupportedPlatform;
    }
    pub fn flush(_: *UnsupportedPort) void {}
};

test "formatSerial12 zero-pads numeric serials and rejects invalid inputs" {
    var buf: [12]u8 = undefined;
    try std.testing.expectEqualStrings("001083322193", formatSerial12("1083322193", &buf).?);
    try std.testing.expectEqualStrings("001083322193", formatSerial12("001083322193", &buf).?);
    try std.testing.expect(formatSerial12("", &buf) == null);
    try std.testing.expect(formatSerial12("1234567890123", &buf) == null);
    try std.testing.expect(formatSerial12("ABC123", &buf) == null);
}
