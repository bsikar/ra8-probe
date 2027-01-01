//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Linux native `termios` serial port and `/dev/serial/by-id/` identity-pinned
//! VCOM path resolver.

const builtin = @import("builtin");
const std = @import("std");
const serial = @import("root.zig");

const posix = std.posix;

pub const by_id_dir = "/dev/serial/by-id";

/// Admits only `/dev/serial/by-id/usb-SEGGER_J-Link*<sn>*-if00` paths without traversal.
pub fn allowedByIdPath(path: []const u8) bool {
    if (std.mem.indexOf(u8, path, "..") != null) return false;
    return std.mem.startsWith(u8, path, "/dev/serial/by-id/usb-SEGGER_J-Link") and
        std.mem.endsWith(u8, path, "-if00");
}

/// Matches a `/dev/serial/by-id` entry name against a 12-digit normalized serial.
pub fn matchesByIdEntry(name: []const u8, serial_12: []const u8) bool {
    if (!std.mem.startsWith(u8, name, "usb-SEGGER_J-Link")) return false;
    var tail_buf: [32]u8 = undefined;
    const tail = std.fmt.bufPrint(&tail_buf, "_{s}-if00", .{serial_12}) catch return false;
    return std.mem.endsWith(u8, name, tail);
}

pub fn findVcom(io: std.Io, serial_12: []const u8, out: []u8) serial.SerialError!?[]const u8 {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    var dir = std.Io.Dir.cwd().openDir(io, by_id_dir, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return error.DeviceListFailed,
    };
    defer dir.close(io);

    var found: ?[]const u8 = null;
    var it = dir.iterate();
    while (it.next(io) catch return error.DeviceListFailed) |entry| {
        if (!matchesByIdEntry(entry.name, serial_12)) continue;
        if (found != null) return error.DuplicateSerial;
        found = std.fmt.bufPrint(out, "{s}/{s}", .{ by_id_dir, entry.name }) catch return error.BadPortName;
    }
    return found;
}

const PollOutcome = union(enum) { idle, eof, bytes: usize };

pub const Port = struct {
    fd: posix.fd_t,

    pub fn open(path: []const u8, cfg: serial.Config) serial.SerialError!Port {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        if (!allowedByIdPath(path)) return error.ForbiddenSerialPort;
        const path_z = posix.toPosixPath(path) catch return error.ForbiddenSerialPort;
        const rc = posix.system.open(&path_z, .{
            .ACCMODE = .RDWR,
            .NOCTTY = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        }, @as(posix.mode_t, 0));
        if (posix.errno(rc) != .SUCCESS) return error.SerialOpenFailed;
        const fd: posix.fd_t = @intCast(rc);
        errdefer _ = posix.system.close(fd);
        try configureTermios(fd, cfg.baud_rate);
        return .{ .fd = fd };
    }

    pub fn close(self: *Port) void {
        if (builtin.os.tag != .linux) return;
        if (self.fd >= 0) {
            _ = posix.system.close(self.fd);
            self.fd = -1;
        }
    }

    pub fn write(self: *Port, data: []const u8) serial.SerialError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var sent: usize = 0;
        while (sent < data.len) {
            var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.OUT, .revents = 0 }};
            const ready = posix.poll(&fds, 250) catch return error.SerialWriteFailed;
            if (ready == 0) return error.Timeout;
            const rc = posix.system.write(self.fd, data[sent..].ptr, data.len - sent);
            switch (posix.errno(rc)) {
                .SUCCESS => sent += @intCast(rc),
                .AGAIN => continue,
                else => return error.SerialWriteFailed,
            }
        }
        return sent;
    }

    pub fn read(self: *Port, buf: []u8, timeout_ms: u32) serial.SerialError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        const ready = posix.poll(&fds, @intCast(timeout_ms)) catch return error.SerialReadFailed;
        if (ready == 0) return error.Timeout;
        if (fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0) return 0;
        return posix.read(self.fd, buf) catch |err| switch (err) {
            error.WouldBlock => error.Timeout,
            else => error.SerialReadFailed,
        };
    }

    pub fn readBounded(
        self: *Port,
        io: std.Io,
        out: []u8,
        timeout_ms: u32,
        idle_ms: u32,
        cancel: ?*const std.atomic.Value(bool),
    ) serial.SerialError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        const start = std.Io.Clock.awake.now(io).nanoseconds;
        const deadline = start + @as(i96, timeout_ms) * std.time.ns_per_ms;
        var last_rx = start;
        var total: usize = 0;
        while (total < out.len) {
            if (cancel) |flag| {
                if (flag.load(.acquire)) return error.Canceled;
            }
            const now = std.Io.Clock.awake.now(io).nanoseconds;
            if (now >= deadline or (total > 0 and now - last_rx >= @as(i96, idle_ms) * std.time.ns_per_ms)) break;
            switch (try self.pollRead(out[total..@min(out.len, total + 256)])) {
                .idle => continue,
                .eof => break,
                .bytes => |n| {
                    total += n;
                    last_rx = std.Io.Clock.awake.now(io).nanoseconds;
                },
            }
        }
        return total;
    }

    pub fn setBaud(self: *Port, baud_rate: u32) serial.SerialError!void {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        try configureTermios(self.fd, baud_rate);
    }

    pub fn flush(self: *Port) void {
        if (builtin.os.tag != .linux) return;
        var discard: [256]u8 = undefined;
        for (0..16) |_| {
            const n = posix.read(self.fd, &discard) catch return;
            if (n == 0) return;
        }
    }

    fn pollRead(self: *Port, dest: []u8) serial.SerialError!PollOutcome {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        const ready = posix.poll(&fds, 20) catch return error.SerialReadFailed;
        if (ready == 0) return .idle;
        if (fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0) return .eof;
        const n = posix.read(self.fd, dest) catch |err| switch (err) {
            error.WouldBlock => return .idle,
            else => return error.SerialReadFailed,
        };
        return if (n == 0) .eof else .{ .bytes = n };
    }
};

fn configureTermios(fd: posix.fd_t, baud_rate: u32) serial.SerialError!void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    var tio = posix.tcgetattr(fd) catch return error.SerialConfigFailed;
    const speed = mapBaudRate(baud_rate) orelse return error.SerialConfigFailed;
    tio.iflag = .{};
    tio.oflag = .{};
    tio.lflag = .{};
    tio.cflag.CSIZE = .CS8;
    tio.cflag.CREAD = true;
    tio.cflag.CLOCAL = true;
    tio.cflag.PARENB = false;
    tio.cflag.CSTOPB = false;
    tio.ispeed = speed;
    tio.ospeed = speed;
    posix.tcsetattr(fd, .NOW, tio) catch return error.SerialConfigFailed;
}

fn mapBaudRate(baud: u32) ?posix.speed_t {
    if (builtin.os.tag != .linux) return null;
    return switch (baud) {
        9600 => .B9600,
        19200 => .B19200,
        38400 => .B38400,
        57600 => .B57600,
        115200 => .B115200,
        230400 => .B230400,
        460800 => .B460800,
        921600 => .B921600,
        else => null,
    };
}

test "Linux VCOM path guard admits only J-Link if00 by-id paths without traversal" {
    try std.testing.expect(allowedByIdPath(
        "/dev/serial/by-id/usb-SEGGER_J-Link_OB-RA4M2_001083322193-if00",
    ));
    try std.testing.expect(!allowedByIdPath(
        "/dev/serial/by-id/usb-SEGGER_J-Link_OB-RA4M2_001083322193-if02",
    ));
    try std.testing.expect(!allowedByIdPath("/dev/ttyACM0"));
    try std.testing.expect(!allowedByIdPath("/dev/serial/by-id/../ttyS0-if00"));
}

test "Linux by-id entry matcher pins exact 12-digit serial" {
    try std.testing.expect(matchesByIdEntry(
        "usb-SEGGER_J-Link_OB-RA4M2_001083322193-if00",
        "001083322193",
    ));
    try std.testing.expect(!matchesByIdEntry(
        "usb-SEGGER_J-Link_OB-RA4M2_001088957027-if00",
        "001083322193",
    ));
    try std.testing.expect(!matchesByIdEntry(
        "usb-1a86_USB_Single_Serial_001083322193-if00",
        "001083322193",
    ));
}
