//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Cross-platform USB bulk and HID host transport boundary (`std` only).
//! Dispatches to native OS backends without external C libraries.

const builtin = @import("builtin");
const std = @import("std");

pub const linux = @import("linux.zig");
pub const macos = @import("macos.zig");
pub const windows = @import("windows.zig");

pub const max_str_len: usize = 128;
pub const max_path_len: usize = 256;

pub const UsbError = error{
    UnsupportedPlatform,
    PermissionDenied,
    DeviceNotFound,
    OpenFailed,
    ClaimFailed,
    TransferFailed,
    Timeout,
    Stall,
    Disconnected,
    InvalidEndpoint,
    BufferTooSmall,
    EnumerateFailed,
    LibraryUnavailable,
    OutOfMemory,
};

pub const TransportKind = enum {
    bulk,
    hid,
};

pub const BulkEndpoints = struct {
    ep_in: u8,
    ep_out: u8,
    max_packet_size: u16,
    interface_number: u8,
};

pub const BoundedStr = struct {
    buf: [max_str_len]u8 = @splat(0),
    len: usize = 0,

    pub fn fromSlice(src: []const u8) BoundedStr {
        var out: BoundedStr = .{};
        const n = @min(src.len, max_str_len);
        @memcpy(out.buf[0..n], src[0..n]);
        out.len = n;
        return out;
    }

    pub fn slice(self: *const BoundedStr) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const BoundedPath = struct {
    buf: [max_path_len]u8 = @splat(0),
    len: usize = 0,

    pub fn fromSlice(src: []const u8) BoundedPath {
        var out: BoundedPath = .{};
        const n = @min(src.len, max_path_len);
        @memcpy(out.buf[0..n], src[0..n]);
        out.len = n;
        return out;
    }

    pub fn slice(self: *const BoundedPath) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const UsbDeviceInfo = struct {
    vid: u16,
    pid: u16,
    bus: u8 = 0,
    address: u8 = 0,
    interface_number: u8 = 0,
    interface_class: u8 = 0,
    interface_subclass: u8 = 0,
    interface_protocol: u8 = 0,
    transport: TransportKind = .bulk,
    ep_in: u8 = 0,
    ep_out: u8 = 0,
    max_packet_size: u16 = 64,
    serial: BoundedStr = .{},
    product: BoundedStr = .{},
    interface_name: BoundedStr = .{},
    device_path: BoundedPath = .{},
};

pub const ControlSetup = struct {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    timeout_ms: u32 = 1000,
};

pub const BulkDevice = struct {
    impl: Impl,

    const Impl = switch (builtin.os.tag) {
        .linux => linux.BulkDevice,
        .macos => macos.BulkDevice,
        .windows => windows.BulkDevice,
        else => UnsupportedBulk,
    };

    pub fn open(info: UsbDeviceInfo) UsbError!BulkDevice {
        return .{ .impl = try Impl.open(info) };
    }

    pub fn close(self: *BulkDevice) void {
        self.impl.close();
    }

    pub fn bulkWrite(self: *BulkDevice, data: []const u8, timeout_ms: u32) UsbError!usize {
        return self.impl.bulkWrite(data, timeout_ms);
    }

    pub fn bulkRead(self: *BulkDevice, buf: []u8, timeout_ms: u32) UsbError!usize {
        return self.impl.bulkRead(buf, timeout_ms);
    }

    pub fn controlTransfer(self: *BulkDevice, setup: ControlSetup, data: []u8) UsbError!usize {
        return self.impl.controlTransfer(setup, data);
    }

    pub fn clearHalt(self: *BulkDevice, endpoint: u8) UsbError!void {
        return self.impl.clearHalt(endpoint);
    }

    pub fn maxPacketSize(self: *const BulkDevice) u16 {
        return self.impl.maxPacketSize();
    }
};

pub const HidDevice = struct {
    impl: Impl,

    const Impl = switch (builtin.os.tag) {
        .linux => linux.HidDevice,
        .macos => macos.HidDevice,
        .windows => windows.HidDevice,
        else => UnsupportedHid,
    };

    pub fn open(info: UsbDeviceInfo) UsbError!HidDevice {
        return .{ .impl = try Impl.open(info) };
    }

    pub fn close(self: *HidDevice) void {
        self.impl.close();
    }

    pub fn writeReport(self: *HidDevice, report: []const u8) UsbError!usize {
        return self.impl.writeReport(report);
    }

    pub fn readReport(self: *HidDevice, buf: []u8, timeout_ms: u32) UsbError!usize {
        return self.impl.readReport(buf, timeout_ms);
    }
};

pub fn enumerate(allocator: std.mem.Allocator, io: std.Io) UsbError![]UsbDeviceInfo {
    return switch (builtin.os.tag) {
        .linux => linux.enumerate(allocator, io),
        .macos => macos.enumerate(allocator),
        .windows => windows.enumerate(allocator),
        else => error.UnsupportedPlatform,
    };
}

pub fn parseHexU16(text: []const u8) ?u16 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const digits = if (std.mem.startsWith(u8, trimmed, "0x") or
        std.mem.startsWith(u8, trimmed, "0X"))
        trimmed[2..]
    else
        trimmed;
    if (digits.len == 0 or digits.len > 4) return null;
    return std.fmt.parseInt(u16, digits, 16) catch null;
}

pub fn parseHexU8(text: []const u8) ?u8 {
    const val = parseHexU16(text) orelse return null;
    if (val > 0xFF) return null;
    return @intCast(val);
}

pub fn isBulkEndpoint(bm_attributes: u8) bool {
    return (bm_attributes & 0x03) == 0x02;
}

pub fn isInEndpoint(ep_addr: u8) bool {
    return (ep_addr & 0x80) != 0;
}

const UnsupportedBulk = struct {
    pub fn open(_: UsbDeviceInfo) UsbError!UnsupportedBulk {
        return error.UnsupportedPlatform;
    }
    pub fn close(_: *UnsupportedBulk) void {}
    pub fn bulkWrite(_: *UnsupportedBulk, _: []const u8, _: u32) UsbError!usize {
        return error.UnsupportedPlatform;
    }
    pub fn bulkRead(_: *UnsupportedBulk, _: []u8, _: u32) UsbError!usize {
        return error.UnsupportedPlatform;
    }
    pub fn controlTransfer(_: *UnsupportedBulk, _: ControlSetup, _: []u8) UsbError!usize {
        return error.UnsupportedPlatform;
    }
    pub fn clearHalt(_: *UnsupportedBulk, _: u8) UsbError!void {
        return error.UnsupportedPlatform;
    }
    pub fn maxPacketSize(_: *const UnsupportedBulk) u16 {
        return 64;
    }
};

const UnsupportedHid = struct {
    pub fn open(_: UsbDeviceInfo) UsbError!UnsupportedHid {
        return error.UnsupportedPlatform;
    }
    pub fn close(_: *UnsupportedHid) void {}
    pub fn writeReport(_: *UnsupportedHid, _: []const u8) UsbError!usize {
        return error.UnsupportedPlatform;
    }
    pub fn readReport(_: *UnsupportedHid, _: []u8, _: u32) UsbError!usize {
        return error.UnsupportedPlatform;
    }
};

test "parseHexU16 and endpoint helpers decode standard USB descriptor fields" {
    try std.testing.expectEqual(@as(?u16, 0x1366), parseHexU16("1366\n"));
    try std.testing.expectEqual(@as(?u16, 0x0105), parseHexU16(" 0x0105 \r\n"));
    try std.testing.expectEqual(@as(?u16, null), parseHexU16("zzzz"));
    try std.testing.expectEqual(@as(?u8, 0x81), parseHexU8("81"));
    try std.testing.expect(isBulkEndpoint(0x02));
    try std.testing.expect(!isBulkEndpoint(0x03));
    try std.testing.expect(isInEndpoint(0x81));
    try std.testing.expect(!isInEndpoint(0x01));
}

test "BoundedStr and BoundedPath preserve and clamp slices" {
    const s = BoundedStr.fromSlice("CMSIS-DAP v2");
    try std.testing.expectEqualStrings("CMSIS-DAP v2", s.slice());
    const p = BoundedPath.fromSlice("/dev/bus/usb/001/004");
    try std.testing.expectEqualStrings("/dev/bus/usb/001/004", p.slice());
}
