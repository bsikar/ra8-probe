//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Linux native USB bulk (`usbdevfs` + `/sys/bus/usb/devices`) and HID
//! (`/dev/hidraw*`) transport backend using direct kernel ioctls.

const builtin = @import("builtin");
const std = @import("std");
const usb = @import("root.zig");

const posix = std.posix;
const linux = std.os.linux;

// Linux usbdevfs ioctl numbers (`<linux/usbdevice_fs.h>`).
pub const USBDEVFS_CONTROL: u32 = 0xC018_5500;
pub const USBDEVFS_BULK: u32 = 0xC018_5502;
pub const USBDEVFS_CLAIMINTERFACE: u32 = 0x8004_550F;
pub const USBDEVFS_RELEASEINTERFACE: u32 = 0x8004_5510;
pub const USBDEVFS_CLEAR_HALT: u32 = 0x8004_5515;
pub const USBDEVFS_DISCONNECT: u32 = 0x0000_5516;
pub const USBDEVFS_IOCTL: u32 = 0xC010_5512;

// Linux hidraw ioctl numbers (`<linux/hidraw.h>`).
pub const HIDIOCGRAWINFO: u32 = 0x8008_4803;

pub const UsbdevfsBulkTransfer = extern struct {
    ep: u32,
    len: u32,
    timeout: u32,
    data: ?*anyopaque,
};

pub const UsbdevfsCtrlTransfer = extern struct {
    bRequestType: u8,
    bRequest: u8,
    wValue: u16,
    wIndex: u16,
    wLength: u16,
    timeout: u32,
    data: ?*anyopaque,
};

pub const UsbdevfsIoctl = extern struct {
    ifno: c_int,
    ioctl_code: c_int,
    data: ?*anyopaque,
};

pub const HidrawDevInfo = extern struct {
    bustype: u32,
    vendor: i16,
    product: i16,
};

pub const BulkDevice = struct {
    fd: posix.fd_t,
    interface_number: u8,
    ep_in: u8,
    ep_out: u8,
    mps: u16,

    pub fn open(info: usb.UsbDeviceInfo) usb.UsbError!BulkDevice {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        if (info.ep_in == 0 or info.ep_out == 0) return error.InvalidEndpoint;

        var path_buf: [64]u8 = undefined;
        const path = if (info.device_path.len > 0)
            info.device_path.slice()
        else
            formatDevBusPath(info.bus, info.address, &path_buf) catch return error.OpenFailed;

        const path_z = posix.toPosixPath(path) catch return error.OpenFailed;
        const rc = linux.open(&path_z, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        const err_no = linux.errno(rc);
        if (err_no == .ACCES or err_no == .PERM) return error.PermissionDenied;
        if (err_no != .SUCCESS) return error.OpenFailed;
        const fd: posix.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);

        detachKernelDriver(fd, info.interface_number);
        var iface: u32 = info.interface_number;
        if (linux.errno(linux.ioctl(fd, USBDEVFS_CLAIMINTERFACE, @intFromPtr(&iface))) != .SUCCESS) {
            return error.ClaimFailed;
        }
        return .{
            .fd = fd,
            .interface_number = info.interface_number,
            .ep_in = info.ep_in,
            .ep_out = info.ep_out,
            .mps = if (info.max_packet_size > 0) info.max_packet_size else 64,
        };
    }

    pub fn close(self: *BulkDevice) void {
        if (builtin.os.tag != .linux or self.fd < 0) return;
        var iface: u32 = self.interface_number;
        _ = linux.ioctl(self.fd, USBDEVFS_RELEASEINTERFACE, @intFromPtr(&iface));
        _ = linux.close(self.fd);
        self.fd = -1;
    }

    pub fn bulkWrite(self: *BulkDevice, data: []const u8, timeout_ms: u32) usb.UsbError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var xfer = UsbdevfsBulkTransfer{
            .ep = self.ep_out,
            .len = @intCast(data.len),
            .timeout = timeout_ms,
            .data = if (data.len > 0) @constCast(data.ptr) else null,
        };
        const rc = linux.ioctl(self.fd, USBDEVFS_BULK, @intFromPtr(&xfer));
        return mapTransferResult(rc);
    }

    pub fn bulkRead(self: *BulkDevice, buf: []u8, timeout_ms: u32) usb.UsbError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var xfer = UsbdevfsBulkTransfer{
            .ep = self.ep_in,
            .len = @intCast(buf.len),
            .timeout = timeout_ms,
            .data = if (buf.len > 0) buf.ptr else null,
        };
        const rc = linux.ioctl(self.fd, USBDEVFS_BULK, @intFromPtr(&xfer));
        return mapTransferResult(rc);
    }

    pub fn controlTransfer(self: *BulkDevice, setup: usb.ControlSetup, data: []u8) usb.UsbError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var ctrl = UsbdevfsCtrlTransfer{
            .bRequestType = setup.request_type,
            .bRequest = setup.request,
            .wValue = setup.value,
            .wIndex = setup.index,
            .wLength = @intCast(data.len),
            .timeout = setup.timeout_ms,
            .data = if (data.len > 0) data.ptr else null,
        };
        const rc = linux.ioctl(self.fd, USBDEVFS_CONTROL, @intFromPtr(&ctrl));
        return mapTransferResult(rc);
    }

    pub fn clearHalt(self: *BulkDevice, endpoint: u8) usb.UsbError!void {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var ep: u32 = endpoint;
        if (linux.errno(linux.ioctl(self.fd, USBDEVFS_CLEAR_HALT, @intFromPtr(&ep))) != .SUCCESS) {
            return error.TransferFailed;
        }
    }

    pub fn maxPacketSize(self: *const BulkDevice) u16 {
        return self.mps;
    }
};

pub const HidDevice = struct {
    fd: posix.fd_t,

    pub fn open(info: usb.UsbDeviceInfo) usb.UsbError!HidDevice {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        const path = info.device_path.slice();
        if (!std.mem.startsWith(u8, path, "/dev/hidraw")) return error.OpenFailed;
        const path_z = posix.toPosixPath(path) catch return error.OpenFailed;
        const rc = linux.open(&path_z, .{ .ACCMODE = .RDWR, .NONBLOCK = true, .CLOEXEC = true }, 0);
        const err_no = linux.errno(rc);
        if (err_no == .ACCES or err_no == .PERM) return error.PermissionDenied;
        if (err_no != .SUCCESS) return error.OpenFailed;
        return .{ .fd = @intCast(rc) };
    }

    pub fn close(self: *HidDevice) void {
        if (builtin.os.tag != .linux or self.fd < 0) return;
        _ = linux.close(self.fd);
        self.fd = -1;
    }

    pub fn writeReport(self: *HidDevice, report: []const u8) usb.UsbError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        const rc = linux.write(self.fd, report.ptr, report.len);
        return mapTransferResult(rc);
    }

    pub fn readReport(self: *HidDevice, buf: []u8, timeout_ms: u32) usb.UsbError!usize {
        if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        const ready = posix.poll(&fds, @intCast(timeout_ms)) catch return error.TransferFailed;
        if (ready == 0) return error.Timeout;
        if (fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0) {
            return error.Disconnected;
        }
        const rc = linux.read(self.fd, buf.ptr, buf.len);
        return mapTransferResult(rc);
    }
};

fn detachKernelDriver(fd: posix.fd_t, interface_number: u8) void {
    var cmd = UsbdevfsIoctl{
        .ifno = interface_number,
        .ioctl_code = @bitCast(USBDEVFS_DISCONNECT),
        .data = null,
    };
    _ = linux.ioctl(fd, USBDEVFS_IOCTL, @intFromPtr(&cmd));
}

fn mapTransferResult(rc: usize) usb.UsbError!usize {
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .TIMEDOUT, .AGAIN => error.Timeout,
        .PIPE => error.Stall,
        .NODEV, .NOENT, .SHUTDOWN => error.Disconnected,
        .ACCES, .PERM => error.PermissionDenied,
        else => error.TransferFailed,
    };
}

pub fn formatDevBusPath(bus: u8, address: u8, out: []u8) ![]const u8 {
    return std.fmt.bufPrint(out, "/dev/bus/usb/{d:0>3}/{d:0>3}", .{ bus, address });
}

pub fn isSysfsDeviceDir(name: []const u8) bool {
    if (name.len == 0 or std.mem.startsWith(u8, name, "usb")) return false;
    return std.mem.indexOfScalar(u8, name, ':') == null;
}

pub fn isInterfaceDirFor(device_name: []const u8, entry_name: []const u8) bool {
    if (!std.mem.startsWith(u8, entry_name, device_name)) return false;
    return entry_name.len > device_name.len and entry_name[device_name.len] == ':';
}

pub fn enumerate(allocator: std.mem.Allocator, io: std.Io) usb.UsbError![]usb.UsbDeviceInfo {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    var list: std.ArrayList(usb.UsbDeviceInfo) = .empty;
    errdefer list.deinit(allocator);

    var sys_dir = std.Io.Dir.cwd().openDir(io, "/sys/bus/usb/devices", .{ .iterate = true }) catch {
        return error.EnumerateFailed;
    };
    defer sys_dir.close(io);

    var it = sys_dir.iterate();
    while (it.next(io) catch return error.EnumerateFailed) |entry| {
        if (!isSysfsDeviceDir(entry.name)) continue;
        try scanSysfsDevice(allocator, io, sys_dir, entry.name, &list);
    }
    return list.toOwnedSlice(allocator);
}

fn scanSysfsDevice(
    allocator: std.mem.Allocator,
    io: std.Io,
    sys_dir: std.Io.Dir,
    dev_name: []const u8,
    list: *std.ArrayList(usb.UsbDeviceInfo),
) usb.UsbError!void {
    var dev_dir = sys_dir.openDir(io, dev_name, .{ .iterate = true }) catch return;
    defer dev_dir.close(io);

    var tmp: [128]u8 = undefined;
    const vid = usb.parseHexU16(readAttr(io, dev_dir, "idVendor", &tmp) orelse return) orelse return;
    const pid = usb.parseHexU16(readAttr(io, dev_dir, "idProduct", &tmp) orelse return) orelse return;
    const bus = parseDecU8(readAttr(io, dev_dir, "busnum", &tmp) orelse return) orelse return;
    const addr = parseDecU8(readAttr(io, dev_dir, "devnum", &tmp) orelse return) orelse return;
    const serial = usb.BoundedStr.fromSlice(readAttr(io, dev_dir, "serial", &tmp) orelse "");
    const product = usb.BoundedStr.fromSlice(readAttr(io, dev_dir, "product", &tmp) orelse "");

    var path_buf: [64]u8 = undefined;
    const dev_path = formatDevBusPath(bus, addr, &path_buf) catch return;

    var it = dev_dir.iterate();
    while (it.next(io) catch return) |entry| {
        if (!isInterfaceDirFor(dev_name, entry.name)) continue;
        const iface_info = readInterface(io, dev_dir, entry.name, .{
            .vid = vid,
            .pid = pid,
            .bus = bus,
            .address = addr,
            .serial = serial,
            .product = product,
            .device_path = usb.BoundedPath.fromSlice(dev_path),
        }) orelse continue;
        try list.append(allocator, iface_info);
    }
}

fn readInterface(
    io: std.Io,
    dev_dir: std.Io.Dir,
    iface_name: []const u8,
    base: usb.UsbDeviceInfo,
) ?usb.UsbDeviceInfo {
    var if_dir = dev_dir.openDir(io, iface_name, .{ .iterate = true }) catch return null;
    defer if_dir.close(io);

    var tmp: [128]u8 = undefined;
    var info = base;
    info.interface_number = usb.parseHexU8(readAttr(io, if_dir, "bInterfaceNumber", &tmp) orelse return null) orelse return null;
    info.interface_class = usb.parseHexU8(readAttr(io, if_dir, "bInterfaceClass", &tmp) orelse return null) orelse return null;
    info.interface_subclass = usb.parseHexU8(readAttr(io, if_dir, "bInterfaceSubClass", &tmp) orelse "00") orelse 0;
    info.interface_protocol = usb.parseHexU8(readAttr(io, if_dir, "bInterfaceProtocol", &tmp) orelse "00") orelse 0;
    info.interface_name = usb.BoundedStr.fromSlice(readAttr(io, if_dir, "interface", &tmp) orelse "");

    if (info.interface_class == 0x03) {
        info.transport = .hid;
        if (findHidrawPath(io, if_dir, &tmp)) |hid_path| {
            info.device_path = usb.BoundedPath.fromSlice(hid_path);
        }
        return info;
    }

    scanBulkEndpoints(io, if_dir, &info);
    if (info.ep_in == 0 or info.ep_out == 0) return null;
    return info;
}

fn scanBulkEndpoints(io: std.Io, if_dir: std.Io.Dir, info: *usb.UsbDeviceInfo) void {
    var tmp: [64]u8 = undefined;
    var it = if_dir.iterate();
    while (it.next(io) catch return) |entry| {
        if (!std.mem.startsWith(u8, entry.name, "ep_")) continue;
        var ep_dir = if_dir.openDir(io, entry.name, .{}) catch continue;
        defer ep_dir.close(io);

        const attr = usb.parseHexU8(readAttr(io, ep_dir, "bmAttributes", &tmp) orelse continue) orelse continue;
        if (!usb.isBulkEndpoint(attr)) continue;
        const addr = usb.parseHexU8(readAttr(io, ep_dir, "bEndpointAddress", &tmp) orelse continue) orelse continue;
        const mps = usb.parseHexU16(readAttr(io, ep_dir, "wMaxPacketSize", &tmp) orelse "0040") orelse 64;

        if (usb.isInEndpoint(addr)) {
            if (info.ep_in == 0) info.ep_in = addr;
        } else if (info.ep_out == 0) {
            info.ep_out = addr;
        }
        if (mps > 0) info.max_packet_size = mps;
    }
}

fn findHidrawPath(io: std.Io, if_dir: std.Io.Dir, out: []u8) ?[]const u8 {
    var it = if_dir.iterate();
    while (it.next(io) catch return null) |entry| {
        if (!std.mem.startsWith(u8, entry.name, "0003:")) continue;
        var hid_dir = if_dir.openDir(io, entry.name, .{ .iterate = true }) catch continue;
        defer hid_dir.close(io);
        var sub = hid_dir.openDir(io, "hidraw", .{ .iterate = true }) catch continue;
        defer sub.close(io);
        var sub_it = sub.iterate();
        if (sub_it.next(io) catch null) |node| {
            return std.fmt.bufPrint(out, "/dev/{s}", .{node.name}) catch null;
        }
    }
    return null;
}

fn readAttr(io: std.Io, dir: std.Io.Dir, name: []const u8, buf: []u8) ?[]const u8 {
    const raw = dir.readFile(io, name, buf) catch return null;
    return std.mem.trim(u8, raw, " \t\r\n");
}

fn parseDecU8(text: []const u8) ?u8 {
    return std.fmt.parseInt(u8, std.mem.trim(u8, text, " \t\r\n"), 10) catch null;
}

test "Linux usbdevfs path and sysfs entry classifiers" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("/dev/bus/usb/001/012", try formatDevBusPath(1, 12, &buf));
    try std.testing.expect(isSysfsDeviceDir("1-2.3"));
    try std.testing.expect(!isSysfsDeviceDir("usb1"));
    try std.testing.expect(!isSysfsDeviceDir("1-2.3:1.0"));
    try std.testing.expect(isInterfaceDirFor("1-2.3", "1-2.3:1.2"));
    try std.testing.expect(!isInterfaceDirFor("1-2.3", "1-2.4:1.0"));
}

test "Linux usbdevfs ioctl structures have expected ABI sizes" {
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(UsbdevfsBulkTransfer));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(UsbdevfsCtrlTransfer));
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(HidrawDevInfo));
}
