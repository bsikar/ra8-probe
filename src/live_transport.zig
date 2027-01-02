//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Host OS transport bridges adapting `ra8_probe_host` (`usb`, `serial`, `tcp`)
//! to `ra8_probe` protocol interfaces (`PacketTransport`, `SwdWire`,
//! `SerialPort`, `gdb.server.ByteStream`) and probe discovery.

const std = @import("std");
const probe = @import("ra8_probe");
const host = @import("ra8_probe_host");

const PacketError = probe.proto.wire.PacketError;
const SessionError = probe.cli.session.SessionError;

/// Adapts `host.usb.BulkDevice` to `probe.proto.wire.PacketTransport`.
pub const HostBulkPacket = struct {
    dev: host.usb.BulkDevice,

    pub fn packetTransport(self: *HostBulkPacket) probe.proto.wire.PacketTransport {
        return .{
            .ptr = self,
            .vtable = &.{
                .write = writeFn,
                .read = readFn,
                .max_packet_size = mpsFn,
            },
        };
    }

    pub fn close(self: *HostBulkPacket) void {
        self.dev.close();
    }

    fn writeFn(ptr: *anyopaque, data: []const u8, timeout_ms: u32) PacketError!usize {
        const self: *HostBulkPacket = @ptrCast(@alignCast(ptr));
        return self.dev.bulkWrite(data, timeout_ms) catch |e| mapHostUsbErr(e);
    }

    fn readFn(ptr: *anyopaque, buf: []u8, timeout_ms: u32) PacketError!usize {
        const self: *HostBulkPacket = @ptrCast(@alignCast(ptr));
        return self.dev.bulkRead(buf, timeout_ms) catch |e| mapHostUsbErr(e);
    }

    fn mpsFn(ptr: *anyopaque) u16 {
        return @as(*HostBulkPacket, @ptrCast(@alignCast(ptr))).dev.maxPacketSize();
    }
};

/// Adapts `host.usb.HidDevice` (CMSIS-DAP v1) to `probe.proto.wire.PacketTransport`.
pub const HostHidPacket = struct {
    dev: host.usb.HidDevice,

    pub fn packetTransport(self: *HostHidPacket) probe.proto.wire.PacketTransport {
        return .{
            .ptr = self,
            .vtable = &.{
                .write = writeFn,
                .read = readFn,
                .max_packet_size = mpsFn,
            },
        };
    }

    pub fn close(self: *HostHidPacket) void {
        self.dev.close();
    }

    fn writeFn(ptr: *anyopaque, data: []const u8, _: u32) PacketError!usize {
        const self: *HostHidPacket = @ptrCast(@alignCast(ptr));
        return self.dev.writeReport(data) catch |e| mapHostUsbErr(e);
    }

    fn readFn(ptr: *anyopaque, buf: []u8, timeout_ms: u32) PacketError!usize {
        const self: *HostHidPacket = @ptrCast(@alignCast(ptr));
        return self.dev.readReport(buf, timeout_ms) catch |e| mapHostUsbErr(e);
    }

    fn mpsFn(_: *anyopaque) u16 {
        return 64;
    }
};

/// Adapts `host.serial.Port` to `probe.transport.SerialPort`.
pub const HostSerialAdapter = struct {
    port: host.serial.Port,

    pub fn serialPort(self: *HostSerialAdapter) probe.transport.SerialPort {
        return .{
            .ptr = self,
            .vtable = &.{
                .writeAll = writeAllFn,
                .read = readFn,
                .setBaud = setBaudFn,
                .flush = flushFn,
                .close = closeFn,
            },
        };
    }

    fn writeAllFn(ptr: *anyopaque, data: []const u8) probe.transport.SerialError!void {
        const self: *HostSerialAdapter = @ptrCast(@alignCast(ptr));
        _ = self.port.write(data) catch |e| return mapHostSerialErr(e);
    }

    fn readFn(ptr: *anyopaque, buf: []u8, timeout_ms: u32) probe.transport.SerialError!usize {
        const self: *HostSerialAdapter = @ptrCast(@alignCast(ptr));
        return self.port.read(buf, timeout_ms) catch |e| return mapHostSerialErr(e);
    }

    fn setBaudFn(ptr: *anyopaque, baud: u32) probe.transport.SerialError!void {
        const self: *HostSerialAdapter = @ptrCast(@alignCast(ptr));
        self.port.setBaud(baud) catch |e| return mapHostSerialErr(e);
    }

    fn flushFn(ptr: *anyopaque) probe.transport.SerialError!void {
        const self: *HostSerialAdapter = @ptrCast(@alignCast(ptr));
        self.port.flush();
    }

    fn closeFn(ptr: *anyopaque) void {
        const self: *HostSerialAdapter = @ptrCast(@alignCast(ptr));
        self.port.close();
    }
};

/// Adapts `host.tcp.TcpStream` to `probe.gdb.server.ByteStream`.
pub const HostTcpStream = struct {
    stream: *host.tcp.TcpStream,

    pub fn byteStream(self: *HostTcpStream) probe.gdb.server.ByteStream {
        return .{
            .ptr = self,
            .vtable = &.{
                .read = readFn,
                .readTimeout = readTimeoutFn,
                .writeAll = writeAllFn,
                .close = closeFn,
            },
        };
    }

    fn readFn(ptr: *anyopaque, buf: []u8) probe.gdb.server.StreamError!usize {
        const self: *HostTcpStream = @ptrCast(@alignCast(ptr));
        return self.stream.read(buf) catch |e| switch (e) {
            error.EndOfStream => error.EndOfStream,
            error.Timeout => error.Timeout,
            else => error.IoError,
        };
    }

    fn readTimeoutFn(ptr: *anyopaque, buf: []u8, timeout_ms: u32) probe.gdb.server.StreamError!usize {
        const self: *HostTcpStream = @ptrCast(@alignCast(ptr));
        return self.stream.readTimeout(buf, timeout_ms) catch |e| switch (e) {
            error.EndOfStream => error.EndOfStream,
            error.Timeout => error.Timeout,
            else => error.IoError,
        };
    }

    fn writeAllFn(ptr: *anyopaque, data: []const u8) probe.gdb.server.StreamError!void {
        const self: *HostTcpStream = @ptrCast(@alignCast(ptr));
        self.stream.writeAll(data) catch return error.IoError;
    }

    fn closeFn(ptr: *anyopaque) void {
        const self: *HostTcpStream = @ptrCast(@alignCast(ptr));
        self.stream.close();
    }
};

/// Heap-pinned live USB probe handle and protocol codec (J-Link OB or CMSIS-DAP).
pub const ActiveProbe = struct {
    kind: probe.transport.ProbeKind,
    bulk: ?HostBulkPacket = null,
    hid: ?HostHidPacket = null,
    jlink: ?probe.proto.jlink_usb.JlinkUsb = null,
    dap: ?probe.proto.cmsis_dap.CmsisDap = null,

    pub fn open(alloc: std.mem.Allocator, kind: probe.transport.ProbeKind, dev: host.usb.UsbDeviceInfo) SessionError!*ActiveProbe {
        const self = alloc.create(ActiveProbe) catch return error.OutOfMemory;
        errdefer alloc.destroy(self);
        self.* = .{ .kind = kind };

        switch (kind) {
            .jlink_ob_usb => {
                const b = host.usb.BulkDevice.open(dev) catch |e| return mapUsbSessionErr(e);
                self.bulk = .{ .dev = b };
                self.jlink = probe.proto.jlink_usb.JlinkUsb.init(self.bulk.?.packetTransport());
            },
            .cmsis_dap_v2 => {
                const b = host.usb.BulkDevice.open(dev) catch |e| return mapUsbSessionErr(e);
                self.bulk = .{ .dev = b };
                self.dap = probe.proto.cmsis_dap.CmsisDap.init(self.bulk.?.packetTransport(), .v2_bulk);
            },
            .cmsis_dap_v1 => {
                const h = host.usb.HidDevice.open(dev) catch |e| return mapUsbSessionErr(e);
                self.hid = .{ .dev = h };
                self.dap = probe.proto.cmsis_dap.CmsisDap.init(self.hid.?.packetTransport(), .v1_hid);
            },
            else => return error.Unsupported,
        }
        return self;
    }

    pub fn swdWire(self: *ActiveProbe) SessionError!probe.transport.SwdWire {
        if (self.jlink) |*jl| return jl.swdWire();
        if (self.dap) |*d| return d.swdWire();
        return error.Disconnected;
    }

    pub fn closeAndDestroy(self: *ActiveProbe, alloc: std.mem.Allocator) void {
        if (self.bulk) |*b| b.close();
        if (self.hid) |*h| h.close();
        alloc.destroy(self);
    }
};

pub const MatchedProbe = struct {
    info: probe.transport.ProbeInfo,
    usb_dev: host.usb.UsbDeviceInfo,
};

/// Enumerate attached USB debug probes via `host.usb.enumerate`, enrich with
/// identity-pinned VCOM paths, and validate uniqueness via `probe.discovery`.
pub fn enumerateProbes(alloc: std.mem.Allocator, io: std.Io) SessionError![]probe.transport.ProbeInfo {
    const usb_devs = host.usb.enumerate(alloc, io) catch |e| return mapUsbSessionErr(e);
    defer alloc.free(usb_devs);

    const raws = alloc.alloc(probe.discovery.RawUsbDescriptor, usb_devs.len) catch return error.OutOfMemory;
    defer alloc.free(raws);
    const vcoms = alloc.alloc([128]u8, usb_devs.len) catch return error.OutOfMemory;
    defer alloc.free(vcoms);

    for (usb_devs, 0..) |*d, i| {
        const sn = d.serial.slice();
        const vcom = if (sn.len > 0)
            (host.serial.resolveVcomBySerial(io, sn, &vcoms[i]) catch null)
        else
            null;
        raws[i] = toRawDescriptor(d, vcom);
    }
    return probe.discovery.collectProbes(alloc, raws) catch |e| mapDiscoveryErr(e);
}

/// Select a single attached probe (failing closed on ambiguity/duplicates) and
/// return both its `ProbeInfo` and matching `host.usb.UsbDeviceInfo`.
pub fn selectHostProbe(alloc: std.mem.Allocator, io: std.Io, requested_serial: ?[]const u8) SessionError!MatchedProbe {
    const usb_devs = host.usb.enumerate(alloc, io) catch |e| return mapUsbSessionErr(e);
    defer alloc.free(usb_devs);

    const raws = alloc.alloc(probe.discovery.RawUsbDescriptor, usb_devs.len) catch return error.OutOfMemory;
    defer alloc.free(raws);
    for (usb_devs, 0..) |*d, i| raws[i] = toRawDescriptor(d, null);

    const probes = probe.discovery.collectProbes(alloc, raws) catch |e| return mapDiscoveryErr(e);
    defer alloc.free(probes);
    const chosen = probe.discovery.selectProbe(probes, requested_serial) catch |e| return mapDiscoveryErr(e);

    for (usb_devs) |*d| {
        const kind = probe.discovery.classifyDescriptor(toRawDescriptor(d, null)) orelse continue;
        if (kind == chosen.kind and d.vid == chosen.vid and d.pid == chosen.pid and
            d.bus == chosen.bus_number and d.address == chosen.device_address and
            d.interface_number == chosen.interface_number)
        {
            return .{ .info = chosen, .usb_dev = d.* };
        }
    }
    return error.ProbeNotFound;
}

fn toRawDescriptor(d: *const host.usb.UsbDeviceInfo, vcom: ?[]const u8) probe.discovery.RawUsbDescriptor {
    return .{
        .vid = d.vid,
        .pid = d.pid,
        .bus_number = d.bus,
        .device_address = d.address,
        .interface_number = d.interface_number,
        .interface_class = d.interface_class,
        .interface_subclass = d.interface_subclass,
        .interface_protocol = d.interface_protocol,
        .is_hid = d.transport == .hid,
        .serial = d.serial.slice(),
        .product = d.product.slice(),
        .interface_name = d.interface_name.slice(),
        .vcom_path = vcom,
    };
}

fn mapHostUsbErr(err: host.usb.UsbError) PacketError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.Stall => error.Stall,
        error.Disconnected => error.Disconnected,
        error.BufferTooSmall => error.BufferTooSmall,
        else => error.TransferFailed,
    };
}

fn mapUsbSessionErr(err: host.usb.UsbError) SessionError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.DeviceNotFound => error.ProbeNotFound,
        error.PermissionDenied => error.PermissionDenied,
        error.Timeout => error.Timeout,
        error.UnsupportedPlatform => error.Unsupported,
        else => error.IoError,
    };
}

fn mapHostSerialErr(err: host.serial.SerialError) probe.transport.SerialError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.UnsupportedPlatform => error.Unsupported,
        else => error.IoError,
    };
}

fn mapDiscoveryErr(err: probe.discovery.DiscoveryError) SessionError {
    return switch (err) {
        error.DuplicateSerial => error.DuplicateSerial,
        error.AmbiguousProbe => error.AmbiguousProbe,
        error.NoProbeFound, error.ProbeNotFound, error.InvalidSerial => error.ProbeNotFound,
        error.OutOfMemory => error.OutOfMemory,
    };
}

test "toRawDescriptor converts host UsbDeviceInfo to discovery RawUsbDescriptor accurately" {
    const dev = host.usb.UsbDeviceInfo{
        .vid = 0x1366,
        .pid = 0x1024,
        .bus = 2,
        .address = 45,
        .interface_number = 2,
        .interface_class = 0xFF,
        .interface_subclass = 0xFF,
        .interface_protocol = 0xFF,
        .serial = host.usb.BoundedStr.fromSlice("001086567198"),
        .product = host.usb.BoundedStr.fromSlice("J-Link OB-RA4M2"),
    };
    const raw = toRawDescriptor(&dev, "/dev/serial/by-id/usb-SEGGER_J-Link_001086567198-if00");
    try std.testing.expectEqual(@as(?probe.transport.ProbeKind, .jlink_ob_usb), probe.discovery.classifyDescriptor(raw));
    try std.testing.expectEqualStrings("001086567198", raw.serial);
}
