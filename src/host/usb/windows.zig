//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Windows native USB bulk (`WinUSB` + `SetupAPI`) and HID (`hid.dll`) host
//! transport backend.

const builtin = @import("builtin");
const std = @import("std");
const usb = @import("root.zig");

const windows = std.os.windows;

pub const GUID = extern struct {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [8]u8,
};

// GUID_DEVINTERFACE_USB_DEVICE {A5DCBF10-6530-11D2-901F-00C04FB951ED}
pub const guid_devinterface_usb_device = GUID{
    .data1 = 0xA5DC_BF10,
    .data2 = 0x6530,
    .data3 = 0x11D2,
    .data4 = .{ 0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED },
};

// GUID_DEVINTERFACE_HID {4D1E55B2-F16F-11CF-88CB-001111000030}
pub const guid_devinterface_hid = GUID{
    .data1 = 0x4D1E_55B2,
    .data2 = 0xF16F,
    .data3 = 0x11CF,
    .data4 = .{ 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 },
};

pub const UsbInterfaceDescriptor = extern struct {
    bLength: u8,
    bDescriptorType: u8,
    bInterfaceNumber: u8,
    bAlternateSetting: u8,
    bNumEndpoints: u8,
    bInterfaceClass: u8,
    bInterfaceSubClass: u8,
    bInterfaceProtocol: u8,
    iInterface: u8,
};

pub const WinUsbPipeInfo = extern struct {
    pipe_type: u32,
    pipe_id: u8,
    maximum_packet_size: u16,
    interval: u8,
};

pub const WinUsbSetupPacket = extern struct {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
};

pub const SpDeviceInterfaceData = extern struct {
    cb_size: u32 = @sizeOf(SpDeviceInterfaceData),
    interface_class_guid: GUID = .{ .data1 = 0, .data2 = 0, .data3 = 0, .data4 = @splat(0) },
    flags: u32 = 0,
    reserved: usize = 0,
};

pub const HidAttributes = extern struct {
    size: u32 = @sizeOf(HidAttributes),
    vendor_id: u16 = 0,
    product_id: u16 = 0,
    version_number: u16 = 0,
};

const pipe_transfer_timeout: u32 = 0x03;
const pipe_type_bulk: u32 = 2;
const digcf_present: u32 = 0x02;
const digcf_deviceinterface: u32 = 0x10;

const WinApi = if (builtin.os.tag == .windows) struct {
    const HDEVINFO = *anyopaque;
    const WINUSB_HANDLE = *anyopaque;
    const HANDLE = windows.HANDLE;
    const DWORD = windows.DWORD;
    const BOOL = windows.BOOL;
    const invalid_handle = windows.INVALID_HANDLE_VALUE;

    extern "kernel32" fn CreateFileW([*:0]const u16, DWORD, DWORD, ?*anyopaque, DWORD, DWORD, ?HANDLE) callconv(.winapi) HANDLE;
    extern "kernel32" fn ReadFile(HANDLE, [*]u8, DWORD, ?*DWORD, ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteFile(HANDLE, [*]const u8, DWORD, ?*DWORD, ?*anyopaque) callconv(.winapi) BOOL;

    extern "setupapi" fn SetupDiGetClassDevsW(?*const GUID, ?[*:0]const u16, ?*anyopaque, DWORD) callconv(.winapi) HDEVINFO;
    extern "setupapi" fn SetupDiEnumDeviceInterfaces(HDEVINFO, ?*anyopaque, *const GUID, DWORD, *SpDeviceInterfaceData) callconv(.winapi) BOOL;
    extern "setupapi" fn SetupDiGetDeviceInterfaceDetailW(HDEVINFO, *SpDeviceInterfaceData, ?*anyopaque, DWORD, ?*DWORD, ?*anyopaque) callconv(.winapi) BOOL;
    extern "setupapi" fn SetupDiDestroyDeviceInfoList(HDEVINFO) callconv(.winapi) BOOL;

    extern "winusb" fn WinUsb_Initialize(HANDLE, *?WINUSB_HANDLE) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_Free(WINUSB_HANDLE) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_QueryInterfaceSettings(WINUSB_HANDLE, u8, *UsbInterfaceDescriptor) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_QueryPipe(WINUSB_HANDLE, u8, u8, *WinUsbPipeInfo) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_SetPipePolicy(WINUSB_HANDLE, u8, u32, u32, *const anyopaque) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_WritePipe(WINUSB_HANDLE, u8, [*]const u8, u32, *u32, ?*anyopaque) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_ReadPipe(WINUSB_HANDLE, u8, [*]u8, u32, *u32, ?*anyopaque) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_ControlTransfer(WINUSB_HANDLE, WinUsbSetupPacket, ?[*]u8, u32, *u32, ?*anyopaque) callconv(.winapi) BOOL;
    extern "winusb" fn WinUsb_ResetPipe(WINUSB_HANDLE, u8) callconv(.winapi) BOOL;

    extern "hid" fn HidD_GetAttributes(HANDLE, *HidAttributes) callconv(.winapi) BOOL;
    extern "hid" fn HidD_GetProductString(HANDLE, [*]u16, u32) callconv(.winapi) BOOL;
    extern "hid" fn HidD_GetSerialNumberString(HANDLE, [*]u16, u32) callconv(.winapi) BOOL;
} else struct {};

pub const BulkDevice = struct {
    file: if (builtin.os.tag == .windows) windows.HANDLE else usize = undefined,
    winusb: ?*anyopaque = null,
    ep_in: u8 = 0,
    ep_out: u8 = 0,
    mps: u16 = 64,

    pub fn open(info: usb.UsbDeviceInfo) usb.UsbError!BulkDevice {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        const file = try openDevicePath(info.device_path.slice(), 0x4000_0000);
        errdefer windows.CloseHandle(file);

        var handle: ?WinApi.WINUSB_HANDLE = null;
        if (!WinApi.WinUsb_Initialize(file, &handle).toBool() or handle == null) return error.ClaimFailed;
        var dev = BulkDevice{ .file = file, .winusb = handle };
        errdefer dev.close();
        try dev.discoverPipes();
        return dev;
    }

    fn discoverPipes(self: *BulkDevice) usb.UsbError!void {
        const handle = self.winusb orelse return error.ClaimFailed;
        var desc: UsbInterfaceDescriptor = undefined;
        if (!WinApi.WinUsb_QueryInterfaceSettings(handle, 0, &desc).toBool()) return error.ClaimFailed;
        var idx: u8 = 0;
        while (idx < desc.bNumEndpoints) : (idx += 1) {
            var pipe: WinUsbPipeInfo = undefined;
            if (!WinApi.WinUsb_QueryPipe(handle, 0, idx, &pipe).toBool()) continue;
            if (pipe.pipe_type != pipe_type_bulk) continue;
            if (usb.isInEndpoint(pipe.pipe_id)) {
                if (self.ep_in == 0) self.ep_in = pipe.pipe_id;
            } else if (self.ep_out == 0) {
                self.ep_out = pipe.pipe_id;
            }
            if (pipe.maximum_packet_size > 0) self.mps = pipe.maximum_packet_size;
        }
        if (self.ep_in == 0 or self.ep_out == 0) return error.InvalidEndpoint;
    }

    pub fn close(self: *BulkDevice) void {
        if (builtin.os.tag != .windows) return;
        if (self.winusb) |h| {
            _ = WinApi.WinUsb_Free(h);
            self.winusb = null;
        }
        if (self.file != WinApi.invalid_handle) {
            windows.CloseHandle(self.file);
            self.file = WinApi.invalid_handle;
        }
    }

    pub fn bulkWrite(self: *BulkDevice, data: []const u8, timeout_ms: u32) usb.UsbError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        const handle = self.winusb orelse return error.OpenFailed;
        var to = timeout_ms;
        _ = WinApi.WinUsb_SetPipePolicy(handle, self.ep_out, pipe_transfer_timeout, 4, &to);
        var sent: u32 = 0;
        if (!WinApi.WinUsb_WritePipe(handle, self.ep_out, data.ptr, @intCast(data.len), &sent, null).toBool()) {
            return error.TransferFailed;
        }
        return sent;
    }

    pub fn bulkRead(self: *BulkDevice, buf: []u8, timeout_ms: u32) usb.UsbError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        const handle = self.winusb orelse return error.OpenFailed;
        var to = timeout_ms;
        _ = WinApi.WinUsb_SetPipePolicy(handle, self.ep_in, pipe_transfer_timeout, 4, &to);
        var got: u32 = 0;
        if (!WinApi.WinUsb_ReadPipe(handle, self.ep_in, buf.ptr, @intCast(buf.len), &got, null).toBool()) {
            return error.TransferFailed;
        }
        return got;
    }

    pub fn controlTransfer(self: *BulkDevice, setup: usb.ControlSetup, data: []u8) usb.UsbError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        const handle = self.winusb orelse return error.OpenFailed;
        const pkt = WinUsbSetupPacket{
            .request_type = setup.request_type,
            .request = setup.request,
            .value = setup.value,
            .index = setup.index,
            .length = @intCast(data.len),
        };
        var got: u32 = 0;
        const ptr: ?[*]u8 = if (data.len > 0) data.ptr else null;
        if (!WinApi.WinUsb_ControlTransfer(handle, pkt, ptr, @intCast(data.len), &got, null).toBool()) {
            return error.TransferFailed;
        }
        return got;
    }

    pub fn clearHalt(self: *BulkDevice, endpoint: u8) usb.UsbError!void {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        const handle = self.winusb orelse return error.OpenFailed;
        if (!WinApi.WinUsb_ResetPipe(handle, endpoint).toBool()) return error.TransferFailed;
    }

    pub fn maxPacketSize(self: *const BulkDevice) u16 {
        return self.mps;
    }
};

pub const HidDevice = struct {
    file: if (builtin.os.tag == .windows) windows.HANDLE else usize = undefined,

    pub fn open(info: usb.UsbDeviceInfo) usb.UsbError!HidDevice {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        return .{ .file = try openDevicePath(info.device_path.slice(), 0) };
    }

    pub fn close(self: *HidDevice) void {
        if (builtin.os.tag != .windows) return;
        if (self.file != WinApi.invalid_handle) {
            windows.CloseHandle(self.file);
            self.file = WinApi.invalid_handle;
        }
    }

    pub fn writeReport(self: *HidDevice, report: []const u8) usb.UsbError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        var sent: windows.DWORD = 0;
        if (!WinApi.WriteFile(self.file, report.ptr, @intCast(report.len), &sent, null).toBool()) {
            return error.TransferFailed;
        }
        return sent;
    }

    pub fn readReport(self: *HidDevice, buf: []u8, _: u32) usb.UsbError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        var got: windows.DWORD = 0;
        if (!WinApi.ReadFile(self.file, buf.ptr, @intCast(buf.len), &got, null).toBool()) {
            return error.TransferFailed;
        }
        return got;
    }
};

fn openDevicePath(path: []const u8, flags: u32) usb.UsbError!windows.HANDLE {
    if (path.len == 0 or path.len >= 256) return error.OpenFailed;
    var wide: [257:0]u16 = undefined;
    for (path, 0..) |c, i| wide[i] = c;
    wide[path.len] = 0;
    const file = WinApi.CreateFileW(wide[0..path.len :0], 0xC000_0000, 0x3, null, 3, flags, null);
    if (file == WinApi.invalid_handle) return error.OpenFailed;
    return file;
}

pub fn enumerate(allocator: std.mem.Allocator) usb.UsbError![]usb.UsbDeviceInfo {
    if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
    var list: std.ArrayList(usb.UsbDeviceInfo) = .empty;
    errdefer list.deinit(allocator);
    try enumerateByGuid(allocator, &guid_devinterface_usb_device, .bulk, &list);
    try enumerateByGuid(allocator, &guid_devinterface_hid, .hid, &list);
    return list.toOwnedSlice(allocator);
}

fn enumerateByGuid(
    allocator: std.mem.Allocator,
    guid: *const GUID,
    kind: usb.TransportKind,
    list: *std.ArrayList(usb.UsbDeviceInfo),
) usb.UsbError!void {
    const dev_info = WinApi.SetupDiGetClassDevsW(guid, null, null, digcf_present | digcf_deviceinterface);
    if (dev_info == WinApi.invalid_handle) return;
    defer _ = WinApi.SetupDiDestroyDeviceInfoList(dev_info);

    var index: u32 = 0;
    while (true) : (index += 1) {
        var iface_data: SpDeviceInterfaceData = .{};
        if (!WinApi.SetupDiEnumDeviceInterfaces(dev_info, null, guid, index, &iface_data).toBool()) break;
        var req_size: u32 = 0;
        _ = WinApi.SetupDiGetDeviceInterfaceDetailW(dev_info, &iface_data, null, 0, &req_size, null);
        if (req_size < 6 or req_size > 1024) continue;

        var raw: [1024]u8 align(4) = undefined;
        std.mem.writeInt(u32, raw[0..4], if (@sizeOf(usize) == 8) 8 else 6, .little);
        if (!WinApi.SetupDiGetDeviceInterfaceDetailW(dev_info, &iface_data, &raw, req_size, null, null).toBool()) continue;

        var narrow: [256]u8 = undefined;
        const path = decodeDetailPath(raw[4..req_size], &narrow) orelse continue;
        const parsed = parseDevicePathId(path) orelse continue;
        var info = usb.UsbDeviceInfo{
            .vid = parsed.vid,
            .pid = parsed.pid,
            .transport = kind,
            .serial = usb.BoundedStr.fromSlice(parsed.serial),
            .device_path = usb.BoundedPath.fromSlice(path),
        };
        if (kind == .hid) fillHidStrings(&info);
        try list.append(allocator, info);
    }
}

fn fillHidStrings(info: *usb.UsbDeviceInfo) void {
    var dev = HidDevice.open(info.*) catch return;
    defer dev.close();
    var attrs: HidAttributes = .{};
    if (WinApi.HidD_GetAttributes(dev.file, &attrs).toBool()) {
        info.vid = attrs.vendor_id;
        info.pid = attrs.product_id;
    }
    var wbuf: [128]u16 = @splat(0);
    var nbuf: [128]u8 = undefined;
    if (WinApi.HidD_GetProductString(dev.file, &wbuf, @sizeOf(@TypeOf(wbuf))).toBool()) {
        if (utf16ToAscii(&wbuf, &nbuf)) |s| info.product = usb.BoundedStr.fromSlice(s);
    }
    wbuf = @splat(0);
    if (WinApi.HidD_GetSerialNumberString(dev.file, &wbuf, @sizeOf(@TypeOf(wbuf))).toBool()) {
        if (utf16ToAscii(&wbuf, &nbuf)) |s| info.serial = usb.BoundedStr.fromSlice(s);
    }
}

fn decodeDetailPath(bytes: []const u8, out: []u8) ?[]const u8 {
    var n: usize = 0;
    for (0..bytes.len / 2) |i| {
        const ch = std.mem.readInt(u16, bytes[i * 2 ..][0..2], .little);
        if (ch == 0) break;
        if (n >= out.len or ch >= 0x80) return null;
        out[n] = @intCast(ch);
        n += 1;
    }
    return if (n > 0) out[0..n] else null;
}

fn utf16ToAscii(wide: []const u16, out: []u8) ?[]const u8 {
    var n: usize = 0;
    for (wide) |u| {
        if (u == 0 or n >= out.len) break;
        out[n] = if (u < 0x80) @intCast(u) else '?';
        n += 1;
    }
    return if (n > 0) out[0..n] else null;
}

pub const ParsedPathId = struct { vid: u16, pid: u16, serial: []const u8 };

pub fn parseDevicePathId(path: []const u8) ?ParsedPathId {
    const vid_pos = std.ascii.findIgnoreCase(path, "VID_") orelse return null;
    if (vid_pos + 8 > path.len) return null;
    const vid = usb.parseHexU16(path[vid_pos + 4 .. vid_pos + 8]) orelse return null;

    const pid_pos = std.ascii.findIgnoreCase(path[vid_pos..], "PID_") orelse return null;
    const pid_start = vid_pos + pid_pos + 4;
    if (pid_start + 4 > path.len) return null;
    const pid = usb.parseHexU16(path[pid_start .. pid_start + 4]) orelse return null;

    const after_pid = path[pid_start + 4 ..];
    const hash1 = std.mem.indexOfScalar(u8, after_pid, '#') orelse return .{ .vid = vid, .pid = pid, .serial = "" };
    const rest = after_pid[hash1 + 1 ..];
    const hash2 = std.mem.indexOfScalar(u8, rest, '#') orelse rest.len;
    return .{ .vid = vid, .pid = pid, .serial = rest[0..hash2] };
}

test "Windows WinUSB device path parser extracts VID PID and serial" {
    const sample = "\\\\?\\usb#vid_1366&pid_0105#001083322193#{a5dcbf10-6530-11d2-901f-00c04fb951ed}";
    const parsed = parseDevicePathId(sample).?;
    try std.testing.expectEqual(@as(u16, 0x1366), parsed.vid);
    try std.testing.expectEqual(@as(u16, 0x0105), parsed.pid);
    try std.testing.expectEqualStrings("001083322193", parsed.serial);
}

test "Windows HID and WinUSB descriptor structs match Win32 ABI" {
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(GUID));
    try std.testing.expectEqual(@as(usize, 9), @sizeOf(UsbInterfaceDescriptor));
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(WinUsbSetupPacket));
    try std.testing.expectEqual(@as(usize, 12), @sizeOf(HidAttributes));
}
