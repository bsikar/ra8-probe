//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Windows native Win32 serial port (`CreateFileW`/`DCB`/`COMMTIMEOUTS`) and
//! `CfgMgr32` identity-pinned VCOM resolver refusing COM0, COM1, COM3, and COM9.

const builtin = @import("builtin");
const std = @import("std");
const serial = @import("root.zig");

const windows = std.os.windows;

pub const Dcb = extern struct {
    dcb_length: u32 = @sizeOf(Dcb),
    baud_rate: u32 = 115_200,
    flags: u32 = 0x0001 | 0x0010 | 0x1000,
    reserved: u16 = 0,
    xon_lim: u16 = 0,
    xoff_lim: u16 = 0,
    byte_size: u8 = 8,
    parity: u8 = 0,
    stop_bits: u8 = 0,
    xon_char: u8 = 0,
    xoff_char: u8 = 0,
    error_char: u8 = 0,
    eof_char: u8 = 0,
    evt_char: u8 = 0,
    reserved1: u16 = 0,
};

pub const CommTimeouts = extern struct {
    read_interval: u32 = 15,
    read_multiplier: u32 = 0,
    read_constant: u32 = 25,
    write_multiplier: u32 = 0,
    write_constant: u32 = 25,
};

const WinApi = if (builtin.os.tag == .windows) struct {
    const HANDLE = windows.HANDLE;
    const DWORD = windows.DWORD;
    const BOOL = windows.BOOL;
    const DEVINST = u32;
    const HKEY = *opaque {};
    const invalid_handle = windows.INVALID_HANDLE_VALUE;

    extern "kernel32" fn CreateFileW(
        name: [*:0]const u16,
        access: DWORD,
        share: DWORD,
        sec: ?*anyopaque,
        creation: DWORD,
        flags: DWORD,
        template: ?HANDLE,
    ) callconv(.winapi) HANDLE;
    extern "kernel32" fn ReadFile(
        file: HANDLE,
        buf: [*]u8,
        len: DWORD,
        read: ?*DWORD,
        ov: ?*anyopaque,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteFile(
        file: HANDLE,
        buf: [*]const u8,
        len: DWORD,
        written: ?*DWORD,
        ov: ?*anyopaque,
    ) callconv(.winapi) BOOL;
    extern "kernel32" fn GetCommState(file: HANDLE, dcb: *Dcb) callconv(.winapi) BOOL;
    extern "kernel32" fn SetCommState(file: HANDLE, dcb: *const Dcb) callconv(.winapi) BOOL;
    extern "kernel32" fn SetCommTimeouts(file: HANDLE, to: *const CommTimeouts) callconv(.winapi) BOOL;
    extern "kernel32" fn PurgeComm(file: HANDLE, flags: u32) callconv(.winapi) BOOL;

    extern "cfgmgr32" fn CM_Get_Device_ID_List_SizeW(len: *u32, filter: [*:0]const u16, flags: u32) callconv(.winapi) u32;
    extern "cfgmgr32" fn CM_Get_Device_ID_ListW(filter: [*:0]const u16, buf: [*]u16, len: u32, flags: u32) callconv(.winapi) u32;
    extern "cfgmgr32" fn CM_Locate_DevNodeW(inst: *DEVINST, id: [*:0]const u16, flags: u32) callconv(.winapi) u32;
    extern "cfgmgr32" fn CM_Get_Child(child: *DEVINST, inst: DEVINST, flags: u32) callconv(.winapi) u32;
    extern "cfgmgr32" fn CM_Get_Sibling(next: *DEVINST, inst: DEVINST, flags: u32) callconv(.winapi) u32;
    extern "cfgmgr32" fn CM_Open_DevNode_Key(
        inst: DEVINST,
        access: u32,
        profile: u32,
        disposition: u32,
        key: *HKEY,
        flags: u32,
    ) callconv(.winapi) u32;

    extern "advapi32" fn RegQueryValueExW(
        key: HKEY,
        name: [*:0]const u16,
        reserved: ?*u32,
        kind: ?*u32,
        data: ?[*]u8,
        len: *u32,
    ) callconv(.winapi) i32;
    extern "advapi32" fn RegCloseKey(key: HKEY) callconv(.winapi) i32;
} else struct {};

/// Refuses system/non-probe COM ports (COM0, COM1, COM3, COM9) and malformed names.
pub fn allowedComName(port_name: []const u8) bool {
    if (port_name.len < 4 or port_name.len > 10) return false;
    if (!std.ascii.startsWithIgnoreCase(port_name, "COM")) return false;
    for (port_name[3..]) |ch| {
        if (!std.ascii.isDigit(ch)) return false;
    }
    const number = std.fmt.parseInt(u16, port_name[3..], 10) catch return false;
    return number != 0 and number != 1 and number != 3 and number != 9;
}

/// Matches a composite SEGGER USB parent instance ID (`USB\VID_1366&PID_xxxx\<sn>`).
pub fn matchesCompositeDeviceId(id: []const u8, serial_12: []const u8) bool {
    if (!std.ascii.startsWithIgnoreCase(id, "USB\\VID_1366&PID_")) return false;
    if (std.ascii.findIgnoreCase(id, "&MI_") != null) return false;
    var tail_buf: [20]u8 = undefined;
    const tail = std.fmt.bufPrint(&tail_buf, "\\{s}", .{serial_12}) catch return false;
    return std.ascii.endsWithIgnoreCase(id, tail);
}

pub fn findVcom(serial_12: []const u8, out: []u8) serial.SerialError!?[]const u8 {
    if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
    const usb_filter = std.unicode.utf8ToUtf16LeStringLiteral("USB");
    const flags: u32 = 0x1 | 0x100;
    var size: u32 = 0;
    if (WinApi.CM_Get_Device_ID_List_SizeW(&size, usb_filter, flags) != 0) return error.DeviceListFailed;
    const ids = std.heap.page_allocator.alloc(u16, size) catch return error.OutOfMemory;
    defer std.heap.page_allocator.free(ids);
    if (WinApi.CM_Get_Device_ID_ListW(usb_filter, ids.ptr, size, flags) != 0) return error.DeviceListFailed;

    var found: ?[]const u8 = null;
    var it = std.mem.splitScalar(u16, ids, 0);
    while (it.next()) |id| {
        if (id.len == 0 or id.len > 200) continue;
        var narrow: [200]u8 = undefined;
        for (id, 0..) |unit, i| narrow[i] = if (unit < 0x80) @intCast(unit) else '?';
        if (!matchesCompositeDeviceId(narrow[0..id.len], serial_12)) continue;
        if (found != null) return error.DuplicateSerial;
        var wide: [201:0]u16 = undefined;
        @memcpy(wide[0..id.len], id);
        wide[id.len] = 0;
        const name = try resolveChildPortName(wide[0..id.len :0], out);
        if (name) |n| {
            if (!allowedComName(n)) return error.ForbiddenSerialPort;
            found = n;
        }
    }
    return found;
}

fn resolveChildPortName(id: [:0]const u16, out: []u8) serial.SerialError!?[]const u8 {
    var parent: WinApi.DEVINST = 0;
    if (WinApi.CM_Locate_DevNodeW(&parent, id.ptr, 0) != 0) return null;
    var child: WinApi.DEVINST = 0;
    if (WinApi.CM_Get_Child(&child, parent, 0) != 0) return null;
    while (true) {
        if (try queryNodePortName(child, out)) |name| return name;
        if (WinApi.CM_Get_Sibling(&child, child, 0) != 0) return null;
    }
}

fn queryNodePortName(inst: WinApi.DEVINST, out: []u8) serial.SerialError!?[]const u8 {
    var key: WinApi.HKEY = undefined;
    if (WinApi.CM_Open_DevNode_Key(inst, 0x20019, 0, 1, &key, 0) != 0) return null;
    defer _ = WinApi.RegCloseKey(key);
    var data: [64]u16 = undefined;
    var len: u32 = @sizeOf(@TypeOf(data));
    const value_name = std.unicode.utf8ToUtf16LeStringLiteral("PortName");
    if (WinApi.RegQueryValueExW(key, value_name, null, null, @ptrCast(&data), &len) != 0) return null;
    const units = std.mem.sliceTo(data[0 .. len / 2], 0);
    if (units.len == 0 or units.len > out.len) return error.BadPortName;
    for (units, 0..) |unit, i| {
        if (unit >= 0x80) return error.BadPortName;
        out[i] = @intCast(unit);
    }
    return out[0..units.len];
}

pub const Port = struct {
    handle: if (builtin.os.tag == .windows) windows.HANDLE else usize = undefined,

    pub fn open(port_name: []const u8, cfg: serial.Config) serial.SerialError!Port {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        if (!allowedComName(port_name)) return error.ForbiddenSerialPort;
        var narrow: [24]u8 = undefined;
        const dev = std.fmt.bufPrint(&narrow, "\\\\.\\{s}", .{port_name}) catch return error.ForbiddenSerialPort;
        var wide: [25:0]u16 = undefined;
        for (dev, 0..) |ch, i| wide[i] = ch;
        wide[dev.len] = 0;

        const handle = WinApi.CreateFileW(wide[0..dev.len :0], 0xC000_0000, 0, null, 3, 0, null);
        if (handle == WinApi.invalid_handle) return error.SerialOpenFailed;
        errdefer windows.CloseHandle(handle);

        var port = Port{ .handle = handle };
        try port.setBaud(cfg.baud_rate);
        const timeouts = CommTimeouts{ .read_constant = @max(@as(u32, 25), cfg.read_timeout_ms) };
        if (!WinApi.SetCommTimeouts(handle, &timeouts).toBool()) return error.SerialConfigFailed;
        _ = WinApi.PurgeComm(handle, 0x000F);
        return port;
    }

    pub fn close(self: *Port) void {
        if (builtin.os.tag != .windows) return;
        if (self.handle != WinApi.invalid_handle) {
            windows.CloseHandle(self.handle);
            self.handle = WinApi.invalid_handle;
        }
    }

    pub fn write(self: *Port, data: []const u8) serial.SerialError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        var sent: windows.DWORD = 0;
        if (!WinApi.WriteFile(self.handle, data.ptr, @intCast(data.len), &sent, null).toBool()) {
            return error.SerialWriteFailed;
        }
        return sent;
    }

    pub fn read(self: *Port, buf: []u8, timeout_ms: u32) serial.SerialError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        const timeouts = CommTimeouts{ .read_constant = timeout_ms };
        _ = WinApi.SetCommTimeouts(self.handle, &timeouts);
        var got: windows.DWORD = 0;
        if (!WinApi.ReadFile(self.handle, buf.ptr, @intCast(buf.len), &got, null).toBool()) {
            return error.SerialReadFailed;
        }
        if (got == 0) return error.Timeout;
        return got;
    }

    pub fn readBounded(
        self: *Port,
        io: std.Io,
        out: []u8,
        timeout_ms: u32,
        idle_ms: u32,
        cancel: ?*const std.atomic.Value(bool),
    ) serial.SerialError!usize {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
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
            var got: windows.DWORD = 0;
            const ask: windows.DWORD = @intCast(@min(out.len - total, 256));
            if (!WinApi.ReadFile(self.handle, out[total..].ptr, ask, &got, null).toBool()) {
                return error.SerialReadFailed;
            }
            if (got > 0) {
                total += got;
                last_rx = std.Io.Clock.awake.now(io).nanoseconds;
            }
        }
        return total;
    }

    pub fn setBaud(self: *Port, baud_rate: u32) serial.SerialError!void {
        if (builtin.os.tag != .windows) return error.UnsupportedPlatform;
        var dcb: Dcb = .{};
        if (!WinApi.GetCommState(self.handle, &dcb).toBool()) return error.SerialConfigFailed;
        dcb.baud_rate = baud_rate;
        dcb.byte_size = 8;
        dcb.parity = 0;
        dcb.stop_bits = 0;
        dcb.flags = 0x0001 | 0x0010 | 0x1000;
        if (!WinApi.SetCommState(self.handle, &dcb).toBool()) return error.SerialConfigFailed;
    }

    pub fn flush(self: *Port) void {
        if (builtin.os.tag != .windows) return;
        _ = WinApi.PurgeComm(self.handle, 0x000F);
    }
};

test "Windows COM guard refuses COM0 COM1 COM3 COM9 and malformed names" {
    try std.testing.expect(allowedComName("COM13"));
    try std.testing.expect(allowedComName("COM14"));
    try std.testing.expect(!allowedComName("COM0"));
    try std.testing.expect(!allowedComName("COM1"));
    try std.testing.expect(!allowedComName("COM3"));
    try std.testing.expect(!allowedComName("COM9"));
    try std.testing.expect(!allowedComName("\\\\.\\COM13"));
    try std.testing.expect(!allowedComName("LPT1"));
}

test "Windows CfgMgr32 composite device ID matcher binds only parent J-Link serial" {
    try std.testing.expect(matchesCompositeDeviceId("USB\\VID_1366&PID_0105\\001083322193", "001083322193"));
    try std.testing.expect(matchesCompositeDeviceId("USB\\VID_1366&PID_1024\\001083322193", "001083322193"));
    try std.testing.expect(!matchesCompositeDeviceId("USB\\VID_1366&PID_1024&MI_00\\9&2559DCD&0&0000", "001083322193"));
    try std.testing.expect(!matchesCompositeDeviceId("USB\\VID_0403&PID_6001\\001083322193", "001083322193"));
}
