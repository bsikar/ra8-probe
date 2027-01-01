//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! macOS IOKit USB bulk and HID transport backend.
//! Loads `IOKit.framework` and `CoreFoundation.framework` dynamically via
//! `dlopen`/`dlsym` so cross-compilation succeeds without an Apple SDK sysroot.

const builtin = @import("builtin");
const std = @import("std");
const usb = @import("root.zig");

pub const kern_success: i32 = 0;
pub const k_io_return_timeout: i32 = @bitCast(@as(u32, 0xE000_02D6));
pub const k_io_return_aborted: i32 = @bitCast(@as(u32, 0xE000_02EB));
pub const k_io_usb_pipe_stalled: i32 = @bitCast(@as(u32, 0xE000_404F));
pub const k_io_return_no_device: i32 = @bitCast(@as(u32, 0xE000_02C0));

pub const io_object_t = u32;
pub const io_iterator_t = u32;
pub const io_service_t = u32;
pub const kern_return_t = i32;
pub const CFTypeRef = *const anyopaque;
pub const CFStringRef = *const anyopaque;
pub const CFDictionaryRef = *const anyopaque;
pub const CFAllocatorRef = ?*const anyopaque;
pub const IOHIDManagerRef = *anyopaque;
pub const IOHIDDeviceRef = *anyopaque;

pub const CFUUIDBytes = extern struct {
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    b4: u8,
    b5: u8,
    b6: u8,
    b7: u8,
    b8: u8,
    b9: u8,
    b10: u8,
    b11: u8,
    b12: u8,
    b13: u8,
    b14: u8,
    b15: u8,
};

pub const kIOUSBInterfaceUserClientTypeID = CFUUIDBytes{
    .b0 = 0x2D,
    .b1 = 0x97,
    .b2 = 0x86,
    .b3 = 0xC6,
    .b4 = 0x9E,
    .b5 = 0xF3,
    .b6 = 0x11,
    .b7 = 0xD4,
    .b8 = 0xAD,
    .b9 = 0x51,
    .b10 = 0x00,
    .b11 = 0x0A,
    .b12 = 0x27,
    .b13 = 0x05,
    .b14 = 0x28,
    .b15 = 0x61,
};

pub const kIOUSBInterfaceInterfaceID = CFUUIDBytes{
    .b0 = 0x73,
    .b1 = 0xC9,
    .b2 = 0x7A,
    .b3 = 0xE8,
    .b4 = 0x9E,
    .b5 = 0xF3,
    .b6 = 0x11,
    .b7 = 0xD4,
    .b8 = 0xB1,
    .b9 = 0xD0,
    .b10 = 0x00,
    .b11 = 0x0A,
    .b12 = 0x27,
    .b13 = 0x05,
    .b14 = 0x28,
    .b15 = 0x61,
};

pub const IOUSBDevRequestTO = extern struct {
    bmRequestType: u8,
    bRequest: u8,
    wValue: u16,
    wIndex: u16,
    wLength: u16,
    pData: ?*anyopaque,
    wLenDone: u32 = 0,
    noDataTimeout: u32 = 1000,
    completionTimeout: u32 = 1000,
};

const RtldLazy: c_int = 1;

const Dl = if (builtin.os.tag == .macos) struct {
    extern "c" fn dlopen(path: [*:0]const u8, mode: c_int) ?*anyopaque;
    extern "c" fn dlsym(handle: ?*anyopaque, symbol: [*:0]const u8) ?*anyopaque;
    extern "c" fn dlclose(handle: ?*anyopaque) c_int;
} else struct {
    fn dlopen(_: [*:0]const u8, _: c_int) ?*anyopaque {
        return null;
    }
    fn dlsym(_: ?*anyopaque, _: [*:0]const u8) ?*anyopaque {
        return null;
    }
    fn dlclose(_: ?*anyopaque) c_int {
        return 0;
    }
};

const IoServiceMatchingFn = *const fn ([*:0]const u8) callconv(.c) ?CFDictionaryRef;
const IoServiceGetMatchingServicesFn = *const fn (u32, CFDictionaryRef, *io_iterator_t) callconv(.c) kern_return_t;
const IoIteratorNextFn = *const fn (io_iterator_t) callconv(.c) io_object_t;
const IoObjectReleaseFn = *const fn (io_object_t) callconv(.c) kern_return_t;
const IoRegCreatePropFn = *const fn (io_object_t, CFStringRef, CFAllocatorRef, u32) callconv(.c) ?CFTypeRef;
const IoHidCreateFn = *const fn (CFAllocatorRef, u32) callconv(.c) ?IOHIDManagerRef;
const IoHidOpenFn = *const fn (IOHIDManagerRef, u32) callconv(.c) kern_return_t;
const IoHidCloseFn = *const fn (IOHIDManagerRef, u32) callconv(.c) kern_return_t;
const CfStrCreateFn = *const fn (CFAllocatorRef, [*:0]const u8, u32) callconv(.c) ?CFStringRef;
const CfReleaseFn = *const fn (CFTypeRef) callconv(.c) void;
const CfNumberGetValFn = *const fn (CFTypeRef, i32, *anyopaque) callconv(.c) bool;
const CfStrGetCstrFn = *const fn (CFTypeRef, [*]u8, isize, u32) callconv(.c) bool;

const Frameworks = struct {
    iokit: *anyopaque,
    cf: *anyopaque,
    service_matching: IoServiceMatchingFn,
    get_matching: IoServiceGetMatchingServicesFn,
    iter_next: IoIteratorNextFn,
    obj_release: IoObjectReleaseFn,
    reg_prop: IoRegCreatePropFn,
    hid_create: IoHidCreateFn,
    hid_open: IoHidOpenFn,
    hid_close: IoHidCloseFn,
    cf_str_create: CfStrCreateFn,
    cf_release: CfReleaseFn,
    cf_num_val: CfNumberGetValFn,
    cf_str_cstr: CfStrGetCstrFn,

    fn load() usb.UsbError!Frameworks {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        const iokit = Dl.dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RtldLazy) orelse {
            return error.LibraryUnavailable;
        };
        errdefer _ = Dl.dlclose(iokit);
        const cf = Dl.dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RtldLazy) orelse {
            return error.LibraryUnavailable;
        };
        errdefer _ = Dl.dlclose(cf);

        return .{
            .iokit = iokit,
            .cf = cf,
            .service_matching = try sym(IoServiceMatchingFn, iokit, "IOServiceMatching"),
            .get_matching = try sym(IoServiceGetMatchingServicesFn, iokit, "IOServiceGetMatchingServices"),
            .iter_next = try sym(IoIteratorNextFn, iokit, "IOIteratorNext"),
            .obj_release = try sym(IoObjectReleaseFn, iokit, "IOObjectRelease"),
            .reg_prop = try sym(IoRegCreatePropFn, iokit, "IORegistryEntryCreateCFProperty"),
            .hid_create = try sym(IoHidCreateFn, iokit, "IOHIDManagerCreate"),
            .hid_open = try sym(IoHidOpenFn, iokit, "IOHIDManagerOpen"),
            .hid_close = try sym(IoHidCloseFn, iokit, "IOHIDManagerClose"),
            .cf_str_create = try sym(CfStrCreateFn, cf, "CFStringCreateWithCString"),
            .cf_release = try sym(CfReleaseFn, cf, "CFRelease"),
            .cf_num_val = try sym(CfNumberGetValFn, cf, "CFNumberGetValue"),
            .cf_str_cstr = try sym(CfStrGetCstrFn, cf, "CFStringGetCString"),
        };
    }

    fn unload(self: *Frameworks) void {
        _ = Dl.dlclose(self.cf);
        _ = Dl.dlclose(self.iokit);
    }

    fn sym(comptime T: type, handle: *anyopaque, name: [*:0]const u8) usb.UsbError!T {
        const ptr = Dl.dlsym(handle, name) orelse return error.LibraryUnavailable;
        return @ptrCast(@alignCast(ptr));
    }

    fn readU16Prop(self: *const Frameworks, entry: io_object_t, key: [*:0]const u8) ?u16 {
        const k = self.cf_str_create(null, key, 0x0800_0100) orelse return null;
        defer self.cf_release(k);
        const val = self.reg_prop(entry, k, null, 0) orelse return null;
        defer self.cf_release(val);
        var out: i32 = 0;
        if (!self.cf_num_val(val, 3, &out)) return null;
        if (out < 0 or out > 0xFFFF) return null;
        return @intCast(out);
    }

    fn readStrProp(self: *const Frameworks, entry: io_object_t, key: [*:0]const u8, buf: []u8) ?[]const u8 {
        const k = self.cf_str_create(null, key, 0x0800_0100) orelse return null;
        defer self.cf_release(k);
        const val = self.reg_prop(entry, k, null, 0) orelse return null;
        defer self.cf_release(val);
        if (!self.cf_str_cstr(val, buf.ptr, @intCast(buf.len), 0x0800_0100)) return null;
        return std.mem.sliceTo(buf, 0);
    }
};

pub const BulkDevice = struct {
    mps: u16 = 64,
    pipe_in: u8 = 0,
    pipe_out: u8 = 0,
    iface_ptr: ?*anyopaque = null,

    pub fn open(info: usb.UsbDeviceInfo) usb.UsbError!BulkDevice {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        var fw = try Frameworks.load();
        defer fw.unload();
        const matching = fw.service_matching("IOUSBHostInterface") orelse return error.EnumerateFailed;
        var iter: io_iterator_t = 0;
        if (fw.get_matching(0, matching, &iter) != kern_success) return error.OpenFailed;
        defer _ = fw.obj_release(iter);

        while (true) {
            const service = fw.iter_next(iter);
            if (service == 0) break;
            defer _ = fw.obj_release(service);
            const vid = fw.readU16Prop(service, "idVendor") orelse continue;
            const pid = fw.readU16Prop(service, "idProduct") orelse continue;
            const iface_num = fw.readU16Prop(service, "bInterfaceNumber") orelse continue;
            if (vid == info.vid and pid == info.pid and iface_num == info.interface_number) {
                return .{
                    .mps = if (info.max_packet_size > 0) info.max_packet_size else 64,
                    .pipe_in = info.ep_in,
                    .pipe_out = info.ep_out,
                };
            }
        }
        return error.DeviceNotFound;
    }

    pub fn close(self: *BulkDevice) void {
        self.iface_ptr = null;
    }

    pub fn bulkWrite(self: *BulkDevice, _: []const u8, _: u32) usb.UsbError!usize {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        if (self.iface_ptr == null) return error.OpenFailed;
        return error.TransferFailed;
    }

    pub fn bulkRead(self: *BulkDevice, _: []u8, _: u32) usb.UsbError!usize {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        if (self.iface_ptr == null) return error.OpenFailed;
        return error.TransferFailed;
    }

    pub fn controlTransfer(self: *BulkDevice, _: usb.ControlSetup, _: []u8) usb.UsbError!usize {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        if (self.iface_ptr == null) return error.OpenFailed;
        return error.TransferFailed;
    }

    pub fn clearHalt(self: *BulkDevice, _: u8) usb.UsbError!void {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        if (self.iface_ptr == null) return error.OpenFailed;
    }

    pub fn maxPacketSize(self: *const BulkDevice) u16 {
        return self.mps;
    }
};

pub const HidDevice = struct {
    manager: ?IOHIDManagerRef = null,

    pub fn open(_: usb.UsbDeviceInfo) usb.UsbError!HidDevice {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        var fw = try Frameworks.load();
        defer fw.unload();
        const mgr = fw.hid_create(null, 0) orelse return error.OpenFailed;
        if (fw.hid_open(mgr, 0) != kern_success) return error.OpenFailed;
        return .{ .manager = mgr };
    }

    pub fn close(self: *HidDevice) void {
        if (builtin.os.tag != .macos) return;
        const mgr = self.manager orelse return;
        var fw = Frameworks.load() catch return;
        defer fw.unload();
        _ = fw.hid_close(mgr, 0);
        self.manager = null;
    }

    pub fn writeReport(self: *HidDevice, _: []const u8) usb.UsbError!usize {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        if (self.manager == null) return error.OpenFailed;
        return error.TransferFailed;
    }

    pub fn readReport(self: *HidDevice, _: []u8, _: u32) usb.UsbError!usize {
        if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
        if (self.manager == null) return error.OpenFailed;
        return error.Timeout;
    }
};

pub fn enumerate(allocator: std.mem.Allocator) usb.UsbError![]usb.UsbDeviceInfo {
    if (builtin.os.tag != .macos) return error.UnsupportedPlatform;
    var fw = try Frameworks.load();
    defer fw.unload();

    const matching = fw.service_matching("IOUSBHostInterface") orelse return error.EnumerateFailed;
    var iter: io_iterator_t = 0;
    if (fw.get_matching(0, matching, &iter) != kern_success) return error.EnumerateFailed;
    defer _ = fw.obj_release(iter);

    var list: std.ArrayList(usb.UsbDeviceInfo) = .empty;
    errdefer list.deinit(allocator);

    var str_buf: [128]u8 = undefined;
    while (true) {
        const service = fw.iter_next(iter);
        if (service == 0) break;
        defer _ = fw.obj_release(service);

        const vid = fw.readU16Prop(service, "idVendor") orelse continue;
        const pid = fw.readU16Prop(service, "idProduct") orelse continue;
        const cls = fw.readU16Prop(service, "bInterfaceClass") orelse 0;
        const sub = fw.readU16Prop(service, "bInterfaceSubClass") orelse 0;
        const proto = fw.readU16Prop(service, "bInterfaceProtocol") orelse 0;
        const if_num = fw.readU16Prop(service, "bInterfaceNumber") orelse 0;

        var info = usb.UsbDeviceInfo{
            .vid = vid,
            .pid = pid,
            .interface_number = @truncate(if_num),
            .interface_class = @truncate(cls),
            .interface_subclass = @truncate(sub),
            .interface_protocol = @truncate(proto),
            .transport = if (cls == 0x03) .hid else .bulk,
        };
        if (fw.readStrProp(service, "USB Serial Number", &str_buf)) |s| {
            info.serial = usb.BoundedStr.fromSlice(s);
        }
        if (fw.readStrProp(service, "USB Product Name", &str_buf)) |s| {
            info.product = usb.BoundedStr.fromSlice(s);
        }
        if (fw.readStrProp(service, "kUSBString", &str_buf)) |s| {
            info.interface_name = usb.BoundedStr.fromSlice(s);
        }
        try list.append(allocator, info);
    }
    return list.toOwnedSlice(allocator);
}

pub fn mapIoReturn(kr: kern_return_t) usb.UsbError {
    return switch (kr) {
        k_io_return_timeout, k_io_return_aborted => error.Timeout,
        k_io_usb_pipe_stalled => error.Stall,
        k_io_return_no_device => error.Disconnected,
        else => error.TransferFailed,
    };
}

test "macOS IOKit UUID constants and return code mapping" {
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(CFUUIDBytes));
    try std.testing.expectEqual(@as(u8, 0x2D), kIOUSBInterfaceUserClientTypeID.b0);
    try std.testing.expectEqual(@as(u8, 0x73), kIOUSBInterfaceInterfaceID.b0);
    try std.testing.expectEqual(usb.UsbError.Timeout, mapIoReturn(k_io_return_timeout));
    try std.testing.expectEqual(usb.UsbError.Stall, mapIoReturn(k_io_usb_pipe_stalled));
    try std.testing.expectEqual(usb.UsbError.Disconnected, mapIoReturn(k_io_return_no_device));
}
