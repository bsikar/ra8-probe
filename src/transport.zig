//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Host-boundary transport interfaces (`SwdWire`, `SerialPort`, `UsbBulkDevice`,
//! `ProbeInfo`, `ProbeKind`) plus deterministic in-memory mocks (`MockSwdWire`,
//! `MockSerialPort`) so core protocols unit-test without physical hardware.

const std = @import("std");
const swd_types = @import("swd/types.zig");

pub const SwdError = swd_types.SwdError;
pub const TransferRequest = swd_types.TransferRequest;

/// Supported debug probe and bootloader transport categories.
pub const ProbeKind = enum { cmsis_dap_v2, cmsis_dap_v1, jlink_ob_usb, ra_rom_boot_usb, ra_rom_boot_uart, mock };

/// Value-copyable USB/serial probe descriptor returned by discovery backends.
pub const ProbeInfo = struct {
    kind: ProbeKind,
    vid: u16 = 0,
    pid: u16 = 0,
    bus_number: u8 = 0,
    device_address: u8 = 0,
    interface_number: u8 = 0,
    serial_buf: [64]u8 = @splat(0),
    serial_len: u8 = 0,
    product_buf: [64]u8 = @splat(0),
    product_len: u8 = 0,
    vcom_buf: [128]u8 = @splat(0),
    vcom_len: u8 = 0,

    pub fn init(kind: ProbeKind, vid: u16, pid: u16, serial_str: []const u8, product_str: []const u8) ProbeInfo {
        var info = ProbeInfo{ .kind = kind, .vid = vid, .pid = pid };
        info.serial_len = copyBounded(&info.serial_buf, serial_str);
        info.product_len = copyBounded(&info.product_buf, product_str);
        return info;
    }
    pub fn setVcomPath(self: *ProbeInfo, path: []const u8) void {
        self.vcom_len = copyBounded(&self.vcom_buf, path);
    }
    pub fn serial(self: *const ProbeInfo) []const u8 {
        return self.serial_buf[0..self.serial_len];
    }
    pub fn product(self: *const ProbeInfo) []const u8 {
        return self.product_buf[0..self.product_len];
    }
    pub fn vcomPath(self: *const ProbeInfo) ?[]const u8 {
        return if (self.vcom_len == 0) null else self.vcom_buf[0..self.vcom_len];
    }
};

fn copyBounded(dst: []u8, src: []const u8) u8 {
    const n = @min(dst.len, src.len);
    @memcpy(dst[0..n], src[0..n]);
    return @intCast(n);
}

/// Low-level SWD wire interface implemented by CMSIS-DAP, J-Link OB, and mocks.
pub const SwdWire = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        connect: *const fn (*anyopaque, u32) SwdError!void,
        disconnect: *const fn (*anyopaque) void,
        setClockHz: *const fn (*anyopaque, u32) SwdError!u32,
        swjSequence: *const fn (*anyopaque, u16, []const u8) SwdError!void,
        transfer: *const fn (*anyopaque, TransferRequest) SwdError!u32,
        transferBlock: ?*const fn (*anyopaque, TransferRequest, []u32) SwdError!void = null,
        setReset: *const fn (*anyopaque, bool) SwdError!void,
        readVtrefMv: *const fn (*anyopaque) SwdError!?u16,
        startSwo: ?*const fn (*anyopaque, u32) SwdError!u32 = null,
        stopSwo: ?*const fn (*anyopaque) void = null,
        readSwo: ?*const fn (*anyopaque, []u8, u32) SwdError!usize = null,
    };

    pub fn connect(self: SwdWire, hz: u32) SwdError!void {
        return self.vtable.connect(self.ptr, hz);
    }
    pub fn disconnect(self: SwdWire) void {
        self.vtable.disconnect(self.ptr);
    }
    pub fn setClockHz(self: SwdWire, hz: u32) SwdError!u32 {
        return self.vtable.setClockHz(self.ptr, hz);
    }
    pub fn swjSequence(self: SwdWire, n: u16, bits: []const u8) SwdError!void {
        return self.vtable.swjSequence(self.ptr, n, bits);
    }
    pub fn transfer(self: SwdWire, req: TransferRequest) SwdError!u32 {
        return self.vtable.transfer(self.ptr, req);
    }
    pub fn setReset(self: SwdWire, asserted: bool) SwdError!void {
        return self.vtable.setReset(self.ptr, asserted);
    }
    pub fn readVtrefMv(self: SwdWire) SwdError!?u16 {
        return self.vtable.readVtrefMv(self.ptr);
    }
    pub fn startSwo(self: SwdWire, baud_hz: u32) SwdError!u32 {
        const func = self.vtable.startSwo orelse return error.Unsupported;
        return func(self.ptr, baud_hz);
    }
    pub fn stopSwo(self: SwdWire) void {
        if (self.vtable.stopSwo) |func| func(self.ptr);
    }
    pub fn readSwo(self: SwdWire, buf: []u8, timeout_ms: u32) SwdError!usize {
        const func = self.vtable.readSwo orelse return error.Unsupported;
        return func(self.ptr, buf, timeout_ms);
    }

    pub fn transferBlock(self: SwdWire, req: TransferRequest, words: []u32) SwdError!void {
        if (self.vtable.transferBlock) |block_fn| return block_fn(self.ptr, req, words);
        for (words) |*w| {
            if (req.dir == .read) {
                w.* = try self.transfer(req);
            } else {
                var r = req;
                r.wdata = w.*;
                _ = try self.transfer(r);
            }
        }
    }
};

pub const SerialError = error{ Timeout, IoError, FramingError, Disconnected, InvalidBaud, Unsupported };

/// Byte-stream serial interface for VCOM UART scraping and RA ROM Bootloader.
pub const SerialPort = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        writeAll: *const fn (*anyopaque, []const u8) SerialError!void,
        read: *const fn (*anyopaque, []u8, u32) SerialError!usize,
        setBaud: *const fn (*anyopaque, u32) SerialError!void,
        flush: *const fn (*anyopaque) SerialError!void,
        close: *const fn (*anyopaque) void,
    };

    pub fn writeAll(self: SerialPort, data: []const u8) SerialError!void {
        return self.vtable.writeAll(self.ptr, data);
    }
    pub fn read(self: SerialPort, buf: []u8, timeout_ms: u32) SerialError!usize {
        return self.vtable.read(self.ptr, buf, timeout_ms);
    }
    pub fn setBaud(self: SerialPort, baud: u32) SerialError!void {
        return self.vtable.setBaud(self.ptr, baud);
    }
    pub fn flush(self: SerialPort) SerialError!void {
        return self.vtable.flush(self.ptr);
    }
    pub fn close(self: SerialPort) void {
        self.vtable.close(self.ptr);
    }

    pub fn readExact(self: SerialPort, buf: []u8, timeout_ms: u32) SerialError!void {
        var filled: usize = 0;
        while (filled < buf.len) {
            const n = try self.read(buf[filled..], timeout_ms);
            if (n == 0) return error.Timeout;
            filled += n;
        }
    }
};

pub const UsbError = error{ Timeout, Stall, Disconnected, IoError, Busy, AccessDenied, NotFound, Unsupported };

/// USB bulk + control endpoint interface implemented by OS backends in `src/host/usb/`.
pub const UsbBulkDevice = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        bulkWrite: *const fn (*anyopaque, u8, []const u8, u32) UsbError!usize,
        bulkRead: *const fn (*anyopaque, u8, []u8, u32) UsbError!usize,
        controlTransfer: *const fn (*anyopaque, u8, u8, u16, u16, []u8, u32) UsbError!usize,
        clearHalt: *const fn (*anyopaque, u8) UsbError!void,
        maxPacketSize: *const fn (*anyopaque, u8) u16,
        close: *const fn (*anyopaque) void,
    };

    pub fn bulkWrite(self: UsbBulkDevice, ep: u8, data: []const u8, timeout_ms: u32) UsbError!usize {
        return self.vtable.bulkWrite(self.ptr, ep, data, timeout_ms);
    }
    pub fn bulkRead(self: UsbBulkDevice, ep: u8, buf: []u8, timeout_ms: u32) UsbError!usize {
        return self.vtable.bulkRead(self.ptr, ep, buf, timeout_ms);
    }
    pub fn controlTransfer(self: UsbBulkDevice, req_type: u8, req: u8, val: u16, idx: u16, data: []u8, timeout_ms: u32) UsbError!usize {
        return self.vtable.controlTransfer(self.ptr, req_type, req, val, idx, data, timeout_ms);
    }
    pub fn clearHalt(self: UsbBulkDevice, ep: u8) UsbError!void {
        return self.vtable.clearHalt(self.ptr, ep);
    }
    pub fn maxPacketSize(self: UsbBulkDevice, ep: u8) u16 {
        return self.vtable.maxPacketSize(self.ptr, ep);
    }
    pub fn close(self: UsbBulkDevice) void {
        self.vtable.close(self.ptr);
    }
};

/// Scripted deterministic response item for `MockSwdWire`.
pub const MockSwdReply = union(enum) { ok: u32, err: SwdError };

/// Deterministic in-memory `SwdWire` implementation for hardware-free tests.
pub const MockSwdWire = struct {
    dpidr: u32 = swd_types.expected_swdp_dpidr,
    ctrl_stat: u32 = 0xF000_0000,
    select_reg: u32 = 0,
    rdbuff: u32 = 0,
    vtref_mv: ?u16 = 3300,
    clock_hz: u32 = 1_000_000,
    connected: bool = false,
    reset_asserted: bool = false,
    swj_count: u32 = 0,
    replies: [64]MockSwdReply = undefined,
    reply_head: usize = 0,
    reply_tail: usize = 0,
    history: [64]TransferRequest = undefined,
    history_len: usize = 0,

    pub fn push(self: *MockSwdWire, reply: MockSwdReply) error{QueueFull}!void {
        if (self.reply_tail >= self.replies.len) return error.QueueFull;
        self.replies[self.reply_tail] = reply;
        self.reply_tail += 1;
    }
    pub fn pushOk(self: *MockSwdWire, value: u32) error{QueueFull}!void {
        return self.push(.{ .ok = value });
    }
    pub fn pushErr(self: *MockSwdWire, err: SwdError) error{QueueFull}!void {
        return self.push(.{ .err = err });
    }
    pub fn recorded(self: *const MockSwdWire) []const TransferRequest {
        return self.history[0..self.history_len];
    }
    pub fn wire(self: *MockSwdWire) SwdWire {
        return .{ .ptr = self, .vtable = &.{
            .connect = connectImpl,
            .disconnect = disconnectImpl,
            .setClockHz = setClockHzImpl,
            .swjSequence = swjSequenceImpl,
            .transfer = transferImpl,
            .setReset = setResetImpl,
            .readVtrefMv = readVtrefMvImpl,
        } };
    }

    fn connectImpl(ptr: *anyopaque, clock_hz: u32) SwdError!void {
        const self: *MockSwdWire = @ptrCast(@alignCast(ptr));
        self.connected = true;
        self.clock_hz = clock_hz;
    }
    fn disconnectImpl(ptr: *anyopaque) void {
        @as(*MockSwdWire, @ptrCast(@alignCast(ptr))).connected = false;
    }
    fn setClockHzImpl(ptr: *anyopaque, clock_hz: u32) SwdError!u32 {
        if (clock_hz == 0) return error.InvalidArgument;
        @as(*MockSwdWire, @ptrCast(@alignCast(ptr))).clock_hz = clock_hz;
        return clock_hz;
    }
    fn swjSequenceImpl(ptr: *anyopaque, _: u16, _: []const u8) SwdError!void {
        @as(*MockSwdWire, @ptrCast(@alignCast(ptr))).swj_count += 1;
    }
    fn setResetImpl(ptr: *anyopaque, asserted: bool) SwdError!void {
        @as(*MockSwdWire, @ptrCast(@alignCast(ptr))).reset_asserted = asserted;
    }
    fn readVtrefMvImpl(ptr: *anyopaque) SwdError!?u16 {
        return @as(*MockSwdWire, @ptrCast(@alignCast(ptr))).vtref_mv;
    }
    fn transferImpl(ptr: *anyopaque, req: TransferRequest) SwdError!u32 {
        const self: *MockSwdWire = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        if (self.history_len < self.history.len) {
            self.history[self.history_len] = req;
            self.history_len += 1;
        }
        if (self.reply_head < self.reply_tail) {
            const reply = self.replies[self.reply_head];
            self.reply_head += 1;
            return switch (reply) {
                .ok => |v| v,
                .err => |e| e,
            };
        }
        if (req.port == .dp and req.dir == .read) {
            return switch (req.addr) {
                0x0 => self.dpidr,
                0x4 => self.ctrl_stat,
                0xC => self.rdbuff,
                else => 0,
            };
        }
        if (req.port == .dp and req.dir == .write and req.addr == 0x8) self.select_reg = req.wdata;
        return if (req.port == .dp) 0 else self.rdbuff;
    }
};

/// Deterministic in-memory `SerialPort` for UART / ROM bootloader unit tests.
pub const MockSerialPort = struct {
    tx_buf: [512]u8 = undefined,
    tx_len: usize = 0,
    rx_buf: [512]u8 = undefined,
    rx_head: usize = 0,
    rx_tail: usize = 0,
    baud: u32 = 115_200,
    flush_count: u32 = 0,
    closed: bool = false,
    inject_read_err: ?SerialError = null,
    inject_write_err: ?SerialError = null,

    pub fn feedRx(self: *MockSerialPort, bytes: []const u8) error{BufferFull}!void {
        if (self.rx_tail + bytes.len > self.rx_buf.len) return error.BufferFull;
        @memcpy(self.rx_buf[self.rx_tail .. self.rx_tail + bytes.len], bytes);
        self.rx_tail += bytes.len;
    }
    pub fn written(self: *const MockSerialPort) []const u8 {
        return self.tx_buf[0..self.tx_len];
    }
    pub fn clearTx(self: *MockSerialPort) void {
        self.tx_len = 0;
    }
    pub fn port(self: *MockSerialPort) SerialPort {
        return .{ .ptr = self, .vtable = &.{
            .writeAll = writeAllImpl,
            .read = readImpl,
            .setBaud = setBaudImpl,
            .flush = flushImpl,
            .close = closeImpl,
        } };
    }

    fn writeAllImpl(ptr: *anyopaque, data: []const u8) SerialError!void {
        const self: *MockSerialPort = @ptrCast(@alignCast(ptr));
        if (self.closed) return error.Disconnected;
        if (self.inject_write_err) |e| return e;
        if (self.tx_len + data.len > self.tx_buf.len) return error.IoError;
        @memcpy(self.tx_buf[self.tx_len .. self.tx_len + data.len], data);
        self.tx_len += data.len;
    }
    fn readImpl(ptr: *anyopaque, buf: []u8, _: u32) SerialError!usize {
        const self: *MockSerialPort = @ptrCast(@alignCast(ptr));
        if (self.closed) return error.Disconnected;
        if (self.inject_read_err) |e| return e;
        const avail = self.rx_tail - self.rx_head;
        if (avail == 0) return error.Timeout;
        const n = @min(avail, buf.len);
        @memcpy(buf[0..n], self.rx_buf[self.rx_head .. self.rx_head + n]);
        self.rx_head += n;
        return n;
    }
    fn setBaudImpl(ptr: *anyopaque, baud: u32) SerialError!void {
        if (baud == 0) return error.InvalidBaud;
        @as(*MockSerialPort, @ptrCast(@alignCast(ptr))).baud = baud;
    }
    fn flushImpl(ptr: *anyopaque) SerialError!void {
        @as(*MockSerialPort, @ptrCast(@alignCast(ptr))).flush_count += 1;
    }
    fn closeImpl(ptr: *anyopaque) void {
        @as(*MockSerialPort, @ptrCast(@alignCast(ptr))).closed = true;
    }
};

test "ProbeInfo stores bounded metadata and optional VCOM path" {
    var info = ProbeInfo.init(.jlink_ob_usb, 0x1366, 0x0105, "001086567198", "J-Link OB");
    try std.testing.expectEqualStrings("001086567198", info.serial());
    try std.testing.expectEqualStrings("J-Link OB", info.product());
    try std.testing.expect(info.vcomPath() == null);
    info.setVcomPath("/dev/serial/by-id/usb-SEGGER_J-Link_001086567198-if00");
    try std.testing.expectEqualStrings("/dev/serial/by-id/usb-SEGGER_J-Link_001086567198-if00", info.vcomPath().?);
}

test "MockSwdWire handles DP defaults, queued replies, errors, and block transfers" {
    var mock = MockSwdWire{};
    const w = mock.wire();
    try std.testing.expectError(error.Disconnected, w.transfer(TransferRequest.dpRead(.reg0)));
    try w.connect(1_000_000);
    try std.testing.expectEqual(@as(?u16, 3300), try w.readVtrefMv());
    try std.testing.expectEqual(swd_types.expected_swdp_dpidr, try w.transfer(TransferRequest.dpRead(.reg0)));
    try mock.pushOk(0x1122_3344);
    try mock.pushOk(0x5566_7788);
    try mock.pushErr(error.AckWait);
    var words: [2]u32 = undefined;
    try w.transferBlock(TransferRequest.apRead(swd_types.mem_ap.drw), &words);
    try std.testing.expectEqual(@as(u32, 0x1122_3344), words[0]);
    try std.testing.expectEqual(@as(u32, 0x5566_7788), words[1]);
    try std.testing.expectError(error.AckWait, w.transfer(TransferRequest.apRead(swd_types.mem_ap.drw)));
    try std.testing.expectEqual(@as(usize, 4), mock.recorded().len);
    w.disconnect();
}

test "MockSerialPort supports write, readExact, baud changes, and timeout on empty RX" {
    var mock = MockSerialPort{};
    const p = mock.port();
    try p.setBaud(460_800);
    try std.testing.expectEqual(@as(u32, 460_800), mock.baud);
    try p.writeAll(&.{ 0x01, 0x00, 0x01, 0x3A });
    try p.flush();
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x00, 0x01, 0x3A }, mock.written());
    try mock.feedRx(&.{ 0xC3, 0x00 });
    var rx: [2]u8 = undefined;
    try p.readExact(&rx, 50);
    try std.testing.expectEqualSlices(u8, &.{ 0xC3, 0x00 }, &rx);
    try std.testing.expectError(error.Timeout, p.readExact(&rx, 50));
    p.close();
    try std.testing.expectError(error.Disconnected, p.writeAll("x"));
}
