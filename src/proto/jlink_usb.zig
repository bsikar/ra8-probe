//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Raw J-Link OB USB bulk protocol codec (`0x1366`, zero SEGGER binaries)
//! implementing `transport.SwdWire`. Handles OB-RA4M2 speed clamping, stale-IN
//! drain on startup timeout, and `len % mps == 0` read handling.

const std = @import("std");
const transport = @import("../transport.zig");
const swd_types = @import("../swd/types.zig");
const wire = @import("wire.zig");
const jlink_swd = @import("jlink_swd.zig");

pub const cmd_version: u8 = 0x01;
pub const cmd_set_speed: u8 = 0x05;
pub const cmd_get_hw_status: u8 = 0x07;
pub const cmd_select_if: u8 = 0xC7;
pub const cmd_hw_jtag3: u8 = 0xCF;
pub const cmd_hw_reset0: u8 = 0xDC;
pub const cmd_hw_reset1: u8 = 0xDD;
pub const cmd_get_caps: u8 = 0xE8;
pub const cmd_swo: u8 = 0xEB;
pub const cmd_get_caps_ex: u8 = 0xED;
pub const swo_sub_start: u8 = 0x01;
pub const swo_sub_stop: u8 = 0x02;
pub const swo_sub_read: u8 = 0x03;
pub const cmd_get_hw_version: u8 = 0xF0;

pub const iface_jtag: u8 = 0x00;
pub const iface_swd: u8 = 0x01;
pub const iface_query: u8 = 0xFF;

pub const cap_get_hw_version: u32 = 1 << 1;
pub const cap_select_if: u32 = 1 << 17;
pub const cap_get_caps_ex: u32 = 1 << 31;

pub const HwStatus = struct {
    vtref_mv: u16,
    tck: u8,
    tdi: u8,
    tdo: u8,
    tms: u8,
    tres: u8,
    trst: u8,
};

pub const JlinkUsb = struct {
    packet_io: wire.PacketTransport,
    timeout_ms: u32 = 1000,
    caps: u32 = 0,
    caps_ex: [32]u8 = @splat(0),
    hw_version: u32 = 0,
    max_swd_khz: u16 = 12_000,
    is_ob_ra4m2: bool = false,
    version_buf: [128]u8 = @splat(0),
    version_len: usize = 0,
    rx_stash: [512]u8 = @splat(0),
    rx_head: usize = 0,
    rx_tail: usize = 0,

    pub fn init(packet_io: wire.PacketTransport) JlinkUsb {
        return .{ .packet_io = packet_io };
    }

    pub fn swdWire(self: *JlinkUsb) transport.SwdWire {
        return .{
            .ptr = self,
            .vtable = &.{
                .connect = wireConnect,
                .disconnect = wireDisconnect,
                .setClockHz = wireSetClockHz,
                .swjSequence = wireSwjSequence,
                .transfer = wireTransfer,
                .setReset = wireSetReset,
                .readVtrefMv = wireReadVtrefMv,
                .startSwo = wireStartSwo,
                .stopSwo = wireStopSwo,
                .readSwo = wireReadSwo,
            },
        };
    }

    pub fn versionString(self: *const JlinkUsb) []const u8 {
        return self.version_buf[0..self.version_len];
    }

    pub fn getCaps(self: *JlinkUsb) swd_types.SwdError!u32 {
        var rx: [4]u8 = undefined;
        try self.txRxWithStaleDrain(&.{cmd_get_caps}, &rx);
        self.caps = std.mem.readInt(u32, &rx, .little);
        return self.caps;
    }

    pub fn getCapsEx(self: *JlinkUsb) swd_types.SwdError![32]u8 {
        var rx: [32]u8 = undefined;
        try self.txRxExact(&.{cmd_get_caps_ex}, &rx);
        self.caps_ex = rx;
        return rx;
    }

    pub fn getHwVersion(self: *JlinkUsb) swd_types.SwdError!u32 {
        var rx: [4]u8 = undefined;
        try self.txRxExact(&.{cmd_get_hw_version}, &rx);
        self.hw_version = std.mem.readInt(u32, &rx, .little);
        return self.hw_version;
    }

    pub fn getVersion(self: *JlinkUsb) swd_types.SwdError![]const u8 {
        _ = self.packet_io.write(&.{cmd_version}, self.timeout_ms) catch |e| return wire.mapPacketError(e);
        var len_buf: [2]u8 = undefined;
        try self.readExact(&len_buf);
        const total_len: usize = std.mem.readInt(u16, &len_buf, .little);
        if (total_len == 0) {
            self.version_len = 0;
            return self.versionString();
        }
        var raw: [256]u8 = undefined;
        if (total_len > raw.len) return error.ProtocolError;
        try self.readExact(raw[0..total_len]);
        const trimmed = std.mem.trimEnd(u8, raw[0..total_len], "\x00");
        const copy_len = @min(trimmed.len, self.version_buf.len);
        @memcpy(self.version_buf[0..copy_len], trimmed[0..copy_len]);
        self.version_len = copy_len;
        if (detectOb4MhzModel(self.versionString())) {
            self.is_ob_ra4m2 = true;
            self.max_swd_khz = 4_000;
        }
        return self.versionString();
    }

    pub fn getHwStatus(self: *JlinkUsb) swd_types.SwdError!HwStatus {
        var rx: [8]u8 = undefined;
        try self.txRxExact(&.{cmd_get_hw_status}, &rx);
        return .{
            .vtref_mv = std.mem.readInt(u16, rx[0..2], .little),
            .tck = rx[2],
            .tdi = rx[3],
            .tdo = rx[4],
            .tms = rx[5],
            .tres = rx[6],
            .trst = rx[7],
        };
    }

    pub fn queryInterfaces(self: *JlinkUsb) swd_types.SwdError!u32 {
        var rx: [4]u8 = undefined;
        try self.txRxExact(&.{ cmd_select_if, iface_query }, &rx);
        return std.mem.readInt(u32, &rx, .little);
    }

    pub fn selectSwd(self: *JlinkUsb) swd_types.SwdError!u32 {
        var rx: [4]u8 = undefined;
        try self.txRxExact(&.{ cmd_select_if, iface_swd }, &rx);
        return std.mem.readInt(u32, &rx, .little);
    }

    pub fn setSpeedKhz(self: *JlinkUsb, khz: u16) swd_types.SwdError!u16 {
        const clamped = @max(@as(u16, 100), @min(khz, self.max_swd_khz));
        var tx: [3]u8 = .{ cmd_set_speed, 0, 0 };
        std.mem.writeInt(u16, tx[1..3], clamped, .little);
        _ = self.packet_io.write(&tx, self.timeout_ms) catch |e| return wire.mapPacketError(e);
        return clamped;
    }

    pub fn setResetPin(self: *JlinkUsb, asserted: bool) swd_types.SwdError!void {
        const op: u8 = if (asserted) cmd_hw_reset0 else cmd_hw_reset1;
        _ = self.packet_io.write(&.{op}, self.timeout_ms) catch |e| return wire.mapPacketError(e);
    }

    pub fn swoStart(self: *JlinkUsb, baud_hz: u32) swd_types.SwdError!u32 {
        // EMU_CMD_SWO (0xEB) START (0x01): param_len=14, mode=0 (UART), baud u32, buf_size u32.
        var tx: [16]u8 = @splat(0);
        tx[0] = cmd_swo;
        tx[1] = swo_sub_start;
        tx[2] = 14; // length of following parameters
        tx[3] = 0x01; // param tag: mode
        tx[4] = 0x00; // UART/NRZ
        tx[5] = 0x02; // param tag: baudrate
        std.mem.writeInt(u32, tx[6..10], baud_hz, .little);
        tx[10] = 0x03; // param tag: buffer size
        std.mem.writeInt(u32, tx[11..15], 4096, .little);
        tx[15] = 0x00; // end of params
        var status: [4]u8 = undefined;
        try self.txRxExact(&tx, &status);
        const code = std.mem.readInt(i32, &status, .little);
        if (code < 0) return error.Unsupported;
        return baud_hz;
    }

    pub fn swoStop(self: *JlinkUsb) swd_types.SwdError!void {
        var tx: [4]u8 = .{ cmd_swo, swo_sub_stop, 1, 0x00 };
        var status: [4]u8 = undefined;
        try self.txRxExact(&tx, &status);
    }

    pub fn swoRead(self: *JlinkUsb, out: []u8) swd_types.SwdError!usize {
        if (out.len == 0) return 0;
        const ask: u32 = @intCast(@min(out.len, 256));
        var tx: [8]u8 = .{ cmd_swo, swo_sub_read, 5, 0x01, 0, 0, 0, 0 };
        std.mem.writeInt(u32, tx[4..8], ask, .little);
        var hdr: [4]u8 = undefined;
        try self.txRxExact(&tx, &hdr);
        const avail: usize = std.mem.readInt(u32, &hdr, .little);
        if (avail == 0) return 0;
        const take = @min(avail, out.len);
        try self.readExact(out[0..take]);
        return take;
    }

    pub fn swdTransfer(self: *JlinkUsb, bs: *const jlink_swd.BitStream, rx_out: []u8) swd_types.SwdError![]const u8 {
        if (bs.bit_len == 0 or bs.bit_len > jlink_swd.max_bits) return error.InvalidArgument;
        const byte_len = bs.byteLen();
        if (rx_out.len < byte_len) return error.InvalidArgument;

        var tx: [4 + 2 * jlink_swd.max_bytes]u8 = undefined;
        tx[0] = cmd_hw_jtag3;
        tx[1] = 0x00;
        std.mem.writeInt(u16, tx[2..4], @intCast(bs.bit_len), .little);
        @memcpy(tx[4 .. 4 + byte_len], bs.dirBytes());
        @memcpy(tx[4 + byte_len .. 4 + 2 * byte_len], bs.dataBytes());
        _ = self.packet_io.write(tx[0 .. 4 + 2 * byte_len], self.timeout_ms) catch |e| return wire.mapPacketError(e);

        var rx_frame: [jlink_swd.max_bytes + 1]u8 = undefined;
        try self.readExact(rx_frame[0 .. byte_len + 1]);
        if (rx_frame[byte_len] != 0) return error.ProtocolError;
        @memcpy(rx_out[0..byte_len], rx_frame[0..byte_len]);
        return rx_out[0..byte_len];
    }

    pub fn attachSwd(self: *JlinkUsb, khz: u16) swd_types.SwdError!void {
        const caps = try self.getCaps();
        if ((caps & cap_get_caps_ex) != 0) _ = try self.getCapsEx();
        if ((caps & cap_get_hw_version) != 0) _ = try self.getHwVersion();
        _ = try self.getVersion();
        if ((caps & cap_select_if) != 0) {
            const supported = try self.queryInterfaces();
            if ((supported & (@as(u32, 1) << iface_swd)) == 0) return error.Unsupported;
            _ = try self.selectSwd();
        }
        _ = try self.setSpeedKhz(khz);
    }

    fn txRxWithStaleDrain(self: *JlinkUsb, tx: []const u8, rx: []u8) swd_types.SwdError!void {
        self.txRxExact(tx, rx) catch |err| switch (err) {
            error.Timeout => {
                self.drainStaleIn();
                return self.txRxExact(tx, rx);
            },
            else => return err,
        };
    }

    fn drainStaleIn(self: *JlinkUsb) void {
        self.rx_head = 0;
        self.rx_tail = 0;
        var junk: [512]u8 = undefined;
        for (0..4) |_| {
            const n = self.packet_io.read(&junk, 20) catch return;
            if (n == 0) return;
        }
    }

    fn txRxExact(self: *JlinkUsb, tx: []const u8, rx: []u8) swd_types.SwdError!void {
        _ = self.packet_io.write(tx, self.timeout_ms) catch |e| return wire.mapPacketError(e);
        try self.readExact(rx);
    }

    /// Reads exact byte count using MPS-rounded bulk-IN buffers (avoiding Linux
    /// xHCI `EOVERFLOW` when a probe coalesces payload + status in one packet)
    /// and stashing any trailing bytes for subsequent reads.
    fn readExact(self: *JlinkUsb, out: []u8) swd_types.SwdError!void {
        const mps: usize = @max(@as(usize, 1), self.packet_io.maxPacketSize());
        var got: usize = 0;
        while (got < out.len) {
            if (self.rx_head < self.rx_tail) {
                const avail = self.rx_tail - self.rx_head;
                const take = @min(avail, out.len - got);
                @memcpy(out[got .. got + take], self.rx_stash[self.rx_head .. self.rx_head + take]);
                self.rx_head += take;
                if (self.rx_head == self.rx_tail) {
                    self.rx_head = 0;
                    self.rx_tail = 0;
                }
                got += take;
                continue;
            }
            const rem = out.len - got;
            const rounded = ((rem + mps - 1) / mps) * mps;
            const ask = @min(rounded, self.rx_stash.len);
            const n = self.packet_io.read(self.rx_stash[0..ask], self.timeout_ms) catch |e| return wire.mapPacketError(e);
            if (n == 0) return error.ProtocolError;
            self.rx_head = 0;
            self.rx_tail = n;
        }
    }

    fn wireConnect(ptr: *anyopaque, clock_hz: u32) swd_types.SwdError!void {
        const self: *JlinkUsb = @ptrCast(@alignCast(ptr));
        const khz: u16 = @intCast(@min(@as(u32, 0xFFFF), @max(@as(u32, 100), clock_hz / 1000)));
        try self.attachSwd(khz);
    }

    fn wireDisconnect(_: *anyopaque) void {}

    fn wireSetClockHz(ptr: *anyopaque, hz: u32) swd_types.SwdError!u32 {
        if (hz == 0) return error.InvalidArgument;
        const self: *JlinkUsb = @ptrCast(@alignCast(ptr));
        const khz: u16 = @intCast(@min(@as(u32, 0xFFFF), @max(@as(u32, 100), hz / 1000)));
        const applied = try self.setSpeedKhz(khz);
        return @as(u32, applied) * 1000;
    }

    fn wireSwjSequence(ptr: *anyopaque, bit_count: u16, bits: []const u8) swd_types.SwdError!void {
        const self: *JlinkUsb = @ptrCast(@alignCast(ptr));
        var bs = jlink_swd.BitStream{};
        try bs.appendOutputBytes(bit_count, bits);
        var rx: [jlink_swd.max_bytes]u8 = undefined;
        _ = try self.swdTransfer(&bs, &rx);
    }

    fn wireTransfer(ptr: *anyopaque, req: swd_types.TransferRequest) swd_types.SwdError!u32 {
        const self: *JlinkUsb = @ptrCast(@alignCast(ptr));
        var bs = jlink_swd.BitStream{};
        var rx: [jlink_swd.max_bytes]u8 = undefined;
        if (req.dir == .read) {
            const layout = try bs.appendSwdRead(req);
            const data = try self.swdTransfer(&bs, &rx);
            return jlink_swd.decodeSwdRead(data, layout);
        } else {
            const layout = try bs.appendSwdWrite(req);
            const data = try self.swdTransfer(&bs, &rx);
            try jlink_swd.decodeSwdWrite(data, layout);
            return 0;
        }
    }

    fn wireSetReset(ptr: *anyopaque, asserted: bool) swd_types.SwdError!void {
        const self: *JlinkUsb = @ptrCast(@alignCast(ptr));
        try self.setResetPin(asserted);
    }

    fn wireReadVtrefMv(ptr: *anyopaque) swd_types.SwdError!?u16 {
        const self: *JlinkUsb = @ptrCast(@alignCast(ptr));
        const st = try self.getHwStatus();
        return st.vtref_mv;
    }

    fn wireStartSwo(ptr: *anyopaque, baud_hz: u32) swd_types.SwdError!u32 {
        return @as(*JlinkUsb, @ptrCast(@alignCast(ptr))).swoStart(baud_hz);
    }

    fn wireStopSwo(ptr: *anyopaque) void {
        _ = @as(*JlinkUsb, @ptrCast(@alignCast(ptr))).swoStop() catch {};
    }

    fn wireReadSwo(ptr: *anyopaque, out: []u8, _: u32) swd_types.SwdError!usize {
        return @as(*JlinkUsb, @ptrCast(@alignCast(ptr))).swoRead(out);
    }
};

pub fn detectOb4MhzModel(version: []const u8) bool {
    return std.mem.indexOf(u8, version, "J-Link OB-RA4M2") != null or
        std.mem.indexOf(u8, version, "J-Link OB-S124") != null;
}

test "J-Link OB implements transport.SwdWire detects OB-RA4M2 clamps speed and reads VTref" {
    const ver = "J-Link OB-RA4M2 compiled Aug 15 2024 12:00:00";
    var ver_len_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &ver_len_bytes, @intCast(ver.len), .little);

    var swd_bs = jlink_swd.BitStream{};
    const layout = try swd_bs.appendSwdRead(swd_types.TransferRequest.dpRead(.reg0));
    var swd_rx: [7]u8 = @splat(0);
    const dpidr = swd_types.expected_swdp_dpidr;
    jlink_swd.writeBitsForTest(&swd_rx, layout.ack_offset, 0b001, 3);
    jlink_swd.writeBitsForTest(&swd_rx, layout.data_offset, dpidr, 32);
    jlink_swd.writeBitsForTest(&swd_rx, layout.parity_offset, swd_types.wordParity(dpidr), 1);

    const caps_val: u32 = cap_get_hw_version | cap_select_if | cap_get_caps_ex;
    var caps_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &caps_bytes, caps_val, .little);
    const caps_ex: [32]u8 = @splat(0);

    const steps = [_]wire.MockRxStep{
        .{ .bytes = &caps_bytes },
        .{ .bytes = &caps_ex },
        .{ .bytes = &.{ 0x01, 0x00, 0x00, 0x00 } },
        .{ .bytes = &ver_len_bytes },
        .{ .bytes = ver },
        .{ .bytes = &.{ 0x03, 0x00, 0x00, 0x00 } },
        .{ .bytes = &.{ 0x00, 0x00, 0x00, 0x00 } },
        .{ .bytes = &.{ 0xEC, 0x0C, 0, 0, 0, 0, 1, 1 } },
        .{ .bytes = &swd_rx },
        .{ .bytes = &.{0x00} },
    };
    var mock = wire.MockPacketTransport{ .mps = 64, .rx_steps = &steps };
    var jlink = JlinkUsb.init(mock.transport());
    const swd = jlink.swdWire();

    try swd.connect(8_000_000);
    try std.testing.expect(jlink.is_ob_ra4m2);
    try std.testing.expectEqual(@as(u16, 4_000), jlink.max_swd_khz);
    try std.testing.expectEqualSlices(u8, &.{ cmd_set_speed, 0xA0, 0x0F }, mock.txPacket(6));

    try std.testing.expectEqual(@as(?u16, 3308), try swd.readVtrefMv());
    try std.testing.expectEqual(dpidr, try swd.transfer(swd_types.TransferRequest.dpRead(.reg0)));
    try swd.setReset(true);
    try swd.setReset(false);
    try std.testing.expectEqualSlices(u8, &.{cmd_hw_reset0}, mock.txPacket(9));
    try std.testing.expectEqualSlices(u8, &.{cmd_hw_reset1}, mock.txPacket(10));
}

test "J-Link OB drains stale IN bytes on initial GET_CAPS timeout and handles mps-aligned reads" {
    const steps = [_]wire.MockRxStep{
        .{ .err = error.Timeout },
        .{ .bytes = &.{ 0xDE, 0xAD } },
        .{ .err = error.Timeout },
        .{ .bytes = &.{ 0x02, 0x00, 0x02, 0x00 } },
    };
    var mock = wire.MockPacketTransport{ .mps = 4, .rx_steps = &steps };
    var jlink = JlinkUsb.init(mock.transport());
    try std.testing.expectEqual(@as(u32, 0x0002_0002), try jlink.getCaps());
}

test "J-Link OB SWO start, read, and stop encode 0xEB frames accurately" {
    const steps = [_]wire.MockRxStep{
        .{ .bytes = &.{ 0x00, 0x00, 0x00, 0x00 } }, // start OK
        .{ .bytes = &.{ 0x02, 0x00, 0x00, 0x00 } }, // 2 bytes available
        .{ .bytes = &.{ 0x01, 'Z' } },
        .{ .bytes = &.{ 0x00, 0x00, 0x00, 0x00 } }, // stop OK
    };
    var mock = wire.MockPacketTransport{ .mps = 64, .rx_steps = &steps };
    var jlink = JlinkUsb.init(mock.transport());
    const swd = jlink.swdWire();

    try std.testing.expectEqual(@as(u32, 2_000_000), try swd.startSwo(2_000_000));
    var out: [16]u8 = undefined;
    const n = try swd.readSwo(&out, 50);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 'Z' }, out[0..n]);
    swd.stopSwo();
    try std.testing.expectEqual(@as(u8, cmd_swo), mock.txPacket(0)[0]);
    try std.testing.expectEqual(@as(u8, swo_sub_start), mock.txPacket(0)[1]);
    try std.testing.expectEqual(@as(u8, swo_sub_read), mock.txPacket(1)[1]);
    try std.testing.expectEqual(@as(u8, swo_sub_stop), mock.txPacket(2)[1]);
}
