//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! CMSIS-DAP v2 (USB bulk) and v1 (64-byte HID) protocol codec implementing
//! `transport.SwdWire`. Zero direct OS calls.

const std = @import("std");
const transport = @import("../transport.zig");
const swd_types = @import("../swd/types.zig");
const wire = @import("wire.zig");

pub const cmd_info: u8 = 0x00;
pub const cmd_connect: u8 = 0x02;
pub const cmd_disconnect: u8 = 0x03;
pub const cmd_transfer_configure: u8 = 0x04;
pub const cmd_transfer: u8 = 0x05;
pub const cmd_transfer_block: u8 = 0x06;
pub const cmd_write_abort: u8 = 0x08;
pub const cmd_reset_target: u8 = 0x0A;
pub const cmd_swj_pins: u8 = 0x10;
pub const cmd_swj_clock: u8 = 0x11;
pub const cmd_swj_sequence: u8 = 0x12;
pub const cmd_swd_configure: u8 = 0x13;
pub const cmd_swo_transport: u8 = 0x17;
pub const cmd_swo_mode: u8 = 0x18;
pub const cmd_swo_baudrate: u8 = 0x19;
pub const cmd_swo_control: u8 = 0x1A;
pub const cmd_swo_status: u8 = 0x1B;
pub const cmd_swo_data: u8 = 0x1D;

pub const dap_ok: u8 = 0x00;
pub const port_swd: u8 = 0x01;

pub const pin_swclk: u8 = 1 << 0;
pub const pin_swdio: u8 = 1 << 1;
pub const pin_nreset: u8 = 1 << 7;

pub const InfoId = enum(u8) {
    vendor = 0x01,
    product = 0x02,
    serial = 0x03,
    firmware_version = 0x04,
    capabilities = 0xF0,
    packet_count = 0xFE,
    packet_size = 0xFF,
};

pub const Framing = enum { v2_bulk, v1_hid };

pub const TransferResult = struct {
    count: u8,
    ack: swd_types.Ack,
    read_values: [64]u32 = @splat(0),
    read_count: usize = 0,
};

pub const CmsisDap = struct {
    packet_io: wire.PacketTransport,
    framing: Framing = .v2_bulk,
    timeout_ms: u32 = 1000,
    packet_size: u16 = 64,
    hid_report_id_prefix: bool = false,

    pub fn init(packet_io: wire.PacketTransport, framing: Framing) CmsisDap {
        const mps = packet_io.maxPacketSize();
        return .{
            .packet_io = packet_io,
            .framing = framing,
            .packet_size = if (framing == .v1_hid) 64 else @max(@as(u16, 64), mps),
        };
    }

    pub fn swdWire(self: *CmsisDap) transport.SwdWire {
        return .{
            .ptr = self,
            .vtable = &.{
                .connect = wireConnect,
                .disconnect = wireDisconnect,
                .setClockHz = wireSetClockHz,
                .swjSequence = wireSwjSequence,
                .transfer = wireTransfer,
                .transferBlock = wireTransferBlock,
                .setReset = wireSetReset,
                .readVtrefMv = wireReadVtrefMv,
                .startSwo = wireStartSwo,
                .stopSwo = wireStopSwo,
                .readSwo = wireReadSwo,
            },
        };
    }

    pub fn infoString(self: *CmsisDap, id: InfoId, out: []u8) swd_types.SwdError![]const u8 {
        var rx: [256]u8 = undefined;
        const resp = try self.exchange(&.{ cmd_info, @backingInt(id) }, &rx);
        if (resp.len < 2) return error.ProtocolError;
        const len: usize = resp[1];
        if (resp.len < 2 + len) return error.ProtocolError;
        const payload = std.mem.trimEnd(u8, resp[2 .. 2 + len], "\x00");
        if (payload.len > out.len) return error.InvalidArgument;
        @memcpy(out[0..payload.len], payload);
        return out[0..payload.len];
    }

    pub fn infoU16(self: *CmsisDap, id: InfoId) swd_types.SwdError!u16 {
        var rx: [64]u8 = undefined;
        const resp = try self.exchange(&.{ cmd_info, @backingInt(id) }, &rx);
        if (resp.len < 3) return error.ProtocolError;
        return switch (resp[1]) {
            1 => resp[2],
            2 => if (resp.len >= 4) std.mem.readInt(u16, resp[2..4], .little) else error.ProtocolError,
            else => error.ProtocolError,
        };
    }

    pub fn connectSwd(self: *CmsisDap) swd_types.SwdError!void {
        var rx: [64]u8 = undefined;
        const resp = try self.exchange(&.{ cmd_connect, port_swd }, &rx);
        if (resp.len < 2 or resp[1] != port_swd) return error.ProtocolError;
    }

    pub fn disconnect(self: *CmsisDap) swd_types.SwdError!void {
        var rx: [64]u8 = undefined;
        try expectStatusOk(try self.exchange(&.{cmd_disconnect}, &rx));
    }

    pub fn transferConfigure(self: *CmsisDap, idle_cycles: u8, wait_retry: u16, match_retry: u16) swd_types.SwdError!void {
        var tx: [6]u8 = .{ cmd_transfer_configure, idle_cycles, 0, 0, 0, 0 };
        std.mem.writeInt(u16, tx[2..4], wait_retry, .little);
        std.mem.writeInt(u16, tx[4..6], match_retry, .little);
        var rx: [64]u8 = undefined;
        try expectStatusOk(try self.exchange(&tx, &rx));
    }

    pub fn swdConfigure(self: *CmsisDap, turnaround: u2, data_phase: bool) swd_types.SwdError!void {
        const cfg: u8 = @as(u8, turnaround) | (@as(u8, @intFromBool(data_phase)) << 2);
        var rx: [64]u8 = undefined;
        try expectStatusOk(try self.exchange(&.{ cmd_swd_configure, cfg }, &rx));
    }

    pub fn swjClock(self: *CmsisDap, clock_hz: u32) swd_types.SwdError!void {
        if (clock_hz == 0) return error.InvalidArgument;
        var tx: [5]u8 = .{ cmd_swj_clock, 0, 0, 0, 0 };
        std.mem.writeInt(u32, tx[1..5], clock_hz, .little);
        var rx: [64]u8 = undefined;
        try expectStatusOk(try self.exchange(&tx, &rx));
    }

    pub fn swjSequence(self: *CmsisDap, bit_count: u16, bits: []const u8) swd_types.SwdError!void {
        if (bit_count == 0 or bit_count > 256) return error.InvalidArgument;
        const byte_len = (@as(usize, bit_count) + 7) / 8;
        if (bits.len < byte_len) return error.InvalidArgument;
        var tx: [34]u8 = undefined;
        tx[0] = cmd_swj_sequence;
        tx[1] = if (bit_count == 256) 0 else @intCast(bit_count);
        @memcpy(tx[2 .. 2 + byte_len], bits[0..byte_len]);
        var rx: [64]u8 = undefined;
        try expectStatusOk(try self.exchange(tx[0 .. 2 + byte_len], &rx));
    }

    pub fn swjPins(self: *CmsisDap, output: u8, select: u8, wait_us: u32) swd_types.SwdError!u8 {
        var tx: [7]u8 = .{ cmd_swj_pins, output, select, 0, 0, 0, 0 };
        std.mem.writeInt(u32, tx[3..7], wait_us, .little);
        var rx: [64]u8 = undefined;
        const resp = try self.exchange(&tx, &rx);
        if (resp.len < 2) return error.ProtocolError;
        return resp[1];
    }

    pub fn resetTarget(self: *CmsisDap) swd_types.SwdError!bool {
        var rx: [64]u8 = undefined;
        const resp = try self.exchange(&.{cmd_reset_target}, &rx);
        if (resp.len < 3 or resp[1] != dap_ok) return error.ResetFailed;
        return resp[2] != 0;
    }

    pub fn writeAbort(self: *CmsisDap, flags: u32) swd_types.SwdError!void {
        var tx: [6]u8 = .{ cmd_write_abort, 0, 0, 0, 0, 0 };
        std.mem.writeInt(u32, tx[2..6], flags, .little);
        var rx: [64]u8 = undefined;
        try expectStatusOk(try self.exchange(&tx, &rx));
    }

    pub fn swoStart(self: *CmsisDap, baud_hz: u32) swd_types.SwdError!u32 {
        var rx: [64]u8 = undefined;
        // Transport 1 = DAP_SWO_Data command; Mode 1 = UART/NRZ.
        try expectStatusOk(try self.exchange(&.{ cmd_swo_transport, 0x01 }, &rx));
        try expectStatusOk(try self.exchange(&.{ cmd_swo_mode, 0x01 }, &rx));
        var tx_baud: [5]u8 = .{ cmd_swo_baudrate, 0, 0, 0, 0 };
        std.mem.writeInt(u32, tx_baud[1..5], baud_hz, .little);
        const br_resp = try self.exchange(&tx_baud, &rx);
        if (br_resp.len < 5) return error.ProtocolError;
        const applied = std.mem.readInt(u32, br_resp[1..5], .little);
        if (applied == 0) return error.Unsupported;
        try expectStatusOk(try self.exchange(&.{ cmd_swo_control, 0x01 }, &rx));
        return applied;
    }

    pub fn swoStop(self: *CmsisDap) swd_types.SwdError!void {
        var rx: [64]u8 = undefined;
        try expectStatusOk(try self.exchange(&.{ cmd_swo_control, 0x00 }, &rx));
    }

    pub fn swoReadData(self: *CmsisDap, out: []u8) swd_types.SwdError!usize {
        if (out.len == 0) return 0;
        const max_ask: u16 = @intCast(@min(out.len, @min(@as(usize, 500), self.packet_size -| 4)));
        var tx: [3]u8 = .{ cmd_swo_data, 0, 0 };
        std.mem.writeInt(u16, tx[1..3], max_ask, .little);
        var rx: [512]u8 = undefined;
        const resp = try self.exchange(&tx, &rx);
        if (resp.len < 4) return error.ProtocolError;
        const count: usize = std.mem.readInt(u16, resp[2..4], .little);
        if (resp.len < 4 + count) return error.ProtocolError;
        const take = @min(count, out.len);
        @memcpy(out[0..take], resp[4 .. 4 + take]);
        return take;
    }

    pub fn transferBatch(self: *CmsisDap, reqs: []const swd_types.TransferRequest) swd_types.SwdError!TransferResult {
        if (reqs.len == 0 or reqs.len > 64) return error.InvalidArgument;
        var tx: [512]u8 = undefined;
        tx[0] = cmd_transfer;
        tx[1] = 0;
        tx[2] = @intCast(reqs.len);
        var off: usize = 3;
        for (reqs) |req| {
            if (off + 5 > tx.len) return error.InvalidArgument;
            tx[off] = encodeTransferReq(req);
            off += 1;
            if (req.dir == .write) {
                std.mem.writeInt(u32, tx[off..][0..4], req.wdata, .little);
                off += 4;
            }
        }
        var rx: [512]u8 = undefined;
        const resp = try self.exchange(tx[0..off], &rx);
        return parseTransferResp(resp, reqs);
    }

    pub fn transferBlockRead(self: *CmsisDap, req: swd_types.TransferRequest, out: []u32) swd_types.SwdError!void {
        if (out.len == 0 or out.len > 120) return error.InvalidArgument;
        var tx: [5]u8 = .{ cmd_transfer_block, 0, 0, 0, encodeTransferReq(req) };
        std.mem.writeInt(u16, tx[2..4], @intCast(out.len), .little);
        var rx: [512]u8 = undefined;
        const resp = try self.exchange(&tx, &rx);
        if (resp.len < 4) return error.ProtocolError;
        const count = std.mem.readInt(u16, resp[1..3], .little);
        try wire.checkAck(swd_types.Ack.fromBits(@truncate(resp[3] & 0x07)));
        if (count != out.len or resp.len < 4 + out.len * 4) return error.ProtocolError;
        for (out, 0..) |*word, i| {
            word.* = std.mem.readInt(u32, resp[4 + i * 4 ..][0..4], .little);
        }
    }

    pub fn transferBlockWrite(self: *CmsisDap, req: swd_types.TransferRequest, words: []const u32) swd_types.SwdError!void {
        if (words.len == 0 or words.len > 120) return error.InvalidArgument;
        var tx: [512]u8 = undefined;
        tx[0] = cmd_transfer_block;
        tx[1] = 0;
        std.mem.writeInt(u16, tx[2..4], @intCast(words.len), .little);
        tx[4] = encodeTransferReq(req);
        for (words, 0..) |w, i| {
            std.mem.writeInt(u32, tx[5 + i * 4 ..][0..4], w, .little);
        }
        var rx: [64]u8 = undefined;
        const resp = try self.exchange(tx[0 .. 5 + words.len * 4], &rx);
        if (resp.len < 4) return error.ProtocolError;
        const count = std.mem.readInt(u16, resp[1..3], .little);
        try wire.checkAck(swd_types.Ack.fromBits(@truncate(resp[3] & 0x07)));
        if (count != words.len) return error.ProtocolError;
    }

    fn exchange(self: *CmsisDap, cmd: []const u8, rx_buf: []u8) swd_types.SwdError![]const u8 {
        if (self.framing == .v1_hid) {
            if (cmd.len > 64) return error.InvalidArgument;
            var frame: [65]u8 = @splat(0);
            const start: usize = if (self.hid_report_id_prefix) 1 else 0;
            @memcpy(frame[start .. start + cmd.len], cmd);
            _ = self.packet_io.write(frame[0 .. start + 64], self.timeout_ms) catch |e| return wire.mapPacketError(e);
        } else {
            _ = self.packet_io.write(cmd, self.timeout_ms) catch |e| return wire.mapPacketError(e);
        }
        const n = self.packet_io.read(rx_buf, self.timeout_ms) catch |e| return wire.mapPacketError(e);
        if (n == 0 or rx_buf[0] != cmd[0]) return error.ProtocolError;
        return rx_buf[0..n];
    }

    fn wireConnect(ptr: *anyopaque, clock_hz: u32) swd_types.SwdError!void {
        const self: *CmsisDap = @ptrCast(@alignCast(ptr));
        try self.connectSwd();
        try self.transferConfigure(0, 100, 0);
        try self.swdConfigure(0, false);
        try self.swjClock(clock_hz);
    }

    fn wireDisconnect(ptr: *anyopaque) void {
        const self: *CmsisDap = @ptrCast(@alignCast(ptr));
        _ = self.disconnect() catch {};
    }

    fn wireSetClockHz(ptr: *anyopaque, hz: u32) swd_types.SwdError!u32 {
        const self: *CmsisDap = @ptrCast(@alignCast(ptr));
        try self.swjClock(hz);
        return hz;
    }

    fn wireSwjSequence(ptr: *anyopaque, bit_count: u16, bits: []const u8) swd_types.SwdError!void {
        const self: *CmsisDap = @ptrCast(@alignCast(ptr));
        try self.swjSequence(bit_count, bits);
    }

    fn wireTransfer(ptr: *anyopaque, req: swd_types.TransferRequest) swd_types.SwdError!u32 {
        const self: *CmsisDap = @ptrCast(@alignCast(ptr));
        if (req.port == .dp and req.dir == .write and req.addr == 0) {
            try self.writeAbort(req.wdata);
            return 0;
        }
        const res = try self.transferBatch(&.{req});
        return if (req.dir == .read) res.read_values[0] else 0;
    }

    fn wireTransferBlock(ptr: *anyopaque, req: swd_types.TransferRequest, words: []u32) swd_types.SwdError!void {
        const self: *CmsisDap = @ptrCast(@alignCast(ptr));
        const max_chunk: usize = if (self.framing == .v1_hid) 14 else 120;
        var off: usize = 0;
        while (off < words.len) {
            const end = @min(words.len, off + max_chunk);
            if (req.dir == .read) {
                try self.transferBlockRead(req, words[off..end]);
            } else {
                try self.transferBlockWrite(req, words[off..end]);
            }
            off = end;
        }
    }

    fn wireSetReset(ptr: *anyopaque, asserted: bool) swd_types.SwdError!void {
        const self: *CmsisDap = @ptrCast(@alignCast(ptr));
        const out: u8 = if (asserted) 0 else pin_nreset;
        _ = try self.swjPins(out, pin_nreset, 0);
    }

    fn wireReadVtrefMv(_: *anyopaque) swd_types.SwdError!?u16 {
        return null;
    }

    fn wireStartSwo(ptr: *anyopaque, baud_hz: u32) swd_types.SwdError!u32 {
        return @as(*CmsisDap, @ptrCast(@alignCast(ptr))).swoStart(baud_hz);
    }

    fn wireStopSwo(ptr: *anyopaque) void {
        _ = @as(*CmsisDap, @ptrCast(@alignCast(ptr))).swoStop() catch {};
    }

    fn wireReadSwo(ptr: *anyopaque, out: []u8, _: u32) swd_types.SwdError!usize {
        return @as(*CmsisDap, @ptrCast(@alignCast(ptr))).swoReadData(out);
    }
};

pub fn encodeTransferReq(req: swd_types.TransferRequest) u8 {
    return @as(u8, @backingInt(req.port)) |
        (@as(u8, @backingInt(req.dir)) << 1) |
        (@as(u8, req.addr) & 0x0C);
}

fn parseTransferResp(resp: []const u8, reqs: []const swd_types.TransferRequest) swd_types.SwdError!TransferResult {
    if (resp.len < 3) return error.ProtocolError;
    const count = resp[1];
    const status = resp[2];
    const ack = swd_types.Ack.fromBits(@truncate(status & 0x07));
    if ((status & 0x08) != 0) return error.ProtocolError;
    try wire.checkAck(ack);
    var res = TransferResult{ .count = count, .ack = ack };
    var off: usize = 3;
    for (reqs[0..@min(reqs.len, count)]) |req| {
        if (req.dir != .read) continue;
        if (off + 4 > resp.len) return error.ProtocolError;
        res.read_values[res.read_count] = std.mem.readInt(u32, resp[off..][0..4], .little);
        res.read_count += 1;
        off += 4;
    }
    if (count != reqs.len) return error.ProtocolError;
    return res;
}

fn expectStatusOk(resp: []const u8) swd_types.SwdError!void {
    if (resp.len < 2 or resp[1] != dap_ok) return error.ProtocolError;
}

test "CMSIS-DAP v2 implements transport.SwdWire across connect transfer abort and pins" {
    const steps = [_]wire.MockRxStep{
        .{ .bytes = &.{ cmd_info, 0x02, 0x00, 0x02 } }, // packet size = 512
        .{ .bytes = &.{ cmd_connect, port_swd } },
        .{ .bytes = &.{ cmd_transfer_configure, dap_ok } },
        .{ .bytes = &.{ cmd_swd_configure, dap_ok } },
        .{ .bytes = &.{ cmd_swj_clock, dap_ok } },
        .{ .bytes = &.{ cmd_transfer, 0x01, 0x01, 0x77, 0x24, 0xA0, 0x6B } },
        .{ .bytes = &.{ cmd_write_abort, dap_ok } },
        .{ .bytes = &.{ cmd_swj_pins, pin_nreset } },
        .{ .bytes = &.{ cmd_disconnect, dap_ok } },
    };
    var mock = wire.MockPacketTransport{ .mps = 512, .rx_steps = &steps };
    var dap = CmsisDap.init(mock.transport(), .v2_bulk);

    try std.testing.expectEqual(@as(u16, 512), try dap.infoU16(.packet_size));
    const swd = dap.swdWire();
    try swd.connect(1_000_000);
    try std.testing.expectEqual(swd_types.expected_swdp_dpidr, try swd.transfer(swd_types.TransferRequest.dpRead(.reg0)));
    _ = try swd.transfer(swd_types.TransferRequest.dpWrite(.reg0, 0x1E));
    try swd.setReset(false);
    swd.disconnect();

    try std.testing.expectEqualSlices(u8, &.{ cmd_swj_clock, 0x40, 0x42, 0x0F, 0x00 }, mock.txPacket(4));
    try std.testing.expectEqualSlices(u8, &.{ cmd_transfer, 0x00, 0x01, 0x02 }, mock.txPacket(5));
    try std.testing.expectEqualSlices(u8, &.{ cmd_write_abort, 0x00, 0x1E, 0x00, 0x00, 0x00 }, mock.txPacket(6));
}

test "CMSIS-DAP v1 HID pads 64-byte frames and decodes transferBlock and AckFault" {
    const steps = [_]wire.MockRxStep{
        .{ .bytes = &.{ cmd_transfer_block, 0x02, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } },
        .{ .bytes = &.{ cmd_transfer, 0x00, 0x04 } },
        .{ .bytes = &.{ cmd_reset_target, dap_ok, 0x01 } },
    };
    var mock = wire.MockPacketTransport{ .mps = 64, .rx_steps = &steps };
    var dap = CmsisDap.init(mock.transport(), .v1_hid);
    const swd = dap.swdWire();

    var words: [2]u32 = undefined;
    try swd.transferBlock(swd_types.TransferRequest.apRead(swd_types.mem_ap.drw), &words);
    try std.testing.expectEqual(@as(usize, 64), mock.txPacket(0).len);
    try std.testing.expectEqual(@as(u32, 0x4433_2211), words[0]);
    try std.testing.expectEqual(@as(u32, 0x8877_6655), words[1]);

    try std.testing.expectError(error.AckFault, swd.transfer(swd_types.TransferRequest.apRead(swd_types.mem_ap.drw)));
    try std.testing.expect(try dap.resetTarget());
}

test "CMSIS-DAP SWO start, data read, and stop encode protocol frames cleanly" {
    const steps = [_]wire.MockRxStep{
        .{ .bytes = &.{ cmd_swo_transport, dap_ok } },
        .{ .bytes = &.{ cmd_swo_mode, dap_ok } },
        .{ .bytes = &.{ cmd_swo_baudrate, 0x80, 0x84, 0x1E, 0x00 } }, // 2_000_000 Hz
        .{ .bytes = &.{ cmd_swo_control, dap_ok } },
        .{ .bytes = &.{ cmd_swo_data, 0x01, 0x02, 0x00, 0x01, 'A' } },
        .{ .bytes = &.{ cmd_swo_control, dap_ok } },
    };
    var mock = wire.MockPacketTransport{ .mps = 512, .rx_steps = &steps };
    var dap = CmsisDap.init(mock.transport(), .v2_bulk);
    const swd = dap.swdWire();

    try std.testing.expectEqual(@as(u32, 2_000_000), try swd.startSwo(2_000_000));
    var out: [16]u8 = undefined;
    const n = try swd.readSwo(&out, 50);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 'A' }, out[0..n]);
    swd.stopSwo();
}
