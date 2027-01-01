//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Pure SWD bit-stream packer and response decoder for J-Link `EMU_CMD_HW_JTAG3`
//! (`0xCF`). Handles SWD request parity, turnaround cycles, ACK decoding,
//! JTAG-to-SWD (`0xE79E`), and dormant-to-SWD selection sequences.

const std = @import("std");
const swd_types = @import("../swd/types.zig");
const wire = @import("wire.zig");

pub const max_bits: usize = 2048;
pub const max_bytes: usize = max_bits / 8;

/// Arm ADIv5.2 128-bit Selection Alert sequence (LSB-first byte order).
pub const selection_alert_bytes = [16]u8{
    0x92, 0xF3, 0x09, 0x62, 0x95, 0x2D, 0x85, 0x86,
    0xE9, 0xAF, 0xDD, 0xE3, 0xA2, 0x0E, 0xBC, 0x19,
};

pub const ReadLayout = struct {
    ack_offset: usize,
    data_offset: usize,
    parity_offset: usize,
};

pub const WriteLayout = struct {
    ack_offset: usize,
};

pub const BitStream = struct {
    dir: [max_bytes]u8 = @splat(0),
    data: [max_bytes]u8 = @splat(0),
    bit_len: usize = 0,

    pub fn reset(self: *BitStream) void {
        self.dir = @splat(0);
        self.data = @splat(0);
        self.bit_len = 0;
    }

    pub fn byteLen(self: *const BitStream) usize {
        return (self.bit_len + 7) / 8;
    }

    pub fn dirBytes(self: *const BitStream) []const u8 {
        return self.dir[0..self.byteLen()];
    }

    pub fn dataBytes(self: *const BitStream) []const u8 {
        return self.data[0..self.byteLen()];
    }

    pub fn appendBit(self: *BitStream, output_dir: bool, bit: u1) swd_types.SwdError!void {
        if (self.bit_len >= max_bits) return error.InvalidArgument;
        const idx = self.bit_len >> 3;
        const shift: u3 = @truncate(self.bit_len);
        const mask: u8 = @as(u8, 1) << shift;
        if (output_dir) self.dir[idx] |= mask;
        if (bit != 0) self.data[idx] |= mask;
        self.bit_len += 1;
    }

    pub fn appendBits(self: *BitStream, output_dir: bool, value: u32, count: usize) swd_types.SwdError!void {
        if (count > 32) return error.InvalidArgument;
        for (0..count) |i| {
            const bit: u1 = @truncate(value >> @as(u5, @intCast(i)));
            try self.appendBit(output_dir, bit);
        }
    }

    pub fn appendOutputBytes(self: *BitStream, bit_count: usize, bytes: []const u8) swd_types.SwdError!void {
        if ((bit_count + 7) / 8 > bytes.len) return error.InvalidArgument;
        for (0..bit_count) |i| {
            const byte = bytes[i >> 3];
            const bit: u1 = @truncate(byte >> @as(u3, @truncate(i)));
            try self.appendBit(true, bit);
        }
    }

    pub fn appendTurnaround(self: *BitStream, cycles: usize) swd_types.SwdError!void {
        for (0..cycles) |_| try self.appendBit(false, 0);
    }

    pub fn appendIdle(self: *BitStream, cycles: usize) swd_types.SwdError!void {
        for (0..cycles) |_| try self.appendBit(true, 0);
    }

    pub fn appendLineReset(self: *BitStream) swd_types.SwdError!void {
        for (0..56) |_| try self.appendBit(true, 1);
        try self.appendIdle(8);
    }

    pub fn appendJtagToSwd(self: *BitStream) swd_types.SwdError!void {
        for (0..56) |_| try self.appendBit(true, 1);
        try self.appendBits(true, 0xE79E, 16);
        try self.appendLineReset();
    }

    pub fn appendDormantToSwd(self: *BitStream) swd_types.SwdError!void {
        try self.appendBits(true, 0xFF, 8);
        try self.appendOutputBytes(128, &selection_alert_bytes);
        try self.appendBits(true, 0x0, 4);
        try self.appendBits(true, 0x1A, 8);
        try self.appendLineReset();
    }

    pub fn appendSwdRead(self: *BitStream, req: swd_types.TransferRequest) swd_types.SwdError!ReadLayout {
        try self.appendBits(true, req.swdRequestByte(), 8);
        // J-Link EMU_CMD_HW_JTAG3 samples SWDIO at the end of each clock cycle,
        // so target-driven ACK[0] appears at the first `dir=0` bit (bit 8),
        // followed by DATA[0..31] at bit 11 and PARITY at bit 43.
        const ack_offset = self.bit_len;
        try self.appendTurnaround(1);
        try self.appendTurnaround(3);
        const data_offset = ack_offset + 3;
        try self.appendTurnaround(32);
        const parity_offset = data_offset + 32;
        try self.appendTurnaround(1);
        try self.appendTurnaround(1);
        try self.appendIdle(8);
        return .{
            .ack_offset = ack_offset,
            .data_offset = data_offset,
            .parity_offset = parity_offset,
        };
    }

    pub fn appendSwdWrite(self: *BitStream, req: swd_types.TransferRequest) swd_types.SwdError!WriteLayout {
        try self.appendBits(true, req.swdRequestByte(), 8);
        const ack_offset = self.bit_len;
        try self.appendTurnaround(1);
        try self.appendTurnaround(3);
        try self.appendTurnaround(1);
        try self.appendBits(true, req.wdata, 32);
        try self.appendBit(true, swd_types.wordParity(req.wdata));
        try self.appendIdle(8);
        return .{ .ack_offset = ack_offset };
    }
};

pub fn extractBits(rx_bytes: []const u8, bit_offset: usize, count: usize) swd_types.SwdError!u32 {
    if (count > 32) return error.InvalidArgument;
    if ((bit_offset + count + 7) / 8 > rx_bytes.len) return error.ProtocolError;
    var out: u32 = 0;
    for (0..count) |i| {
        const pos = bit_offset + i;
        const bit: u32 = (rx_bytes[pos >> 3] >> @as(u3, @truncate(pos))) & 1;
        out |= bit << @as(u5, @intCast(i));
    }
    return out;
}

pub fn decodeSwdRead(rx_bytes: []const u8, layout: ReadLayout) swd_types.SwdError!u32 {
    const raw_ack: u3 = @truncate(try extractBits(rx_bytes, layout.ack_offset, 3));
    try wire.checkAck(swd_types.Ack.fromBits(raw_ack));
    const word = try extractBits(rx_bytes, layout.data_offset, 32);
    const parity: u1 = @truncate(try extractBits(rx_bytes, layout.parity_offset, 1));
    if (parity != swd_types.wordParity(word)) return error.ParityError;
    return word;
}

pub fn decodeSwdWrite(rx_bytes: []const u8, layout: WriteLayout) swd_types.SwdError!void {
    const raw_ack: u3 = @truncate(try extractBits(rx_bytes, layout.ack_offset, 3));
    try wire.checkAck(swd_types.Ack.fromBits(raw_ack));
}

/// Test helper that writes `count` LSB-first bits into a mock RX buffer.
pub fn writeBitsForTest(buf: []u8, bit_offset: usize, value: u32, count: usize) void {
    for (0..count) |i| {
        const pos = bit_offset + i;
        const bit: u8 = @intCast((value >> @as(u5, @intCast(i))) & 1);
        const mask: u8 = @as(u8, 1) << @as(u3, @truncate(pos));
        if (bit != 0) buf[pos >> 3] |= mask else buf[pos >> 3] &= ~mask;
    }
}

test "BitStream packs SWD read/write and decodes ACK OK WAIT FAULT and parity" {
    var bs = BitStream{};
    const layout = try bs.appendSwdRead(swd_types.TransferRequest.dpRead(.reg0));
    try std.testing.expectEqual(@as(usize, 54), bs.bit_len);
    try std.testing.expectEqual(@as(u8, 0xA5), bs.dataBytes()[0]);
    try std.testing.expectEqual(@as(u8, 0xFF), bs.dirBytes()[0]);

    var rx: [8]u8 = @splat(0);
    const dpidr = swd_types.expected_swdp_dpidr;
    writeBitsForTest(&rx, layout.ack_offset, 0b001, 3);
    writeBitsForTest(&rx, layout.data_offset, dpidr, 32);
    writeBitsForTest(&rx, layout.parity_offset, swd_types.wordParity(dpidr), 1);
    try std.testing.expectEqual(dpidr, try decodeSwdRead(&rx, layout));

    writeBitsForTest(&rx, layout.parity_offset, swd_types.wordParity(dpidr) ^ 1, 1);
    try std.testing.expectError(error.ParityError, decodeSwdRead(&rx, layout));

    writeBitsForTest(&rx, layout.ack_offset, 0b010, 3);
    try std.testing.expectError(error.AckWait, decodeSwdRead(&rx, layout));
    writeBitsForTest(&rx, layout.ack_offset, 0b100, 3);
    try std.testing.expectError(error.AckFault, decodeSwdRead(&rx, layout));
}

test "BitStream packs JTAG-to-SWD 0xE79E and dormant-to-SWD selection sequences" {
    var jtag_swd = BitStream{};
    try jtag_swd.appendJtagToSwd();
    try std.testing.expectEqual(@as(usize, 56 + 16 + 56 + 8), jtag_swd.bit_len);
    try std.testing.expectEqual(@as(u32, 0xE79E), try extractBits(jtag_swd.dataBytes(), 56, 16));

    var dormant = BitStream{};
    try dormant.appendDormantToSwd();
    try std.testing.expectEqual(@as(usize, 8 + 128 + 4 + 8 + 56 + 8), dormant.bit_len);
    try std.testing.expectEqual(@as(u32, 0x1A), try extractBits(dormant.dataBytes(), 8 + 128 + 4, 8));
}
