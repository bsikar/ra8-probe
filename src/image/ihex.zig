//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Intel HEX parser supporting records `00` (Data), `01` (EOF), `02` (Extended
//! Segment Address), `03` (Start Segment), `04` (Extended Linear Address), and
//! `05` (Start Linear Address) with strict two's-complement checksum validation.

const std = @import("std");
const seg_mod = @import("segment.zig");

pub const Segment = seg_mod.Segment;
pub const Symbol = seg_mod.Symbol;
pub const Image = seg_mod.Image;

pub const IhexError = error{
    MissingColon,
    InvalidHex,
    TruncatedRecord,
    TrailingBytes,
    BadChecksum,
    InvalidRecordLength,
    UnsupportedRecordType,
    MissingEof,
    OverlappingSegments,
    AddressOverflow,
    OutOfMemory,
};

const Record = struct {
    byte_count: u8,
    addr16: u16,
    rec_type: u8,
    data: [255]u8,
};

/// Parse Intel HEX text into coalesced loadable `Segment`s and optional entry.
pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) IhexError!Image {
    var raw: std.ArrayList(Segment) = .empty;
    defer {
        for (raw.items) |*s| s.deinit(allocator);
        raw.deinit(allocator);
    }

    var upper_base: u32 = 0;
    var entry_point: ?u32 = null;
    var saw_eof = false;

    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0) continue;

        const rec = try parseRecord(line);
        switch (rec.rec_type) {
            0x00 => {
                const full_addr: u64 = @as(u64, upper_base) + rec.addr16;
                if (full_addr + rec.byte_count > (@as(u64, 1) << 32)) {
                    return error.AddressOverflow;
                }
                if (rec.byte_count > 0) {
                    const data = try allocator.dupe(u8, rec.data[0..rec.byte_count]);
                    errdefer allocator.free(data);
                    try raw.append(allocator, .{ .addr = @intCast(full_addr), .data = data });
                }
            },
            0x01 => {
                if (rec.byte_count != 0) return error.InvalidRecordLength;
                saw_eof = true;
                break;
            },
            0x02 => {
                if (rec.byte_count != 2) return error.InvalidRecordLength;
                const seg_val = std.mem.readInt(u16, rec.data[0..2], .big);
                upper_base = @as(u32, seg_val) << 4;
            },
            0x03 => {
                if (rec.byte_count != 4) return error.InvalidRecordLength;
                const cs = std.mem.readInt(u16, rec.data[0..2], .big);
                const ip = std.mem.readInt(u16, rec.data[2..4], .big);
                entry_point = (@as(u32, cs) << 4) + ip;
            },
            0x04 => {
                if (rec.byte_count != 2) return error.InvalidRecordLength;
                const hi = std.mem.readInt(u16, rec.data[0..2], .big);
                upper_base = @as(u32, hi) << 16;
            },
            0x05 => {
                if (rec.byte_count != 4) return error.InvalidRecordLength;
                entry_point = std.mem.readInt(u32, rec.data[0..4], .big);
            },
            else => return error.UnsupportedRecordType,
        }
    }

    if (!saw_eof) return error.MissingEof;

    const coalesced = try seg_mod.sortAndCoalesce(allocator, raw.items, 0);
    errdefer seg_mod.freeSegments(allocator, coalesced);

    return .{
        .format = .ihex,
        .entry_point = entry_point,
        .sha256 = seg_mod.sha256Bytes(bytes),
        .segments = coalesced,
        .symbols = try allocator.alloc(Symbol, 0),
    };
}

fn parseRecord(line: []const u8) IhexError!Record {
    if (line[0] != ':') return error.MissingColon;
    const hex = line[1..];
    if (hex.len < 10) return error.TruncatedRecord;
    if ((hex.len & 1) != 0) return error.InvalidHex;

    const byte_count = try parseHexByte(hex[0..2]);
    const expected_hex_len: usize = (@as(usize, byte_count) + 5) * 2;
    if (hex.len < expected_hex_len) return error.TruncatedRecord;
    if (hex.len > expected_hex_len) return error.TrailingBytes;

    const addr_hi = try parseHexByte(hex[2..4]);
    const addr_lo = try parseHexByte(hex[4..6]);
    const rec_type = try parseHexByte(hex[6..8]);

    var sum: u8 = byte_count +% addr_hi +% addr_lo +% rec_type;
    var rec = Record{
        .byte_count = byte_count,
        .addr16 = (@as(u16, addr_hi) << 8) | addr_lo,
        .rec_type = rec_type,
        .data = undefined,
    };

    var i: usize = 0;
    while (i < byte_count) : (i += 1) {
        const b = try parseHexByte(hex[8 + i * 2 .. 10 + i * 2]);
        rec.data[i] = b;
        sum +%= b;
    }

    const checksum = try parseHexByte(hex[8 + @as(usize, byte_count) * 2 ..][0..2]);
    if ((sum +% checksum) != 0) return error.BadChecksum;
    return rec;
}

fn parseHexByte(pair: []const u8) IhexError!u8 {
    const hi = hexNibble(pair[0]) orelse return error.InvalidHex;
    const lo = hexNibble(pair[1]) orelse return error.InvalidHex;
    return (hi << 4) | lo;
}

fn hexNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

test "Intel HEX parses records 00, 01, 02, 04, and 05 and coalesces contiguous lines" {
    const alloc = std.testing.allocator;
    const hex_text =
        ":020000040200F8\r\n" ++
        ":040000001122334452\r\n" ++
        ":04000400556677883E\r\n" ++
        ":020000021000EC\r\n" ++
        ":02001000AABB89\r\n" ++
        ":0400000502000101F3\r\n" ++
        ":00000001FF\r\n";

    var img = try parse(alloc, hex_text);
    defer img.deinit(alloc);

    try std.testing.expectEqual(seg_mod.Format.ihex, img.format);
    try std.testing.expectEqual(@as(?u32, 0x0200_0101), img.entry_point);
    try std.testing.expectEqual(@as(usize, 2), img.segments.len);

    // Segment 0 from extended segment address 0x1000 << 4 + 0x0010 = 0x0001_0010.
    try std.testing.expectEqual(@as(u32, 0x0001_0010), img.segments[0].addr);
    try std.testing.expectEqualSlices(u8, &.{ 0xAA, 0xBB }, img.segments[0].data);

    // Segment 1 from extended linear address 0x0200_0000 coalesced from two lines.
    try std.testing.expectEqual(@as(u32, 0x0200_0000), img.segments[1].addr);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 },
        img.segments[1].data,
    );
}

test "Intel HEX rejects bad checksum, missing colon, truncation, and missing EOF" {
    const alloc = std.testing.allocator;
    try std.testing.expectError(error.BadChecksum, parse(alloc, ":040000001122334453\n:00000001FF\n"));
    try std.testing.expectError(error.MissingColon, parse(alloc, "00000001FF\n"));
    try std.testing.expectError(error.TruncatedRecord, parse(alloc, ":0400000011\n"));
    try std.testing.expectError(error.MissingEof, parse(alloc, ":020000040200F8\n"));
    try std.testing.expectError(error.UnsupportedRecordType, parse(alloc, ":00000009F7\n:00000001FF\n"));
}
