//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Raw binary firmware image loader with explicit base address and SHA-256.

const std = @import("std");
const seg_mod = @import("segment.zig");

pub const Segment = seg_mod.Segment;
pub const Symbol = seg_mod.Symbol;
pub const Image = seg_mod.Image;

pub const BinError = error{
    AddressOverflow,
    OutOfMemory,
};

/// Wrap raw binary bytes as a single loadable `Segment` anchored at `base_addr`.
pub fn parse(allocator: std.mem.Allocator, bytes: []const u8, base_addr: u32) BinError!Image {
    if (@as(u64, base_addr) + bytes.len > (@as(u64, 1) << 32)) {
        return error.AddressOverflow;
    }

    const segments = if (bytes.len == 0)
        try allocator.alloc(Segment, 0)
    else blk: {
        const list = try allocator.alloc(Segment, 1);
        errdefer allocator.free(list);
        const copy = try allocator.dupe(u8, bytes);
        list[0] = .{ .addr = base_addr, .data = copy };
        break :blk list;
    };
    errdefer seg_mod.freeSegments(allocator, segments);

    return .{
        .format = .bin,
        .entry_point = null,
        .sha256 = seg_mod.sha256Bytes(bytes),
        .segments = segments,
        .symbols = try allocator.alloc(Symbol, 0),
    };
}

test "BIN loader maps bytes to base address and rejects 4 GiB overflow" {
    const alloc = std.testing.allocator;
    const payload = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    var img = try parse(alloc, &payload, 0x0200_0000);
    defer img.deinit(alloc);

    try std.testing.expectEqual(seg_mod.Format.bin, img.format);
    try std.testing.expectEqual(@as(usize, 1), img.segments.len);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), img.segments[0].addr);
    try std.testing.expectEqualSlices(u8, &payload, img.segments[0].data);
    try std.testing.expectEqual(@as(usize, 4), img.totalBytes());

    var empty = try parse(alloc, &.{}, 0x0200_0000);
    defer empty.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), empty.segments.len);

    try std.testing.expectError(error.AddressOverflow, parse(alloc, &payload, 0xFFFF_FFFE));
}
