//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Normalized firmware image representation: loadable segments, ELF symbols,
//! SHA-256 digests, sorting/coalescing, and `safety.zig` fence filtering.

const std = @import("std");
const safety = @import("../safety.zig");

/// Supported input firmware image formats.
pub const Format = enum {
    elf,
    ihex,
    bin,
};

/// One contiguous loadable byte span at a 32-bit physical/LMA address.
pub const Segment = struct {
    addr: u32,
    data: []u8,
    name: ?[]u8 = null,

    pub fn end(self: Segment) u64 {
        return @as(u64, self.addr) + self.data.len;
    }

    pub fn deinit(self: *Segment, allocator: std.mem.Allocator) void {
        allocator.free(self.data);
        if (self.name) |n| allocator.free(n);
        self.* = undefined;
    }
};

/// Named ELF symbol (used for `_SEGGER_RTT`, `s_rtt_up_buf`, or custom probes).
pub const Symbol = struct {
    name: []u8,
    addr: u32,
    size: u32,

    pub fn deinit(self: *Symbol, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        self.* = undefined;
    }
};

/// Summary returned by `applySafetyFence`.
pub const FilterReport = struct {
    kept_segments: usize = 0,
    stripped_segments: usize = 0,
    stripped_bytes: usize = 0,
};

/// Parsed firmware image owning its segments and symbol table.
pub const Image = struct {
    format: Format,
    entry_point: ?u32 = null,
    sha256: [32]u8,
    segments: []Segment,
    symbols: []Symbol,

    pub fn deinit(self: *Image, allocator: std.mem.Allocator) void {
        freeSegments(allocator, self.segments);
        freeSymbols(allocator, self.symbols);
        self.* = undefined;
    }

    /// Lookup an exact symbol name in the parsed symbol table.
    pub fn findSymbol(self: Image, name: []const u8) ?Symbol {
        for (self.symbols) |sym| {
            if (std.mem.eql(u8, sym.name, name)) return sym;
        }
        return null;
    }

    /// Total payload bytes across all active loadable segments.
    pub fn totalBytes(self: Image) usize {
        var total: usize = 0;
        for (self.segments) |seg| total += seg.data.len;
        return total;
    }

    /// Compute a canonical SHA-256 digest over active `(addr, len, data)` segments.
    pub fn payloadSha256(self: Image) [32]u8 {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        for (self.segments) |seg| {
            var hdr: [8]u8 = undefined;
            std.mem.writeInt(u32, hdr[0..4], seg.addr, .little);
            std.mem.writeInt(u32, hdr[4..8], @intCast(seg.data.len), .little);
            hasher.update(&hdr);
            hasher.update(seg.data);
        }
        return hasher.finalResult();
    }
};

pub const SegmentError = error{
    OverlappingSegments,
    AddressOverflow,
    OutOfMemory,
};

pub fn freeSegments(allocator: std.mem.Allocator, segments: []Segment) void {
    for (segments) |*seg| seg.deinit(allocator);
    allocator.free(segments);
}

pub fn freeSymbols(allocator: std.mem.Allocator, symbols: []Symbol) void {
    for (symbols) |*sym| sym.deinit(allocator);
    allocator.free(symbols);
}

/// Compute SHA-256 over raw input image bytes.
pub fn sha256Bytes(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// Sort `raw` segments by ascending address, reject overlapping spans, and
/// merge adjacent segments (or spans separated by at most `max_gap` `0xFF` bytes).
/// Allocates fresh owned segments; caller retains ownership of `raw`.
pub fn sortAndCoalesce(
    allocator: std.mem.Allocator,
    raw: []const Segment,
    max_gap: u32,
) SegmentError![]Segment {
    if (raw.len == 0) return try allocator.alloc(Segment, 0);

    const order = try allocator.alloc(usize, raw.len);
    defer allocator.free(order);
    for (order, 0..) |*slot, i| slot.* = i;
    std.mem.sort(usize, order, raw, struct {
        fn lessThan(ctx: []const Segment, a: usize, b: usize) bool {
            if (ctx[a].addr != ctx[b].addr) return ctx[a].addr < ctx[b].addr;
            return ctx[a].data.len < ctx[b].data.len;
        }
    }.lessThan);

    var out: std.ArrayList(Segment) = .empty;
    errdefer {
        for (out.items) |*seg| seg.deinit(allocator);
        out.deinit(allocator);
    }

    var i: usize = 0;
    while (i < order.len) {
        const first = raw[order[i]];
        if (first.data.len == 0) {
            i += 1;
            continue;
        }
        if (first.end() > (@as(u64, 1) << 32)) return error.AddressOverflow;

        var group_end = first.end();
        var j: usize = i + 1;
        while (j < order.len) : (j += 1) {
            const next = raw[order[j]];
            if (next.data.len == 0) continue;
            if (next.end() > (@as(u64, 1) << 32)) return error.AddressOverflow;
            if (@as(u64, next.addr) < group_end) return error.OverlappingSegments;
            const gap = @as(u64, next.addr) - group_end;
            if (gap > max_gap) break;
            group_end = next.end();
        }

        const merged_len: usize = @intCast(group_end - first.addr);
        const buf = try allocator.alloc(u8, merged_len);
        errdefer allocator.free(buf);
        @memset(buf, 0xFF);

        for (order[i..j]) |idx| {
            const seg = raw[idx];
            if (seg.data.len == 0) continue;
            const off: usize = @intCast(@as(u64, seg.addr) - first.addr);
            @memcpy(buf[off .. off + seg.data.len], seg.data);
        }

        const name_copy: ?[]u8 = if (j == i + 1)
            if (first.name) |n| try allocator.dupe(u8, n) else null
        else
            null;
        errdefer if (name_copy) |n| allocator.free(n);

        try out.append(allocator, .{ .addr = first.addr, .data = buf, .name = name_copy });
        i = j;
    }

    return out.toOwnedSlice(allocator);
}

/// Validate every segment in `image` against `safety.zig`, strip benign
/// option-memory segments when permitted by `policy`, and replace `image.segments`
/// with the sorted, coalesced result. Leaves `image` untouched on safety errors.
pub fn applySafetyFence(
    allocator: std.mem.Allocator,
    image: *Image,
    device: safety.DeviceId,
    policy: safety.Policy,
) (safety.SafetyError || SegmentError)!FilterReport {
    var decisions = try allocator.alloc(safety.Decision, image.segments.len);
    defer allocator.free(decisions);

    var report = FilterReport{};
    for (image.segments, 0..) |seg, i| {
        const decision = try safety.checkWrite(device, seg.addr, seg.data, policy);
        decisions[i] = decision;
        if (decision == .strip) {
            report.stripped_segments += 1;
            report.stripped_bytes += seg.data.len;
        }
    }

    var kept: std.ArrayList(Segment) = .empty;
    defer kept.deinit(allocator);
    for (image.segments, decisions) |seg, decision| {
        if (decision == .allow) try kept.append(allocator, seg);
    }

    const coalesced = try sortAndCoalesce(allocator, kept.items, 0);
    freeSegments(allocator, image.segments);
    image.segments = coalesced;
    report.kept_segments = coalesced.len;
    return report;
}

test "sortAndCoalesce orders segments, merges adjacent spans, and rejects overlaps" {
    const alloc = std.testing.allocator;
    const raw = [_]Segment{
        .{ .addr = 0x0200_0004, .data = @constCast(&[_]u8{ 0xAA, 0xBB }) },
        .{ .addr = 0x0200_0000, .data = @constCast(&[_]u8{ 0x11, 0x22, 0x33, 0x44 }) },
        .{ .addr = 0x0200_0100, .data = @constCast(&[_]u8{0x99}) },
    };
    const merged = try sortAndCoalesce(alloc, &raw, 0);
    defer freeSegments(alloc, merged);

    try std.testing.expectEqual(@as(usize, 2), merged.len);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), merged[0].addr);
    try std.testing.expectEqualSlices(u8, &.{ 0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB }, merged[0].data);
    try std.testing.expectEqual(@as(u32, 0x0200_0100), merged[1].addr);

    const overlap = [_]Segment{
        .{ .addr = 0x0200_0000, .data = @constCast(&[_]u8{ 1, 2, 3, 4 }) },
        .{ .addr = 0x0200_0002, .data = @constCast(&[_]u8{ 5, 6 }) },
    };
    try std.testing.expectError(error.OverlappingSegments, sortAndCoalesce(alloc, &overlap, 0));
}

test "applySafetyFence strips benign all-0xFF option segments and preserves code" {
    const alloc = std.testing.allocator;
    var segs = try alloc.alloc(Segment, 2);
    segs[0] = .{ .addr = 0x0200_0000, .data = try alloc.dupe(u8, &.{ 0x01, 0x02, 0x03, 0x04 }) };
    segs[1] = .{ .addr = 0x02C9_F000, .data = try alloc.dupe(u8, &.{ 0xFF, 0xFF, 0xFF, 0xFF }) };

    var img = Image{
        .format = .bin,
        .sha256 = sha256Bytes(&.{ 0x01, 0x02 }),
        .segments = segs,
        .symbols = try alloc.alloc(Symbol, 0),
    };
    defer img.deinit(alloc);

    const rep = try applySafetyFence(alloc, &img, .ra8d2, .{});
    try std.testing.expectEqual(@as(usize, 1), rep.kept_segments);
    try std.testing.expectEqual(@as(usize, 1), rep.stripped_segments);
    try std.testing.expectEqual(@as(usize, 4), rep.stripped_bytes);
    try std.testing.expectEqual(@as(usize, 1), img.segments.len);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), img.segments[0].addr);
}
