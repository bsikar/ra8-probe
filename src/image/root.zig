//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Firmware image loader facade combining ELF32 LE, Intel HEX, and raw BIN
//! parsing with mandatory Option-Setting / OTP / ARC safety-fence enforcement.

const std = @import("std");
const safety = @import("../safety.zig");

pub const segment = @import("segment.zig");
pub const elf = @import("elf.zig");
pub const ihex = @import("ihex.zig");
pub const bin = @import("bin.zig");

pub const Segment = segment.Segment;
pub const Symbol = segment.Symbol;
pub const Image = segment.Image;
pub const Format = segment.Format;
pub const FilterReport = segment.FilterReport;

pub const LoadError = error{MissingBaseAddress} ||
    elf.ElfError ||
    ihex.IhexError ||
    bin.BinError;

pub const FencedImage = struct {
    image: Image,
    report: FilterReport,

    pub fn deinit(self: *FencedImage, allocator: std.mem.Allocator) void {
        self.image.deinit(allocator);
        self.* = undefined;
    }
};

/// Detect firmware image format from leading signature bytes.
pub fn detectFormat(bytes: []const u8) Format {
    if (bytes.len >= 4 and std.mem.eql(u8, bytes[0..4], "\x7fELF")) return .elf;
    const trimmed = std.mem.trimStart(u8, bytes, " \t\r\n");
    if (trimmed.len > 0 and trimmed[0] == ':') return .ihex;
    return .bin;
}

/// Parse an ELF32, Intel HEX, or raw BIN image (auto-detecting if `format == null`).
pub fn load(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    format: ?Format,
    bin_base_addr: ?u32,
) LoadError!Image {
    const resolved = format orelse detectFormat(bytes);
    return switch (resolved) {
        .elf => try elf.parse(allocator, bytes),
        .ihex => try ihex.parse(allocator, bytes),
        .bin => {
            const base = bin_base_addr orelse return error.MissingBaseAddress;
            return try bin.parse(allocator, bytes, base);
        },
    };
}

/// Parse an image and enforce `safety.zig` write-protection policy before any
/// hardware transport touches the target.
pub fn loadAndFence(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    format: ?Format,
    bin_base_addr: ?u32,
    device: safety.DeviceId,
    policy: safety.Policy,
) (LoadError || safety.SafetyError)!FencedImage {
    var img = try load(allocator, bytes, format, bin_base_addr);
    errdefer img.deinit(allocator);

    const report = try segment.applySafetyFence(allocator, &img, device, policy);
    return .{ .image = img, .report = report };
}

test "loadAndFence auto-detects ELF, IHEX, and BIN and enforces safety fence" {
    const alloc = std.testing.allocator;

    // 1. Auto-detect ELF with non-0xFF GP-OTP write -> refused before transport.
    const bad_elf = try elf.buildTestElf(alloc, 0x02E0_76A0, &.{ 0x00, 0x11, 0x22, 0x33 }, null, 0);
    defer alloc.free(bad_elf);
    try std.testing.expectEqual(Format.elf, detectFormat(bad_elf));
    try std.testing.expectError(
        error.PermanentOtpProtected,
        loadAndFence(alloc, bad_elf, null, null, .ra8d2, .{}),
    );

    // 2. Auto-detect IHEX containing Code MRAM + benign all-0xFF OFS_CFG -> OFS stripped.
    const hex_img =
        ":020000040200F8\n" ++
        ":040000001122334452\n" ++
        ":0200000402C92F\n" ++
        ":04F00000FFFFFFFF10\n" ++
        ":00000001FF\n";
    try std.testing.expectEqual(Format.ihex, detectFormat(hex_img));
    var fenced = try loadAndFence(alloc, hex_img, null, null, .ra8d2, .{});
    defer fenced.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), fenced.report.kept_segments);
    try std.testing.expectEqual(@as(usize, 1), fenced.report.stripped_segments);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), fenced.image.segments[0].addr);

    // 3. Raw BIN targeting RA8E1 NS Data Option Flash alias -> refused.
    const bin_data = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD };
    try std.testing.expectError(error.MissingBaseAddress, load(alloc, &bin_data, null, null));
    try std.testing.expectError(
        error.OptionMemoryProtected,
        loadAndFence(alloc, &bin_data, .bin, 0x3703_0050, .ra8e1, .{}),
    );
}
