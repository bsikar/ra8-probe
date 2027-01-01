//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Dynamic GDB `qXfer:memory-map:read::` XML generator derived from
//! `src/target.zig` and `ra8_target_model` for RA8D2, RA8P1, RA8E1, and RA4T1.

const std = @import("std");
const tm = @import("ra8_target_model");
const target = @import("../target.zig");
const target_xml = @import("target_xml.zig");

pub const MemoryMapError = error{
    BufferTooSmall,
    InvalidRequest,
};

const xml_header =
    \\<?xml version="1.0"?>
    \\<!DOCTYPE memory-map PUBLIC "+//IDN gnu.org//DTD GDB Memory Map V1.0//EN" "http://sourceware.org/gdb/gdb-memory-map.dtd">
    \\<memory-map>
    \\
;

const xml_footer = "</memory-map>\n";

const Writer = struct {
    buf: []u8,
    len: usize = 0,

    fn writeAll(self: *Writer, bytes: []const u8) MemoryMapError!void {
        if (self.len + bytes.len > self.buf.len) return error.BufferTooSmall;
        @memcpy(self.buf[self.len .. self.len + bytes.len], bytes);
        self.len += bytes.len;
    }

    fn print(self: *Writer, comptime fmt: []const u8, args: anytype) MemoryMapError!void {
        const written = std.fmt.bufPrint(self.buf[self.len..], fmt, args) catch return error.BufferTooSmall;
        self.len += written.len;
    }

    fn writeRam(self: *Writer, r: target.Region) MemoryMapError!void {
        try self.print(
            "  <memory type=\"ram\" start=\"0x{x}\" length=\"0x{x}\"/>\n",
            .{ r.base, r.size },
        );
    }

    fn writeFlash(self: *Writer, r: target.Region, block_size: u32) MemoryMapError!void {
        try self.print(
            "  <memory type=\"flash\" start=\"0x{x}\" length=\"0x{x}\">\n" ++
                "    <property name=\"blocksize\">0x{x}</property>\n" ++
                "  </memory>\n",
            .{ r.base, r.size, block_size },
        );
    }
};

fn codeEraseBlockSize(info: target.TargetInfo) u32 {
    return switch (info.nv_kind) {
        // RA8D2/RA8P1 Code MRAM has 32-byte direct write granularity and no erase cycle.
        .mram => info.nv_write_granularity,
        // RA8E1/RA4T1 FACI Code Flash uses 8 KiB (0x2000) base erase blocks.
        .faci_flash => 0x2000,
    };
}

fn dataEraseBlockSize() u32 {
    // Renesas RA FACI Data Flash erase block granularity is 64 bytes.
    return 0x40;
}

/// Generate the complete GDB `<memory-map>` XML document for `device` into `out`.
/// Consumes all addresses and capacities directly from `src/target.zig` and
/// `ra8_target_model` without duplicating chip geometry.
pub fn generate(device: target.DeviceId, out: []u8) MemoryMapError![]u8 {
    const info = target.forDevice(device);
    var w = Writer{ .buf = out };
    try w.writeAll(xml_header);

    // Optional ITCM (RA8D2/RA8P1: 64 KiB @ 0x0000_0000; RA8E1: 16 KiB @ 0x0000_0000).
    switch (device) {
        .ra8d2 => try w.writeRam(tm.board.ek_ra8d2.itcm),
        .ra8p1 => try w.writeRam(tm.board.ra8p1.itcm),
        .ra8e1 => if (tm.board.fpb_ra8e1.itcm) |r| try w.writeRam(r),
        .ra4t1 => {},
    }

    // Primary Code MRAM or Code Flash (+ Non-Secure IDAU alias on RA8).
    const code_blk = codeEraseBlockSize(info);
    try w.writeFlash(info.code_nv, code_blk);
    if (info.toNonSecureAlias(info.code_nv.base)) |ns_code_base| {
        try w.writeFlash(.{ .base = ns_code_base, .size = info.code_nv.size }, code_blk);
    }

    // Optional DTCM (RA8D2/RA8P1: 64 KiB @ 0x2000_0000; RA8E1: 16 KiB @ 0x2000_0000).
    switch (device) {
        .ra8d2 => try w.writeRam(tm.board.ek_ra8d2.dtcm),
        .ra8p1 => try w.writeRam(tm.board.ra8p1.dtcm),
        .ra8e1 => if (tm.board.fpb_ra8e1.dtcm) |r| try w.writeRam(r),
        .ra4t1 => {},
    }

    // User SRAM (note: RA8E1 starts at SRAM1 0x2206_0000 with NO SRAM0!).
    const sram = target.Region{ .base = info.sram_work_area.base, .size = info.sram_total_bytes };
    try w.writeRam(sram);
    if (info.toNonSecureAlias(sram.base)) |ns_sram_base| {
        try w.writeRam(.{ .base = ns_sram_base, .size = sram.size });
    }

    // Optional Standby SRAM (RA8E1: 1 KiB @ 0x2600_0000).
    if (device == .ra8e1) {
        if (tm.board.fpb_ra8e1.standby_sram) |stby| try w.writeRam(stby);
    }

    // Optional Data Flash (RA8E1: 12 KiB @ 0x2700_0000; RA4T1: 4 KiB @ 0x0800_0000).
    if (info.data_nv) |df| {
        try w.writeFlash(df, dataEraseBlockSize());
        if (info.toNonSecureAlias(df.base)) |ns_df_base| {
            try w.writeFlash(.{ .base = ns_df_base, .size = df.size }, dataEraseBlockSize());
        }
    }

    try w.writeAll(xml_footer);
    return w.buf[0..w.len];
}

/// Handle `qXfer:memory-map:read::<offset>,<length>` payload suffix.
pub fn handleRead(
    device: target.DeviceId,
    annex_and_range: []const u8,
    out: []u8,
) MemoryMapError![]u8 {
    const colon = std.mem.indexOfScalar(u8, annex_and_range, ':') orelse return error.InvalidRequest;
    if (colon != 0) return error.InvalidRequest;
    const range = target_xml.parseXferRange(annex_and_range[1..]) catch return error.InvalidRequest;
    var doc_buf: [2048]u8 = undefined;
    const doc = try generate(device, &doc_buf);
    return target_xml.formatXferChunk(doc, range.offset, range.length, out) catch error.BufferTooSmall;
}

test "memory-map generates exact MRAM, Flash, and SRAM geometry for all 4 RA targets" {
    var buf: [2048]u8 = undefined;

    // RA8D2: 1 MiB Code MRAM @ 0x0200_0000 (blocksize 0x20), 1664 KiB SRAM @ 0x2200_0000.
    const d2 = try generate(.ra8d2, &buf);
    try std.testing.expect(std.mem.indexOf(u8, d2, "type=\"flash\" start=\"0x2000000\" length=\"0x100000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, d2, "<property name=\"blocksize\">0x20</property>") != null);
    try std.testing.expect(std.mem.indexOf(u8, d2, "type=\"flash\" start=\"0x12000000\" length=\"0x100000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, d2, "type=\"ram\" start=\"0x22000000\" length=\"0x1a0000\"") != null);

    // RA8P1: matches MRAM + SRAM layout.
    const p1 = try generate(.ra8p1, &buf);
    try std.testing.expect(std.mem.indexOf(u8, p1, "type=\"flash\" start=\"0x2000000\" length=\"0x100000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, p1, "type=\"ram\" start=\"0x22000000\" length=\"0x1a0000\"") != null);

    // RA8E1: 1 MiB Code Flash @ 0x0200_0000, 12 KiB Data Flash @ 0x2700_0000, SRAM1 @ 0x2206_0000 (NO 0x2200_0000!).
    const e1 = try generate(.ra8e1, &buf);
    try std.testing.expect(std.mem.indexOf(u8, e1, "type=\"flash\" start=\"0x2000000\" length=\"0x100000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, e1, "<property name=\"blocksize\">0x2000</property>") != null);
    try std.testing.expect(std.mem.indexOf(u8, e1, "type=\"flash\" start=\"0x27000000\" length=\"0x3000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, e1, "type=\"ram\" start=\"0x22060000\" length=\"0x80000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, e1, "start=\"0x22000000\"") == null);

    // RA4T1: 256 KiB Code Flash @ 0x0000_0000, 4 KiB Data Flash @ 0x0800_0000, 40 KiB SRAM0 @ 0x2000_0000.
    const t1 = try generate(.ra4t1, &buf);
    try std.testing.expect(std.mem.indexOf(u8, t1, "type=\"flash\" start=\"0x0\" length=\"0x40000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, t1, "type=\"flash\" start=\"0x8000000\" length=\"0x1000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, t1, "type=\"ram\" start=\"0x20000000\" length=\"0xa000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, t1, "start=\"0x10000000\"") == null);
}

test "qXfer:memory-map:read chunks full document cleanly" {
    var expected_buf: [2048]u8 = undefined;
    const expected = try generate(.ra8e1, &expected_buf);

    var out: [2048]u8 = undefined;
    var filled: usize = 0;
    var offset: usize = 0;
    while (true) {
        var arg_buf: [32]u8 = undefined;
        const arg = try std.fmt.bufPrint(&arg_buf, ":{x},80", .{offset});
        var chunk_buf: [160]u8 = undefined;
        const chunk = try handleRead(.ra8e1, arg, &chunk_buf);
        const body = chunk[1..];
        @memcpy(out[filled .. filled + body.len], body);
        filled += body.len;
        offset += body.len;
        if (chunk[0] == 'l') break;
        try std.testing.expectEqual(@as(u8, 'm'), chunk[0]);
    }
    try std.testing.expectEqualStrings(expected, out[0..filled]);
}
