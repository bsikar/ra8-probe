//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! ELF32 little-endian ARM firmware parser (`PT_LOAD` segments via LMA `p_paddr`
//! plus `.symtab`/`.strtab` symbol lookup for `_SEGGER_RTT` and custom symbols).

const std = @import("std");
const seg_mod = @import("segment.zig");

pub const Segment = seg_mod.Segment;
pub const Symbol = seg_mod.Symbol;
pub const Image = seg_mod.Image;

pub const ElfError = error{
    TooShort,
    BadMagic,
    UnsupportedClass,
    UnsupportedEndian,
    UnsupportedMachine,
    InvalidHeader,
    OutOfBounds,
    OverlappingSegments,
    AddressOverflow,
    OutOfMemory,
};

const elf_ehdr_size: usize = 52;
const elf_phdr_min_size: usize = 32;
const elf_shdr_min_size: usize = 40;
const elf_sym_min_size: usize = 16;
const pt_load: u32 = 1;
const sht_symtab: u32 = 2;
const sht_strtab: u32 = 3;
const em_arm: u16 = 40;

const ElfHeader = struct {
    entry: u32,
    phoff: u32,
    shoff: u32,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shnum: u16,
};

/// Parse an ARM ELF32 little-endian binary into loadable `PT_LOAD` segments
/// (addressed by physical LMA `p_paddr`) and its `.symtab` symbol table.
pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) ElfError!Image {
    const hdr = try parseHeader(bytes);
    const raw_segs = try parseLoadSegments(allocator, bytes, hdr);
    defer seg_mod.freeSegments(allocator, raw_segs);

    const coalesced = try seg_mod.sortAndCoalesce(allocator, raw_segs, 0);
    errdefer seg_mod.freeSegments(allocator, coalesced);

    const syms = try parseSymbols(allocator, bytes, hdr);
    errdefer seg_mod.freeSymbols(allocator, syms);

    return .{
        .format = .elf,
        .entry_point = hdr.entry,
        .sha256 = seg_mod.sha256Bytes(bytes),
        .segments = coalesced,
        .symbols = syms,
    };
}

fn parseHeader(bytes: []const u8) ElfError!ElfHeader {
    if (bytes.len < elf_ehdr_size) return error.TooShort;
    if (!std.mem.eql(u8, bytes[0..4], "\x7fELF")) return error.BadMagic;
    if (bytes[4] != 1) return error.UnsupportedClass;
    if (bytes[5] != 1) return error.UnsupportedEndian;
    if (readU16(bytes, 18) != em_arm) return error.UnsupportedMachine;

    return .{
        .entry = readU32(bytes, 24),
        .phoff = readU32(bytes, 28),
        .shoff = readU32(bytes, 32),
        .phentsize = readU16(bytes, 42),
        .phnum = readU16(bytes, 44),
        .shentsize = readU16(bytes, 46),
        .shnum = readU16(bytes, 48),
    };
}

fn parseLoadSegments(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    hdr: ElfHeader,
) ElfError![]Segment {
    var list: std.ArrayList(Segment) = .empty;
    errdefer {
        for (list.items) |*s| s.deinit(allocator);
        list.deinit(allocator);
    }

    if (hdr.phnum == 0) return list.toOwnedSlice(allocator);
    if (hdr.phentsize < elf_phdr_min_size) return error.InvalidHeader;

    const ph_table_end = @as(u64, hdr.phoff) + @as(u64, hdr.phentsize) * hdr.phnum;
    if (ph_table_end > bytes.len) return error.OutOfBounds;

    for (0..hdr.phnum) |i| {
        const off: usize = hdr.phoff + i * hdr.phentsize;
        const p_type = readU32(bytes, off);
        if (p_type != pt_load) continue;

        const p_offset = readU32(bytes, off + 4);
        const p_paddr = readU32(bytes, off + 12);
        const p_filesz = readU32(bytes, off + 16);
        if (p_filesz == 0) continue;

        const file_end = @as(u64, p_offset) + p_filesz;
        if (file_end > bytes.len) return error.OutOfBounds;
        if (@as(u64, p_paddr) + p_filesz > (@as(u64, 1) << 32)) return error.AddressOverflow;

        const data = try allocator.dupe(u8, bytes[p_offset .. p_offset + p_filesz]);
        errdefer allocator.free(data);
        try list.append(allocator, .{ .addr = p_paddr, .data = data });
    }
    return list.toOwnedSlice(allocator);
}

fn parseSymbols(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    hdr: ElfHeader,
) ElfError![]Symbol {
    var syms: std.ArrayList(Symbol) = .empty;
    errdefer {
        for (syms.items) |*s| s.deinit(allocator);
        syms.deinit(allocator);
    }

    if (hdr.shoff == 0 or hdr.shnum == 0) return syms.toOwnedSlice(allocator);
    if (hdr.shentsize < elf_shdr_min_size) return error.InvalidHeader;

    const sh_table_end = @as(u64, hdr.shoff) + @as(u64, hdr.shentsize) * hdr.shnum;
    if (sh_table_end > bytes.len) return error.OutOfBounds;

    for (0..hdr.shnum) |i| {
        const off: usize = hdr.shoff + i * hdr.shentsize;
        if (readU32(bytes, off + 4) != sht_symtab) continue;

        const sym_off = readU32(bytes, off + 16);
        const sym_size = readU32(bytes, off + 20);
        const str_idx = readU32(bytes, off + 24);
        const entsize = readU32(bytes, off + 36);
        if (entsize < elf_sym_min_size or str_idx >= hdr.shnum) return error.InvalidHeader;
        if (@as(u64, sym_off) + sym_size > bytes.len) return error.OutOfBounds;

        const str_sh = hdr.shoff + @as(usize, @intCast(str_idx)) * hdr.shentsize;
        if (readU32(bytes, str_sh + 4) != sht_strtab) return error.InvalidHeader;
        const str_off = readU32(bytes, str_sh + 16);
        const str_size = readU32(bytes, str_sh + 20);
        if (@as(u64, str_off) + str_size > bytes.len) return error.OutOfBounds;

        const strtab = bytes[str_off .. str_off + str_size];
        try extractSymtabEntries(allocator, bytes[sym_off .. sym_off + sym_size], entsize, strtab, &syms);
    }

    return syms.toOwnedSlice(allocator);
}

fn extractSymtabEntries(
    allocator: std.mem.Allocator,
    sym_bytes: []const u8,
    entsize: u32,
    strtab: []const u8,
    out: *std.ArrayList(Symbol),
) ElfError!void {
    const stride: usize = @intCast(entsize);
    const count = sym_bytes.len / stride;
    for (0..count) |idx| {
        const base = idx * stride;
        const st_name = readU32(sym_bytes, base);
        if (st_name == 0) continue;
        if (st_name >= strtab.len) return error.OutOfBounds;
        const tail = strtab[st_name..];
        const nul = std.mem.indexOfScalar(u8, tail, 0) orelse return error.OutOfBounds;
        if (nul == 0) continue;

        const name = try allocator.dupe(u8, tail[0..nul]);
        errdefer allocator.free(name);
        try out.append(allocator, .{
            .name = name,
            .addr = readU32(sym_bytes, base + 4),
            .size = readU32(sym_bytes, base + 8),
        });
    }
}

fn readU16(bytes: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, bytes[off..][0..2], .little);
}

fn readU32(bytes: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, bytes[off..][0..4], .little);
}

fn writeU16(buf: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, buf[off..][0..2], v, .little);
}

fn writeU32(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, .little);
}

/// Helper building a minimal valid ARM ELF32 LE fixture for unit tests.
pub fn buildTestElf(
    allocator: std.mem.Allocator,
    load_addr: u32,
    payload: []const u8,
    symbol_name: ?[]const u8,
    symbol_addr: u32,
) ![]u8 {
    const ph_off: u32 = 52;
    const data_off: u32 = ph_off + 32;
    const str_bytes_len: usize = if (symbol_name) |n| 1 + n.len + 1 else 1;
    const str_off: u32 = data_off + @as(u32, @intCast(payload.len));
    const sym_off: u32 = (str_off + @as(u32, @intCast(str_bytes_len)) + 3) & ~@as(u32, 3);
    const sym_count: u32 = if (symbol_name != null) 2 else 1;
    const sh_off: u32 = sym_off + sym_count * 16;
    const total_len: usize = sh_off + 3 * 40;

    const buf = try allocator.alloc(u8, total_len);
    @memset(buf, 0);

    @memcpy(buf[0..4], "\x7fELF");
    buf[4] = 1; // ELFCLASS32
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    writeU16(buf, 16, 2); // ET_EXEC
    writeU16(buf, 18, em_arm);
    writeU32(buf, 20, 1);
    writeU32(buf, 24, load_addr | 1);
    writeU32(buf, 28, ph_off);
    writeU32(buf, 32, sh_off);
    writeU16(buf, 40, 52);
    writeU16(buf, 42, 32);
    writeU16(buf, 44, 1);
    writeU16(buf, 46, 40);
    writeU16(buf, 48, 3);

    // PT_LOAD with VMA != LMA to verify p_paddr (LMA) is honored.
    writeU32(buf, ph_off, pt_load);
    writeU32(buf, ph_off + 4, data_off);
    writeU32(buf, ph_off + 8, 0x2200_0000);
    writeU32(buf, ph_off + 12, load_addr);
    writeU32(buf, ph_off + 16, @intCast(payload.len));
    writeU32(buf, ph_off + 20, @intCast(payload.len));
    @memcpy(buf[data_off .. data_off + payload.len], payload);

    if (symbol_name) |n| {
        @memcpy(buf[str_off + 1 .. str_off + 1 + n.len], n);
        writeU32(buf, sym_off + 16, 1); // st_name
        writeU32(buf, sym_off + 20, symbol_addr);
        writeU32(buf, sym_off + 24, 168);
    }

    // Section 1: SHT_STRTAB, Section 2: SHT_SYMTAB linked to section 1.
    const sh1 = sh_off + 40;
    writeU32(buf, sh1 + 4, sht_strtab);
    writeU32(buf, sh1 + 16, str_off);
    writeU32(buf, sh1 + 20, @intCast(str_bytes_len));

    const sh2 = sh_off + 80;
    writeU32(buf, sh2 + 4, sht_symtab);
    writeU32(buf, sh2 + 16, sym_off);
    writeU32(buf, sh2 + 20, sym_count * 16);
    writeU32(buf, sh2 + 24, 1);
    writeU32(buf, sh2 + 36, 16);

    return buf;
}

test "ELF32 parser extracts PT_LOAD via LMA p_paddr and _SEGGER_RTT symbol" {
    const alloc = std.testing.allocator;
    const payload = [_]u8{ 0x00, 0x40, 0x00, 0x22, 0x01, 0x01, 0x00, 0x02 };
    const elf_bytes = try buildTestElf(alloc, 0x0200_0000, &payload, "_SEGGER_RTT", 0x2200_1200);
    defer alloc.free(elf_bytes);

    var img = try parse(alloc, elf_bytes);
    defer img.deinit(alloc);

    try std.testing.expectEqual(seg_mod.Format.elf, img.format);
    try std.testing.expectEqual(@as(?u32, 0x0200_0001), img.entry_point);
    try std.testing.expectEqual(@as(usize, 1), img.segments.len);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), img.segments[0].addr);
    try std.testing.expectEqualSlices(u8, &payload, img.segments[0].data);

    const rtt = img.findSymbol("_SEGGER_RTT") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 0x2200_1200), rtt.addr);
    try std.testing.expectEqual(@as(u32, 168), rtt.size);
    try std.testing.expect(img.findSymbol("nonexistent") == null);
}

test "ELF32 parser rejects bad magic, 64-bit, big-endian, non-ARM, and truncated files" {
    const alloc = std.testing.allocator;
    try std.testing.expectError(error.TooShort, parse(alloc, "short"));

    const good = try buildTestElf(alloc, 0x0200_0000, &.{ 1, 2, 3, 4 }, null, 0);
    defer alloc.free(good);

    var bad = try alloc.dupe(u8, good);
    defer alloc.free(bad);

    bad[0] = 'X';
    try std.testing.expectError(error.BadMagic, parse(alloc, bad));
    bad[0] = 0x7F;

    bad[4] = 2; // ELFCLASS64
    try std.testing.expectError(error.UnsupportedClass, parse(alloc, bad));
    bad[4] = 1;

    bad[5] = 2; // ELFDATA2MSB
    try std.testing.expectError(error.UnsupportedEndian, parse(alloc, bad));
    bad[5] = 1;

    writeU16(bad, 18, 62); // EM_X86_64
    try std.testing.expectError(error.UnsupportedMachine, parse(alloc, bad));
    writeU16(bad, 18, em_arm);

    try std.testing.expectError(error.OutOfBounds, parse(alloc, bad[0 .. bad.len - 4]));
}
