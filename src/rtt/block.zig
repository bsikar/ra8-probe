//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! SEGGER RTT control-block (`_SEGGER_RTT`) descriptor parser and strict target
//! RAM bounds validator, aligned with `ra8_target_model` memory windows.

const std = @import("std");
const tm = @import("ra8_target_model");
const target = @import("../target.zig");

/// Ten-byte ASCII prefix (`"SEGGER RTT"`), spelled as bytes so the host binary
/// constant pool never mirrors a contiguous target control block signature.
pub const id_prefix = [_]u8{ 'S', 'E', 'G', 'G', 'E', 'R', ' ', 'R', 'T', 'T' };

/// Exact 16-byte `_SEGGER_RTT.acID` signature (`"SEGGER RTT\0\0\0\0\0\0"`).
pub const magic = [_]u8{
    'S', 'E', 'G', 'G', 'E', 'R', ' ', 'R',
    'T', 'T', 0,   0,   0,   0,   0,   0,
};

/// 32-bit target byte offsets matching SEGGER's `SEGGER_RTT_CB` and
/// `SEGGER_RTT_BUFFER_UP` / `SEGGER_RTT_BUFFER_DOWN` layout.
pub const layout = struct {
    pub const header_size: u32 = 24;
    pub const max_up: u32 = 16;
    pub const max_down: u32 = 20;
    pub const up0: u32 = 24;
    pub const desc_size: u32 = 24;
    pub const desc_name: u32 = 0;
    pub const desc_buf: u32 = 4;
    pub const desc_buf_size: u32 = 8;
    pub const desc_write: u32 = 12;
    pub const desc_read: u32 = 16;
    pub const desc_flags: u32 = 20;
};

/// Sanity limits rejecting uninitialized or corrupt candidate blocks in RAM.
pub const limits = struct {
    pub const max_up: u32 = 16;
    pub const max_down: u32 = 16;
    pub const max_ring_bytes: u32 = 1024 * 1024;
};

/// SEGGER RTT channel blocking mode encoded in `flags[1:0]`.
pub const Mode = enum(u2) {
    no_block_skip = 0,
    no_block_trim = 1,
    block_if_fifo_full = 2,
    reserved = 3,
};

/// Single RTT up or down ring-buffer descriptor (24 bytes in target RAM).
pub const RingDesc = struct {
    name_ptr: u32 = 0,
    buf_ptr: u32,
    size: u32,
    wr_off: u32,
    rd_off: u32,
    flags: u32 = 0,

    pub fn parse(bytes: []const u8) error{Truncated}!RingDesc {
        if (bytes.len < layout.desc_size) return error.Truncated;
        return .{
            .name_ptr = readU32(bytes, layout.desc_name),
            .buf_ptr = readU32(bytes, layout.desc_buf),
            .size = readU32(bytes, layout.desc_buf_size),
            .wr_off = readU32(bytes, layout.desc_write),
            .rd_off = readU32(bytes, layout.desc_read),
            .flags = readU32(bytes, layout.desc_flags),
        };
    }

    pub fn encode(self: RingDesc, out: *[layout.desc_size]u8) void {
        writeU32(out, layout.desc_name, self.name_ptr);
        writeU32(out, layout.desc_buf, self.buf_ptr);
        writeU32(out, layout.desc_buf_size, self.size);
        writeU32(out, layout.desc_write, self.wr_off);
        writeU32(out, layout.desc_read, self.rd_off);
        writeU32(out, layout.desc_flags, self.flags);
    }

    pub fn mode(self: RingDesc) Mode {
        return @fromBackingInt(@intCast(@as(u2, @truncate(self.flags & 0x3))));
    }

    /// Bytes written by the producer and not yet consumed by the reader.
    pub fn pending(self: RingDesc) u32 {
        if (self.size == 0 or self.rd_off >= self.size or self.wr_off >= self.size) return 0;
        if (self.wr_off >= self.rd_off) return self.wr_off - self.rd_off;
        return (self.size - self.rd_off) + self.wr_off;
    }

    /// Contiguous readable span before ring wrap-around for a read of `want`.
    pub fn firstRun(self: RingDesc, want: u32) u32 {
        if (self.rd_off >= self.size) return 0;
        const to_end = self.size - self.rd_off;
        return @min(to_end, want);
    }

    /// Writable capacity remaining in a down ring (reserving 1 sentinel byte).
    pub fn freeSpace(self: RingDesc) u32 {
        if (self.size <= 1 or self.rd_off >= self.size or self.wr_off >= self.size) return 0;
        const used = self.pending();
        if (used >= self.size - 1) return 0;
        return (self.size - 1) - used;
    }

    /// Contiguous writable span before ring wrap-around for a write of `want`.
    pub fn firstWriteRun(self: RingDesc, want: u32) u32 {
        if (self.wr_off >= self.size) return 0;
        const to_end = self.size - self.wr_off;
        return @min(to_end, want);
    }
};

/// Parsed `_SEGGER_RTT` control-block header with its target RAM address.
pub const ControlBlock = struct {
    addr: u32,
    max_up_buffers: u32,
    max_down_buffers: u32,

    pub fn parseHeader(addr: u32, bytes: []const u8) error{ Truncated, BadMagic }!ControlBlock {
        if (bytes.len < layout.header_size) return error.Truncated;
        if (!idAt(bytes, 0)) return error.BadMagic;
        return .{
            .addr = addr,
            .max_up_buffers = readU32(bytes, layout.max_up),
            .max_down_buffers = readU32(bytes, layout.max_down),
        };
    }

    pub fn encodeHeader(self: ControlBlock, out: *[layout.header_size]u8) void {
        @memcpy(out[0..magic.len], &magic);
        writeU32(out, layout.max_up, self.max_up_buffers);
        writeU32(out, layout.max_down, self.max_down_buffers);
    }

    pub fn upDescAddr(self: ControlBlock, index: u32) ?u32 {
        if (index >= self.max_up_buffers) return null;
        const off = @as(u64, layout.up0) + @as(u64, index) * layout.desc_size;
        const full = @as(u64, self.addr) + off;
        if (full + layout.desc_size > tm.board.address_space_end) return null;
        return @intCast(full);
    }

    pub fn downDescAddr(self: ControlBlock, index: u32) ?u32 {
        if (index >= self.max_down_buffers) return null;
        const off = @as(u64, layout.up0) +
            (@as(u64, self.max_up_buffers) + index) * layout.desc_size;
        const full = @as(u64, self.addr) + off;
        if (full + layout.desc_size > tm.board.address_space_end) return null;
        return @intCast(full);
    }
};

/// Reasons a candidate `_SEGGER_RTT` control block or ring is rejected.
pub const Reject = enum {
    bad_magic,
    no_up_buffer,
    too_many_up_buffers,
    too_many_down_buffers,
    empty_ring,
    huge_ring,
    offset_past_ring,
    ring_off_ram,
};

/// True when `bytes[at..]` begins with the full 16-byte `_SEGGER_RTT` magic.
pub fn idAt(bytes: []const u8, at: usize) bool {
    if (at > bytes.len or bytes.len - at < magic.len) return false;
    return std.mem.eql(u8, bytes[at..][0..magic.len], &magic);
}

/// True when `bytes[at..]` begins with the 10-byte `"SEGGER RTT"` prefix.
pub fn prefixAt(bytes: []const u8, at: usize) bool {
    if (at > bytes.len or bytes.len - at < id_prefix.len) return false;
    return std.mem.eql(u8, bytes[at..][0..id_prefix.len], &id_prefix);
}

/// Validate control-block header channel counts.
pub fn checkHeader(cb: ControlBlock) ?Reject {
    if (cb.max_up_buffers == 0) return .no_up_buffer;
    if (cb.max_up_buffers > limits.max_up) return .too_many_up_buffers;
    if (cb.max_down_buffers > limits.max_down) return .too_many_down_buffers;
    return null;
}

/// Validate a single up or down ring descriptor against `info`'s RAM map.
pub fn checkRing(info: target.TargetInfo, desc: RingDesc) ?Reject {
    if (desc.buf_ptr == 0 or desc.size == 0) return .empty_ring;
    if (desc.size > limits.max_ring_bytes) return .huge_ring;
    if (desc.wr_off >= desc.size or desc.rd_off >= desc.size) return .offset_past_ring;
    if (!isValidRamSpan(info, desc.buf_ptr, desc.size)) return .ring_off_ram;
    return null;
}

/// Combined control-block + up-channel 0 validator.
pub fn check(info: target.TargetInfo, cb: ControlBlock, up0: RingDesc) ?Reject {
    if (checkHeader(cb)) |rej| return rej;
    return checkRing(info, up0);
}

/// True if `[addr, addr + len)` lies strictly within a valid writable RAM window
/// (SRAM, DTCM, Standby SRAM, or external SDRAM) for `info`, accepting valid
/// IDAU bit[28] Non-Secure aliases without crossing alias or window boundaries.
pub fn isValidRamSpan(info: target.TargetInfo, addr: u32, len: u32) bool {
    if (len == 0) return false;
    const end_addr = @as(u64, addr) + len;
    if (end_addr > tm.board.address_space_end) return false;
    const last: u32 = @intCast(end_addr - 1);

    if (info.hasIdauNsAlias() and addr < tm.bus.idau_low_space_limit) {
        if ((addr >> 28) != (last >> 28)) return false;
    }

    const phys = info.canonicalSecureAddr(addr);
    const span = target.Region{ .base = phys, .size = len };
    const sram_full = target.Region{ .base = info.sram_work_area.base, .size = info.sram_total_bytes };
    if (withinRegion(span, sram_full)) return true;

    return switch (info.id) {
        .ra8d2 => withinRegion(span, tm.board.ek_ra8d2.dtcm) or
            withinSdram(addr, len, tm.board.ek_ra8d2.sdram),
        .ra8p1 => withinRegion(span, tm.board.ra8p1.dtcm) or
            withinSdram(addr, len, tm.board.ra8p1.sdram),
        .ra8e1 => withinOptional(span, tm.board.fpb_ra8e1.dtcm) or
            withinOptional(span, tm.board.fpb_ra8e1.standby_sram),
        .ra4t1 => false,
    };
}

fn withinSdram(addr: u32, len: u32, sdram: target.Region) bool {
    const span = target.Region{ .base = addr, .size = len };
    if (withinRegion(span, sdram)) return true;
    const ns_base = sdram.base + tm.bus.idau_ns_alias_offset;
    return withinRegion(span, .{ .base = ns_base, .size = sdram.size });
}

fn withinOptional(inner: target.Region, outer: ?target.Region) bool {
    const region = outer orelse return false;
    return withinRegion(inner, region);
}

fn withinRegion(inner: target.Region, outer: target.Region) bool {
    return @as(u64, inner.base) >= outer.base and inner.end() <= outer.end();
}

fn readU32(bytes: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, bytes[off..][0..4], .little);
}

fn writeU32(bytes: []u8, off: usize, val: u32) void {
    std.mem.writeInt(u32, bytes[off..][0..4], val, .little);
}

test "RingDesc computes pending, firstRun, freeSpace, and wrap-around safely" {
    const linear = RingDesc{ .buf_ptr = 0x2200_1000, .size = 64, .wr_off = 30, .rd_off = 10 };
    try std.testing.expectEqual(@as(u32, 20), linear.pending());
    try std.testing.expectEqual(@as(u32, 20), linear.firstRun(20));
    try std.testing.expectEqual(@as(u32, 43), linear.freeSpace());
    try std.testing.expectEqual(@as(u32, 34), linear.firstWriteRun(43));

    const wrapped = RingDesc{ .buf_ptr = 0x2200_1000, .size = 64, .wr_off = 4, .rd_off = 54 };
    try std.testing.expectEqual(@as(u32, 14), wrapped.pending());
    try std.testing.expectEqual(@as(u32, 10), wrapped.firstRun(14));
    try std.testing.expectEqual(@as(u32, 49), wrapped.freeSpace());

    // Out-of-range offsets must not underflow or panic.
    const corrupt = RingDesc{ .buf_ptr = 0x2200_1000, .size = 64, .wr_off = 80, .rd_off = 4 };
    try std.testing.expectEqual(@as(u32, 0), corrupt.pending());
    try std.testing.expectEqual(@as(u32, 0), corrupt.freeSpace());
}

test "ControlBlock roundtrips header and computes up/down descriptor addresses" {
    const cb = ControlBlock{ .addr = 0x2200_0100, .max_up_buffers = 3, .max_down_buffers = 2 };
    var raw: [layout.header_size]u8 = undefined;
    cb.encodeHeader(&raw);
    const parsed = try ControlBlock.parseHeader(0x2200_0100, &raw);
    try std.testing.expectEqual(cb, parsed);
    try std.testing.expectEqual(@as(?u32, 0x2200_0118), parsed.upDescAddr(0));
    try std.testing.expectEqual(@as(?u32, 0x2200_0148), parsed.upDescAddr(2));
    try std.testing.expectEqual(@as(?u32, null), parsed.upDescAddr(3));
    try std.testing.expectEqual(@as(?u32, 0x2200_0160), parsed.downDescAddr(0));
    try std.testing.expectEqual(@as(?u32, 0x2200_0178), parsed.downDescAddr(1));
    try std.testing.expectEqual(@as(?u32, null), parsed.downDescAddr(2));

    raw[15] = 0x41;
    try std.testing.expectError(error.BadMagic, ControlBlock.parseHeader(0x2200_0100, &raw));
}

test "check enforces channel limits, ring offsets, and per-device RAM boundaries" {
    const cb = ControlBlock{ .addr = 0x2200_0100, .max_up_buffers = 2, .max_down_buffers = 1 };
    const good_d2 = RingDesc{ .buf_ptr = 0x2200_1000, .size = 1024, .wr_off = 12, .rd_off = 0 };
    try std.testing.expectEqual(@as(?Reject, null), check(target.ra8d2, cb, good_d2));

    // DTCM and NS SDRAM aliases are valid on RA8D2; peripheral MMIO and SRAM end straddles are rejected.
    const dtcm = RingDesc{ .buf_ptr = 0x2000_0100, .size = 128, .wr_off = 0, .rd_off = 0 };
    try std.testing.expectEqual(@as(?Reject, null), check(target.ra8d2, cb, dtcm));
    const ns_sdram = RingDesc{ .buf_ptr = 0x7800_0000, .size = 2048, .wr_off = 0, .rd_off = 0 };
    try std.testing.expectEqual(@as(?Reject, null), check(target.ra8d2, cb, ns_sdram));
    const mmio = RingDesc{ .buf_ptr = 0x4000_0000, .size = 64, .wr_off = 0, .rd_off = 0 };
    try std.testing.expectEqual(Reject.ring_off_ram, check(target.ra8d2, cb, mmio).?);

    // RA8E1 has NO SRAM0 at 0x2200_0000; only SRAM1 at 0x2206_0000 is valid.
    try std.testing.expectEqual(Reject.ring_off_ram, check(target.ra8e1, cb, good_d2).?);
    const good_e1 = RingDesc{ .buf_ptr = 0x2206_1000, .size = 512, .wr_off = 4, .rd_off = 0 };
    try std.testing.expectEqual(@as(?Reject, null), check(target.ra8e1, cb, good_e1));

    // Reject bad counts, empty/huge rings, and out-of-bounds offsets.
    try std.testing.expectEqual(
        Reject.no_up_buffer,
        check(target.ra8d2, .{ .addr = 0x2200_0100, .max_up_buffers = 0, .max_down_buffers = 0 }, good_d2).?,
    );
    try std.testing.expectEqual(
        Reject.too_many_up_buffers,
        check(target.ra8d2, .{ .addr = 0x2200_0100, .max_up_buffers = 32, .max_down_buffers = 0 }, good_d2).?,
    );
    try std.testing.expectEqual(
        Reject.huge_ring,
        check(target.ra8d2, cb, .{ .buf_ptr = 0x2200_1000, .size = 2 * 1024 * 1024, .wr_off = 0, .rd_off = 0 }).?,
    );
    try std.testing.expectEqual(
        Reject.offset_past_ring,
        check(target.ra8d2, cb, .{ .buf_ptr = 0x2200_1000, .size = 64, .wr_off = 64, .rd_off = 0 }).?,
    );
}
