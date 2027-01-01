//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Arm CoreSight MEM-AP driver supporting ADIv5 APv1 and ADIv6 APv2, 8/16/32-bit
//! lane-aligned transfers, AHB5 Secure/HPROT CSW attributes, and auto-incrementing
//! block transfers that split cleanly at 1 KiB TAR wrap boundaries.

const std = @import("std");
const dp_mod = @import("dp.zig");
const types = @import("types.zig");
const mock_bus = @import("mock_bus.zig");

pub const DebugPort = dp_mod.DebugPort;
pub const SwdError = types.SwdError;

/// ADIv5/ADIv6 TAR auto-increment guarantee boundary (1 KiB).
pub const tar_wrap_boundary: u32 = 1024;

/// MEM-AP CSW access attributes (AHB3 / AHB5 Secure & HPROT flags).
pub const CswConfig = struct {
    /// False sets `SProt` (`HNONSEC`, bit 30) for Non-Secure memory accesses.
    secure: bool = true,
    /// CSW bit 29 = 1 (debugger bus-initiator access).
    debugger_access: bool = true,
    /// `HPROT[3:0]` placed in bits [27:24] (default `0x3`: privileged data).
    hprot: u4 = 0x3,

    pub fn encode(self: CswConfig, size: types.AccessSize, auto_inc: bool) u32 {
        var val: u32 = @backingInt(size);
        if (auto_inc) val |= (1 << 4);
        val |= (@as(u32, self.hprot) << 24);
        if (self.debugger_access) val |= (1 << 29);
        if (!self.secure) val |= (1 << 30);
        return val;
    }
};

/// Translate an ADIv5 APv1 MEM-AP register offset (`0x00..0xFC`) for `ap`:
/// APv2 (ADIv6) places MEM-AP registers at `base + 0xD00 + offset`.
pub fn regOffset(ap: types.ApAddress, v1_offset: u8) u16 {
    return switch (ap) {
        .v1 => v1_offset,
        .v2 => 0x0D00 + @as(u16, v1_offset),
    };
}

/// MEM-AP memory accessor over a `DebugPort`.
pub const MemAp = struct {
    dp: *DebugPort,
    ap: types.ApAddress,
    csw_cfg: CswConfig = .{},
    cached_csw: ?u32 = null,

    pub fn init(dp: *DebugPort, ap: types.ApAddress) MemAp {
        return .{ .dp = dp, .ap = ap };
    }

    fn off(self: MemAp, v1_offset: u8) u16 {
        return regOffset(self.ap, v1_offset);
    }

    pub fn readIdr(self: *MemAp) SwdError!u32 {
        return self.dp.readApReg(self.ap, self.off(types.mem_ap.idr));
    }

    pub fn readBase(self: *MemAp) SwdError!u32 {
        return self.dp.readApReg(self.ap, self.off(types.mem_ap.base));
    }

    pub fn readCfg(self: *MemAp) SwdError!u32 {
        return self.dp.readApReg(self.ap, self.off(types.mem_ap.cfg));
    }

    /// True if `idr` identifies an Arm MEM-AP (Class 0x8, AHB/AHB3/AHB5/APB/AXI).
    pub fn isMemApIdr(idr: u32) bool {
        if (idr == 0 or idr == 0xFFFF_FFFF) return false;
        const ap_class: u4 = @truncate((idr >> 13) & 0xF);
        const ap_type: u4 = @truncate(idr & 0xF);
        return ap_class == 0x8 and ap_type != 0;
    }

    /// True if `idr` identifies a Cortex-M AHB3/AHB5 MEM-AP (Type 0x1 or 0x5),
    /// excluding debug APB-AP (Type 0x2) which faults on SCS `0xE000_ED00`.
    pub fn isAhbMemApIdr(idr: u32) bool {
        if (!isMemApIdr(idr)) return false;
        const ap_type: u4 = @truncate(idr & 0xF);
        return ap_type == 0x1 or ap_type == 0x5;
    }

    pub fn setCsw(self: *MemAp, size: types.AccessSize, auto_inc: bool) SwdError!void {
        const val = self.csw_cfg.encode(size, auto_inc);
        if (self.cached_csw) |cached| {
            if (cached == val) return;
        }
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.csw), val);
        self.cached_csw = val;
    }

    pub fn invalidateCache(self: *MemAp) void {
        self.cached_csw = null;
    }

    pub fn read32(self: *MemAp, addr: u32) SwdError!u32 {
        if ((addr & 3) != 0) return error.InvalidArgument;
        try self.setCsw(.word32, false);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), addr);
        return self.dp.readApReg(self.ap, self.off(types.mem_ap.drw));
    }

    pub fn write32(self: *MemAp, addr: u32, val: u32) SwdError!void {
        if ((addr & 3) != 0) return error.InvalidArgument;
        try self.setCsw(.word32, false);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), addr);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.drw), val);
    }

    pub fn read16(self: *MemAp, addr: u32) SwdError!u16 {
        if ((addr & 1) != 0) return error.InvalidArgument;
        try self.setCsw(.half16, false);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), addr);
        const raw = try self.dp.readApReg(self.ap, self.off(types.mem_ap.drw));
        const shift: u5 = @intCast((addr & 2) * 8);
        return @truncate(raw >> shift);
    }

    pub fn write16(self: *MemAp, addr: u32, val: u16) SwdError!void {
        if ((addr & 1) != 0) return error.InvalidArgument;
        try self.setCsw(.half16, false);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), addr);
        const shift: u5 = @intCast((addr & 2) * 8);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.drw), @as(u32, val) << shift);
    }

    pub fn read8(self: *MemAp, addr: u32) SwdError!u8 {
        try self.setCsw(.byte8, false);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), addr);
        const raw = try self.dp.readApReg(self.ap, self.off(types.mem_ap.drw));
        const shift: u5 = @intCast((addr & 3) * 8);
        return @truncate(raw >> shift);
    }

    pub fn write8(self: *MemAp, addr: u32, val: u8) SwdError!void {
        try self.setCsw(.byte8, false);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), addr);
        const shift: u5 = @intCast((addr & 3) * 8);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.drw), @as(u32, val) << shift);
    }

    /// Read a word from a 16-byte-aligned block via banked data register `BD0..3`.
    pub fn readBanked32(self: *MemAp, block_base: u32, idx: u2) SwdError!u32 {
        if ((block_base & 0xF) != 0) return error.InvalidArgument;
        try self.setCsw(.word32, false);
        try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), block_base);
        return self.dp.readApReg(self.ap, self.off(types.mem_ap.bd0 + @as(u8, idx) * 4));
    }

    /// Auto-incrementing 32-bit block read split strictly at 1 KiB TAR boundaries.
    pub fn readWords(self: *MemAp, start_addr: u32, out: []u32) SwdError!void {
        if ((start_addr & 3) != 0) return error.InvalidArgument;
        if (out.len == 0) return;
        try self.setCsw(.word32, true);

        var offset: usize = 0;
        while (offset < out.len) {
            const cur_addr = start_addr +% @as(u32, @intCast(offset * 4));
            const chunk_words = wordsUntilTarBoundary(cur_addr, out.len - offset);
            try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), cur_addr);
            try self.dp.readApBlock(self.ap, self.off(types.mem_ap.drw), out[offset .. offset + chunk_words]);
            offset += chunk_words;
        }
    }

    /// Auto-incrementing 32-bit block write split strictly at 1 KiB TAR boundaries.
    pub fn writeWords(self: *MemAp, start_addr: u32, words: []const u32) SwdError!void {
        if ((start_addr & 3) != 0) return error.InvalidArgument;
        if (words.len == 0) return;
        try self.setCsw(.word32, true);

        var offset: usize = 0;
        while (offset < words.len) {
            const cur_addr = start_addr +% @as(u32, @intCast(offset * 4));
            const chunk_words = wordsUntilTarBoundary(cur_addr, words.len - offset);
            try self.dp.writeApReg(self.ap, self.off(types.mem_ap.tar), cur_addr);
            try self.dp.writeApBlock(self.ap, self.off(types.mem_ap.drw), words[offset .. offset + chunk_words]);
            offset += chunk_words;
        }
    }

    /// Read arbitrary byte span handling unaligned head/tail and aligned word bursts.
    pub fn readBytes(self: *MemAp, start_addr: u32, out: []u8) SwdError!void {
        var addr = start_addr;
        var pos: usize = 0;
        while (pos < out.len and (addr & 3) != 0) : ({
            addr +%= 1;
            pos += 1;
        }) {
            out[pos] = try self.read8(addr);
        }
        var word_buf: [64]u32 = undefined;
        while (out.len - pos >= 4) {
            const count: usize = @min(word_buf.len, (out.len - pos) / 4);
            try self.readWords(addr, word_buf[0..count]);
            for (word_buf[0..count]) |w| {
                std.mem.writeInt(u32, out[pos..][0..4], w, .little);
                pos += 4;
                addr +%= 4;
            }
        }
        while (pos < out.len) : ({
            addr +%= 1;
            pos += 1;
        }) {
            out[pos] = try self.read8(addr);
        }
    }

    /// Write arbitrary byte span handling unaligned head/tail and aligned word bursts.
    pub fn writeBytes(self: *MemAp, start_addr: u32, data: []const u8) SwdError!void {
        var addr = start_addr;
        var pos: usize = 0;
        while (pos < data.len and (addr & 3) != 0) : ({
            addr +%= 1;
            pos += 1;
        }) {
            try self.write8(addr, data[pos]);
        }
        var word_buf: [64]u32 = undefined;
        while (data.len - pos >= 4) {
            const count: usize = @min(word_buf.len, (data.len - pos) / 4);
            for (0..count) |i| {
                word_buf[i] = std.mem.readInt(u32, data[pos + i * 4 ..][0..4], .little);
            }
            try self.writeWords(addr, word_buf[0..count]);
            pos += count * 4;
            addr +%= @intCast(count * 4);
        }
        while (pos < data.len) : ({
            addr +%= 1;
            pos += 1;
        }) {
            try self.write8(addr, data[pos]);
        }
    }
};

fn wordsUntilTarBoundary(addr: u32, remaining_words: usize) usize {
    const rem_bytes = tar_wrap_boundary - (addr & (tar_wrap_boundary - 1));
    const max_words: usize = @intCast(@max(rem_bytes / 4, 1));
    return @min(remaining_words, max_words);
}

test "MemAp splits block writes and reads cleanly across 1 KiB TAR wrap boundary" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var mem = MemAp.init(&dp, .{ .v1 = 0 });

    // Start 8 bytes before 1 KiB boundary (0x2200_03F8) and write 6 words (crosses 0x2200_0400).
    const src = [_]u32{ 0x1111_0001, 0x2222_0002, 0x3333_0003, 0x4444_0004, 0x5555_0005, 0x6666_0006 };
    try mem.writeWords(0x2200_03F8, &src);
    // Must reload TAR twice: once for 0x2200_03F8 (2 words), once for 0x2200_0400 (4 words).
    try std.testing.expectEqual(@as(u32, 2), bus.aps[0].tar_writes);
    try std.testing.expectEqual(@as(u32, 0x3333_0003), bus.getWord(0x2200_0400));

    var dst: [6]u32 = undefined;
    try mem.readWords(0x2200_03F8, &dst);
    try std.testing.expectEqualSlices(u32, &src, &dst);
    try std.testing.expectEqual(@as(u32, 4), bus.aps[0].tar_writes);
}

test "MemAp handles 8/16/32-bit byte-lane shifts, unaligned byte spans, and CSW security bits" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var mem = MemAp.init(&dp, .{ .v1 = 0 });

    try mem.write32(0x2200_0100, 0x1122_3344);
    try std.testing.expectEqual(@as(u8, 0x44), try mem.read8(0x2200_0100));
    try std.testing.expectEqual(@as(u8, 0x33), try mem.read8(0x2200_0101));
    try std.testing.expectEqual(@as(u16, 0x1122), try mem.read16(0x2200_0102));

    try mem.write16(0x2200_0102, 0xA503);
    try std.testing.expectEqual(@as(u32, 0xA503_3344), try mem.read32(0x2200_0100));

    try mem.write8(0x2200_0101, 0xEE);
    try std.testing.expectEqual(@as(u32, 0xA503_EE44), try mem.read32(0x2200_0100));

    // Unaligned byte write + readback across word boundaries.
    const msg = "RA8-PROBE!";
    try mem.writeBytes(0x2200_0201, msg);
    var rx: [msg.len]u8 = undefined;
    try mem.readBytes(0x2200_0201, &rx);
    try std.testing.expectEqualStrings(msg, &rx);

    // Secure vs Non-Secure CSW encoding.
    const sec_csw = (CswConfig{ .secure = true }).encode(.word32, true);
    const ns_csw = (CswConfig{ .secure = false }).encode(.word32, true);
    try std.testing.expectEqual(@as(u32, 0), sec_csw & (1 << 30));
    try std.testing.expectEqual(@as(u32, 1 << 30), ns_csw & (1 << 30));
    try std.testing.expect(MemAp.isMemApIdr(0x8477_0001));
    try std.testing.expect(!MemAp.isMemApIdr(0));

    // ADIv6 APv2 MEM-AP offsets translate by +0xD00 (CSW=0xD00, TAR=0xD04, DRW=0xD0C, IDR=0xDFC).
    try std.testing.expectEqual(@as(u16, 0x000C), regOffset(.{ .v1 = 0 }, types.mem_ap.drw));
    try std.testing.expectEqual(@as(u16, 0x0D00), regOffset(.{ .v2 = 0x1000 }, types.mem_ap.csw));
    try std.testing.expectEqual(@as(u16, 0x0D04), regOffset(.{ .v2 = 0x1000 }, types.mem_ap.tar));
    try std.testing.expectEqual(@as(u16, 0x0D0C), regOffset(.{ .v2 = 0x1000 }, types.mem_ap.drw));
    try std.testing.expectEqual(@as(u16, 0x0DFC), regOffset(.{ .v2 = 0x1000 }, types.mem_ap.idr));
    var v2_mem = MemAp.init(&dp, .{ .v2 = 0x0000_0001_0002_0000 });
    _ = try v2_mem.readIdr();
    try std.testing.expectEqual(@as(u32, 0x0000_0001), bus.select1_reg);
    try std.testing.expectEqual(@as(u32, 0x0002_0DF0), bus.select_reg);
}
