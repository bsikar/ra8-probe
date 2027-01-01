//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! SEGGER RTT transport traits (`MemAccess`, `Clock`, `MockRam`, `MockClock`)
//! and dual discovery: fast ELF symbol lookup (`_SEGGER_RTT` / `--buf-symbol`)
//! plus fallback 4 KiB chunked SRAM scan with boundary overlap.

const std = @import("std");
const block = @import("block.zig");
const image = @import("../image/root.zig");
const target = @import("../target.zig");

pub const MemError = error{
    IoError,
    Timeout,
    OutOfBounds,
    Disconnected,
    Unsupported,
};

/// Non-halting background memory access interface (implemented over MEM-AP or mocks).
pub const MemAccess = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        readMem: *const fn (*anyopaque, u32, []u8) MemError!void,
        writeMem: *const fn (*anyopaque, u32, []const u8) MemError!void,
    };

    pub fn readMem(self: MemAccess, addr: u32, buf: []u8) MemError!void {
        return self.vtable.readMem(self.ptr, addr, buf);
    }

    pub fn writeMem(self: MemAccess, addr: u32, data: []const u8) MemError!void {
        return self.vtable.writeMem(self.ptr, addr, data);
    }

    pub fn readU32(self: MemAccess, addr: u32) MemError!u32 {
        var raw: [4]u8 = undefined;
        try self.readMem(addr, &raw);
        return std.mem.readInt(u32, &raw, .little);
    }

    pub fn writeU32(self: MemAccess, addr: u32, value: u32) MemError!void {
        var raw: [4]u8 = undefined;
        std.mem.writeInt(u32, &raw, value, .little);
        return self.writeMem(addr, &raw);
    }
};

/// Injectable monotonic clock for deterministic timeout and polling tests.
pub const Clock = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        nowMs: *const fn (*anyopaque) u64,
        sleepMs: *const fn (*anyopaque, u32) void,
    };

    pub fn nowMs(self: Clock) u64 {
        return self.vtable.nowMs(self.ptr);
    }

    pub fn sleepMs(self: Clock, ms: u32) void {
        self.vtable.sleepMs(self.ptr, ms);
    }
};

/// Deterministic virtual clock advancing by `sleepMs` without host sleeps.
pub const MockClock = struct {
    now_ms: u64 = 0,

    pub fn clock(self: *MockClock) Clock {
        return .{ .ptr = self, .vtable = &.{ .nowMs = nowMsImpl, .sleepMs = sleepMsImpl } };
    }

    fn nowMsImpl(ptr: *anyopaque) u64 {
        return @as(*MockClock, @ptrCast(@alignCast(ptr))).now_ms;
    }

    fn sleepMsImpl(ptr: *anyopaque, ms: u32) void {
        @as(*MockClock, @ptrCast(@alignCast(ptr))).now_ms += ms;
    }
};

pub const DiscoverSource = enum { explicit, elf_symbol, sram_scan };

pub const DiscoverOptions = struct {
    image: ?image.Image = null,
    symbol_name: []const u8 = "_SEGGER_RTT",
    explicit_addr: ?u32 = null,
    scan_base: ?u32 = null,
    scan_len: ?u32 = null,
};

pub const DiscoverResult = struct {
    cb: block.ControlBlock,
    source: DiscoverSource,
};

pub const DiscoverError = error{
    NotFound,
    InvalidControlBlock,
    SymbolNotFound,
    RingOffRam,
} || MemError;

const scan_chunk_size: usize = 4096;
const scan_overlap: usize = block.magic.len - 1;

/// Discover a valid `_SEGGER_RTT` control block via explicit address, ELF
/// symbol fast path, or fallback 4 KiB chunked SRAM scan.
pub fn discover(
    mem: MemAccess,
    info: target.TargetInfo,
    opts: DiscoverOptions,
) DiscoverError!DiscoverResult {
    if (opts.explicit_addr) |addr| {
        const cb = try probeControlBlock(mem, info, addr);
        return .{ .cb = cb, .source = .explicit };
    }
    if (opts.image) |img| {
        if (img.findSymbol(opts.symbol_name)) |sym| {
            if (probeControlBlock(mem, info, sym.addr)) |cb| {
                return .{ .cb = cb, .source = .elf_symbol };
            } else |_| {}
        }
    }
    const base = opts.scan_base orelse info.sram_work_area.base;
    const total = opts.scan_len orelse info.sram_total_bytes;
    const found = try scanSram(mem, info, base, total);
    return .{ .cb = found, .source = .sram_scan };
}

fn probeControlBlock(
    mem: MemAccess,
    info: target.TargetInfo,
    addr: u32,
) DiscoverError!block.ControlBlock {
    var hdr_buf: [block.layout.header_size + block.layout.desc_size]u8 = undefined;
    try mem.readMem(addr, &hdr_buf);
    const cb = block.ControlBlock.parseHeader(addr, hdr_buf[0..block.layout.header_size]) catch
        return error.InvalidControlBlock;
    const up0 = block.RingDesc.parse(hdr_buf[block.layout.header_size..]) catch
        return error.InvalidControlBlock;
    if (block.check(info, cb, up0) != null) return error.InvalidControlBlock;
    return cb;
}

fn scanSram(
    mem: MemAccess,
    info: target.TargetInfo,
    base: u32,
    total_bytes: u32,
) DiscoverError!block.ControlBlock {
    var buf: [scan_overlap + scan_chunk_size]u8 = undefined;
    var carried: usize = 0;
    var offset: u32 = 0;

    while (offset < total_bytes) {
        const rem = total_bytes - offset;
        const step: usize = @min(scan_chunk_size, rem);
        const read_addr = base + offset;
        try mem.readMem(read_addr, buf[carried .. carried + step]);

        const window = buf[0 .. carried + step];
        const win_base = read_addr - @as(u32, @intCast(carried));
        if (findValidBlockInWindow(mem, info, win_base, window)) |cb| return cb;

        if (window.len >= scan_overlap) {
            std.mem.copyForwards(u8, buf[0..scan_overlap], window[window.len - scan_overlap ..]);
            carried = scan_overlap;
        } else {
            carried = window.len;
        }
        offset += @intCast(step);
    }
    return error.NotFound;
}

fn findValidBlockInWindow(
    mem: MemAccess,
    info: target.TargetInfo,
    win_base: u32,
    window: []const u8,
) ?block.ControlBlock {
    var pos: usize = 0;
    while (pos + block.magic.len <= window.len) : (pos += 1) {
        if (!block.idAt(window, pos)) continue;
        const cand_addr = win_base + @as(u32, @intCast(pos));
        if (probeControlBlock(mem, info, cand_addr)) |cb| return cb else |_| {}
    }
    return null;
}

/// Symbol-dump mode matching `rtt_scrape.sh`: resolve `--buf-symbol` in ELF,
/// verify target RAM bounds, and read raw bytes without requiring `_SEGGER_RTT`.
pub fn readSymbolBuffer(
    mem: MemAccess,
    info: target.TargetInfo,
    img: image.Image,
    symbol_name: []const u8,
    out: []u8,
) DiscoverError!usize {
    const sym = img.findSymbol(symbol_name) orelse return error.SymbolNotFound;
    if (out.len == 0) return 0;
    const len_u32: u32 = @intCast(out.len);
    if (!block.isValidRamSpan(info, sym.addr, len_u32)) return error.RingOffRam;
    try mem.readMem(sym.addr, out);
    return out.len;
}

/// Deterministic in-memory RAM window implementing `MemAccess` for unit tests.
pub const MockRam = struct {
    base: u32,
    bytes: []u8,

    pub fn mem(self: *MockRam) MemAccess {
        return .{ .ptr = self, .vtable = &.{ .readMem = readMemImpl, .writeMem = writeMemImpl } };
    }

    pub fn writeSlice(self: *MockRam, addr: u32, data: []const u8) MemError!void {
        if (addr < self.base) return error.OutOfBounds;
        const off: usize = @intCast(addr - self.base);
        if (off + data.len > self.bytes.len) return error.OutOfBounds;
        @memcpy(self.bytes[off .. off + data.len], data);
    }

    pub fn installBlock(
        self: *MockRam,
        cb_addr: u32,
        up0: block.RingDesc,
        down0: ?block.RingDesc,
    ) MemError!void {
        const cb = block.ControlBlock{
            .addr = cb_addr,
            .max_up_buffers = 1,
            .max_down_buffers = if (down0 != null) 1 else 0,
        };
        var hdr: [block.layout.header_size]u8 = undefined;
        cb.encodeHeader(&hdr);
        try self.writeSlice(cb_addr, &hdr);
        var u_raw: [block.layout.desc_size]u8 = undefined;
        up0.encode(&u_raw);
        try self.writeSlice(cb.upDescAddr(0).?, &u_raw);
        if (down0) |d| {
            var d_raw: [block.layout.desc_size]u8 = undefined;
            d.encode(&d_raw);
            try self.writeSlice(cb.downDescAddr(0).?, &d_raw);
        }
    }

    fn readMemImpl(ptr: *anyopaque, addr: u32, out: []u8) MemError!void {
        const self: *MockRam = @ptrCast(@alignCast(ptr));
        if (addr < self.base) return error.OutOfBounds;
        const off: usize = @intCast(addr - self.base);
        if (off + out.len > self.bytes.len) return error.OutOfBounds;
        @memcpy(out, self.bytes[off .. off + out.len]);
    }

    fn writeMemImpl(ptr: *anyopaque, addr: u32, data: []const u8) MemError!void {
        const self: *MockRam = @ptrCast(@alignCast(ptr));
        return self.writeSlice(addr, data);
    }
};

test "discover supports ELF symbol fast path and 4 KiB chunk-straddling SRAM scan" {
    const alloc = std.testing.allocator;
    const ram_buf = try alloc.alloc(u8, 12 * 1024);
    defer alloc.free(ram_buf);
    @memset(ram_buf, 0);

    var ram = MockRam{ .base = 0x2200_0000, .bytes = ram_buf };
    const cb_addr: u32 = 0x2200_0FF8;
    const up0 = block.RingDesc{ .buf_ptr = 0x2200_2000, .size = 64, .wr_off = 0, .rd_off = 0 };
    try ram.installBlock(cb_addr, up0, null);

    const elf_bytes = try image.elf.buildTestElf(alloc, 0x0200_0000, &.{ 1, 2, 3, 4 }, "_SEGGER_RTT", cb_addr);
    defer alloc.free(elf_bytes);
    var img = try image.load(alloc, elf_bytes, .elf, null);
    defer img.deinit(alloc);

    const fast = try discover(ram.mem(), target.ra8d2, .{ .image = img });
    try std.testing.expectEqual(DiscoverSource.elf_symbol, fast.source);
    try std.testing.expectEqual(cb_addr, fast.cb.addr);

    const scanned = try discover(ram.mem(), target.ra8d2, .{ .scan_base = 0x2200_0000, .scan_len = 12 * 1024 });
    try std.testing.expectEqual(DiscoverSource.sram_scan, scanned.source);
    try std.testing.expectEqual(cb_addr, scanned.cb.addr);

    try ram.writeSlice(0x2200_2000, "rtt_symbol_payload");
    const sym_elf = try image.elf.buildTestElf(alloc, 0x0200_0000, &.{ 1, 2, 3, 4 }, "s_rtt_up_buf", 0x2200_2000);
    defer alloc.free(sym_elf);
    var sym_img = try image.load(alloc, sym_elf, .elf, null);
    defer sym_img.deinit(alloc);

    var dump: [18]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 18), try readSymbolBuffer(ram.mem(), target.ra8d2, sym_img, "s_rtt_up_buf", &dump));
    try std.testing.expectEqualStrings("rtt_symbol_payload", &dump);
}
