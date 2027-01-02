//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Non-halting background SEGGER RTT ring-buffer session (`readUp`, `writeDown`,
//! wrap-around handling, overwrite detection, `--until-pattern`, and timeouts).

const std = @import("std");
const block = @import("block.zig");
const disc = @import("discover.zig");
const target = @import("../target.zig");

pub const MemAccess = disc.MemAccess;
pub const MemError = disc.MemError;
pub const Clock = disc.Clock;
pub const MockClock = disc.MockClock;
pub const MockRam = disc.MockRam;

pub const ReadResult = struct {
    bytes_read: usize = 0,
    overwritten: bool = false,
};

pub const PollOptions = struct {
    until_pattern: ?[]const u8 = null,
    negative_pattern: ?[]const u8 = null,
    timeout_ms: u32 = 10_000,
    poll_interval_ms: u32 = 20,
    max_bytes: usize = 256 * 1024,
    stream_out: ?*std.Io.Writer = null,
};

pub const PollStatus = enum {
    matched,
    negative_matched,
    timed_out,
    drained,
};

pub const PollResult = struct {
    status: PollStatus,
    overwritten: bool = false,
    elapsed_ms: u64 = 0,
};

/// Non-halting background RTT ring-buffer session over `MemAccess`.
pub const RttSession = struct {
    mem: MemAccess,
    info: target.TargetInfo,
    cb: block.ControlBlock,
    expected_rd: [block.limits.max_up]?u32 = @splat(null),

    pub fn init(mem: MemAccess, info: target.TargetInfo, cb: block.ControlBlock) RttSession {
        return .{ .mem = mem, .info = info, .cb = cb };
    }

    /// Read available bytes from up-channel `channel` without halting the CPU.
    pub fn readUp(
        self: *RttSession,
        channel: u32,
        out: []u8,
    ) (error{ InvalidChannel, InvalidRing } || MemError)!ReadResult {
        const desc_addr = self.cb.upDescAddr(channel) orelse return error.InvalidChannel;
        var raw_desc: [block.layout.desc_size]u8 = undefined;
        try self.mem.readMem(desc_addr, &raw_desc);
        const desc = block.RingDesc.parse(&raw_desc) catch return error.InvalidRing;
        if (block.checkRing(self.info, desc) != null) return error.InvalidRing;

        var overwritten = false;
        if (self.expected_rd[channel]) |prev_rd| {
            if (desc.rd_off != prev_rd) overwritten = true;
        }
        const avail = desc.pending();
        if (desc.size > 1 and avail == desc.size - 1) overwritten = true;
        if (avail == 0 or out.len == 0) {
            self.expected_rd[channel] = desc.rd_off;
            return .{ .bytes_read = 0, .overwritten = overwritten };
        }

        const want: u32 = @intCast(@min(avail, out.len));
        const first = desc.firstRun(want);
        try self.mem.readMem(desc.buf_ptr + desc.rd_off, out[0..first]);
        if (want > first) {
            try self.mem.readMem(desc.buf_ptr, out[first..want]);
        }

        const next_rd = (desc.rd_off + want) % desc.size;
        try self.mem.writeU32(desc_addr + block.layout.desc_read, next_rd);
        self.expected_rd[channel] = next_rd;
        return .{ .bytes_read = want, .overwritten = overwritten };
    }

    /// Write bytes into down-channel `channel` ring buffer without halting CPU.
    pub fn writeDown(
        self: *RttSession,
        channel: u32,
        data: []const u8,
    ) (error{ InvalidChannel, InvalidRing } || MemError)!usize {
        const desc_addr = self.cb.downDescAddr(channel) orelse return error.InvalidChannel;
        var raw_desc: [block.layout.desc_size]u8 = undefined;
        try self.mem.readMem(desc_addr, &raw_desc);
        const desc = block.RingDesc.parse(&raw_desc) catch return error.InvalidRing;
        if (block.checkRing(self.info, desc) != null) return error.InvalidRing;

        const free = desc.freeSpace();
        if (free == 0 or data.len == 0) return 0;

        const want: u32 = @intCast(@min(free, data.len));
        const first = desc.firstWriteRun(want);
        try self.mem.writeMem(desc.buf_ptr + desc.wr_off, data[0..first]);
        if (want > first) {
            try self.mem.writeMem(desc.buf_ptr, data[first..want]);
        }
        const next_wr = (desc.wr_off + want) % desc.size;
        try self.mem.writeU32(desc_addr + block.layout.desc_write, next_wr);
        return want;
    }

    /// Poll up-channel `channel` into `collected` until `until_pattern` matches,
    /// `negative_pattern` matches, or `timeout_ms` elapses.
    pub fn pollUntil(
        self: *RttSession,
        allocator: std.mem.Allocator,
        channel: u32,
        collected: *std.ArrayList(u8),
        opts: PollOptions,
        clock: Clock,
    ) !PollResult {
        const start = clock.nowMs();
        var overwritten = false;
        var chunk: [512]u8 = undefined;

        while (true) {
            const res = try self.readUp(channel, &chunk);
            if (res.overwritten) overwritten = true;
            if (res.bytes_read > 0) {
                if (opts.stream_out) |w| {
                    w.writeAll(chunk[0..res.bytes_read]) catch {};
                    w.flush() catch {};
                }
                if (collected.items.len < opts.max_bytes) {
                    const keep = @min(res.bytes_read, opts.max_bytes - collected.items.len);
                    try collected.appendSlice(allocator, chunk[0..keep]);
                }
            }

            if (opts.negative_pattern) |neg| {
                if (matchesAnyPipePattern(collected.items, neg)) {
                    return .{ .status = .negative_matched, .overwritten = overwritten, .elapsed_ms = clock.nowMs() - start };
                }
            }
            if (opts.until_pattern) |pat| {
                if (std.mem.indexOf(u8, collected.items, pat) != null) {
                    return .{ .status = .matched, .overwritten = overwritten, .elapsed_ms = clock.nowMs() - start };
                }
            }

            const elapsed = clock.nowMs() - start;
            if (elapsed >= opts.timeout_ms) {
                const status: PollStatus = if (opts.until_pattern != null) .timed_out else .drained;
                return .{ .status = status, .overwritten = overwritten, .elapsed_ms = elapsed };
            }
            clock.sleepMs(if (opts.poll_interval_ms == 0) 1 else opts.poll_interval_ms);
        }
    }
};

/// Match any `|`-separated fixed substring in `pattern` (e.g. `"HardFault|FAIL"`).
pub fn matchesAnyPipePattern(haystack: []const u8, pattern: []const u8) bool {
    if (pattern.len == 0) return false;
    var it = std.mem.splitScalar(u8, pattern, '|');
    while (it.next()) |needle| {
        if (needle.len > 0 and std.mem.indexOf(u8, haystack, needle) != null) return true;
    }
    return false;
}

test "RttSession readUp handles wrap-around, overwrite detection, and writeDown" {
    const alloc = std.testing.allocator;
    const ram_buf = try alloc.alloc(u8, 4096);
    defer alloc.free(ram_buf);
    @memset(ram_buf, 0);

    var ram = MockRam{ .base = 0x2200_0000, .bytes = ram_buf };
    const up_buf: u32 = 0x2200_0200;
    const down_buf: u32 = 0x2200_0300;
    try ram.writeSlice(up_buf + 12, "ABCD");
    try ram.writeSlice(up_buf, "1234");
    try ram.installBlock(
        0x2200_0040,
        .{ .buf_ptr = up_buf, .size = 16, .wr_off = 4, .rd_off = 12 },
        .{ .buf_ptr = down_buf, .size = 16, .wr_off = 13, .rd_off = 6 },
    );

    const found = try disc.discover(ram.mem(), target.ra8d2, .{ .explicit_addr = 0x2200_0040 });
    var sess = RttSession.init(ram.mem(), target.ra8d2, found.cb);

    var out: [32]u8 = undefined;
    const r1 = try sess.readUp(0, &out);
    try std.testing.expectEqualStrings("ABCD1234", out[0..r1.bytes_read]);
    try std.testing.expect(!r1.overwritten);

    try ram.mem().writeU32(found.cb.upDescAddr(0).? + block.layout.desc_read, 0);
    const r2 = try sess.readUp(0, &out);
    try std.testing.expect(r2.overwritten);

    const written = try sess.writeDown(0, "ping!\n");
    try std.testing.expectEqual(@as(usize, 6), written);
    try std.testing.expectEqualStrings("pin", ram_buf[0x300 + 13 .. 0x300 + 16]);
    try std.testing.expectEqualStrings("g!\n", ram_buf[0x300 .. 0x300 + 3]);
    try std.testing.expectEqual(@as(u32, 3), try ram.mem().readU32(found.cb.downDescAddr(0).? + block.layout.desc_write));
}

test "RttSession pollUntil matches until-pattern, negative-pattern, and timeout" {
    const alloc = std.testing.allocator;
    const ram_buf = try alloc.alloc(u8, 4096);
    defer alloc.free(ram_buf);
    @memset(ram_buf, 0);

    var ram = MockRam{ .base = 0x2200_0000, .bytes = ram_buf };
    try ram.writeSlice(0x2200_0200, "boot ok: rtt_log_demo: 3\n");
    try ram.installBlock(
        0x2200_0040,
        .{ .buf_ptr = 0x2200_0200, .size = 128, .wr_off = 25, .rd_off = 0 },
        null,
    );

    const found = try disc.discover(ram.mem(), target.ra8d2, .{ .explicit_addr = 0x2200_0040 });
    var sess = RttSession.init(ram.mem(), target.ra8d2, found.cb);
    var clk = MockClock{};
    var acc: std.ArrayList(u8) = .empty;
    defer acc.deinit(alloc);

    const ok = try sess.pollUntil(alloc, 0, &acc, .{
        .until_pattern = "rtt_log_demo: 3",
        .negative_pattern = "HardFault|FAIL",
        .timeout_ms = 200,
    }, clk.clock());
    try std.testing.expectEqual(PollStatus.matched, ok.status);

    acc.clearRetainingCapacity();
    const to = try sess.pollUntil(alloc, 0, &acc, .{
        .until_pattern = "never_printed",
        .timeout_ms = 60,
        .poll_interval_ms = 20,
    }, clk.clock());
    try std.testing.expectEqual(PollStatus.timed_out, to.status);
    try std.testing.expect(to.elapsed_ms >= 60);
}
