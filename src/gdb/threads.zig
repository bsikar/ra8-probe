//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Multi-core GDB RSP thread model (`CPU0` CM85 = thread 1, `CPU1` CM33 =
//! thread 2 on RA8D2/RA8P1; single thread 1 on RA8E1/RA4T1): `qfThreadInfo`,
//! `qsThreadInfo`, `qC`, `Hg`, `Hc`, `T<id>`, `qThreadExtraInfo`, `vCont`.

const std = @import("std");
const packet = @import("packet.zig");
const target = @import("../target.zig");

pub const max_vcont_actions: usize = 8;

/// Execution action decoded from a `vCont` packet entry.
pub const VContKind = enum {
    cont,
    step,
    stop,
};

pub const VContAction = struct {
    kind: VContKind,
    sig: ?u8 = null,
    /// `null` means default / applies to remaining threads (`-1` or omitted).
    thread_id: ?u8 = null,
};

/// Active GDB thread selection state across single-core and dual-core MCUs.
pub const ThreadState = struct {
    device: target.DeviceId,
    core_count: u8,
    /// 1-based GDB thread ID for general operations (`Hg`).
    general_thread: u8 = 1,
    /// `-1` = all threads, `0` = any/current thread, `1..N` = specific thread (`Hc`).
    continue_thread: i16 = 0,
    /// 1-based GDB thread ID that triggered the most recent halt.
    stop_thread: u8 = 1,

    pub fn init(device: target.DeviceId) ThreadState {
        return .{
            .device = device,
            .core_count = target.forDevice(device).core_count,
        };
    }

    /// Convert current `general_thread` (1-based) to 0-based core index.
    pub fn activeCoreIndex(self: ThreadState) u8 {
        return self.general_thread - 1;
    }

    /// Resolve 0-based core index for `c`/`s` based on `Hc` (`continue_thread`).
    pub fn continueCoreIndex(self: ThreadState) u8 {
        if (self.continue_thread >= 1 and self.continue_thread <= self.core_count) {
            return @intCast(self.continue_thread - 1);
        }
        return self.activeCoreIndex();
    }

    pub fn isValidThread(self: ThreadState, tid: u8) bool {
        return tid >= 1 and tid <= self.core_count;
    }

    /// Format `qfThreadInfo` reply (`m1,2` for dual-core, `m1` for single-core).
    pub fn formatThreadInfoFirst(self: ThreadState, out: []u8) error{BufferTooSmall}![]u8 {
        if (self.core_count >= 2) {
            return copySlice(out, "m1,2");
        }
        return copySlice(out, "m1");
    }

    /// Format `qsThreadInfo` reply (`l`).
    pub fn formatThreadInfoNext(out: []u8) error{BufferTooSmall}![]u8 {
        return copySlice(out, "l");
    }

    /// Format `qC` current thread reply (`QC<hex-tid>`).
    pub fn formatCurrentThread(self: ThreadState, out: []u8) error{BufferTooSmall}![]u8 {
        return std.fmt.bufPrint(out, "QC{x}", .{self.general_thread}) catch error.BufferTooSmall;
    }

    /// Handle `Hg<tid>` (general ops thread selection).
    pub fn setGeneralThread(self: *ThreadState, tid_str: []const u8) bool {
        const parsed = parseSignedThreadId(tid_str) orelse return false;
        if (parsed == -1 or parsed == 0) {
            self.general_thread = 1;
            return true;
        }
        if (parsed >= 1 and parsed <= self.core_count) {
            self.general_thread = @intCast(parsed);
            return true;
        }
        return false;
    }

    /// Handle `Hc<tid>` (continue/step thread selection).
    pub fn setContinueThread(self: *ThreadState, tid_str: []const u8) bool {
        const parsed = parseSignedThreadId(tid_str) orelse return false;
        if (parsed == -1 or parsed == 0 or (parsed >= 1 and parsed <= self.core_count)) {
            self.continue_thread = parsed;
            return true;
        }
        return false;
    }

    /// Handle `T<tid>` thread-alive check.
    pub fn isAliveStr(self: ThreadState, tid_str: []const u8) bool {
        const tid = packet.parseHexU32(tid_str) catch return false;
        return tid >= 1 and tid <= self.core_count;
    }

    /// Human-readable description of a 1-based GDB thread ID.
    pub fn coreDescription(self: ThreadState, tid: u8) ?[]const u8 {
        if (!self.isValidThread(tid)) return null;
        return switch (self.device) {
            .ra8d2, .ra8p1 => if (tid == 1) "CPU0 (Cortex-M85)" else "CPU1 (Cortex-M33)",
            .ra8e1 => "CPU0 (Cortex-M85)",
            .ra4t1 => "CPU0 (Cortex-M33)",
        };
    }

    /// Format hex-encoded `qThreadExtraInfo,<tid>` response.
    pub fn formatExtraInfo(
        self: ThreadState,
        tid_str: []const u8,
        halted: bool,
        out: []u8,
    ) error{ InvalidThread, BufferTooSmall }![]u8 {
        const tid_u32 = packet.parseHexU32(tid_str) catch return error.InvalidThread;
        if (tid_u32 < 1 or tid_u32 > self.core_count) return error.InvalidThread;
        const desc = self.coreDescription(@intCast(tid_u32)) orelse return error.InvalidThread;
        var text_buf: [96]u8 = undefined;
        const state_str: []const u8 = if (halted) "halted" else "running";
        const text = std.fmt.bufPrint(&text_buf, "{s} [{s}]", .{ desc, state_str }) catch
            return error.BufferTooSmall;
        return packet.encodeHex(text, out) catch error.BufferTooSmall;
    }
};

/// Parse `vCont;action[:tid][;...]` into up to `max_vcont_actions` entries.
pub fn parseVCont(
    args: []const u8,
    out: *[max_vcont_actions]VContAction,
) error{InvalidVCont}![]const VContAction {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, args, ';');
    while (it.next()) |entry| {
        if (entry.len == 0) continue;
        if (count >= out.len) return error.InvalidVCont;

        const colon = std.mem.indexOfScalar(u8, entry, ':');
        const act_str = if (colon) |c| entry[0..c] else entry;
        const tid_opt: ?u8 = if (colon) |c| blk: {
            const parsed = parseSignedThreadId(entry[c + 1 ..]) orelse return error.InvalidVCont;
            if (parsed <= 0) break :blk null;
            if (parsed > 255) return error.InvalidVCont;
            break :blk @intCast(parsed);
        } else null;

        out[count] = try parseVContAction(act_str, tid_opt);
        count += 1;
    }
    if (count == 0) return error.InvalidVCont;
    return out[0..count];
}

fn parseVContAction(act: []const u8, tid: ?u8) error{InvalidVCont}!VContAction {
    if (act.len == 0) return error.InvalidVCont;
    return switch (act[0]) {
        'c' => if (act.len == 1) .{ .kind = .cont, .thread_id = tid } else error.InvalidVCont,
        's' => if (act.len == 1) .{ .kind = .step, .thread_id = tid } else error.InvalidVCont,
        't' => if (act.len == 1) .{ .kind = .stop, .thread_id = tid } else error.InvalidVCont,
        'C' => .{ .kind = .cont, .sig = parseSigByte(act[1..]) orelse return error.InvalidVCont, .thread_id = tid },
        'S' => .{ .kind = .step, .sig = parseSigByte(act[1..]) orelse return error.InvalidVCont, .thread_id = tid },
        else => error.InvalidVCont,
    };
}

fn parseSigByte(hex: []const u8) ?u8 {
    if (hex.len != 2) return null;
    const hi = packet.parseHexNibble(hex[0]) orelse return null;
    const lo = packet.parseHexNibble(hex[1]) orelse return null;
    return (@as(u8, hi) << 4) | lo;
}

fn parseSignedThreadId(text: []const u8) ?i16 {
    if (std.mem.eql(u8, text, "-1")) return -1;
    const val = packet.parseHexU32(text) catch return null;
    if (val > 255) return null;
    return @intCast(val);
}

fn copySlice(out: []u8, src: []const u8) error{BufferTooSmall}![]u8 {
    if (out.len < src.len) return error.BufferTooSmall;
    @memcpy(out[0..src.len], src);
    return out[0..src.len];
}

test "ThreadState distinguishes dual-core RA8D2/RA8P1 from single-core RA8E1/RA4T1" {
    var buf: [128]u8 = undefined;

    var d2 = ThreadState.init(.ra8d2);
    try std.testing.expectEqualStrings("m1,2", try d2.formatThreadInfoFirst(&buf));
    try std.testing.expectEqualStrings("l", try ThreadState.formatThreadInfoNext(&buf));
    try std.testing.expectEqualStrings("QC1", try d2.formatCurrentThread(&buf));
    try std.testing.expect(d2.isAliveStr("1"));
    try std.testing.expect(d2.isAliveStr("2"));
    try std.testing.expect(!d2.isAliveStr("3"));

    try std.testing.expect(d2.setGeneralThread("2"));
    try std.testing.expectEqual(@as(u8, 1), d2.activeCoreIndex());
    try std.testing.expectEqualStrings("QC2", try d2.formatCurrentThread(&buf));
    try std.testing.expect(!d2.setGeneralThread("3"));
    try std.testing.expect(d2.setContinueThread("-1"));
    try std.testing.expectEqual(@as(i16, -1), d2.continue_thread);

    const extra_hex = try d2.formatExtraInfo("2", true, &buf);
    var decoded: [64]u8 = undefined;
    const extra = try packet.decodeHex(extra_hex, &decoded);
    try std.testing.expectEqualStrings("CPU1 (Cortex-M33) [halted]", extra);

    var e1 = ThreadState.init(.ra8e1);
    try std.testing.expectEqualStrings("m1", try e1.formatThreadInfoFirst(&buf));
    try std.testing.expect(!e1.isAliveStr("2"));
    try std.testing.expect(!e1.setGeneralThread("2"));
}

test "parseVCont decodes per-thread step, continue, signal, and default actions" {
    var actions: [max_vcont_actions]VContAction = undefined;
    const parsed = try parseVCont("s:2;c:-1", &actions);
    try std.testing.expectEqual(@as(usize, 2), parsed.len);
    try std.testing.expectEqual(VContKind.step, parsed[0].kind);
    try std.testing.expectEqual(@as(?u8, 2), parsed[0].thread_id);
    try std.testing.expectEqual(VContKind.cont, parsed[1].kind);
    try std.testing.expectEqual(@as(?u8, null), parsed[1].thread_id);

    const sig_parsed = try parseVCont("C05:1;t:2", &actions);
    try std.testing.expectEqual(@as(?u8, 5), sig_parsed[0].sig);
    try std.testing.expectEqual(VContKind.stop, sig_parsed[1].kind);
    try std.testing.expectError(error.InvalidVCont, parseVCont("", &actions));
    try std.testing.expectError(error.InvalidVCont, parseVCont("x:1", &actions));
}
