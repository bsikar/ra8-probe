//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Per-subcommand flag parsers invoked by `src/cli/args.zig`.

const std = @import("std");
const args = @import("args.zig");
const safety = @import("../safety.zig");

const ParseError = args.ParseError;

pub fn parseInfo(argv: []const []const u8) ParseError!args.InfoOpts {
    var out = args.InfoOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--min-vtref-mv")) {
            const v = try args.parseU32(try args.nextVal(argv, &i));
            out.min_vtref_mv = std.math.cast(u16, v) orelse return error.InvalidNumber;
        } else if (std.mem.eql(u8, a, "--core")) {
            out.core = try args.parseCoreIndex(try args.nextVal(argv, &i));
        } else return error.UnknownFlag;
    }
    return out;
}

pub fn parseFlash(argv: []const []const u8) ParseError!args.FlashOpts {
    var path: ?[]const u8 = null;
    var out = args.FlashOpts{ .path = "" };
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&out.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--verify")) {
            out.verify = true;
        } else if (std.mem.eql(u8, a, "--no-verify")) {
            out.verify = false;
        } else if (std.mem.eql(u8, a, "--reset")) {
            out.reset = true;
        } else if (std.mem.eql(u8, a, "--run")) {
            out.run = true;
            out.halt = false;
        } else if (std.mem.eql(u8, a, "--halt")) {
            out.halt = true;
            out.run = false;
        } else if (std.mem.eql(u8, a, "--reset-mode")) {
            out.reset_mode = try args.parseResetMode(try args.nextVal(argv, &i));
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--addr")) {
            out.addr = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--format")) {
            out.format = try args.parseFormat(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--image") or std.mem.eql(u8, a, "--elf")) {
            path = try args.nextVal(argv, &i);
        } else if (!std.mem.startsWith(u8, a, "-") and path == null) {
            path = a;
        } else return error.UnknownFlag;
    }
    out.path = path orelse return error.MissingRequired;
    return out;
}

pub fn parseVerify(argv: []const []const u8) ParseError!args.VerifyOpts {
    var path: ?[]const u8 = null;
    var out = args.VerifyOpts{ .path = "" };
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&out.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--addr")) {
            out.addr = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--format")) {
            out.format = try args.parseFormat(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--image") or std.mem.eql(u8, a, "--elf")) {
            path = try args.nextVal(argv, &i);
        } else if (!std.mem.startsWith(u8, a, "-") and path == null) {
            path = a;
        } else return error.UnknownFlag;
    }
    out.path = path orelse return error.MissingRequired;
    return out;
}

pub fn parseErase(argv: []const []const u8) ParseError!args.EraseOpts {
    var out = args.EraseOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&out.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--chip")) {
            out.chip = true;
        } else if (std.mem.eql(u8, a, "--data-flash")) {
            out.data_flash = true;
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--addr")) {
            out.addr = try args.parseU32(try args.nextVal(argv, &i));
            out.chip = false;
        } else if (std.mem.eql(u8, a, "--len") or std.mem.eql(u8, a, "--size")) {
            out.len = try args.parseU32(try args.nextVal(argv, &i));
            out.chip = false;
        } else return error.UnknownFlag;
    }
    if (!out.chip and (out.addr == null or out.len == null or out.len.? == 0)) return error.MissingRequired;
    return out;
}

const RawMemprobe = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    core: u8 = 0,
    policy: safety.Policy = .{},
    json: bool = true,
    sub: ?[]const u8 = null,
    pos: [3][]const u8 = undefined,
    pos_len: usize = 0,
    elf: ?[]const u8 = null,
    symbol: ?[]const u8 = null,
    min_advance: u32 = 5,
    seconds: u32 = 3,
    fail_sym: ?[]const u8 = null,
    max_fail: u32 = 0,
    no_flash: bool = false,
    lease_hook: ?[]const u8 = null,
    lease_token: ?[]const u8 = null,
};

pub fn parseMemprobe(argv: []const []const u8) ParseError!args.MemprobeOpts {
    var r = RawMemprobe{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&r.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            r.json = true;
        } else if (std.mem.eql(u8, a, "--text")) {
            r.json = false;
        } else if (std.mem.eql(u8, a, "--no-flash")) {
            r.no_flash = true;
        } else if (isTargetFlag(a)) {
            r.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            r.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            r.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--core")) {
            r.core = try args.parseCoreIndex(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--elf")) {
            r.elf = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--symbol")) {
            r.symbol = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--min-advance")) {
            r.min_advance = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--seconds")) {
            r.seconds = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--failure-symbol")) {
            r.fail_sym = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--max-failure-advance")) {
            r.max_fail = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--lease-hook")) {
            r.lease_hook = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--lease-token")) {
            r.lease_token = try args.nextVal(argv, &i);
        } else if (!std.mem.startsWith(u8, a, "-")) {
            if (r.sub == null and (std.mem.eql(u8, a, "read32") or std.mem.eql(u8, a, "write32"))) {
                r.sub = a;
            } else if (r.pos_len < r.pos.len) {
                r.pos[r.pos_len] = a;
                r.pos_len += 1;
            } else return error.UnknownFlag;
        } else return error.UnknownFlag;
    }
    return buildMemprobe(r);
}

fn buildMemprobe(r: RawMemprobe) ParseError!args.MemprobeOpts {
    const mode: args.MemprobeMode = if (r.sub) |action| blk: {
        if (std.mem.eql(u8, action, "read32")) {
            if (r.pos_len < 1 or r.pos_len > 2) return error.MissingRequired;
            const words: u32 = if (r.pos_len == 2) try args.parseU32(r.pos[1]) else 1;
            if (words == 0 or words > 1024) return error.InvalidNumber;
            break :blk .{ .read32 = .{ .addr = try args.parseU32(r.pos[0]), .words = words } };
        }
        if (r.pos_len != 2) return error.MissingRequired;
        break :blk .{ .write32 = .{ .addr = try args.parseU32(r.pos[0]), .value = try args.parseU32(r.pos[1]) } };
    } else blk: {
        if (r.seconds == 0 or r.seconds > 300) return error.InvalidNumber;
        break :blk .{ .poll = .{
            .elf = r.elf orelse return error.MissingRequired,
            .symbol = r.symbol orelse return error.MissingRequired,
            .min_advance = r.min_advance,
            .seconds = r.seconds,
            .failure_symbol = r.fail_sym,
            .max_failure_advance = r.max_fail,
            .no_flash = r.no_flash,
            .lease_hook = r.lease_hook,
            .lease_token = r.lease_token,
        } };
    };
    return .{ .target = r.target, .serial = r.serial, .speed_khz = r.speed_khz, .core = r.core, .policy = r.policy, .json = r.json, .mode = mode };
}

pub fn parseReset(argv: []const []const u8) ParseError!args.ResetOpts {
    var out = args.ResetOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (std.mem.eql(u8, a, "--halt")) {
            out.halt = true;
        } else if (std.mem.eql(u8, a, "--run")) {
            out.halt = false;
        } else if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--core")) {
            out.core = try args.parseCoreIndex(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--reset-mode")) {
            out.reset_mode = try args.parseResetMode(try args.nextVal(argv, &i));
        } else return error.UnknownFlag;
    }
    return out;
}

pub fn parseWake(argv: []const []const u8) ParseError!args.WakeOpts {
    var out = args.WakeOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&out.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--no-power-cycle")) {
            out.power_cycle = false;
        } else if (std.mem.eql(u8, a, "--power-cycle")) {
            out.power_cycle = true;
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--attempts")) {
            out.attempts = try args.parseU32(try args.nextVal(argv, &i));
            if (out.attempts == 0) return error.InvalidNumber;
        } else if (std.mem.eql(u8, a, "--delay-ms")) {
            out.delay_ms = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--elf") or std.mem.eql(u8, a, "--image")) {
            out.elf = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--reset-mode")) {
            out.reset_mode = try args.parseResetMode(try args.nextVal(argv, &i));
        } else return error.UnknownFlag;
    }
    return out;
}

pub fn parseRtt(argv: []const []const u8) ParseError!args.RttOpts {
    var out = args.RttOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--flash")) {
            out.flash_before = true;
        } else if (std.mem.eql(u8, a, "--short-ok")) {
            out.short_ok = true;
        } else if (std.mem.eql(u8, a, "--stream") or std.mem.eql(u8, a, "--follow")) {
            out.stream = true;
        } else if (std.mem.eql(u8, a, "--core")) {
            out.core = try args.parseCoreIndex(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--send")) {
            out.send_text = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--down-channel")) {
            out.down_channel = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--channels")) {
            const list = try args.nextVal(argv, &i);
            var it = std.mem.splitScalar(u8, list, ',');
            out.channel_count = 0;
            while (it.next()) |tok| {
                if (out.channel_count >= out.channels.len) return error.InvalidNumber;
                out.channels[out.channel_count] = try args.parseU32(tok);
                out.channel_count += 1;
            }
            if (out.channel_count == 0) return error.InvalidNumber;
            out.channel = out.channels[0];
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--elf")) {
            out.elf = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--channel")) {
            out.channel = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--addr")) {
            out.cb_addr = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--buf-symbol")) {
            out.buf_symbol = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--buf-bytes")) {
            out.buf_bytes = try args.parseU32(try args.nextVal(argv, &i));
            if (out.buf_bytes == 0 or out.buf_bytes > 65536) return error.InvalidNumber;
        } else if (std.mem.eql(u8, a, "--until") or std.mem.eql(u8, a, "--until-pattern") or std.mem.eql(u8, a, "--expect")) {
            out.until_pattern = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--expect-negative")) {
            out.negative_pattern = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--timeout-ms")) {
            out.timeout_ms = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--timeout")) {
            const secs = try args.parseU32(try args.nextVal(argv, &i));
            out.timeout_ms = std.math.mul(u32, secs, 1000) catch return error.InvalidNumber;
        } else if (std.mem.eql(u8, a, "--poll-ms")) {
            out.poll_ms = try args.parseU32(try args.nextVal(argv, &i));
        } else return error.UnknownFlag;
    }
    if (out.buf_symbol != null and out.elf == null) return error.MissingRequired;
    return out;
}

pub fn parseBoot(argv: []const []const u8) ParseError!args.BootOpts {
    if (argv.len == 0) return error.MissingRequired;
    const action: args.BootAction = if (std.mem.eql(u8, argv[0], "info"))
        .info
    else if (std.mem.eql(u8, argv[0], "dlm"))
        .dlm
    else if (std.mem.eql(u8, argv[0], "flash"))
        .flash
    else if (std.mem.eql(u8, argv[0], "erase"))
        .erase
    else
        return error.InvalidAction;

    var out = args.BootOpts{ .action = action };
    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&out.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--initialize")) {
            out.initialize = true;
        } else if (std.mem.eql(u8, a, "--transition")) {
            out.transition = try args.nextVal(argv, &i);
        } else if (isTargetFlag(a)) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--port")) {
            out.port = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--baud")) {
            out.baud = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--addr")) {
            out.addr = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--len")) {
            out.len = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--image") or std.mem.eql(u8, a, "--elf")) {
            out.path = try args.nextVal(argv, &i);
        } else if (!std.mem.startsWith(u8, a, "-") and out.path == null) {
            out.path = a;
        } else return error.UnknownFlag;
    }
    if (out.action == .flash and out.path == null) return error.MissingRequired;
    return out;
}

fn isTargetFlag(a: []const u8) bool {
    return std.mem.eql(u8, a, "--target") or std.mem.eql(u8, a, "--board");
}

test "parse_cmds parses flash, memprobe, rtt, wake, and boot options" {
    const f = try parseFlash(&.{ "app.elf", "--target", "ra8d2", "--speed", "1000", "--reset", "--run" });
    try std.testing.expectEqualStrings("app.elf", f.path);
    try std.testing.expect(f.verify and f.policy.strip_benign_option_memory);

    const mp = try parseMemprobe(&.{ "read32", "0x22000010", "4" });
    try std.testing.expectEqual(@as(u32, 0x2200_0010), mp.mode.read32.addr);

    const rt = try parseRtt(&.{ "--elf", "app.elf", "--buf-symbol", "s_rtt_up_buf", "--until", "PASS", "--timeout-ms", "500" });
    try std.testing.expectEqualStrings("s_rtt_up_buf", rt.buf_symbol.?);

    const bt = try parseBoot(&.{ "dlm", "--transition", "LCK_DBG", "--allow-option-memory", "--confirm-permanent-otp" });
    try std.testing.expectEqual(args.BootAction.dlm, bt.action);
    try std.testing.expect(bt.policy.confirm_permanent_otp);
}
