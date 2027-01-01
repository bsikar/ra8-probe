//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `ra8_probe memprobe`: `read32`, `write32` (safety-fenced), and full ELF
//! symbol counter polling with wrap-safe u32 delta, failure-counter checks,
//! lease hooks, and deterministic JSON receipt matching `ra8-emulator hil memprobe`.

const std = @import("std");
const args = @import("args.zig");
const cmds = @import("commands.zig");
const image = @import("../image/root.zig");
const json = @import("json.zig");
const mock = @import("mock.zig");
const safety = @import("../safety.zig");
const sess_mod = @import("session.zig");
const target = @import("../target.zig");

const ExitCode = args.ExitCode;

pub fn run(
    alloc: std.mem.Allocator,
    opts: args.MemprobeOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    return switch (opts.mode) {
        .read32 => |r| runRead32(alloc, opts, r.addr, r.words, sess, out, err_out),
        .write32 => |w| runWrite32(opts, w.addr, w.value, sess, out, err_out),
        .poll => |p| runPoll(alloc, opts, p, sess, out, err_out),
    };
}

fn runRead32(
    alloc: std.mem.Allocator,
    opts: args.MemprobeOpts,
    addr: u32,
    words: u32,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return cmds.failSession(err_out, "memprobe read32", e);
    };
    defer sess.disconnect();

    const vals = alloc.alloc(u32, words) catch return .err;
    defer alloc.free(vals);
    for (vals, 0..) |*slot, i| {
        slot.* = sess.readU32(addr + @as(u32, @intCast(i)) * 4) catch |e| {
            return cmds.failSession(err_out, "memprobe read32", e);
        };
    }

    if (opts.json) {
        json.writeLine(out, json.Mem32Receipt{ .status = "OK", .op = "read32", .addr = addr, .words = vals }) catch return .err;
    } else {
        for (vals, 0..) |v, i| {
            out.print("{X:0>8} = {X:0>8}\n", .{ addr + @as(u32, @intCast(i)) * 4, v }) catch return .err;
        }
    }
    return .ok;
}

fn runWrite32(
    opts: args.MemprobeOpts,
    addr: u32,
    value: u32,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    var raw: [4]u8 = undefined;
    std.mem.writeInt(u32, &raw, value, .little);

    // Enforce safety fence before touching SWD when target is specified.
    if (opts.target) |tname| {
        const info = target.byName(tname) orelse {
            err_out.print("memprobe write32: unknown target '{s}'\n", .{tname}) catch {};
            return .usage;
        };
        if (safety.checkWrite(info.id, addr, &raw, opts.policy)) |_| {} else |e| {
            err_out.print("memprobe write32: safety fence refused ({s})\n", .{@errorName(e)}) catch {};
            return .safety_refused;
        }
    }

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return cmds.failSession(err_out, "memprobe write32", e);
    };
    defer sess.disconnect();

    if (opts.target == null) {
        const health = sess.readInfo(null) catch |e| return cmds.failSession(err_out, "memprobe write32", e);
        const info = health.identifyTarget() orelse {
            err_out.writeAll("memprobe write32: cannot identify target for safety fence; pass --target\n") catch {};
            return .safety_refused;
        };
        if (safety.checkWrite(info.id, addr, &raw, opts.policy)) |_| {} else |e| {
            err_out.print("memprobe write32: safety fence refused ({s})\n", .{@errorName(e)}) catch {};
            return .safety_refused;
        }
    }

    sess.writeMem(addr, &raw) catch |e| return cmds.failSession(err_out, "memprobe write32", e);
    if (opts.json) {
        json.writeLine(out, json.Mem32Receipt{ .status = "OK", .op = "write32", .addr = addr, .words = &.{value} }) catch return .err;
    } else {
        out.print("{X:0>8} <- {X:0>8}\n", .{ addr, value }) catch return .err;
    }
    return .ok;
}

fn runPoll(
    alloc: std.mem.Allocator,
    opts: args.MemprobeOpts,
    poll: args.MemprobePoll,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const info = target.byName(opts.target orelse {
        err_out.writeAll("memprobe: --target/--board is required\n") catch {};
        return .usage;
    }) orelse {
        err_out.print("memprobe: unknown target '{s}'\n", .{opts.target.?}) catch {};
        return .usage;
    };

    const raw_elf = sess.readHostFile(alloc, poll.elf) catch |e| return cmds.failSession(err_out, "memprobe", e);
    defer alloc.free(raw_elf);
    var fenced = image.loadAndFence(alloc, raw_elf, .elf, null, info.id, opts.policy) catch |e| {
        return cmds.failImageLoad(err_out, "memprobe", e);
    };
    defer fenced.deinit(alloc);

    const primary = fenced.image.findSymbol(poll.symbol) orelse {
        err_out.print("memprobe: symbol '{s}' not found in ELF\n", .{poll.symbol}) catch {};
        return .err;
    };
    const fail_sym: ?image.Symbol = if (poll.failure_symbol) |name|
        fenced.image.findSymbol(name) orelse {
            err_out.print("memprobe: failure symbol '{s}' not found in ELF\n", .{name}) catch {};
            return .err;
        }
    else
        null;

    const probe = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return cmds.failSession(err_out, "memprobe", e);
    };
    defer sess.disconnect();

    var serial_buf: [64]u8 = undefined;
    const serial_str = sess_mod.formatSerial12(probe.serial(), &serial_buf);
    var lease_held = false;
    defer if (lease_held) {
        if (poll.lease_hook) |h| sess.runLeaseHook(h, .release, info.board_name, serial_str, poll.lease_token) catch {};
    };
    if (poll.lease_hook) |hook| {
        sess.runLeaseHook(hook, .acquire, info.board_name, serial_str, poll.lease_token) catch |e| {
            return cmds.failSession(err_out, "memprobe lease", e);
        };
        lease_held = true;
    }

    const health = switch (cmds.verifyTargetIdentity(sess, info, err_out)) {
        .ok => |h| h,
        .exit => |code| return code,
    };
    if (!poll.no_flash) {
        if (flashAndVerify(alloc, sess, info, fenced.image.segments, err_out)) |code| return code;
    }

    const sample = observeCounters(sess, primary.addr, fail_sym, poll.seconds) catch |e| {
        return cmds.failSession(err_out, "memprobe observe", e);
    };
    return finishPoll(out, err_out, info, probe, health, fenced, poll, primary.addr, sample);
}

fn finishPoll(
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
    info: target.TargetInfo,
    probe: @import("../transport.zig").ProbeInfo,
    health: sess_mod.TargetHealth,
    fenced: image.FencedImage,
    poll: args.MemprobePoll,
    addr: u32,
    sample: Sample,
) ExitCode {
    if (sample.delta < poll.min_advance) {
        err_out.print("memprobe: counter delta {d} < min_advance {d}\n", .{ sample.delta, poll.min_advance }) catch {};
        return .err;
    }
    if (sample.fail_delta) |fd| {
        if (fd > poll.max_failure_advance) {
            err_out.print("memprobe: failure counter delta {d} > max {d}\n", .{ fd, poll.max_failure_advance }) catch {};
            return .err;
        }
    }

    var sha_buf: [64]u8 = undefined;
    const serial_num = std.fmt.parseInt(u64, probe.serial(), 10) catch 0;
    json.writeLine(out, json.MemprobeReceipt{
        .status = "PASS",
        .board = info.board_name,
        .serial = serial_num,
        .cpuid = health.cpuid,
        .elf_sha256 = json.formatSha256(fenced.image.sha256, &sha_buf),
        .symbol = poll.symbol,
        .addr = addr,
        .before = sample.before,
        .after = sample.after,
        .delta = sample.delta,
        .min_advance = poll.min_advance,
        .flashed_segments = if (poll.no_flash) 0 else fenced.report.kept_segments,
        .skipped_option_segments = fenced.report.stripped_segments,
        .failure_symbol = poll.failure_symbol,
        .failure_before = sample.fail_before,
        .failure_after = sample.fail_after,
        .failure_delta = sample.fail_delta,
    }) catch return .err;
    return .ok;
}

fn flashAndVerify(
    alloc: std.mem.Allocator,
    sess: sess_mod.ProbeSession,
    info: target.TargetInfo,
    segments: []const image.Segment,
    err_out: *std.Io.Writer,
) ?ExitCode {
    cmds.clearLowPowerIfRa8(sess, info) catch |e| return cmds.failSession(err_out, "memprobe lpscr", e);
    for (segments) |seg| {
        sess.programSegment(info.id, seg.addr, seg.data) catch |e| {
            return cmds.failSession(err_out, "memprobe flash", e);
        };
    }
    const mismatch = cmds.verifySegments(alloc, sess, segments) catch |e| {
        return cmds.failSession(err_out, "memprobe verify", e);
    };
    if (mismatch) |m| {
        err_out.print("memprobe: verify mismatch at 0x{X:0>8} (expected 0x{X:0>2}, got 0x{X:0>2})\n", .{
            m.addr, m.expected, m.actual,
        }) catch {};
        return .verify_failed;
    }
    return null;
}

const Sample = struct {
    before: u32,
    after: u32,
    delta: u32,
    fail_before: ?u32 = null,
    fail_after: ?u32 = null,
    fail_delta: ?u32 = null,
};

fn observeCounters(
    sess: sess_mod.ProbeSession,
    addr: u32,
    fail_sym: ?image.Symbol,
    seconds: u32,
) sess_mod.SessionError!Sample {
    try sess.reset(false);
    sess.sleepMs(300);
    try sess.halt();
    const before = try sess.readU32(addr);
    const f_before = if (fail_sym) |fs| try sess.readU32(fs.addr) else null;

    try sess.resumeCore();
    sess.sleepMs(seconds * 1000);
    try sess.halt();
    const after = try sess.readU32(addr);
    const f_after = if (fail_sym) |fs| try sess.readU32(fs.addr) else null;
    try sess.resumeCore();

    return .{
        .before = before,
        .after = after,
        .delta = after -% before,
        .fail_before = f_before,
        .fail_after = f_after,
        .fail_delta = if (f_before != null and f_after != null) f_after.? -% f_before.? else null,
    };
}

test "memprobe poll handles u32 wraparound, lease hook, failure check, and JSON receipt" {
    const alloc = std.testing.allocator;
    var m = mock.MockSession.initDefault(.ra8d2);
    const elf_bytes = try image.elf.buildTestElf(alloc, 0x0200_0000, &.{ 0x10, 0x20, 0x30, 0x40 }, "g_tick", 0x2200_0010);
    defer alloc.free(elf_bytes);
    m.addFile("blink.elf", elf_bytes);
    // Start counter near u32 max to exercise wrap-safe delta.
    std.mem.writeInt(u32, m.sram_mem[0x10..0x14], 0xFFFF_FFFE, .little);
    m.counter_hook = .{ .addr = 0x2200_0010, .increment_per_sleep = 7 };

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();

    const parsed = try args.parse(&.{
        "memprobe",      "--board",   "ek-ra8d2", "--serial",     "001086567198",
        "--elf",         "blink.elf", "--symbol", "g_tick",       "--min-advance",
        "5",             "--seconds", "1",        "--lease-hook", "/bin/lease",
        "--lease-token", "tok1",
    });
    const code = run(alloc, parsed.memprobe, m.session(), &out.writer, &err.writer);
    try std.testing.expectEqual(ExitCode.ok, code);
    try std.testing.expectEqual(@as(u32, 1), m.lease_acquires);
    try std.testing.expectEqual(@as(u32, 1), m.lease_releases);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"PASS\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"delta\":7") != null);

    // Safety fence refuses write32 into GP-OTP before touching SWD.
    const bad_w = try args.parse(&.{ "memprobe", "write32", "0x02E076A0", "0x12345678", "--target", "ra8d2" });
    try std.testing.expectEqual(ExitCode.safety_refused, run(alloc, bad_w.memprobe, m.session(), &out.writer, &err.writer));

    // write32 without --target fails closed when connected target cannot be identified.
    m.health.cpuid = 0xDEAD_BEEF;
    m.health.pnr_len = 0;
    std.mem.writeInt(u32, m.sram_mem[0x20..0x24], 0x1111_2222, .little);
    const unk_w = try args.parse(&.{ "memprobe", "write32", "0x22000020", "0x33334444" });
    try std.testing.expectEqual(ExitCode.safety_refused, run(alloc, unk_w.memprobe, m.session(), &out.writer, &err.writer));
    try std.testing.expectEqual(@as(u32, 0x1111_2222), std.mem.readInt(u32, m.sram_mem[0x20..0x24], .little));
}
