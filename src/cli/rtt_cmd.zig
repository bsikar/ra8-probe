//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `ra8_probe rtt`: live non-halting `_SEGGER_RTT` ring-buffer scraping (ELF
//! symbol fast path + 4 KiB chunked SRAM scan) and `rtt_scrape.sh` parity
//! `--buf-symbol` dump mode with `--until`, `--expect-negative`, and timeouts.

const std = @import("std");
const args = @import("args.zig");
const cmds = @import("commands.zig");
const image = @import("../image/root.zig");
const json = @import("json.zig");
const mock = @import("mock.zig");
const rtt = @import("../rtt/root.zig");
const sess_mod = @import("session.zig");
const target = @import("../target.zig");

const ExitCode = args.ExitCode;

pub fn run(
    alloc: std.mem.Allocator,
    opts: args.RttOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    if (opts.flash_before and opts.elf == null) {
        err_out.writeAll("rtt: --flash requires --elf\n") catch {};
        return .usage;
    }

    const hint = if (opts.target) |t| target.byName(t) orelse {
        err_out.print("rtt: unknown target '{s}'\n", .{t}) catch {};
        return .usage;
    } else null;

    var loaded_img: ?image.Image = null;
    defer if (loaded_img) |*img| img.deinit(alloc);
    if (opts.elf) |elf_path| {
        const raw = sess.readHostFile(alloc, elf_path) catch |e| return cmds.failSession(err_out, "rtt", e);
        defer alloc.free(raw);
        loaded_img = image.load(alloc, raw, .elf, null) catch |e| {
            return cmds.failImageLoad(err_out, "rtt", e);
        };
    }

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return cmds.failSession(err_out, "rtt", e);
    };
    defer sess.disconnect();

    const info = switch (resolveTarget(sess, hint, err_out)) {
        .ok => |t| t,
        .exit => |code| return code,
    };
    if (opts.flash_before) {
        const img_ptr = &loaded_img.?;
        _ = image.segment.applySafetyFence(alloc, img_ptr, info.id, .{}) catch |e| {
            return cmds.failImageLoad(err_out, "rtt flash", e);
        };
        if (flashAndRun(alloc, sess, info, img_ptr.segments, err_out)) |code| return code;
    }

    if (opts.buf_symbol) |sym_name| {
        return runSymbolDump(alloc, opts, info, loaded_img.?, sym_name, sess, out, err_out);
    }
    return runLiveRtt(alloc, opts, info, loaded_img, sess, out, err_out);
}

const TargetOrExit = union(enum) {
    ok: target.TargetInfo,
    exit: ExitCode,
};

fn resolveTarget(
    sess: sess_mod.ProbeSession,
    hint: ?target.TargetInfo,
    err_out: *std.Io.Writer,
) TargetOrExit {
    if (hint) |h| {
        return switch (cmds.verifyTargetIdentity(sess, h, err_out)) {
            .ok => .{ .ok = h },
            .exit => |code| .{ .exit = code },
        };
    }
    const health = sess.readInfo(null) catch |e| return .{ .exit = cmds.failSession(err_out, "rtt info", e) };
    const found = health.identifyTarget() orelse {
        err_out.writeAll("rtt: unable to identify target; pass --target\n") catch {};
        return .{ .exit = .err };
    };
    return .{ .ok = found };
}

fn flashAndRun(
    alloc: std.mem.Allocator,
    sess: sess_mod.ProbeSession,
    info: target.TargetInfo,
    segments: []const image.Segment,
    err_out: *std.Io.Writer,
) ?ExitCode {
    cmds.clearLowPowerIfRa8(sess, info) catch |e| return cmds.failSession(err_out, "rtt lpscr", e);
    for (segments) |seg| {
        sess.programSegment(info.id, seg.addr, seg.data) catch |e| return cmds.failSession(err_out, "rtt flash", e);
    }
    const mismatch = cmds.verifySegments(alloc, sess, segments) catch |e| return cmds.failSession(err_out, "rtt verify", e);
    if (mismatch != null) return .verify_failed;
    sess.reset(false) catch |e| return cmds.failSession(err_out, "rtt reset", e);
    return null;
}

fn runLiveRtt(
    alloc: std.mem.Allocator,
    opts: args.RttOpts,
    info: target.TargetInfo,
    opt_img: ?image.Image,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const found = rtt.discover(sess.rttMem(), info, .{
        .image = opt_img,
        .explicit_addr = opts.cb_addr,
    }) catch |e| {
        err_out.print("rtt: _SEGGER_RTT discovery failed ({s})\n", .{@errorName(e)}) catch {};
        return if (e == error.Timeout) .timeout else .err;
    };

    var rtt_sess = rtt.RttSession.init(sess.rttMem(), info, found.cb);
    var collected: std.ArrayList(u8) = .empty;
    defer collected.deinit(alloc);

    const res = rtt_sess.pollUntil(alloc, opts.channel, &collected, .{
        .until_pattern = opts.until_pattern,
        .negative_pattern = opts.negative_pattern,
        .timeout_ms = opts.timeout_ms,
        .poll_interval_ms = opts.poll_ms,
    }, sess.rttClock()) catch |e| {
        err_out.print("rtt: poll failed ({s})\n", .{@errorName(e)}) catch {};
        return if (e == error.Timeout) .timeout else .err;
    };

    return emitRttResult(opts, "live_rtt", info.name, found.cb.addr, collected.items, res, out, err_out);
}

fn runSymbolDump(
    alloc: std.mem.Allocator,
    opts: args.RttOpts,
    info: target.TargetInfo,
    img: image.Image,
    sym_name: []const u8,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sym = img.findSymbol(sym_name) orelse {
        err_out.print("rtt: symbol '{s}' not found in ELF\n", .{sym_name}) catch {};
        return .err;
    };
    const raw_buf = alloc.alloc(u8, opts.buf_bytes) catch return .err;
    defer alloc.free(raw_buf);
    var clean: std.ArrayList(u8) = .empty;
    defer clean.deinit(alloc);

    const start = sess.nowMs();
    var status: rtt.PollStatus = if (opts.until_pattern != null) .timed_out else .drained;
    while (true) {
        _ = rtt.readSymbolBuffer(sess.rttMem(), info, img, sym_name, raw_buf) catch |e| {
            err_out.print("rtt: symbol read failed ({s})\n", .{@errorName(e)}) catch {};
            return .err;
        };
        clean.clearRetainingCapacity();
        for (raw_buf) |b| {
            if (b != 0) clean.append(alloc, b) catch return .err;
        }
        if (opts.negative_pattern) |neg| {
            if (rtt.matchesAnyPipePattern(clean.items, neg)) {
                status = .negative_matched;
                break;
            }
        }
        if (opts.until_pattern) |pat| {
            if (std.mem.indexOf(u8, clean.items, pat) != null) {
                status = .matched;
                break;
            }
        } else {
            status = .drained;
            break;
        }
        if (sess.nowMs() - start >= opts.timeout_ms) {
            status = .timed_out;
            break;
        }
        sess.sleepMs(if (opts.poll_ms == 0) 20 else opts.poll_ms);
    }

    const res = rtt.PollResult{ .status = status, .overwritten = false, .elapsed_ms = sess.nowMs() - start };
    return emitRttResult(opts, "symbol_dump", info.name, sym.addr, clean.items, res, out, err_out);
}

fn emitRttResult(
    opts: args.RttOpts,
    mode: []const u8,
    target_name: []const u8,
    addr: u32,
    text: []const u8,
    res: rtt.PollResult,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const status_str = switch (res.status) {
        .matched => "MATCHED",
        .drained => "OK",
        .negative_matched => "NEGATIVE_MATCH",
        .timed_out => "TIMEOUT",
    };
    if (opts.json) {
        json.writeLine(out, json.RttReceipt{
            .status = status_str,
            .mode = mode,
            .target = target_name,
            .addr = addr,
            .bytes_read = text.len,
            .overwritten = res.overwritten,
            .elapsed_ms = res.elapsed_ms,
            .text = text,
        }) catch return .err;
    } else if (text.len > 0) {
        out.writeAll(text) catch return .err;
        if (text[text.len - 1] != '\n') out.writeByte('\n') catch return .err;
    }

    return switch (res.status) {
        .matched, .drained => .ok,
        .timed_out => blk: {
            err_out.writeAll("rtt: timed out waiting for pattern\n") catch {};
            break :blk .timeout;
        },
        .negative_matched => blk: {
            err_out.writeAll("rtt: matched disallowed --expect-negative pattern\n") catch {};
            break :blk .err;
        },
    };
}

test "rtt subcommand supports live _SEGGER_RTT scrape, timeout, and --buf-symbol dump" {
    const alloc = std.testing.allocator;
    var m = mock.MockSession.initDefault(.ra8d2);
    var ram = m.sramRam();
    try ram.writeSlice(0x2200_0200, "rtt_log_demo: 3\n");
    try ram.installBlock(0x2200_0040, .{ .buf_ptr = 0x2200_0200, .size = 128, .wr_off = 16, .rd_off = 0 }, null);

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();

    // 1. Live RTT via explicit control block address + --until match.
    const live_cmd = try args.parse(&.{ "rtt", "--target", "ra8d2", "--addr", "0x22000040", "--until", "rtt_log_demo: 3", "--json" });
    try std.testing.expectEqual(ExitCode.ok, run(alloc, live_cmd.rtt, m.session(), &out.writer, &err.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"MATCHED\"") != null);

    // 2. Timeout when expected pattern is absent -> ExitCode.timeout (6).
    const to_cmd = try args.parse(&.{ "rtt", "--target", "ra8d2", "--addr", "0x22000040", "--until", "missing", "--timeout-ms", "40" });
    try std.testing.expectEqual(ExitCode.timeout, run(alloc, to_cmd.rtt, m.session(), &out.writer, &err.writer));

    // 3. Symbol-dump mode (`--buf-symbol s_rtt_up_buf`).
    const elf_bytes = try image.elf.buildTestElf(alloc, 0x0200_0000, &.{ 1, 2, 3, 4 }, "s_rtt_up_buf", 0x2200_0200);
    defer alloc.free(elf_bytes);
    m.addFile("rtt.elf", elf_bytes);
    const sym_cmd = try args.parse(&.{ "rtt", "--target", "ra8d2", "--elf", "rtt.elf", "--buf-symbol", "s_rtt_up_buf", "--buf-bytes", "32", "--expect", "rtt_log_demo: 3" });
    try std.testing.expectEqual(ExitCode.ok, run(alloc, sym_cmd.rtt, m.session(), &out.writer, &err.writer));

    // 4. `rtt --flash` without `--target` on RA4T1 fences against auto-identified RA4T1 (refusing 0x0100_A100).
    var m4 = mock.MockSession.initDefault(.ra4t1);
    const bad_ra4_elf = try image.elf.buildTestElf(alloc, 0x0100_A100, &.{ 0x00, 0x11, 0x22, 0x33 }, null, 0);
    defer alloc.free(bad_ra4_elf);
    m4.addFile("ra4_opt.elf", bad_ra4_elf);
    const flash_cmd = try args.parse(&.{ "rtt", "--elf", "ra4_opt.elf", "--flash" });
    try std.testing.expectEqual(ExitCode.safety_refused, run(alloc, flash_cmd.rtt, m4.session(), &out.writer, &err.writer));
}
