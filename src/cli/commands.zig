//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Core CLI command dispatcher (`list`, `info`, `reset`, `wake`, `targets`,
//! `config-area`, `--version`, `--help`) and shared target-identity,
//! verification, and `--json` `ErrorReceipt` helpers.

const std = @import("std");
const args = @import("args.zig");
const config_area_cmd = @import("config_area_cmd.zig");
const fault_cmd = @import("fault_cmd.zig");
const gdb_cmd = @import("gdb_cmd.zig");
const image = @import("../image/root.zig");
const json = @import("json.zig");
const memprobe_cmd = @import("memprobe.zig");
const nv_cmd = @import("nv_cmd.zig");
const rtt_cmd = @import("rtt_cmd.zig");
const sess_mod = @import("session.zig");
const swo_cmd = @import("swo_cmd.zig");
const target = @import("../target.zig");

pub const ExitCode = args.ExitCode;

pub const VerifyMismatch = struct {
    addr: u32,
    expected: u8,
    actual: u8,
};

pub const HealthOrExit = union(enum) {
    ok: sess_mod.TargetHealth,
    exit: ExitCode,
};

/// Unified error reporter writing human text to `err_out` and, when `json` is
/// enabled, a structured `json.ErrorReceipt` line to `out`.
pub const ErrSink = struct {
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
    json: bool,

    pub fn fail(self: ErrSink, code: ExitCode, ctx: []const u8, reason: []const u8) ExitCode {
        self.err_out.print("{s}: {s}\n", .{ ctx, reason }) catch {};
        if (self.json) {
            var buf: [256]u8 = undefined;
            const full = std.fmt.bufPrint(&buf, "{s}: {s}", .{ ctx, reason }) catch reason;
            json.writeLine(self.out, json.ErrorReceipt{ .code = code.code(), .reason = full }) catch {};
        }
        return code;
    }

    pub fn failFmt(
        self: ErrSink,
        code: ExitCode,
        ctx: []const u8,
        comptime fmt: []const u8,
        fmt_args: anytype,
    ) ExitCode {
        var msg_buf: [256]u8 = undefined;
        const reason = std.fmt.bufPrint(&msg_buf, fmt, fmt_args) catch "error";
        return self.fail(code, ctx, reason);
    }

    pub fn failSession(self: ErrSink, ctx: []const u8, err: sess_mod.SessionError) ExitCode {
        const code: ExitCode = switch (err) {
            error.ProbeNotFound, error.AmbiguousProbe, error.DuplicateSerial => .probe_not_found,
            error.Timeout => .timeout,
            else => .err,
        };
        return self.fail(code, ctx, @errorName(err));
    }

    pub fn failImageLoad(self: ErrSink, ctx: []const u8, err: anyerror) ExitCode {
        const code: ExitCode = switch (err) {
            error.OptionMemoryProtected,
            error.PermanentOtpProtected,
            error.MonotonicArcProtected,
            error.ReadOnlyFactoryRegion,
            error.DlmTransitionProtected,
            => .safety_refused,
            error.MissingBaseAddress => .usage,
            else => .err,
        };
        return self.fail(code, ctx, @errorName(err));
    }
};

/// Execute a CLI invocation against `sess` and return its deterministic exit code.
pub fn run(
    alloc: std.mem.Allocator,
    argv: []const []const u8,
    sess: sess_mod.ProbeSession,
    version_str: []const u8,
    host_os_name: []const u8,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const cmd = args.parse(argv) catch |e| {
        const sink = ErrSink{ .out = out, .err_out = err_out, .json = args.argvWantsJson(argv) };
        return sink.failFmt(.usage, "ra8_probe", "argument error ({s}); run `ra8_probe --help`", .{@errorName(e)});
    };
    return switch (cmd) {
        .help => blk: {
            out.writeAll(args.usage_text) catch return .err;
            break :blk .ok;
        },
        .version => blk: {
            out.print("ra8_probe {s} ({s})\n", .{ version_str, host_os_name }) catch return .err;
            break :blk .ok;
        },
        .targets => |o| cmdTargets(o, out),
        .list => |o| cmdList(alloc, o, sess, out, err_out),
        .info => |o| cmdInfo(o, sess, out, err_out),
        .flash => |o| nv_cmd.cmdFlash(alloc, o, sess, out, err_out),
        .verify => |o| nv_cmd.cmdVerify(alloc, o, sess, out, err_out),
        .erase => |o| nv_cmd.cmdErase(o, sess, out, err_out),
        .memprobe => |o| memprobe_cmd.run(alloc, o, sess, out, err_out),
        .reset => |o| cmdReset(o, sess, out, err_out),
        .wake => |o| cmdWake(alloc, o, sess, out, err_out),
        .rtt => |o| rtt_cmd.run(alloc, o, sess, out, err_out),
        .boot => |o| nv_cmd.cmdBoot(alloc, o, sess, out, err_out),
        .gdb => |o| gdb_cmd.run(alloc, o, sess, out, err_out),
        .fault_dump => |o| fault_cmd.run(o, sess, out, err_out),
        .swo => |o| swo_cmd.run(alloc, o, sess, out, err_out),
        .config_area => |o| config_area_cmd.run(o, sess, out, err_out),
    };
}

fn cmdTargets(opts: args.TargetsOpts, out: *std.Io.Writer) ExitCode {
    if (opts.json) {
        var entries: [target.all.len]json.TargetEntry = undefined;
        for (target.all, 0..) |t, i| {
            entries[i] = .{
                .id = t.name,
                .board = t.board_name,
                .part_number = t.part_number,
                .cores = t.core_count,
                .nv_kind = @tagName(t.nv_kind),
                .code_base = t.code_nv.base,
                .code_size = t.code_nv.size,
                .sram_base = t.sram_work_area.base,
                .sram_size = t.sram_total_bytes,
            };
        }
        json.writeLine(out, entries) catch return .err;
        return .ok;
    }
    for (target.all) |t| {
        out.print("{s} ({s}, {s}, cores={d}, nv={s})\n", .{
            t.name, t.board_name, t.part_number, t.core_count, @tagName(t.nv_kind),
        }) catch return .err;
    }
    return .ok;
}

fn cmdList(
    alloc: std.mem.Allocator,
    opts: args.ListOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    const probes = sess.listProbes(alloc) catch |e| return sink.failSession("list", e);
    defer alloc.free(probes);
    sess_mod.checkDuplicateSerials(probes) catch |e| return sink.failSession("list", e);

    if (opts.json) {
        const entries = alloc.alloc(json.ProbeEntry, probes.len) catch return sink.fail(.err, "list", "OutOfMemory");
        defer alloc.free(entries);
        const vids = alloc.alloc([4]u8, probes.len) catch return sink.fail(.err, "list", "OutOfMemory");
        defer alloc.free(vids);
        const pids = alloc.alloc([4]u8, probes.len) catch return sink.fail(.err, "list", "OutOfMemory");
        defer alloc.free(pids);
        const serials = alloc.alloc([64]u8, probes.len) catch return sink.fail(.err, "list", "OutOfMemory");
        defer alloc.free(serials);

        for (probes, 0..) |*p, i| {
            entries[i] = .{
                .vid = json.formatHex16(p.vid, &vids[i]),
                .pid = json.formatHex16(p.pid, &pids[i]),
                .serial = sess_mod.formatSerial12(p.serial(), &serials[i]),
                .transport = @tagName(p.kind),
                .product = p.product(),
                .vcom_path = p.vcomPath(),
            };
        }
        json.writeLine(out, json.ListReceipt{ .status = "OK", .count = probes.len, .probes = entries }) catch return .err;
        return .ok;
    }

    for (probes) |*p| {
        var sbuf: [64]u8 = undefined;
        out.print("{x:0>4}:{x:0>4} {s} {s} vcom={s}\n", .{
            p.vid,
            p.pid,
            sess_mod.formatSerial12(p.serial(), &sbuf),
            @tagName(p.kind),
            p.vcomPath() orelse "none",
        }) catch return .err;
    }
    return .ok;
}

fn cmdInfo(
    opts: args.InfoOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    const hint = if (opts.target) |t| target.byName(t) orelse {
        return sink.failFmt(.usage, "info", "unknown target '{s}'", .{t});
    } else null;

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz, .core = opts.core }) catch |e| {
        return sink.failSession("info", e);
    };
    defer sess.disconnect();

    const health = sess.readInfo(hint) catch |e| return sink.failSession("info", e);
    const detected = health.identifyTarget();
    const vtref_ok = if (health.vtref_mv) |mv| mv >= opts.min_vtref_mv else true;
    const target_ok = if (hint) |h| (detected != null and detected.?.id == h.id) else true;
    const healthy = vtref_ok and !health.isLockedUp() and target_ok;

    if (opts.json) {
        json.writeLine(out, json.InfoReceipt{
            .status = if (healthy) "PASS" else "FAIL",
            .target = if (detected) |d| d.name else null,
            .vtref_mv = health.vtref_mv,
            .dpidr = health.dpidr,
            .cpuid = health.cpuid,
            .dhcsr = health.dhcsr,
            .core = health.core,
            .lockup = health.isLockedUp(),
            .halted = health.isHalted(),
            .pnr = health.pnrSlice(),
        }) catch return .err;
    } else {
        out.print("target={s} core={d} vtref_mv={?d} dpidr=0x{X:0>8} cpuid=0x{X:0>8} lockup={} pnr={s}\n", .{
            if (detected) |d| d.name else "unknown",
            health.core,
            health.vtref_mv,
            health.dpidr,
            health.cpuid,
            health.isLockedUp(),
            health.pnrSlice() orelse "none",
        }) catch return .err;
    }
    return if (healthy) .ok else .err;
}

fn cmdReset(
    opts: args.ResetOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    _ = sess.connect(.{
        .serial = opts.serial,
        .speed_khz = opts.speed_khz,
        .under_reset = opts.reset_mode == .connect_under_reset,
        .core = opts.core,
    }) catch |e| {
        return sink.failSession("reset", e);
    };
    defer sess.disconnect();

    if (opts.reset_mode == .connect_under_reset) {
        if (!opts.halt) {
            sess.resumeCore() catch |e| return sink.failSession("reset resume", e);
        }
    } else {
        sess.reset(opts.halt, opts.reset_mode) catch |e| return sink.failSession("reset", e);
    }
    if (opts.json) {
        json.writeLine(out, json.ResetReceipt{
            .status = "OK",
            .halted = opts.halt,
            .mode = opts.reset_mode.label(),
            .core = opts.core,
        }) catch return .err;
    } else {
        out.print("reset complete (mode={s} core={d} halted={})\n", .{ opts.reset_mode.label(), opts.core, opts.halt }) catch return .err;
    }
    return .ok;
}

fn cmdWake(
    alloc: std.mem.Allocator,
    opts: args.WakeOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    if (opts.elf != null and opts.target == null) {
        return sink.fail(.usage, "wake", "--target is required when flashing a recovery --elf");
    }
    const info = target.byName(opts.target orelse "ra8d2") orelse {
        return sink.failFmt(.usage, "wake", "unknown target '{s}'", .{opts.target.?});
    };

    var recovery: ?image.FencedImage = null;
    defer if (recovery) |*r| r.deinit(alloc);
    if (opts.elf) |elf_path| {
        const raw = sess.readHostFile(alloc, elf_path) catch |e| return sink.failSession("wake", e);
        defer alloc.free(raw);
        recovery = image.loadAndFence(alloc, raw, .elf, null, info.id, opts.policy) catch |e| {
            return sink.failImageLoad("wake", e);
        };
    }

    if (opts.power_cycle) {
        sess.powerCycleBoard() catch |e| return sink.failSession("wake por", e);
    }

    var attempt: u32 = 0;
    var connected = false;
    while (attempt < opts.attempts) : (attempt += 1) {
        if (sess.connect(.{
            .serial = opts.serial,
            .speed_khz = opts.speed_khz,
            .under_reset = opts.reset_mode == .connect_under_reset,
        })) |_| {
            connected = true;
            break;
        } else |e| switch (e) {
            error.ProbeNotFound, error.AmbiguousProbe, error.DuplicateSerial => return sink.failSession("wake", e),
            else => sess.sleepMs(opts.delay_ms),
        }
    }
    if (!connected) {
        return sink.failFmt(.timeout, "wake", "failed to attach after {d} attempts", .{opts.attempts});
    }
    defer sess.disconnect();

    if (opts.reset_mode != .connect_under_reset) {
        sess.reset(true, opts.reset_mode) catch |e| return sink.failSession("wake reset", e);
    }
    sess.halt() catch |e| return sink.failSession("wake halt", e);
    clearLowPowerIfRa8(sess, info) catch |e| return sink.failSession("wake lpscr", e);
    if (recovery) |rec| {
        if (programSegments(alloc, sess, info, rec.image.segments, "wake flash", sink)) |code| return code;
        const mm = verifySegments(alloc, sess, rec.image.segments) catch |e| return sink.failSession("wake verify", e);
        if (mm) |m| {
            return sink.failFmt(.verify_failed, "wake verify", "mismatch at 0x{X:0>8}", .{m.addr});
        }
    }

    if (opts.json) {
        json.writeLine(out, json.WakeReceipt{
            .status = "OK",
            .target = info.name,
            .attempts = attempt + 1,
            .lpscr_cleared = info.sysc_lpscr != null,
            .flashed_recovery = recovery != null,
        }) catch return .err;
    } else {
        out.print("woke {s} in {d} attempt(s)\n", .{ info.name, attempt + 1 }) catch return .err;
    }
    return .ok;
}

/// Verify target `CPUID` and optional `PNR0..3` match `expected` before NV writes.
pub fn verifyTargetIdentity(
    sess: sess_mod.ProbeSession,
    expected: target.TargetInfo,
    sink: ErrSink,
) HealthOrExit {
    const health = sess.readInfo(expected) catch |e| return .{ .exit = sink.failSession("identify", e) };
    const detected = health.identifyTarget() orelse {
        return .{ .exit = sink.failFmt(.err, "identify", "target CPUID=0x{X:0>8} did not verify as {s}", .{
            health.cpuid, expected.name,
        }) };
    };
    if (detected.id != expected.id) {
        return .{ .exit = sink.failFmt(.err, "identify", "connected target is {s}, expected {s}", .{
            detected.name, expected.name,
        }) };
    }
    return .{ .ok = health };
}

/// Clear RA8 `LPSCR` via `SYSC.PRCR` unlock/relock before NV programming.
pub fn clearLowPowerIfRa8(sess: sess_mod.ProbeSession, info: target.TargetInfo) sess_mod.SessionError!void {
    const lpscr = info.sysc_lpscr orelse return;
    var prcr_unlock: [2]u8 = undefined;
    std.mem.writeInt(u16, &prcr_unlock, 0xA502, .little);
    try sess.writeMem(info.sysc_prcr, &prcr_unlock);
    try sess.writeMem(lpscr, &.{0x00});
    var prcr_lock: [2]u8 = undefined;
    std.mem.writeInt(u16, &prcr_lock, 0xA500, .little);
    try sess.writeMem(info.sysc_prcr, &prcr_lock);
}

pub fn programSegments(
    alloc: std.mem.Allocator,
    sess: sess_mod.ProbeSession,
    info: target.TargetInfo,
    segs: []const image.Segment,
    ctx: []const u8,
    sink: ErrSink,
) ?ExitCode {
    const merged = image.segment.coalesceForProgram(alloc, info, segs) catch |e| {
        return sink.failSession(ctx, if (e == error.OutOfMemory) error.OutOfMemory else error.IoError);
    };
    defer image.segment.freeSegments(alloc, merged);
    for (merged) |seg| {
        sess.programSegment(info.id, seg.addr, seg.data) catch |e| return sink.failSession(ctx, e);
    }
    return null;
}

/// Read back every segment byte-for-byte, returning the first mismatch if any.
pub fn verifySegments(
    alloc: std.mem.Allocator,
    sess: sess_mod.ProbeSession,
    segments: []const image.Segment,
) sess_mod.SessionError!?VerifyMismatch {
    for (segments) |seg| {
        const readback = alloc.alloc(u8, seg.data.len) catch return error.OutOfMemory;
        defer alloc.free(readback);
        try sess.readMem(seg.addr, readback);
        for (seg.data, readback, 0..) |exp, act, i| {
            if (exp != act) {
                return .{ .addr = seg.addr + @as(u32, @intCast(i)), .expected = exp, .actual = act };
            }
        }
    }
    return null;
}

test "commands verifySegments reports exact byte mismatch address, expected, and actual" {
    const alloc = std.testing.allocator;
    var m = @import("mock.zig").MockSession.initDefault(.ra8d2);
    const s = m.session();
    _ = try s.connect(.{});
    defer s.disconnect();
    try s.programSegment(.ra8d2, 0x0200_0000, &.{ 0x11, 0x22, 0x33, 0x44 });

    const segs = [_]image.Segment{.{ .addr = 0x0200_0000, .data = @constCast(&[_]u8{ 0x11, 0x22, 0x33, 0x44 }) }};
    try std.testing.expect((try verifySegments(alloc, s, &segs)) == null);

    m.inject_verify_corrupt_addr = 0x0200_0002;
    const mm = (try verifySegments(alloc, s, &segs)).?;
    try std.testing.expectEqual(@as(u32, 0x0200_0002), mm.addr);
    try std.testing.expectEqual(@as(u8, 0x33), mm.expected);
    try std.testing.expectEqual(@as(u8, 0xCC), mm.actual);
}
