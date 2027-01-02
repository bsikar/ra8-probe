//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Non-volatile programming and ROM-boot subcommands: `flash`, `verify`,
//! `erase`, and `boot` (`info`, `dlm`, `flash`, `erase`).

const std = @import("std");
const args = @import("args.zig");
const cmds = @import("commands.zig");
const image = @import("../image/root.zig");
const json = @import("json.zig");
const safety = @import("../safety.zig");
const sess_mod = @import("session.zig");
const target = @import("../target.zig");

const ExitCode = args.ExitCode;

pub fn cmdFlash(
    alloc: std.mem.Allocator,
    opts: args.FlashOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const info = resolveRequiredTarget(opts.target, "flash", err_out) orelse return .usage;
    const raw = sess.readHostFile(alloc, opts.path) catch |e| return cmds.failSession(err_out, "flash", e);
    defer alloc.free(raw);
    var fenced = image.loadAndFence(alloc, raw, opts.format, opts.addr, info.id, opts.policy) catch |e| {
        return cmds.failImageLoad(err_out, "flash", e);
    };
    defer fenced.deinit(alloc);

    _ = sess.connect(.{
        .serial = opts.serial,
        .speed_khz = opts.speed_khz,
        .under_reset = opts.reset_mode == .connect_under_reset,
    }) catch |e| {
        return cmds.failSession(err_out, "flash", e);
    };
    defer sess.disconnect();

    switch (cmds.verifyTargetIdentity(sess, info, err_out)) {
        .ok => {},
        .exit => |code| return code,
    }
    cmds.clearLowPowerIfRa8(sess, info) catch |e| return cmds.failSession(err_out, "flash lpscr", e);

    if (cmds.programSegments(alloc, sess, info, fenced.image.segments, "flash program", err_out)) |code| return code;
    if (opts.verify) {
        const mismatch = cmds.verifySegments(alloc, sess, fenced.image.segments) catch |e| {
            return cmds.failSession(err_out, "flash verify", e);
        };
        if (mismatch) |m| {
            err_out.print("flash: verify mismatch at 0x{X:0>8} (expected 0x{X:0>2}, got 0x{X:0>2})\n", .{
                m.addr, m.expected, m.actual,
            }) catch {};
            return .verify_failed;
        }
    }
    if (opts.reset or opts.run or opts.halt) {
        sess.reset(opts.halt, opts.reset_mode) catch |e| return cmds.failSession(err_out, "flash reset", e);
    }
    return emitFlashResult(opts, info, fenced, out);
}

fn emitFlashResult(
    opts: args.FlashOpts,
    info: target.TargetInfo,
    fenced: image.FencedImage,
    out: *std.Io.Writer,
) ExitCode {
    var sha_buf: [64]u8 = undefined;
    if (opts.json) {
        json.writeLine(out, json.FlashReceipt{
            .status = "OK",
            .target = info.name,
            .format = @tagName(fenced.image.format),
            .sha256 = json.formatSha256(fenced.image.sha256, &sha_buf),
            .segments = fenced.report.kept_segments,
            .bytes = fenced.image.totalBytes(),
            .stripped_segments = fenced.report.stripped_segments,
            .stripped_bytes = fenced.report.stripped_bytes,
            .verified = opts.verify,
            .reset = opts.reset or opts.run or opts.halt,
            .running = opts.run or (opts.reset and !opts.halt),
        }) catch return .err;
    } else {
        out.print("flashed {d} bytes ({d} segments, stripped={d}) to {s}\n", .{
            fenced.image.totalBytes(), fenced.report.kept_segments, fenced.report.stripped_segments, info.name,
        }) catch return .err;
    }
    return .ok;
}

pub fn cmdVerify(
    alloc: std.mem.Allocator,
    opts: args.VerifyOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const info = resolveRequiredTarget(opts.target, "verify", err_out) orelse return .usage;
    const raw = sess.readHostFile(alloc, opts.path) catch |e| return cmds.failSession(err_out, "verify", e);
    defer alloc.free(raw);
    var fenced = image.loadAndFence(alloc, raw, opts.format, opts.addr, info.id, opts.policy) catch |e| {
        return cmds.failImageLoad(err_out, "verify", e);
    };
    defer fenced.deinit(alloc);

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return cmds.failSession(err_out, "verify", e);
    };
    defer sess.disconnect();

    const mismatch = cmds.verifySegments(alloc, sess, fenced.image.segments) catch |e| {
        return cmds.failSession(err_out, "verify", e);
    };
    if (opts.json) {
        json.writeLine(out, json.VerifyReceipt{
            .status = if (mismatch == null) "PASS" else "MISMATCH",
            .target = info.name,
            .segments = fenced.image.segments.len,
            .bytes = fenced.image.totalBytes(),
            .mismatch_addr = if (mismatch) |m| m.addr else null,
            .expected = if (mismatch) |m| m.expected else null,
            .actual = if (mismatch) |m| m.actual else null,
        }) catch return .err;
    } else if (mismatch) |m| {
        err_out.print("verify: mismatch at 0x{X:0>8} (expected 0x{X:0>2}, actual 0x{X:0>2})\n", .{
            m.addr, m.expected, m.actual,
        }) catch {};
    } else {
        out.print("verified {d} bytes ({d} segments) on {s}\n", .{
            fenced.image.totalBytes(), fenced.image.segments.len, info.name,
        }) catch return .err;
    }
    return if (mismatch == null) .ok else .verify_failed;
}

pub fn cmdErase(
    opts: args.EraseOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const info = resolveRequiredTarget(opts.target, "erase", err_out) orelse return .usage;
    const erase_addr = opts.addr orelse if (opts.data_flash)
        (info.data_nv orelse {
            err_out.print("erase: target '{s}' has no data flash\n", .{info.name}) catch {};
            return .usage;
        }).base
    else
        info.code_nv.base;
    const erase_len = opts.len orelse if (opts.data_flash) info.data_nv.?.size else info.code_nv.size;

    if (checkRangeSafety(info.id, erase_addr, erase_len, opts.policy, err_out)) |code| return code;

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return cmds.failSession(err_out, "erase", e);
    };
    defer sess.disconnect();

    switch (cmds.verifyTargetIdentity(sess, info, err_out)) {
        .ok => {},
        .exit => |code| return code,
    }
    const kind: sess_mod.EraseKind = if (opts.data_flash) .data_flash else if (opts.chip) .code_chip else .code_range;
    const rep = sess.eraseRegion(info.id, kind, opts.addr, opts.len) catch |e| return cmds.failSession(err_out, "erase", e);

    if (opts.json) {
        json.writeLine(out, json.EraseReceipt{
            .status = "OK",
            .target = info.name,
            .kind = rep.kind,
            .addr = rep.addr,
            .bytes = rep.bytes,
        }) catch return .err;
    } else {
        out.print("erased {s} 0x{X:0>8} ({d} bytes) on {s}\n", .{ rep.kind, rep.addr, rep.bytes, info.name }) catch return .err;
    }
    return .ok;
}

pub fn cmdBoot(
    alloc: std.mem.Allocator,
    opts: args.BootOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    switch (opts.action) {
        .info => {
            const bi = sess.bootInfo(opts.port) catch |e| return cmds.failSession(err_out, "boot info", e);
            return emitBoot(opts.json, out, .{
                .status = "OK",
                .action = "info",
                .target = if (bi.device) |d| d.name() else opts.target,
                .dlm_state = bi.dlm_state,
                .security_flags = bi.security_flags,
                .idau_boundary = bi.idau_boundary,
            });
        },
        .dlm => {
            if (opts.transition != null or opts.initialize) {
                safety.checkDlmTransition(opts.policy) catch |e| {
                    err_out.print("boot dlm: safety fence refused ({s})\n", .{@errorName(e)}) catch {};
                    return .safety_refused;
                };
            }
            const bi = sess.bootDlm(opts.port, .{ .initialize = opts.initialize, .transition = opts.transition }) catch |e| {
                return cmds.failSession(err_out, "boot dlm", e);
            };
            return emitBoot(opts.json, out, .{
                .status = "OK",
                .action = "dlm",
                .target = if (bi.device) |d| d.name() else opts.target,
                .dlm_state = bi.dlm_state,
                .security_flags = bi.security_flags,
                .idau_boundary = bi.idau_boundary,
            });
        },
        .flash => return cmdBootFlash(alloc, opts, sess, out, err_out),
        .erase => return cmdBootErase(opts, sess, out, err_out),
    }
}

fn cmdBootFlash(
    alloc: std.mem.Allocator,
    opts: args.BootOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const info = resolveRequiredTarget(opts.target, "boot flash", err_out) orelse return .usage;
    const raw = sess.readHostFile(alloc, opts.path.?) catch |e| return cmds.failSession(err_out, "boot flash", e);
    defer alloc.free(raw);
    var fenced = image.loadAndFence(alloc, raw, null, opts.addr, info.id, opts.policy) catch |e| {
        return cmds.failImageLoad(err_out, "boot flash", e);
    };
    defer fenced.deinit(alloc);
    for (fenced.image.segments) |seg| {
        sess.bootFlash(opts.port, info.id, seg.addr, seg.data) catch |e| return cmds.failSession(err_out, "boot flash", e);
    }
    return emitBoot(opts.json, out, .{
        .status = "OK",
        .action = "flash",
        .target = info.name,
        .bytes = fenced.image.totalBytes(),
    });
}

fn cmdBootErase(
    opts: args.BootOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const info = resolveRequiredTarget(opts.target, "boot erase", err_out) orelse return .usage;
    const check_addr = opts.addr orelse info.code_nv.base;
    if (checkRangeSafety(info.id, check_addr, opts.len orelse 1, opts.policy, err_out)) |code| return code;
    const erased = sess.bootErase(opts.port, info.id, opts.addr, opts.len) catch |e| {
        return cmds.failSession(err_out, "boot erase", e);
    };
    return emitBoot(opts.json, out, .{
        .status = "OK",
        .action = "erase",
        .target = info.name,
        .bytes = erased,
    });
}

fn checkRangeSafety(
    dev: target.DeviceId,
    addr: u32,
    len: u32,
    policy: safety.Policy,
    err_out: *std.Io.Writer,
) ?ExitCode {
    if (len == 0) return null;
    if (@as(u64, addr) + len > (@as(u64, 1) << 32)) {
        err_out.writeAll("erase: address range overflow\n") catch {};
        return .usage;
    }
    const probe_byte = [_]u8{0x00};
    for (safety.windowsFor(dev)) |win| {
        const ov = win.overlap(addr, len) orelse continue;
        const ov_addr: u32 = @intCast(ov.start);
        if (safety.checkWrite(dev, ov_addr, &probe_byte, policy)) |_| {} else |e| {
            err_out.print("erase: safety fence refused 0x{X:0>8} ({s})\n", .{ ov_addr, @errorName(e) }) catch {};
            return .safety_refused;
        }
    }
    return null;
}

fn resolveRequiredTarget(name: ?[]const u8, ctx: []const u8, err_out: *std.Io.Writer) ?target.TargetInfo {
    const raw = name orelse {
        err_out.print("{s}: --target is required\n", .{ctx}) catch {};
        return null;
    };
    return target.byName(raw) orelse {
        err_out.print("{s}: unknown target '{s}'\n", .{ ctx, raw }) catch {};
        return null;
    };
}

fn emitBoot(as_json: bool, out: *std.Io.Writer, rec: json.BootReceipt) ExitCode {
    if (as_json) {
        json.writeLine(out, rec) catch return .err;
    } else {
        out.print("boot {s}: status={s} dlm={s}\n", .{ rec.action, rec.status, rec.dlm_state orelse "n/a" }) catch return .err;
    }
    return .ok;
}

test "boot flash and erase enforce Option-Setting safety fence before ROM transport" {
    const alloc = std.testing.allocator;
    var m = @import("mock.zig").MockSession.initDefault(.ra8d2);
    const hex_ok = ":020000040200F8\n:04000000AABBCCDDEE\n:00000001FF\n";
    m.addFile("app.hex", hex_ok);

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();

    const bf = try args.parse(&.{ "boot", "flash", "app.hex", "--target", "ra8d2", "--json" });
    try std.testing.expectEqual(ExitCode.ok, cmdBoot(alloc, bf.boot, m.session(), &out.writer, &err.writer));
    try std.testing.expectEqual(@as(u8, 0xAA), m.code_mem[0]);

    const be_bad = try args.parse(&.{ "boot", "erase", "--target", "ra8d2", "--addr", "0x02E076A0", "--len", "32" });
    try std.testing.expectEqual(ExitCode.safety_refused, cmdBoot(alloc, be_bad.boot, m.session(), &out.writer, &err.writer));

    // Missing --target on boot flash/erase fails closed with usage instead of defaulting to ra8d2.
    const bf_no_tgt = try args.parse(&.{ "boot", "flash", "app.hex" });
    try std.testing.expectEqual(ExitCode.usage, cmdBoot(alloc, bf_no_tgt.boot, m.session(), &out.writer, &err.writer));
    const be_no_tgt = try args.parse(&.{ "boot", "erase", "--addr", "0x0100A100", "--len", "32" });
    try std.testing.expectEqual(ExitCode.usage, cmdBoot(alloc, be_no_tgt.boot, m.session(), &out.writer, &err.writer));
}
