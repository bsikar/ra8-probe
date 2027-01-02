//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `ra8_probe swo`: CoreSight TPIU/ITM/DWT SWO setup and trace capture via
//! probe SWO endpoints (CMSIS-DAP / J-Link OB) or external UART (`--uart`).

const std = @import("std");
const args = @import("args.zig");
const cmds = @import("commands.zig");
const json = @import("json.zig");
const mock = @import("mock.zig");
const sess_mod = @import("session.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");

const ExitCode = args.ExitCode;
const ParseError = args.ParseError;

pub fn parseSwo(argv: []const []const u8) ParseError!args.SwoOpts {
    var out = args.SwoOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--stream") or std.mem.eql(u8, a, "--follow")) {
            out.stream = true;
        } else if (std.mem.eql(u8, a, "--raw")) {
            out.raw = true;
        } else if (std.mem.eql(u8, a, "--target") or std.mem.eql(u8, a, "--board")) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial") or std.mem.eql(u8, a, "--probe")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--core")) {
            out.core = try args.parseCoreIndex(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--cpu-hz")) {
            out.cpu_hz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--baud")) {
            out.baud_hz = try args.parseU32(try args.nextVal(argv, &i));
            if (out.baud_hz == 0) return error.InvalidNumber;
        } else if (std.mem.eql(u8, a, "--port")) {
            const raw = try args.nextVal(argv, &i);
            if (std.ascii.eqlIgnoreCase(raw, "all")) {
                out.port = null;
            } else {
                const v = try args.parseU32(raw);
                out.port = std.math.cast(u5, v) orelse return error.InvalidNumber;
            }
        } else if (std.mem.eql(u8, a, "--uart")) {
            out.uart_path = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--until") or std.mem.eql(u8, a, "--expect")) {
            out.until_pattern = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--timeout-ms")) {
            out.timeout_ms = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--timeout")) {
            const secs = try args.parseU32(try args.nextVal(argv, &i));
            out.timeout_ms = std.math.mul(u32, secs, 1000) catch return error.InvalidNumber;
        } else return error.UnknownFlag;
    }
    return out;
}

pub fn defaultCpuHz(dev: target.DeviceId) u32 {
    return switch (dev) {
        .ra8d2, .ra8p1 => 480_000_000,
        .ra8e1 => 360_000_000,
        .ra4t1 => 100_000_000,
    };
}

pub fn run(
    alloc: std.mem.Allocator,
    opts: args.SwoOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = cmds.ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    const hint = if (opts.target) |t| target.byName(t) orelse {
        return sink.failFmt(.usage, "swo", "unknown target '{s}'", .{t});
    } else null;

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz, .core = opts.core }) catch |e| {
        return sink.failSession("swo", e);
    };
    defer sess.disconnect();

    const info = if (hint) |h| switch (cmds.verifyTargetIdentity(sess, h, sink)) {
        .ok => h,
        .exit => |code| return code,
    } else blk: {
        const health = sess.readInfo(null) catch |e| return sink.failSession("swo info", e);
        break :blk health.identifyTarget() orelse {
            return sink.fail(.err, "swo", "unable to identify target; pass --target");
        };
    };

    const cpu_hz = opts.cpu_hz orelse defaultCpuHz(info.id);
    const stream_writer: ?*std.Io.Writer = if (opts.stream and !opts.json) out else null;
    var res = sess.captureSwo(alloc, .{
        .cpu_hz = cpu_hz,
        .baud_hz = opts.baud_hz,
        .port = opts.port,
        .uart_path = opts.uart_path,
        .until_pattern = opts.until_pattern,
        .timeout_ms = opts.timeout_ms,
        .raw = opts.raw,
    }, stream_writer) catch |e| return sink.failSession("swo", e);
    defer res.deinit(alloc);

    if (opts.json) {
        json.writeLine(out, json.SwoReceipt{
            .status = res.status,
            .target = info.name,
            .core = opts.core,
            .cpu_hz = cpu_hz,
            .baud_hz = res.baud_applied,
            .acpr = res.acpr,
            .port = opts.port,
            .raw_bytes = res.raw_bytes,
            .bytes_decoded = res.text.len,
            .packets = res.packets,
            .overflows = res.overflows,
            .elapsed_ms = res.elapsed_ms,
            .text = res.text,
        }) catch return .err;
    } else if (!opts.stream and res.text.len > 0) {
        out.writeAll(res.text) catch return .err;
        if (res.text[res.text.len - 1] != '\n') out.writeByte('\n') catch return .err;
    }

    if (res.timed_out) {
        err_out.writeAll("swo: timed out waiting for pattern\n") catch {};
        return .timeout;
    }
    return .ok;
}

test "parseSwo validates baud, port, cpu-hz, uart, stream, and timeout flags" {
    const def = try parseSwo(&.{});
    try std.testing.expectEqual(@as(u32, 2_000_000), def.baud_hz);
    try std.testing.expectEqual(@as(?u5, 0), def.port);

    const custom = try parseSwo(&.{
        "--target", "ra8d2",  "--cpu-hz", "480000000",  "--baud",   "1000000",
        "--port",   "all",    "--uart",   "/dev/ttyS0", "--stream", "--until",
        "OK",       "--json",
    });
    try std.testing.expectEqual(@as(?u32, 480_000_000), custom.cpu_hz);
    try std.testing.expectEqual(@as(?u5, null), custom.port);
    try std.testing.expectEqualStrings("/dev/ttyS0", custom.uart_path.?);
    try std.testing.expect(custom.stream and custom.json);

    try std.testing.expectError(error.InvalidNumber, parseSwo(&.{ "--port", "32" }));
    try std.testing.expectError(error.InvalidNumber, parseSwo(&.{ "--baud", "0" }));
}

test "swo subcommand decodes ITM stimulus stream and returns MATCHED or TIMEOUT" {
    const alloc = std.testing.allocator;
    var m = mock.MockSession.initDefault(.ra8d2);
    var pkt: [5]u8 = undefined;
    var raw: [32]u8 = undefined;
    var len: usize = 0;
    for ("SWO_OK\n") |ch| {
        const enc = swd.swo.encodeStimulusPacket(0, &.{ch}, &pkt);
        @memcpy(raw[len .. len + enc.len], enc);
        len += enc.len;
    }
    m.setSwoBytes(raw[0..len]);

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err_w: std.Io.Writer.Allocating = .init(alloc);
    defer err_w.deinit();

    const ok_cmd = try args.parse(&.{ "swo", "--target", "ra8d2", "--until", "SWO_OK", "--json" });
    try std.testing.expectEqual(ExitCode.ok, run(alloc, ok_cmd.swo, m.session(), &out.writer, &err_w.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"MATCHED\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "SWO_OK") != null);

    out.clearRetainingCapacity();
    m.setSwoBytes(&.{});
    const to_cmd = try args.parse(&.{ "swo", "--target", "ra8d2", "--until", "MISSING", "--timeout-ms", "20" });
    try std.testing.expectEqual(ExitCode.timeout, run(alloc, to_cmd.swo, m.session(), &out.writer, &err_w.writer));
}
