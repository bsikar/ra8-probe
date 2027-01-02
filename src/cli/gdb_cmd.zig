//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `ra8_probe gdb`: multi-core GDB Remote Serial Protocol (RSP) server
//! subcommand (`--host`, `--port`, `--probe`/`--serial`, `--target`, `--speed`,
//! `--once`, `--json`) backed by `LiveDebugTarget` and `src/host/tcp.zig`.

const std = @import("std");
const args = @import("args.zig");
const cmds = @import("commands.zig");
const json = @import("json.zig");
const mock = @import("mock.zig");
const sess_mod = @import("session.zig");
const target = @import("../target.zig");

const ExitCode = args.ExitCode;
const ParseError = args.ParseError;

/// Parse flags for `ra8_probe gdb`.
pub fn parseGdb(argv: []const []const u8) ParseError!args.GdbOpts {
    var out = args.GdbOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&out.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--once")) {
            out.once = true;
        } else if (std.mem.eql(u8, a, "--host")) {
            out.host = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--port")) {
            const p = try args.parseU32(try args.nextVal(argv, &i));
            out.port = std.math.cast(u16, p) orelse return error.InvalidNumber;
        } else if (std.mem.eql(u8, a, "--serial") or std.mem.eql(u8, a, "--probe")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--target") or std.mem.eql(u8, a, "--board")) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else return error.UnknownFlag;
    }
    return out;
}

/// Execute `ra8_probe gdb` by validating target options, connecting the probe,
/// and delegating TCP + RSP serving to `sess.serveGdb`.
pub fn run(
    alloc: std.mem.Allocator,
    opts: args.GdbOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = cmds.ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    const hint = if (opts.target) |t| target.byName(t) orelse {
        return sink.failFmt(.usage, "gdb", "unknown target '{s}'", .{t});
    } else null;

    const probe = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return sink.failSession("gdb", e);
    };
    defer sess.disconnect();

    const resolved = if (hint) |h| switch (cmds.verifyTargetIdentity(sess, h, sink)) {
        .ok => h,
        .exit => |code| return code,
    } else blk: {
        const health = sess.readInfo(null) catch |e| return sink.failSession("gdb info", e);
        break :blk health.identifyTarget() orelse {
            return sink.fail(.err, "gdb", "unable to identify target; pass --target");
        };
    };

    const req = sess_mod.GdbServeRequest{
        .host = opts.host,
        .port = opts.port,
        .device = resolved.id,
        .policy = opts.policy,
        .once = opts.once,
        .json = opts.json,
        .serial = probe.serial(),
    };
    sess.serveGdb(alloc, req, out, err_out) catch |e| return sink.failSession("gdb", e);

    if (opts.json) {
        var sbuf: [64]u8 = undefined;
        json.writeLine(out, json.GdbReceipt{
            .status = "OK",
            .target = resolved.name,
            .host = opts.host,
            .port = opts.port,
            .serial = sess_mod.formatSerial12(probe.serial(), &sbuf),
        }) catch return .err;
    }
    return .ok;
}

test "parseGdb accepts default loopback 2331, --probe/--serial, --target, --once, and policy flags" {
    const def = try parseGdb(&.{});
    try std.testing.expectEqualStrings("127.0.0.1", def.host);
    try std.testing.expectEqual(@as(u16, 2331), def.port);
    try std.testing.expect(!def.once);

    const custom = try parseGdb(&.{
        "--host",  "0.0.0.0",      "--port",  "3333",
        "--probe", "001086567198", "--board", "ek-ra8d2",
        "--speed", "1000",         "--once",  "--json",
    });
    try std.testing.expectEqualStrings("0.0.0.0", custom.host);
    try std.testing.expectEqual(@as(u16, 3333), custom.port);
    try std.testing.expectEqualStrings("001086567198", custom.serial.?);
    try std.testing.expectEqualStrings("ek-ra8d2", custom.target.?);
    try std.testing.expectEqual(@as(u32, 1000), custom.speed_khz);
    try std.testing.expect(custom.once and custom.json);

    try std.testing.expectError(error.InvalidNumber, parseGdb(&.{ "--port", "70000" }));
}

test "gdb subcommand verifies target identity, invokes serveGdb, and emits JSON receipt" {
    const alloc = std.testing.allocator;
    var m = mock.MockSession.initDefault(.ra8d2);
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err_w: std.Io.Writer.Allocating = .init(alloc);
    defer err_w.deinit();

    const parsed = try args.parse(&.{ "gdb", "--target", "ra8d2", "--port", "2331", "--once", "--json" });
    const code = run(alloc, parsed.gdb, m.session(), &out.writer, &err_w.writer);
    try std.testing.expectEqual(ExitCode.ok, code);
    try std.testing.expectEqual(@as(u32, 1), m.gdb_serve_count);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"port\":2331") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"target\":\"ra8d2\"") != null);
}
