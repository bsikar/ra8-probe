//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `ra8_probe config-area`: structured Option-Setting / Config-Area inspection
//! (`OFS0/1/2`, `BPS0`, `PBPS0`, TrustZone IDAU/SAU boundaries) with strict
//! read-only default and explicit safety-fenced opt-in writes.

const std = @import("std");
const args = @import("args.zig");
const cmds = @import("commands.zig");
const json = @import("json.zig");
const mock = @import("mock.zig");
const safety = @import("../safety.zig");
const sess_mod = @import("session.zig");
const target = @import("../target.zig");

const ExitCode = args.ExitCode;
const ParseError = args.ParseError;

pub const Layout = struct {
    ofs0_addr: u32,
    ofs1_addr: u32,
    ofs2_addr: ?u32,
    bps0_addr: u32,
    pbps0_addr: u32,
};

const reg_sau_ctrl: u32 = 0xE000_EDD0;
const reg_sau_type: u32 = 0xE000_EDD4;
const reg_dscsr: u32 = 0xE000_EE08;

/// Silicon-verified Option-Setting / Config-Area register addresses per MCU.
pub fn layoutFor(dev: target.DeviceId) Layout {
    return switch (dev) {
        .ra8d2, .ra8p1 => .{
            .ofs0_addr = 0x02C9_F040,
            .ofs1_addr = 0x02C9_F0C0,
            .ofs2_addr = 0x02C9_F044,
            .bps0_addr = 0x02C9_F200,
            .pbps0_addr = 0x02E1_7700,
        },
        .ra8e1 => .{
            .ofs0_addr = 0x0300_A100,
            .ofs1_addr = 0x0300_A200,
            .ofs2_addr = 0x0300_A104,
            .bps0_addr = 0x0300_A240,
            .pbps0_addr = 0x0300_A280,
        },
        .ra4t1 => .{
            .ofs0_addr = 0x0100_A100,
            .ofs1_addr = 0x0100_A200,
            .ofs2_addr = null,
            .bps0_addr = 0x0100_A240,
            .pbps0_addr = 0x0100_A280,
        },
    };
}

pub fn parseConfigArea(argv: []const []const u8) ParseError!args.ConfigAreaOpts {
    var out = args.ConfigAreaOpts{};
    var i: usize = 0;
    if (argv.len > 0 and !std.mem.startsWith(u8, argv[0], "-")) {
        if (std.mem.eql(u8, argv[0], "read") or std.mem.eql(u8, argv[0], "inspect")) {
            out.action = .read;
            i = 1;
        } else if (std.mem.eql(u8, argv[0], "write")) {
            out.action = .write;
            i = 1;
        } else {
            return error.InvalidAction;
        }
    }
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (args.applyPolicyFlag(&out.policy, a)) continue;
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--target") or std.mem.eql(u8, a, "--board")) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial") or std.mem.eql(u8, a, "--probe")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--core")) {
            out.core = try args.parseCoreIndex(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--field")) {
            out.field = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--addr")) {
            out.addr = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--value")) {
            out.value = try args.parseU32(try args.nextVal(argv, &i));
        } else return error.UnknownFlag;
    }
    if (out.action == .write and (out.value == null or (out.field == null and out.addr == null))) {
        return error.MissingRequired;
    }
    return out;
}

pub fn run(
    opts: args.ConfigAreaOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = cmds.ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    return switch (opts.action) {
        .read => runRead(opts, sess, out, sink),
        .write => runWrite(opts, sess, out, sink),
    };
}

fn runRead(
    opts: args.ConfigAreaOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    sink: cmds.ErrSink,
) ExitCode {
    const hint = if (opts.target) |t| target.byName(t) orelse {
        return sink.failFmt(.usage, "config-area", "unknown target '{s}'", .{t});
    } else null;

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz, .core = opts.core }) catch |e| {
        return sink.failSession("config-area", e);
    };
    defer sess.disconnect();

    const info = if (hint) |h| switch (cmds.verifyTargetIdentity(sess, h, sink)) {
        .ok => h,
        .exit => |code| return code,
    } else blk: {
        const health = sess.readInfo(null) catch |e| return sink.failSession("config-area info", e);
        break :blk health.identifyTarget() orelse {
            return sink.fail(.err, "config-area", "unable to identify target; pass --target");
        };
    };

    const lay = layoutFor(info.id);
    const ofs0 = sess.readU32(lay.ofs0_addr) catch |e| return sink.failSession("config-area ofs0", e);
    const ofs1 = sess.readU32(lay.ofs1_addr) catch |e| return sink.failSession("config-area ofs1", e);
    const ofs2: ?u32 = if (lay.ofs2_addr) |a|
        (sess.readU32(a) catch |e| return sink.failSession("config-area ofs2", e))
    else
        null;
    const bps0 = sess.readU32(lay.bps0_addr) catch |e| return sink.failSession("config-area bps0", e);
    const pbps0 = sess.readU32(lay.pbps0_addr) catch |e| return sink.failSession("config-area pbps0", e);

    const sau_ctrl = sess.readU32(reg_sau_ctrl) catch null;
    const sau_type = sess.readU32(reg_sau_type) catch null;
    const dscsr = sess.readU32(reg_dscsr) catch null;
    const all_erased = ofs0 == 0xFFFF_FFFF and ofs1 == 0xFFFF_FFFF and
        (ofs2 == null or ofs2.? == 0xFFFF_FFFF) and bps0 == 0xFFFF_FFFF and pbps0 == 0xFFFF_FFFF;

    const receipt = json.ConfigAreaReceipt{
        .status = "OK",
        .target = info.name,
        .board = info.board_name,
        .read_only = true,
        .ofs0_addr = lay.ofs0_addr,
        .ofs0 = ofs0,
        .ofs1_addr = lay.ofs1_addr,
        .ofs1 = ofs1,
        .ofs2_addr = lay.ofs2_addr,
        .ofs2 = ofs2,
        .bps0_addr = lay.bps0_addr,
        .bps0 = bps0,
        .pbps0_addr = lay.pbps0_addr,
        .pbps0 = pbps0,
        .iwdt_autostart = (ofs0 & (1 << 1)) == 0,
        .wdt_autostart = (ofs0 & (1 << 17)) == 0,
        .hoco_autostart = (ofs1 & (1 << 8)) == 0,
        .bps_locked_blocks = ~bps0,
        .pbps_locked_blocks = ~pbps0,
        .all_erased = all_erased,
        .idau = .{
            .ns_alias_offset = info.idau_ns_alias_offset,
            .code_base = info.code_nv.base,
            .code_size = info.code_nv.size,
            .sram_base = info.sram_work_area.base,
            .sram_size = info.sram_total_bytes,
            .sau_ctrl = sau_ctrl,
            .sau_enabled = if (sau_ctrl) |v| (v & 1) != 0 else null,
            .sau_allns = if (sau_ctrl) |v| (v & 2) != 0 else null,
            .sau_regions = if (sau_type) |v| @truncate(v & 0xFF) else null,
            .current_secure = if (dscsr) |v| (v & (1 << 16)) != 0 else null,
        },
    };

    if (opts.json) {
        json.writeLine(out, receipt) catch return .err;
    } else {
        out.print(
            "config-area {s} ({s}) read_only=true ofs0=0x{X:0>8} ofs1=0x{X:0>8} bps0=0x{X:0>8} pbps0=0x{X:0>8} all_erased={}\n",
            .{ info.name, info.board_name, ofs0, ofs1, bps0, pbps0, all_erased },
        ) catch return .err;
    }
    return .ok;
}

fn runWrite(
    opts: args.ConfigAreaOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    sink: cmds.ErrSink,
) ExitCode {
    const raw_target = opts.target orelse {
        return sink.fail(.usage, "config-area write", "--target is required");
    };
    const info = target.byName(raw_target) orelse {
        return sink.failFmt(.usage, "config-area write", "unknown target '{s}'", .{raw_target});
    };
    const lay = layoutFor(info.id);
    const resolved = resolveWriteField(lay, opts.field, opts.addr) orelse {
        return sink.fail(.usage, "config-area write", "invalid or unsupported --field/--addr for target");
    };

    var raw_val: [4]u8 = undefined;
    std.mem.writeInt(u32, &raw_val, opts.value.?, .little);
    // Strict write policy: never silently strip config-area writes; require explicit opt-in flags.
    const write_policy = safety.Policy{
        .strip_benign_option_memory = false,
        .allow_option_memory = opts.policy.allow_option_memory,
        .confirm_permanent_otp = opts.policy.confirm_permanent_otp,
    };
    _ = safety.checkWrite(info.id, resolved.addr, &raw_val, write_policy) catch |e| {
        return sink.failFmt(.safety_refused, "config-area write", "safety fence refused 0x{X:0>8} ({s})", .{
            resolved.addr, @errorName(e),
        });
    };

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz, .core = opts.core }) catch |e| {
        return sink.failSession("config-area write", e);
    };
    defer sess.disconnect();

    switch (cmds.verifyTargetIdentity(sess, info, sink)) {
        .ok => {},
        .exit => |code| return code,
    }
    sess.writeMem(resolved.addr, &raw_val) catch |e| return sink.failSession("config-area write", e);

    const is_otp = isPermanentOtpAddr(info.id, resolved.addr);
    if (opts.json) {
        json.writeLine(out, json.ConfigAreaWriteReceipt{
            .status = "OK",
            .target = info.name,
            .board = info.board_name,
            .field = resolved.name,
            .addr = resolved.addr,
            .value = opts.value.?,
            .permanent_otp = is_otp,
        }) catch return .err;
    } else {
        out.print("config-area write {s} {s}@0x{X:0>8} <- 0x{X:0>8}\n", .{
            info.name, resolved.name, resolved.addr, opts.value.?,
        }) catch return .err;
    }
    return .ok;
}

const ResolvedField = struct { name: []const u8, addr: u32 };

fn resolveWriteField(lay: Layout, field: ?[]const u8, addr: ?u32) ?ResolvedField {
    if (field) |f| {
        if (std.ascii.eqlIgnoreCase(f, "ofs0")) return .{ .name = "ofs0", .addr = lay.ofs0_addr };
        if (std.ascii.eqlIgnoreCase(f, "ofs1")) return .{ .name = "ofs1", .addr = lay.ofs1_addr };
        if (std.ascii.eqlIgnoreCase(f, "ofs2")) {
            const a = lay.ofs2_addr orelse return null;
            return .{ .name = "ofs2", .addr = a };
        }
        if (std.ascii.eqlIgnoreCase(f, "bps0")) return .{ .name = "bps0", .addr = lay.bps0_addr };
        if (std.ascii.eqlIgnoreCase(f, "pbps0")) return .{ .name = "pbps0", .addr = lay.pbps0_addr };
        return null;
    }
    if (addr) |a| return .{ .name = "custom", .addr = a };
    return null;
}

fn isPermanentOtpAddr(dev: target.DeviceId, addr: u32) bool {
    for (safety.windowsFor(dev)) |win| {
        if (win.overlap(addr, 4) != null) {
            return win.kind == .permanent_otp or win.kind == .monotonic_arc;
        }
    }
    return false;
}

test "config-area defaults to read-only inspection and gates writes behind option/OTP flags" {
    const alloc = std.testing.allocator;
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err_w: std.Io.Writer.Allocating = .init(alloc);
    defer err_w.deinit();

    // 1. Read-only inspection works across all 4 board aliases.
    for ([_][]const u8{ "ek-ra8d2", "ek-ra8p1", "fpb-ra8e1", "fpb-ra4t1" }) |board| {
        const info = target.byName(board).?;
        var m = mock.MockSession.initDefault(info.id);
        out.clearRetainingCapacity();
        err_w.clearRetainingCapacity();
        const parsed = try args.parse(&.{ "config-area", "--board", board, "--json" });
        try std.testing.expectEqual(ExitCode.ok, run(parsed.config_area, m.session(), &out.writer, &err_w.writer));
        try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"read_only\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"all_erased\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"idau\":{") != null);
    }

    // 2. Write to OFS0 is refused without --allow-option-memory and emits ErrorReceipt JSON.
    var m = mock.MockSession.initDefault(.ra8p1);
    out.clearRetainingCapacity();
    err_w.clearRetainingCapacity();
    const w_refused = try args.parse(&.{
        "config-area", "write", "--board", "ek-ra8p1", "--field", "ofs0", "--value", "0xFFFFFFFD", "--json",
    });
    try std.testing.expectEqual(ExitCode.safety_refused, run(w_refused.config_area, m.session(), &out.writer, &err_w.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"ERROR\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"code\":3") != null);

    // 3. Write to PBPS0 (permanent OTP) still refused with --allow-option-memory alone, succeeds with dual opt-in.
    out.clearRetainingCapacity();
    const w_pbps_blocked = try args.parse(&.{
        "config-area",           "write",  "--board", "ek-ra8p1", "--field", "pbps0", "--value", "0xFFFFFFFE",
        "--allow-option-memory", "--json",
    });
    try std.testing.expectEqual(ExitCode.safety_refused, run(w_pbps_blocked.config_area, m.session(), &out.writer, &err_w.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"ERROR\"") != null);

    out.clearRetainingCapacity();
    const w_pbps_ok = try args.parse(&.{
        "config-area",           "write",                   "--board", "ek-ra8p1", "--field", "pbps0", "--value", "0xFFFFFFFE",
        "--allow-option-memory", "--confirm-permanent-otp", "--json",
    });
    try std.testing.expectEqual(ExitCode.ok, run(w_pbps_ok.config_area, m.session(), &out.writer, &err_w.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"permanent_otp\":true") != null);

    // Verify subsequent read-only inspect reflects locked PBPS bit.
    out.clearRetainingCapacity();
    const rd = try args.parse(&.{ "config-area", "--board", "ek-ra8p1", "--json" });
    try std.testing.expectEqual(ExitCode.ok, run(rd.config_area, m.session(), &out.writer, &err_w.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"pbps_locked_blocks\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"all_erased\":false") != null);
}
