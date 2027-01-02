//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! `ra8_probe fault-dump`: CoreSight post-failure register and fault-status
//! capture for CPU0, CPU1, or all cores (`R0..R12,SP,LR,PC,xPSR`, `MSP/PSP/
//! SPECIAL`, `CFSR,HFSR,DFSR,MMFAR,BFAR,AFSR,SHCSR,CPACR,CCR,DHCSR`).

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

pub fn parseFaultDump(argv: []const []const u8) ParseError!args.FaultDumpOpts {
    var out = args.FaultDumpOpts{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const a = argv[i];
        if (std.mem.eql(u8, a, "--json")) {
            out.json = true;
        } else if (std.mem.eql(u8, a, "--resume")) {
            out.resume_after = true;
        } else if (std.mem.eql(u8, a, "--target") or std.mem.eql(u8, a, "--board")) {
            out.target = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--serial") or std.mem.eql(u8, a, "--probe")) {
            out.serial = try args.nextVal(argv, &i);
        } else if (std.mem.eql(u8, a, "--speed")) {
            out.speed_khz = try args.parseU32(try args.nextVal(argv, &i));
        } else if (std.mem.eql(u8, a, "--core")) {
            const raw = try args.nextVal(argv, &i);
            out.core = swd.fault.CoreSelect.parse(raw) orelse return error.InvalidNumber;
        } else return error.UnknownFlag;
    }
    return out;
}

pub fn run(
    opts: args.FaultDumpOpts,
    sess: sess_mod.ProbeSession,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) ExitCode {
    const sink = cmds.ErrSink{ .out = out, .err_out = err_out, .json = opts.json };
    const hint = if (opts.target) |t| target.byName(t) orelse {
        return sink.failFmt(.usage, "fault-dump", "unknown target '{s}'", .{t});
    } else null;

    _ = sess.connect(.{ .serial = opts.serial, .speed_khz = opts.speed_khz }) catch |e| {
        return sink.failSession("fault-dump", e);
    };
    defer sess.disconnect();

    const health = sess.readInfo(hint) catch null;
    const target_name: ?[]const u8 = if (hint) |h|
        h.name
    else if (health) |h|
        (if (h.identifyTarget()) |d| d.name else null)
    else
        null;

    const dump = sess.faultDump(opts.core, opts.resume_after) catch |e| {
        return sink.failSession("fault-dump", e);
    };

    if (opts.json) {
        return emitJson(out, target_name, &dump);
    }
    return emitText(out, target_name, &dump);
}

fn emitJson(
    out: *std.Io.Writer,
    target_name: ?[]const u8,
    dump: *const sess_mod.FaultDumpResult,
) ExitCode {
    var entries: [2]json.FaultCoreEntry = undefined;
    var flag_bufs: [2][256]u8 = undefined;
    var any_fault = false;

    for (dump.slice(), 0..) |snap, i| {
        const dec = snap.decode();
        if (dec.has_fault) any_fault = true;
        entries[i] = .{
            .core = snap.core_index,
            .cpuid = snap.cpuid,
            .was_halted = snap.was_halted,
            .r0 = snap.r[0],
            .r1 = snap.r[1],
            .r2 = snap.r[2],
            .r3 = snap.r[3],
            .r4 = snap.r[4],
            .r5 = snap.r[5],
            .r6 = snap.r[6],
            .r7 = snap.r[7],
            .r8 = snap.r[8],
            .r9 = snap.r[9],
            .r10 = snap.r[10],
            .r11 = snap.r[11],
            .r12 = snap.r[12],
            .sp = snap.sp,
            .lr = snap.lr,
            .pc = snap.pc,
            .xpsr = snap.xpsr,
            .msp = snap.msp,
            .psp = snap.psp,
            .special = snap.special,
            .dhcsr = snap.dhcsr,
            .demcr = snap.demcr,
            .cfsr = snap.cfsr,
            .hfsr = snap.hfsr,
            .dfsr = snap.dfsr,
            .mmfar = snap.mmfar,
            .bfar = snap.bfar,
            .afsr = snap.afsr,
            .shcsr = snap.shcsr,
            .cpacr = snap.cpacr,
            .ccr = snap.ccr,
            .mmfsr = dec.mmfsr,
            .bfsr = dec.bfsr,
            .ufsr = dec.ufsr,
            .mmfar_valid = dec.mmfar_valid,
            .bfar_valid = dec.bfar_valid,
            .lockup = dec.lockup,
            .has_fault = dec.has_fault,
            .active_exception = dec.active_exception,
            .flags = snap.formatFlags(&flag_bufs[i]),
        };
    }

    json.writeLine(out, json.FaultDumpReceipt{
        .status = if (any_fault) "FAULT" else "OK",
        .target = target_name,
        .core_count = dump.count,
        .cores = entries[0..dump.count],
    }) catch return .err;
    return .ok;
}

fn emitText(
    out: *std.Io.Writer,
    target_name: ?[]const u8,
    dump: *const sess_mod.FaultDumpResult,
) ExitCode {
    out.print("fault-dump target={s} cores={d}\n", .{ target_name orelse "unknown", dump.count }) catch return .err;
    for (dump.slice()) |snap| {
        var fbuf: [256]u8 = undefined;
        const flags = snap.formatFlags(&fbuf);
        out.print(
            "core{d} cpuid=0x{X:0>8} pc=0x{X:0>8} lr=0x{X:0>8} sp=0x{X:0>8} xpsr=0x{X:0>8}\n",
            .{ snap.core_index, snap.cpuid, snap.pc, snap.lr, snap.sp, snap.xpsr },
        ) catch return .err;
        out.print(
            "  r0=0x{X:0>8} r1=0x{X:0>8} r2=0x{X:0>8} r3=0x{X:0>8} r4=0x{X:0>8} r5=0x{X:0>8} r6=0x{X:0>8}\n",
            .{ snap.r[0], snap.r[1], snap.r[2], snap.r[3], snap.r[4], snap.r[5], snap.r[6] },
        ) catch return .err;
        out.print(
            "  r7=0x{X:0>8} r8=0x{X:0>8} r9=0x{X:0>8} r10=0x{X:0>8} r11=0x{X:0>8} r12=0x{X:0>8} msp=0x{X:0>8} psp=0x{X:0>8}\n",
            .{ snap.r[7], snap.r[8], snap.r[9], snap.r[10], snap.r[11], snap.r[12], snap.msp, snap.psp },
        ) catch return .err;
        out.print(
            "  cfsr=0x{X:0>8} hfsr=0x{X:0>8} dfsr=0x{X:0>8} mmfar=0x{X:0>8} bfar=0x{X:0>8} afsr=0x{X:0>8}\n",
            .{ snap.cfsr, snap.hfsr, snap.dfsr, snap.mmfar, snap.bfar, snap.afsr },
        ) catch return .err;
        out.print(
            "  shcsr=0x{X:0>8} cpacr=0x{X:0>8} ccr=0x{X:0>8} dhcsr=0x{X:0>8} flags={s}\n",
            .{ snap.shcsr, snap.cpacr, snap.ccr, snap.dhcsr, flags },
        ) catch return .err;
    }
    return .ok;
}

test "parseFaultDump parses target, core selector, resume, and json flags" {
    const def = try parseFaultDump(&.{});
    try std.testing.expectEqual(swd.fault.CoreSelect.all, def.core);
    try std.testing.expect(!def.json and !def.resume_after);

    const c1 = try parseFaultDump(&.{ "--target", "ra8d2", "--core", "1", "--resume", "--json" });
    try std.testing.expectEqualStrings("ra8d2", c1.target.?);
    try std.testing.expectEqual(swd.fault.CoreSelect.cpu1, c1.core);
    try std.testing.expect(c1.resume_after and c1.json);

    try std.testing.expectError(error.InvalidNumber, parseFaultDump(&.{ "--core", "2" }));
}

test "fault-dump emits decoded JSON and text receipts for single and dual cores" {
    const alloc = std.testing.allocator;
    var m = mock.MockSession.initDefault(.ra8d2);
    m.fault_snaps[0].pc = 0x0200_4444;
    m.fault_snaps[0].cfsr = (1 << 1) | (1 << 7); // DACCVIOL | MMARVALID
    m.fault_snaps[0].mmfar = 0x0000_0000;
    m.fault_snaps[0].hfsr = 1 << 30;
    m.fault_snaps[1].pc = 0x0208_1000;

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err_w: std.Io.Writer.Allocating = .init(alloc);
    defer err_w.deinit();

    const parsed = try args.parse(&.{ "fault-dump", "--target", "ra8d2", "--core", "all", "--json" });
    try std.testing.expectEqual(ExitCode.ok, run(parsed.fault_dump, m.session(), &out.writer, &err_w.writer));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"FAULT\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"core_count\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "DACCVIOL") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "HFSR.FORCED") != null);
}
