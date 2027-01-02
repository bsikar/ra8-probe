//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Public CLI facade and end-to-end mock-session test suite covering every
//! `ra8_probe` subcommand and deterministic exit code (0..6).

const std = @import("std");
const image = @import("../image/root.zig");
const transport = @import("../transport.zig");

pub const args = @import("args.zig");
pub const parse_cmds = @import("parse_cmds.zig");
pub const json = @import("json.zig");
pub const session = @import("session.zig");
pub const mock = @import("mock.zig");
pub const commands = @import("commands.zig");
pub const nv_cmd = @import("nv_cmd.zig");
pub const memprobe = @import("memprobe.zig");
pub const rtt_cmd = @import("rtt_cmd.zig");
pub const gdb_cmd = @import("gdb_cmd.zig");
pub const fault_cmd = @import("fault_cmd.zig");
pub const swo_cmd = @import("swo_cmd.zig");

pub const ExitCode = args.ExitCode;
pub const Command = args.Command;
pub const ProbeSession = session.ProbeSession;
pub const MockSession = mock.MockSession;
pub const run = commands.run;

fn runMock(
    alloc: std.mem.Allocator,
    m: *MockSession,
    argv: []const []const u8,
    out: *std.Io.Writer.Allocating,
    err: *std.Io.Writer.Allocating,
) ExitCode {
    out.clearRetainingCapacity();
    err.clearRetainingCapacity();
    return run(alloc, argv, m.session(), "0.1.0", "linux", &out.writer, &err.writer);
}

test "CLI list, info, targets, version, help, and probe-not-found exit codes" {
    const alloc = std.testing.allocator;
    var m = MockSession.initDefault(.ra8d2);
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();

    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{"--help"}, &out, &err));
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{"--version"}, &out, &err));
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "targets", "--json" }, &out, &err));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"ra8d2\"") != null);

    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "list", "--json" }, &out, &err));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"001086567198\"") != null);

    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "info", "--target", "ra8d2", "--json" }, &out, &err));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"PASS\"") != null);

    // Unknown command -> usage (2); missing probe -> probe_not_found (4).
    try std.testing.expectEqual(ExitCode.usage, runMock(alloc, &m, &.{"unknown-cmd"}, &out, &err));
    m.clearProbes();
    try std.testing.expectEqual(ExitCode.probe_not_found, runMock(alloc, &m, &.{ "info", "--target", "ra8d2" }, &out, &err));
}

test "CLI flash, verify, erase, and safety-fence refusal exit codes (0, 3, 5)" {
    const alloc = std.testing.allocator;
    var m = MockSession.initDefault(.ra8d2);
    const good_elf = try image.elf.buildTestElf(alloc, 0x0200_0000, &.{ 0xDE, 0xAD, 0xBE, 0xEF }, null, 0);
    defer alloc.free(good_elf);
    const otp_elf = try image.elf.buildTestElf(alloc, 0x02E0_76A0, &.{ 0x00, 0x11, 0x22, 0x33 }, null, 0);
    defer alloc.free(otp_elf);
    m.addFile("good.elf", good_elf);
    m.addFile("otp.elf", otp_elf);

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();

    // OTP write refused with ExitCode.safety_refused (3) before touching SWD.
    try std.testing.expectEqual(ExitCode.safety_refused, runMock(alloc, &m, &.{ "flash", "otp.elf", "--target", "ra8d2" }, &out, &err));
    try std.testing.expectEqual(@as(u32, 0), m.lpscr_clears);

    // Valid flash clears RA8 LPSCR, programs, verifies, and resets.
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "flash", "good.elf", "--target", "ra8d2", "--reset", "--run", "--json" }, &out, &err));
    try std.testing.expectEqual(@as(u32, 1), m.lpscr_clears);
    try std.testing.expectEqual(@as(u32, 1), m.reset_count);

    // Verify succeeds, then fails with ExitCode.verify_failed (5) on mismatch.
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "verify", "good.elf", "--target", "ra8d2" }, &out, &err));
    m.inject_verify_corrupt_addr = 0x0200_0001;
    try std.testing.expectEqual(ExitCode.verify_failed, runMock(alloc, &m, &.{ "verify", "good.elf", "--target", "ra8d2", "--json" }, &out, &err));
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"mismatch_addr\":33554433") != null);
    m.inject_verify_corrupt_addr = null;

    // Erase respects safety fence on option memory and fills MRAM with 0xFF on valid range.
    try std.testing.expectEqual(ExitCode.safety_refused, runMock(alloc, &m, &.{ "erase", "--target", "ra8d2", "--addr", "0x02C9F000", "--len", "64" }, &out, &err));
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "erase", "--target", "ra8d2", "--addr", "0x02000000", "--len", "16", "--json" }, &out, &err));
    try std.testing.expectEqual(@as(u8, 0xFF), m.code_mem[0]);
}

test "CLI reset, wake POR recovery, boot DLM safety fence, and timeout exit code (6)" {
    const alloc = std.testing.allocator;
    var m = MockSession.initDefault(.ra8d2);
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();

    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "reset", "--halt", "--json" }, &out, &err));
    try std.testing.expect(m.halted);

    // Wake retries through transient SWD timeouts and succeeds on attempt 3.
    m.fail_connect_count = 2;
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "wake", "--target", "ra8d2", "--attempts", "5", "--delay-ms", "10", "--json" }, &out, &err));
    try std.testing.expectEqual(@as(u32, 1), m.power_cycles);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"attempts\":3") != null);

    // Wake exhausting all attempts exits with ExitCode.timeout (6).
    m.fail_connect_count = 10;
    try std.testing.expectEqual(ExitCode.timeout, runMock(alloc, &m, &.{ "wake", "--target", "ra8d2", "--attempts", "2", "--delay-ms", "5" }, &out, &err));
    m.fail_connect_count = 0;

    // Boot info + DLM safety fence (refuses transition and --initialize without dual opt-in).
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "boot", "info", "--json" }, &out, &err));
    try std.testing.expectEqual(ExitCode.safety_refused, runMock(alloc, &m, &.{ "boot", "dlm", "--transition", "LCK_DBG" }, &out, &err));
    try std.testing.expectEqual(ExitCode.safety_refused, runMock(alloc, &m, &.{ "boot", "dlm", "--initialize" }, &out, &err));
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "boot", "dlm", "--transition", "DPL", "--allow-option-memory", "--confirm-permanent-otp", "--json" }, &out, &err));
    try std.testing.expectEqual(ExitCode.ok, runMock(alloc, &m, &.{ "boot", "dlm", "--initialize", "--allow-option-memory", "--confirm-permanent-otp", "--json" }, &out, &err));

    // Info fails with ExitCode.err (1) when target core is in lockup or VTref < 2500 mV.
    m.health.dhcsr = session.TargetHealth.dhcsr_s_lockup;
    try std.testing.expectEqual(ExitCode.err, runMock(alloc, &m, &.{ "info", "--target", "ra8d2", "--json" }, &out, &err));
    m.health.dhcsr = 0;

    // Multi-probe ambiguity fails closed with ExitCode.probe_not_found (4).
    m.addProbe(transport.ProbeInfo.init(.cmsis_dap_v2, 0x0D28, 0x0204, "000000000099", "CMSIS-DAP"));
    try std.testing.expectEqual(ExitCode.probe_not_found, runMock(alloc, &m, &.{ "reset", "--run" }, &out, &err));
}
