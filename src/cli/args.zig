//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! CLI subcommand option types, deterministic exit codes, usage text, and
//! top-level command parser for `ra8_probe`.

const std = @import("std");
const config_area_cmd = @import("config_area_cmd.zig");
const fault_cmd = @import("fault_cmd.zig");
const gdb_cmd = @import("gdb_cmd.zig");
const image = @import("../image/root.zig");
const parse_cmds = @import("parse_cmds.zig");
const safety = @import("../safety.zig");
const swd = @import("../swd/root.zig");
const swo_cmd = @import("swo_cmd.zig");

/// Deterministic CLI process exit codes across all `ra8_probe` subcommands.
pub const ExitCode = enum(u8) {
    ok = 0,
    err = 1,
    usage = 2,
    safety_refused = 3,
    probe_not_found = 4,
    verify_failed = 5,
    timeout = 6,

    pub fn code(self: ExitCode) u8 {
        return @backingInt(self);
    }
};

pub const ParseError = error{
    UnknownCommand,
    UnknownFlag,
    MissingValue,
    MissingRequired,
    InvalidNumber,
    InvalidFormat,
    InvalidAction,
};

pub const ListOpts = struct { json: bool = false };
pub const TargetsOpts = struct { json: bool = false };

pub const InfoOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 4000,
    min_vtref_mv: u16 = 2500,
    core: u8 = 0,
    json: bool = false,
};

pub const FlashOpts = struct {
    path: []const u8,
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    addr: ?u32 = null,
    format: ?image.Format = null,
    verify: bool = true,
    reset: bool = false,
    run: bool = false,
    halt: bool = false,
    reset_mode: swd.types.ResetMode = .sysresetreq,
    policy: safety.Policy = .{},
    json: bool = false,
};

pub const VerifyOpts = struct {
    path: []const u8,
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 4000,
    addr: ?u32 = null,
    format: ?image.Format = null,
    policy: safety.Policy = .{},
    json: bool = false,
};

pub const EraseOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    addr: ?u32 = null,
    len: ?u32 = null,
    chip: bool = true,
    data_flash: bool = false,
    policy: safety.Policy = .{},
    json: bool = false,
};

pub const MemprobePoll = struct {
    elf: []const u8,
    symbol: []const u8,
    min_advance: u32 = 5,
    seconds: u32 = 3,
    failure_symbol: ?[]const u8 = null,
    max_failure_advance: u32 = 0,
    no_flash: bool = false,
    lease_hook: ?[]const u8 = null,
    lease_token: ?[]const u8 = null,
};

pub const MemprobeMode = union(enum) {
    read32: struct { addr: u32, words: u32 = 1 },
    write32: struct { addr: u32, value: u32 },
    poll: MemprobePoll,
};

pub const MemprobeOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    core: u8 = 0,
    policy: safety.Policy = .{},
    json: bool = true,
    mode: MemprobeMode,
};

pub const ResetOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 4000,
    core: u8 = 0,
    halt: bool = false,
    reset_mode: swd.types.ResetMode = .sysresetreq,
    json: bool = false,
};

pub const WakeOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    attempts: u32 = 30,
    delay_ms: u32 = 200,
    elf: ?[]const u8 = null,
    power_cycle: bool = true,
    reset_mode: swd.types.ResetMode = .connect_under_reset,
    policy: safety.Policy = .{},
    json: bool = false,
};

pub const RttOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 4000,
    core: u8 = 0,
    elf: ?[]const u8 = null,
    channel: u32 = 0,
    down_channel: u32 = 0,
    channels: [8]u32 = @splat(0),
    channel_count: u8 = 0,
    cb_addr: ?u32 = null,
    buf_symbol: ?[]const u8 = null,
    buf_bytes: u32 = 128,
    until_pattern: ?[]const u8 = null,
    negative_pattern: ?[]const u8 = null,
    send_text: ?[]const u8 = null,
    timeout_ms: u32 = 10_000,
    poll_ms: u32 = 20,
    flash_before: bool = false,
    short_ok: bool = false,
    stream: bool = false,
    json: bool = false,
};

pub const FaultDumpOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    core: swd.fault.CoreSelect = .all,
    resume_after: bool = false,
    json: bool = false,
};

pub const SwoOpts = struct {
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 4000,
    core: u8 = 0,
    cpu_hz: ?u32 = null,
    baud_hz: u32 = 2_000_000,
    port: ?u5 = 0,
    uart_path: ?[]const u8 = null,
    until_pattern: ?[]const u8 = null,
    timeout_ms: u32 = 5_000,
    stream: bool = false,
    raw: bool = false,
    json: bool = false,
};

pub const BootAction = enum { info, dlm, flash, erase };

pub const BootOpts = struct {
    action: BootAction,
    target: ?[]const u8 = null,
    port: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    baud: u32 = 115_200,
    path: ?[]const u8 = null,
    addr: ?u32 = null,
    len: ?u32 = null,
    initialize: bool = false,
    transition: ?[]const u8 = null,
    policy: safety.Policy = .{},
    json: bool = false,
};

pub const ConfigAreaAction = enum { read, write };

pub const ConfigAreaOpts = struct {
    action: ConfigAreaAction = .read,
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    core: u8 = 0,
    field: ?[]const u8 = null,
    addr: ?u32 = null,
    value: ?u32 = null,
    policy: safety.Policy = .{},
    json: bool = false,
};

pub const GdbOpts = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 2331,
    target: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    once: bool = false,
    policy: safety.Policy = .{},
    json: bool = false,
};

pub const Command = union(enum) {
    help,
    version,
    targets: TargetsOpts,
    list: ListOpts,
    info: InfoOpts,
    flash: FlashOpts,
    verify: VerifyOpts,
    erase: EraseOpts,
    memprobe: MemprobeOpts,
    reset: ResetOpts,
    wake: WakeOpts,
    rtt: RttOpts,
    boot: BootOpts,
    gdb: GdbOpts,
    fault_dump: FaultDumpOpts,
    swo: SwoOpts,
    config_area: ConfigAreaOpts,
};

pub const usage_text =
    \\ra8_probe -- SWD debugger, MRAM/flash programmer, ROM boot, and RTT tool for Renesas RA MCUs
    \\
    \\Usage: ra8_probe <command> [options]
    \\
    \\Commands:
    \\  list        Enumerate attached debug/boot probes (VID:PID, serial, transport, VCOM)
    \\  info        Read-only non-halting health check (--core 0|1, VTref, DPIDR, CPUID, PNR)
    \\  fault-dump  Capture Cortex-M85/M33 core & CoreSight fault registers (--core 0|1|all)
    \\  flash       Program .elf/.hex/.bin image (MRAM/FACI/OSPI-B) with safety fence
    \\  verify      Byte-exact readback verification against target memory
    \\  erase       Code MRAM 0xFF fill, Flash, or OSPI-B erase with safety fence
    \\  memprobe    read32/write32 or ELF symbol counter polling (--core 0|1)
    \\  reset       Reset target (--halt|--run, --reset-mode sysresetreq|nsrst|connect-under-reset)
    \\  wake        Deep Software Standby POR recovery loop with LPSCR clear
    \\  rtt         Live non-halting SEGGER RTT scrape (--stream, --send, --core 0|1)
    \\  swo         TPIU/ITM SWO trace capture (--baud, --port, --uart, --stream)
    \\  boot        USB-CDC / SCI ROM bootloader (info, dlm, flash, erase)
    \\  gdb         Multi-core GDB RSP server (default 127.0.0.1:2331)
    \\  config-area Inspect OFS0/1/2, BPS/PBPS, and IDAU boundaries (read-only default)
    \\  targets     List supported Renesas RA targets from ra8_target_model
    \\  --version   Print version and host OS
    \\  --help      Show this help text
    \\
;

/// Parse CLI arguments (excluding argv[0]). Empty arguments return `.help`.
pub fn parse(argv: []const []const u8) ParseError!Command {
    if (argv.len == 0) return .help;
    const cmd = argv[0];
    const rest = argv[1..];
    if (isHelpFlag(cmd) or std.mem.eql(u8, cmd, "help")) return .help;
    if (std.mem.eql(u8, cmd, "-V") or std.mem.eql(u8, cmd, "--version") or std.mem.eql(u8, cmd, "version")) {
        return .version;
    }
    if (hasHelp(rest)) return .help;
    if (std.mem.eql(u8, cmd, "targets")) return .{ .targets = try parseJsonOnly(TargetsOpts, rest) };
    if (std.mem.eql(u8, cmd, "list")) return .{ .list = try parseJsonOnly(ListOpts, rest) };
    if (std.mem.eql(u8, cmd, "info") or std.mem.eql(u8, cmd, "health")) return .{ .info = try parse_cmds.parseInfo(rest) };
    if (std.mem.eql(u8, cmd, "flash")) return .{ .flash = try parse_cmds.parseFlash(rest) };
    if (std.mem.eql(u8, cmd, "verify")) return .{ .verify = try parse_cmds.parseVerify(rest) };
    if (std.mem.eql(u8, cmd, "erase")) return .{ .erase = try parse_cmds.parseErase(rest) };
    if (std.mem.eql(u8, cmd, "memprobe")) return .{ .memprobe = try parse_cmds.parseMemprobe(rest) };
    if (std.mem.eql(u8, cmd, "reset")) return .{ .reset = try parse_cmds.parseReset(rest) };
    if (std.mem.eql(u8, cmd, "wake") or std.mem.eql(u8, cmd, "recover-por")) return .{ .wake = try parse_cmds.parseWake(rest) };
    if (std.mem.eql(u8, cmd, "rtt")) return .{ .rtt = try parse_cmds.parseRtt(rest) };
    if (std.mem.eql(u8, cmd, "boot")) return .{ .boot = try parse_cmds.parseBoot(rest) };
    if (std.mem.eql(u8, cmd, "gdb")) return .{ .gdb = try gdb_cmd.parseGdb(rest) };
    if (std.mem.eql(u8, cmd, "fault-dump") or std.mem.eql(u8, cmd, "fault")) return .{ .fault_dump = try fault_cmd.parseFaultDump(rest) };
    if (std.mem.eql(u8, cmd, "swo")) return .{ .swo = try swo_cmd.parseSwo(rest) };
    if (std.mem.eql(u8, cmd, "config-area")) return .{ .config_area = try config_area_cmd.parseConfigArea(rest) };
    return error.UnknownCommand;
}

/// True when `argv` requested JSON output (used to emit `ErrorReceipt` on parse errors).
pub fn argvWantsJson(argv: []const []const u8) bool {
    var saw_json = false;
    var saw_text = false;
    for (argv) |a| {
        if (std.mem.eql(u8, a, "--json")) saw_json = true;
        if (std.mem.eql(u8, a, "--text")) saw_text = true;
    }
    if (saw_json) return true;
    if (argv.len > 0 and std.mem.eql(u8, argv[0], "memprobe") and !saw_text) return true;
    return false;
}

pub fn applyPolicyFlag(policy: *safety.Policy, flag: []const u8) bool {
    if (std.mem.eql(u8, flag, "--strip-option-memory")) {
        policy.strip_benign_option_memory = true;
        return true;
    }
    if (std.mem.eql(u8, flag, "--no-strip-option-memory")) {
        policy.strip_benign_option_memory = false;
        return true;
    }
    if (std.mem.eql(u8, flag, "--allow-option-memory")) {
        policy.allow_option_memory = true;
        return true;
    }
    if (std.mem.eql(u8, flag, "--confirm-permanent-otp")) {
        policy.confirm_permanent_otp = true;
        return true;
    }
    return false;
}

pub fn parseFormat(raw: []const u8) ParseError!image.Format {
    if (std.ascii.eqlIgnoreCase(raw, "elf")) return .elf;
    if (std.ascii.eqlIgnoreCase(raw, "hex") or std.ascii.eqlIgnoreCase(raw, "ihex")) return .ihex;
    if (std.ascii.eqlIgnoreCase(raw, "bin")) return .bin;
    return error.InvalidFormat;
}

pub fn parseU32(raw: []const u8) ParseError!u32 {
    if (raw.len == 0) return error.InvalidNumber;
    if (std.mem.startsWith(u8, raw, "0x") or std.mem.startsWith(u8, raw, "0X")) {
        return std.fmt.parseInt(u32, raw[2..], 16) catch return error.InvalidNumber;
    }
    return std.fmt.parseInt(u32, raw, 10) catch return error.InvalidNumber;
}

pub fn parseCoreIndex(raw: []const u8) ParseError!u8 {
    if (std.mem.eql(u8, raw, "0") or std.ascii.eqlIgnoreCase(raw, "cpu0")) return 0;
    if (std.mem.eql(u8, raw, "1") or std.ascii.eqlIgnoreCase(raw, "cpu1")) return 1;
    return error.InvalidNumber;
}

pub fn parseResetMode(raw: []const u8) ParseError!swd.types.ResetMode {
    return swd.types.ResetMode.parse(raw) orelse error.InvalidFormat;
}

pub fn nextVal(args: []const []const u8, idx: *usize) ParseError![]const u8 {
    if (idx.* + 1 >= args.len) return error.MissingValue;
    idx.* += 1;
    if (args[idx.*].len == 0) return error.MissingValue;
    return args[idx.*];
}

fn parseJsonOnly(comptime T: type, argv: []const []const u8) ParseError!T {
    var out = T{};
    for (argv) |a| {
        if (std.mem.eql(u8, a, "--json")) out.json = true else return error.UnknownFlag;
    }
    return out;
}

fn isHelpFlag(tok: []const u8) bool {
    return std.mem.eql(u8, tok, "-h") or std.mem.eql(u8, tok, "--help");
}

fn hasHelp(args: []const []const u8) bool {
    for (args) |a| {
        if (isHelpFlag(a)) return true;
    }
    return false;
}

test "parse dispatches top-level commands, help, version, and rejects unknown" {
    try std.testing.expectEqual(Command.help, try parse(&.{}));
    try std.testing.expectEqual(Command.help, try parse(&.{ "flash", "--help" }));
    try std.testing.expectEqual(Command.version, try parse(&.{"--version"}));
    try std.testing.expectEqual(@as(u32, 0x0200_0000), try parseU32("0x02000000"));
    try std.testing.expectEqual(@as(u32, 4000), try parseU32("4000"));
    try std.testing.expectError(error.UnknownCommand, parse(&.{"bogus"}));
}
