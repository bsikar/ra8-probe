//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Deterministic JSON receipt and response schemas matching `ra8-emulator`
//! `hil memprobe`, `find_jlink.sh`, and `post_run_check.py --mode swd`.

const std = @import("std");

pub const ProbeEntry = struct {
    vid: []const u8,
    pid: []const u8,
    serial: []const u8,
    transport: []const u8,
    product: []const u8,
    vcom_path: ?[]const u8,
};

pub const ListReceipt = struct {
    status: []const u8,
    count: usize,
    probes: []const ProbeEntry,
};

pub const InfoReceipt = struct {
    status: []const u8,
    target: ?[]const u8,
    vtref_mv: ?u16,
    dpidr: u32,
    cpuid: u32,
    dhcsr: u32,
    core: u8 = 0,
    lockup: bool,
    halted: bool,
    pnr: ?[]const u8,
};

pub const FlashReceipt = struct {
    status: []const u8,
    target: []const u8,
    format: []const u8,
    sha256: []const u8,
    segments: usize,
    bytes: usize,
    stripped_segments: usize,
    stripped_bytes: usize,
    verified: bool,
    reset: bool,
    running: bool,
};

pub const VerifyReceipt = struct {
    status: []const u8,
    target: []const u8,
    segments: usize,
    bytes: usize,
    mismatch_addr: ?u32 = null,
    expected: ?u8 = null,
    actual: ?u8 = null,
};

pub const EraseReceipt = struct {
    status: []const u8,
    target: []const u8,
    kind: []const u8,
    addr: u32,
    bytes: u32,
};

/// Exact JSON receipt schema matching `ra8-emulator hil memprobe`.
pub const MemprobeReceipt = struct {
    status: []const u8,
    board: []const u8,
    serial: u64,
    cpuid: u32,
    elf_sha256: []const u8,
    symbol: []const u8,
    addr: u32,
    before: u32,
    after: u32,
    delta: u32,
    min_advance: u32,
    flashed_segments: usize,
    skipped_option_segments: usize,
    failure_symbol: ?[]const u8 = null,
    failure_before: ?u32 = null,
    failure_after: ?u32 = null,
    failure_delta: ?u32 = null,
};

pub const Mem32Receipt = struct {
    status: []const u8,
    op: []const u8,
    addr: u32,
    words: []const u32,
};

pub const ResetReceipt = struct {
    status: []const u8,
    halted: bool,
    mode: []const u8 = "sysresetreq",
    core: u8 = 0,
};

pub const WakeReceipt = struct {
    status: []const u8,
    target: []const u8,
    attempts: u32,
    lpscr_cleared: bool,
    flashed_recovery: bool,
};

pub const RttReceipt = struct {
    status: []const u8,
    mode: []const u8,
    target: []const u8,
    addr: u32,
    core: u8 = 0,
    bytes_read: usize,
    bytes_sent: usize = 0,
    streamed: bool = false,
    overwritten: bool,
    elapsed_ms: u64,
    text: []const u8,
};

pub const RttStreamChunk = struct {
    event: []const u8 = "data",
    channel: u32,
    bytes: usize,
    text: []const u8,
};

pub const FaultCoreEntry = struct {
    core: u8,
    cpuid: u32,
    was_halted: bool,
    r0: u32,
    r1: u32,
    r2: u32,
    r3: u32,
    r4: u32,
    r5: u32,
    r6: u32,
    r7: u32,
    r8: u32,
    r9: u32,
    r10: u32,
    r11: u32,
    r12: u32,
    sp: u32,
    lr: u32,
    pc: u32,
    xpsr: u32,
    msp: u32,
    psp: u32,
    special: u32,
    dhcsr: u32,
    demcr: u32,
    cfsr: u32,
    hfsr: u32,
    dfsr: u32,
    mmfar: u32,
    bfar: u32,
    afsr: u32,
    shcsr: u32,
    cpacr: u32,
    ccr: u32,
    mmfsr: u8,
    bfsr: u8,
    ufsr: u16,
    mmfar_valid: bool,
    bfar_valid: bool,
    lockup: bool,
    has_fault: bool,
    active_exception: u9,
    flags: []const u8,
};

pub const FaultDumpReceipt = struct {
    status: []const u8,
    target: ?[]const u8,
    core_count: u8,
    cores: []const FaultCoreEntry,
};

pub const SwoReceipt = struct {
    status: []const u8,
    target: []const u8,
    core: u8 = 0,
    cpu_hz: u32,
    baud_hz: u32,
    acpr: u16,
    port: ?u5 = null,
    raw_bytes: usize,
    bytes_decoded: usize,
    packets: u64,
    overflows: u64,
    elapsed_ms: u64,
    text: []const u8,
};

pub const BootReceipt = struct {
    status: []const u8,
    action: []const u8,
    target: ?[]const u8,
    dlm_state: ?[]const u8 = null,
    security_flags: ?u32 = null,
    idau_boundary: ?u32 = null,
    bytes: ?usize = null,
};

pub const GdbReceipt = struct {
    status: []const u8,
    target: []const u8,
    host: []const u8,
    port: u16,
    serial: []const u8,
};

pub const TargetEntry = struct {
    id: []const u8,
    board: []const u8,
    part_number: []const u8,
    cores: u8,
    nv_kind: []const u8,
    code_base: u32,
    code_size: u32,
    sram_base: u32,
    sram_size: u32,
};

pub const ConfigAreaIdau = struct {
    ns_alias_offset: ?u32 = null,
    code_base: u32,
    code_size: u32,
    sram_base: u32,
    sram_size: u32,
    sau_ctrl: ?u32 = null,
    sau_enabled: ?bool = null,
    sau_allns: ?bool = null,
    sau_regions: ?u8 = null,
    current_secure: ?bool = null,
};

pub const ConfigAreaReceipt = struct {
    status: []const u8,
    target: []const u8,
    board: []const u8,
    read_only: bool = true,
    ofs0_addr: u32,
    ofs0: u32,
    ofs1_addr: u32,
    ofs1: u32,
    ofs2_addr: ?u32 = null,
    ofs2: ?u32 = null,
    bps0_addr: u32,
    bps0: u32,
    pbps0_addr: u32,
    pbps0: u32,
    iwdt_autostart: bool,
    wdt_autostart: bool,
    hoco_autostart: bool,
    bps_locked_blocks: u32,
    pbps_locked_blocks: u32,
    all_erased: bool,
    idau: ConfigAreaIdau,
};

pub const ConfigAreaWriteReceipt = struct {
    status: []const u8,
    target: []const u8,
    board: []const u8,
    field: []const u8,
    addr: u32,
    value: u32,
    permanent_otp: bool,
};

pub const ErrorReceipt = struct {
    status: []const u8 = "ERROR",
    code: u8,
    reason: []const u8,
};

/// Write `value` as single-line deterministic JSON followed by `\n`.
pub fn writeLine(writer: *std.Io.Writer, value: anytype) !void {
    try std.json.Stringify.value(value, .{ .emit_null_optional_fields = false }, writer);
    try writer.writeByte('\n');
}

/// Format a 32-byte SHA-256 digest as 64 lowercase hexadecimal ASCII characters.
pub fn formatSha256(digest: [32]u8, out: *[64]u8) []const u8 {
    const digits = "0123456789abcdef";
    for (digest, 0..) |byte, i| {
        out[i * 2] = digits[byte >> 4];
        out[i * 2 + 1] = digits[byte & 0x0F];
    }
    return out[0..64];
}

/// Format a 16-bit USB VID/PID as 4 lowercase hex digits (`1366`).
pub fn formatHex16(val: u16, out: *[4]u8) []const u8 {
    return std.fmt.bufPrint(out, "{x:0>4}", .{val}) catch unreachable;
}

test "writeLine serializes MemprobeReceipt with exact schema fields" {
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();

    var sha_buf: [64]u8 = undefined;
    const sha = formatSha256(@splat(0xAB), &sha_buf);
    const rec = MemprobeReceipt{
        .status = "PASS",
        .board = "ek-ra8d2",
        .serial = 1086567198,
        .cpuid = 0x411F_D231,
        .elf_sha256 = sha,
        .symbol = "g_blink_tick",
        .addr = 0x2200_0010,
        .before = 10,
        .after = 20,
        .delta = 10,
        .min_advance = 5,
        .flashed_segments = 1,
        .skipped_option_segments = 1,
    };
    try writeLine(&out.writer, rec);
    const text = out.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "\"status\":\"PASS\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"board\":\"ek-ra8d2\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"skipped_option_segments\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"failure_symbol\"") == null);
    try std.testing.expectEqual(@as(u8, '\n'), text[text.len - 1]);
}
