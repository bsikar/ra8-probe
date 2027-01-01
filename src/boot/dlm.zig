//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Device Lifecycle Management (DLM) state decoder, IDAU boundary structures,
//! and strict lockout / Option-Setting / OTP write-protection guards.

const std = @import("std");

/// Renesas RA Device Lifecycle Management (DLM) state codes.
pub const DlmState = enum(u8) {
    cm = 0x01,
    ssd = 0x02,
    nsecsd = 0x03,
    dpl = 0x04,
    lck_dbg = 0x05,
    lck_boot = 0x06,
    rma_req = 0x07,
    rma_ack = 0x08,
    oem_pl2 = 0x10,
    oem_pl1 = 0x11,
    oem_pl0 = 0x12,
    _,

    pub fn label(self: DlmState) []const u8 {
        return switch (self) {
            .cm => "CM",
            .ssd => "SSD",
            .nsecsd => "NSECSD",
            .dpl => "DPL",
            .lck_dbg => "LCK_DBG",
            .lck_boot => "LCK_BOOT",
            .rma_req => "RMA_REQ",
            .rma_ack => "RMA_ACK",
            .oem_pl2 => "OEM_PL2",
            .oem_pl1 => "OEM_PL1",
            .oem_pl0 => "OEM_PL0",
            _ => "UNKNOWN",
        };
    }

    /// True if this state restricts or permanently disables debug/boot interfaces.
    /// Fails closed (returns true) for unrecognized raw state bytes.
    pub fn isLocked(self: DlmState) bool {
        return switch (self) {
            .cm, .ssd, .nsecsd, .oem_pl2, .oem_pl1 => false,
            else => true,
        };
    }

    /// True if transitioning into this state can permanently disable debug or boot
    /// access without valid OEM/RMA keys. Fails closed on unrecognized state codes.
    pub fn isIrreversibleTarget(self: DlmState) bool {
        return switch (self) {
            .cm, .ssd, .nsecsd, .oem_pl2, .oem_pl1 => false,
            else => true,
        };
    }

    /// True if standard serial/USB boot programming is generally permitted.
    pub fn allowsBootInterface(self: DlmState) bool {
        return self != .lck_boot;
    }
};

/// Security flags returned by Status (`0x38`) and Read Configuration (`0x3C`).
pub const SecurityFlags = struct {
    raw: u8,
    serial_prog_disabled: bool,
    code_protected: bool,
    data_protected: bool,
    debug_disabled: bool,
    id_auth_required: bool,

    pub fn fromByte(raw: u8) SecurityFlags {
        return .{
            .raw = raw,
            .serial_prog_disabled = (raw & 0x01) != 0,
            .code_protected = (raw & 0x02) != 0,
            .data_protected = (raw & 0x04) != 0,
            .debug_disabled = (raw & 0x08) != 0,
            .id_auth_required = (raw & 0x10) != 0,
        };
    }
};

/// TrustZone IDAU memory partition sizes reported by Read Configuration (`0x3C`).
pub const IdauBoundaries = struct {
    code_secure_bytes: u32,
    code_nsc_bytes: u32,
    data_secure_bytes: u32,
    sram_secure_bytes: u32,
    sram_nsc_bytes: u32,

    pub const wire_len: usize = 20;

    pub fn parse(bytes: []const u8) error{InvalidLength}!IdauBoundaries {
        if (bytes.len < wire_len) return error.InvalidLength;
        return .{
            .code_secure_bytes = std.mem.readInt(u32, bytes[0..4], .big),
            .code_nsc_bytes = std.mem.readInt(u32, bytes[4..8], .big),
            .data_secure_bytes = std.mem.readInt(u32, bytes[8..12], .big),
            .sram_secure_bytes = std.mem.readInt(u32, bytes[12..16], .big),
            .sram_nsc_bytes = std.mem.readInt(u32, bytes[16..20], .big),
        };
    }

    pub fn encode(self: IdauBoundaries, out: *[wire_len]u8) void {
        std.mem.writeInt(u32, out[0..4], self.code_secure_bytes, .big);
        std.mem.writeInt(u32, out[4..8], self.code_nsc_bytes, .big);
        std.mem.writeInt(u32, out[8..12], self.data_secure_bytes, .big);
        std.mem.writeInt(u32, out[12..16], self.sram_secure_bytes, .big);
        std.mem.writeInt(u32, out[16..20], self.sram_nsc_bytes, .big);
    }
};

/// Read-only DLM, security flag, and IDAU boundary report (`rfp-cli -rfo` parity).
pub const InspectionReport = struct {
    dlm_state: DlmState,
    security_flags: SecurityFlags,
    idau: IdauBoundaries,
};

/// Explicit opt-in safety policy for destructive or lockout-capable ROM boot actions.
/// All hazardous operations remain blocked by default.
pub const SafetyPolicy = struct {
    allow_option_memory: bool = false,
    confirm_permanent_otp: bool = false,
    allow_dlm_transition: bool = false,
    confirm_irreversible_lock: bool = false,
    allow_initialize: bool = false,

    pub const default_safe: SafetyPolicy = .{};
};

pub const GuardError = error{
    InvalidRange,
    FactoryReadOnlyBlocked,
    OptionMemoryBlocked,
    PermanentOtpBlocked,
    DlmTransitionBlocked,
    IrreversibleLockBlocked,
    InitializeBlocked,
};

const ProtectedRange = struct {
    start: u32,
    end: u32,
    kind: Kind,

    const Kind = enum {
        factory_ro,
        permanent_otp,
        option_memory,
    };
};

/// Protected Secure and Non-Secure (`+0x1000_0000`) Option-Setting, Extra-MRAM,
/// OTP, ARC, and Factory RO windows across RA8D2, RA8P1, RA8E1, and RA4T1.
/// Aligned with `src/safety.zig`: only `0x02C9_F000..0x02C9_FFFF` (+NS) in the
/// Extra-MRAM aperture is `.option_memory`; all other Extra-MRAM ranges require
/// `confirm_permanent_otp`.
const protected_ranges = [_]ProtectedRange{
    // Factory read-only PNR / calibration windows (never writable).
    .{ .start = 0x0300_8000, .end = 0x0300_8FFF, .kind = .factory_ro },
    .{ .start = 0x1300_8000, .end = 0x1300_8FFF, .kind = .factory_ro },
    .{ .start = 0x0100_8000, .end = 0x0100_8FFF, .kind = .factory_ro },

    // Irreversible Extra-MRAM (excl. OFS_CFG), OTP, ARC, PBPS, FSBLCTRL, and ZHUK (Secure + NS).
    .{ .start = 0x02C0_0000, .end = 0x02C9_EFFF, .kind = .permanent_otp },
    .{ .start = 0x12C0_0000, .end = 0x12C9_EFFF, .kind = .permanent_otp },
    .{ .start = 0x02CA_0000, .end = 0x02FF_FFFF, .kind = .permanent_otp },
    .{ .start = 0x12CA_0000, .end = 0x12FF_FFFF, .kind = .permanent_otp },
    .{ .start = 0x0300_A280, .end = 0x0300_A2FF, .kind = .permanent_otp },
    .{ .start = 0x1300_A280, .end = 0x1300_A2FF, .kind = .permanent_otp },
    .{ .start = 0x0300_A500, .end = 0x0300_A9FF, .kind = .permanent_otp },
    .{ .start = 0x1300_A500, .end = 0x1300_A9FF, .kind = .permanent_otp },
    .{ .start = 0x0100_A280, .end = 0x0100_A2FF, .kind = .permanent_otp },

    // Reprogrammable Option-Setting windows (Secure + NS).
    .{ .start = 0x02C9_F000, .end = 0x02C9_FFFF, .kind = .option_memory },
    .{ .start = 0x12C9_F000, .end = 0x12C9_FFFF, .kind = .option_memory },
    .{ .start = 0x0300_A000, .end = 0x0300_B0FF, .kind = .option_memory },
    .{ .start = 0x1300_A000, .end = 0x1300_B0FF, .kind = .option_memory },
    .{ .start = 0x2703_0050, .end = 0x2703_0877, .kind = .option_memory },
    .{ .start = 0x3703_0050, .end = 0x3703_0877, .kind = .option_memory },
    .{ .start = 0x0100_A000, .end = 0x0100_B0FF, .kind = .option_memory },
};

fn overlaps(a_start: u32, a_end: u32, b_start: u32, b_end: u32) bool {
    return a_start <= b_end and b_start <= a_end;
}

/// Validate a non-volatile write/erase address range `[start_addr, end_addr]`
/// (inclusive) against Option-Setting, Extra-MRAM, OTP, ARC, and Factory RO fences.
pub fn checkWriteRange(policy: SafetyPolicy, start_addr: u32, end_addr: u32) GuardError!void {
    if (end_addr < start_addr) return error.InvalidRange;

    for (protected_ranges) |window| {
        if (!overlaps(start_addr, end_addr, window.start, window.end)) continue;
        switch (window.kind) {
            .factory_ro => return error.FactoryReadOnlyBlocked,
            .permanent_otp => {
                if (!policy.allow_option_memory) return error.OptionMemoryBlocked;
                if (!policy.confirm_permanent_otp) return error.PermanentOtpBlocked;
            },
            .option_memory => {
                if (!policy.allow_option_memory) return error.OptionMemoryBlocked;
            },
        }
    }
}

/// Refuse any DLM state transition unless explicitly opted in.
/// Irreversible lock targets (`DPL`, `LCK_DBG`, `LCK_BOOT`, `RMA_*`, `OEM_PL0`)
/// additionally require explicit double confirmation (`confirm_irreversible_lock`).
pub fn checkDlmTransition(policy: SafetyPolicy, from: DlmState, to: DlmState) GuardError!void {
    _ = from;
    if (!policy.allow_dlm_transition) return error.DlmTransitionBlocked;
    if (to.isIrreversibleTarget() and !policy.confirm_irreversible_lock) {
        return error.IrreversibleLockBlocked;
    }
}

/// Refuse factory Initialize (`OEM_PL0/PL1 -> OEM_PL2` + chip erase + IDAU reset)
/// unless explicitly confirmed in `policy.allow_initialize`.
pub fn checkInitialize(policy: SafetyPolicy) GuardError!void {
    if (!policy.allow_initialize) return error.InitializeBlocked;
}

test "dlm state labels and lock semantics cover standard states" {
    try std.testing.expectEqualStrings("CM", DlmState.cm.label());
    try std.testing.expectEqualStrings("SSD", DlmState.ssd.label());
    try std.testing.expectEqualStrings("NSECSD", DlmState.nsecsd.label());
    try std.testing.expectEqualStrings("DPL", DlmState.dpl.label());
    try std.testing.expectEqualStrings("LCK_DBG", DlmState.lck_dbg.label());
    try std.testing.expectEqualStrings("LCK_BOOT", DlmState.lck_boot.label());
    try std.testing.expectEqualStrings("RMA_REQ", DlmState.rma_req.label());
    try std.testing.expectEqualStrings("RMA_ACK", DlmState.rma_ack.label());

    try std.testing.expect(!DlmState.ssd.isLocked());
    try std.testing.expect(DlmState.dpl.isLocked());
    try std.testing.expect(DlmState.lck_dbg.isLocked());
    try std.testing.expect(DlmState.lck_boot.isLocked());
    try std.testing.expect(!DlmState.lck_boot.allowsBootInterface());
    try std.testing.expect(DlmState.ssd.allowsBootInterface());
}

test "idau boundaries encode and parse round-trip" {
    const idau = IdauBoundaries{
        .code_secure_bytes = 0x0010_0000,
        .code_nsc_bytes = 0x0000_1000,
        .data_secure_bytes = 0x0000_3000,
        .sram_secure_bytes = 0x0008_0000,
        .sram_nsc_bytes = 0x0000_2000,
    };
    var raw: [IdauBoundaries.wire_len]u8 = undefined;
    idau.encode(&raw);
    const parsed = try IdauBoundaries.parse(&raw);
    try std.testing.expectEqual(idau, parsed);
    try std.testing.expectError(error.InvalidLength, IdauBoundaries.parse(raw[0..19]));
}

test "default safety policy blocks dlm transitions, initialize, and protected ranges" {
    const safe = SafetyPolicy.default_safe;

    // Normal Code MRAM / Code Flash / Data Flash writes are allowed.
    try checkWriteRange(safe, 0x0200_0000, 0x020F_FFFF);
    try checkWriteRange(safe, 0x0000_0000, 0x0003_FFFF);
    try checkWriteRange(safe, 0x2700_0000, 0x2700_2FFF);

    // DLM transitions and Initialize are blocked by default.
    try std.testing.expectError(error.DlmTransitionBlocked, checkDlmTransition(safe, .ssd, .nsecsd));
    try std.testing.expectError(error.DlmTransitionBlocked, checkDlmTransition(safe, .ssd, .dpl));
    try std.testing.expectError(error.DlmTransitionBlocked, checkDlmTransition(safe, .dpl, .lck_boot));
    try std.testing.expectError(error.InitializeBlocked, checkInitialize(safe));

    // Secure and Non-Secure Option-Setting / OTP / ARC / Factory RO windows are blocked.
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x02C9_F000, 0x02C9_F0FF));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x12C9_F000, 0x12C9_F0FF));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x02E0_76A0, 0x02E0_76DF));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x12F2_7E00, 0x12F2_7E0F));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x0300_A100, 0x0300_A1FF));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x1300_A500, 0x1300_A5FF));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x2703_0050, 0x2703_0080));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x3703_0050, 0x3703_0080));
    try std.testing.expectError(error.OptionMemoryBlocked, checkWriteRange(safe, 0x0100_A100, 0x0100_A1FF));
    try std.testing.expectError(error.FactoryReadOnlyBlocked, checkWriteRange(safe, 0x0300_80F0, 0x0300_80FF));
    try std.testing.expectError(error.FactoryReadOnlyBlocked, checkWriteRange(safe, 0x0100_80F0, 0x0100_80FF));
}

test "double confirmation required for irreversible dlm lock and permanent otp" {
    const partial_dlm = SafetyPolicy{ .allow_dlm_transition = true };
    try checkDlmTransition(partial_dlm, .ssd, .nsecsd);
    try std.testing.expectError(error.IrreversibleLockBlocked, checkDlmTransition(partial_dlm, .ssd, .dpl));
    try std.testing.expectError(error.IrreversibleLockBlocked, checkDlmTransition(partial_dlm, .dpl, .lck_dbg));
    try std.testing.expectError(error.IrreversibleLockBlocked, checkDlmTransition(partial_dlm, .lck_dbg, .lck_boot));

    // Unrecognized raw DLM target bytes fail closed (require double confirmation).
    const unknown_dlm: DlmState = @fromBackingInt(0x99);
    const ff_dlm: DlmState = @fromBackingInt(0xFF);
    try std.testing.expect(unknown_dlm.isLocked());
    try std.testing.expect(unknown_dlm.isIrreversibleTarget());
    try std.testing.expectError(error.IrreversibleLockBlocked, checkDlmTransition(partial_dlm, .ssd, unknown_dlm));
    try std.testing.expectError(error.IrreversibleLockBlocked, checkDlmTransition(partial_dlm, .ssd, ff_dlm));

    const double_dlm = SafetyPolicy{ .allow_dlm_transition = true, .confirm_irreversible_lock = true };
    try checkDlmTransition(double_dlm, .ssd, .dpl);
    try checkDlmTransition(double_dlm, .dpl, .lck_boot);
    try checkDlmTransition(double_dlm, .ssd, unknown_dlm);

    // Extra-MRAM allows only OFS_CFG (0x02C9_F000..FFFF / NS) with allow_option_memory alone;
    // all other Extra-MRAM (incl. PNR 0x02C1_EC38, 0x02CA_0000, OTP, ARC) and PBPS require confirm_permanent_otp.
    const opt_only = SafetyPolicy{ .allow_option_memory = true };
    try checkWriteRange(opt_only, 0x02C9_F000, 0x02C9_F01F);
    try checkWriteRange(opt_only, 0x12C9_F000, 0x12C9_F01F);
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x02C1_EC38, 0x02C1_EC47));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x12C1_EC38, 0x12C1_EC47));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x02CA_0000, 0x02CA_00FF));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x12CA_0000, 0x12CA_00FF));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x02C9_FFF0, 0x02CA_000F));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x02E0_76A0, 0x02E0_76BF));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x02F2_7E00, 0x02F2_7E0F));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x0300_A280, 0x0300_A29F));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x0300_A500, 0x0300_A51F));
    try std.testing.expectError(error.PermanentOtpBlocked, checkWriteRange(opt_only, 0x0100_A280, 0x0100_A29F));
    try std.testing.expectError(error.FactoryReadOnlyBlocked, checkWriteRange(opt_only, 0x0300_80F0, 0x0300_80FF));

    const full_otp = SafetyPolicy{ .allow_option_memory = true, .confirm_permanent_otp = true };
    try checkWriteRange(full_otp, 0x02C1_EC38, 0x02C1_EC47);
    try checkWriteRange(full_otp, 0x02E0_76A0, 0x02E0_76BF);
    try std.testing.expectError(error.FactoryReadOnlyBlocked, checkWriteRange(full_otp, 0x0300_80F0, 0x0300_80FF));
}
