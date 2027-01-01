//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Mandatory Option-Setting, Extra-MRAM, OTP, ARC, factory-RO, and DLM
//! write-protection fence across Secure and Non-Secure (`+0x1000_0000`) windows
//! for RA8D2, RA8P1, RA8E1, and RA4T1.

const std = @import("std");
const tm = @import("ra8_target_model");

pub const DeviceId = tm.device.DeviceId;

/// Classification of a write-protected silicon window.
pub const ProtectionKind = enum {
    /// Re-programmable Option-Setting memory (`OFS0..3`, `BPS`, `SAS`, `OSIS`).
    option_setting,
    /// Irreversible OTP / permanent lock bits (`PBPS`, `POFSPS`, `FSBLCTRL`, `ZHUK`, GP-OTP).
    permanent_otp,
    /// Monotonic anti-rollback counters (`ARCCS`, `ARC_*`).
    monotonic_arc,
    /// Hardware read-only factory ROM (`PNR0..3`, `UIDR`, `MCUVER`).
    read_only_factory,
    /// Device Lifecycle Management transition (`SSD -> DPL -> LCK_DBG -> LCK_BOOT`).
    dlm_transition,
};

/// One protected address window (and optional `+0x1000_0000` IDAU NS alias).
pub const ProtectedWindow = struct {
    name: []const u8,
    base: u32,
    size: u32,
    kind: ProtectionKind,
    has_ns_alias: bool,

    pub fn end(self: ProtectedWindow) u64 {
        return @as(u64, self.base) + self.size;
    }

    /// Return the overlapping byte range `[start, end)` against either the
    /// Secure window or its `+0x1000_0000` IDAU Non-Secure alias.
    pub fn overlap(self: ProtectedWindow, addr: u32, len: usize) ?Overlap {
        if (len == 0 or self.size == 0) return null;
        const seg_start: u64 = addr;
        const seg_end: u64 = seg_start + len;
        if (intersect(seg_start, seg_end, self.base, self.end())) |ov| {
            return .{ .start = ov.start, .end = ov.end, .ns_alias = false };
        }
        if (self.has_ns_alias) {
            const ns_base: u64 = @as(u64, self.base) + tm.bus.idau_ns_alias_offset;
            const ns_end: u64 = ns_base + self.size;
            if (intersect(seg_start, seg_end, ns_base, ns_end)) |ov| {
                return .{ .start = ov.start, .end = ov.end, .ns_alias = true };
            }
        }
        return null;
    }
};

pub const Overlap = struct {
    start: u64,
    end: u64,
    ns_alias: bool,
};

/// Policy governing Option-Setting / OTP / ARC / DLM write protection.
/// Defaults fail closed: benign all-`0xFF` option-memory segments are stripped
/// while ANY non-`0xFF` byte in a fenced window is refused.
pub const Policy = struct {
    strip_benign_option_memory: bool = true,
    allow_option_memory: bool = false,
    confirm_permanent_otp: bool = false,

    pub const strict_refuse = Policy{
        .strip_benign_option_memory = false,
        .allow_option_memory = false,
        .confirm_permanent_otp = false,
    };
};

/// Action decided by the fence for a single image segment.
pub const Decision = enum {
    allow,
    strip,
};

/// Safety fence error set returned before any hardware transport is touched.
pub const SafetyError = error{
    OptionMemoryProtected,
    PermanentOtpProtected,
    MonotonicArcProtected,
    ReadOnlyFactoryRegion,
    DlmTransitionProtected,
    AddressOverflow,
};

/// Contiguous, pairwise-disjoint fenced windows for RA8D2 / RA8P1 covering
/// the full Extra-MRAM aperture `0x02C0_0000..0x02FF_FFFF`, factory RO
/// `0x0300_8000..0x0300_8FFF`, and option memory `0x0300_A000..0x0300_B0FF`
/// (plus `+0x1000_0000` Non-Secure aliases).
pub const ra8_mram_windows = [_]ProtectedWindow{
    .{ .name = "extra_mram_low", .base = 0x02C0_0000, .size = 0x0009_F000, .kind = .permanent_otp, .has_ns_alias = true },
    .{ .name = "extra_mram_ofs_cfg", .base = 0x02C9_F000, .size = 0x0000_1000, .kind = .option_setting, .has_ns_alias = true },
    .{ .name = "extra_mram_mid", .base = 0x02CA_0000, .size = 0x0016_7600, .kind = .permanent_otp, .has_ns_alias = true },
    .{ .name = "extra_mram_otp", .base = 0x02E0_7600, .size = 0x0001_0400, .kind = .permanent_otp, .has_ns_alias = true },
    .{ .name = "extra_mram_hi", .base = 0x02E1_7A00, .size = 0x0011_0400, .kind = .permanent_otp, .has_ns_alias = true },
    .{ .name = "extra_mram_arc", .base = 0x02F2_7E00, .size = 0x0000_0030, .kind = .monotonic_arc, .has_ns_alias = true },
    .{ .name = "extra_mram_top", .base = 0x02F2_7E30, .size = 0x000D_81D0, .kind = .permanent_otp, .has_ns_alias = true },
    .{ .name = "factory_ro", .base = 0x0300_8000, .size = 0x0000_1000, .kind = .read_only_factory, .has_ns_alias = true },
    .{ .name = "ofs_code_low", .base = 0x0300_A000, .size = 0x0000_0500, .kind = .option_setting, .has_ns_alias = true },
    .{ .name = "ofs_pbps_otp", .base = 0x0300_A500, .size = 0x0000_0500, .kind = .permanent_otp, .has_ns_alias = true },
    .{ .name = "ofs_code_hi", .base = 0x0300_AA00, .size = 0x0000_0700, .kind = .option_setting, .has_ns_alias = true },
};

/// Fenced windows for RA8E1 (Code Option Flash, PBPS, Data Option Flash, and RO factory).
pub const ra8e1_windows = [_]ProtectedWindow{
    .{ .name = "factory_ro", .base = 0x0300_8000, .size = 0x0000_1000, .kind = .read_only_factory, .has_ns_alias = true },
    .{ .name = "code_opt_low", .base = 0x0300_A000, .size = 0x0000_0280, .kind = .option_setting, .has_ns_alias = true },
    .{ .name = "code_opt_pbps", .base = 0x0300_A280, .size = 0x0000_0080, .kind = .permanent_otp, .has_ns_alias = true },
    .{ .name = "code_opt_hi", .base = 0x0300_A300, .size = 0x0000_0E00, .kind = .option_setting, .has_ns_alias = true },
    .{
        .name = "data_opt",
        .base = tm.board.fpb_ra8e1.data_opt.?.base,
        .size = tm.board.fpb_ra8e1.data_opt.?.size,
        .kind = .option_setting,
        .has_ns_alias = true,
    },
};

/// Fenced windows for RA4T1 (Code Option Flash, PBPS, and RO factory; no NS alias).
pub const ra4t1_windows = [_]ProtectedWindow{
    .{ .name = "factory_ro", .base = 0x0100_8000, .size = 0x0000_1000, .kind = .read_only_factory, .has_ns_alias = false },
    .{ .name = "code_opt_low", .base = 0x0100_A000, .size = 0x0000_0280, .kind = .option_setting, .has_ns_alias = false },
    .{ .name = "code_opt_pbps", .base = 0x0100_A280, .size = 0x0000_0080, .kind = .permanent_otp, .has_ns_alias = false },
    .{ .name = "code_opt_hi", .base = 0x0100_A300, .size = 0x0000_0E00, .kind = .option_setting, .has_ns_alias = false },
};

/// Return the fenced protection windows for `device`.
pub fn windowsFor(device: DeviceId) []const ProtectedWindow {
    return switch (device) {
        .ra8d2, .ra8p1 => &ra8_mram_windows,
        .ra8e1 => &ra8e1_windows,
        .ra4t1 => &ra4t1_windows,
    };
}

/// Evaluate a proposed write `(addr, data)` against `device`'s safety fence.
/// - Refuses any overlap with read-only factory ROM unconditionally.
/// - Refuses any non-`0xFF` byte overlapping fenced windows unless explicitly
///   unlocked (`allow_option_memory` for option-setting; additionally
///   `confirm_permanent_otp` for OTP/PBPS/POFSPS/ARC).
/// - Returns `.strip` when a segment lies entirely within fenced windows and
///   all overlapping bytes are `0xFF` with `strip_benign_option_memory = true`.
pub fn checkWrite(
    device: DeviceId,
    addr: u32,
    data: []const u8,
    policy: Policy,
) SafetyError!Decision {
    if (data.len == 0) return .allow;
    const seg_end: u64 = @as(u64, addr) + data.len;
    if (seg_end > tm.board.address_space_end) return error.AddressOverflow;

    var touched_protected = false;
    var covered_bytes: u64 = 0;
    var any_non_ff_in_protected = false;
    var blocked_err: ?SafetyError = null;

    for (windowsFor(device)) |win| {
        const ov = win.overlap(addr, data.len) orelse continue;
        if (win.kind == .read_only_factory) return error.ReadOnlyFactoryRegion;

        touched_protected = true;
        covered_bytes += ov.end - ov.start;

        const lo: usize = @intCast(ov.start - addr);
        const hi: usize = @intCast(ov.end - addr);
        if (hasNonFf(data[lo..hi])) any_non_ff_in_protected = true;

        if (enforceUnlock(win.kind, policy)) |_| {} else |err| {
            blocked_err = stricterError(blocked_err, err);
        }
    }

    if (!touched_protected) return .allow;
    const err = blocked_err orelse return .allow;
    if (policy.strip_benign_option_memory and !any_non_ff_in_protected and covered_bytes == data.len) {
        return .strip;
    }
    return err;
}

fn stricterError(current: ?SafetyError, candidate: SafetyError) SafetyError {
    const prev = current orelse return candidate;
    return if (errorRank(candidate) > errorRank(prev)) candidate else prev;
}

fn errorRank(err: SafetyError) u8 {
    return switch (err) {
        error.ReadOnlyFactoryRegion => 4,
        error.PermanentOtpProtected, error.MonotonicArcProtected => 3,
        error.DlmTransitionProtected => 2,
        error.OptionMemoryProtected => 1,
        error.AddressOverflow => 0,
    };
}

/// Guard any ROM-boot or SWD Device Lifecycle Management state transition.
pub fn checkDlmTransition(policy: Policy) SafetyError!void {
    if (policy.allow_option_memory and policy.confirm_permanent_otp) return;
    return error.DlmTransitionProtected;
}

/// True if an ELF section name is a Renesas FSP / linker benign option section.
pub fn isBenignOptionSectionName(name: []const u8) bool {
    return std.mem.startsWith(u8, name, ".option_setting") or
        std.mem.startsWith(u8, name, ".flash_gap");
}

fn enforceUnlock(kind: ProtectionKind, policy: Policy) SafetyError!void {
    return switch (kind) {
        .option_setting => if (!policy.allow_option_memory) error.OptionMemoryProtected,
        .permanent_otp => if (!(policy.allow_option_memory and policy.confirm_permanent_otp))
            error.PermanentOtpProtected,
        .monotonic_arc => if (!(policy.allow_option_memory and policy.confirm_permanent_otp))
            error.MonotonicArcProtected,
        .read_only_factory => error.ReadOnlyFactoryRegion,
        .dlm_transition => if (!(policy.allow_option_memory and policy.confirm_permanent_otp))
            error.DlmTransitionProtected,
    };
}

fn hasNonFf(bytes: []const u8) bool {
    for (bytes) |b| {
        if (b != 0xFF) return true;
    }
    return false;
}

fn intersect(a0: u64, a1: u64, b0: u64, b1: u64) ?struct { start: u64, end: u64 } {
    const start = @max(a0, b0);
    const end = @min(a1, b1);
    if (start >= end) return null;
    return .{ .start = start, .end = end };
}

test "ra8_mram_windows cover 0x02C0_0000..0x02FF_FFFF and 0x0300_A000..0x0300_B0FF contiguously" {
    const w = ra8_mram_windows;
    // Extra-MRAM partitions 0..7 are contiguous from 0x02C0_0000 to 0x0300_0000.
    try std.testing.expectEqual(@as(u32, tm.device.capacity.extra_mram_base), w[0].base);
    for (0..6) |i| {
        try std.testing.expectEqual(w[i].end(), @as(u64, w[i + 1].base));
    }
    try std.testing.expectEqual(
        @as(u64, tm.device.capacity.extra_mram_base) + tm.device.capacity.extra_mram_window_bytes,
        w[6].end(),
    );
    // Option memory 0x0300_A000..0x0300_B0FF is contiguous.
    try std.testing.expectEqual(@as(u32, 0x0300_A000), w[8].base);
    try std.testing.expectEqual(w[8].end(), @as(u64, w[9].base));
    try std.testing.expectEqual(w[9].end(), @as(u64, w[10].base));
    try std.testing.expectEqual(@as(u64, 0x0300_B100), w[10].end());
}

test "safety fence refuses non-0xFF writes in Secure and NS-alias protected windows" {
    const non_ff = [_]u8{ 0xFF, 0xFE, 0xFF, 0xFF };
    const default_policy = Policy{};

    // RA8D2 & RA8P1 Secure + NS aliases
    for ([_]DeviceId{ .ra8d2, .ra8p1 }) |dev| {
        try std.testing.expectError(error.OptionMemoryProtected, checkWrite(dev, 0x02C9_F000, &non_ff, default_policy));
        try std.testing.expectError(error.OptionMemoryProtected, checkWrite(dev, 0x12C9_F000, &non_ff, default_policy));
        try std.testing.expectError(error.PermanentOtpProtected, checkWrite(dev, 0x02E0_76A0, &non_ff, default_policy));
        try std.testing.expectError(error.PermanentOtpProtected, checkWrite(dev, 0x12E0_76A0, &non_ff, default_policy));
        try std.testing.expectError(error.MonotonicArcProtected, checkWrite(dev, 0x02F2_7E00, &non_ff, default_policy));
        try std.testing.expectError(error.MonotonicArcProtected, checkWrite(dev, 0x12F2_7E00, &non_ff, default_policy));
        try std.testing.expectError(error.OptionMemoryProtected, checkWrite(dev, 0x0300_A100, &non_ff, default_policy));
        try std.testing.expectError(error.PermanentOtpProtected, checkWrite(dev, 0x0300_A500, &non_ff, default_policy));
        try std.testing.expectError(error.PermanentOtpProtected, checkWrite(dev, 0x1300_A500, &non_ff, default_policy));
        try std.testing.expectError(error.ReadOnlyFactoryRegion, checkWrite(dev, 0x0300_80F0, &non_ff, default_policy));
        try std.testing.expectError(error.ReadOnlyFactoryRegion, checkWrite(dev, 0x1300_80F0, &non_ff, default_policy));
    }

    // RA8E1 Secure + NS aliases
    try std.testing.expectError(error.OptionMemoryProtected, checkWrite(.ra8e1, 0x0300_A100, &non_ff, default_policy));
    try std.testing.expectError(error.OptionMemoryProtected, checkWrite(.ra8e1, 0x1300_A100, &non_ff, default_policy));
    try std.testing.expectError(error.PermanentOtpProtected, checkWrite(.ra8e1, 0x0300_A280, &non_ff, default_policy));
    try std.testing.expectError(error.OptionMemoryProtected, checkWrite(.ra8e1, 0x2703_0050, &non_ff, default_policy));
    try std.testing.expectError(error.OptionMemoryProtected, checkWrite(.ra8e1, 0x3703_0050, &non_ff, default_policy));
    try std.testing.expectError(error.ReadOnlyFactoryRegion, checkWrite(.ra8e1, 0x0300_80F0, &non_ff, default_policy));

    // RA4T1
    try std.testing.expectError(error.OptionMemoryProtected, checkWrite(.ra4t1, 0x0100_A100, &non_ff, default_policy));
    try std.testing.expectError(error.PermanentOtpProtected, checkWrite(.ra4t1, 0x0100_A280, &non_ff, default_policy));
    try std.testing.expectError(error.ReadOnlyFactoryRegion, checkWrite(.ra4t1, 0x0100_80F0, &non_ff, default_policy));
}

test "safety fence strips all-0xFF option segments by default and enforces two-key OTP unlock" {
    const all_ff = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF };
    const non_ff = [_]u8{ 0x00, 0x11, 0x22, 0x33 };

    // Normal Code MRAM write is always allowed.
    try std.testing.expectEqual(Decision.allow, try checkWrite(.ra8d2, 0x0200_0000, &non_ff, .{}));

    // Benign all-0xFF option segments are stripped by default, refused in strict mode.
    try std.testing.expectEqual(Decision.strip, try checkWrite(.ra8d2, 0x02C9_F000, &all_ff, .{}));
    try std.testing.expectEqual(Decision.strip, try checkWrite(.ra8e1, 0x0300_A100, &all_ff, .{}));
    try std.testing.expectError(error.OptionMemoryProtected, checkWrite(.ra8d2, 0x02C9_F000, &all_ff, Policy.strict_refuse));

    // Single opt-in unlocks option_setting, still blocks permanent_otp, monotonic_arc, DLM, and RO.
    const opt_only = Policy{ .allow_option_memory = true, .confirm_permanent_otp = false };
    try std.testing.expectEqual(Decision.allow, try checkWrite(.ra8d2, 0x02C9_F000, &non_ff, opt_only));
    try std.testing.expectError(error.PermanentOtpProtected, checkWrite(.ra8d2, 0x02E0_76A0, &non_ff, opt_only));
    try std.testing.expectError(error.MonotonicArcProtected, checkWrite(.ra8d2, 0x02F2_7E00, &non_ff, opt_only));
    try std.testing.expectError(error.DlmTransitionProtected, checkDlmTransition(opt_only));
    try std.testing.expectError(error.ReadOnlyFactoryRegion, checkWrite(.ra8d2, 0x0300_80F0, &all_ff, opt_only));

    // Dual opt-in unlocks OTP, ARC, and DLM, while hardware RO factory remains permanently blocked.
    const full_unlock = Policy{ .allow_option_memory = true, .confirm_permanent_otp = true };
    try std.testing.expectEqual(Decision.allow, try checkWrite(.ra8d2, 0x02E0_76A0, &non_ff, full_unlock));
    try std.testing.expectEqual(Decision.allow, try checkWrite(.ra8d2, 0x02F2_7E00, &non_ff, full_unlock));
    try checkDlmTransition(full_unlock);
    try std.testing.expectError(error.ReadOnlyFactoryRegion, checkWrite(.ra8d2, 0x0300_80F0, &non_ff, full_unlock));
    try std.testing.expect(isBenignOptionSectionName(".option_setting_ofs0"));
    try std.testing.expect(isBenignOptionSectionName(".flash_gap"));
    try std.testing.expect(!isBenignOptionSectionName(".text"));
}

test "safety fence never allows unconfirmed OTP/ARC even on all-0xFF or mixed option+OTP spans" {
    const all_ff = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF };
    const opt_only = Policy{ .allow_option_memory = true, .confirm_permanent_otp = false };
    const opt_no_strip = Policy{
        .strip_benign_option_memory = false,
        .allow_option_memory = true,
        .confirm_permanent_otp = false,
    };

    // All-0xFF in unconfirmed permanent_otp or monotonic_arc must strip (default) or refuse (no-strip), NEVER allow.
    try std.testing.expectEqual(Decision.strip, try checkWrite(.ra8d2, 0x02E0_76A0, &all_ff, opt_only));
    try std.testing.expectEqual(Decision.strip, try checkWrite(.ra8d2, 0x0300_A500, &all_ff, opt_only));
    try std.testing.expectEqual(Decision.strip, try checkWrite(.ra8d2, 0x02F2_7E00, &all_ff, opt_only));
    try std.testing.expectEqual(Decision.strip, try checkWrite(.ra8e1, 0x0300_A280, &all_ff, opt_only));
    try std.testing.expectError(error.PermanentOtpProtected, checkWrite(.ra8d2, 0x02E0_76A0, &all_ff, opt_no_strip));
    try std.testing.expectError(error.MonotonicArcProtected, checkWrite(.ra8d2, 0x02F2_7E00, &all_ff, opt_no_strip));

    // Mixed span: non-0xFF in option_setting (0x0300_A4FC..A4FF) + all-0xFF in permanent_otp (0x0300_A500..A503).
    const mixed = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0xFF, 0xFF, 0xFF, 0xFF };
    try std.testing.expectError(error.PermanentOtpProtected, checkWrite(.ra8d2, 0x0300_A4FC, &mixed, opt_only));
    try std.testing.expectError(error.PermanentOtpProtected, checkWrite(.ra8d2, 0x0300_A4FC, &mixed, .{}));

    // Same mixed span with full dual opt-in is allowed.
    const full_unlock = Policy{ .allow_option_memory = true, .confirm_permanent_otp = true };
    try std.testing.expectEqual(Decision.allow, try checkWrite(.ra8d2, 0x0300_A4FC, &mixed, full_unlock));
}
