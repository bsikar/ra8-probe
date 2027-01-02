//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! GDB RSP `vFlashErase`, `vFlashWrite`, and `vFlashDone` session buffering
//! with mandatory `src/safety.zig` Option-Setting / OTP / ARC / factory-RO
//! fence enforcement prior to touching target flash callbacks.

const std = @import("std");
const safety = @import("../safety.zig");
const target = @import("../target.zig");
const types = @import("types.zig");

pub const FlashError = safety.SafetyError || types.TargetError || error{
    OutOfMemory,
    InvalidRange,
    OutOfWritableNv,
};

pub const EraseSpan = struct {
    addr: u32,
    len: u32,
};

pub const WriteChunk = struct {
    addr: u32,
    offset: usize,
    len: usize,
};

/// Buffered `vFlash*` session that enforces `src/safety.zig` on every erase
/// and write before committing to `DebugTarget`.
pub const FlashSession = struct {
    allocator: std.mem.Allocator,
    device: target.DeviceId,
    policy: safety.Policy,
    erases: std.ArrayList(EraseSpan) = .empty,
    writes: std.ArrayList(WriteChunk) = .empty,
    payload: std.ArrayList(u8) = .empty,
    stripped_chunks: usize = 0,
    active: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        device: target.DeviceId,
        policy: safety.Policy,
    ) FlashSession {
        return .{
            .allocator = allocator,
            .device = device,
            .policy = policy,
        };
    }

    pub fn deinit(self: *FlashSession) void {
        self.erases.deinit(self.allocator);
        self.writes.deinit(self.allocator);
        self.payload.deinit(self.allocator);
    }

    pub fn clear(self: *FlashSession) void {
        self.erases.clearRetainingCapacity();
        self.writes.clearRetainingCapacity();
        self.payload.clearRetainingCapacity();
        self.active = false;
    }

    /// Buffer a `vFlashErase:addr,len` span after verifying the safety fence.
    pub fn queueErase(self: *FlashSession, addr: u32, len: u32) FlashError!void {
        if (len == 0) return error.InvalidRange;
        try checkEraseFence(self.device, addr, len, self.policy);
        try self.erases.append(self.allocator, .{ .addr = addr, .len = len });
        self.active = true;
    }

    /// Buffer a `vFlashWrite:addr:data` chunk after verifying `safety.checkWrite`.
    /// Benign all-`0xFF` option-memory writes are stripped when permitted by policy.
    pub fn queueWrite(self: *FlashSession, addr: u32, data: []const u8) FlashError!void {
        if (data.len == 0) return;
        const decision = try safety.checkWrite(self.device, addr, data, self.policy);
        if (decision == .strip) {
            self.stripped_chunks += 1;
            self.active = true;
            return;
        }
        try checkWritableOrUnlocked(self.device, addr, data.len, self.policy);
        const offset = self.payload.items.len;
        try self.payload.appendSlice(self.allocator, data);
        try self.writes.append(self.allocator, .{
            .addr = addr,
            .offset = offset,
            .len = data.len,
        });
        self.active = true;
    }

    /// Commit buffered erases and writes to `debug_target`, re-checking the
    /// safety fence prior to any hardware mutation.
    pub fn commit(self: *FlashSession, debug_target: types.DebugTarget) FlashError!void {
        defer self.clear();
        for (self.erases.items) |span| {
            try checkEraseFence(self.device, span.addr, span.len, self.policy);
        }
        for (self.writes.items) |chunk| {
            const bytes = self.payload.items[chunk.offset .. chunk.offset + chunk.len];
            const dec = try safety.checkWrite(self.device, chunk.addr, bytes, self.policy);
            if (dec == .strip) continue;
            try checkWritableOrUnlocked(self.device, chunk.addr, bytes.len, self.policy);
        }
        for (self.erases.items) |span| {
            try debug_target.flashErase(span.addr, span.len);
        }
        for (self.writes.items) |chunk| {
            const bytes = self.payload.items[chunk.offset .. chunk.offset + chunk.len];
            const dec = try safety.checkWrite(self.device, chunk.addr, bytes, self.policy);
            if (dec == .strip) continue;
            try debug_target.flashWrite(chunk.addr, bytes);
        }
    }
};

fn checkEraseFence(
    device: target.DeviceId,
    addr: u32,
    len: u32,
    policy: safety.Policy,
) FlashError!void {
    const end_addr: u64 = @as(u64, addr) + len;
    if (end_addr > (@as(u64, 1) << 32)) return error.AddressOverflow;

    var touched_protected = false;
    var blocked: ?safety.SafetyError = null;
    for (safety.windowsFor(device)) |win| {
        if (win.overlap(addr, len) == null) continue;
        if (win.kind == .read_only_factory) return error.ReadOnlyFactoryRegion;
        touched_protected = true;
        const win_err: ?safety.SafetyError = switch (win.kind) {
            .option_setting => if (!policy.allow_option_memory) error.OptionMemoryProtected else null,
            .permanent_otp => if (!(policy.allow_option_memory and policy.confirm_permanent_otp))
                error.PermanentOtpProtected
            else
                null,
            .monotonic_arc => if (!(policy.allow_option_memory and policy.confirm_permanent_otp))
                error.MonotonicArcProtected
            else
                null,
            .read_only_factory => error.ReadOnlyFactoryRegion,
            .dlm_transition => error.DlmTransitionProtected,
        };
        if (win_err) |e| {
            if (blocked == null or rankErr(e) > rankErr(blocked.?)) blocked = e;
        }
    }
    if (blocked) |err| return err;
    if (!touched_protected) {
        if (!target.forDevice(device).isWritableNv(addr, len)) return error.OutOfWritableNv;
    }
}

fn checkWritableOrUnlocked(
    device: target.DeviceId,
    addr: u32,
    len: usize,
    policy: safety.Policy,
) FlashError!void {
    if (len > std.math.maxInt(u32)) return error.AddressOverflow;
    const len32: u32 = @intCast(len);
    if (target.forDevice(device).isWritableNv(addr, len32)) return;
    if (policy.allow_option_memory) {
        for (safety.windowsFor(device)) |win| {
            if (win.overlap(addr, len) != null and win.kind != .read_only_factory) return;
        }
    }
    return error.OutOfWritableNv;
}

fn rankErr(err: safety.SafetyError) u8 {
    return switch (err) {
        error.ReadOnlyFactoryRegion => 4,
        error.PermanentOtpProtected, error.MonotonicArcProtected => 3,
        error.DlmTransitionProtected => 2,
        error.OptionMemoryProtected => 1,
        error.AddressOverflow => 0,
    };
}

test "FlashSession commits valid MRAM writes and refuses OTP/OFS/ARC/RO before hardware touch" {
    const Dummy = struct {
        erases: usize = 0,
        writes: usize = 0,
        last_addr: u32 = 0,
        last_len: usize = 0,

        fn devId(_: *anyopaque) types.DeviceId {
            return .ra8d2;
        }
        fn noopCore(_: *anyopaque, _: u8) types.TargetError!void {}
        fn noopStep(_: *anyopaque, _: u8) types.TargetError!types.StopReason {
            return .{};
        }
        fn noopReset(_: *anyopaque, _: bool) types.TargetError!void {}
        fn halted(_: *anyopaque, _: u8) bool {
            return true;
        }
        fn readReg(_: *anyopaque, _: u8, _: u16) types.TargetError!u64 {
            return 0;
        }
        fn writeReg(_: *anyopaque, _: u8, _: u16, _: u64) types.TargetError!void {}
        fn readMem(_: *anyopaque, _: u8, _: u32, buf: []u8) types.TargetError!void {
            @memset(buf, 0);
        }
        fn writeMem(_: *anyopaque, _: u8, _: u32, _: []const u8) types.TargetError!void {}
        fn bp(_: *anyopaque, _: u8, _: types.BreakpointKind, _: u32, _: u32) types.TargetError!void {}
        fn erase(ptr: *anyopaque, addr: u32, len: u32) types.TargetError!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.erases += 1;
            s.last_addr = addr;
            s.last_len = len;
        }
        fn write(ptr: *anyopaque, addr: u32, data: []const u8) types.TargetError!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.writes += 1;
            s.last_addr = addr;
            s.last_len = data.len;
        }
        fn iface(self: *@This()) types.DebugTarget {
            return .{ .ptr = self, .vtable = &.{
                .deviceId = devId,
                .halt = noopCore,
                .resumeCore = noopCore,
                .step = noopStep,
                .reset = noopReset,
                .isHalted = halted,
                .readReg = readReg,
                .writeReg = writeReg,
                .readMem = readMem,
                .writeMem = writeMem,
                .setBreakpoint = bp,
                .removeBreakpoint = bp,
                .flashErase = erase,
                .flashWrite = write,
            } };
        }
    };

    var dummy = Dummy{};
    var sess = FlashSession.init(std.testing.allocator, .ra8d2, .{});
    defer sess.deinit();

    // Mandatory safety-fence refusals (both S and NS aliases).
    try std.testing.expectError(error.PermanentOtpProtected, sess.queueErase(0x02E0_76A0, 0x40));
    try std.testing.expectError(error.PermanentOtpProtected, sess.queueWrite(0x12E0_76A0, &.{ 0x00, 0x11, 0x22, 0x33 }));
    try std.testing.expectError(error.OptionMemoryProtected, sess.queueWrite(0x02C9_F000, &.{ 0xAA, 0xBB }));
    try std.testing.expectError(error.MonotonicArcProtected, sess.queueWrite(0x02F2_7E00, &.{ 0x01, 0x00 }));
    try std.testing.expectError(error.ReadOnlyFactoryRegion, sess.queueErase(0x0300_80F0, 0x10));
    try std.testing.expectError(error.OutOfWritableNv, sess.queueWrite(0x2200_0000, &.{ 1, 2, 3, 4 }));
    try std.testing.expectEqual(@as(usize, 0), dummy.erases);
    try std.testing.expectEqual(@as(usize, 0), dummy.writes);

    // Benign all-0xFF option segment stripped cleanly; valid Code MRAM write commits.
    try sess.queueWrite(0x02C9_F000, &.{ 0xFF, 0xFF, 0xFF, 0xFF });
    try std.testing.expectEqual(@as(usize, 1), sess.stripped_chunks);
    try sess.queueErase(0x0200_0000, 0x100);
    try sess.queueWrite(0x0200_0000, &.{ 0xDE, 0xAD, 0xBE, 0xEF });
    try sess.commit(dummy.iface());
    try std.testing.expectEqual(@as(usize, 1), dummy.erases);
    try std.testing.expectEqual(@as(usize, 1), dummy.writes);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), dummy.last_addr);
    try std.testing.expectEqual(@as(usize, 4), dummy.last_len);
}
