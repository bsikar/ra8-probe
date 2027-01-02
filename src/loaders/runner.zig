//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Host-side SRAM loader invocation protocol: work-area layout calculation,
//! blob upload, Arm Cortex-M register setup (`PC`/`SP`/`R0..R3`/`R9`/`LR`/
//! `xPSR`), `bkpt #0` completion polling, status decoding, and readback verify.

const std = @import("std");
const flm = @import("flm_abi.zig");

/// Cortex-M core registers manipulated via CoreSight DCRSR/DCRDR.
pub const CoreReg = enum(u8) {
    r0 = 0,
    r1 = 1,
    r2 = 2,
    r3 = 3,
    r9 = 9,
    sp = 13,
    lr = 14,
    pc = 15,
    xpsr = 16,
    msp = 17,
    special = 20,
};

/// Thumb execution bit (bit 24) required in xPSR before resuming a Thumb target.
pub const xpsr_thumb_bit: u32 = 0x0100_0000;

/// Combined `DCRSR` reg 20 (`CONTROL|FAULTMASK|BASEPRI|PRIMASK`) value forcing
/// privileged Thread mode on MSP (`CONTROL=0`) with maskable IRQs disabled (`PRIMASK=1`).
pub const special_masked_msp: u32 = 0x0000_0001;

/// Abstract target debug-core transport (zero direct OS I/O).
pub const TargetCore = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        writeMem: *const fn (ctx: *anyopaque, addr: u32, data: []const u8) anyerror!void,
        readMem: *const fn (ctx: *anyopaque, addr: u32, out: []u8) anyerror!void,
        writeReg: *const fn (ctx: *anyopaque, reg: CoreReg, value: u32) anyerror!void,
        readReg: *const fn (ctx: *anyopaque, reg: CoreReg) anyerror!u32,
        halt: *const fn (ctx: *anyopaque) anyerror!void,
        resumeCore: *const fn (ctx: *anyopaque) anyerror!void,
        isHalted: *const fn (ctx: *anyopaque) anyerror!bool,
    };

    pub fn writeMem(self: TargetCore, addr: u32, data: []const u8) anyerror!void {
        return self.vtable.writeMem(self.ctx, addr, data);
    }
    pub fn readMem(self: TargetCore, addr: u32, out: []u8) anyerror!void {
        return self.vtable.readMem(self.ctx, addr, out);
    }
    pub fn writeReg(self: TargetCore, reg: CoreReg, value: u32) anyerror!void {
        return self.vtable.writeReg(self.ctx, reg, value);
    }
    pub fn readReg(self: TargetCore, reg: CoreReg) anyerror!u32 {
        return self.vtable.readReg(self.ctx, reg);
    }
    pub fn halt(self: TargetCore) anyerror!void {
        return self.vtable.halt(self.ctx);
    }
    pub fn resumeCore(self: TargetCore) anyerror!void {
        return self.vtable.resumeCore(self.ctx);
    }
    pub fn isHalted(self: TargetCore) anyerror!bool {
        return self.vtable.isHalted(self.ctx);
    }
};

pub const AddrWindow = struct {
    base: u32,
    size: u32,

    pub fn contains(self: AddrWindow, addr: u32, len: u32) bool {
        if (len == 0) return false;
        const lo: u64 = self.base;
        const hi: u64 = lo + self.size;
        const end_excl: u64 = @as(u64, addr) + @as(u64, len);
        return addr >= lo and end_excl <= hi;
    }
};

/// Static SRAM and allowed non-volatile address windows for a loader binary.
pub const LoaderProfile = struct {
    name: []const u8,
    work_area_base: u32,
    sram_size: u32,
    stack_size: u32,
    buffer_size: u32,
    page_size: u32,
    allowed_windows: []const AddrWindow,

    pub fn allows(self: LoaderProfile, addr: u32, len: u32) bool {
        for (self.allowed_windows) |win| {
            if (win.contains(addr, len)) return true;
        }
        return false;
    }
};

pub const RunnerError = error{
    InvalidBlob,
    SramOverflow,
    AddressProtected,
    BufferTooLarge,
    LoaderTimeout,
    UnexpectedHaltPc,
    LoaderFailed,
    VerifyMismatch,
};

/// Computed non-overlapping SRAM partition for loader code, stack, and page buffer.
pub const WorkLayout = struct {
    code_addr: u32,
    code_size: u32,
    static_base: u32,
    stack_bottom: u32,
    stack_top: u32,
    buf_addr: u32,
    buf_size: u32,
    total_bytes: u32,

    pub fn compute(profile: LoaderProfile, blob: []const u8) RunnerError!WorkLayout {
        if (blob.len < flm.TableOffset.header_size) return error.InvalidBlob;
        if (!std.mem.eql(u8, blob[0..4], &flm.trampoline_bytes)) return error.InvalidBlob;

        const code_len: u32 = @intCast(blob.len);
        const static_off = alignUp(code_len, 16);
        const stack_top_off = alignUp(static_off + profile.stack_size, 8);
        const buf_off = alignUp(stack_top_off, 16);
        const total = buf_off + profile.buffer_size;
        if (total > profile.sram_size) return error.SramOverflow;

        return .{
            .code_addr = profile.work_area_base,
            .code_size = code_len,
            .static_base = profile.work_area_base + static_off,
            .stack_bottom = profile.work_area_base + static_off,
            .stack_top = profile.work_area_base + stack_top_off,
            .buf_addr = profile.work_area_base + buf_off,
            .buf_size = profile.buffer_size,
            .total_bytes = total,
        };
    }
};

fn alignUp(val: u32, alignment: u32) u32 {
    return (val + (alignment - 1)) & ~(alignment - 1);
}

/// Active host session managing an uploaded SRAM loader on a halted Cortex-M core.
pub const Session = struct {
    core: TargetCore,
    profile: LoaderProfile,
    blob: []const u8,
    layout: WorkLayout,
    default_poll_limit: u32 = 10_000,

    pub fn create(core: TargetCore, profile: LoaderProfile, blob: []const u8) RunnerError!Session {
        const layout = try WorkLayout.compute(profile, blob);
        return .{
            .core = core,
            .profile = profile,
            .blob = blob,
            .layout = layout,
        };
    }

    pub fn upload(self: *const Session) anyerror!void {
        try self.core.halt();
        try self.core.writeMem(self.layout.code_addr, self.blob);
        var hdr: [4]u8 = undefined;
        try self.core.readMem(self.layout.code_addr, &hdr);
        if (!std.mem.eql(u8, &hdr, &flm.trampoline_bytes)) return error.VerifyMismatch;
    }

    pub fn call(
        self: *const Session,
        entry: flm.Entry,
        r0: u32,
        r1: u32,
        r2: u32,
        r3: u32,
    ) anyerror!u32 {
        const tramp = self.layout.code_addr + flm.TableOffset.trampoline;
        const target_pc = self.layout.code_addr + entry.offset();

        try self.core.writeReg(.special, special_masked_msp);
        try self.core.writeReg(.msp, self.layout.stack_top);
        try self.core.writeReg(.sp, self.layout.stack_top);
        try self.core.writeReg(.r9, self.layout.static_base);
        try self.core.writeReg(.r0, r0);
        try self.core.writeReg(.r1, r1);
        try self.core.writeReg(.r2, r2);
        try self.core.writeReg(.r3, r3);
        try self.core.writeReg(.lr, flm.thumbAddr(tramp));
        try self.core.writeReg(.pc, flm.thumbAddr(target_pc));
        try self.core.writeReg(.xpsr, xpsr_thumb_bit);
        try self.core.resumeCore();

        var polls: u32 = 0;
        while (polls < self.default_poll_limit) : (polls += 1) {
            if (try self.core.isHalted()) break;
        } else {
            return error.LoaderTimeout;
        }

        const halted_pc = (try self.core.readReg(.pc)) & ~@as(u32, 1);
        if (halted_pc != tramp) return error.UnexpectedHaltPc;
        return try self.core.readReg(.r0);
    }

    pub fn init(self: *const Session, base_addr: u32, clk_hz: u32, fnc: flm.FunctionCode) anyerror!void {
        if (try self.call(.init, base_addr, clk_hz, @backingInt(fnc), 0) != flm.Status.ok) return error.LoaderFailed;
    }
    pub fn uninit(self: *const Session, fnc: flm.FunctionCode) anyerror!void {
        if (try self.call(.uninit, @backingInt(fnc), 0, 0, 0) != flm.Status.ok) return error.LoaderFailed;
    }
    pub fn eraseSector(self: *const Session, addr: u32) anyerror!void {
        if (!self.profile.allows(addr, 1)) return error.AddressProtected;
        if (try self.call(.erase_sector, addr, 0, 0, 0) != flm.Status.ok) return error.LoaderFailed;
    }
    pub fn programPage(self: *const Session, addr: u32, data: []const u8) anyerror!void {
        if (data.len == 0 or data.len > self.layout.buf_size) return error.BufferTooLarge;
        if (!self.profile.allows(addr, @intCast(data.len))) return error.AddressProtected;
        try self.core.writeMem(self.layout.buf_addr, data);
        if (try self.call(.program_page, addr, @intCast(data.len), self.layout.buf_addr, 0) != flm.Status.ok) {
            return error.LoaderFailed;
        }
    }
    pub fn verify(self: *const Session, addr: u32, data: []const u8) anyerror!void {
        if (data.len == 0 or data.len > self.layout.buf_size) return error.BufferTooLarge;
        if (!self.profile.allows(addr, @intCast(data.len))) return error.AddressProtected;
        try self.core.writeMem(self.layout.buf_addr, data);
        const rc = try self.call(.verify, addr, @intCast(data.len), self.layout.buf_addr, 0);
        if (rc != addr + @as(u32, @intCast(data.len))) return error.VerifyMismatch;
    }
    pub fn readbackVerify(self: *const Session, addr: u32, expected: []const u8, scratch: []u8) anyerror!void {
        if (expected.len == 0 or scratch.len < expected.len) return error.BufferTooLarge;
        if (!self.profile.allows(addr, @intCast(expected.len))) return error.AddressProtected;
        try self.core.readMem(addr, scratch[0..expected.len]);
        if (!std.mem.eql(u8, expected, scratch[0..expected.len])) return error.VerifyMismatch;
    }
};

const MockCore = struct {
    sram_base: u32,
    sram: [4096]u8 = @splat(0),
    nv_base: u32,
    nv: [256]u8 = @splat(0xFF),
    regs: [21]u32 = @splat(0),
    halted: bool = true,
    halt_delay: u32 = 2,
    polls_left: u32 = 0,
    next_r0: u32 = 0,
    override_halt_pc: ?u32 = null,
    resumes: u32 = 0,

    fn interface(self: *MockCore) TargetCore {
        return .{
            .ctx = self,
            .vtable = &.{
                .writeMem = writeMem,
                .readMem = readMem,
                .writeReg = writeReg,
                .readReg = readReg,
                .halt = halt,
                .resumeCore = resumeCore,
                .isHalted = isHalted,
            },
        };
    }

    fn sliceFor(self: *MockCore, addr: u32, len: usize) ?[]u8 {
        if (addr >= self.sram_base and addr - self.sram_base + len <= self.sram.len) {
            const off = addr - self.sram_base;
            return self.sram[off .. off + len];
        }
        if (addr >= self.nv_base and addr - self.nv_base + len <= self.nv.len) {
            const off = addr - self.nv_base;
            return self.nv[off .. off + len];
        }
        return null;
    }

    fn writeMem(ctx: *anyopaque, addr: u32, data: []const u8) anyerror!void {
        const self: *MockCore = @ptrCast(@alignCast(ctx));
        @memcpy(self.sliceFor(addr, data.len) orelse return error.OutOfBounds, data);
    }
    fn readMem(ctx: *anyopaque, addr: u32, out: []u8) anyerror!void {
        const self: *MockCore = @ptrCast(@alignCast(ctx));
        @memcpy(out, self.sliceFor(addr, out.len) orelse return error.OutOfBounds);
    }
    fn writeReg(ctx: *anyopaque, reg: CoreReg, value: u32) anyerror!void {
        const self: *MockCore = @ptrCast(@alignCast(ctx));
        self.regs[@backingInt(reg)] = value;
    }
    fn readReg(ctx: *anyopaque, reg: CoreReg) anyerror!u32 {
        const self: *MockCore = @ptrCast(@alignCast(ctx));
        return self.regs[@backingInt(reg)];
    }
    fn halt(ctx: *anyopaque) anyerror!void {
        const self: *MockCore = @ptrCast(@alignCast(ctx));
        self.halted = true;
    }
    fn resumeCore(ctx: *anyopaque) anyerror!void {
        const self: *MockCore = @ptrCast(@alignCast(ctx));
        self.halted = false;
        self.polls_left = self.halt_delay;
        self.resumes += 1;
    }
    fn isHalted(ctx: *anyopaque) anyerror!bool {
        const self: *MockCore = @ptrCast(@alignCast(ctx));
        if (self.halted) return true;
        if (self.polls_left > 0) {
            self.polls_left -= 1;
            return false;
        }
        self.halted = true;
        self.regs[@backingInt(CoreReg.pc)] = self.override_halt_pc orelse (self.regs[@backingInt(CoreReg.lr)] & ~@as(u32, 1));
        self.regs[@backingInt(CoreReg.r0)] = self.next_r0;
        return true;
    }
};

test "runner uploads blob, sets Cortex-M registers, polls bkpt, and enforces bounds" {
    const profile = LoaderProfile{
        .name = "test-mram",
        .work_area_base = 0x2200_0000,
        .sram_size = 4096,
        .stack_size = 512,
        .buffer_size = 256,
        .page_size = 256,
        .allowed_windows = &.{.{ .base = 0x0200_0000, .size = 0x0010_0000 }},
    };
    var fake_blob: [32]u8 = @splat(0);
    @memcpy(fake_blob[0..4], &flm.trampoline_bytes);

    var mock = MockCore{ .sram_base = 0x2200_0000, .nv_base = 0x0200_0000 };
    // Simulate dirty firmware state (unprivileged PSP mode, interrupts unmasked).
    mock.regs[@backingInt(CoreReg.special)] = 0x0300_0000;
    var session = try Session.create(mock.interface(), profile, &fake_blob);
    try session.upload();

    try session.init(0x0200_0000, 250_000_000, .program);
    try std.testing.expectEqual(@as(u32, special_masked_msp), mock.regs[@backingInt(CoreReg.special)]);
    try std.testing.expectEqual(@as(u32, xpsr_thumb_bit), mock.regs[@backingInt(CoreReg.xpsr)]);
    try std.testing.expectEqual(@as(u32, 0x2200_0001), mock.regs[@backingInt(CoreReg.lr)]);
    try std.testing.expectEqual(session.layout.stack_top, mock.regs[@backingInt(CoreReg.msp)]);
    try std.testing.expectEqual(session.layout.stack_top, mock.regs[@backingInt(CoreReg.sp)]);
    try std.testing.expectEqual(@as(u32, 0), session.layout.stack_top % 8);

    const data = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    try session.programPage(0x0200_0000, &data);
    try std.testing.expectEqualSlices(u8, &data, mock.sram[session.layout.buf_addr - 0x2200_0000 ..][0..4]);

    mock.next_r0 = 0x0200_0004;
    try session.verify(0x0200_0000, &data);

    mock.next_r0 = 0x0200_0002;
    try std.testing.expectError(error.VerifyMismatch, session.verify(0x0200_0000, &data));

    @memcpy(mock.nv[0..4], &data);
    var scratch: [16]u8 = undefined;
    try session.readbackVerify(0x0200_0000, &data, &scratch);

    try std.testing.expectError(error.AddressProtected, session.eraseSector(0x02C9_F000));
    try std.testing.expectError(error.AddressProtected, session.programPage(0x02E0_7600, &data));
}

test "runner rejects invalid blob, SRAM overflow, unexpected halt PC, and timeout" {
    const tight_profile = LoaderProfile{
        .name = "tight",
        .work_area_base = 0x2000_0000,
        .sram_size = 512,
        .stack_size = 512,
        .buffer_size = 256,
        .page_size = 256,
        .allowed_windows = &.{.{ .base = 0x0000_0000, .size = 0x40000 }},
    };
    var bad_blob: [28]u8 = @splat(0);
    @memcpy(bad_blob[0..4], &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF });
    try std.testing.expectError(error.InvalidBlob, WorkLayout.compute(tight_profile, &bad_blob));

    var good_blob: [32]u8 = @splat(0);
    @memcpy(good_blob[0..4], &flm.trampoline_bytes);
    try std.testing.expectError(error.SramOverflow, WorkLayout.compute(tight_profile, &good_blob));

    const ok_profile = LoaderProfile{
        .name = "ok",
        .work_area_base = 0x2000_0000,
        .sram_size = 4096,
        .stack_size = 512,
        .buffer_size = 256,
        .page_size = 256,
        .allowed_windows = &.{.{ .base = 0x0000_0000, .size = 0x40000 }},
    };
    var mock = MockCore{ .sram_base = 0x2000_0000, .nv_base = 0x0000_0000, .override_halt_pc = 0x2000_0099 };
    var session = try Session.create(mock.interface(), ok_profile, &good_blob);
    try std.testing.expectError(error.UnexpectedHaltPc, session.init(0, 50_000_000, .erase));

    mock.override_halt_pc = null;
    mock.halt_delay = 50;
    session.default_poll_limit = 5;
    try std.testing.expectError(error.LoaderTimeout, session.uninit(.erase));
}
