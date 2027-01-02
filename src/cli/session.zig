//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Transport-agnostic `ProbeSession` trait and strict probe serial pinning
//! rules used by all `src/cli/` subcommands (implemented by mocks in unit tests
//! and wired to host USB/SWD/ROM-boot backends in `src/main.zig`).

const std = @import("std");
const rtt = @import("../rtt/root.zig");
const safety = @import("../safety.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");
const transport = @import("../transport.zig");

pub const SessionError = error{
    ProbeNotFound,
    AmbiguousProbe,
    DuplicateSerial,
    PermissionDenied,
    Disconnected,
    Timeout,
    IoError,
    Unsupported,
    TargetLocked,
    FileNotFound,
    OutOfBounds,
    LeaseHookFailed,
    BootError,
    OutOfMemory,
};

pub const ConnectOpts = struct {
    serial: ?[]const u8 = null,
    speed_khz: u32 = 1000,
    under_reset: bool = false,
    core: u8 = 0,
};

/// Read-only non-halting target health snapshot (`post_run_check.py --mode swd` parity).
pub const TargetHealth = struct {
    vtref_mv: ?u16 = null,
    dpidr: u32 = 0,
    cpuid: u32 = 0,
    dhcsr: u32 = 0,
    core: u8 = 0,
    pnr_buf: [16]u8 = @splat(0),
    pnr_len: u8 = 0,

    pub const dhcsr_s_halt: u32 = 1 << 17;
    pub const dhcsr_s_lockup: u32 = 1 << 19;

    pub fn isHalted(self: TargetHealth) bool {
        return (self.dhcsr & dhcsr_s_halt) != 0;
    }

    pub fn isLockedUp(self: TargetHealth) bool {
        return (self.dhcsr & dhcsr_s_lockup) != 0;
    }

    pub fn pnrSlice(self: *const TargetHealth) ?[]const u8 {
        if (self.pnr_len == 0) return null;
        return self.pnr_buf[0..self.pnr_len];
    }

    pub fn setPnr(self: *TargetHealth, raw: []const u8) void {
        const n = @min(self.pnr_buf.len, raw.len);
        @memcpy(self.pnr_buf[0..n], raw[0..n]);
        self.pnr_len = @intCast(n);
    }

    pub fn identifyTarget(self: *const TargetHealth) ?target.TargetInfo {
        return target.identify(self.cpuid, self.pnrSlice());
    }
};

pub const EraseKind = enum {
    code_chip,
    code_range,
    data_flash,
};

pub const EraseReport = struct {
    kind: []const u8,
    addr: u32,
    bytes: u32,
};

pub const BootInfo = struct {
    device: ?target.DeviceId = null,
    dlm_state: []const u8 = "OEM_PL2",
    security_flags: u32 = 0,
    idau_boundary: u32 = 0,
};

pub const BootDlmRequest = struct {
    initialize: bool = false,
    transition: ?[]const u8 = null,
};

pub const LeaseAction = enum { acquire, release };

pub const GdbServeRequest = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 2331,
    device: target.DeviceId,
    policy: safety.Policy = .{},
    once: bool = false,
    json: bool = false,
    serial: []const u8 = "",
};

pub const FaultDumpResult = struct {
    cores: [2]swd.fault.CoreFaultSnapshot = .{ .{}, .{} },
    count: u8 = 0,

    pub fn slice(self: *const FaultDumpResult) []const swd.fault.CoreFaultSnapshot {
        return self.cores[0..self.count];
    }
};

pub const SwoCaptureRequest = struct {
    cpu_hz: u32,
    baud_hz: u32 = 2_000_000,
    port: ?u5 = 0,
    uart_path: ?[]const u8 = null,
    until_pattern: ?[]const u8 = null,
    timeout_ms: u32 = 5_000,
    raw: bool = false,
};

pub const SwoCaptureResult = struct {
    status: []const u8,
    baud_applied: u32 = 0,
    acpr: u16 = 0,
    raw_bytes: usize = 0,
    packets: u64 = 0,
    overflows: u64 = 0,
    elapsed_ms: u64 = 0,
    matched: bool = false,
    timed_out: bool = false,
    text: []u8,

    pub fn deinit(self: *SwoCaptureResult, alloc: std.mem.Allocator) void {
        alloc.free(self.text);
        self.* = undefined;
    }
};

/// High-level probe, target, ROM-boot, and host-file session interface.
pub const ProbeSession = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        listProbes: *const fn (*anyopaque, std.mem.Allocator) SessionError![]transport.ProbeInfo,
        connect: *const fn (*anyopaque, ConnectOpts) SessionError!transport.ProbeInfo,
        disconnect: *const fn (*anyopaque) void,
        readInfo: *const fn (*anyopaque, ?target.TargetInfo) SessionError!TargetHealth,
        readMem: *const fn (*anyopaque, u32, []u8) SessionError!void,
        writeMem: *const fn (*anyopaque, u32, []const u8) SessionError!void,
        programSegment: *const fn (*anyopaque, target.DeviceId, u32, []const u8) SessionError!void,
        eraseRegion: *const fn (*anyopaque, target.DeviceId, EraseKind, ?u32, ?u32) SessionError!EraseReport,
        halt: *const fn (*anyopaque) SessionError!void,
        resumeCore: *const fn (*anyopaque) SessionError!void,
        reset: *const fn (*anyopaque, bool, swd.types.ResetMode) SessionError!void,
        powerCycleBoard: *const fn (*anyopaque) SessionError!void,
        bootInfo: *const fn (*anyopaque, ?[]const u8) SessionError!BootInfo,
        bootDlm: *const fn (*anyopaque, ?[]const u8, BootDlmRequest) SessionError!BootInfo,
        bootFlash: *const fn (*anyopaque, ?[]const u8, target.DeviceId, u32, []const u8) SessionError!void,
        bootErase: *const fn (*anyopaque, ?[]const u8, target.DeviceId, ?u32, ?u32) SessionError!u32,
        readHostFile: *const fn (*anyopaque, std.mem.Allocator, []const u8) SessionError![]u8,
        runLeaseHook: *const fn (*anyopaque, []const u8, LeaseAction, []const u8, []const u8, ?[]const u8) SessionError!void,
        sleepMs: *const fn (*anyopaque, u32) void,
        nowMs: *const fn (*anyopaque) u64,
        serveGdb: ?*const fn (*anyopaque, std.mem.Allocator, GdbServeRequest, *std.Io.Writer, *std.Io.Writer) SessionError!void = null,
        faultDump: ?*const fn (*anyopaque, swd.fault.CoreSelect, bool) SessionError!FaultDumpResult = null,
        captureSwo: ?*const fn (*anyopaque, std.mem.Allocator, SwoCaptureRequest, ?*std.Io.Writer) SessionError!SwoCaptureResult = null,
    };

    pub fn listProbes(self: ProbeSession, alloc: std.mem.Allocator) SessionError![]transport.ProbeInfo {
        return self.vtable.listProbes(self.ptr, alloc);
    }
    pub fn connect(self: ProbeSession, opts: ConnectOpts) SessionError!transport.ProbeInfo {
        return self.vtable.connect(self.ptr, opts);
    }
    pub fn disconnect(self: ProbeSession) void {
        self.vtable.disconnect(self.ptr);
    }
    pub fn readInfo(self: ProbeSession, hint: ?target.TargetInfo) SessionError!TargetHealth {
        return self.vtable.readInfo(self.ptr, hint);
    }
    pub fn readMem(self: ProbeSession, addr: u32, buf: []u8) SessionError!void {
        return self.vtable.readMem(self.ptr, addr, buf);
    }
    pub fn writeMem(self: ProbeSession, addr: u32, data: []const u8) SessionError!void {
        return self.vtable.writeMem(self.ptr, addr, data);
    }
    pub fn readU32(self: ProbeSession, addr: u32) SessionError!u32 {
        var raw: [4]u8 = undefined;
        try self.readMem(addr, &raw);
        return std.mem.readInt(u32, &raw, .little);
    }
    pub fn writeU32(self: ProbeSession, addr: u32, val: u32) SessionError!void {
        var raw: [4]u8 = undefined;
        std.mem.writeInt(u32, &raw, val, .little);
        return self.writeMem(addr, &raw);
    }
    pub fn programSegment(self: ProbeSession, dev: target.DeviceId, addr: u32, data: []const u8) SessionError!void {
        return self.vtable.programSegment(self.ptr, dev, addr, data);
    }
    pub fn eraseRegion(self: ProbeSession, dev: target.DeviceId, kind: EraseKind, addr: ?u32, len: ?u32) SessionError!EraseReport {
        return self.vtable.eraseRegion(self.ptr, dev, kind, addr, len);
    }
    pub fn halt(self: ProbeSession) SessionError!void {
        return self.vtable.halt(self.ptr);
    }
    pub fn resumeCore(self: ProbeSession) SessionError!void {
        return self.vtable.resumeCore(self.ptr);
    }
    pub fn reset(self: ProbeSession, halt_after: bool, mode: swd.types.ResetMode) SessionError!void {
        return self.vtable.reset(self.ptr, halt_after, mode);
    }
    pub fn faultDump(self: ProbeSession, sel: swd.fault.CoreSelect, resume_after: bool) SessionError!FaultDumpResult {
        const func = self.vtable.faultDump orelse return error.Unsupported;
        return func(self.ptr, sel, resume_after);
    }
    pub fn captureSwo(
        self: ProbeSession,
        alloc: std.mem.Allocator,
        req: SwoCaptureRequest,
        stream_out: ?*std.Io.Writer,
    ) SessionError!SwoCaptureResult {
        const func = self.vtable.captureSwo orelse return error.Unsupported;
        return func(self.ptr, alloc, req, stream_out);
    }
    pub fn powerCycleBoard(self: ProbeSession) SessionError!void {
        return self.vtable.powerCycleBoard(self.ptr);
    }
    pub fn bootInfo(self: ProbeSession, port: ?[]const u8) SessionError!BootInfo {
        return self.vtable.bootInfo(self.ptr, port);
    }
    pub fn bootDlm(self: ProbeSession, port: ?[]const u8, req: BootDlmRequest) SessionError!BootInfo {
        return self.vtable.bootDlm(self.ptr, port, req);
    }
    pub fn bootFlash(self: ProbeSession, port: ?[]const u8, dev: target.DeviceId, addr: u32, data: []const u8) SessionError!void {
        return self.vtable.bootFlash(self.ptr, port, dev, addr, data);
    }
    pub fn bootErase(self: ProbeSession, port: ?[]const u8, dev: target.DeviceId, addr: ?u32, len: ?u32) SessionError!u32 {
        return self.vtable.bootErase(self.ptr, port, dev, addr, len);
    }
    pub fn readHostFile(self: ProbeSession, alloc: std.mem.Allocator, path: []const u8) SessionError![]u8 {
        return self.vtable.readHostFile(self.ptr, alloc, path);
    }
    pub fn runLeaseHook(
        self: ProbeSession,
        hook: []const u8,
        action: LeaseAction,
        board: []const u8,
        serial: []const u8,
        token: ?[]const u8,
    ) SessionError!void {
        return self.vtable.runLeaseHook(self.ptr, hook, action, board, serial, token);
    }
    pub fn sleepMs(self: ProbeSession, ms: u32) void {
        self.vtable.sleepMs(self.ptr, ms);
    }
    pub fn nowMs(self: ProbeSession) u64 {
        return self.vtable.nowMs(self.ptr);
    }
    pub fn serveGdb(
        self: ProbeSession,
        alloc: std.mem.Allocator,
        req: GdbServeRequest,
        out: *std.Io.Writer,
        err_out: *std.Io.Writer,
    ) SessionError!void {
        const func = self.vtable.serveGdb orelse return error.Unsupported;
        return func(self.ptr, alloc, req, out, err_out);
    }

    /// View this session as an `rtt.MemAccess` for non-halting RTT polling.
    pub fn rttMem(self: *const ProbeSession) rtt.MemAccess {
        return .{ .ptr = @constCast(self), .vtable = &rtt_mem_vtable };
    }

    /// View this session's monotonic clock as an `rtt.Clock`.
    pub fn rttClock(self: *const ProbeSession) rtt.Clock {
        return .{ .ptr = @constCast(self), .vtable = &rtt_clock_vtable };
    }
};

const rtt_mem_vtable = rtt.MemAccess.VTable{
    .readMem = sessionReadMem,
    .writeMem = sessionWriteMem,
};

const rtt_clock_vtable = rtt.Clock.VTable{
    .nowMs = sessionNowMs,
    .sleepMs = sessionSleepMs,
};

fn sessionReadMem(ptr: *anyopaque, addr: u32, buf: []u8) rtt.MemError!void {
    const sess: *const ProbeSession = @ptrCast(@alignCast(ptr));
    sess.readMem(addr, buf) catch |err| return mapToMemError(err);
}

fn sessionWriteMem(ptr: *anyopaque, addr: u32, data: []const u8) rtt.MemError!void {
    const sess: *const ProbeSession = @ptrCast(@alignCast(ptr));
    sess.writeMem(addr, data) catch |err| return mapToMemError(err);
}

fn sessionNowMs(ptr: *anyopaque) u64 {
    return @as(*const ProbeSession, @ptrCast(@alignCast(ptr))).nowMs();
}

fn sessionSleepMs(ptr: *anyopaque, ms: u32) void {
    @as(*const ProbeSession, @ptrCast(@alignCast(ptr))).sleepMs(ms);
}

fn mapToMemError(err: SessionError) rtt.MemError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.OutOfBounds => error.OutOfBounds,
        error.Disconnected => error.Disconnected,
        error.Unsupported => error.Unsupported,
        else => error.IoError,
    };
}

/// Fail-closed probe selection enforcing unique serials and explicit `--serial`
/// when multiple probes are attached.
pub fn selectProbe(
    probes: []const transport.ProbeInfo,
    requested_serial: ?[]const u8,
) SessionError!transport.ProbeInfo {
    try checkDuplicateSerials(probes);
    if (probes.len == 0) return error.ProbeNotFound;

    if (requested_serial) |wanted| {
        for (probes) |p| {
            if (serialsMatch(p.serial(), wanted)) return p;
        }
        return error.ProbeNotFound;
    }
    if (probes.len > 1) return error.AmbiguousProbe;
    return probes[0];
}

/// Reject any probe list containing duplicate non-empty serial numbers.
pub fn checkDuplicateSerials(probes: []const transport.ProbeInfo) SessionError!void {
    for (probes, 0..) |a, i| {
        if (a.serial().len == 0) continue;
        for (probes[i + 1 ..]) |b| {
            if (serialsMatch(a.serial(), b.serial())) return error.DuplicateSerial;
        }
    }
}

/// Format a numeric serial as 12-digit zero-padded ASCII (or pass through non-digits).
pub fn formatSerial12(raw: []const u8, buf: *[64]u8) []const u8 {
    if (raw.len == 0) return "000000000000";
    if (std.fmt.parseInt(u64, raw, 10)) |num| {
        return std.fmt.bufPrint(buf, "{d:0>12}", .{num}) catch raw;
    } else |_| {
        const n = @min(buf.len, raw.len);
        @memcpy(buf[0..n], raw[0..n]);
        return buf[0..n];
    }
}

/// Compare two serials, treating zero-padded decimal serials (`1086567198` vs `001086567198`) as equal.
pub fn serialsMatch(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    const na = std.fmt.parseInt(u64, a, 10) catch return false;
    const nb = std.fmt.parseInt(u64, b, 10) catch return false;
    return na == nb;
}

test "selectProbe pins 12-digit serials and fails closed on duplicates or ambiguity" {
    const p1 = transport.ProbeInfo.init(.jlink_ob_usb, 0x1366, 0x0105, "001086567198", "J-Link OB");
    const p2 = transport.ProbeInfo.init(.cmsis_dap_v2, 0x0D28, 0x0204, "000000000042", "CMSIS-DAP");

    try std.testing.expectError(error.ProbeNotFound, selectProbe(&.{}, null));
    try std.testing.expectEqualStrings("001086567198", (try selectProbe(&.{p1}, null)).serial());
    try std.testing.expectError(error.AmbiguousProbe, selectProbe(&.{ p1, p2 }, null));
    try std.testing.expectEqualStrings("001086567198", (try selectProbe(&.{ p1, p2 }, "1086567198")).serial());
    try std.testing.expectError(error.ProbeNotFound, selectProbe(&.{ p1, p2 }, "999999999999"));
    try std.testing.expectError(error.DuplicateSerial, selectProbe(&.{ p1, p1 }, "001086567198"));

    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("001086567198", formatSerial12("1086567198", &buf));
}
