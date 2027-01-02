//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Transport-agnostic live probe engine (`LiveSwdEngine`) and ROM bootloader
//! helpers (`runBootInfo`, `runBootDlm`, `runBootFlash`, `runBootErase`)
//! bridging `transport.SwdWire` / `transport.SerialPort` to M2 SWD, M3 SRAM
//! loaders, M4 ROM boot, M5 CLI `ProbeSession`, and M6 `LiveDebugTarget`.

const std = @import("std");
const boot = @import("../boot/root.zig");
const cli_session = @import("../cli/session.zig");
const gdb_target = @import("gdb_target.zig");
const loader_bridge = @import("loader_bridge.zig");
const rtt = @import("../rtt/root.zig");
const safety = @import("../safety.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");
const transport = @import("../transport.zig");

const SessionError = cli_session.SessionError;

/// Active SWD connection state over an injected `transport.SwdWire`.
pub const LiveSwdEngine = struct {
    dp: swd.DebugPort,
    dual: swd.DualCoreSession,
    selected_core: swd.dual_core.CoreIndex = .cpu0,
    active_ap: swd.types.ApAddress = .{ .v1 = 0 },
    connected: bool = false,
    policy: safety.Policy = .{},

    /// Connect to an SWD target via `wire`, scan APs/ROM tables, and construct
    /// a single- or dual-core `DualCoreSession`. Supports connect-under-reset.
    pub fn attach(wire: transport.SwdWire, opts: cli_session.ConnectOpts) SessionError!LiveSwdEngine {
        var dp = swd.DebugPort.init(wire);
        const hz = @max(@as(u32, 100_000), opts.speed_khz * 1000);

        if (opts.under_reset) {
            wire.setReset(true) catch |e| return mapSwdError(e);
        }
        errdefer if (opts.under_reset) wire.setReset(false) catch {};

        _ = dp.connect(hz, false) catch |e| {
            // Fall back once to ADIv5.2/ADIv6 dormant-to-SWD wake sequence.
            _ = dp.connect(hz, true) catch return mapSwdError(e);
        };
        errdefer dp.disconnect();

        var eng = LiveSwdEngine{
            .dp = dp,
            .dual = swd.DualCoreSession.initSingle(swd.Core.init(swd.MemAp.init(&dp, .{ .v1 = 0 }))),
            .connected = true,
        };
        eng.rebindPointers();

        if (opts.under_reset) {
            eng.dual.cpu0.mem.write32(
                swd.cortex_m.reg_dhcsr,
                swd.cortex_m.dhcsr_dbgkey | swd.cortex_m.dhcsr_c_debugen | swd.cortex_m.dhcsr_c_halt,
            ) catch |e| return mapSwdError(e);
            eng.dual.cpu0.mem.write32(swd.cortex_m.reg_demcr, swd.cortex_m.demcr_vc_corereset) catch |e| return mapSwdError(e);
            wire.setReset(false) catch |e| return mapSwdError(e);
            eng.dual.cpu0.halt() catch |e| return mapSwdError(e);
            eng.dual.cpu0.mem.write32(swd.cortex_m.reg_demcr, 0) catch {};
        }

        const scan = swd.rom_table.scanAps(&eng.dp, 8) catch swd.rom_table.ScanResult{};
        if (scan.core_count > 0) {
            if (swd.DualCoreSession.fromScanResult(&eng.dp, scan)) |dual| {
                eng.dual = dual;
                eng.active_ap = dual.cpu0.mem.ap;
            } else |_| {}
        }
        eng.rebindPointers();
        if (opts.core == 0) {
            eng.selected_core = .cpu0;
            eng.active_ap = eng.dual.cpu0.mem.ap;
        } else if (opts.core == 1) {
            const c1 = eng.dual.cpu1 orelse return error.Unsupported;
            eng.selected_core = .cpu1;
            eng.active_ap = c1.mem.ap;
        } else {
            return error.Unsupported;
        }
        return eng;
    }

    pub fn activeCore(self: *LiveSwdEngine) SessionError!*swd.Core {
        if (!self.connected) return error.Disconnected;
        self.rebindPointers();
        return self.dual.core(self.selected_core) orelse return error.Unsupported;
    }

    /// Re-seat internal `MemAp.dp` pointers after moving `LiveSwdEngine` by value.
    pub fn rebindPointers(self: *LiveSwdEngine) void {
        self.dual.cpu0.mem.dp = &self.dp;
        if (self.dual.cpu1) |*c1| c1.mem.dp = &self.dp;
    }

    pub fn detach(self: *LiveSwdEngine) void {
        if (!self.connected) return;
        self.dp.disconnect();
        self.connected = false;
    }

    /// Strictly read-only, non-halting health and chip-identity probe.
    pub fn readInfo(self: *LiveSwdEngine, hint: ?target.TargetInfo) SessionError!cli_session.TargetHealth {
        if (!self.connected) return error.Disconnected;
        self.rebindPointers();
        const hint_id = if (hint) |h| h.id else null;
        const rep = swd.health.probeReadOnly(&self.dp, self.active_ap, hint_id) catch |e| return mapSwdError(e);
        var out = cli_session.TargetHealth{
            .vtref_mv = rep.vtref_mv,
            .dpidr = rep.dpidr,
            .cpuid = rep.cpuid,
            .dhcsr = rep.dhcsr,
            .core = @backingInt(self.selected_core),
        };
        const pnr = rep.pnrText();
        if (pnr.len > 0) out.setPnr(pnr);
        return out;
    }

    pub fn readMem(self: *LiveSwdEngine, addr: u32, buf: []u8) SessionError!void {
        const core = try self.activeCore();
        core.cleanDcacheRange(addr, buf.len) catch |e| return mapSwdError(e);
        if (buf.len == 4 and (addr & 3) == 0) {
            const w = core.mem.read32(addr) catch |e| return mapSwdError(e);
            std.mem.writeInt(u32, buf[0..4], w, .little);
            return;
        }
        core.mem.readBytes(addr, buf) catch |e| return mapSwdError(e);
    }

    /// Write target memory, preserving exact 8/16/32-bit bus width for aligned MMIO writes
    /// and maintaining L1 D-Cache coherency for SRAM writes when `SCB.CCR.DC == 1`.
    pub fn writeMem(self: *LiveSwdEngine, addr: u32, data: []const u8) SessionError!void {
        const core = try self.activeCore();
        core.cleanDcacheRange(addr, data.len) catch |e| return mapSwdError(e);
        if (data.len == 1) {
            core.mem.write8(addr, data[0]) catch |e| return mapSwdError(e);
        } else if (data.len == 2 and (addr & 1) == 0) {
            const v = std.mem.readInt(u16, data[0..2], .little);
            core.mem.write16(addr, v) catch |e| return mapSwdError(e);
        } else if (data.len == 4 and (addr & 3) == 0) {
            const v = std.mem.readInt(u32, data[0..4], .little);
            core.mem.write32(addr, v) catch |e| return mapSwdError(e);
        } else {
            core.mem.writeBytes(addr, data) catch |e| return mapSwdError(e);
        }
        core.cleanInvalidateDcacheRange(addr, data.len) catch |e| return mapSwdError(e);
    }

    pub fn programSegment(self: *LiveSwdEngine, dev: target.DeviceId, addr: u32, data: []const u8) SessionError!void {
        if (!self.connected) return error.Disconnected;
        self.rebindPointers();
        loader_bridge.programSegment(&self.dual, dev, addr, data, self.policy) catch |e| return mapBridgeError(e);
    }

    pub fn eraseRegion(
        self: *LiveSwdEngine,
        dev: target.DeviceId,
        kind: cli_session.EraseKind,
        addr: ?u32,
        len: ?u32,
    ) SessionError!cli_session.EraseReport {
        if (!self.connected) return error.Disconnected;
        self.rebindPointers();
        return loader_bridge.eraseRegion(&self.dual, dev, kind, addr, len, self.policy) catch |e| return mapBridgeError(e);
    }

    pub fn halt(self: *LiveSwdEngine) SessionError!void {
        const core = try self.activeCore();
        core.halt() catch |e| return mapSwdError(e);
    }

    pub fn resumeCore(self: *LiveSwdEngine) SessionError!void {
        const core = try self.activeCore();
        core.resumeCore() catch |e| return mapSwdError(e);
    }

    pub fn reset(self: *LiveSwdEngine, halt_after: bool, mode: swd.types.ResetMode) SessionError!void {
        const core = try self.activeCore();
        core.resetWithMode(mode, halt_after) catch |e| return mapSwdError(e);
    }

    pub fn faultDump(
        self: *LiveSwdEngine,
        sel: swd.fault.CoreSelect,
        resume_after: bool,
    ) SessionError!cli_session.FaultDumpResult {
        if (!self.connected) return error.Disconnected;
        self.rebindPointers();
        var res = cli_session.FaultDumpResult{};
        switch (sel) {
            .cpu0 => {
                res.cores[0] = swd.fault.captureCore(&self.dual.cpu0, 0, resume_after) catch |e| return mapSwdError(e);
                res.count = 1;
            },
            .cpu1 => {
                const c1 = self.dual.core(.cpu1) orelse return error.Unsupported;
                res.cores[0] = swd.fault.captureCore(c1, 1, resume_after) catch |e| return mapSwdError(e);
                res.count = 1;
            },
            .all => {
                res.cores[0] = swd.fault.captureCore(&self.dual.cpu0, 0, resume_after) catch |e| return mapSwdError(e);
                res.count = 1;
                if (self.dual.core(.cpu1)) |c1| {
                    res.cores[1] = swd.fault.captureCore(c1, 1, resume_after) catch |e| return mapSwdError(e);
                    res.count = 2;
                }
            },
        }
        return res;
    }

    pub fn captureSwo(
        self: *LiveSwdEngine,
        alloc: std.mem.Allocator,
        req: cli_session.SwoCaptureRequest,
        stream_out: ?*std.Io.Writer,
        clock: rtt.Clock,
        uart_port: ?transport.SerialPort,
    ) SessionError!cli_session.SwoCaptureResult {
        const core = try self.activeCore();
        const port_mask: u32 = if (req.port) |p| (@as(u32, 1) << p) else 0xFFFF_FFFF;
        const acpr = swd.swo.configureTarget(core, .{
            .cpu_hz = req.cpu_hz,
            .baud_hz = req.baud_hz,
            .port_mask = port_mask,
        }) catch |e| return mapSwdError(e);
        defer swd.swo.disableTarget(core, null) catch {};

        var applied_baud: u32 = req.baud_hz;
        if (uart_port) |sp| {
            sp.setBaud(req.baud_hz) catch return error.IoError;
        } else {
            applied_baud = self.dp.wire.startSwo(req.baud_hz) catch |e| return mapSwdError(e);
        }
        defer if (uart_port == null) self.dp.wire.stopSwo();

        var dec = swd.swo.ItmDecoder{};
        var text: std.ArrayList(u8) = .empty;
        errdefer text.deinit(alloc);
        var raw_total: usize = 0;
        var buf: [256]u8 = undefined;
        const start_ms = clock.nowMs();

        var matched = false;
        var timed_out = false;
        while (true) {
            const n: usize = if (uart_port) |sp|
                sp.read(&buf, 20) catch |e| switch (e) {
                    error.Timeout => 0,
                    else => return error.IoError,
                }
            else
                self.dp.wire.readSwo(&buf, 20) catch |e| switch (e) {
                    error.Timeout => 0,
                    else => return mapSwdError(e),
                };

            if (n > 0) {
                raw_total += n;
                const prev_len = text.items.len;
                if (req.raw) {
                    text.appendSlice(alloc, buf[0..n]) catch return error.OutOfMemory;
                } else {
                    _ = swd.swo.extractStimulusBytes(&dec, buf[0..n], req.port, alloc, &text) catch return error.OutOfMemory;
                }
                if (stream_out) |w| {
                    if (text.items.len > prev_len) {
                        w.writeAll(text.items[prev_len..]) catch {};
                        w.flush() catch {};
                    }
                }
                if (req.until_pattern) |pat| {
                    if (std.mem.indexOf(u8, text.items, pat) != null) {
                        matched = true;
                        break;
                    }
                }
            }

            if (clock.nowMs() - start_ms >= req.timeout_ms) {
                timed_out = req.until_pattern != null;
                break;
            }
            if (n == 0) clock.sleepMs(10);
        }

        const owned = text.toOwnedSlice(alloc) catch return error.OutOfMemory;
        return .{
            .status = if (matched) "MATCHED" else if (timed_out) "TIMEOUT" else "OK",
            .baud_applied = applied_baud,
            .acpr = acpr,
            .raw_bytes = raw_total,
            .packets = dec.packets_decoded,
            .overflows = dec.overflows,
            .elapsed_ms = clock.nowMs() - start_ms,
            .matched = matched,
            .timed_out = timed_out,
            .text = owned,
        };
    }

    pub fn makeGdbTarget(self: *LiveSwdEngine, dev: target.DeviceId, policy: safety.Policy) gdb_target.LiveDebugTarget {
        self.rebindPointers();
        return gdb_target.LiveDebugTarget.init(dev, &self.dual, policy);
    }
};

/// Execute `boot info` over a connected `transport.SerialPort` (MD=0 ROM boot).
pub fn runBootInfo(serial_port: transport.SerialPort, mode: boot.LinkMode) SessionError!cli_session.BootInfo {
    var adapter = boot.SerialPortAdapter{ .port = serial_port, .timeout_ms = 1000 };
    var sess = boot.BootSession.init(adapter.stream(), mode, .default_safe);
    sess.handshake() catch return error.BootError;
    sess.inquiry() catch return error.BootError;
    const rep = sess.inspectDlmAndIdau() catch return error.BootError;
    return .{
        .device = null,
        .dlm_state = rep.dlm_state.label(),
        .security_flags = rep.security_flags.raw,
        .idau_boundary = rep.idau.code_secure_bytes,
    };
}

/// Execute `boot dlm` (`--initialize` or `--transition`) over `transport.SerialPort`.
pub fn runBootDlm(
    serial_port: transport.SerialPort,
    mode: boot.LinkMode,
    req: cli_session.BootDlmRequest,
    policy: boot.SafetyPolicy,
) SessionError!cli_session.BootInfo {
    var adapter = boot.SerialPortAdapter{ .port = serial_port, .timeout_ms = 1000 };
    var sess = boot.BootSession.init(adapter.stream(), mode, policy);
    sess.handshake() catch return error.BootError;
    sess.inquiry() catch return error.BootError;
    const before = sess.inspectDlmAndIdau() catch return error.BootError;

    if (req.initialize) {
        sess.initialize() catch return error.BootError;
    }
    if (req.transition) |name| {
        const dst = parseDlmState(name) orelse return error.BootError;
        sess.transitionDlm(before.dlm_state, dst, null) catch return error.BootError;
    }
    const after = sess.inspectDlmAndIdau() catch before;
    return .{
        .device = null,
        .dlm_state = after.dlm_state.label(),
        .security_flags = after.security_flags.raw,
        .idau_boundary = after.idau.code_secure_bytes,
    };
}

/// Execute `boot flash` over `transport.SerialPort`.
pub fn runBootFlash(
    serial_port: transport.SerialPort,
    mode: boot.LinkMode,
    addr: u32,
    data: []const u8,
    policy: boot.SafetyPolicy,
) SessionError!void {
    var adapter = boot.SerialPortAdapter{ .port = serial_port, .timeout_ms = 2000 };
    var sess = boot.BootSession.init(adapter.stream(), mode, policy);
    sess.handshake() catch return error.BootError;
    sess.inquiry() catch return error.BootError;
    sess.write(addr, data) catch return error.BootError;
}

/// Execute `boot erase` over `transport.SerialPort`.
pub fn runBootErase(
    serial_port: transport.SerialPort,
    mode: boot.LinkMode,
    dev: target.DeviceId,
    addr_opt: ?u32,
    len_opt: ?u32,
    policy: boot.SafetyPolicy,
) SessionError!u32 {
    const info = target.forDevice(dev);
    const start = addr_opt orelse info.code_nv.base;
    const len = len_opt orelse info.code_nv.size;
    if (len == 0) return error.OutOfBounds;
    const end_addr = start + len - 1;

    var adapter = boot.SerialPortAdapter{ .port = serial_port, .timeout_ms = 2000 };
    var sess = boot.BootSession.init(adapter.stream(), mode, policy);
    sess.handshake() catch return error.BootError;
    sess.inquiry() catch return error.BootError;
    sess.erase(start, end_addr) catch return error.BootError;
    return len;
}

pub fn parseDlmState(name: []const u8) ?boot.DlmState {
    const states = [_]boot.DlmState{
        .cm,      .ssd,     .nsecsd,  .dpl,     .lck_dbg, .lck_boot,
        .rma_req, .rma_ack, .oem_pl2, .oem_pl1, .oem_pl0,
    };
    for (states) |st| {
        if (std.ascii.eqlIgnoreCase(name, st.label())) return st;
    }
    return null;
}

pub fn mapSwdError(err: swd.types.SwdError) SessionError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.Disconnected => error.Disconnected,
        error.Unsupported => error.Unsupported,
        else => error.IoError,
    };
}

pub fn mapBridgeError(err: loader_bridge.BridgeError) SessionError {
    return switch (err) {
        error.SafetyRefused => error.TargetLocked,
        error.UnsupportedAddress => error.OutOfBounds,
        error.Timeout => error.Timeout,
        error.LoaderFailed, error.SwdError => error.IoError,
    };
}

test "LiveSwdEngine attaches, scans dual cores, reads non-halting health, and preserves MMIO widths" {
    var bus = swd.mock_bus.MockSwdBus{ .vtref_mv = 3305 };
    bus.setAp(0, 0x8477_0001, 0);
    bus.setAp(1, 0x8477_0001, 0);
    bus.putApWord(0, swd.cortex_m.reg_cpuid, 0x411F_D231);
    bus.putApWord(1, swd.cortex_m.reg_cpuid, 0x410F_D214);
    bus.putBytes(target.ra8d2.pnr_addr, "R7KA8D2KFLCAC   ");

    var eng = try LiveSwdEngine.attach(bus.wire(), .{ .speed_khz = 1000 });
    defer eng.detach();
    try std.testing.expectEqual(@as(u8, 2), eng.dual.coreCount());

    const h = try eng.readInfo(target.ra8d2);
    try std.testing.expectEqual(@as(?u16, 3305), h.vtref_mv);
    try std.testing.expectEqual(target.DeviceId.ra8d2, h.identifyTarget().?.id);
    try std.testing.expect(!bus.wroteAddr(swd.cortex_m.reg_dhcsr));

    try eng.writeMem(0x4001_E3FA, &.{ 0x02, 0xA5 });
    try std.testing.expectEqual(@as(u32, 0x4001_E3FA), bus.writes[0].addr);
    try std.testing.expectEqual(@as(u32, 0xA502_0000), bus.writes[0].val);
}

test "LiveSwdEngine maintains L1 D-Cache coherency on SRAM readMem and writeMem when CCR.DC is set" {
    var bus = swd.mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    bus.putApWord(0, swd.cortex_m.reg_cpuid, 0x411F_D231);
    bus.putApWord(0, swd.cortex_m.reg_ccr, swd.cortex_m.ccr_dc_bit);
    bus.putApWord(0, swd.cortex_m.reg_ctr, 3 << 16); // 32B cache line
    bus.putWord(0x2200_0490, 0x0000_002A);
    bus.putWord(0x0200_0000, 0xDEAD_BEEF);

    var eng = try LiveSwdEngine.attach(bus.wire(), .{ .speed_khz = 1000 });
    defer eng.detach();

    // MRAM read must NOT issue any DCCMVAC write.
    var mram_buf: [4]u8 = undefined;
    try eng.readMem(0x0200_0000, &mram_buf);
    try std.testing.expectEqual(@as(usize, 0), bus.writes_len);

    // SRAM read must clean cache line (DCCMVAC) before reading SRAM.
    var sram_buf: [4]u8 = undefined;
    try eng.readMem(0x2200_0490, &sram_buf);
    try std.testing.expectEqual(@as(u32, 0x0000_002A), std.mem.readInt(u32, &sram_buf, .little));
    try std.testing.expectEqual(@as(usize, 1), bus.writes_len);
    try std.testing.expectEqual(swd.cortex_m.reg_dccmvac, bus.writes[0].addr);
    try std.testing.expectEqual(@as(u32, 0x2200_0480), bus.writes[0].val);

    // SRAM write must clean before writing and clean+invalidate (DCCIMVAC) after writing.
    try eng.writeMem(0x2200_0490, &.{ 0x78, 0x56, 0x34, 0x12 });
    try std.testing.expectEqual(@as(usize, 4), bus.writes_len);
    try std.testing.expectEqual(swd.cortex_m.reg_dccmvac, bus.writes[1].addr);
    try std.testing.expectEqual(@as(u32, 0x2200_0480), bus.writes[1].val);
    try std.testing.expectEqual(@as(u32, 0x2200_0490), bus.writes[2].addr);
    try std.testing.expectEqual(@as(u32, 0x1234_5678), bus.writes[2].val);
    try std.testing.expectEqual(swd.cortex_m.reg_dccimvac, bus.writes[3].addr);
    try std.testing.expectEqual(@as(u32, 0x2200_0480), bus.writes[3].val);
}
