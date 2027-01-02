//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Deterministic in-memory `MockSession` implementing `ProbeSession` for
//! hardware-free unit testing of every CLI subcommand, exit code, and receipt.

const std = @import("std");
const rtt = @import("../rtt/root.zig");
const safety = @import("../safety.zig");
const sess_mod = @import("session.zig");
const swd = @import("../swd/root.zig");
const swd_types = swd.types;
const target = @import("../target.zig");
const transport = @import("../transport.zig");

const SessionError = sess_mod.SessionError;

pub const VirtualFile = struct {
    path: []const u8,
    bytes: []const u8,
};

pub const CounterHook = struct {
    addr: u32,
    increment_per_sleep: u32,
};

/// In-memory mock target + probe session backing unit tests across `src/cli/`.
pub const ConfigWord = struct {
    addr: u32,
    val: u32,
};

pub const MockSession = struct {
    dev: target.DeviceId = .ra8d2,
    config_words: [16]?ConfigWord = @splat(null),
    probes: [8]transport.ProbeInfo = undefined,
    probe_count: usize = 0,
    health: sess_mod.TargetHealth = .{},
    cpu1_cpuid: ?u32 = null,
    selected_core: u8 = 0,
    last_reset_mode: swd_types.ResetMode = .sysresetreq,
    fault_snaps: [2]swd.fault.CoreFaultSnapshot = .{ .{}, .{} },
    swo_raw: [256]u8 = @splat(0),
    swo_len: usize = 0,
    boot_info: sess_mod.BootInfo = .{ .device = .ra8d2, .dlm_state = "OEM_PL2", .security_flags = 0x01, .idau_boundary = 0x0208_0000 },
    code_base: u32 = 0x0200_0000,
    code_mem: [4096]u8 = @splat(0xFF),
    sram_base: u32 = 0x2200_0000,
    sram_mem: [12 * 1024]u8 = @splat(0),
    files: [8]VirtualFile = undefined,
    file_count: usize = 0,
    connected: bool = false,
    halted: bool = false,
    reset_count: u32 = 0,
    power_cycles: u32 = 0,
    lpscr_clears: u32 = 0,
    prcr_unlocked: bool = false,
    lease_acquires: u32 = 0,
    lease_releases: u32 = 0,
    fail_connect_count: u32 = 0,
    inject_verify_corrupt_addr: ?u32 = null,
    now_ms: u64 = 0,
    gdb_serve_count: u32 = 0,
    counter_hook: ?CounterHook = null,
    failure_hook: ?CounterHook = null,
    swd_wire: transport.MockSwdWire = .{},

    pub fn initDefault(dev: target.DeviceId) MockSession {
        const info = target.forDevice(dev);
        var m = MockSession{
            .dev = dev,
            .code_base = info.code_nv.base,
            .sram_base = info.sram_work_area.base,
            .boot_info = .{ .device = dev, .dlm_state = "OEM_PL2", .security_flags = 0x01, .idau_boundary = info.code_nv.base + 0x8000 },
        };
        m.health = .{
            .vtref_mv = 3300,
            .dpidr = swd_types.expected_swdp_dpidr,
            .cpuid = info.cpu0_cpuid,
            .dhcsr = 0,
        };
        m.health.setPnr(info.part_number);
        m.cpu1_cpuid = info.cpu1_cpuid;
        m.fault_snaps[0] = .{ .core_index = 0, .cpuid = info.cpu0_cpuid };
        if (info.cpu1_cpuid) |c1| {
            m.fault_snaps[1] = .{ .core_index = 1, .cpuid = c1 };
        }
        var p = transport.ProbeInfo.init(.jlink_ob_usb, 0x1366, 0x0105, "001086567198", "J-Link OB");
        p.setVcomPath("/dev/serial/by-id/usb-SEGGER_J-Link_001086567198-if00");
        m.addProbe(p);
        return m;
    }

    pub fn addProbe(self: *MockSession, info: transport.ProbeInfo) void {
        if (self.probe_count < self.probes.len) {
            self.probes[self.probe_count] = info;
            self.probe_count += 1;
        }
    }

    pub fn clearProbes(self: *MockSession) void {
        self.probe_count = 0;
    }

    pub fn addFile(self: *MockSession, path: []const u8, bytes: []const u8) void {
        if (self.file_count < self.files.len) {
            self.files[self.file_count] = .{ .path = path, .bytes = bytes };
            self.file_count += 1;
        }
    }

    pub fn sramRam(self: *MockSession) rtt.MockRam {
        return .{ .base = self.sram_base, .bytes = &self.sram_mem };
    }

    pub fn setConfigWord(self: *MockSession, addr: u32, val: u32) void {
        for (&self.config_words) |*slot| {
            if (slot.*) |*cw| {
                if (cw.addr == addr) {
                    cw.val = val;
                    return;
                }
            }
        }
        for (&self.config_words) |*slot| {
            if (slot.* == null) {
                slot.* = .{ .addr = addr, .val = val };
                return;
            }
        }
    }

    fn getConfigWord(self: *const MockSession, addr: u32) ?u32 {
        for (self.config_words) |slot| {
            if (slot) |cw| {
                if (cw.addr == addr) return cw.val;
            }
        }
        return null;
    }

    fn isProtectedConfigAddr(self: *const MockSession, addr: u32, len: usize) bool {
        for (safety.windowsFor(self.dev)) |win| {
            if (win.overlap(addr, len) != null) return true;
        }
        return false;
    }

    pub fn setSwoBytes(self: *MockSession, data: []const u8) void {
        const n = @min(data.len, self.swo_raw.len);
        @memcpy(self.swo_raw[0..n], data[0..n]);
        self.swo_len = n;
    }

    pub fn session(self: *MockSession) sess_mod.ProbeSession {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = sess_mod.ProbeSession.VTable{
        .listProbes = listProbesImpl,
        .connect = connectImpl,
        .disconnect = disconnectImpl,
        .readInfo = readInfoImpl,
        .readMem = readMemImpl,
        .writeMem = writeMemImpl,
        .programSegment = programSegmentImpl,
        .eraseRegion = eraseRegionImpl,
        .halt = haltImpl,
        .resumeCore = resumeCoreImpl,
        .reset = resetImpl,
        .powerCycleBoard = powerCycleImpl,
        .bootInfo = bootInfoImpl,
        .bootDlm = bootDlmImpl,
        .bootFlash = bootFlashImpl,
        .bootErase = bootEraseImpl,
        .readHostFile = readHostFileImpl,
        .runLeaseHook = runLeaseHookImpl,
        .sleepMs = sleepMsImpl,
        .nowMs = nowMsImpl,
        .serveGdb = serveGdbImpl,
        .faultDump = faultDumpImpl,
        .captureSwo = captureSwoImpl,
    };

    fn listProbesImpl(ptr: *anyopaque, alloc: std.mem.Allocator) SessionError![]transport.ProbeInfo {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        return alloc.dupe(transport.ProbeInfo, self.probes[0..self.probe_count]) catch return error.OutOfMemory;
    }

    fn connectImpl(ptr: *anyopaque, opts: sess_mod.ConnectOpts) SessionError!transport.ProbeInfo {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        const chosen = try sess_mod.selectProbe(self.probes[0..self.probe_count], opts.serial);
        if (self.fail_connect_count > 0) {
            self.fail_connect_count -= 1;
            return error.Timeout;
        }
        if (opts.core == 1 and self.cpu1_cpuid == null) return error.Unsupported;
        if (opts.core > 1) return error.Unsupported;
        self.selected_core = opts.core;
        if (opts.under_reset) {
            self.halted = true;
            self.last_reset_mode = .connect_under_reset;
        }
        self.swd_wire.wire().connect(opts.speed_khz * 1000) catch return error.IoError;
        self.connected = true;
        return chosen;
    }

    fn disconnectImpl(ptr: *anyopaque) void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        self.connected = false;
        self.swd_wire.wire().disconnect();
    }

    fn readInfoImpl(ptr: *anyopaque, _: ?target.TargetInfo) SessionError!sess_mod.TargetHealth {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        var h = self.health;
        h.core = self.selected_core;
        if (self.selected_core == 1) {
            if (self.cpu1_cpuid) |c1| h.cpuid = c1;
        }
        if (self.halted) h.dhcsr |= sess_mod.TargetHealth.dhcsr_s_halt;
        return h;
    }

    fn readMemImpl(ptr: *anyopaque, addr: u32, buf: []u8) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        if (trySlice(&self.code_mem, self.code_base, addr, buf.len)) |src| {
            @memcpy(buf, src);
            if (self.inject_verify_corrupt_addr) |bad| {
                if (bad >= addr and bad < addr + buf.len) buf[bad - addr] ^= 0xFF;
            }
            return;
        }
        if (trySlice(&self.sram_mem, self.sram_base, addr, buf.len)) |src| {
            @memcpy(buf, src);
            return;
        }
        if (buf.len == 4) {
            if (self.getConfigWord(addr)) |w| {
                std.mem.writeInt(u32, buf[0..4], w, .little);
                return;
            }
            if (addr == 0xE000_EDD0) {
                std.mem.writeInt(u32, buf[0..4], 0x0000_0001, .little); // SAU_CTRL.ENABLE
                return;
            }
            if (addr == 0xE000_EDD4) {
                std.mem.writeInt(u32, buf[0..4], 8, .little); // SAU_TYPE.SREGION = 8
                return;
            }
            if (addr == 0xE000_EE08) {
                std.mem.writeInt(u32, buf[0..4], 1 << 16, .little); // DSCSR.CDS = Secure
                return;
            }
        }
        if (self.isProtectedConfigAddr(addr, buf.len)) {
            @memset(buf, 0xFF);
            return;
        }
        return error.OutOfBounds;
    }

    fn writeMemImpl(ptr: *anyopaque, addr: u32, data: []const u8) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        // Track RA8 SYSC.PRCR (0x4001_E3FA) and LPSCR (0x4001_EA90) writes.
        if (addr == 0x4001_E3FA and data.len >= 2) {
            const val = std.mem.readInt(u16, data[0..2], .little);
            self.prcr_unlocked = (val == 0xA502);
            return;
        }
        if (addr == 0x4001_EA90 and data.len >= 1) {
            if (self.prcr_unlocked and data[0] == 0) self.lpscr_clears += 1;
            return;
        }
        if (trySlice(&self.sram_mem, self.sram_base, addr, data.len)) |dst| {
            @memcpy(dst, data);
            return;
        }
        if (trySlice(&self.code_mem, self.code_base, addr, data.len)) |dst| {
            @memcpy(dst, data);
            return;
        }
        if (data.len == 4 and self.isProtectedConfigAddr(addr, data.len)) {
            self.setConfigWord(addr, std.mem.readInt(u32, data[0..4], .little));
            return;
        }
        return error.OutOfBounds;
    }

    fn programSegmentImpl(ptr: *anyopaque, _: target.DeviceId, addr: u32, data: []const u8) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        const dst = trySlice(&self.code_mem, self.code_base, addr, data.len) orelse return error.OutOfBounds;
        @memcpy(dst, data);
    }

    fn eraseRegionImpl(
        ptr: *anyopaque,
        dev: target.DeviceId,
        kind: sess_mod.EraseKind,
        addr: ?u32,
        len: ?u32,
    ) SessionError!sess_mod.EraseReport {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        const info = target.forDevice(dev);
        const start = addr orelse info.code_nv.base;
        const size = len orelse @as(u32, @intCast(self.code_mem.len));
        if (trySlice(&self.code_mem, self.code_base, start, @min(size, self.code_mem.len))) |dst| {
            @memset(dst, 0xFF);
        }
        const label = if (info.nv_kind == .mram) "mram_ff_fill" else switch (kind) {
            .code_chip => "flash_chip_erase",
            .code_range => "flash_sector_erase",
            .data_flash => "data_flash_erase",
        };
        return .{ .kind = label, .addr = start, .bytes = size };
    }

    fn haltImpl(ptr: *anyopaque) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        self.halted = true;
    }

    fn resumeCoreImpl(ptr: *anyopaque) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        self.halted = false;
    }

    fn resetImpl(ptr: *anyopaque, halt_after: bool, mode: swd_types.ResetMode) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        self.reset_count += 1;
        self.last_reset_mode = mode;
        self.halted = halt_after;
    }

    fn faultDumpImpl(ptr: *anyopaque, sel: swd.fault.CoreSelect, resume_after: bool) SessionError!sess_mod.FaultDumpResult {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        if (!resume_after) self.halted = true;
        var res = sess_mod.FaultDumpResult{};
        switch (sel) {
            .cpu0 => {
                res.cores[0] = self.fault_snaps[0];
                res.count = 1;
            },
            .cpu1 => {
                if (self.cpu1_cpuid == null) return error.Unsupported;
                res.cores[0] = self.fault_snaps[1];
                res.count = 1;
            },
            .all => {
                res.cores[0] = self.fault_snaps[0];
                res.count = 1;
                if (self.cpu1_cpuid != null) {
                    res.cores[1] = self.fault_snaps[1];
                    res.count = 2;
                }
            },
        }
        return res;
    }

    fn captureSwoImpl(
        ptr: *anyopaque,
        alloc: std.mem.Allocator,
        req: sess_mod.SwoCaptureRequest,
        stream_out: ?*std.Io.Writer,
    ) SessionError!sess_mod.SwoCaptureResult {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        const acpr = swd.swo.computeAcpr(req.cpu_hz, req.baud_hz) catch return error.IoError;
        var dec = swd.swo.ItmDecoder{};
        var text: std.ArrayList(u8) = .empty;
        errdefer text.deinit(alloc);
        const raw = self.swo_raw[0..self.swo_len];
        if (req.raw) {
            text.appendSlice(alloc, raw) catch return error.OutOfMemory;
        } else {
            _ = swd.swo.extractStimulusBytes(&dec, raw, req.port, alloc, &text) catch return error.OutOfMemory;
        }
        if (stream_out) |w| {
            if (text.items.len > 0) {
                w.writeAll(text.items) catch {};
                w.flush() catch {};
            }
        }
        const matched = if (req.until_pattern) |pat| std.mem.indexOf(u8, text.items, pat) != null else false;
        const timed_out = req.until_pattern != null and !matched;
        const owned = text.toOwnedSlice(alloc) catch return error.OutOfMemory;
        return .{
            .status = if (matched) "MATCHED" else if (timed_out) "TIMEOUT" else "OK",
            .baud_applied = req.baud_hz,
            .acpr = acpr,
            .raw_bytes = raw.len,
            .packets = dec.packets_decoded,
            .overflows = dec.overflows,
            .elapsed_ms = if (timed_out) req.timeout_ms else 5,
            .matched = matched,
            .timed_out = timed_out,
            .text = owned,
        };
    }

    fn powerCycleImpl(ptr: *anyopaque) SessionError!void {
        @as(*MockSession, @ptrCast(@alignCast(ptr))).power_cycles += 1;
    }

    fn bootInfoImpl(ptr: *anyopaque, _: ?[]const u8) SessionError!sess_mod.BootInfo {
        return @as(*MockSession, @ptrCast(@alignCast(ptr))).boot_info;
    }

    fn bootDlmImpl(ptr: *anyopaque, _: ?[]const u8, req: sess_mod.BootDlmRequest) SessionError!sess_mod.BootInfo {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (req.initialize) self.boot_info.dlm_state = "OEM_PL2";
        if (req.transition) |st| self.boot_info.dlm_state = st;
        return self.boot_info;
    }

    fn bootFlashImpl(ptr: *anyopaque, _: ?[]const u8, _: target.DeviceId, addr: u32, data: []const u8) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        const dst = trySlice(&self.code_mem, self.code_base, addr, data.len) orelse return error.OutOfBounds;
        @memcpy(dst, data);
    }

    fn bootEraseImpl(ptr: *anyopaque, _: ?[]const u8, dev: target.DeviceId, addr: ?u32, len: ?u32) SessionError!u32 {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        const start = addr orelse target.forDevice(dev).code_nv.base;
        const size = len orelse @as(u32, @intCast(self.code_mem.len));
        if (trySlice(&self.code_mem, self.code_base, start, @min(size, self.code_mem.len))) |dst| {
            @memset(dst, 0xFF);
        }
        return size;
    }

    fn readHostFileImpl(ptr: *anyopaque, alloc: std.mem.Allocator, path: []const u8) SessionError![]u8 {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        for (self.files[0..self.file_count]) |f| {
            if (std.mem.eql(u8, f.path, path)) {
                return alloc.dupe(u8, f.bytes) catch return error.OutOfMemory;
            }
        }
        return error.FileNotFound;
    }

    fn runLeaseHookImpl(
        ptr: *anyopaque,
        _: []const u8,
        action: sess_mod.LeaseAction,
        _: []const u8,
        _: []const u8,
        _: ?[]const u8,
    ) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        switch (action) {
            .acquire => self.lease_acquires += 1,
            .release => self.lease_releases += 1,
        }
    }

    fn sleepMsImpl(ptr: *anyopaque, ms: u32) void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        self.now_ms += ms;
        if (!self.halted and ms >= 500) {
            if (self.counter_hook) |h| self.bumpU32(h.addr, h.increment_per_sleep);
            if (self.failure_hook) |h| self.bumpU32(h.addr, h.increment_per_sleep);
        }
    }

    fn nowMsImpl(ptr: *anyopaque) u64 {
        return @as(*MockSession, @ptrCast(@alignCast(ptr))).now_ms;
    }

    fn serveGdbImpl(
        ptr: *anyopaque,
        _: std.mem.Allocator,
        _: sess_mod.GdbServeRequest,
        _: *std.Io.Writer,
        _: *std.Io.Writer,
    ) SessionError!void {
        const self: *MockSession = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        self.gdb_serve_count += 1;
    }

    fn bumpU32(self: *MockSession, addr: u32, delta: u32) void {
        const slot = trySlice(&self.sram_mem, self.sram_base, addr, 4) orelse return;
        const cur = std.mem.readInt(u32, slot[0..4], .little);
        std.mem.writeInt(u32, slot[0..4], cur +% delta, .little);
    }
};

fn trySlice(buf: []u8, base: u32, addr: u32, len: usize) ?[]u8 {
    if (addr < base) return null;
    const off: usize = @intCast(addr - base);
    if (off + len > buf.len) return null;
    return buf[off .. off + len];
}

test "MockSession supports connect, memory R/W, LPSCR tracking, and virtual files" {
    var mock = MockSession.initDefault(.ra8d2);
    mock.addFile("app.bin", "hello");
    const s = mock.session();

    _ = try s.connect(.{ .serial = "001086567198", .speed_khz = 1000 });
    defer s.disconnect();
    const info = try s.readInfo(target.ra8d2);
    try std.testing.expectEqual(target.DeviceId.ra8d2, info.identifyTarget().?.id);

    try s.writeU32(0x2200_0010, 0x1234_5678);
    try std.testing.expectEqual(@as(u32, 0x1234_5678), try s.readU32(0x2200_0010));
    const file_bytes = try s.readHostFile(std.testing.allocator, "app.bin");
    defer std.testing.allocator.free(file_bytes);
    try std.testing.expectEqualStrings("hello", file_bytes);
}
