//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Deterministic in-memory CoreSight SWD DP + multi-AP memory simulator
//! implementing `transport.SwdWire` for hardware-free unit testing across
//! `src/swd/` (DP pipelining, AP banks, CSW auto-increment, 1 KiB TAR wrap,
//! fault/WAIT injection, and read/write transaction logging).

const std = @import("std");
const transport = @import("../transport.zig");
const types = @import("types.zig");

const SwdError = types.SwdError;
const TransferRequest = types.TransferRequest;

pub const MemEntry = struct {
    ap: ?u8 = null,
    addr: u32,
    val: u32,
};

pub const MemWrite = struct {
    ap: u8,
    addr: u32,
    val: u32,
};

pub const ApState = struct {
    present: bool = false,
    idr: u32 = 0,
    base: u32 = 0,
    cfg: u32 = 0,
    csw: u32 = 0x2300_0002,
    tar: u32 = 0,
    tar_hi: u32 = 0,
    tar_writes: u32 = 0,
    core_regs: [128]u32 = @splat(0),
};

/// In-memory SWD target implementing real ADIv5.2 DP/AP pipelining (`RDBUFF`)
/// and per-AP sparse 32-bit word memory for unit tests.
pub const MockSwdBus = struct {
    dpidr: u32 = types.expected_swdp_dpidr,
    ctrl_stat: u32 = 0,
    select_reg: u32 = 0,
    select1_reg: u32 = 0,
    rdbuff: u32 = 0,
    vtref_mv: ?u16 = 3300,
    clock_hz: u32 = 1_000_000,
    connected: bool = false,
    reset_asserted: bool = false,
    reset_count: u32 = 0,
    swj_count: u32 = 0,
    power_ack_delay: u32 = 0,
    power_polls: u32 = 0,
    inject_wait_count: u32 = 0,
    inject_fault_once: bool = false,
    inject_connect_fails: u32 = 0,
    post_reset_waits: u32 = 0,
    post_reset_faults: u32 = 0,
    auto_halt_on_debugen: bool = true,
    aps: [8]ApState = @splat(.{}),
    mem: [256]MemEntry = undefined,
    mem_len: usize = 0,
    writes: [128]MemWrite = undefined,
    writes_len: usize = 0,
    select_writes: u32 = 0,

    pub fn setAp(self: *MockSwdBus, idx: u8, idr: u32, base: u32) void {
        self.aps[idx] = .{ .present = true, .idr = idr, .base = base };
    }

    pub fn putWord(self: *MockSwdBus, addr: u32, val: u32) void {
        self.putApWord(null, addr, val);
    }

    pub fn putApWord(self: *MockSwdBus, ap: ?u8, addr: u32, val: u32) void {
        for (self.mem[0..self.mem_len]) |*e| {
            if (e.ap == ap and e.addr == addr) {
                e.val = val;
                return;
            }
        }
        if (self.mem_len < self.mem.len) {
            self.mem[self.mem_len] = .{ .ap = ap, .addr = addr, .val = val };
            self.mem_len += 1;
        }
    }

    pub fn getWord(self: *const MockSwdBus, addr: u32) u32 {
        return self.getApWord(null, addr);
    }

    pub fn getApWord(self: *const MockSwdBus, ap: ?u8, addr: u32) u32 {
        if (ap) |idx| {
            for (self.mem[0..self.mem_len]) |e| {
                if (e.ap == idx and e.addr == addr) return e.val;
            }
        }
        for (self.mem[0..self.mem_len]) |e| {
            if (e.ap == null and e.addr == addr) return e.val;
        }
        return 0;
    }

    pub fn putBytes(self: *MockSwdBus, base_addr: u32, bytes: []const u8) void {
        var i: usize = 0;
        while (i < bytes.len) : (i += 1) {
            const addr = base_addr + @as(u32, @intCast(i));
            const word_addr = addr & ~@as(u32, 3);
            const shift: u5 = @intCast((addr & 3) * 8);
            var w = self.getWord(word_addr);
            w = (w & ~(@as(u32, 0xFF) << shift)) | (@as(u32, bytes[i]) << shift);
            self.putWord(word_addr, w);
        }
    }

    pub fn wroteAddr(self: *const MockSwdBus, addr: u32) bool {
        for (self.writes[0..self.writes_len]) |w| {
            if (w.addr == addr) return true;
        }
        return false;
    }

    pub fn wire(self: *MockSwdBus) transport.SwdWire {
        return .{ .ptr = self, .vtable = &.{
            .connect = connectImpl,
            .disconnect = disconnectImpl,
            .setClockHz = setClockHzImpl,
            .swjSequence = swjSequenceImpl,
            .transfer = transferImpl,
            .setReset = setResetImpl,
            .readVtrefMv = readVtrefMvImpl,
        } };
    }

    fn connectImpl(ptr: *anyopaque, clock_hz: u32) SwdError!void {
        const self: *MockSwdBus = @ptrCast(@alignCast(ptr));
        if (self.inject_connect_fails > 0) {
            self.inject_connect_fails -= 1;
            return error.Timeout;
        }
        self.connected = true;
        self.clock_hz = clock_hz;
    }

    fn disconnectImpl(ptr: *anyopaque) void {
        @as(*MockSwdBus, @ptrCast(@alignCast(ptr))).connected = false;
    }

    fn setClockHzImpl(ptr: *anyopaque, clock_hz: u32) SwdError!u32 {
        if (clock_hz == 0) return error.InvalidArgument;
        @as(*MockSwdBus, @ptrCast(@alignCast(ptr))).clock_hz = clock_hz;
        return clock_hz;
    }

    fn swjSequenceImpl(ptr: *anyopaque, _: u16, _: []const u8) SwdError!void {
        @as(*MockSwdBus, @ptrCast(@alignCast(ptr))).swj_count += 1;
    }

    fn setResetImpl(ptr: *anyopaque, asserted: bool) SwdError!void {
        const self: *MockSwdBus = @ptrCast(@alignCast(ptr));
        self.reset_asserted = asserted;
        if (asserted) self.reset_count += 1;
    }

    fn readVtrefMvImpl(ptr: *anyopaque) SwdError!?u16 {
        return @as(*MockSwdBus, @ptrCast(@alignCast(ptr))).vtref_mv;
    }

    fn transferImpl(ptr: *anyopaque, req: TransferRequest) SwdError!u32 {
        const self: *MockSwdBus = @ptrCast(@alignCast(ptr));
        if (!self.connected) return error.Disconnected;
        if (self.inject_wait_count > 0 and !(req.port == .dp and req.addr == 0x0)) {
            self.inject_wait_count -= 1;
            return error.AckWait;
        }
        if (self.inject_fault_once and !(req.port == .dp and req.addr == 0x0)) {
            self.inject_fault_once = false;
            self.ctrl_stat |= 0x0000_0020; // STICKYERR
            return error.AckFault;
        }
        return if (req.port == .dp) self.handleDp(req) else self.handleAp(req);
    }

    fn handleDp(self: *MockSwdBus, req: TransferRequest) u32 {
        if (req.dir == .read) {
            return switch (req.addr) {
                0x0 => self.dpidr,
                0x4 => self.readCtrlStat(),
                0xC => self.rdbuff,
                else => 0,
            };
        }
        switch (req.addr) {
            0x0 => {
                if ((req.wdata & 0x04) != 0) self.ctrl_stat &= ~@as(u32, 0x0000_0020);
                if ((req.wdata & 0x08) != 0) self.ctrl_stat &= ~@as(u32, 0x0000_0080);
                if ((req.wdata & 0x10) != 0) self.ctrl_stat &= ~@as(u32, 0x0000_0002);
            },
            0x4 => {
                const dpbanksel: u4 = @truncate(self.select_reg & 0xF);
                if (dpbanksel == 5) {
                    self.select1_reg = req.wdata;
                } else {
                    self.ctrl_stat = (self.ctrl_stat & 0xA000_00A2) | (req.wdata & 0x5FFF_FF5D);
                    self.power_polls = 0;
                }
            },
            0x8 => {
                self.select_reg = req.wdata;
                self.select_writes += 1;
            },
            else => {},
        }
        return 0;
    }

    fn readCtrlStat(self: *MockSwdBus) u32 {
        const req_mask: u32 = 0x5000_0000;
        if ((self.ctrl_stat & req_mask) == req_mask) {
            if (self.power_polls >= self.power_ack_delay) {
                self.ctrl_stat |= 0xA000_0000;
            } else {
                self.power_polls += 1;
            }
        } else {
            self.ctrl_stat &= ~@as(u32, 0xA000_0000);
        }
        return self.ctrl_stat;
    }

    fn handleAp(self: *MockSwdBus, req: TransferRequest) u32 {
        const sel: types.Select = @bitCast(self.select_reg);
        const prev = self.rdbuff;
        if (sel.apsel >= self.aps.len or !self.aps[sel.apsel].present) {
            if (req.dir == .read) self.rdbuff = 0;
            return prev;
        }
        const reg_off: u8 = (@as(u8, sel.apbanksel) << 4) | req.addr;
        const ap = &self.aps[sel.apsel];

        if (req.dir == .read) {
            self.rdbuff = switch (reg_off) {
                types.mem_ap.csw => ap.csw,
                types.mem_ap.tar => ap.tar,
                types.mem_ap.tar_hi => ap.tar_hi,
                types.mem_ap.drw => self.apMemRead(sel.apsel, ap),
                types.mem_ap.bd0 => self.getApWord(sel.apsel, (ap.tar & ~@as(u32, 0xF)) + 0x0),
                types.mem_ap.bd1 => self.getApWord(sel.apsel, (ap.tar & ~@as(u32, 0xF)) + 0x4),
                types.mem_ap.bd2 => self.getApWord(sel.apsel, (ap.tar & ~@as(u32, 0xF)) + 0x8),
                types.mem_ap.bd3 => self.getApWord(sel.apsel, (ap.tar & ~@as(u32, 0xF)) + 0xC),
                types.mem_ap.cfg => ap.cfg,
                types.mem_ap.base => ap.base,
                types.mem_ap.idr => ap.idr,
                else => 0,
            };
            return prev;
        }

        switch (reg_off) {
            types.mem_ap.csw => ap.csw = req.wdata,
            types.mem_ap.tar => {
                ap.tar = req.wdata;
                ap.tar_writes += 1;
            },
            types.mem_ap.tar_hi => ap.tar_hi = req.wdata,
            types.mem_ap.drw => self.apMemWrite(sel.apsel, ap, req.wdata),
            else => {},
        }
        return 0;
    }

    fn apMemRead(self: *MockSwdBus, ap_idx: u8, ap: *ApState) u32 {
        const addr = ap.tar & ~@as(u32, 3);
        const val = self.getApWord(ap_idx, addr);
        self.advanceTar(ap);
        return val;
    }

    fn apMemWrite(self: *MockSwdBus, ap_idx: u8, ap: *ApState, raw: u32) void {
        const size_code: u2 = @truncate(ap.csw & 0x3);
        const word_addr = ap.tar & ~@as(u32, 3);
        const target_ap: ?u8 = if (word_addr >= 0xE000_0000) ap_idx else null;
        const cur = self.getApWord(target_ap, word_addr);
        const next_val: u32 = switch (size_code) {
            0 => blk: {
                const sh: u5 = @intCast((ap.tar & 3) * 8);
                break :blk (cur & ~(@as(u32, 0xFF) << sh)) | (raw & (@as(u32, 0xFF) << sh));
            },
            1 => blk: {
                const sh: u5 = @intCast((ap.tar & 2) * 8);
                break :blk (cur & ~(@as(u32, 0xFFFF) << sh)) | (raw & (@as(u32, 0xFFFF) << sh));
            },
            else => raw,
        };
        self.putApWord(target_ap, word_addr, next_val);
        if (self.writes_len < self.writes.len) {
            self.writes[self.writes_len] = .{ .ap = ap_idx, .addr = ap.tar, .val = raw };
            self.writes_len += 1;
        }
        if (self.auto_halt_on_debugen and word_addr == 0xE000_EDF0 and (raw >> 16) == 0xA05F) {
            var st: u32 = (raw & 0xF) | (1 << 16); // S_REGRDY
            if ((raw & 0x3) == 0x3 or (raw & 0x5) == 0x5) st |= (1 << 17); // S_HALT
            self.putApWord(ap_idx, 0xE000_EDF0, st);
        }
        if (word_addr == 0xE000_EDF4) {
            const reg_sel: usize = raw & 0x7F;
            if ((raw & (1 << 16)) != 0) {
                ap.core_regs[reg_sel] = self.getApWord(ap_idx, 0xE000_EDF8);
            } else {
                self.putApWord(ap_idx, 0xE000_EDF8, ap.core_regs[reg_sel]);
            }
        }
        if (word_addr == 0xE000_ED0C and (raw >> 16) == 0x05FA and (raw & 0x4) != 0) {
            const demcr = self.getApWord(ap_idx, 0xE000_EDFC);
            if ((demcr & 1) != 0) {
                self.putApWord(ap_idx, 0xE000_EDF0, self.getApWord(ap_idx, 0xE000_EDF0) | (1 << 17) | (1 << 16));
            }
            if (self.post_reset_waits > 0) {
                self.inject_wait_count = self.post_reset_waits;
                self.post_reset_waits = 0;
            }
            if (self.post_reset_faults > 0) {
                self.inject_fault_once = true;
                self.post_reset_faults -= 1;
            }
        }
        self.advanceTar(ap);
    }

    fn advanceTar(self: *MockSwdBus, ap: *ApState) void {
        _ = self;
        if (((ap.csw >> 4) & 0x3) == 0) return;
        const step: u32 = switch (ap.csw & 0x3) {
            0 => 1,
            1 => 2,
            else => 4,
        };
        // Emulate hardware 1 KiB TAR wrap inside bits [9:0].
        ap.tar = (ap.tar & ~@as(u32, 0x3FF)) | ((ap.tar +% step) & 0x3FF);
    }
};

test "MockSwdBus emulates pipelined AP reads and 1 KiB TAR wrap" {
    var bus = MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    bus.putWord(0x2200_03FC, 0xCAFE_BABE);
    const w = bus.wire();
    try w.connect(1_000_000);
    _ = try w.transfer(TransferRequest.dpWrite(.reg8, 0));
    _ = try w.transfer(TransferRequest.apWrite(types.mem_ap.csw, 0x2300_0012));
    _ = try w.transfer(TransferRequest.apWrite(types.mem_ap.tar, 0x2200_03FC));
    _ = try w.transfer(TransferRequest.apRead(types.mem_ap.drw));
    const got = try w.transfer(TransferRequest.dpRead(.regc));
    try std.testing.expectEqual(@as(u32, 0xCAFE_BABE), got);
    // Hardware TAR wrapped back to 0x2200_0000 after 0x2200_03FC + 4!
    try std.testing.expectEqual(@as(u32, 0x2200_0000), bus.aps[0].tar);
}
