//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Arm CoreSight ADIv5.2 / ADIv6 Debug Port (DP): JTAG-to-SWD and dormant-to-SWD
//! wake sequences, `DPIDR`, `ABORT`, `CTRL/STAT` power-up handshake, `SELECT`
//! caching, `RDBUFF`, `WAIT` retry bounds, and sticky-error recovery.

const std = @import("std");
const transport = @import("../transport.zig");
const types = @import("types.zig");
const mock_bus = @import("mock_bus.zig");

pub const SwdError = types.SwdError;
pub const TransferRequest = types.TransferRequest;

/// 56 high bits followed by 8 low idle bits.
pub const line_reset_seq = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };

/// ADIv5.2 JTAG-to-SWD switch sequence (`0xE79E` LSB-first between line resets).
pub const jtag_to_swd_seq = [_]u8{
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x9E, 0xE7, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0x00,
};

/// ADIv5.2 / ADIv6 dormant-to-SWD selection alert + SWD activation (`0x1A`).
pub const dormant_to_swd_seq = [_]u8{
    0xFF,
    0x92,
    0xF3,
    0x09,
    0x62,
    0x95,
    0x2D,
    0x85,
    0x86,
    0xE9,
    0xAF,
    0xDD,
    0xE3,
    0xA2,
    0x0E,
    0xBC,
    0x19,
    0xA0,
    0x01,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0xFF,
    0x00,
};

pub const default_max_wait_retries: u32 = 32;
pub const default_power_poll_limit: u32 = 64;

/// Debug Port controller managing SWD protocol state over a `SwdWire`.
pub const DebugPort = struct {
    wire: transport.SwdWire,
    select_cache: ?u32 = null,
    dpidr: types.Dpidr = .{},
    max_wait_retries: u32 = default_max_wait_retries,
    power_poll_limit: u32 = default_power_poll_limit,

    pub fn init(wire: transport.SwdWire) DebugPort {
        return .{ .wire = wire };
    }

    /// Connect wire, run SWD wake sequence, read `DPIDR`, clear sticky faults,
    /// and power up debug + system domains.
    pub fn connect(self: *DebugPort, clock_hz: u32, use_dormant: bool) SwdError!types.Dpidr {
        try self.wire.connect(clock_hz);
        self.select_cache = null;
        if (use_dormant) {
            try self.wire.swjSequence(@intCast(dormant_to_swd_seq.len * 8), &dormant_to_swd_seq);
        } else {
            try self.wire.swjSequence(@intCast(jtag_to_swd_seq.len * 8), &jtag_to_swd_seq);
        }
        self.dpidr = try self.readDpidr();
        try self.abortAndClear();
        try self.powerUp();
        return self.dpidr;
    }

    pub fn disconnect(self: *DebugPort) void {
        self.select_cache = null;
        self.wire.disconnect();
    }

    pub fn lineReset(self: *DebugPort) SwdError!void {
        self.select_cache = null;
        try self.wire.swjSequence(@intCast(line_reset_seq.len * 8), &line_reset_seq);
        self.dpidr = try self.readDpidr();
    }

    pub fn invalidateSelectCache(self: *DebugPort) void {
        self.select_cache = null;
    }

    pub fn readDpidr(self: *DebugPort) SwdError!types.Dpidr {
        const raw = try self.transferWithRetry(TransferRequest.dpRead(.reg0));
        return types.Dpidr.fromRaw(raw);
    }

    pub fn writeAbort(self: *DebugPort, abort_val: types.Abort) SwdError!void {
        _ = try self.wire.transfer(TransferRequest.dpWrite(.reg0, abort_val.toRaw()));
    }

    pub fn clearStickyErrors(self: *DebugPort) SwdError!void {
        try self.writeAbort(types.Abort.clear_all);
    }

    /// Cancel any stalled MEM-AP transfer (`DAPABORT`) and clear all sticky flags.
    pub fn abortAndClear(self: *DebugPort) SwdError!void {
        var ab = types.Abort.clear_all;
        ab.dapabort = true;
        try self.writeAbort(ab);
    }

    pub fn select(self: *DebugPort, sel: types.Select) SwdError!void {
        const raw = sel.toRaw();
        if (self.select_cache) |cached| {
            if (cached == raw) return;
        }
        _ = try self.transferWithRetry(TransferRequest.dpWrite(.reg8, raw));
        self.select_cache = raw;
    }

    pub fn readDpBanked(self: *DebugPort, reg: types.DpRegRef) SwdError!u32 {
        if (reg.bank) |bank| {
            var cur: types.Select = if (self.select_cache) |c| @bitCast(c) else .{};
            cur.dpbanksel = bank;
            try self.select(cur);
        }
        return self.transferWithRetry(TransferRequest.dpRead(reg.addr));
    }

    pub fn readCtrlStat(self: *DebugPort) SwdError!types.CtrlStat {
        const raw = try self.readDpBanked(types.dp_reg.ctrl_stat);
        return types.CtrlStat.fromRaw(raw);
    }

    pub fn writeCtrlStat(self: *DebugPort, cs: types.CtrlStat) SwdError!void {
        var cur: types.Select = if (self.select_cache) |c| @bitCast(c) else .{};
        cur.dpbanksel = 0;
        try self.select(cur);
        _ = try self.transferWithRetry(TransferRequest.dpWrite(.reg4, cs.toRaw()));
    }

    /// Assert `ORUNDETECT`, `CDBGPWRUPREQ`, and `CSYSPWRUPREQ` and wait for both ACKs.
    /// `ORUNDETECT` keeps batched SWD wires (J-Link `0xCF` / CMSIS-DAP) line-synced
    /// through `WAIT` and `FAULT` responses instead of dropping into `ACK=0b111`.
    pub fn powerUp(self: *DebugPort) SwdError!void {
        try self.writeCtrlStat(.{ .orundetect = true, .cdbgpwrupreq = true, .csyspwrupreq = true });
        for (0..self.power_poll_limit) |_| {
            const st = try self.readCtrlStat();
            if (st.cdbgpwrupack and st.csyspwrupack) return;
        }
        return error.Timeout;
    }

    pub fn powerDown(self: *DebugPort) SwdError!void {
        try self.writeCtrlStat(.{});
    }

    pub fn readRdbuff(self: *DebugPort) SwdError!u32 {
        return self.transferWithRetry(TransferRequest.dpRead(.regc));
    }

    /// Select AP register bank for either ADIv5 APv1 (`u8`) or ADIv6 APv2 (`u64`).
    /// For ADIv6 (DPv3), `SELECT1` (`ADDR[63:32]`) lives at DP `.reg4` with
    /// `DPBANKSEL = 5` and `SELECT` (`.reg8`) holds `ADDR[31:4] | DPBANKSEL`.
    pub fn selectApReg(self: *DebugPort, ap: types.ApAddress, offset: u16) SwdError!void {
        switch (ap) {
            .v1 => |ap_idx| {
                try self.select(types.Select.forApReg(ap_idx, @truncate(offset), 0));
            },
            .v2 => |base_addr| {
                const full = base_addr + offset;
                const low_sel: u32 = @truncate(full & 0xFFFF_FFF0);
                const hi_sel: u32 = @truncate(full >> 32);
                if (hi_sel != 0) {
                    const sel_bank5: u32 = low_sel | 5;
                    _ = try self.transferWithRetry(TransferRequest.dpWrite(.reg8, sel_bank5));
                    _ = try self.transferWithRetry(TransferRequest.dpWrite(.reg4, hi_sel));
                    self.select_cache = sel_bank5;
                }
                if (self.select_cache == null or self.select_cache.? != low_sel) {
                    _ = try self.transferWithRetry(TransferRequest.dpWrite(.reg8, low_sel));
                    self.select_cache = low_sel;
                }
            },
        }
    }

    /// Read a single AP register via pipelined AP read + `RDBUFF`.
    pub fn readApReg(self: *DebugPort, ap: types.ApAddress, offset: u16) SwdError!u32 {
        try self.selectApReg(ap, offset);
        _ = try self.transferWithRetry(TransferRequest.apRead(@truncate(offset)));
        return self.readRdbuff();
    }

    /// Write a single AP register.
    pub fn writeApReg(self: *DebugPort, ap: types.ApAddress, offset: u16, val: u32) SwdError!void {
        try self.selectApReg(ap, offset);
        _ = try self.transferWithRetry(TransferRequest.apWrite(@truncate(offset), val));
    }

    /// Read `out.len` consecutive words from a single AP register (e.g. `DRW`)
    /// using SWD read pipelining (1 dummy read + N-1 pipelined reads + `RDBUFF`).
    pub fn readApBlock(self: *DebugPort, ap: types.ApAddress, offset: u16, out: []u32) SwdError!void {
        if (out.len == 0) return;
        try self.selectApReg(ap, offset);
        const req = TransferRequest.apRead(@truncate(offset));
        _ = try self.transferWithRetry(req);
        for (0..out.len - 1) |i| {
            out[i] = try self.transferWithRetry(req);
        }
        out[out.len - 1] = try self.readRdbuff();
    }

    /// Write `words` consecutively to a single AP register (e.g. `DRW`).
    pub fn writeApBlock(self: *DebugPort, ap: types.ApAddress, offset: u16, words: []const u32) SwdError!void {
        if (words.len == 0) return;
        try self.selectApReg(ap, offset);
        for (words) |w| {
            _ = try self.transferWithRetry(TransferRequest.apWrite(@truncate(offset), w));
        }
    }

    /// Execute one SWD transfer with bounded `AckWait` retries and automatic
    /// `AckFault` sticky-status classification & `ABORT` recovery.
    pub fn transferWithRetry(self: *DebugPort, req: TransferRequest) SwdError!u32 {
        var attempts: u32 = 0;
        while (true) {
            return self.wire.transfer(req) catch |err| switch (err) {
                error.AckWait => {
                    if (attempts >= self.max_wait_retries) {
                        self.select_cache = null;
                        self.abortAndClear() catch self.resyncAndAbort();
                        return error.Timeout;
                    }
                    // Clear STICKYORUN set by ORUNDETECT=1 on WAIT before retrying.
                    self.writeAbort(.{ .orunerrclr = true }) catch self.resyncAndAbort();
                    attempts += 1;
                    continue;
                },
                error.AckFault => return self.recoverStickyFault(),
                error.ProtocolError => {
                    self.resyncAndAbort();
                    return error.ProtocolError;
                },
                else => return err,
            };
        }
    }

    fn resyncAndAbort(self: *DebugPort) void {
        self.select_cache = null;
        self.wire.swjSequence(@intCast(line_reset_seq.len * 8), &line_reset_seq) catch {};
        _ = self.wire.transfer(TransferRequest.dpRead(.reg0)) catch {};
        self.abortAndClear() catch {};
    }

    fn recoverStickyFault(self: *DebugPort) SwdError!u32 {
        self.select_cache = null;
        // On batched SWD wires (e.g. J-Link 0xCF) with ORUNDETECT=0, a FAULT
        // during a read leaves SWDIO floating high through the 32-bit phase,
        // putting the SW-DP into line-reset-required state. Re-sync if needed.
        const raw_st = self.wire.transfer(TransferRequest.dpRead(.reg4)) catch blk: {
            self.wire.swjSequence(@intCast(line_reset_seq.len * 8), &line_reset_seq) catch break :blk 0;
            _ = self.wire.transfer(TransferRequest.dpRead(.reg0)) catch break :blk 0;
            break :blk self.wire.transfer(TransferRequest.dpRead(.reg4)) catch 0;
        };
        const st = types.CtrlStat.fromRaw(raw_st);
        self.clearStickyErrors() catch {};
        if (st.stickyorun) return error.StickyOverrun;
        if (st.wdataerr) return error.WriteDataError;
        if (st.stickyerr) return error.StickyError;
        return error.AckFault;
    }
};

test "DebugPort connects, powers up, caches SELECT, and supports dormant wake" {
    var bus = mock_bus.MockSwdBus{ .power_ack_delay = 2 };
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    var dp = DebugPort.init(bus.wire());

    const dpidr = try dp.connect(1_000_000, false);
    try std.testing.expectEqual(types.expected_swdp_dpidr, dpidr.toRaw());
    try std.testing.expectEqual(@as(u32, 1), bus.swj_count);

    // Repeated reads in the same AP bank hit the SELECT cache.
    const before = bus.select_writes;
    const idr1 = try dp.readApReg(.{ .v1 = 0 }, types.mem_ap.idr);
    const idr2 = try dp.readApReg(.{ .v1 = 0 }, types.mem_ap.idr);
    try std.testing.expectEqual(@as(u32, 0x8477_0001), idr1);
    try std.testing.expectEqual(idr1, idr2);
    try std.testing.expectEqual(before + 1, bus.select_writes);

    // Dormant wake also connects cleanly.
    _ = try dp.connect(4_000_000, true);
    try std.testing.expectEqual(@as(u32, 2), bus.swj_count);
    dp.disconnect();
}

test "DebugPort retries bounded AckWait and recovers AckFault via ABORT" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0xE00F_F003);
    var dp = DebugPort.init(bus.wire());
    dp.max_wait_retries = 4;
    _ = try dp.connect(1_000_000, false);

    // 3 transient WAITs succeed within retry budget.
    bus.inject_wait_count = 3;
    try std.testing.expectEqual(@as(u32, 0x8477_0001), try dp.readApReg(.{ .v1 = 0 }, types.mem_ap.idr));

    // Exceeding max_wait_retries returns error.Timeout.
    bus.inject_wait_count = 10;
    try std.testing.expectError(error.Timeout, dp.readApReg(.{ .v1 = 0 }, types.mem_ap.idr));
    bus.inject_wait_count = 0;

    // AckFault sets STICKYERR -> classified as StickyError and cleared by ABORT.
    bus.inject_fault_once = true;
    try std.testing.expectError(error.StickyError, dp.readApReg(.{ .v1 = 0 }, types.mem_ap.idr));
    const st = try dp.readCtrlStat();
    try std.testing.expect(!st.stickyerr);
}

test "DebugPort powerUp returns Timeout if ACKs never assert" {
    var bus = mock_bus.MockSwdBus{ .power_ack_delay = 100 };
    var dp = DebugPort.init(bus.wire());
    dp.power_poll_limit = 3;
    try std.testing.expectError(error.Timeout, dp.connect(1_000_000, false));
}

test "DebugPort selectApReg programs ADIv6 SELECT1 (DPBANKSEL=5 .reg4) and SELECT (.reg8)" {
    var bus = mock_bus.MockSwdBus{};
    var dp = DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);

    // 64-bit APv2 base 0x0000_0002_0004_0000 + MEM-AP IDR offset 0xDFC.
    try dp.selectApReg(.{ .v2 = 0x0000_0002_0004_0000 }, 0xDFC);
    try std.testing.expectEqual(@as(u32, 0x0000_0002), bus.select1_reg);
    try std.testing.expectEqual(@as(u32, 0x0004_0DF0), bus.select_reg);
}
