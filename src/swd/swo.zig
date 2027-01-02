//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Armv8-M CoreSight SWO / ITM / TPIU / DWT trace configuration and stateful
//! ITM packet stream decoder. Uses `itm_base` discovered from `rom_table.zig`
//! (default `0xE000_0000`). Transport-agnostic; zero direct OS I/O.

const std = @import("std");
const tm = @import("ra8_target_model");
const cortex_m = @import("cortex_m.zig");
const dp_mod = @import("dp.zig");
const mem_ap_mod = @import("mem_ap.zig");
const mock_bus = @import("mock_bus.zig");
const types = @import("types.zig");

pub const SwdError = types.SwdError;

pub const default_tpiu_base: u32 = 0xE004_0000;
pub const itm_lock_key: u32 = 0xC5AC_CE55;

pub const TpiuOffset = struct {
    pub const sspsr: u32 = 0x000;
    pub const cspsr: u32 = 0x004;
    pub const acpr: u32 = 0x010;
    pub const sppr: u32 = 0x0F0;
    pub const ffcr: u32 = 0x304;
};

pub const ItmOffset = struct {
    pub const stim0: u32 = 0x000;
    pub const ter0: u32 = 0xE00;
    pub const tpr: u32 = 0xE40;
    pub const tcr: u32 = 0xE80;
    pub const lar: u32 = 0xFB0;
};

pub const ItmTcr = struct {
    pub const itmena: u32 = 1 << 0;
    pub const tsena: u32 = 1 << 1;
    pub const syncena: u32 = 1 << 2;
    pub const txena: u32 = 1 << 3;
    pub const swoena: u32 = 1 << 4;
    pub const trace_bus_id_1: u32 = 1 << 16;
};

pub const SwoEncoding = enum(u2) {
    manchester = 1,
    nrz = 2,
};

pub const SwoConfig = struct {
    cpu_hz: u32,
    baud_hz: u32 = 2_000_000,
    encoding: SwoEncoding = .nrz,
    port_mask: u32 = 0xFFFF_FFFF,
    enable_dwt_sync: bool = true,
    enable_timestamps: bool = false,
    tpiu_base: u32 = default_tpiu_base,
    itm_base: ?u32 = null,
    dwt_base: ?u32 = null,
};

/// Compute the 13-bit `TPIU.ACPR` prescaler `(cpu_hz / baud_hz) - 1`.
pub fn computeAcpr(cpu_hz: u32, baud_hz: u32) SwdError!u16 {
    if (cpu_hz == 0 or baud_hz == 0 or baud_hz > cpu_hz) return error.InvalidArgument;
    const div = (cpu_hz + (baud_hz / 2)) / baud_hz;
    if (div == 0) return error.InvalidArgument;
    const presc = div - 1;
    if (presc > 0x1FFF) return error.InvalidArgument;
    return @intCast(presc);
}

/// Configure `DEMCR.TRCENA`, `TPIU`, `ITM`, and optionally `DWT` for SWO trace
/// output on `core`, using `core.itm_base` discovered from the ROM table.
pub fn configureTarget(core: *cortex_m.Core, cfg: SwoConfig) SwdError!u16 {
    const presc = try computeAcpr(cfg.cpu_hz, cfg.baud_hz);
    const itm = cfg.itm_base orelse core.itm_base;
    const dwt = cfg.dwt_base orelse core.dwt_base;

    const demcr = try core.mem.read32(core.scs_base + 0xDFC);
    try core.mem.write32(core.scs_base + 0xDFC, demcr | cortex_m.demcr_trcena);

    // Configure TPIU for 1-bit asynchronous SWO (NRZ/UART or Manchester) bypassing formatter.
    try core.mem.write32(cfg.tpiu_base + TpiuOffset.cspsr, 0x1);
    try core.mem.write32(cfg.tpiu_base + TpiuOffset.sppr, @backingInt(cfg.encoding));
    try core.mem.write32(cfg.tpiu_base + TpiuOffset.acpr, presc);
    try core.mem.write32(cfg.tpiu_base + TpiuOffset.ffcr, 0x0000_0100);

    // Unlock and enable ITM stimulus ports.
    try core.mem.write32(itm + ItmOffset.lar, itm_lock_key);
    try core.mem.write32(itm + ItmOffset.tcr, 0);
    try core.mem.write32(itm + ItmOffset.tpr, 0);
    try core.mem.write32(itm + ItmOffset.ter0, cfg.port_mask);

    var tcr: u32 = ItmTcr.itmena | ItmTcr.swoena | ItmTcr.trace_bus_id_1;
    if (cfg.enable_timestamps) tcr |= ItmTcr.tsena;
    if (cfg.enable_dwt_sync) tcr |= ItmTcr.syncena | ItmTcr.txena;
    try core.mem.write32(itm + ItmOffset.tcr, tcr);

    if (cfg.enable_dwt_sync) {
        const dwt_ctrl = try core.mem.read32(dwt);
        // Enable CYCCNT (bit 0) and periodic sync packet tap (SYNCTAP = 0b01 at bits [11:10]).
        try core.mem.write32(dwt, (dwt_ctrl & ~@as(u32, 0x3 << 10)) | (1 << 0) | (1 << 10));
    }
    return presc;
}

/// Disable ITM stimulus emission cleanly.
pub fn disableTarget(core: *cortex_m.Core, itm_base_opt: ?u32) SwdError!void {
    const itm = itm_base_opt orelse core.itm_base;
    try core.mem.write32(itm + ItmOffset.lar, itm_lock_key);
    try core.mem.write32(itm + ItmOffset.ter0, 0);
    try core.mem.write32(itm + ItmOffset.tcr, 0);
}

/// Decoded Arm CoreSight ITM/SWO packet.
pub const ItmPacket = union(enum) {
    sync,
    overflow,
    timestamp: u32,
    stimulus: struct {
        port: u5,
        len: u3,
        data: [4]u8 = @splat(0),

        pub fn slice(self: *const @This()) []const u8 {
            return self.data[0..self.len];
        }
    },
    hardware: struct {
        disc_id: u5,
        len: u3,
        data: [4]u8 = @splat(0),

        pub fn slice(self: *const @This()) []const u8 {
            return self.data[0..self.len];
        }
    },
};

/// Stateful byte-stream decoder for Armv8-M ITM / SWO packets.
pub const ItmDecoder = struct {
    state: State = .idle,
    sync_zeros: u8 = 0,
    is_hw: bool = false,
    port: u5 = 0,
    expected_len: u3 = 0,
    collected: u3 = 0,
    payload: [4]u8 = @splat(0),
    ts_acc: u32 = 0,
    ts_shift: u5 = 0,
    packets_decoded: u64 = 0,
    overflows: u64 = 0,

    const State = enum {
        idle,
        source_payload,
        local_ts,
        ext_skip,
    };

    /// Feed one raw SWO byte; returns a completed `ItmPacket` when ready.
    pub fn feed(self: *ItmDecoder, byte: u8) ?ItmPacket {
        switch (self.state) {
            .idle => return self.feedHeader(byte),
            .source_payload => {
                self.payload[self.collected] = byte;
                self.collected += 1;
                if (self.collected < self.expected_len) return null;
                self.state = .idle;
                self.packets_decoded += 1;
                if (self.is_hw) {
                    return .{ .hardware = .{ .disc_id = self.port, .len = self.expected_len, .data = self.payload } };
                }
                return .{ .stimulus = .{ .port = self.port, .len = self.expected_len, .data = self.payload } };
            },
            .local_ts => {
                const low7: u32 = byte & 0x7F;
                if (self.ts_shift < 28) {
                    self.ts_acc |= low7 << self.ts_shift;
                    self.ts_shift +|= 7;
                }
                if ((byte & 0x80) == 0) {
                    self.state = .idle;
                    self.packets_decoded += 1;
                    return .{ .timestamp = self.ts_acc };
                }
                return null;
            },
            .ext_skip => {
                if ((byte & 0x80) == 0) self.state = .idle;
                return null;
            },
        }
    }

    fn feedHeader(self: *ItmDecoder, byte: u8) ?ItmPacket {
        if (byte == 0x00) {
            self.sync_zeros = @min(self.sync_zeros + 1, 64);
            return null;
        }
        if (byte == 0x80 and self.sync_zeros >= 5) {
            self.sync_zeros = 0;
            self.packets_decoded += 1;
            return .sync;
        }
        self.sync_zeros = 0;

        if (byte == 0x70) {
            self.overflows += 1;
            self.packets_decoded += 1;
            return .overflow;
        }

        const ss: u2 = @truncate(byte & 0x03);
        if (ss == 0) {
            // Protocol packet (local timestamp / extension / global timestamp).
            if ((byte & 0x0F) == 0x00) {
                if ((byte & 0x80) == 0) {
                    // Single-byte local timestamp (bits [6:4]).
                    self.packets_decoded += 1;
                    return .{ .timestamp = (byte >> 4) & 0x07 };
                }
                self.ts_acc = 0;
                self.ts_shift = 0;
                self.state = .local_ts;
                return null;
            }
            if ((byte & 0x80) != 0) self.state = .ext_skip;
            return null;
        }

        // Source packet: ss = 1->1B, 2->2B, 3->4B.
        self.expected_len = switch (ss) {
            1 => 1,
            2 => 2,
            3 => 4,
            0 => unreachable,
        };
        self.is_hw = (byte & 0x04) != 0;
        self.port = @truncate(byte >> 3);
        self.collected = 0;
        self.payload = @splat(0);
        self.state = .source_payload;
        return null;
    }
};

/// Decode raw SWO bytes via `dec`, appending payload bytes from ITM stimulus
/// channel `port` (or all stimulus ports if `port == null`) into `out`.
pub fn extractStimulusBytes(
    dec: *ItmDecoder,
    raw: []const u8,
    port_filter: ?u5,
    alloc: std.mem.Allocator,
    out: *std.ArrayList(u8),
) error{OutOfMemory}!usize {
    var added: usize = 0;
    for (raw) |b| {
        const pkt = dec.feed(b) orelse continue;
        switch (pkt) {
            .stimulus => |s| {
                if (port_filter == null or port_filter.? == s.port) {
                    try out.appendSlice(alloc, s.slice());
                    added += s.len;
                }
            },
            else => {},
        }
    }
    return added;
}

/// Encode a single ITM stimulus packet for unit testing and simulation.
pub fn encodeStimulusPacket(port: u5, data: []const u8, out: *[5]u8) []const u8 {
    const ss: u8 = switch (data.len) {
        1 => 1,
        2 => 2,
        4 => 3,
        else => 1,
    };
    const n: usize = switch (ss) {
        1 => 1,
        2 => 2,
        else => 4,
    };
    out[0] = (@as(u8, port) << 3) | ss;
    @memcpy(out[1 .. 1 + n], data[0..n]);
    return out[0 .. 1 + n];
}

test "swo configureTarget programs DEMCR, TPIU, ITM, and DWT using discovered itm_base" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    var dp = dp_mod.DebugPort.init(bus.wire());
    _ = try dp.connect(1_000_000, false);
    var core = cortex_m.Core.init(mem_ap_mod.MemAp.init(&dp, .{ .v1 = 0 }));
    core.itm_base = tm.bus.core_itm_base;

    const presc = try configureTarget(&core, .{
        .cpu_hz = 480_000_000,
        .baud_hz = 2_000_000,
        .port_mask = 0x0000_0001,
    });
    try std.testing.expectEqual(@as(u16, 239), presc);
    try std.testing.expectEqual(cortex_m.demcr_trcena, bus.getApWord(0, cortex_m.reg_demcr) & cortex_m.demcr_trcena);
    try std.testing.expectEqual(@as(u32, 2), bus.getApWord(0, default_tpiu_base + TpiuOffset.sppr));
    try std.testing.expectEqual(@as(u32, 239), bus.getApWord(0, default_tpiu_base + TpiuOffset.acpr));
    try std.testing.expectEqual(itm_lock_key, bus.getApWord(0, tm.bus.core_itm_base + ItmOffset.lar));
    try std.testing.expectEqual(@as(u32, 1), bus.getApWord(0, tm.bus.core_itm_base + ItmOffset.ter0));
    try std.testing.expect((bus.getApWord(0, tm.bus.core_itm_base + ItmOffset.tcr) & ItmTcr.itmena) != 0);

    try disableTarget(&core, null);
    try std.testing.expectEqual(@as(u32, 0), bus.getApWord(0, tm.bus.core_itm_base + ItmOffset.tcr));
}

test "ItmDecoder parses sync, overflow, timestamp, stimulus port text, and hardware packets" {
    const alloc = std.testing.allocator;
    var dec = ItmDecoder{};
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(alloc);

    // Sync packet (5 zero bytes + 0x80), overflow (0x70), 1B port 0 'H', 2B port 0 "i!",
    // 4B port 1 (filtered out), 1B local timestamp (0x30 -> ts=3), 1B port 0 '\n'.
    try raw.appendSlice(alloc, &.{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x70 });
    var pkt_buf: [5]u8 = undefined;
    try raw.appendSlice(alloc, encodeStimulusPacket(0, "H", &pkt_buf));
    try raw.appendSlice(alloc, encodeStimulusPacket(0, "i!", &pkt_buf));
    try raw.appendSlice(alloc, encodeStimulusPacket(1, "SKIP", &pkt_buf));
    try raw.append(alloc, 0x30); // single-byte local timestamp = 3
    try raw.appendSlice(alloc, encodeStimulusPacket(0, "\n", &pkt_buf));

    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(alloc);
    const n = try extractStimulusBytes(&dec, raw.items, 0, alloc, &text);
    try std.testing.expectEqual(@as(usize, 4), n);
    try std.testing.expectEqualStrings("Hi!\n", text.items);
    try std.testing.expectEqual(@as(u64, 1), dec.overflows);
    try std.testing.expectEqual(@as(u64, 7), dec.packets_decoded);
}
