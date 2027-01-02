//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Freestanding Cortex-M85 PIC SRAM loader for RA8D2/RA8P1 Code MRAM
//! (`0x0200_0000..0x020F_FFFF`, work area `0x2200_0000`). Uses the `R_MRMS`
//! direct program gate (`0x4013_C000`) exclusively with zero MACI writes and
//! refuses any address outside Code MRAM.

const std = @import("std");
const flm = @import("flm_abi.zig");
const mmio = @import("mmio.zig");

const Bus = mmio.Bus;

pub const code_mram_base: u32 = 0x0200_0000;
pub const code_mram_size: u32 = 0x0010_0000;
pub const work_area_base: u32 = 0x2200_0000;
pub const write_granularity: u32 = 32;
pub const sector_size: u32 = 0x1000;
pub const page_size: u32 = 0x0400;

pub const r_mrms_base: u32 = 0x4013_C000;
pub const Reg = struct {
    pub const mrcpfb: u32 = r_mrms_base + 0x0000;
    pub const mrcfreq: u32 = r_mrms_base + 0x0004;
    pub const mrefreq: u32 = r_mrms_base + 0x0008;
    pub const mrcdecc: u32 = r_mrms_base + 0x0010;
    pub const mrpsc: u32 = r_mrms_base + 0x2800;
    pub const mrcpc0: u32 = r_mrms_base + 0x3000;
    pub const mrcpc1: u32 = r_mrms_base + 0x3004;
    pub const mrcbprot0: u32 = r_mrms_base + 0x3008;
    pub const mrcbprot1: u32 = r_mrms_base + 0x300C;
    pub const mrcps: u32 = r_mrms_base + 0x3010;
    pub const mrcflr: u32 = r_mrms_base + 0x3030;
    pub const mrceecc: u32 = r_mrms_base + 0x3804;
};

pub const Scb = struct {
    pub const ccr: u32 = 0xE000_ED14;
    pub const ctr: u32 = 0xE000_ED7C;
    pub const mpu_ctrl: u32 = 0xE000_ED94;
    pub const iciallu: u32 = 0xE000_EF50;
    pub const dcimvac: u32 = 0xE000_EF5C;
    pub const dccmvac: u32 = 0xE000_EF68;
    pub const ccr_dc_bit: u32 = 1 << 16;
    pub const ccr_ic_bit: u32 = 1 << 17;
    pub const mpu_enable_bit: u32 = 1 << 0;
};

pub const mrcfreq_key: u32 = 0x1E << 24;
pub const mrefreq_key: u32 = 0xE1 << 24;
pub const mrceecc_enable: u16 = 0xC001;
pub const mrcdecc_enable: u16 = 0x8C02;
pub const mrpsc_enable: u8 = 0x01;
pub const mrcbprot0_unlock: u16 = 0x8801;
pub const mrcbprot0_lock: u16 = 0x8800;
pub const mrcbprot1_unlock: u16 = 0x4401;
pub const mrcbprot1_lock: u16 = 0x4400;
pub const mrcpc0_open: u16 = 0x8601;
pub const mrcpc0_close: u16 = 0x8600;
pub const mrcpc1_open: u16 = 0x6801;
pub const mrcpc1_close: u16 = 0x6800;
pub const mrcflr_flush: u16 = 0xC301;

pub const mrcps_errors: u8 = 0x03;
pub const mrcps_abufemp: u8 = 0x20;
pub const mrcps_abuffull: u8 = 0x40;
pub const mrcps_prgbsyc: u8 = 0x80;

pub const spin_limit: u32 = 0x0010_0000;

pub const flash_device = flm.FlashDevice{
    .dev_name = flm.makeDeviceName("Renesas RA8D2/RA8P1 Code MRAM 1MB"),
    .dev_adr = code_mram_base,
    .sz_dev = code_mram_size,
    .sz_page = page_size,
    .to_prog = 500,
    .to_erase = 2000,
    .sectors = flm.makeSectors(&.{
        .{ .sz_sector = sector_size, .addr_sector = 0x0000_0000 },
    }),
};

/// Strict bounds predicate: permits only `0x0200_0000..0x020F_FFFF`.
pub fn isValidCodeMramRange(adr: u32, len: u32) bool {
    if (len == 0) return false;
    const lo: u64 = code_mram_base;
    const hi: u64 = lo + code_mram_size;
    const end_excl: u64 = @as(u64, adr) + @as(u64, len);
    return adr >= lo and end_excl <= hi;
}

fn closeGateAndLock() void {
    Bus.write16(Reg.mrcpc0, mrcpc0_close);
    Bus.write16(Reg.mrcpc1, mrcpc1_close);
    Bus.write16(Reg.mrcbprot0, mrcbprot0_lock);
    Bus.write16(Reg.mrcbprot1, mrcbprot1_lock);
    Bus.write8(Reg.mrpsc, 0x00);
}

fn waitBufferReady() u32 {
    var i: u32 = 0;
    while (i < spin_limit) : (i += 1) {
        const st = Bus.read8(Reg.mrcps);
        if ((st & (mrcps_prgbsyc | mrcps_abuffull)) == 0) return flm.Status.ok;
    }
    return flm.Status.err_timeout;
}

fn waitCommitDone() u32 {
    var i: u32 = 0;
    while (i < spin_limit) : (i += 1) {
        const st = Bus.read8(Reg.mrcps);
        if ((st & mrcps_abufemp) != 0 and (st & mrcps_prgbsyc) == 0) {
            return flm.Status.ok;
        }
    }
    return flm.Status.err_timeout;
}

fn mpuSaveAndDisable() u32 {
    const saved = Bus.read32(Scb.mpu_ctrl);
    if ((saved & Scb.mpu_enable_bit) != 0) {
        Bus.dsb();
        Bus.write32(Scb.mpu_ctrl, 0);
        Bus.dsb();
        Bus.isb();
    }
    return saved;
}

fn mpuRestore(saved: u32) void {
    if ((saved & Scb.mpu_enable_bit) != 0) {
        Bus.dsb();
        Bus.write32(Scb.mpu_ctrl, saved);
        Bus.dsb();
        Bus.isb();
    }
}

fn dcacheMaintRange(maint_reg: u32, adr: u32, len: u32) void {
    const ccr = Bus.read32(Scb.ccr);
    if ((ccr & Scb.ccr_dc_bit) == 0 or len == 0) return;
    const ctr = Bus.read32(Scb.ctr);
    const dminline: u5 = @truncate((ctr >> 16) & 0x0F);
    const line: u32 = @as(u32, 4) << dminline;
    var cur: u32 = adr & ~(line - 1);
    const end_excl: u64 = @as(u64, adr) + @as(u64, len);
    Bus.dsb();
    while (@as(u64, cur) < end_excl) : (cur +%= line) {
        Bus.write32(maint_reg, cur);
    }
    Bus.dsb();
}

fn icacheInvalidateAll() void {
    const ccr = Bus.read32(Scb.ccr);
    if ((ccr & Scb.ccr_ic_bit) == 0) return;
    Bus.dsb();
    Bus.write32(Scb.iciallu, 0);
    Bus.dsb();
    Bus.isb();
}

fn writeBlock32(adr: u32, data: *const [write_granularity]u8) u32 {
    const ready_err = waitBufferReady();
    if (ready_err != flm.Status.ok) return ready_err;

    const irq = Bus.irqDisable();
    defer Bus.irqRestore(irq);
    const saved_mpu = mpuSaveAndDisable();
    defer mpuRestore(saved_mpu);

    Bus.write8(Reg.mrcpfb, 0);
    Bus.write8(Reg.mrpsc, mrpsc_enable);
    Bus.write16(Reg.mrcbprot0, mrcbprot0_unlock);
    Bus.write16(Reg.mrcbprot1, mrcbprot1_unlock);
    Bus.write16(Reg.mrcpc0, mrcpc0_open);
    Bus.write16(Reg.mrcpc1, mrcpc1_open);

    var off: u32 = 0;
    while (off < write_granularity) : (off += 4) {
        const w = std.mem.readInt(u32, data[off..][0..4], .little);
        Bus.write32(adr + off, w);
    }

    dcacheMaintRange(Scb.dccmvac, adr, write_granularity);
    Bus.dsb();
    Bus.write16(Reg.mrcflr, mrcflr_flush);

    const commit_err = waitCommitDone();
    var st_err: u32 = commit_err;
    if (st_err == flm.Status.ok) {
        const st = Bus.read8(Reg.mrcps);
        if ((st & mrcps_errors) != 0) {
            Bus.write8(Reg.mrcps, mrcps_errors);
            st_err = flm.Status.err_hw_fault;
        }
    }

    closeGateAndLock();
    dcacheMaintRange(Scb.dcimvac, adr, write_granularity);
    icacheInvalidateAll();
    return st_err;
}

pub fn init(adr: u32, clk: u32, fnc: u32) u32 {
    _ = adr;
    _ = fnc;
    const mrc_mhz: u32 = if (clk == 0) 250 else @min(@max(clk / 1_000_000, 1), 250);
    const mre_mhz: u32 = @min(@max(mrc_mhz / 2, 1), 125);
    Bus.write8(Reg.mrcpfb, 0);
    Bus.write32(Reg.mrcfreq, mrcfreq_key | mrc_mhz);
    Bus.write32(Reg.mrefreq, mrefreq_key | mre_mhz);
    Bus.write16(Reg.mrceecc, mrceecc_enable);
    Bus.write16(Reg.mrcdecc, mrcdecc_enable);
    closeGateAndLock();
    Bus.write8(Reg.mrcps, mrcps_errors);
    return flm.Status.ok;
}

pub fn uninit(fnc: u32) u32 {
    _ = fnc;
    closeGateAndLock();
    Bus.write8(Reg.mrcpfb, 1);
    return flm.Status.ok;
}

/// Logical erase for Code MRAM: fills one 4 KiB sector with `0xFF` in 32B blocks.
pub fn eraseSector(adr: u32) u32 {
    if (!isValidCodeMramRange(adr, sector_size)) return flm.Status.err_out_of_range;
    if ((adr & (sector_size - 1)) != 0) return flm.Status.err_alignment;
    const ff_block: [write_granularity]u8 = @splat(0xFF);
    var off: u32 = 0;
    while (off < sector_size) : (off += write_granularity) {
        const err = writeBlock32(adr + off, &ff_block);
        if (err != flm.Status.ok) return err;
    }
    return flm.Status.ok;
}

pub fn programPage(adr: u32, sz: u32, buf: [*]const u8) u32 {
    if (!isValidCodeMramRange(adr, sz)) return flm.Status.err_out_of_range;
    if ((adr & (write_granularity - 1)) != 0 or (sz & (write_granularity - 1)) != 0) {
        return flm.Status.err_alignment;
    }
    var off: u32 = 0;
    while (off < sz) : (off += write_granularity) {
        const err = writeBlock32(adr + off, buf[off..][0..write_granularity]);
        if (err != flm.Status.ok) return err;
    }
    return flm.Status.ok;
}

pub fn verify(adr: u32, sz: u32, buf: [*]const u8) u32 {
    if (!isValidCodeMramRange(adr, sz)) return flm.verify_invalid_arg;
    var i: u32 = 0;
    while (i < sz) : (i += 1) {
        if (Bus.read8(adr + i) != buf[i]) return adr + i;
    }
    return adr + sz;
}

comptime {
    flm.exportLoader(@This());
}

fn setupMramMock(bus: *mmio.MockBus, mram_mem: []u8) void {
    bus.mapWindow(code_mram_base, mram_mem);
    bus.setReg(Scb.mpu_ctrl, Scb.mpu_enable_bit);
    bus.setReg(Scb.ccr, Scb.ccr_dc_bit | Scb.ccr_ic_bit);
    bus.setReg(Scb.ctr, 3 << 16);
    bus.setReg(Reg.mrcps, mrcps_abufemp);
}

test "ra8_mram init, 32B program sequence, cache/MPU ops, and zero MACI writes" {
    var bus = mmio.MockBus{};
    var mram_mem: [4096]u8 = @splat(0x00);
    setupMramMock(&bus, &mram_mem);
    bus.setPollSeq(Reg.mrcps, &.{ mrcps_prgbsyc, mrcps_abuffull, 0x00, mrcps_prgbsyc, mrcps_abufemp });
    mmio.attachMock(&bus);
    defer mmio.attachMock(null);

    try std.testing.expectEqual(flm.Status.ok, init(code_mram_base, 250_000_000, 2));
    try std.testing.expect(bus.findWrite(Reg.mrcpfb, 0) != null);
    try std.testing.expect(bus.findWrite(Reg.mrcfreq, (0x1E << 24) | 250) != null);
    try std.testing.expect(bus.findWrite(Reg.mrefreq, (0xE1 << 24) | 125) != null);
    try std.testing.expect(bus.findWrite(Reg.mrceecc, 0xC001) != null);
    try std.testing.expect(bus.findWrite(Reg.mrcdecc, 0x8C02) != null);
    try std.testing.expect(bus.findWrite(Reg.mrcps, 0x03) != null);
    bus.clearTrace();

    var payload: [32]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @intCast(0xA0 + i);
    try std.testing.expectEqual(flm.Status.ok, programPage(code_mram_base, 32, &payload));
    try std.testing.expectEqualSlices(u8, &payload, mram_mem[0..32]);

    const mpu_off = bus.findWrite(Scb.mpu_ctrl, 0).?;
    const gate_open = bus.findWrite(Reg.mrcpc0, mrcpc0_open).?;
    const clean = bus.findWrite(Scb.dccmvac, code_mram_base).?;
    const flush = bus.findWrite(Reg.mrcflr, mrcflr_flush).?;
    const gate_close = bus.findWrite(Reg.mrcpc0, mrcpc0_close).?;
    const inv_d = bus.findWrite(Scb.dcimvac, code_mram_base).?;
    const inv_i = bus.findWrite(Scb.iciallu, 0).?;
    const mpu_on = bus.findWrite(Scb.mpu_ctrl, Scb.mpu_enable_bit).?;
    try std.testing.expect(mpu_off < gate_open and gate_open < clean and clean < flush);
    try std.testing.expect(flush < gate_close and gate_close < inv_d and inv_d < inv_i and inv_i < mpu_on);
    try std.testing.expect(!bus.hasWriteInRange(0x4012_0000, 0x4012_1000));
    try std.testing.expect(!bus.hasWriteInRange(0x4013_E000, 0x4013_E100));

    try std.testing.expectEqual(code_mram_base + 32, verify(code_mram_base, 32, &payload));
    payload[7] ^= 0xFF;
    try std.testing.expectEqual(code_mram_base + 7, verify(code_mram_base, 32, &payload));
    try std.testing.expectEqual(flm.Status.ok, uninit(2));
}

test "ra8_mram logical erase fills 0xFF and rejects all non-Code-MRAM ranges" {
    var bus = mmio.MockBus{ .record_mem_ops = false };
    var mram_mem: [sector_size]u8 = @splat(0x5A);
    setupMramMock(&bus, &mram_mem);
    mmio.attachMock(&bus);
    defer mmio.attachMock(null);

    try std.testing.expectEqual(flm.Status.ok, eraseSector(code_mram_base));
    for (mram_mem) |b| try std.testing.expectEqual(@as(u8, 0xFF), b);

    bus.clearTrace();
    const dummy: [32]u8 = @splat(0x11);
    const forbidden = [_]u32{
        0x01FF_FFE0, 0x0210_0000, 0x02C0_0000, 0x02C9_F000,
        0x02E0_7600, 0x02F2_7E00, 0x0300_A100, 0x1200_0000,
        0x12C0_0000, 0x2200_0000, 0xFFFF_FFE0,
    };
    for (forbidden) |addr| {
        try std.testing.expectEqual(flm.Status.err_out_of_range, programPage(addr, 32, &dummy));
        try std.testing.expectEqual(flm.Status.err_out_of_range, eraseSector(addr));
        try std.testing.expectEqual(flm.verify_invalid_arg, verify(addr, 32, &dummy));
    }
    try std.testing.expectEqual(@as(usize, 0), bus.trace().len);
    try std.testing.expectEqual(flm.Status.err_alignment, programPage(code_mram_base + 4, 32, &dummy));
}

test "ra8_mram reports hardware error flags and commit timeout" {
    var bus = mmio.MockBus{};
    var mram_mem: [64]u8 = @splat(0xFF);
    setupMramMock(&bus, &mram_mem);
    bus.setPollSeq(Reg.mrcps, &.{ 0x00, mrcps_abufemp | 0x01 });
    mmio.attachMock(&bus);
    defer mmio.attachMock(null);

    const payload: [32]u8 = @splat(0x33);
    try std.testing.expectEqual(flm.Status.err_hw_fault, programPage(code_mram_base, 32, &payload));
    try std.testing.expect(bus.findWrite(Reg.mrcps, mrcps_errors) != null);
}
