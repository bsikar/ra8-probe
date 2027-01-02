//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Freestanding Cortex-M85 PIC SRAM loader for Renesas RA8D2 / RA8P1 OSPI-B
//! (`XSPI0` at `0x4026_8000`) external Octo-SPI NOR flash mapped in the OSPI-B
//! XIP windows (`CS0: 0x8000_0000..0x8FFF_FFFF`, `CS1: 0x9000_0000..0x9FFF_FFFF`).
//! Safety-fenced strictly to OSPI-B XIP addresses; zero writes to Code MRAM,
//! Option-Setting, or OTP windows are permitted.

const std = @import("std");
const flm = @import("flm_abi.zig");
const mmio = @import("mmio.zig");

const Bus = mmio.Bus;

pub const ospi_cs0_base: u32 = 0x8000_0000;
pub const ospi_cs1_base: u32 = 0x9000_0000;
pub const ospi_cs_window_size: u32 = 0x1000_0000;
pub const ospi_default_size: u32 = 0x0400_0000; // 64 MiB IS25LX512M on EK-RA8D2/RA8P1 CS1
pub const work_area_base: u32 = 0x2200_0000;
pub const write_granularity: u32 = 1;
pub const sector_size: u32 = 0x1000;
pub const page_size: u32 = 256;

pub const xspi0_base: u32 = 0x4026_8000;
pub const Reg = struct {
    pub const bmctl0: u32 = xspi0_base + 0x060;
    pub const cdctl0: u32 = xspi0_base + 0x070;
    pub const cdtbuf0: u32 = xspi0_base + 0x080;
    pub const cdabuf0: u32 = xspi0_base + 0x084;
    pub const cdd0buf0: u32 = xspi0_base + 0x088;
    pub const cdd1buf0: u32 = xspi0_base + 0x08C;
    pub const ints: u32 = xspi0_base + 0x190;
    pub const intc: u32 = xspi0_base + 0x194;
};

pub const Scb = struct {
    pub const ccr: u32 = 0xE000_ED14;
    pub const ctr: u32 = 0xE000_ED7C;
    pub const iciallu: u32 = 0xE000_EF50;
    pub const dcimvac: u32 = 0xE000_EF5C;
    pub const ccr_dc_bit: u32 = 1 << 16;
    pub const ccr_ic_bit: u32 = 1 << 17;
};

pub const cdctl0_trreq: u32 = 1 << 0;
pub const cdctl0_cssel_cs1: u32 = 1 << 3;
pub const ints_cmdcmp: u32 = 1 << 0;

pub const Opcode = struct {
    pub const page_program_3b: u8 = 0x02;
    pub const page_program_4b: u8 = 0x12;
    pub const read_3b: u8 = 0x03;
    pub const read_4b: u8 = 0x13;
    pub const read_status: u8 = 0x05;
    pub const write_enable: u8 = 0x06;
    pub const sector_erase_3b: u8 = 0x20;
    pub const sector_erase_4b: u8 = 0x21;
    pub const read_id: u8 = 0x9F;
};

pub const status_wip_bit: u32 = 0x01;
pub const spin_limit: u32 = 0x0040_0000;
pub const max_slot_bytes: u32 = 8;

pub const flash_device = flm.FlashDevice{
    .dev_name = flm.makeDeviceName("Renesas RA8D2/RA8P1 OSPI-B XIP NOR"),
    .dev_adr = ospi_cs1_base,
    .sz_dev = ospi_default_size,
    .sz_page = page_size,
    .to_prog = 1000,
    .to_erase = 4000,
    .sectors = flm.makeSectors(&.{
        .{ .sz_sector = sector_size, .addr_sector = 0x0000_0000 },
    }),
};

/// Strict bounds predicate: permits only OSPI-B CS0 (`0x8000_0000..0x8FFF_FFFF`)
/// or CS1 (`0x9000_0000..0x9FFF_FFFF`), without crossing CS windows.
pub fn isValidOspiRange(adr: u32, len: u32) bool {
    if (len == 0) return false;
    const end_excl: u64 = @as(u64, adr) + @as(u64, len);
    if (adr >= ospi_cs0_base and end_excl <= @as(u64, ospi_cs0_base) + ospi_cs_window_size) return true;
    if (adr >= ospi_cs1_base and end_excl <= @as(u64, ospi_cs1_base) + ospi_cs_window_size) return true;
    return false;
}

fn csSelectFor(adr: u32) u32 {
    return if (adr >= ospi_cs1_base) cdctl0_cssel_cs1 else 0;
}

fn flashOffsetFor(adr: u32) u32 {
    return adr & 0x0FFF_FFFF;
}

/// Encode `CDTBUF0` command descriptor word (left-justified 1-byte opcode in `CMD[31:24]`).
pub fn encodeCdt(opcode: u8, addr_bytes: u3, data_bytes: u4, is_write: bool) u32 {
    const cmd_size: u32 = 1;
    const tr_type: u32 = if (is_write) (1 << 15) else 0;
    return cmd_size |
        (@as(u32, addr_bytes) << 2) |
        (@as(u32, data_bytes) << 5) |
        tr_type |
        (@as(u32, opcode) << 24);
}

fn execManualCmd(cs_sel: u32, cdt: u32, addr: u32, d0: u32, d1: u32) u32 {
    Bus.write32(Reg.intc, ints_cmdcmp);
    Bus.write32(Reg.cdtbuf0, cdt);
    Bus.write32(Reg.cdabuf0, addr);
    if ((cdt & (1 << 15)) != 0) {
        Bus.write32(Reg.cdd0buf0, d0);
        Bus.write32(Reg.cdd1buf0, d1);
    }
    Bus.dsb();
    Bus.write32(Reg.cdctl0, cs_sel | cdctl0_trreq);

    var i: u32 = 0;
    while (i < spin_limit) : (i += 1) {
        if ((Bus.read32(Reg.ints) & ints_cmdcmp) != 0) {
            Bus.write32(Reg.intc, ints_cmdcmp);
            return flm.Status.ok;
        }
    }
    return flm.Status.err_timeout;
}

fn writeEnable(cs_sel: u32) u32 {
    return execManualCmd(cs_sel, encodeCdt(Opcode.write_enable, 0, 0, true), 0, 0, 0);
}

fn waitWipClear(cs_sel: u32) u32 {
    var i: u32 = 0;
    while (i < spin_limit) : (i += 1) {
        const rc = execManualCmd(cs_sel, encodeCdt(Opcode.read_status, 0, 1, false), 0, 0, 0);
        if (rc != flm.Status.ok) return rc;
        const sr = Bus.read32(Reg.cdd0buf0) & 0xFF;
        if ((sr & status_wip_bit) == 0) return flm.Status.ok;
    }
    return flm.Status.err_timeout;
}

fn invalidateCaches(adr: u32, len: u32) void {
    const ccr = Bus.read32(Scb.ccr);
    if ((ccr & Scb.ccr_dc_bit) != 0 and len > 0) {
        const ctr = Bus.read32(Scb.ctr);
        const dminline: u5 = @truncate((ctr >> 16) & 0x0F);
        const line: u32 = if (dminline == 0) 32 else (@as(u32, 4) << dminline);
        var cur: u32 = adr & ~(line - 1);
        const end_excl: u64 = @as(u64, adr) + @as(u64, len);
        Bus.dsb();
        while (@as(u64, cur) < end_excl) : (cur +%= line) {
            Bus.write32(Scb.dcimvac, cur);
        }
        Bus.dsb();
    }
    if ((ccr & Scb.ccr_ic_bit) != 0) {
        Bus.dsb();
        Bus.write32(Scb.iciallu, 0);
        Bus.dsb();
        Bus.isb();
    }
}

pub fn init(adr: u32, clk: u32, fnc: u32) u32 {
    _ = clk;
    _ = fnc;
    Bus.write32(Reg.intc, ints_cmdcmp);
    const cs_sel = if (adr >= ospi_cs1_base) cdctl0_cssel_cs1 else 0;
    return execManualCmd(cs_sel, encodeCdt(Opcode.read_id, 0, 3, false), 0, 0, 0);
}

pub fn uninit(fnc: u32) u32 {
    _ = fnc;
    Bus.write32(Reg.intc, ints_cmdcmp);
    return flm.Status.ok;
}

pub fn eraseSector(adr: u32) u32 {
    if (!isValidOspiRange(adr, sector_size)) return flm.Status.err_out_of_range;
    if ((adr & (sector_size - 1)) != 0) return flm.Status.err_alignment;
    const cs_sel = csSelectFor(adr);
    const off = flashOffsetFor(adr);
    const use_4b = off >= 0x0100_0000;
    const we_rc = writeEnable(cs_sel);
    if (we_rc != flm.Status.ok) return we_rc;
    const op: u8 = if (use_4b) Opcode.sector_erase_4b else Opcode.sector_erase_3b;
    const ab: u3 = if (use_4b) 4 else 3;
    const er_rc = execManualCmd(cs_sel, encodeCdt(op, ab, 0, true), off, 0, 0);
    if (er_rc != flm.Status.ok) return er_rc;
    const wip_rc = waitWipClear(cs_sel);
    if (wip_rc != flm.Status.ok) return wip_rc;
    invalidateCaches(adr, sector_size);
    return flm.Status.ok;
}

pub fn programPage(adr: u32, sz: u32, buf: [*]const u8) u32 {
    if (!isValidOspiRange(adr, sz)) return flm.Status.err_out_of_range;
    const cs_sel = csSelectFor(adr);
    var pos: u32 = 0;
    while (pos < sz) {
        const cur_adr = adr + pos;
        const off = flashOffsetFor(cur_adr);
        const page_rem = page_size - (off & (page_size - 1));
        const rem = sz - pos;
        const step: u32 = @min(max_slot_bytes, @min(page_rem, rem));

        var d0: u32 = 0;
        var d1: u32 = 0;
        var bi: u32 = 0;
        while (bi < step) : (bi += 1) {
            const b: u32 = buf[pos + bi];
            if (bi < 4) {
                d0 |= b << @as(u5, @intCast(bi * 8));
            } else {
                d1 |= b << @as(u5, @intCast((bi - 4) * 8));
            }
        }

        const we_rc = writeEnable(cs_sel);
        if (we_rc != flm.Status.ok) return we_rc;
        const use_4b = off >= 0x0100_0000;
        const op: u8 = if (use_4b) Opcode.page_program_4b else Opcode.page_program_3b;
        const ab: u3 = if (use_4b) 4 else 3;
        const pp_rc = execManualCmd(cs_sel, encodeCdt(op, ab, @intCast(step), true), off, d0, d1);
        if (pp_rc != flm.Status.ok) return pp_rc;
        const wip_rc = waitWipClear(cs_sel);
        if (wip_rc != flm.Status.ok) return wip_rc;
        pos += step;
    }
    invalidateCaches(adr, sz);
    return flm.Status.ok;
}

pub fn verify(adr: u32, sz: u32, buf: [*]const u8) u32 {
    if (!isValidOspiRange(adr, sz)) return flm.verify_invalid_arg;
    const cs_sel = csSelectFor(adr);
    var pos: u32 = 0;
    while (pos < sz) {
        const cur_adr = adr + pos;
        const off = flashOffsetFor(cur_adr);
        const step: u32 = @min(max_slot_bytes, sz - pos);
        const use_4b = off >= 0x0100_0000;
        const op: u8 = if (use_4b) Opcode.read_4b else Opcode.read_3b;
        const ab: u3 = if (use_4b) 4 else 3;
        const rc = execManualCmd(cs_sel, encodeCdt(op, ab, @intCast(step), false), off, 0, 0);
        if (rc != flm.Status.ok) return cur_adr;
        const d0 = Bus.read32(Reg.cdd0buf0);
        const d1 = Bus.read32(Reg.cdd1buf0);
        var bi: u32 = 0;
        while (bi < step) : (bi += 1) {
            const actual: u8 = if (bi < 4)
                @truncate(d0 >> @as(u5, @intCast(bi * 8)))
            else
                @truncate(d1 >> @as(u5, @intCast((bi - 4) * 8)));
            if (actual != buf[pos + bi]) return cur_adr + bi;
        }
        pos += step;
    }
    return adr + sz;
}

comptime {
    flm.exportLoader(@This());
}

test "ra8_ospi_b executes WREN/erase/program/verify via XSPI0 and fences non-OSPI ranges" {
    var bus = mmio.MockBus{};
    bus.setReg(Reg.ints, ints_cmdcmp);
    bus.setReg(Reg.cdd0buf0, 0x0000_0000); // WIP = 0
    mmio.attachMock(&bus);
    defer mmio.attachMock(null);

    try std.testing.expectEqual(flm.Status.ok, init(ospi_cs1_base, 200_000_000, 2));
    try std.testing.expect(bus.findWrite(Reg.cdctl0, cdctl0_cssel_cs1 | cdctl0_trreq) != null);
    bus.clearTrace();

    try std.testing.expectEqual(flm.Status.ok, eraseSector(ospi_cs1_base));
    try std.testing.expect(bus.findWrite(Reg.cdtbuf0, encodeCdt(Opcode.write_enable, 0, 0, true)) != null);
    try std.testing.expect(bus.findWrite(Reg.cdtbuf0, encodeCdt(Opcode.sector_erase_3b, 3, 0, true)) != null);
    bus.clearTrace();

    const payload = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    bus.setPollSeq(Reg.cdd0buf0, &.{ 0x01, 0x00 }); // WIP busy -> clear
    try std.testing.expectEqual(flm.Status.ok, programPage(ospi_cs1_base + 0x100, payload.len, &payload));
    try std.testing.expect(bus.findWrite(Reg.cdtbuf0, encodeCdt(Opcode.page_program_3b, 3, 8, true)) != null);
    try std.testing.expect(bus.findWrite(Reg.cdd0buf0, 0x4433_2211) != null);
    try std.testing.expect(bus.findWrite(Reg.cdd1buf0, 0x8877_6655) != null);

    // Verify reads back CDD0/CDD1 and checks every byte.
    bus.setPollSeq(Reg.cdd0buf0, &.{0x4433_2211});
    bus.setReg(Reg.cdd1buf0, 0x8877_6655);
    try std.testing.expectEqual(ospi_cs1_base + 0x100 + 8, verify(ospi_cs1_base + 0x100, 8, &payload));
    var bad = payload;
    bad[5] ^= 0xFF;
    try std.testing.expectEqual(ospi_cs1_base + 0x105, verify(ospi_cs1_base + 0x100, 8, &bad));

    // Strictly refuse every non-OSPI-B window (MRAM, Option-Setting, OTP, SRAM, peripherals).
    bus.clearTrace();
    const forbidden = [_]u32{
        0x0000_0000, 0x0200_0000, 0x02C9_F000, 0x02E0_76A0,
        0x0300_A100, 0x2200_0000, 0x4026_8000, 0x6800_0000,
        0x7FFF_F000, 0xA000_0000,
    };
    for (forbidden) |addr| {
        try std.testing.expectEqual(flm.Status.err_out_of_range, programPage(addr, 8, &payload));
        try std.testing.expectEqual(flm.Status.err_out_of_range, eraseSector(addr));
        try std.testing.expectEqual(flm.verify_invalid_arg, verify(addr, 8, &payload));
    }
    try std.testing.expectEqual(@as(usize, 0), bus.trace().len);
    try std.testing.expectEqual(flm.Status.ok, uninit(2));
}
