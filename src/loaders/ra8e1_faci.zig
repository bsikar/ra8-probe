//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Freestanding Cortex-M85 PIC SRAM loader for RA8E1 Code Flash (`0x0200_0000`,
//! 1 MiB, 8 KiB/32 KiB blocks) and Data Flash (`0x2700_0000`, 12 KiB) via the
//! Renesas FACI sequencer (`0x407E_0000` / `0x407F_E000`). Work area resides in
//! SRAM1 (`0x2206_0000`; RA8E1 has no SRAM0).

const std = @import("std");
const flm = @import("flm_abi.zig");
const mmio = @import("mmio.zig");
const faci = @import("faci_core.zig");

pub const code_flash_base: u32 = 0x0200_0000;
pub const code_flash_size: u32 = 0x0010_0000;
pub const data_flash_base: u32 = 0x2700_0000;
pub const data_flash_size: u32 = 0x0000_3000;
pub const work_area_base: u32 = 0x2206_0000;
pub const sram_size: u32 = 0x0008_0000;
pub const page_size: u32 = 0x0400;

pub const faci_cmd_addr: u32 = 0x4010_0000;
pub const faci_reg_base: u32 = 0x4011_E000;
pub const fwepror_addr: u32 = 0x4001_EA54;

pub const config = faci.Config{
    .cmd_addr = faci_cmd_addr,
    .reg_base = faci_reg_base,
    .fwepror_addr = fwepror_addr,
    .code_base = code_flash_base,
    .code_size = code_flash_size,
    .code_low_limit = 0x0001_0000,
    .code_low_block_size = 0x2000,
    .code_high_block_size = 0x8000,
    .code_write_size = 128,
    .data_base = data_flash_base,
    .data_size = data_flash_size,
    .data_block_size = 64,
    .data_write_size = 4,
    .default_fclk_mhz = 60,
    .has_cache_maint = true,
};

pub const flash_device = flm.FlashDevice{
    .dev_name = flm.makeDeviceName("Renesas RA8E1 Code/Data Flash 1MB"),
    .dev_adr = code_flash_base,
    .sz_dev = code_flash_size,
    .sz_page = page_size,
    .to_prog = 500,
    .to_erase = 3000,
    .sectors = flm.makeSectors(&.{
        .{ .sz_sector = 0x2000, .addr_sector = 0x0000_0000 },
        .{ .sz_sector = 0x8000, .addr_sector = 0x0001_0000 },
    }),
};

pub fn init(adr: u32, clk: u32, fnc: u32) u32 {
    return faci.init(config, adr, clk, fnc);
}

pub fn uninit(fnc: u32) u32 {
    return faci.uninit(config, fnc);
}

pub fn eraseSector(adr: u32) u32 {
    return faci.eraseSector(config, adr);
}

pub fn programPage(adr: u32, sz: u32, buf: [*]const u8) u32 {
    return faci.programPage(config, adr, sz, buf);
}

pub fn verify(adr: u32, sz: u32, buf: [*]const u8) u32 {
    return faci.verify(config, adr, sz, buf);
}

comptime {
    flm.exportLoader(@This());
}

test "ra8e1_faci erases, programs, and verifies Code and Data Flash" {
    var bus = mmio.MockBus{ .record_mem_ops = false };
    var code_mem: [0x2000]u8 = @splat(0x44);
    var data_mem: [128]u8 = @splat(0x55);
    bus.mapWindow(code_flash_base, &code_mem);
    bus.mapWindow(data_flash_base, &data_mem);
    bus.setReg(0xE000_ED14, (1 << 16) | (1 << 17));
    bus.setReg(0xE000_ED7C, 3 << 16);

    var sim = faci.MockFaci{
        .cmd_addr = faci_cmd_addr,
        .reg_base = faci_reg_base,
        .code_base = code_flash_base,
        .code_low_limit = config.code_low_limit,
        .data_base = data_flash_base,
    };
    sim.install(&bus);
    mmio.attachMock(&bus);
    defer mmio.attachMock(null);

    try std.testing.expectEqual(flm.Status.ok, init(code_flash_base, 60_000_000, 1));
    try std.testing.expect(bus.findWrite(faci_reg_base + faci.RegOff.fpckar, 0x1E00 | 60) != null);

    try std.testing.expectEqual(flm.Status.ok, eraseSector(code_flash_base));
    try std.testing.expectEqual(@as(u32, 1), sim.erases);
    try std.testing.expectEqual(@as(u8, 0xFF), code_mem[0]);
    try std.testing.expectEqual(@as(u8, 0xFF), code_mem[0x1FFF]);
    try std.testing.expect(bus.findWrite(faci_reg_base + faci.RegOff.fmeprot, faci.fmeprot_unlock) != null);
    try std.testing.expect(bus.findWrite(faci_reg_base + faci.RegOff.fentryr, faci.fentryr_code_pe) != null);
    try std.testing.expect(bus.findWrite(0xE000_EF50, 0) != null);

    var page: [128]u8 = undefined;
    for (&page, 0..) |*b, i| b.* = @intCast(i ^ 0xA5);
    try std.testing.expectEqual(flm.Status.ok, programPage(code_flash_base, 128, &page));
    try std.testing.expectEqualSlices(u8, &page, code_mem[0..128]);
    try std.testing.expectEqual(code_flash_base + 128, verify(code_flash_base, 128, &page));

    try std.testing.expectEqual(flm.Status.ok, eraseSector(data_flash_base));
    try std.testing.expectEqual(@as(u8, 0xFF), data_mem[0]);
    const df_word = [_]u8{ 0xEF, 0xBE, 0xAD, 0xDE };
    try std.testing.expectEqual(flm.Status.ok, programPage(data_flash_base, 4, &df_word));
    try std.testing.expectEqualSlices(u8, &df_word, data_mem[0..4]);
    try std.testing.expectEqual(data_flash_base + 4, verify(data_flash_base, 4, &df_word));
    try std.testing.expectEqual(flm.Status.ok, uninit(2));
}

test "ra8e1_faci strictly refuses Option Flash and factory RO without FACI writes" {
    var bus = mmio.MockBus{};
    var sim = faci.MockFaci{
        .code_base = code_flash_base,
        .code_low_limit = config.code_low_limit,
        .data_base = data_flash_base,
    };
    sim.install(&bus);
    mmio.attachMock(&bus);
    defer mmio.attachMock(null);

    const payload: [128]u8 = @splat(0xAA);
    const forbidden = [_]u32{
        0x0300_8000, 0x0300_80F0, 0x0300_A000, 0x0300_A100,
        0x1300_A000, 0x1200_0000, 0x2700_3000, 0x2703_0050,
        0x3703_0050, 0x2200_0000,
    };
    for (forbidden) |addr| {
        try std.testing.expectEqual(flm.Status.err_out_of_range, eraseSector(addr));
        try std.testing.expectEqual(flm.Status.err_out_of_range, programPage(addr, 128, &payload));
        try std.testing.expectEqual(flm.verify_invalid_arg, verify(addr, 128, &payload));
    }
    try std.testing.expectEqual(@as(usize, 0), bus.trace().len);
    try std.testing.expectEqual(@as(u32, 0x2206_0000), work_area_base);
}

test "ra8e1_faci recovers from FACI hardware fault via forced stop and status clear" {
    var bus = mmio.MockBus{};
    var code_mem: [256]u8 = @splat(0xFF);
    bus.mapWindow(code_flash_base, &code_mem);
    var sim = faci.MockFaci{
        .cmd_addr = faci_cmd_addr,
        .reg_base = faci_reg_base,
        .code_base = code_flash_base,
        .code_low_limit = config.code_low_limit,
        .data_base = data_flash_base,
        .inject_error = true,
    };
    sim.install(&bus);
    mmio.attachMock(&bus);
    defer mmio.attachMock(null);

    const page: [128]u8 = @splat(0x12);
    try std.testing.expectEqual(flm.Status.err_hw_fault, programPage(code_flash_base, 128, &page));
    try std.testing.expect(bus.findWrite(faci_cmd_addr, faci.Cmd.forced_stop) != null);
    try std.testing.expect(bus.findWrite(faci_cmd_addr, faci.Cmd.status_clear) != null);
    try std.testing.expectEqual(@as(u32, 0), bus.getReg(faci_reg_base + faci.RegOff.fentryr));
}
