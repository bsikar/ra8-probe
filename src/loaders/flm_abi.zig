//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Freestanding CMSIS `.FLM` ABI definitions, `FlashDevice` descriptor layout,
//! return codes, and Thumb-2 `bkpt #0` branch-table trampoline helpers.

const std = @import("std");
const builtin = @import("builtin");

pub const flm_version: u16 = 0x0101;
pub const dev_type_onchip: u16 = 1;
pub const sector_end_marker: u32 = 0xFFFF_FFFF;
pub const max_sectors: usize = 8;

/// CMSIS `.FLM` `Init` / `UnInit` function-mode selector.
pub const FunctionCode = enum(u32) {
    erase = 1,
    program = 2,
    verify = 3,
};

/// Return status codes from `Init`, `UnInit`, `EraseSector`, and `ProgramPage`.
pub const Status = struct {
    pub const ok: u32 = 0;
    pub const err_invalid_arg: u32 = 1;
    pub const err_out_of_range: u32 = 2;
    pub const err_timeout: u32 = 3;
    pub const err_hw_fault: u32 = 4;
    pub const err_alignment: u32 = 5;
};

/// Sentinel returned by `Verify` when arguments are rejected before comparing.
pub const verify_invalid_arg: u32 = 0xFFFF_FFFF;

/// Fixed byte offsets from loader SRAM base for the PIC Thumb-2 branch table.
/// Offset `+0x00` holds `bkpt #0; b .` so host sets `LR = base | 1`.
pub const TableOffset = struct {
    pub const trampoline: u32 = 0x00;
    pub const init: u32 = 0x04;
    pub const uninit: u32 = 0x08;
    pub const erase_sector: u32 = 0x0C;
    pub const program_page: u32 = 0x10;
    pub const verify: u32 = 0x14;
    pub const header_size: u32 = 0x18;
};

/// Standard CMSIS `.FLM` entry selector for host runner dispatch.
pub const Entry = enum {
    init,
    uninit,
    erase_sector,
    program_page,
    verify,

    pub fn offset(self: Entry) u32 {
        return switch (self) {
            .init => TableOffset.init,
            .uninit => TableOffset.uninit,
            .erase_sector => TableOffset.erase_sector,
            .program_page => TableOffset.program_page,
            .verify => TableOffset.verify,
        };
    }
};

/// Return a Thumb-state branch target address (bit 0 set).
pub fn thumbAddr(addr: u32) u32 {
    return addr | 1;
}

/// CMSIS `FlashSectors` entry (`szSector`, `AddrSector`).
pub const FlashSector = extern struct {
    sz_sector: u32,
    addr_sector: u32,

    pub const end = FlashSector{
        .sz_sector = sector_end_marker,
        .addr_sector = sector_end_marker,
    };
};

/// CMSIS `FlashDevice` descriptor placed in section `DevDscr`.
pub const FlashDevice = extern struct {
    vers: u16 = flm_version,
    dev_name: [128]u8,
    dev_type: u16 = dev_type_onchip,
    dev_adr: u32,
    sz_dev: u32,
    sz_page: u32,
    res: u32 = 0,
    val_empty: u8 = 0xFF,
    to_prog: u32,
    to_erase: u32,
    sectors: [max_sectors]FlashSector,
};

comptime {
    if (@sizeOf(FlashSector) != 8) @compileError("FlashSector must be 8 bytes");
    if (@offsetOf(FlashDevice, "vers") != 0x00) @compileError("FlashDevice.vers offset");
    if (@offsetOf(FlashDevice, "dev_name") != 0x02) @compileError("FlashDevice.dev_name offset");
    if (@offsetOf(FlashDevice, "dev_type") != 0x82) @compileError("FlashDevice.dev_type offset");
    if (@offsetOf(FlashDevice, "dev_adr") != 0x84) @compileError("FlashDevice.dev_adr offset");
    if (@offsetOf(FlashDevice, "sz_dev") != 0x88) @compileError("FlashDevice.sz_dev offset");
    if (@offsetOf(FlashDevice, "sz_page") != 0x8C) @compileError("FlashDevice.sz_page offset");
    if (@offsetOf(FlashDevice, "res") != 0x90) @compileError("FlashDevice.res offset");
    if (@offsetOf(FlashDevice, "val_empty") != 0x94) @compileError("FlashDevice.val_empty offset");
    if (@offsetOf(FlashDevice, "to_prog") != 0x98) @compileError("FlashDevice.to_prog offset");
    if (@offsetOf(FlashDevice, "to_erase") != 0x9C) @compileError("FlashDevice.to_erase offset");
    if (@offsetOf(FlashDevice, "sectors") != 0xA0) @compileError("FlashDevice.sectors offset");
}

/// Encode a null-padded ASCII name into the 128-byte CMSIS `DevName` field.
pub fn makeDeviceName(comptime name: []const u8) [128]u8 {
    if (name.len >= 128) @compileError("CMSIS DevName exceeds 127 bytes");
    var buf: [128]u8 = @splat(0);
    for (name, 0..) |ch, i| buf[i] = ch;
    return buf;
}

/// Build a fixed-size sector list terminated by `{0xFFFF_FFFF, 0xFFFF_FFFF}`.
pub fn makeSectors(comptime list: []const FlashSector) [max_sectors]FlashSector {
    if (list.len >= max_sectors) @compileError("sector table exceeds max_sectors - 1");
    var out: [max_sectors]FlashSector = @splat(FlashSector.end);
    for (list, 0..) |s, i| out[i] = s;
    return out;
}

/// Export standard CMSIS `.FLM` C-ABI symbols (`Init`, `UnInit`, `EraseSector`,
/// `ProgramPage`, `Verify`, `FlashDevice`) and the Thumb-2 branch trampoline
/// when compiling a standalone freestanding loader artifact.
pub fn exportLoader(comptime Impl: type) void {
    if (comptime builtin.os.tag == .freestanding) {
        const DeviceType = FlashDevice;
        const Exports = struct {
            export const FlashDevice: DeviceType linksection("DevDscr") = Impl.flash_device;

            export fn Init(adr: u32, clk: u32, fnc: u32) callconv(.c) u32 {
                return Impl.init(adr, clk, fnc);
            }

            export fn UnInit(fnc: u32) callconv(.c) u32 {
                return Impl.uninit(fnc);
            }

            export fn EraseSector(adr: u32) callconv(.c) u32 {
                return Impl.eraseSector(adr);
            }

            export fn ProgramPage(adr: u32, sz: u32, buf: [*]const u8) callconv(.c) u32 {
                return Impl.programPage(adr, sz, buf);
            }

            export fn Verify(adr: u32, sz: u32, buf: [*]const u8) callconv(.c) u32 {
                return Impl.verify(adr, sz, buf);
            }

            comptime {
                if (builtin.cpu.arch == .thumb) {
                    asm (
                        \\.section .text.header, "ax", %progbits
                        \\.syntax unified
                        \\.thumb
                        \\.align 2
                        \\.global _loader_trampoline
                        \\.thumb_func
                        \\_loader_trampoline:
                        \\1:
                        \\  bkpt #0
                        \\  b.n 1b
                        \\.global _loader_table
                        \\_loader_table:
                        \\  b.w Init
                        \\  b.w UnInit
                        \\  b.w EraseSector
                        \\  b.w ProgramPage
                        \\  b.w Verify
                    );
                }
            }
        };
        _ = &Exports.FlashDevice;
        _ = &Exports.Init;
        _ = &Exports.UnInit;
        _ = &Exports.EraseSector;
        _ = &Exports.ProgramPage;
        _ = &Exports.Verify;
    }
}

/// Machine code pattern for the 4-byte trampoline (`bkpt #0; b.n -2`) in Thumb LE.
pub const trampoline_bytes = [4]u8{ 0x00, 0xBE, 0xFD, 0xE7 };

test "FlashDevice binary layout matches CMSIS FlashOS.h" {
    const dev = FlashDevice{
        .dev_name = makeDeviceName("RA8_TEST"),
        .dev_adr = 0x0200_0000,
        .sz_dev = 0x0010_0000,
        .sz_page = 0x0400,
        .to_prog = 500,
        .to_erase = 2000,
        .sectors = makeSectors(&.{
            .{ .sz_sector = 0x2000, .addr_sector = 0x0000_0000 },
            .{ .sz_sector = 0x8000, .addr_sector = 0x0001_0000 },
        }),
    };
    try std.testing.expectEqual(@as(u16, 0x0101), dev.vers);
    try std.testing.expectEqualStrings("RA8_TEST", dev.dev_name[0..8]);
    try std.testing.expectEqual(@as(u8, 0), dev.dev_name[8]);
    try std.testing.expectEqual(@as(u32, 0x2000), dev.sectors[0].sz_sector);
    try std.testing.expectEqual(@as(u32, 0x8000), dev.sectors[1].sz_sector);
    try std.testing.expectEqual(sector_end_marker, dev.sectors[2].sz_sector);
    try std.testing.expectEqual(sector_end_marker, dev.sectors[2].addr_sector);
}

test "Entry offsets and Thumb address helper match branch table" {
    try std.testing.expectEqual(@as(u32, 0x00), TableOffset.trampoline);
    try std.testing.expectEqual(@as(u32, 0x04), Entry.init.offset());
    try std.testing.expectEqual(@as(u32, 0x08), Entry.uninit.offset());
    try std.testing.expectEqual(@as(u32, 0x0C), Entry.erase_sector.offset());
    try std.testing.expectEqual(@as(u32, 0x10), Entry.program_page.offset());
    try std.testing.expectEqual(@as(u32, 0x14), Entry.verify.offset());
    try std.testing.expectEqual(@as(u32, 0x2200_0005), thumbAddr(0x2200_0004));
}
