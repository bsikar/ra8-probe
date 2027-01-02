//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Embedded freestanding Arm Thumb-2 PIC SRAM loaders and host runner protocol
//! for RA8D2/RA8P1 Code MRAM (`R_MRMS` direct gate), RA8E1 Code/Data Flash
//! (FACI, SRAM1 work area), and RA4T1 Code/Data Flash (FACI, SRAM0 work area).

const std = @import("std");
const target_model = @import("ra8_target_model");
const target = @import("../target.zig");
const safety = @import("../safety.zig");
pub const blobs = @import("loader_blobs");

pub const flm_abi = @import("flm_abi.zig");
pub const mmio = @import("mmio.zig");
pub const faci_core = @import("faci_core.zig");
pub const ra8_mram = @import("ra8_mram.zig");
pub const ra8_ospi_b = @import("ra8_ospi_b.zig");
pub const ra8e1_faci = @import("ra8e1_faci.zig");
pub const ra4t1_faci = @import("ra4t1_faci.zig");
pub const runner = @import("runner.zig");

pub const LoaderImage = struct {
    profile: runner.LoaderProfile,
    bin: []const u8,
    flm: []const u8,
};

pub const ra8_mram_profile = runner.LoaderProfile{
    .name = "ra8_mram",
    .work_area_base = ra8_mram.work_area_base,
    .sram_size = target_model.device.capacity.user_sram_bytes,
    .stack_size = 2048,
    .buffer_size = 4096,
    .page_size = ra8_mram.page_size,
    .allowed_windows = &.{
        .{ .base = ra8_mram.code_mram_base, .size = ra8_mram.code_mram_size },
    },
};

pub const ra8e1_faci_profile = runner.LoaderProfile{
    .name = "ra8e1_faci",
    .work_area_base = ra8e1_faci.work_area_base,
    .sram_size = ra8e1_faci.sram_size,
    .stack_size = 2048,
    .buffer_size = 4096,
    .page_size = ra8e1_faci.page_size,
    .allowed_windows = &.{
        .{ .base = ra8e1_faci.code_flash_base, .size = ra8e1_faci.code_flash_size },
        .{ .base = ra8e1_faci.data_flash_base, .size = ra8e1_faci.data_flash_size },
    },
};

pub const ra4t1_faci_profile = runner.LoaderProfile{
    .name = "ra4t1_faci",
    .work_area_base = ra4t1_faci.work_area_base,
    .sram_size = ra4t1_faci.sram_size,
    .stack_size = 1024,
    .buffer_size = 2048,
    .page_size = ra4t1_faci.page_size,
    .allowed_windows = &.{
        .{ .base = ra4t1_faci.code_flash_base, .size = ra4t1_faci.code_flash_size },
        .{ .base = ra4t1_faci.data_flash_base, .size = ra4t1_faci.data_flash_size },
    },
};

pub const ra8_ospi_b_profile = runner.LoaderProfile{
    .name = "ra8_ospi_b",
    .work_area_base = ra8_ospi_b.work_area_base,
    .sram_size = target_model.device.capacity.user_sram_bytes,
    .stack_size = 2048,
    .buffer_size = 4096,
    .page_size = ra8_ospi_b.page_size,
    .allowed_windows = &.{
        .{ .base = ra8_ospi_b.ospi_cs0_base, .size = ra8_ospi_b.ospi_cs_window_size },
        .{ .base = ra8_ospi_b.ospi_cs1_base, .size = ra8_ospi_b.ospi_cs_window_size },
    },
};

/// Return the embedded OSPI-B external NOR loader for RA8D2/RA8P1.
pub fn ospiForDevice(device: target_model.device.DeviceId) ?LoaderImage {
    return switch (device) {
        .ra8d2, .ra8p1 => .{
            .profile = ra8_ospi_b_profile,
            .bin = blobs.ra8_ospi_b_bin,
            .flm = blobs.ra8_ospi_b_flm,
        },
        .ra8e1, .ra4t1 => null,
    };
}

/// Select the embedded loader covering `addr` on `device` (dispatching OSPI-B
/// XIP windows `0x8000_0000..0x9FFF_FFFF` to `ra8_ospi_b` on RA8D2/RA8P1).
pub fn forDeviceAndAddr(device: target_model.device.DeviceId, addr: u32) LoaderImage {
    if (ra8_ospi_b.isValidOspiRange(addr, 1)) {
        if (ospiForDevice(device)) |ospi| return ospi;
    }
    return forDevice(device);
}

/// Return the embedded SRAM loader binary, CMSIS `.flm` ELF, and memory profile
/// for a supported Renesas RA MCU.
pub fn forDevice(device: target_model.device.DeviceId) LoaderImage {
    return switch (device) {
        .ra8d2, .ra8p1 => .{
            .profile = ra8_mram_profile,
            .bin = blobs.ra8_mram_bin,
            .flm = blobs.ra8_mram_flm,
        },
        .ra8e1 => .{
            .profile = ra8e1_faci_profile,
            .bin = blobs.ra8e1_faci_bin,
            .flm = blobs.ra8e1_faci_flm,
        },
        .ra4t1 => .{
            .profile = ra4t1_faci_profile,
            .bin = blobs.ra4t1_faci_bin,
            .flm = blobs.ra4t1_faci_flm,
        },
    };
}

fn expectValidEmbeddedLoader(img: LoaderImage, max_bin_bytes: usize) !void {
    try std.testing.expect(img.bin.len >= flm_abi.TableOffset.header_size);
    try std.testing.expect(img.bin.len <= max_bin_bytes);
    try std.testing.expectEqualSlices(u8, &flm_abi.trampoline_bytes, img.bin[0..4]);

    // Verify all 5 branch table slots are Thumb-2 32-bit b.w encodings (top 5 bits = 0b11110).
    var slot: usize = 0;
    while (slot < 5) : (slot += 1) {
        const off = flm_abi.TableOffset.init + slot * 4;
        const hw1 = std.mem.readInt(u16, img.bin[off..][0..2], .little);
        try std.testing.expectEqual(@as(u16, 0xF000), hw1 & 0xF800);
    }

    // Verify work layout fits cleanly inside target SRAM.
    const layout = try runner.WorkLayout.compute(img.profile, img.bin);
    try std.testing.expect(layout.total_bytes <= img.profile.sram_size);

    // Verify CMSIS .FLM ELF header (32-bit LE Arm) and required symbol strings.
    try std.testing.expect(img.flm.len > 64);
    try std.testing.expectEqualSlices(u8, "\x7FELF", img.flm[0..4]);
    try std.testing.expectEqual(@as(u8, 1), img.flm[4]); // ELFCLASS32
    try std.testing.expectEqual(@as(u8, 1), img.flm[5]); // ELFDATA2LSB
    const e_machine = std.mem.readInt(u16, img.flm[18..20], .little);
    try std.testing.expectEqual(@as(u16, 40), e_machine); // EM_ARM
    for ([_][]const u8{ "Init", "UnInit", "EraseSector", "ProgramPage", "Verify", "FlashDevice", "PrgCode", "DevDscr" }) |sym| {
        try std.testing.expect(std.mem.indexOf(u8, img.flm, sym) != null);
    }
}

test "all 3 compiled Thumb-2 SRAM loaders and CMSIS .flm ELFs are valid and fit SRAM" {
    try expectValidEmbeddedLoader(forDevice(.ra8d2), 8192);
    try expectValidEmbeddedLoader(forDevice(.ra8p1), 8192);
    try expectValidEmbeddedLoader(forDevice(.ra8e1), 8192);
    try expectValidEmbeddedLoader(forDevice(.ra4t1), 8192);
    try expectValidEmbeddedLoader(ospiForDevice(.ra8d2).?, 8192);
    try expectValidEmbeddedLoader(ospiForDevice(.ra8p1).?, 8192);
    try std.testing.expect(ospiForDevice(.ra4t1) == null);
    try std.testing.expectEqualStrings("ra8_ospi_b", forDeviceAndAddr(.ra8d2, 0x9000_0000).profile.name);
    try std.testing.expectEqualStrings("ra8_mram", forDeviceAndAddr(.ra8d2, 0x0200_0000).profile.name);

    // Verify RA8E1 uses SRAM1 (0x2206_0000), never SRAM0 (0x2200_0000).
    try std.testing.expectEqual(@as(u32, 0x2206_0000), forDevice(.ra8e1).profile.work_area_base);
    // Verify RA4T1 total work layout fits with wide margin inside 40 KiB SRAM0.
    const ra4_layout = try runner.WorkLayout.compute(ra4t1_faci_profile, blobs.ra4t1_faci_bin);
    try std.testing.expect(ra4_layout.total_bytes <= 12 * 1024);

    // Cross-check every loader profile against src/target.zig and src/safety.zig.
    for ([_]target.DeviceId{ .ra8d2, .ra8p1, .ra8e1, .ra4t1 }) |dev| {
        const info = target.forDevice(dev);
        const img = forDevice(dev);
        try std.testing.expectEqual(info.sram_work_area.base, img.profile.work_area_base);
        try std.testing.expectEqual(info.sram_total_bytes, img.profile.sram_size);
        try std.testing.expect(img.profile.allows(info.code_nv.base, 128));
        try std.testing.expectEqual(
            safety.Decision.allow,
            try safety.checkWrite(dev, info.code_nv.base, &.{ 0x00, 0x01 }, .{}),
        );
    }
}
