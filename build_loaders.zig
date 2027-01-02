//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Self-contained Zig build helper compiling all 3 freestanding Arm Thumb-2
//! PIC SRAM loaders (`ra8_mram`, `ra8e1_faci`, `ra4t1_faci`) into both raw
//! `.bin` blobs and CMSIS `.flm` ELFs, exposing `loader_blobs` and the
//! `check-loaders` validation step.

const std = @import("std");

const LoaderSpec = struct {
    name: []const u8,
    root_source: []const u8,
    linker_script: []const u8,
    cpu_model: *const std.Target.Cpu.Model,
};

const specs = [_]LoaderSpec{
    .{
        .name = "ra8_mram",
        .root_source = "src/loaders/ra8_mram.zig",
        .linker_script = "src/loaders/linker_mram.ld",
        .cpu_model = &std.Target.arm.cpu.cortex_m85,
    },
    .{
        .name = "ra8e1_faci",
        .root_source = "src/loaders/ra8e1_faci.zig",
        .linker_script = "src/loaders/linker_ra8e1.ld",
        .cpu_model = &std.Target.arm.cpu.cortex_m85,
    },
    .{
        .name = "ra4t1_faci",
        .root_source = "src/loaders/ra4t1_faci.zig",
        .linker_script = "src/loaders/linker_ra4t1.ld",
        .cpu_model = &std.Target.arm.cpu.cortex_m33,
    },
    .{
        .name = "ra8_ospi_b",
        .root_source = "src/loaders/ra8_ospi_b.zig",
        .linker_script = "src/loaders/linker_ospi_b.ld",
        .cpu_model = &std.Target.arm.cpu.cortex_m85,
    },
};

pub const LoaderOutputs = struct {
    blobs_mod: *std.Build.Module,
    check_step: *std.Build.Step,
};

/// Build all 3 freestanding `thumb-freestanding-eabi` loaders (`ReleaseSmall`),
/// register the `check-loaders` step installing `.bin` and `.flm` outputs into
/// `zig-out/loaders/`, and return the generated `loader_blobs` module for
/// `@embedFile` consumption by `ra8_probe`.
pub fn addLoaders(b: *std.Build) LoaderOutputs {
    const check_step = b.step(
        "check-loaders",
        "Build and install all 3 Arm Thumb-2 PIC SRAM loaders (.bin + .flm)",
    );
    const wf = b.addWriteFiles();

    for (specs) |spec| {
        const resolved = b.resolveTargetQuery(.{
            .cpu_arch = .thumb,
            .os_tag = .freestanding,
            .abi = .eabi,
            .cpu_model = .{ .explicit = spec.cpu_model },
        });
        const mod = b.createModule(.{
            .root_source_file = b.path(spec.root_source),
            .target = resolved,
            .optimize = .ReleaseSmall,
            .pic = true,
            .strip = false,
            .single_threaded = true,
        });
        const flm_elf = b.addExecutable(.{
            .name = b.fmt("{s}.flm", .{spec.name}),
            .root_module = mod,
        });
        flm_elf.setLinkerScript(b.path(spec.linker_script));
        flm_elf.entry = .{ .symbol_name = "_loader_trampoline" };

        const bin_step = b.addObjCopy(flm_elf.getEmittedBin(), .{
            .format = .binary,
        });

        const flm_name = b.fmt("{s}.flm", .{spec.name});
        const bin_name = b.fmt("{s}.bin", .{spec.name});
        _ = wf.addCopyFile(flm_elf.getEmittedBin(), flm_name);
        _ = wf.addCopyFile(bin_step.getOutput(), bin_name);

        const install_flm = b.addInstallFileWithDir(
            flm_elf.getEmittedBin(),
            .{ .custom = "loaders" },
            flm_name,
        );
        const install_bin = b.addInstallFileWithDir(
            bin_step.getOutput(),
            .{ .custom = "loaders" },
            bin_name,
        );
        check_step.dependOn(&install_flm.step);
        check_step.dependOn(&install_bin.step);
    }

    const blobs_src = wf.add("loader_blobs.zig",
        \\//! SPDX-License-Identifier: MIT
        \\//! Copyright (c) 2026 Brighton Sikarskie
        \\//! Generated module embedding compiled Arm Thumb-2 PIC SRAM loader blobs.
        \\
        \\pub const ra8_mram_bin: []const u8 = @embedFile("ra8_mram.bin");
        \\pub const ra8e1_faci_bin: []const u8 = @embedFile("ra8e1_faci.bin");
        \\pub const ra4t1_faci_bin: []const u8 = @embedFile("ra4t1_faci.bin");
        \\pub const ra8_ospi_b_bin: []const u8 = @embedFile("ra8_ospi_b.bin");
        \\pub const ra8_mram_flm: []const u8 = @embedFile("ra8_mram.flm");
        \\pub const ra8e1_faci_flm: []const u8 = @embedFile("ra8e1_faci.flm");
        \\pub const ra4t1_faci_flm: []const u8 = @embedFile("ra4t1_faci.flm");
        \\pub const ra8_ospi_b_flm: []const u8 = @embedFile("ra8_ospi_b.flm");
        \\
    );

    const blobs_mod = b.createModule(.{
        .root_source_file = blobs_src,
    });
    return .{
        .blobs_mod = blobs_mod,
        .check_step = check_step,
    };
}
