//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Build graph for `ra8_probe`: host SWD debugger, MRAM/flash programmer,
//! GDB RSP server, and RTT tool for Renesas RA (RA8/RA4) MCUs.

const std = @import("std");
const build_loaders = @import("build_loaders.zig");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const target_model_mod = b.dependency("ra8_target_model", .{}).module("ra8_target_model");
    const loader_outputs = build_loaders.addLoaders(b);

    const core_mod = b.addModule("ra8_probe", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "ra8_target_model", .module = target_model_mod },
            .{ .name = "loader_blobs", .module = loader_outputs.blobs_mod },
        },
    });
    if (b.dep_prefix.len != 0) return;

    const host_mod = b.createModule(.{
        .root_source_file = b.path("src/host/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const cli_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "ra8_probe", .module = core_mod },
            .{ .name = "ra8_probe_host", .module = host_mod },
        },
    });

    const exe = b.addExecutable(.{
        .name = "ra8_probe",
        .root_module = cli_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run the ra8_probe CLI");
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run ra8_probe unit tests");
    for ([_]*std.Build.Module{ core_mod, host_mod, cli_mod }) |mod| {
        const unit_tests = b.addTest(.{ .root_module = mod });
        test_step.dependOn(&b.addRunArtifact(unit_tests).step);
    }

    const fmt_step = b.step("fmt-check", "Verify Zig source formatting");
    const fmt_cmd = b.addFmt(.{
        .paths = &.{ b.path("build.zig"), b.path("build_loaders.zig"), b.path("build.zig.zon"), b.path("src"), b.path("tools") },
        .check = true,
    });
    fmt_step.dependOn(&fmt_cmd.step);

    const gate_mod = b.createModule(.{
        .root_source_file = b.path("tools/gate.zig"),
        .target = b.graph.host,
        .optimize = .Debug,
    });
    const gate_exe = b.addExecutable(.{
        .name = "ra8_probe_gate",
        .root_module = gate_mod,
    });
    const gate_run = b.addRunArtifact(gate_exe);
    const gate_step = b.step("gate", "Run formatting, size, terminology, and test-contract gates");
    gate_step.dependOn(&fmt_cmd.step);
    gate_step.dependOn(&gate_run.step);
}
