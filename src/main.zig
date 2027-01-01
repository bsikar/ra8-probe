//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! CLI entrypoint for `ra8_probe`: wires native OS USB/HID/serial/TCP I/O
//! (`live_backend.HostBackend`) into the transport-agnostic `ra8_probe.cli`.

const std = @import("std");
const probe = @import("ra8_probe");
const host = @import("ra8_probe_host");

pub const live_transport = @import("live_transport.zig");
pub const live_backend = @import("live_backend.zig");

const cli = probe.cli;

pub fn main(init: std.process.Init) !void {
    var it = try init.minimal.args.iterateAllocator(init.gpa);
    defer it.deinit();
    _ = it.next();

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(init.gpa);
    while (it.next()) |arg| try argv.append(init.gpa, arg);

    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buf);
    var stderr_buf: [2048]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writer(init.io, &stderr_buf);

    var backend = live_backend.HostBackend.init(init.gpa, init.io);
    defer backend.deinit();
    const exit_code = cli.run(
        init.gpa,
        argv.items,
        backend.session(),
        probe.version,
        @tagName(host.currentHostOs()),
        &stdout_writer.interface,
        &stderr_writer.interface,
    );

    try stdout_writer.interface.flush();
    try stderr_writer.interface.flush();
    if (exit_code != .ok) std.process.exit(exit_code.code());
}

test "main delegates to ra8_probe.cli with host OS metadata" {
    const alloc = std.testing.allocator;
    var mock = cli.MockSession.initDefault(.ra8d2);
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();
    const code = cli.run(alloc, &.{"--version"}, mock.session(), probe.version, @tagName(host.currentHostOs()), &out.writer, &err.writer);
    try std.testing.expectEqual(cli.ExitCode.ok, code);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), probe.version) != null);
}

test "cli references host boundary module" {
    _ = host.currentHostOs();
}

fn refAllDeclsRecursive(comptime T: type) void {
    switch (@typeInfo(T)) {
        .@"struct" => |info| {
            inline for (info.decl_names) |name| {
                const val = @field(T, name);
                if (@TypeOf(val) == type) {
                    refAllDeclsRecursive(val);
                } else {
                    _ = &val;
                }
            }
        },
        .@"enum" => |info| {
            inline for (info.decl_names) |name| {
                const val = @field(T, name);
                _ = &val;
            }
        },
        else => {},
    }
}

test {
    @setEvalBranchQuota(50_000);
    refAllDeclsRecursive(@This());
}
