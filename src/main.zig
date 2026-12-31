//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! CLI entrypoint scaffold for `ra8_probe`.

const std = @import("std");
const probe = @import("ra8_probe");
const host = @import("ra8_probe_host");

pub const Command = enum {
    help,
    version,
    targets,
};

pub fn parseCommand(arg: ?[]const u8) ?Command {
    const token = arg orelse return .help;
    if (std.mem.eql(u8, token, "-h") or std.mem.eql(u8, token, "--help") or std.mem.eql(u8, token, "help")) {
        return .help;
    }
    if (std.mem.eql(u8, token, "-V") or std.mem.eql(u8, token, "--version") or std.mem.eql(u8, token, "version")) {
        return .version;
    }
    if (std.mem.eql(u8, token, "targets")) {
        return .targets;
    }
    return null;
}

pub fn main(init: std.process.Init) !void {
    var it = try init.minimal.args.iterateAllocator(init.gpa);
    defer it.deinit();
    _ = it.next();

    var stdout_buf: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buf);
    const out = &stdout_writer.interface;

    const cmd = parseCommand(it.next()) orelse {
        try out.writeAll("ra8_probe: unknown or unimplemented command (run `ra8_probe --help`)\n");
        try out.flush();
        std.process.exit(2);
    };

    switch (cmd) {
        .help => try out.writeAll(
            \\ra8_probe -- SWD debugger, MRAM/flash programmer, GDB RSP server, and RTT tool for Renesas RA MCUs
            \\
            \\Scaffold commands:
            \\  ra8_probe targets       List supported targets from ra8_target_model
            \\  ra8_probe --version     Print version and host OS
            \\  ra8_probe --help        Show this message
            \\
        ),
        .version => try out.print("ra8_probe {s} ({s})\n", .{ probe.version, @tagName(host.currentHostOs()) }),
        .targets => {
            for (probe.supported_devices) |dev| {
                try out.print("{s} (cores={d})\n", .{ @tagName(dev), dev.coreCount() });
            }
        },
    }
    try out.flush();
}

test "parseCommand recognizes scaffold commands" {
    try std.testing.expectEqual(Command.help, parseCommand(null).?);
    try std.testing.expectEqual(Command.help, parseCommand("--help").?);
    try std.testing.expectEqual(Command.version, parseCommand("--version").?);
    try std.testing.expectEqual(Command.targets, parseCommand("targets").?);
    try std.testing.expect(parseCommand("flash") == null);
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
    refAllDeclsRecursive(@This());
}
