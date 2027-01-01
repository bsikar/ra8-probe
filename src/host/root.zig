//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Host OS I/O boundary for `ra8_probe` (`std` only).
//! Native USB bulk/HID, serial VCOM, and TCP socket backends live under this
//! directory so `src/root.zig` remains isolated from OS syscalls.

const builtin = @import("builtin");
const std = @import("std");

pub const usb = @import("usb/root.zig");
pub const serial = @import("serial/root.zig");
pub const tcp = @import("tcp.zig");

pub const HostOs = enum {
    linux,
    macos,
    windows,
    other,
};

pub fn currentHostOs() HostOs {
    return switch (builtin.os.tag) {
        .linux => .linux,
        .macos => .macos,
        .windows => .windows,
        else => .other,
    };
}

test "currentHostOs maps known host operating systems" {
    const os = currentHostOs();
    switch (builtin.os.tag) {
        .linux => try std.testing.expectEqual(HostOs.linux, os),
        .macos => try std.testing.expectEqual(HostOs.macos, os),
        .windows => try std.testing.expectEqual(HostOs.windows, os),
        else => try std.testing.expectEqual(HostOs.other, os),
    }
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
