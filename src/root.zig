//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Core library root for `ra8_probe` (transport-agnostic; zero direct OS I/O).
//! Implementation milestones (SWD/ADIv5.2-6, probe wire framing, Option-Setting
//! safety fence, MRAM/FACI loaders, ROM bootloader, RTT, GDB RSP) land after
//! scaffold and architecture review.

const std = @import("std");
pub const target_model = @import("ra8_target_model");

pub const version = "0.1.0";

pub const supported_devices = [_]target_model.device.DeviceId{
    .ra8d2,
    .ra8p1,
    .ra8e1,
    .ra4t1,
};

pub fn resolveDevice(name: []const u8) ?target_model.device.DeviceId {
    return target_model.device.DeviceId.parseName(name);
}

test "supported devices resolve via ra8_target_model" {
    try std.testing.expectEqual(@as(usize, 4), supported_devices.len);
    try std.testing.expectEqual(target_model.device.DeviceId.ra8d2, resolveDevice("ra8d2").?);
    try std.testing.expectEqual(target_model.device.DeviceId.ra8p1, resolveDevice("ra8p1").?);
    try std.testing.expectEqual(target_model.device.DeviceId.ra8e1, resolveDevice("ra8e1").?);
    try std.testing.expectEqual(target_model.device.DeviceId.ra4t1, resolveDevice("ra4t1").?);
    try std.testing.expect(resolveDevice("unknown-mcu") == null);
}

test "ra8_target_model dual-core and single-core capabilities match blueprint" {
    try std.testing.expectEqual(@as(u8, 2), target_model.device.DeviceId.ra8d2.coreCount());
    try std.testing.expectEqual(@as(u8, 2), target_model.device.DeviceId.ra8p1.coreCount());
    try std.testing.expectEqual(@as(u8, 1), target_model.device.DeviceId.ra8e1.coreCount());
    try std.testing.expectEqual(@as(u8, 1), target_model.device.DeviceId.ra4t1.coreCount());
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
