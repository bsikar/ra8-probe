//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Core library root for `ra8_probe` (transport-agnostic; zero direct OS I/O).

const std = @import("std");
pub const target_model = @import("ra8_target_model");
pub const target = @import("target.zig");
pub const safety = @import("safety.zig");
pub const image = @import("image/root.zig");
pub const transport = @import("transport.zig");
pub const swd = @import("swd/root.zig");
pub const swd_types = swd.types;
pub const loaders = @import("loaders/root.zig");
pub const proto = @import("proto/root.zig");
pub const discovery = @import("discovery.zig");
pub const gdb = @import("gdb/root.zig");
pub const boot = @import("boot/root.zig");
pub const rtt = @import("rtt/root.zig");
pub const cli = @import("cli/root.zig");
pub const live = @import("live/root.zig");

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

test "core root re-exports target, safety, image, transport, swd_types, loaders, proto, and discovery" {
    try std.testing.expectEqual(@as(u32, 0x6BA0_2477), swd_types.expected_swdp_dpidr);
    try std.testing.expectEqual(@as(u32, 0x2206_0000), target.ra8e1.sram_work_area.base);
    try std.testing.expectEqual(
        safety.Decision.allow,
        try safety.checkWrite(.ra4t1, 0x0000_0000, &.{ 0x00, 0x01 }, .{}),
    );
    var mock = transport.MockSwdWire{};
    const w = mock.wire();
    try w.connect(1_000_000);
    try std.testing.expectEqual(swd_types.expected_swdp_dpidr, try w.transfer(swd_types.TransferRequest.dpRead(.reg0)));
    w.disconnect();
    try std.testing.expectEqual(image.Format.bin, image.detectFormat("raw"));
    try std.testing.expectEqual(transport.ProbeKind.jlink_ob_usb, discovery.classifyDescriptor(.{
        .vid = 0x1366,
        .pid = 0x0105,
        .interface_class = 0xFF,
        .interface_subclass = 0xFF,
        .interface_protocol = 0xFF,
    }).?);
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
