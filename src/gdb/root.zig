//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Public namespace for the multi-core GDB Remote Serial Protocol (RSP)
//! server (`arm-none-eabi-gdb`, `lldb`, VS Code Cortex-Debug).

pub const types = @import("types.zig");
pub const packet = @import("packet.zig");
pub const target_xml = @import("target_xml.zig");
pub const memory_map = @import("memory_map.zig");
pub const vflash = @import("vflash.zig");
pub const threads = @import("threads.zig");
pub const monitor = @import("monitor.zig");
pub const mock = @import("mock.zig");
pub const dispatch = @import("dispatch.zig");
pub const semihosting = @import("semihosting.zig");
pub const server = @import("server.zig");

const std = @import("std");

test "gdb root re-exports all RSP submodules" {
    try std.testing.expectEqual(@as(usize, 4096), packet.max_packet_size);
    try std.testing.expectEqual(@as(u16, 51), types.reg.total_count);
    try std.testing.expect(std.mem.indexOf(u8, target_xml.document(.cm85), "xpsr") != null);
}
