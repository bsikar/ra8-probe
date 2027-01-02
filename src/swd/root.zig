//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! CoreSight ADIv5.2 / ADIv6 SWD engine facade: DP, MEM-AP, ROM table walker,
//! Cortex-M85/M33 core control, dual-core coordination, non-halting health
//! checks, and RA8 Deep Software Standby wake recovery.

const std = @import("std");

pub const types = @import("types.zig");
pub const dp = @import("dp.zig");
pub const mem_ap = @import("mem_ap.zig");
pub const rom_table = @import("rom_table.zig");
pub const cortex_m = @import("cortex_m.zig");
pub const dual_core = @import("dual_core.zig");
pub const health = @import("health.zig");
pub const wake = @import("wake.zig");
pub const fault = @import("fault.zig");
pub const swo = @import("swo.zig");
pub const mock_bus = @import("mock_bus.zig");

pub const DebugPort = dp.DebugPort;
pub const MemAp = mem_ap.MemAp;
pub const Core = cortex_m.Core;
pub const DualCoreSession = dual_core.DualCoreSession;
pub const HealthReport = health.HealthReport;
pub const WakeConfig = wake.WakeConfig;
pub const ResetMode = types.ResetMode;
pub const CoreFaultSnapshot = fault.CoreFaultSnapshot;
pub const CoreSelect = fault.CoreSelect;
pub const SwoConfig = swo.SwoConfig;
pub const ItmDecoder = swo.ItmDecoder;

test "swd facade exports end-to-end DP, MEM-AP, ROM scan, health, and wake stack" {
    var bus = mock_bus.MockSwdBus{};
    bus.setAp(0, 0x8477_0001, 0);
    bus.putApWord(0, cortex_m.reg_cpuid, 0x411F_D231);
    bus.putBytes(0x02C1_EC38, "R7KA8D2KFLCAC   ");

    var port = DebugPort.init(bus.wire());
    _ = try port.connect(wake.recovery_clock_hz, false);
    const rep = try health.verifyReadOnly(&port, .{ .v1 = 0 }, .ra8d2);
    try std.testing.expect(rep.isHealthy(.ra8d2));
    try std.testing.expectEqualStrings("R7KA8D2KFLCAC", rep.pnrText());
}
