//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Public facade for SEGGER RTT discovery and non-halting ring-buffer I/O.

const std = @import("std");

pub const block = @import("block.zig");
pub const discover_mod = @import("discover.zig");
pub const reader = @import("reader.zig");

pub const ControlBlock = block.ControlBlock;
pub const RingDesc = block.RingDesc;
pub const Reject = block.Reject;
pub const Mode = block.Mode;
pub const MemAccess = discover_mod.MemAccess;
pub const MemError = discover_mod.MemError;
pub const Clock = discover_mod.Clock;
pub const MockClock = discover_mod.MockClock;
pub const MockRam = discover_mod.MockRam;
pub const DiscoverOptions = discover_mod.DiscoverOptions;
pub const DiscoverResult = discover_mod.DiscoverResult;
pub const DiscoverSource = discover_mod.DiscoverSource;
pub const DiscoverError = discover_mod.DiscoverError;
pub const discover = discover_mod.discover;
pub const readSymbolBuffer = discover_mod.readSymbolBuffer;
pub const RttSession = reader.RttSession;
pub const ReadResult = reader.ReadResult;
pub const PollOptions = reader.PollOptions;
pub const PollResult = reader.PollResult;
pub const PollStatus = reader.PollStatus;
pub const matchesAnyPipePattern = reader.matchesAnyPipePattern;

test "rtt facade re-exports control-block, discovery, and session primitives" {
    try std.testing.expectEqual(@as(usize, 16), block.magic.len);
    try std.testing.expect(matchesAnyPipePattern("error: HardFault at PC", "HardFault|FAIL"));
    try std.testing.expect(!matchesAnyPipePattern("all checks passed", "HardFault|FAIL"));
}
