//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Armv8.1-M (Cortex-M85) and Armv8-M (Cortex-M33) GDB target description XML
//! (`qXfer:features:read:target.xml`) with TrustZone banked stack/limit
//! registers, Cortex-M85 MVE `vpr`, and chunked `m`/`l` pagination.

const std = @import("std");
const packet = @import("packet.zig");
const target = @import("../target.zig");

pub const CoreProfile = enum {
    cm85,
    cm33,

    pub fn forDeviceCore(device: target.DeviceId, core_index: u8) CoreProfile {
        return switch (device) {
            .ra8d2, .ra8p1 => if (core_index == 0) .cm85 else .cm33,
            .ra8e1 => .cm85,
            .ra4t1 => .cm33,
        };
    }
};

const common_xml_body =
    \\<?xml version="1.0"?>
    \\<!DOCTYPE target SYSTEM "gdb-target.dtd">
    \\<target version="1.0">
    \\<architecture>arm</architecture>
    \\<feature name="org.gnu.gdb.arm.m-profile">
    \\<reg name="r0" bitsize="32" regnum="0" type="uint32"/>
    \\<reg name="r1" bitsize="32" regnum="1" type="uint32"/>
    \\<reg name="r2" bitsize="32" regnum="2" type="uint32"/>
    \\<reg name="r3" bitsize="32" regnum="3" type="uint32"/>
    \\<reg name="r4" bitsize="32" regnum="4" type="uint32"/>
    \\<reg name="r5" bitsize="32" regnum="5" type="uint32"/>
    \\<reg name="r6" bitsize="32" regnum="6" type="uint32"/>
    \\<reg name="r7" bitsize="32" regnum="7" type="uint32"/>
    \\<reg name="r8" bitsize="32" regnum="8" type="uint32"/>
    \\<reg name="r9" bitsize="32" regnum="9" type="uint32"/>
    \\<reg name="r10" bitsize="32" regnum="10" type="uint32"/>
    \\<reg name="r11" bitsize="32" regnum="11" type="uint32"/>
    \\<reg name="r12" bitsize="32" regnum="12" type="uint32"/>
    \\<reg name="sp" bitsize="32" regnum="13" type="data_ptr"/>
    \\<reg name="lr" bitsize="32" regnum="14" type="code_ptr"/>
    \\<reg name="pc" bitsize="32" regnum="15" type="code_ptr"/>
    \\<reg name="xpsr" bitsize="32" regnum="16" type="uint32"/>
    \\</feature>
    \\<feature name="org.gnu.gdb.arm.m-system">
    \\<reg name="msp" bitsize="32" regnum="17" type="data_ptr"/>
    \\<reg name="psp" bitsize="32" regnum="18" type="data_ptr"/>
    \\<reg name="primask" bitsize="32" regnum="19" type="uint32"/>
    \\<reg name="basepri" bitsize="32" regnum="20" type="uint32"/>
    \\<reg name="faultmask" bitsize="32" regnum="21" type="uint32"/>
    \\<reg name="control" bitsize="32" regnum="22" type="uint32"/>
    \\<reg name="msplim" bitsize="32" regnum="44" type="data_ptr"/>
    \\<reg name="psplim" bitsize="32" regnum="45" type="data_ptr"/>
    \\</feature>
    \\<feature name="org.gnu.gdb.arm.secext">
    \\<reg name="msp_s" bitsize="32" regnum="40" type="data_ptr"/>
    \\<reg name="psp_s" bitsize="32" regnum="41" type="data_ptr"/>
    \\<reg name="msp_ns" bitsize="32" regnum="42" type="data_ptr"/>
    \\<reg name="psp_ns" bitsize="32" regnum="43" type="data_ptr"/>
    \\<reg name="msplim_s" bitsize="32" regnum="46" type="data_ptr"/>
    \\<reg name="psplim_s" bitsize="32" regnum="47" type="data_ptr"/>
    \\<reg name="msplim_ns" bitsize="32" regnum="48" type="data_ptr"/>
    \\<reg name="psplim_ns" bitsize="32" regnum="49" type="data_ptr"/>
    \\</feature>
    \\<feature name="org.gnu.gdb.arm.vfp">
    \\<reg name="d0" bitsize="64" regnum="23" type="ieee_double"/>
    \\<reg name="d1" bitsize="64" regnum="24" type="ieee_double"/>
    \\<reg name="d2" bitsize="64" regnum="25" type="ieee_double"/>
    \\<reg name="d3" bitsize="64" regnum="26" type="ieee_double"/>
    \\<reg name="d4" bitsize="64" regnum="27" type="ieee_double"/>
    \\<reg name="d5" bitsize="64" regnum="28" type="ieee_double"/>
    \\<reg name="d6" bitsize="64" regnum="29" type="ieee_double"/>
    \\<reg name="d7" bitsize="64" regnum="30" type="ieee_double"/>
    \\<reg name="d8" bitsize="64" regnum="31" type="ieee_double"/>
    \\<reg name="d9" bitsize="64" regnum="32" type="ieee_double"/>
    \\<reg name="d10" bitsize="64" regnum="33" type="ieee_double"/>
    \\<reg name="d11" bitsize="64" regnum="34" type="ieee_double"/>
    \\<reg name="d12" bitsize="64" regnum="35" type="ieee_double"/>
    \\<reg name="d13" bitsize="64" regnum="36" type="ieee_double"/>
    \\<reg name="d14" bitsize="64" regnum="37" type="ieee_double"/>
    \\<reg name="d15" bitsize="64" regnum="38" type="ieee_double"/>
    \\<reg name="fpscr" bitsize="32" regnum="39" type="uint32"/>
    \\</feature>
;

const target_xml_cm33 = common_xml_body ++ "\n</target>";

const target_xml_cm85 = common_xml_body ++
    \\
    \\<feature name="org.gnu.gdb.arm.m-profile-mve">
    \\<reg name="vpr" bitsize="32" regnum="50" type="uint32"/>
    \\</feature>
    \\</target>
;

/// Return the Armv8.1-M / Armv8-M target description XML document for `profile`.
pub fn document(profile: CoreProfile) []const u8 {
    return switch (profile) {
        .cm85 => target_xml_cm85,
        .cm33 => target_xml_cm33,
    };
}

/// Parse `<offset>,<length>` hex range arguments from a `qXfer` request.
pub const XferRange = struct {
    offset: usize,
    length: usize,
};

pub fn parseXferRange(args: []const u8) packet.PacketError!XferRange {
    const comma = std.mem.indexOfScalar(u8, args, ',') orelse return error.InvalidHex;
    const offset = try packet.parseHexUsize(args[0..comma]);
    const length = try packet.parseHexUsize(args[comma + 1 ..]);
    return .{ .offset = offset, .length = length };
}

/// Format a chunked `qXfer` response (`m<escaped>` if more bytes remain, else
/// `l<escaped>`) from `doc` at `[offset, offset + length)`.
pub fn formatXferChunk(
    doc: []const u8,
    offset: usize,
    length: usize,
    out: []u8,
) packet.PacketError![]u8 {
    if (out.len == 0) return error.BufferTooSmall;
    if (offset >= doc.len) {
        out[0] = 'l';
        return out[0..1];
    }
    const max_raw = @min(length, doc.len - offset);
    var pos: usize = 1;
    var consumed: usize = 0;
    while (consumed < max_raw) {
        const b = doc[offset + consumed];
        const needs_esc = (b == '$' or b == '#' or b == packet.escape_byte or b == '*');
        const step: usize = if (needs_esc) 2 else 1;
        if (pos + step > out.len) break;
        if (needs_esc) {
            out[pos] = packet.escape_byte;
            out[pos + 1] = b ^ packet.escape_xor;
        } else {
            out[pos] = b;
        }
        pos += step;
        consumed += 1;
    }
    out[0] = if (offset + consumed < doc.len) 'm' else 'l';
    return out[0..pos];
}

/// Handle `qXfer:features:read:<annex>:<offset>,<length>` payload suffix.
pub fn handleFeaturesRead(
    profile: CoreProfile,
    annex_and_range: []const u8,
    out: []u8,
) error{ UnknownAnnex, InvalidRequest, BufferTooSmall }![]u8 {
    const colon = std.mem.indexOfScalar(u8, annex_and_range, ':') orelse return error.InvalidRequest;
    const annex = annex_and_range[0..colon];
    if (!std.mem.eql(u8, annex, "target.xml")) return error.UnknownAnnex;
    const range = parseXferRange(annex_and_range[colon + 1 ..]) catch return error.InvalidRequest;
    return formatXferChunk(document(profile), range.offset, range.length, out) catch error.BufferTooSmall;
}

test "target.xml includes core, m-system, TrustZone banked SP/LIM, VFP, and CM85-only VPR" {
    try std.testing.expectEqual(CoreProfile.cm85, CoreProfile.forDeviceCore(.ra8d2, 0));
    try std.testing.expectEqual(CoreProfile.cm33, CoreProfile.forDeviceCore(.ra8d2, 1));
    try std.testing.expectEqual(CoreProfile.cm85, CoreProfile.forDeviceCore(.ra8p1, 0));
    try std.testing.expectEqual(CoreProfile.cm33, CoreProfile.forDeviceCore(.ra8p1, 1));
    try std.testing.expectEqual(CoreProfile.cm85, CoreProfile.forDeviceCore(.ra8e1, 0));
    try std.testing.expectEqual(CoreProfile.cm33, CoreProfile.forDeviceCore(.ra4t1, 0));

    const xml_m85 = document(.cm85);
    const required = [_][]const u8{
        "<architecture>arm</architecture>",
        "org.gnu.gdb.arm.m-profile",
        "name=\"r0\"",
        "name=\"r12\"",
        "name=\"sp\"",
        "name=\"lr\"",
        "name=\"pc\"",
        "name=\"xpsr\"",
        "org.gnu.gdb.arm.m-system",
        "name=\"msp\"",
        "name=\"psp\"",
        "name=\"primask\"",
        "name=\"basepri\"",
        "name=\"faultmask\"",
        "name=\"control\"",
        "name=\"msplim\"",
        "name=\"psplim\"",
        "org.gnu.gdb.arm.secext",
        "name=\"msp_s\"",
        "name=\"psp_s\"",
        "name=\"msp_ns\"",
        "name=\"psp_ns\"",
        "name=\"msplim_s\"",
        "name=\"psplim_s\"",
        "name=\"msplim_ns\"",
        "name=\"psplim_ns\"",
        "org.gnu.gdb.arm.vfp",
        "name=\"d0\"",
        "name=\"d15\"",
        "name=\"fpscr\"",
    };
    for (required) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, xml_m85, needle) != null);
    }
    try std.testing.expect(std.mem.indexOf(u8, xml_m85, "name=\"vpr\"") != null);

    const xml_m33 = document(.cm33);
    for (required) |needle| {
        try std.testing.expect(std.mem.indexOf(u8, xml_m33, needle) != null);
    }
    try std.testing.expect(std.mem.indexOf(u8, xml_m33, "name=\"vpr\"") == null);
}

test "qXfer:features:read paginates full target.xml with m and l prefixes" {
    const full = document(.cm85);
    var reassembled: [8192]u8 = undefined;
    var total: usize = 0;
    var offset: usize = 0;

    while (true) {
        var req_buf: [64]u8 = undefined;
        const req = try std.fmt.bufPrint(&req_buf, "target.xml:{x},100", .{offset});
        var chunk_buf: [300]u8 = undefined;
        const chunk = try handleFeaturesRead(.cm85, req, &chunk_buf);
        const marker = chunk[0];
        const body = chunk[1..];
        @memcpy(reassembled[total .. total + body.len], body);
        total += body.len;
        offset += body.len;
        if (marker == 'l') break;
        try std.testing.expectEqual(@as(u8, 'm'), marker);
    }
    try std.testing.expectEqualStrings(full, reassembled[0..total]);

    var small: [32]u8 = undefined;
    try std.testing.expectError(error.UnknownAnnex, handleFeaturesRead(.cm33, "other.xml:0,10", &small));
    const eof = try handleFeaturesRead(.cm33, "target.xml:ffff,10", &small);
    try std.testing.expectEqualStrings("l", eof);
}
