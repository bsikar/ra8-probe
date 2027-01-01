//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Transport-agnostic USB probe discovery producing `transport.ProbeInfo`,
//! 12-digit zero-padded serial normalization, fail-closed duplicate/ambiguous
//! selection guards, and deterministic JSON and line formatters.

const std = @import("std");
const transport = @import("transport.zig");

pub const segger_vid: u16 = 0x1366;
/// PID 0x1008 is J-Link in CMSIS-DAP mode and is excluded from raw J-Link OB USB.
pub const segger_cmsis_dap_pid: u16 = 0x1008;

pub const ProbeKind = transport.ProbeKind;
pub const ProbeInfo = transport.ProbeInfo;

pub const RawUsbDescriptor = struct {
    vid: u16,
    pid: u16,
    bus_number: u8 = 0,
    device_address: u8 = 0,
    interface_number: u8 = 0,
    interface_class: u8 = 0,
    interface_subclass: u8 = 0,
    interface_protocol: u8 = 0,
    is_hid: bool = false,
    serial: []const u8 = "",
    product: []const u8 = "",
    interface_name: []const u8 = "",
    vcom_path: ?[]const u8 = null,
};

pub const DiscoveryError = error{
    DuplicateSerial,
    AmbiguousProbe,
    NoProbeFound,
    ProbeNotFound,
    InvalidSerial,
    OutOfMemory,
};

/// Classifies a USB interface descriptor as a supported debug probe.
pub fn classifyDescriptor(desc: RawUsbDescriptor) ?ProbeKind {
    if (desc.vid == segger_vid) {
        if (desc.pid == segger_cmsis_dap_pid) {
            return if (desc.is_hid) .cmsis_dap_v1 else .cmsis_dap_v2;
        }
        if (desc.is_hid) return null;
        if (desc.interface_class == 0xFF and desc.interface_subclass == 0xFF and desc.interface_protocol == 0xFF) {
            return .jlink_ob_usb;
        }
        if (isKnownJlinkObPid(desc.pid) and (desc.interface_class == 0xFF or desc.interface_class == 0)) {
            return .jlink_ob_usb;
        }
        return null;
    }

    const has_dap_label = containsIgnoreCase(desc.interface_name, "CMSIS-DAP") or
        containsIgnoreCase(desc.product, "CMSIS-DAP");
    if (!has_dap_label) return null;
    if (desc.is_hid or desc.interface_class == 0x03) return .cmsis_dap_v1;
    if (desc.interface_class == 0xFF or desc.interface_class == 0) return .cmsis_dap_v2;
    return null;
}

pub fn isKnownJlinkObPid(pid: u16) bool {
    return switch (pid) {
        0x0101, 0x0105, 0x0107, 0x1015, 0x1020, 0x1024, 0x1051, 0x1061 => true,
        else => false,
    };
}

/// Normalizes numeric USB serials to 12 zero-padded digits (`1083322193` ->
/// `001083322193`). Non-numeric CMSIS-DAP serials are trimmed and preserved.
pub fn normalizeSerial(raw: []const u8, out: []u8) ?[]const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0 or trimmed.len > out.len) return null;
    var all_digits = true;
    for (trimmed) |c| {
        if (!std.ascii.isDigit(c)) {
            all_digits = false;
            break;
        }
    }
    if (all_digits and trimmed.len <= 12) {
        if (out.len < 12) return null;
        const pad = 12 - trimmed.len;
        @memset(out[0..pad], '0');
        @memcpy(out[pad..12], trimmed);
        return out[0..12];
    }
    @memcpy(out[0..trimmed.len], trimmed);
    return out[0..trimmed.len];
}

/// Filters, normalizes, deterministically sorts, and validates uniqueness of
/// discovered USB probes. Fails closed on duplicate non-empty serials.
pub fn collectProbes(
    allocator: std.mem.Allocator,
    raw_devices: []const RawUsbDescriptor,
) DiscoveryError![]ProbeInfo {
    var list: std.ArrayList(ProbeInfo) = .empty;
    errdefer list.deinit(allocator);

    for (raw_devices) |raw| {
        const kind = classifyDescriptor(raw) orelse continue;
        var sn_buf: [64]u8 = undefined;
        const norm_sn = normalizeSerial(raw.serial, &sn_buf) orelse "";
        const prod = std.mem.trim(u8, raw.product, " \t\r\n");
        var probe = ProbeInfo.init(kind, raw.vid, raw.pid, norm_sn, prod);
        probe.bus_number = raw.bus_number;
        probe.device_address = raw.device_address;
        probe.interface_number = raw.interface_number;
        if (raw.vcom_path) |vcom| probe.setVcomPath(vcom);
        try list.append(allocator, probe);
    }

    const items = try list.toOwnedSlice(allocator);
    errdefer allocator.free(items);

    std.mem.sort(ProbeInfo, items, {}, probeLessThan);
    try checkDuplicateSerials(items);
    return items;
}

/// Selects a single probe with fail-closed duplicate and ambiguity guards.
pub fn selectProbe(probes: []const ProbeInfo, requested_serial: ?[]const u8) DiscoveryError!ProbeInfo {
    try checkDuplicateSerials(probes);
    if (probes.len == 0) return error.NoProbeFound;

    const req = requested_serial orelse {
        if (probes.len > 1) return error.AmbiguousProbe;
        return probes[0];
    };

    var norm_buf: [64]u8 = undefined;
    const wanted = normalizeSerial(req, &norm_buf) orelse return error.InvalidSerial;

    var match: ?ProbeInfo = null;
    for (probes) |p| {
        if (std.ascii.eqlIgnoreCase(p.serial(), wanted)) {
            if (match != null) return error.DuplicateSerial;
            match = p;
        }
    }
    return match orelse error.ProbeNotFound;
}

pub fn checkDuplicateSerials(probes: []const ProbeInfo) DiscoveryError!void {
    for (probes, 0..) |a, i| {
        if (a.serial().len == 0) continue;
        for (probes[i + 1 ..]) |b| {
            if (b.serial().len == 0) continue;
            if (std.ascii.eqlIgnoreCase(a.serial(), b.serial())) {
                return error.DuplicateSerial;
            }
        }
    }
}

/// Formats discovered probes as deterministic, line-oriented key=value records.
pub fn formatLines(allocator: std.mem.Allocator, probes: []const ProbeInfo) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (probes) |*p| {
        try out.print(allocator, "serial={s} vid={X:0>4} pid={X:0>4} transport={s} product=\"{s}\"", .{
            p.serial(),
            p.vid,
            p.pid,
            @tagName(p.kind),
            p.product(),
        });
        if (p.vcomPath()) |vcom| {
            try out.print(allocator, " vcom={s}", .{vcom});
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

/// Formats discovered probes as deterministic JSON array.
pub fn formatJson(allocator: std.mem.Allocator, probes: []const ProbeInfo) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '[');
    for (probes, 0..) |*p, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "{\"serial\":\"");
        try appendJsonEscaped(allocator, &out, p.serial());
        try out.print(allocator, "\",\"vid\":\"{X:0>4}\",\"pid\":\"{X:0>4}\",\"transport\":\"{s}\",\"product\":\"", .{
            p.vid,
            p.pid,
            @tagName(p.kind),
        });
        try appendJsonEscaped(allocator, &out, p.product());
        try out.appendSlice(allocator, "\",\"vcom\":");
        if (p.vcomPath()) |vcom| {
            try out.append(allocator, '"');
            try appendJsonEscaped(allocator, &out, vcom);
            try out.append(allocator, '"');
        } else {
            try out.appendSlice(allocator, "null");
        }
        try out.append(allocator, '}');
    }
    try out.appendSlice(allocator, "]\n");
    return out.toOwnedSlice(allocator);
}

fn appendJsonEscaped(allocator: std.mem.Allocator, out: *std.ArrayList(u8), text: []const u8) !void {
    for (text) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => try out.append(allocator, ch),
        }
    }
}

fn probeLessThan(_: void, a: ProbeInfo, b: ProbeInfo) bool {
    const sn_ord = std.mem.order(u8, a.serial(), b.serial());
    if (sn_ord != .eq) return sn_ord == .lt;
    if (a.vid != b.vid) return a.vid < b.vid;
    if (a.pid != b.pid) return a.pid < b.pid;
    return @backingInt(a.kind) < @backingInt(b.kind);
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    return std.ascii.findIgnoreCase(haystack, needle) != null;
}

test "classifyDescriptor distinguishes J-Link OB, excludes PID 0x1008, and detects CMSIS-DAP v1/v2" {
    try std.testing.expectEqual(@as(?ProbeKind, .jlink_ob_usb), classifyDescriptor(.{
        .vid = 0x1366,
        .pid = 0x0105,
        .interface_class = 0xFF,
        .interface_subclass = 0xFF,
        .interface_protocol = 0xFF,
    }));
    try std.testing.expectEqual(@as(?ProbeKind, .cmsis_dap_v2), classifyDescriptor(.{
        .vid = 0x1366,
        .pid = 0x1008,
        .interface_class = 0xFF,
    }));
    try std.testing.expectEqual(@as(?ProbeKind, .cmsis_dap_v2), classifyDescriptor(.{
        .vid = 0x2E8A,
        .pid = 0x000C,
        .interface_class = 0xFF,
        .interface_name = "CMSIS-DAP v2 Interface",
    }));
    try std.testing.expectEqual(@as(?ProbeKind, .cmsis_dap_v1), classifyDescriptor(.{
        .vid = 0x0D28,
        .pid = 0x0204,
        .interface_class = 0x03,
        .is_hid = true,
        .product = "DAPLink CMSIS-DAP",
    }));
    try std.testing.expectEqual(@as(?ProbeKind, null), classifyDescriptor(.{
        .vid = 0x1A86,
        .pid = 0x55D3,
        .interface_class = 0x02,
        .product = "USB Single Serial",
    }));
}

test "collectProbes normalizes 12-digit serials sorts deterministically and guards duplicates/ambiguity" {
    const raw = [_]RawUsbDescriptor{
        .{
            .vid = 0x1366,
            .pid = 0x0105,
            .interface_class = 0xFF,
            .interface_subclass = 0xFF,
            .interface_protocol = 0xFF,
            .serial = "1088957027",
            .product = "J-Link OB-RA4M2",
            .vcom_path = null,
        },
        .{
            .vid = 0x1366,
            .pid = 0x1024,
            .interface_class = 0xFF,
            .interface_subclass = 0xFF,
            .interface_protocol = 0xFF,
            .serial = "001083322193",
            .product = "J-Link OB-RA4M2",
            .vcom_path = "/dev/serial/by-id/usb-SEGGER_J-Link_OB-RA4M2_001083322193-if00",
        },
    };
    const probes = try collectProbes(std.testing.allocator, &raw);
    defer std.testing.allocator.free(probes);

    try std.testing.expectEqual(@as(usize, 2), probes.len);
    try std.testing.expectEqualStrings("001083322193", probes[0].serial());
    try std.testing.expectEqualStrings("001088957027", probes[1].serial());

    try std.testing.expectError(error.AmbiguousProbe, selectProbe(probes, null));
    const picked = try selectProbe(probes, "1083322193");
    try std.testing.expectEqualStrings("001083322193", picked.serial());
    try std.testing.expectError(error.ProbeNotFound, selectProbe(probes, "999999999999"));

    const dup = [_]RawUsbDescriptor{ raw[1], raw[1] };
    try std.testing.expectError(error.DuplicateSerial, collectProbes(std.testing.allocator, &dup));
}

test "formatLines and formatJson produce deterministic output" {
    const raw = [_]RawUsbDescriptor{
        .{
            .vid = 0x1366,
            .pid = 0x0105,
            .interface_class = 0xFF,
            .interface_subclass = 0xFF,
            .interface_protocol = 0xFF,
            .serial = "1083322193",
            .product = "J-Link",
            .vcom_path = "COM13",
        },
    };
    const probes = try collectProbes(std.testing.allocator, &raw);
    defer std.testing.allocator.free(probes);

    const lines = try formatLines(std.testing.allocator, probes);
    defer std.testing.allocator.free(lines);
    try std.testing.expectEqualStrings(
        "serial=001083322193 vid=1366 pid=0105 transport=jlink_ob_usb product=\"J-Link\" vcom=COM13\n",
        lines,
    );

    const json = try formatJson(std.testing.allocator, probes);
    defer std.testing.allocator.free(json);
    try std.testing.expectEqualStrings(
        "[{\"serial\":\"001083322193\",\"vid\":\"1366\",\"pid\":\"0105\",\"transport\":\"jlink_ob_usb\",\"product\":\"J-Link\",\"vcom\":\"COM13\"}]\n",
        json,
    );
}
