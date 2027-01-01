//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Typed command payloads and response parsers for the Renesas RA Family
//! Standard Boot Firmware protocol (USB-CDC and SCI UART).

const std = @import("std");
const framing = @import("framing.zig");
const dlm = @import("dlm.zig");

/// SCI UART auto-baud sync byte sent by host and echoed as `0x00` by MCU.
pub const sci_sync_byte: u8 = 0x00;

/// Generic boot-mode handshake byte sent by host over SCI UART or USB-CDC.
pub const generic_boot_request: u8 = 0x55;

/// Generic boot-mode acknowledgement byte returned by MCU.
pub const generic_boot_ack: u8 = 0xC3;

/// Factory default unprogrammed 128-bit ID code (16 x 0xFF).
pub const default_id_code: [16]u8 = @splat(0xFF);

/// Renesas RA Standard Boot Firmware command opcodes.
pub const CommandCode = enum(u8) {
    inquiry = 0x00,
    erase = 0x12,
    write = 0x13,
    read = 0x15,
    initialize = 0x20,
    dlm_transition = 0x21,
    id_auth = 0x30,
    baud_rate_set = 0x34,
    status = 0x38,
    signature = 0x3A,
    area_info = 0x3B,
    read_config = 0x3C,

    pub fn fromByte(byte: u8) ?CommandCode {
        return switch (byte) {
            0x00 => .inquiry,
            0x12 => .erase,
            0x13 => .write,
            0x15 => .read,
            0x20 => .initialize,
            0x21 => .dlm_transition,
            0x30 => .id_auth,
            0x34 => .baud_rate_set,
            0x38 => .status,
            0x3A => .signature,
            0x3B => .area_info,
            0x3C => .read_config,
            else => null,
        };
    }
};

pub const ParseError = error{
    UnexpectedPacketKind,
    UnexpectedResponseCode,
    MalformedPayload,
    InvalidRange,
};

/// Inclusive 32-bit address range (`SAD`, `EAD`) used by Erase, Write, and Read.
pub const AddressRange = struct {
    start_addr: u32,
    end_addr: u32,

    pub const wire_len: usize = 8;

    pub fn fromStartAndLen(start_addr: u32, len: usize) error{InvalidRange}!AddressRange {
        if (len == 0) return error.InvalidRange;
        const delta: u64 = @as(u64, len) - 1;
        const end_u64: u64 = @as(u64, start_addr) + delta;
        if (end_u64 > std.math.maxInt(u32)) return error.InvalidRange;
        return .{
            .start_addr = start_addr,
            .end_addr = @intCast(end_u64),
        };
    }

    pub fn encode(self: AddressRange, out: *[wire_len]u8) error{InvalidRange}!void {
        if (self.end_addr < self.start_addr) return error.InvalidRange;
        std.mem.writeInt(u32, out[0..4], self.start_addr, .big);
        std.mem.writeInt(u32, out[4..8], self.end_addr, .big);
    }

    pub fn parse(bytes: []const u8) error{ MalformedPayload, InvalidRange }!AddressRange {
        if (bytes.len != wire_len) return error.MalformedPayload;
        const start_addr = std.mem.readInt(u32, bytes[0..4], .big);
        const end_addr = std.mem.readInt(u32, bytes[4..8], .big);
        if (end_addr < start_addr) return error.InvalidRange;
        return .{ .start_addr = start_addr, .end_addr = end_addr };
    }

    pub fn byteLen(self: AddressRange) u64 {
        return (@as(u64, self.end_addr) - @as(u64, self.start_addr)) + 1;
    }
};

/// Baud Rate Set (`0x34`) payload for SCI UART sessions.
pub const BaudRateRequest = struct {
    baud_rate: u32,

    pub const wire_len: usize = 4;

    pub fn encode(self: BaudRateRequest, out: *[wire_len]u8) void {
        std.mem.writeInt(u32, out[0..4], self.baud_rate, .big);
    }

    pub fn parse(bytes: []const u8) error{MalformedPayload}!BaudRateRequest {
        if (bytes.len != wire_len) return error.MalformedPayload;
        return .{ .baud_rate = std.mem.readInt(u32, bytes[0..4], .big) };
    }
};

/// Signature (`0x3A`) response describing device clock limits, area count, and protocol revision.
pub const SignatureResponse = struct {
    sci_clock_hz: u32,
    max_clock_hz: u32,
    area_count: u8,
    device_type: u8,
    protocol_major: u8,
    protocol_minor: u8,

    pub const min_wire_len: usize = 12;

    pub fn encode(self: SignatureResponse, out: *[min_wire_len]u8) void {
        std.mem.writeInt(u32, out[0..4], self.sci_clock_hz, .big);
        std.mem.writeInt(u32, out[4..8], self.max_clock_hz, .big);
        out[8] = self.area_count;
        out[9] = self.device_type;
        out[10] = self.protocol_major;
        out[11] = self.protocol_minor;
    }

    pub fn parseFrame(frame: framing.Frame) ParseError!SignatureResponse {
        try expectDataCode(frame, .signature);
        if (frame.payload.len < min_wire_len) return error.MalformedPayload;
        return .{
            .sci_clock_hz = std.mem.readInt(u32, frame.payload[0..4], .big),
            .max_clock_hz = std.mem.readInt(u32, frame.payload[4..8], .big),
            .area_count = frame.payload[8],
            .device_type = frame.payload[9],
            .protocol_major = frame.payload[10],
            .protocol_minor = frame.payload[11],
        };
    }
};

pub const AreaKind = enum(u8) {
    code_memory = 0x00,
    data_flash = 0x01,
    config_area = 0x02,
    _,
};

/// Area Information (`0x3B`) response describing one programmable non-volatile region.
pub const AreaInfo = struct {
    kind: AreaKind,
    start_addr: u32,
    end_addr: u32,
    erase_unit: u32,
    write_unit: u32,

    pub const wire_len: usize = 17;

    pub fn encode(self: AreaInfo, out: *[wire_len]u8) void {
        out[0] = @backingInt(self.kind);
        std.mem.writeInt(u32, out[1..5], self.start_addr, .big);
        std.mem.writeInt(u32, out[5..9], self.end_addr, .big);
        std.mem.writeInt(u32, out[9..13], self.erase_unit, .big);
        std.mem.writeInt(u32, out[13..17], self.write_unit, .big);
    }

    pub fn parseFrame(frame: framing.Frame) ParseError!AreaInfo {
        try expectDataCode(frame, .area_info);
        if (frame.payload.len < wire_len) return error.MalformedPayload;
        const start_addr = std.mem.readInt(u32, frame.payload[1..5], .big);
        const end_addr = std.mem.readInt(u32, frame.payload[5..9], .big);
        if (end_addr < start_addr) return error.InvalidRange;
        return .{
            .kind = @fromBackingInt(@intCast(frame.payload[0])),
            .start_addr = start_addr,
            .end_addr = end_addr,
            .erase_unit = std.mem.readInt(u32, frame.payload[9..13], .big),
            .write_unit = std.mem.readInt(u32, frame.payload[13..17], .big),
        };
    }

    pub fn sizeBytes(self: AreaInfo) u64 {
        return (@as(u64, self.end_addr) - @as(u64, self.start_addr)) + 1;
    }

    pub fn containsRange(self: AreaInfo, start_addr: u32, end_addr: u32) bool {
        return start_addr <= end_addr and start_addr >= self.start_addr and end_addr <= self.end_addr;
    }
};

/// Status (`0x38`) read-only response reporting DLM state, security flags, and last error.
pub const StatusResponse = struct {
    dlm_state: dlm.DlmState,
    security_flags: dlm.SecurityFlags,
    last_error: framing.StatusCode,
    authenticated: bool,

    pub const wire_len: usize = 4;

    pub fn encode(self: StatusResponse, out: *[wire_len]u8) void {
        out[0] = @backingInt(self.dlm_state);
        out[1] = self.security_flags.raw;
        out[2] = @backingInt(self.last_error);
        out[3] = if (self.authenticated) 1 else 0;
    }

    pub fn parseFrame(frame: framing.Frame) ParseError!StatusResponse {
        try expectDataCode(frame, .status);
        if (frame.payload.len < wire_len) return error.MalformedPayload;
        return .{
            .dlm_state = @fromBackingInt(@intCast(frame.payload[0])),
            .security_flags = dlm.SecurityFlags.fromByte(frame.payload[1]),
            .last_error = @fromBackingInt(@intCast(frame.payload[2])),
            .authenticated = frame.payload[3] != 0,
        };
    }
};

/// Read Configuration / IDAU Boundary (`0x3C`) response (`rfp-cli -rfo` parity).
pub const ConfigReadResponse = struct {
    pub const wire_len: usize = 2 + dlm.IdauBoundaries.wire_len;

    pub fn encode(report: dlm.InspectionReport, out: *[wire_len]u8) void {
        out[0] = @backingInt(report.dlm_state);
        out[1] = report.security_flags.raw;
        report.idau.encode(out[2..wire_len]);
    }

    pub fn parseFrame(frame: framing.Frame) ParseError!dlm.InspectionReport {
        try expectDataCode(frame, .read_config);
        if (frame.payload.len < wire_len) return error.MalformedPayload;
        const idau = dlm.IdauBoundaries.parse(frame.payload[2..wire_len]) catch {
            return error.MalformedPayload;
        };
        return .{
            .dlm_state = @fromBackingInt(@intCast(frame.payload[0])),
            .security_flags = dlm.SecurityFlags.fromByte(frame.payload[1]),
            .idau = idau,
        };
    }
};

/// ID Code Authentication (`0x30`) request payload.
pub const IdAuthRequest = struct {
    id_code: [16]u8 = default_id_code,

    pub fn payload(self: *const IdAuthRequest) []const u8 {
        return &self.id_code;
    }
};

/// Guarded DLM Transition (`0x21`) request payload.
pub const DlmTransitionRequest = struct {
    target_state: dlm.DlmState,
    key: ?[16]u8 = null,

    pub fn encode(self: DlmTransitionRequest, out: *[17]u8) []const u8 {
        out[0] = @backingInt(self.target_state);
        if (self.key) |k| {
            @memcpy(out[1..17], &k);
            return out[0..17];
        }
        return out[0..1];
    }
};

fn expectDataCode(frame: framing.Frame, expected: CommandCode) ParseError!void {
    if (frame.kind != .data) return error.UnexpectedPacketKind;
    if (frame.code != @backingInt(expected)) return error.UnexpectedResponseCode;
}

test "address range validates bounds and big-endian encoding" {
    const range = try AddressRange.fromStartAndLen(0x0200_0000, 0x100);
    try std.testing.expectEqual(@as(u32, 0x0200_00FF), range.end_addr);
    try std.testing.expectEqual(@as(u64, 256), range.byteLen());

    var wire: [AddressRange.wire_len]u8 = undefined;
    try range.encode(&wire);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0xFF },
        &wire,
    );
    try std.testing.expectEqual(range, try AddressRange.parse(&wire));

    try std.testing.expectError(error.InvalidRange, AddressRange.fromStartAndLen(0x0200_0000, 0));
    try std.testing.expectError(error.InvalidRange, AddressRange.fromStartAndLen(0xFFFF_FFFF, 2));
}

test "signature, area info, status, and config responses round-trip" {
    var frame_buf: [framing.max_frame_len]u8 = undefined;

    const sig = SignatureResponse{
        .sci_clock_hz = 120_000_000,
        .max_clock_hz = 1_000_000_000,
        .area_count = 2,
        .device_type = 0x04,
        .protocol_major = 3,
        .protocol_minor = 1,
    };
    var sig_bytes: [SignatureResponse.min_wire_len]u8 = undefined;
    sig.encode(&sig_bytes);
    const sig_wire = try framing.encode(.data, @backingInt(CommandCode.signature), &sig_bytes, &frame_buf);
    try std.testing.expectEqual(sig, try SignatureResponse.parseFrame(try framing.decode(sig_wire)));

    const area = AreaInfo{
        .kind = .code_memory,
        .start_addr = 0x0200_0000,
        .end_addr = 0x020F_FFFF,
        .erase_unit = 32,
        .write_unit = 32,
    };
    var area_bytes: [AreaInfo.wire_len]u8 = undefined;
    area.encode(&area_bytes);
    const area_wire = try framing.encode(.data, @backingInt(CommandCode.area_info), &area_bytes, &frame_buf);
    const parsed_area = try AreaInfo.parseFrame(try framing.decode(area_wire));
    try std.testing.expectEqual(area, parsed_area);
    try std.testing.expectEqual(@as(u64, 1024 * 1024), parsed_area.sizeBytes());
    try std.testing.expect(parsed_area.containsRange(0x0200_0000, 0x0200_0FFF));
    try std.testing.expect(!parsed_area.containsRange(0x020F_FF00, 0x0210_0000));

    const status = StatusResponse{
        .dlm_state = .ssd,
        .security_flags = dlm.SecurityFlags.fromByte(0x10),
        .last_error = .ok,
        .authenticated = true,
    };
    var status_bytes: [StatusResponse.wire_len]u8 = undefined;
    status.encode(&status_bytes);
    const status_wire = try framing.encode(.data, @backingInt(CommandCode.status), &status_bytes, &frame_buf);
    try std.testing.expectEqual(status, try StatusResponse.parseFrame(try framing.decode(status_wire)));

    const report = dlm.InspectionReport{
        .dlm_state = .ssd,
        .security_flags = dlm.SecurityFlags.fromByte(0x00),
        .idau = .{
            .code_secure_bytes = 0x0010_0000,
            .code_nsc_bytes = 0,
            .data_secure_bytes = 0,
            .sram_secure_bytes = 0x001A_0000,
            .sram_nsc_bytes = 0,
        },
    };
    var cfg_bytes: [ConfigReadResponse.wire_len]u8 = undefined;
    ConfigReadResponse.encode(report, &cfg_bytes);
    const cfg_wire = try framing.encode(.data, @backingInt(CommandCode.read_config), &cfg_bytes, &frame_buf);
    try std.testing.expectEqual(report, try ConfigReadResponse.parseFrame(try framing.decode(cfg_wire)));
}
