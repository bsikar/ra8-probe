//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Renesas RA Family Standard Boot Firmware packet framing encoder, decoder,
//! two's-complement checksum verifier, and status/error code table.

const std = @import("std");

/// Start of Host -> Target command packet (SOH / command SOD).
pub const soh: u8 = 0x01;

/// Start of Data / Response packet (SOD).
pub const sod: u8 = 0x81;

/// End of packet marker (ETX).
pub const etx: u8 = 0x03;

/// Maximum data payload bytes carried in a single boot firmware packet.
pub const max_payload_len: usize = 1024;

/// Fixed overhead per frame: start(1) + len(2) + code(1) + sum(1) + etx(1).
pub const frame_overhead: usize = 6;

/// Maximum wire frame size in bytes (1030 bytes for 1024-byte payload).
pub const max_frame_len: usize = frame_overhead + max_payload_len;

/// Error response bit OR'd onto the command opcode in MCU error packets.
pub const error_response_mask: u8 = 0x80;

pub const PacketKind = enum(u8) {
    command = soh,
    data = sod,

    pub fn fromByte(byte: u8) ?PacketKind {
        return switch (byte) {
            soh => .command,
            sod => .data,
            else => null,
        };
    }
};

/// Renesas RA Standard Boot Firmware status and error codes (`0x00`, `0xC0..0xFF`).
pub const StatusCode = enum(u8) {
    ok = 0x00,
    unsupported_command = 0xC0,
    packet_error = 0xC1,
    checksum_error = 0xC2,
    flow_error = 0xC3,
    address_error = 0xD0,
    baud_rate_error = 0xD4,
    protection_error = 0xDA,
    id_mismatch = 0xDB,
    serial_prog_disabled = 0xDC,
    erase_error = 0xE1,
    write_error = 0xE2,
    sequencer_error = 0xE7,
    invalid_dlm_state = 0xEA,
    auth_error = 0xEB,
    _,

    pub fn isOk(self: StatusCode) bool {
        return self == .ok;
    }

    pub fn isRetryable(self: StatusCode) bool {
        return self == .checksum_error or self == .packet_error;
    }

    pub fn describe(self: StatusCode) []const u8 {
        return switch (self) {
            .ok => "ok",
            .unsupported_command => "unsupported command",
            .packet_error => "packet format error",
            .checksum_error => "checksum mismatch",
            .flow_error => "command flow error",
            .address_error => "address out of range",
            .baud_rate_error => "unsupported baud rate",
            .protection_error => "memory protection error",
            .id_mismatch => "id code authentication mismatch",
            .serial_prog_disabled => "serial programming disabled",
            .erase_error => "erase failure",
            .write_error => "write failure",
            .sequencer_error => "flash/mram sequencer error",
            .invalid_dlm_state => "operation disallowed in current dlm state",
            .auth_error => "authentication error",
            _ => "unknown boot firmware error",
        };
    }
};

pub const EncodeError = error{
    PayloadTooLarge,
    BufferTooSmall,
};

pub const DecodeError = error{
    Truncated,
    InvalidStartByte,
    InvalidLength,
    InvalidEtx,
    ChecksumMismatch,
};

pub const ResponseError = error{
    UnexpectedPacketKind,
    UnexpectedResponseCode,
    MalformedStatusPayload,
};

pub const Frame = struct {
    kind: PacketKind,
    code: u8,
    payload: []const u8,
};

/// Compute Renesas Standard Boot Firmware two's-complement checksum:
/// `(0 - sum(LNH, LNL, code, payload...)) & 0xFF`.
pub fn computeChecksum(lnh: u8, lnl: u8, code: u8, payload: []const u8) u8 {
    var acc: u8 = lnh +% lnl +% code;
    for (payload) |byte| {
        acc +%= byte;
    }
    return 0 -% acc;
}

/// Verify that `LNH + LNL + code + sum(payload) + sum == 0 (mod 256)`.
pub fn verifyChecksum(lnh: u8, lnl: u8, code: u8, payload: []const u8, sum: u8) bool {
    return computeChecksum(lnh, lnl, code, payload) == sum;
}

/// Encode a command (`0x01`) or data (`0x81`) packet into `out`.
pub fn encode(kind: PacketKind, code: u8, payload: []const u8, out: []u8) EncodeError![]u8 {
    if (payload.len > max_payload_len) return error.PayloadTooLarge;
    const total_len = frame_overhead + payload.len;
    if (out.len < total_len) return error.BufferTooSmall;

    const ln: u16 = @intCast(1 + payload.len);
    const lnh: u8 = @intCast(ln >> 8);
    const lnl: u8 = @intCast(ln & 0xFF);

    out[0] = @backingInt(kind);
    out[1] = lnh;
    out[2] = lnl;
    out[3] = code;
    if (payload.len > 0) {
        @memcpy(out[4 .. 4 + payload.len], payload);
    }
    out[4 + payload.len] = computeChecksum(lnh, lnl, code, payload);
    out[5 + payload.len] = etx;
    return out[0..total_len];
}

/// Decode a complete wire frame in `raw`, verifying start marker, length,
/// ETX marker, and two's-complement checksum.
pub fn decode(raw: []const u8) DecodeError!Frame {
    if (raw.len < frame_overhead) return error.Truncated;
    const kind = PacketKind.fromByte(raw[0]) orelse return error.InvalidStartByte;

    const lnh = raw[1];
    const lnl = raw[2];
    const ln: usize = (@as(usize, lnh) << 8) | @as(usize, lnl);
    if (ln == 0 or ln > 1 + max_payload_len) return error.InvalidLength;

    const expected_total = 5 + ln;
    if (raw.len != expected_total) return error.InvalidLength;
    if (raw[expected_total - 1] != etx) return error.InvalidEtx;

    const code = raw[3];
    const payload = raw[4 .. 4 + (ln - 1)];
    const sum = raw[expected_total - 2];
    if (!verifyChecksum(lnh, lnl, code, payload, sum)) return error.ChecksumMismatch;

    return .{
        .kind = kind,
        .code = code,
        .payload = payload,
    };
}

/// Parse a 1-byte status ACK or error packet for `expected_cmd`.
/// Normal ACK uses `RES == expected_cmd` with payload `[0x00]`;
/// error packets use `RES == (expected_cmd | 0x80)` with payload `[err_code]`.
pub fn decodeStatusResponse(frame: Frame, expected_cmd: u8) ResponseError!StatusCode {
    if (frame.kind != .data) return error.UnexpectedPacketKind;
    if (frame.payload.len != 1) return error.MalformedStatusPayload;

    const status: StatusCode = @fromBackingInt(@intCast(frame.payload[0]));
    if (frame.code == expected_cmd) {
        return status;
    }
    if (frame.code == (expected_cmd | error_response_mask)) {
        if (status == .ok) return error.MalformedStatusPayload;
        return status;
    }
    return error.UnexpectedResponseCode;
}

/// Map a non-OK status byte into a typed error.
pub fn statusToError(status: StatusCode) error{
    UnsupportedCommand,
    PacketError,
    ChecksumError,
    FlowError,
    AddressError,
    BaudRateError,
    ProtectionError,
    IdMismatch,
    SerialProgDisabled,
    EraseError,
    WriteError,
    SequencerError,
    InvalidDlmState,
    AuthError,
    BootError,
}!void {
    return switch (status) {
        .ok => {},
        .unsupported_command => error.UnsupportedCommand,
        .packet_error => error.PacketError,
        .checksum_error => error.ChecksumError,
        .flow_error => error.FlowError,
        .address_error => error.AddressError,
        .baud_rate_error => error.BaudRateError,
        .protection_error => error.ProtectionError,
        .id_mismatch => error.IdMismatch,
        .serial_prog_disabled => error.SerialProgDisabled,
        .erase_error => error.EraseError,
        .write_error => error.WriteError,
        .sequencer_error => error.SequencerError,
        .invalid_dlm_state => error.InvalidDlmState,
        .auth_error => error.AuthError,
        _ => error.BootError,
    };
}

test "checksum satisfies zero-sum invariant for command and data packets" {
    const sum = computeChecksum(0x00, 0x01, 0x3A, &.{});
    try std.testing.expectEqual(@as(u8, 0xC5), sum);
    try std.testing.expectEqual(@as(u8, 0x00), @as(u8, 0x00) +% 0x01 +% 0x3A +% sum);
    try std.testing.expect(verifyChecksum(0x00, 0x01, 0x3A, &.{}, sum));

    const payload = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x1F };
    const psum = computeChecksum(0x00, 0x09, 0x13, &payload);
    var total: u8 = 0x00 +% 0x09 +% 0x13 +% psum;
    for (payload) |b| total +%= b;
    try std.testing.expectEqual(@as(u8, 0x00), total);
}

test "encode and decode command and data frames round-trip" {
    var buf: [max_frame_len]u8 = undefined;
    const cmd_wire = try encode(.command, 0x3A, &.{}, &buf);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x00, 0x01, 0x3A, 0xC5, 0x03 }, cmd_wire);

    const decoded_cmd = try decode(cmd_wire);
    try std.testing.expectEqual(PacketKind.command, decoded_cmd.kind);
    try std.testing.expectEqual(@as(u8, 0x3A), decoded_cmd.code);
    try std.testing.expectEqual(@as(usize, 0), decoded_cmd.payload.len);

    const data_payload = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    const data_wire = try encode(.data, 0x13, &data_payload, &buf);
    const decoded_data = try decode(data_wire);
    try std.testing.expectEqual(PacketKind.data, decoded_data.kind);
    try std.testing.expectEqual(@as(u8, 0x13), decoded_data.code);
    try std.testing.expectEqualSlices(u8, &data_payload, decoded_data.payload);
}

test "decode rejects invalid start byte, length, etx, and checksum" {
    var buf: [32]u8 = undefined;
    const valid = try encode(.command, 0x00, &.{}, &buf);

    try std.testing.expectError(error.Truncated, decode(valid[0..5]));

    var bad_start: [6]u8 = valid[0..6].*;
    bad_start[0] = 0x02;
    try std.testing.expectError(error.InvalidStartByte, decode(&bad_start));

    var bad_etx: [6]u8 = valid[0..6].*;
    bad_etx[5] = 0x04;
    try std.testing.expectError(error.InvalidEtx, decode(&bad_etx));

    var bad_sum: [6]u8 = valid[0..6].*;
    bad_sum[4] ^= 0x01;
    try std.testing.expectError(error.ChecksumMismatch, decode(&bad_sum));

    var zero_len: [6]u8 = valid[0..6].*;
    zero_len[2] = 0x00;
    try std.testing.expectError(error.InvalidLength, decode(&zero_len));
}

test "decodeStatusResponse handles normal ack and 0x80-masked error codes" {
    var buf: [32]u8 = undefined;
    const ok_wire = try encode(.data, 0x12, &.{0x00}, &buf);
    const ok_frame = try decode(ok_wire);
    try std.testing.expectEqual(StatusCode.ok, try decodeStatusResponse(ok_frame, 0x12));

    const err_wire = try encode(.data, 0x92, &.{0xE1}, &buf);
    const err_frame = try decode(err_wire);
    const err_status = try decodeStatusResponse(err_frame, 0x12);
    try std.testing.expectEqual(StatusCode.erase_error, err_status);
    try std.testing.expectError(error.EraseError, statusToError(err_status));
    try std.testing.expectEqualStrings("erase failure", err_status.describe());

    const cksum_wire = try encode(.data, 0x93, &.{0xC2}, &buf);
    const cksum_status = try decodeStatusResponse(try decode(cksum_wire), 0x13);
    try std.testing.expect(cksum_status.isRetryable());
    try std.testing.expectError(error.ChecksumError, statusToError(cksum_status));
}
