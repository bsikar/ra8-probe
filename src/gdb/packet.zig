//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! GDB Remote Serial Protocol (RSP) wire framing: `$payload#cc`, checksum
//! verification, `+`/`-` ACK control, `0x03` Ctrl-C interrupt detection,
//! binary escaping (`}` XOR `0x20`), hex codecs, and RLE compression.

const std = @import("std");

pub const max_packet_size: usize = 4096;
pub const ctrl_c: u8 = 0x03;
pub const ack_byte: u8 = '+';
pub const nack_byte: u8 = '-';
pub const escape_byte: u8 = '}';
pub const escape_xor: u8 = 0x20;

pub const PacketError = error{
    BufferTooSmall,
    InvalidHex,
    OddHexLength,
    TruncatedEscape,
    InvalidRle,
    Overflow,
};

/// Compute the 8-bit modulo-256 RSP checksum over `payload`.
pub fn checksum(payload: []const u8) u8 {
    var sum: u8 = 0;
    for (payload) |b| sum +%= b;
    return sum;
}

pub fn hexDigit(nibble: u4) u8 {
    const table = "0123456789abcdef";
    return table[nibble];
}

pub fn parseHexNibble(ch: u8) ?u4 {
    return switch (ch) {
        '0'...'9' => @intCast(ch - '0'),
        'a'...'f' => @intCast(ch - 'a' + 10),
        'A'...'F' => @intCast(ch - 'A' + 10),
        else => null,
    };
}

/// Frame `payload` as `$<payload>#<cc>` into `out`.
pub fn formatPacket(payload: []const u8, out: []u8) PacketError![]u8 {
    if (out.len < payload.len + 4) return error.BufferTooSmall;
    const sum = checksum(payload);
    out[0] = '$';
    @memcpy(out[1 .. 1 + payload.len], payload);
    out[1 + payload.len] = '#';
    out[2 + payload.len] = hexDigit(@intCast(sum >> 4));
    out[3 + payload.len] = hexDigit(@intCast(sum & 0x0F));
    return out[0 .. payload.len + 4];
}

/// Escape `$`, `#`, `}`, and `*` bytes using RSP `}` + `(b ^ 0x20)` encoding.
pub fn encodeBinary(data: []const u8, out: []u8) PacketError![]u8 {
    var pos: usize = 0;
    for (data) |b| {
        if (b == '$' or b == '#' or b == escape_byte or b == '*') {
            if (pos + 2 > out.len) return error.BufferTooSmall;
            out[pos] = escape_byte;
            out[pos + 1] = b ^ escape_xor;
            pos += 2;
        } else {
            if (pos + 1 > out.len) return error.BufferTooSmall;
            out[pos] = b;
            pos += 1;
        }
    }
    return out[0..pos];
}

/// Unescape RSP binary payload (`}` followed by `b ^ 0x20`).
pub fn decodeBinary(escaped: []const u8, out: []u8) PacketError![]u8 {
    var i: usize = 0;
    var pos: usize = 0;
    while (i < escaped.len) {
        if (pos >= out.len) return error.BufferTooSmall;
        if (escaped[i] == escape_byte) {
            if (i + 1 >= escaped.len) return error.TruncatedEscape;
            out[pos] = escaped[i + 1] ^ escape_xor;
            i += 2;
        } else {
            out[pos] = escaped[i];
            i += 1;
        }
        pos += 1;
    }
    return out[0..pos];
}

/// Lowercase hex-encode `bytes` into `out`.
pub fn encodeHex(bytes: []const u8, out: []u8) PacketError![]u8 {
    if (out.len < bytes.len * 2) return error.BufferTooSmall;
    for (bytes, 0..) |b, idx| {
        out[idx * 2] = hexDigit(@intCast(b >> 4));
        out[idx * 2 + 1] = hexDigit(@intCast(b & 0x0F));
    }
    return out[0 .. bytes.len * 2];
}

/// Decode ASCII hex pairs into raw bytes in `out`.
pub fn decodeHex(hex: []const u8, out: []u8) PacketError![]u8 {
    if ((hex.len & 1) != 0) return error.OddHexLength;
    const byte_len = hex.len / 2;
    if (out.len < byte_len) return error.BufferTooSmall;
    for (0..byte_len) |idx| {
        const hi = parseHexNibble(hex[idx * 2]) orelse return error.InvalidHex;
        const lo = parseHexNibble(hex[idx * 2 + 1]) orelse return error.InvalidHex;
        out[idx] = (@as(u8, hi) << 4) | lo;
    }
    return out[0..byte_len];
}

/// Encode a 32-bit target register in little-endian hex (8 ASCII chars).
pub fn encodeU32LeHex(val: u32) [8]u8 {
    var raw: [4]u8 = undefined;
    std.mem.writeInt(u32, &raw, val, .little);
    var out: [8]u8 = undefined;
    _ = encodeHex(&raw, &out) catch unreachable;
    return out;
}

/// Decode an 8-char little-endian hex register into `u32`.
pub fn decodeU32LeHex(hex: []const u8) PacketError!u32 {
    if (hex.len != 8) return error.InvalidHex;
    var raw: [4]u8 = undefined;
    _ = try decodeHex(hex, &raw);
    return std.mem.readInt(u32, &raw, .little);
}

/// Encode a 64-bit VFP register in little-endian hex (16 ASCII chars).
pub fn encodeU64LeHex(val: u64) [16]u8 {
    var raw: [8]u8 = undefined;
    std.mem.writeInt(u64, &raw, val, .little);
    var out: [16]u8 = undefined;
    _ = encodeHex(&raw, &out) catch unreachable;
    return out;
}

/// Decode a 16-char little-endian hex register into `u64`.
pub fn decodeU64LeHex(hex: []const u8) PacketError!u64 {
    if (hex.len != 16) return error.InvalidHex;
    var raw: [8]u8 = undefined;
    _ = try decodeHex(hex, &raw);
    return std.mem.readInt(u64, &raw, .little);
}

/// Parse a variable-length big-endian hexadecimal `u32`.
pub fn parseHexU32(text: []const u8) PacketError!u32 {
    if (text.len == 0 or text.len > 8) return error.InvalidHex;
    var acc: u32 = 0;
    for (text) |ch| {
        const nib = parseHexNibble(ch) orelse return error.InvalidHex;
        acc = (acc << 4) | nib;
    }
    return acc;
}

/// Parse a variable-length big-endian hexadecimal `usize`.
pub fn parseHexUsize(text: []const u8) PacketError!usize {
    if (text.len == 0 or text.len > @sizeOf(usize) * 2) return error.InvalidHex;
    var acc: usize = 0;
    for (text) |ch| {
        const nib = parseHexNibble(ch) orelse return error.InvalidHex;
        acc = (acc << 4) | nib;
    }
    return acc;
}

/// Compress repeated characters using GDB RSP RLE (`c*<count+29>`), avoiding
/// forbidden repeat counts `#` (6) and `$` (7).
pub fn encodeRle(input: []const u8, out: []u8) PacketError![]u8 {
    var i: usize = 0;
    var pos: usize = 0;
    while (i < input.len) {
        const ch = input[i];
        var run: usize = 1;
        while (i + run < input.len and input[i + run] == ch and run < 98) : (run += 1) {}
        if (run >= 4) {
            var repeat = run - 1;
            if (repeat == 6 or repeat == 7) repeat = 5;
            if (pos + 3 > out.len) return error.BufferTooSmall;
            out[pos] = ch;
            out[pos + 1] = '*';
            out[pos + 2] = @intCast(repeat + 29);
            pos += 3;
            i += repeat + 1;
        } else {
            if (pos + 1 > out.len) return error.BufferTooSmall;
            out[pos] = ch;
            pos += 1;
            i += 1;
        }
    }
    return out[0..pos];
}

/// Expand GDB RSP run-length encoded sequences (`c*<count+29>`).
pub fn decodeRle(input: []const u8, out: []u8) PacketError![]u8 {
    var i: usize = 0;
    var pos: usize = 0;
    while (i < input.len) {
        if (input[i] == '*') {
            if (pos == 0 or i + 1 >= input.len) return error.InvalidRle;
            const code = input[i + 1];
            if (code < 32 or code > 126 or code == '#' or code == '$') return error.InvalidRle;
            const repeat: usize = code - 29;
            if (pos + repeat > out.len) return error.BufferTooSmall;
            const prev = out[pos - 1];
            @memset(out[pos .. pos + repeat], prev);
            pos += repeat;
            i += 2;
        } else {
            if (pos >= out.len) return error.BufferTooSmall;
            out[pos] = input[i];
            pos += 1;
            i += 1;
        }
    }
    return out[0..pos];
}

/// Event yielded by feeding one byte into `FrameDecoder`.
pub const DecodeEvent = union(enum) {
    none,
    ack,
    nack,
    interrupt,
    packet: []const u8,
    bad_checksum,
    overflow,
};

/// Incremental byte-by-byte GDB RSP wire frame decoder.
pub const FrameDecoder = struct {
    state: State = .idle,
    buf: [max_packet_size]u8 = undefined,
    len: usize = 0,
    running_sum: u8 = 0,
    csum_hi: u4 = 0,

    const State = enum { idle, payload, csum1, csum2 };

    pub fn reset(self: *FrameDecoder) void {
        self.state = .idle;
        self.len = 0;
        self.running_sum = 0;
    }

    pub fn feed(self: *FrameDecoder, byte: u8) DecodeEvent {
        switch (self.state) {
            .idle => return self.feedIdle(byte),
            .payload => return self.feedPayload(byte),
            .csum1 => {
                self.csum_hi = parseHexNibble(byte) orelse {
                    self.reset();
                    return .bad_checksum;
                };
                self.state = .csum2;
                return .none;
            },
            .csum2 => {
                const lo = parseHexNibble(byte) orelse {
                    self.reset();
                    return .bad_checksum;
                };
                const expected = (@as(u8, self.csum_hi) << 4) | lo;
                const pkt_len = self.len;
                const actual = self.running_sum;
                self.reset();
                if (expected != actual) return .bad_checksum;
                return .{ .packet = self.buf[0..pkt_len] };
            },
        }
    }

    fn feedIdle(self: *FrameDecoder, byte: u8) DecodeEvent {
        return switch (byte) {
            '$' => {
                self.state = .payload;
                self.len = 0;
                self.running_sum = 0;
                return .none;
            },
            ack_byte => .ack,
            nack_byte => .nack,
            ctrl_c => .interrupt,
            else => .none,
        };
    }

    fn feedPayload(self: *FrameDecoder, byte: u8) DecodeEvent {
        if (byte == '#') {
            self.state = .csum1;
            return .none;
        }
        if (byte == '$') {
            self.len = 0;
            self.running_sum = 0;
            return .none;
        }
        if (self.len >= self.buf.len) {
            self.reset();
            return .overflow;
        }
        self.buf[self.len] = byte;
        self.len += 1;
        self.running_sum +%= byte;
        return .none;
    }
};

test "formatPacket and FrameDecoder round-trip valid packets, bad checksums, ACK, and Ctrl-C" {
    var wire: [64]u8 = undefined;
    const framed = try formatPacket("qSupported", &wire);
    try std.testing.expectEqualStrings("$qSupported#37", framed);

    var dec = FrameDecoder{};
    try std.testing.expectEqual(DecodeEvent.ack, dec.feed('+'));
    try std.testing.expectEqual(DecodeEvent.nack, dec.feed('-'));
    try std.testing.expectEqual(DecodeEvent.interrupt, dec.feed(ctrl_c));

    var got: ?[]const u8 = null;
    for (framed) |b| {
        switch (dec.feed(b)) {
            .packet => |p| got = p,
            .none => {},
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqualStrings("qSupported", got.?);

    var saw_bad = false;
    for ("$OK#00") |b| {
        if (dec.feed(b) == .bad_checksum) saw_bad = true;
    }
    try std.testing.expect(saw_bad);
}

test "binary escaping, hex codecs, and LE register helpers round-trip accurately" {
    const raw = [_]u8{ 0x00, '$', '#', '}', '*', 0x55, 0xFF };
    var esc_buf: [32]u8 = undefined;
    var unesc_buf: [32]u8 = undefined;
    const escaped = try encodeBinary(&raw, &esc_buf);
    try std.testing.expect(std.mem.indexOfScalar(u8, escaped, '$') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, escaped, '#') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, escaped, '*') == null);
    const decoded = try decodeBinary(escaped, &unesc_buf);
    try std.testing.expectEqualSlices(u8, &raw, decoded);

    try std.testing.expectError(error.TruncatedEscape, decodeBinary("abc}", &unesc_buf));

    var hex_buf: [32]u8 = undefined;
    const hex = try encodeHex(&.{ 0xDE, 0xAD, 0xBE, 0xEF }, &hex_buf);
    try std.testing.expectEqualStrings("deadbeef", hex);
    const back = try decodeHex("DEADBEEF", &unesc_buf);
    try std.testing.expectEqualSlices(u8, &.{ 0xDE, 0xAD, 0xBE, 0xEF }, back);
    try std.testing.expectError(error.OddHexLength, decodeHex("abc", &unesc_buf));

    const le32 = encodeU32LeHex(0x0200_1234);
    try std.testing.expectEqualStrings("34120002", &le32);
    try std.testing.expectEqual(@as(u32, 0x0200_1234), try decodeU32LeHex(&le32));

    const le64 = encodeU64LeHex(0x0123_4567_89AB_CDEF);
    try std.testing.expectEqual(@as(u64, 0x0123_4567_89AB_CDEF), try decodeU64LeHex(&le64));
    try std.testing.expectEqual(@as(u32, 0x0200_0000), try parseHexU32("2000000"));
}

test "RLE encode and decode skip '#' and '$' repeat counts cleanly" {
    var enc: [128]u8 = undefined;
    var dec: [128]u8 = undefined;

    // 7 zeros -> repeat=6 would collide with '#'(35); encoder clamps to 5 + trailing '0'.
    const seven = "0000000";
    const rle7 = try encodeRle(seven, &enc);
    try std.testing.expect(std.mem.indexOfScalar(u8, rle7, '#') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, rle7, '$') == null);
    try std.testing.expectEqualStrings(seven, try decodeRle(rle7, &dec));

    // 8 zeros -> repeat=7 would collide with '$'(36).
    const eight = "00000000";
    const rle8 = try encodeRle(eight, &enc);
    try std.testing.expect(std.mem.indexOfScalar(u8, rle8, '$') == null);
    try std.testing.expectEqualStrings(eight, try decodeRle(rle8, &dec));

    // 20 zeros -> compact RLE sequence.
    const twenty = "00000000000000000000";
    const rle20 = try encodeRle(twenty, &enc);
    try std.testing.expect(rle20.len < twenty.len);
    try std.testing.expectEqualStrings(twenty, try decodeRle(rle20, &dec));
    try std.testing.expectError(error.InvalidRle, decodeRle("*!", &dec));
}
