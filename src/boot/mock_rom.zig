//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Deterministic mock Renesas RA ROM bootloader responder for RA8D2 MRAM,
//! RA8E1 Flash, and RA4T1 Flash unit tests.

const std = @import("std");
const framing = @import("framing.zig");
const dlm = @import("dlm.zig");
const commands = @import("commands.zig");
const session = @import("session.zig");

pub const TargetProfile = enum {
    ra8d2_mram,
    ra8e1_flash,
    ra4t1_flash,

    pub fn signature(self: TargetProfile) commands.SignatureResponse {
        return switch (self) {
            .ra8d2_mram => .{ .sci_clock_hz = 120_000_000, .max_clock_hz = 1_000_000_000, .area_count = 2, .device_type = 0x04, .protocol_major = 3, .protocol_minor = 1 },
            .ra8e1_flash => .{ .sci_clock_hz = 120_000_000, .max_clock_hz = 360_000_000, .area_count = 2, .device_type = 0x03, .protocol_major = 3, .protocol_minor = 0 },
            .ra4t1_flash => .{ .sci_clock_hz = 50_000_000, .max_clock_hz = 100_000_000, .area_count = 2, .device_type = 0x03, .protocol_major = 2, .protocol_minor = 1 },
        };
    }

    pub fn area(self: TargetProfile, index: u8) ?commands.AreaInfo {
        return switch (self) {
            .ra8d2_mram => switch (index) {
                0 => .{ .kind = .code_memory, .start_addr = 0x0200_0000, .end_addr = 0x020F_FFFF, .erase_unit = 32, .write_unit = 32 },
                1 => .{ .kind = .config_area, .start_addr = 0x0300_A000, .end_addr = 0x0300_B0FF, .erase_unit = 256, .write_unit = 16 },
                else => null,
            },
            .ra8e1_flash => switch (index) {
                0 => .{ .kind = .code_memory, .start_addr = 0x0200_0000, .end_addr = 0x020F_FFFF, .erase_unit = 8192, .write_unit = 128 },
                1 => .{ .kind = .data_flash, .start_addr = 0x2700_0000, .end_addr = 0x2700_2FFF, .erase_unit = 64, .write_unit = 4 },
                else => null,
            },
            .ra4t1_flash => switch (index) {
                0 => .{ .kind = .code_memory, .start_addr = 0x0000_0000, .end_addr = 0x0003_FFFF, .erase_unit = 8192, .write_unit = 128 },
                1 => .{ .kind = .data_flash, .start_addr = 0x0800_0000, .end_addr = 0x0800_0FFF, .erase_unit = 64, .write_unit = 4 },
                else => null,
            },
        };
    }

    pub fn defaultIdau(self: TargetProfile) dlm.IdauBoundaries {
        return switch (self) {
            .ra8d2_mram => .{ .code_secure_bytes = 0x0010_0000, .code_nsc_bytes = 0, .data_secure_bytes = 0, .sram_secure_bytes = 0x001A_0000, .sram_nsc_bytes = 0 },
            .ra8e1_flash => .{ .code_secure_bytes = 0x0010_0000, .code_nsc_bytes = 0, .data_secure_bytes = 0x0000_3000, .sram_secure_bytes = 0x0008_0000, .sram_nsc_bytes = 0 },
            .ra4t1_flash => .{ .code_secure_bytes = 0x0004_0000, .code_nsc_bytes = 0, .data_secure_bytes = 0x0000_1000, .sram_secure_bytes = 0x0000_A000, .sram_nsc_bytes = 0 },
        };
    }
};

/// In-memory mock boot-ROM implementing `session.ByteStream`.
pub const MockRom = struct {
    pub const mem_window_size: usize = 4096;

    profile: TargetProfile,
    link_mode: session.LinkMode,
    dlm_state: dlm.DlmState = .ssd,
    security_flags: u8 = 0,
    last_error: framing.StatusCode = .ok,
    expected_id: [16]u8 = commands.default_id_code,
    require_auth: bool = false,
    authenticated: bool = false,
    current_baud: u32 = 9600,
    inject_checksum_errors: u8 = 0,
    wire_tx_count: usize = 0,

    handshake_step: u8 = 0,
    pending_write_start: u32 = 0,
    pending_write_remaining: usize = 0,
    pending_write_cursor: usize = 0,

    mem: [mem_window_size]u8 = @splat(0xFF),
    rx_queue: [8192]u8 = undefined,
    rx_head: usize = 0,
    rx_tail: usize = 0,
    rx_len: usize = 0,

    pub fn init(profile: TargetProfile, link_mode: session.LinkMode) MockRom {
        return .{
            .profile = profile,
            .link_mode = link_mode,
            .handshake_step = if (link_mode == .usb_cdc) 1 else 0,
        };
    }

    pub fn stream(self: *MockRom) session.ByteStream {
        return .{
            .ctx = self,
            .vtable = &.{
                .readExact = readExactImpl,
                .writeAll = writeAllImpl,
                .setBaud = setBaudImpl,
                .flush = flushImpl,
            },
        };
    }

    fn readExactImpl(ctx: *anyopaque, buf: []u8) session.TransportError!void {
        const self: *MockRom = @ptrCast(@alignCast(ctx));
        if (self.rx_len < buf.len) return error.Timeout;
        for (buf) |*out| {
            out.* = self.rx_queue[self.rx_head];
            self.rx_head = (self.rx_head + 1) % self.rx_queue.len;
            self.rx_len -= 1;
        }
    }

    fn writeAllImpl(ctx: *anyopaque, data: []const u8) session.TransportError!void {
        const self: *MockRom = @ptrCast(@alignCast(ctx));
        self.wire_tx_count += data.len;
        if (self.handshake_step < 2) {
            self.handleHandshake(data);
        } else {
            self.handlePacket(data);
        }
    }

    fn setBaudImpl(ctx: *anyopaque, baud_rate: u32) session.TransportError!void {
        const self: *MockRom = @ptrCast(@alignCast(ctx));
        if (baud_rate == 0) return error.UnsupportedBaudRate;
        self.current_baud = baud_rate;
    }

    fn flushImpl(_: *anyopaque) session.TransportError!void {}

    fn enqueue(self: *MockRom, bytes: []const u8) void {
        for (bytes) |b| {
            if (self.rx_len == self.rx_queue.len) break;
            self.rx_queue[self.rx_tail] = b;
            self.rx_tail = (self.rx_tail + 1) % self.rx_queue.len;
            self.rx_len += 1;
        }
    }

    fn enqueueFrame(self: *MockRom, code: u8, payload: []const u8) void {
        var buf: [framing.max_frame_len]u8 = undefined;
        const wire = framing.encode(.data, code, payload, &buf) catch return;
        self.enqueue(wire);
    }

    fn enqueueStatus(self: *MockRom, cmd: u8, status: framing.StatusCode) void {
        self.last_error = status;
        const resp_code: u8 = if (status.isOk()) cmd else (cmd | framing.error_response_mask);
        self.enqueueFrame(resp_code, &.{@backingInt(status)});
    }

    fn handleHandshake(self: *MockRom, data: []const u8) void {
        if (data.len != 1) return;
        if (self.handshake_step == 0 and data[0] == commands.sci_sync_byte) {
            self.handshake_step = 1;
            self.enqueue(&.{commands.sci_sync_byte});
        } else if (self.handshake_step == 1 and data[0] == commands.generic_boot_request) {
            self.handshake_step = 2;
            self.enqueue(&.{commands.generic_boot_ack});
        }
    }

    fn handlePacket(self: *MockRom, raw: []const u8) void {
        const frame = framing.decode(raw) catch |err| {
            const cmd: u8 = if (raw.len >= 4) raw[3] else 0x00;
            self.enqueueStatus(cmd, if (err == error.ChecksumMismatch) .checksum_error else .packet_error);
            return;
        };
        if (self.inject_checksum_errors > 0) {
            self.inject_checksum_errors -= 1;
            self.enqueueStatus(frame.code, .checksum_error);
            return;
        }
        if (frame.kind == .data and frame.code == @backingInt(commands.CommandCode.write)) {
            self.handleWriteChunk(frame.payload);
            return;
        }
        if (frame.kind != .command) {
            self.enqueueStatus(frame.code, .packet_error);
            return;
        }
        self.dispatchCommand(frame);
    }

    fn dispatchCommand(self: *MockRom, frame: framing.Frame) void {
        const cmd = commands.CommandCode.fromByte(frame.code) orelse {
            self.enqueueStatus(frame.code, .unsupported_command);
            return;
        };
        switch (cmd) {
            .inquiry => self.enqueueStatus(frame.code, .ok),
            .baud_rate_set => self.handleBaudRate(frame.payload),
            .id_auth => self.handleAuth(frame.payload),
            .signature => {
                var out: [commands.SignatureResponse.min_wire_len]u8 = undefined;
                self.profile.signature().encode(&out);
                self.enqueueFrame(frame.code, &out);
            },
            .area_info => self.handleAreaInfo(frame.payload),
            .status => {
                var out: [commands.StatusResponse.wire_len]u8 = undefined;
                (commands.StatusResponse{
                    .dlm_state = self.dlm_state,
                    .security_flags = dlm.SecurityFlags.fromByte(self.security_flags),
                    .last_error = self.last_error,
                    .authenticated = self.authenticated,
                }).encode(&out);
                self.enqueueFrame(frame.code, &out);
            },
            .read_config => {
                var out: [commands.ConfigReadResponse.wire_len]u8 = undefined;
                commands.ConfigReadResponse.encode(.{
                    .dlm_state = self.dlm_state,
                    .security_flags = dlm.SecurityFlags.fromByte(self.security_flags),
                    .idau = self.profile.defaultIdau(),
                }, &out);
                self.enqueueFrame(frame.code, &out);
            },
            .erase => self.handleErase(frame.payload),
            .write => self.handleWriteBegin(frame.payload),
            .read => self.handleRead(frame.payload),
            .initialize => {
                @memset(&self.mem, 0xFF);
                self.dlm_state = if (self.profile == .ra8d2_mram) .oem_pl2 else .ssd;
                self.enqueueStatus(frame.code, .ok);
            },
            .dlm_transition => {
                if (frame.payload.len == 0) {
                    self.enqueueStatus(frame.code, .packet_error);
                } else {
                    self.dlm_state = @fromBackingInt(@intCast(frame.payload[0]));
                    self.enqueueStatus(frame.code, .ok);
                }
            },
        }
    }

    fn handleBaudRate(self: *MockRom, payload: []const u8) void {
        const code = @backingInt(commands.CommandCode.baud_rate_set);
        const req = commands.BaudRateRequest.parse(payload) catch {
            self.enqueueStatus(code, .packet_error);
            return;
        };
        if (req.baud_rate < 9600 or req.baud_rate > 2_000_000) {
            self.enqueueStatus(code, .baud_rate_error);
            return;
        }
        self.enqueueStatus(code, .ok);
    }

    fn handleAuth(self: *MockRom, payload: []const u8) void {
        const code = @backingInt(commands.CommandCode.id_auth);
        if (payload.len != 16) {
            self.enqueueStatus(code, .packet_error);
            return;
        }
        if (!std.mem.eql(u8, payload, &self.expected_id)) {
            self.enqueueStatus(code, .id_mismatch);
            return;
        }
        self.authenticated = true;
        self.enqueueStatus(code, .ok);
    }

    fn handleAreaInfo(self: *MockRom, payload: []const u8) void {
        const code = @backingInt(commands.CommandCode.area_info);
        if (payload.len != 1) {
            self.enqueueStatus(code, .packet_error);
            return;
        }
        const info = self.profile.area(payload[0]) orelse {
            self.enqueueStatus(code, .address_error);
            return;
        };
        var out: [commands.AreaInfo.wire_len]u8 = undefined;
        info.encode(&out);
        self.enqueueFrame(code, &out);
    }

    fn mapOffset(self: *const MockRom, start: u32, len: usize) ?usize {
        const area0 = self.profile.area(0) orelse return null;
        if (start < area0.start_addr) return null;
        const rel: usize = @intCast(start - area0.start_addr);
        if (rel + len > self.mem.len) return null;
        return rel;
    }

    fn handleErase(self: *MockRom, payload: []const u8) void {
        const code = @backingInt(commands.CommandCode.erase);
        if (self.require_auth and !self.authenticated) return self.enqueueStatus(code, .flow_error);
        const range = commands.AddressRange.parse(payload) catch return self.enqueueStatus(code, .address_error);
        const len: usize = @intCast(range.byteLen());
        const off = self.mapOffset(range.start_addr, len) orelse return self.enqueueStatus(code, .address_error);
        @memset(self.mem[off .. off + len], 0xFF);
        self.enqueueStatus(code, .ok);
    }

    fn handleWriteBegin(self: *MockRom, payload: []const u8) void {
        const code = @backingInt(commands.CommandCode.write);
        if (self.require_auth and !self.authenticated) return self.enqueueStatus(code, .flow_error);
        const range = commands.AddressRange.parse(payload) catch return self.enqueueStatus(code, .address_error);
        const len: usize = @intCast(range.byteLen());
        if (self.mapOffset(range.start_addr, len) == null) return self.enqueueStatus(code, .address_error);
        self.pending_write_start = range.start_addr;
        self.pending_write_remaining = len;
        self.pending_write_cursor = 0;
        self.enqueueStatus(code, .ok);
    }

    fn handleWriteChunk(self: *MockRom, payload: []const u8) void {
        const code = @backingInt(commands.CommandCode.write);
        if (payload.len == 0 or payload.len > self.pending_write_remaining) {
            return self.enqueueStatus(code, .flow_error);
        }
        const addr = self.pending_write_start + @as(u32, @intCast(self.pending_write_cursor));
        const off = self.mapOffset(addr, payload.len) orelse return self.enqueueStatus(code, .address_error);
        @memcpy(self.mem[off .. off + payload.len], payload);
        self.pending_write_cursor += payload.len;
        self.pending_write_remaining -= payload.len;
        self.enqueueStatus(code, .ok);
    }

    fn handleRead(self: *MockRom, payload: []const u8) void {
        const code = @backingInt(commands.CommandCode.read);
        const range = commands.AddressRange.parse(payload) catch return self.enqueueStatus(code, .address_error);
        const len: usize = @intCast(range.byteLen());
        const off = self.mapOffset(range.start_addr, len) orelse return self.enqueueStatus(code, .address_error);
        var sent: usize = 0;
        while (sent < len) {
            const chunk = @min(framing.max_payload_len, len - sent);
            self.enqueueFrame(code, self.mem[off + sent .. off + sent + chunk]);
            sent += chunk;
        }
    }
};

test "mock rom initialize resets memory and dlm state when explicitly opted in" {
    var mock = MockRom.init(.ra8d2_mram, .usb_cdc);
    mock.dlm_state = .oem_pl1;
    var sess = session.BootSession.init(mock.stream(), .usb_cdc, .{ .allow_initialize = true });
    try std.testing.expectError(error.NotSynced, sess.inquiry());
    try sess.handshake();
    try sess.initialize();
    const status = try sess.readStatus();
    try std.testing.expectEqual(dlm.DlmState.oem_pl2, status.dlm_state);
}

test "session reports verify mismatch, exhausted checksum retries, and guarded dlm lock" {
    var mock = MockRom.init(.ra8d2_mram, .usb_cdc);
    var sess = session.BootSession.init(mock.stream(), .usb_cdc, .{ .allow_dlm_transition = true });
    try sess.handshake();

    const data = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD };
    try sess.write(0x0200_0000, &data);
    mock.mem[2] ^= 0xFF;
    var scratch: [16]u8 = undefined;
    try std.testing.expectError(error.VerifyMismatch, sess.verify(0x0200_0000, &data, &scratch));

    mock.inject_checksum_errors = 5;
    try std.testing.expectError(error.ChecksumError, sess.inquiry());
    mock.inject_checksum_errors = 0;

    // Partial opt-in still blocks irreversible DLM lock with zero wire traffic.
    const tx_before = mock.wire_tx_count;
    try std.testing.expectError(error.IrreversibleLockBlocked, sess.transitionDlm(.ssd, .lck_dbg, null));
    try std.testing.expectEqual(tx_before, mock.wire_tx_count);

    // Explicit double confirmation permits the transition on the wire.
    sess.policy.confirm_irreversible_lock = true;
    try sess.transitionDlm(.ssd, .dpl, null);
    try std.testing.expectEqual(dlm.DlmState.dpl, (try sess.readStatus()).dlm_state);
}
