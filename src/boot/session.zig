//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! High-level Renesas RA Standard Boot Firmware session state machine over a
//! generic byte-stream transport (USB-CDC, SCI UART, or mock boot-ROM).
//!
//! Note on SWD-only Initialize: this module implements the MD=0 Standard Boot
//! Firmware protocol (USB-CDC 045b:0261 and SCI UART). SWD-only DLM Initialize
//! without MD=0 boot mode is not part of the Standard Boot Firmware wire spec.

const std = @import("std");
const framing = @import("framing.zig");
const dlm = @import("dlm.zig");
const commands = @import("commands.zig");

pub const TransportError = error{
    Timeout,
    IoError,
    Disconnected,
    UnsupportedBaudRate,
};

/// Transport-agnostic byte-stream interface for USB-CDC, SCI UART, and mocks.
pub const ByteStream = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        readExact: *const fn (ctx: *anyopaque, buf: []u8) TransportError!void,
        writeAll: *const fn (ctx: *anyopaque, data: []const u8) TransportError!void,
        setBaud: *const fn (ctx: *anyopaque, baud_rate: u32) TransportError!void,
        flush: *const fn (ctx: *anyopaque) TransportError!void,
    };

    pub fn readExact(self: ByteStream, buf: []u8) TransportError!void {
        return self.vtable.readExact(self.ctx, buf);
    }

    pub fn writeAll(self: ByteStream, data: []const u8) TransportError!void {
        return self.vtable.writeAll(self.ctx, data);
    }

    pub fn setBaud(self: ByteStream, baud_rate: u32) TransportError!void {
        return self.vtable.setBaud(self.ctx, baud_rate);
    }

    pub fn flush(self: ByteStream) TransportError!void {
        return self.vtable.flush(self.ctx);
    }
};

pub const LinkMode = enum {
    usb_cdc,
    sci_uart,
};

pub const SessionState = enum {
    disconnected,
    synced,
    authenticated,
};

pub const BootSession = struct {
    stream: ByteStream,
    link_mode: LinkMode,
    policy: dlm.SafetyPolicy = .default_safe,
    state: SessionState = .disconnected,
    max_retries: u8 = 3,
    tx_buf: [framing.max_frame_len]u8 = undefined,
    rx_buf: [framing.max_frame_len]u8 = undefined,

    pub fn init(stream: ByteStream, link_mode: LinkMode, policy: dlm.SafetyPolicy) BootSession {
        return .{
            .stream = stream,
            .link_mode = link_mode,
            .policy = policy,
        };
    }

    /// Perform the initial boot-mode sync handshake:
    /// - SCI UART: `0x00 -> 0x00` auto-baud, then `0x55 -> 0xC3`.
    /// - USB-CDC: `0x55 -> 0xC3`.
    pub fn handshake(self: *BootSession) !void {
        var rx: [1]u8 = undefined;
        if (self.link_mode == .sci_uart) {
            try self.stream.writeAll(&.{commands.sci_sync_byte});
            try self.stream.flush();
            try self.stream.readExact(&rx);
            if (rx[0] != commands.sci_sync_byte) return error.HandshakeFailed;
        }
        try self.stream.writeAll(&.{commands.generic_boot_request});
        try self.stream.flush();
        try self.stream.readExact(&rx);
        if (rx[0] != commands.generic_boot_ack) return error.HandshakeFailed;
        self.state = .synced;
    }

    pub fn inquiry(self: *BootSession) !void {
        try self.requireSynced();
        try self.sendCommandExpectAck(.inquiry, &.{});
    }

    pub fn setBaudRate(self: *BootSession, baud_rate: u32) !void {
        try self.requireSynced();
        var payload: [commands.BaudRateRequest.wire_len]u8 = undefined;
        (commands.BaudRateRequest{ .baud_rate = baud_rate }).encode(&payload);
        try self.sendCommandExpectAck(.baud_rate_set, &payload);
        try self.stream.setBaud(baud_rate);
        try self.stream.flush();
    }

    pub fn authenticate(self: *BootSession, id_code: [16]u8) !void {
        try self.requireSynced();
        const req = commands.IdAuthRequest{ .id_code = id_code };
        try self.sendCommandExpectAck(.id_auth, req.payload());
        self.state = .authenticated;
    }

    pub fn readSignature(self: *BootSession) !commands.SignatureResponse {
        try self.requireSynced();
        const frame = try self.sendCommandReadData(.signature, &.{});
        return commands.SignatureResponse.parseFrame(frame);
    }

    pub fn readAreaInfo(self: *BootSession, area_index: u8) !commands.AreaInfo {
        try self.requireSynced();
        const frame = try self.sendCommandReadData(.area_info, &.{area_index});
        return commands.AreaInfo.parseFrame(frame);
    }

    pub fn readStatus(self: *BootSession) !commands.StatusResponse {
        try self.requireSynced();
        const frame = try self.sendCommandReadData(.status, &.{});
        return commands.StatusResponse.parseFrame(frame);
    }

    /// Read-only DLM state, security flags, and TrustZone IDAU boundary inspection
    /// (`rfp-cli -rfo` parity). Never mutates target state.
    pub fn inspectDlmAndIdau(self: *BootSession) !dlm.InspectionReport {
        try self.requireSynced();
        const frame = try self.sendCommandReadData(.read_config, &.{});
        return commands.ConfigReadResponse.parseFrame(frame);
    }

    /// Erase inclusive range `[start_addr, end_addr]`. Refuses protected windows
    /// before emitting any packet on the wire.
    pub fn erase(self: *BootSession, start_addr: u32, end_addr: u32) !void {
        try self.requireSynced();
        try dlm.checkWriteRange(self.policy, start_addr, end_addr);
        var payload: [commands.AddressRange.wire_len]u8 = undefined;
        try (commands.AddressRange{ .start_addr = start_addr, .end_addr = end_addr }).encode(&payload);
        try self.sendCommandExpectAck(.erase, &payload);
    }

    /// Program `data` starting at `start_addr` using `0x13` command + `0x81` data chunks.
    /// Refuses protected Option-Setting / OTP / ARC / Factory RO windows before wire I/O.
    pub fn write(self: *BootSession, start_addr: u32, data: []const u8) !void {
        try self.requireSynced();
        const range = try commands.AddressRange.fromStartAndLen(start_addr, data.len);
        try dlm.checkWriteRange(self.policy, range.start_addr, range.end_addr);

        var cmd_payload: [commands.AddressRange.wire_len]u8 = undefined;
        try range.encode(&cmd_payload);
        try self.sendCommandExpectAck(.write, &cmd_payload);

        var offset: usize = 0;
        while (offset < data.len) {
            const chunk_len = @min(framing.max_payload_len, data.len - offset);
            try self.sendFrameExpectAck(.data, @backingInt(commands.CommandCode.write), data[offset .. offset + chunk_len]);
            offset += chunk_len;
        }
    }

    /// Read `out.len` bytes starting at `start_addr` via `0x15` command.
    pub fn read(self: *BootSession, start_addr: u32, out: []u8) !void {
        try self.requireSynced();
        const range = try commands.AddressRange.fromStartAndLen(start_addr, out.len);
        var cmd_payload: [commands.AddressRange.wire_len]u8 = undefined;
        try range.encode(&cmd_payload);

        const wire = try framing.encode(.command, @backingInt(commands.CommandCode.read), &cmd_payload, &self.tx_buf);
        try self.stream.writeAll(wire);
        try self.stream.flush();

        var offset: usize = 0;
        while (offset < out.len) {
            const frame = try self.readFrame();
            if (frame.code == (@backingInt(commands.CommandCode.read) | framing.error_response_mask)) {
                const err_code = try framing.decodeStatusResponse(frame, @backingInt(commands.CommandCode.read));
                try framing.statusToError(err_code);
                return error.BootError;
            }
            if (frame.kind != .data or frame.code != @backingInt(commands.CommandCode.read)) {
                return error.UnexpectedResponseCode;
            }
            if (frame.payload.len == 0 or offset + frame.payload.len > out.len) {
                return error.MalformedPayload;
            }
            @memcpy(out[offset .. offset + frame.payload.len], frame.payload);
            offset += frame.payload.len;
        }
    }

    /// Read back target memory using caller-provided `scratch` and verify byte equality.
    pub fn verify(self: *BootSession, start_addr: u32, expected: []const u8, scratch: []u8) !void {
        if (scratch.len == 0) return error.BufferTooSmall;
        var offset: usize = 0;
        while (offset < expected.len) {
            const chunk_len = @min(scratch.len, expected.len - offset);
            const addr = start_addr + @as(u32, @intCast(offset));
            try self.read(addr, scratch[0..chunk_len]);
            if (!std.mem.eql(u8, scratch[0..chunk_len], expected[offset .. offset + chunk_len])) {
                return error.VerifyMismatch;
            }
            offset += chunk_len;
        }
    }

    /// Guarded factory Initialize (`0x20`): requires explicit `policy.allow_initialize`.
    pub fn initialize(self: *BootSession) !void {
        try self.requireSynced();
        try dlm.checkInitialize(self.policy);
        try self.sendCommandExpectAck(.initialize, &.{});
    }

    /// Guarded DLM transition (`0x21`): refused by default; irreversible lock states
    /// require both `allow_dlm_transition` and `confirm_irreversible_lock`.
    pub fn transitionDlm(
        self: *BootSession,
        current: dlm.DlmState,
        target: dlm.DlmState,
        key: ?[16]u8,
    ) !void {
        try self.requireSynced();
        try dlm.checkDlmTransition(self.policy, current, target);
        var buf: [17]u8 = undefined;
        const req = commands.DlmTransitionRequest{ .target_state = target, .key = key };
        try self.sendCommandExpectAck(.dlm_transition, req.encode(&buf));
    }

    fn requireSynced(self: *const BootSession) !void {
        if (self.state == .disconnected) return error.NotSynced;
    }

    fn sendCommandExpectAck(self: *BootSession, cmd: commands.CommandCode, payload: []const u8) !void {
        try self.sendFrameExpectAck(.command, @backingInt(cmd), payload);
    }

    fn sendFrameExpectAck(self: *BootSession, kind: framing.PacketKind, code: u8, payload: []const u8) !void {
        var attempt: u8 = 0;
        while (true) : (attempt += 1) {
            const wire = try framing.encode(kind, code, payload, &self.tx_buf);
            try self.stream.writeAll(wire);
            try self.stream.flush();

            const resp = try self.readFrame();
            const status = try framing.decodeStatusResponse(resp, code);
            if (status.isOk()) return;
            if (status.isRetryable() and attempt < self.max_retries) continue;
            return framing.statusToError(status);
        }
    }

    fn sendCommandReadData(self: *BootSession, cmd: commands.CommandCode, payload: []const u8) !framing.Frame {
        const code = @backingInt(cmd);
        var attempt: u8 = 0;
        while (true) : (attempt += 1) {
            const wire = try framing.encode(.command, code, payload, &self.tx_buf);
            try self.stream.writeAll(wire);
            try self.stream.flush();

            const resp = try self.readFrame();
            if (resp.code == (code | framing.error_response_mask)) {
                const status = try framing.decodeStatusResponse(resp, code);
                if (status.isRetryable() and attempt < self.max_retries) continue;
                try framing.statusToError(status);
                return error.BootError;
            }
            return resp;
        }
    }

    fn readFrame(self: *BootSession) !framing.Frame {
        try self.stream.readExact(self.rx_buf[0..3]);
        const ln: usize = (@as(usize, self.rx_buf[1]) << 8) | @as(usize, self.rx_buf[2]);
        if (ln == 0 or ln > 1 + framing.max_payload_len) return error.InvalidLength;
        const remaining = ln + 2;
        try self.stream.readExact(self.rx_buf[3 .. 3 + remaining]);
        return framing.decode(self.rx_buf[0 .. 3 + remaining]);
    }
};

const MockRom = @import("mock_rom.zig").MockRom;

test "ra8d2 mram usb-cdc handshake, signature, areas, dlm inspect, erase, write, and verify" {
    var mock = MockRom.init(.ra8d2_mram, .usb_cdc);
    var sess = BootSession.init(mock.stream(), .usb_cdc, .default_safe);

    try sess.handshake();
    try sess.inquiry();
    try sess.authenticate(commands.default_id_code);

    const sig = try sess.readSignature();
    try std.testing.expectEqual(@as(u32, 1_000_000_000), sig.max_clock_hz);
    try std.testing.expectEqual(@as(u8, 2), sig.area_count);
    try std.testing.expectEqual(@as(u8, 0x04), sig.device_type);

    const area0 = try sess.readAreaInfo(0);
    try std.testing.expectEqual(commands.AreaKind.code_memory, area0.kind);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), area0.start_addr);
    try std.testing.expectEqual(@as(u32, 0x020F_FFFF), area0.end_addr);
    try std.testing.expectEqual(@as(u32, 32), area0.write_unit);

    const report = try sess.inspectDlmAndIdau();
    try std.testing.expectEqual(dlm.DlmState.ssd, report.dlm_state);
    try std.testing.expectEqual(@as(u32, 0x0010_0000), report.idau.code_secure_bytes);

    // Multi-chunk write (> 1024 bytes) + erase + readback verify.
    try sess.erase(0x0200_0000, 0x0200_05FF);
    var pattern: [1536]u8 = undefined;
    for (&pattern, 0..) |*b, idx| b.* = @truncate((idx * 37) ^ 0xA5);
    try sess.write(0x0200_0000, &pattern);

    var scratch: [256]u8 = undefined;
    try sess.verify(0x0200_0000, &pattern, &scratch);
}

test "ra8e1 flash sci uart handshake, baud switch, auth error, and program verify" {
    var mock = MockRom.init(.ra8e1_flash, .sci_uart);
    mock.require_auth = true;
    var sess = BootSession.init(mock.stream(), .sci_uart, .default_safe);

    try sess.handshake();
    try sess.setBaudRate(460_800);
    try std.testing.expectEqual(@as(u32, 460_800), mock.current_baud);

    // Wrong ID code fails cleanly; correct ID succeeds.
    var wrong_id = commands.default_id_code;
    wrong_id[0] = 0x00;
    try std.testing.expectError(error.IdMismatch, sess.authenticate(wrong_id));
    try sess.authenticate(commands.default_id_code);

    const area0 = try sess.readAreaInfo(0);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), area0.start_addr);
    try std.testing.expectEqual(@as(u32, 128), area0.write_unit);
    const area1 = try sess.readAreaInfo(1);
    try std.testing.expectEqual(commands.AreaKind.data_flash, area1.kind);
    try std.testing.expectEqual(@as(u32, 0x2700_0000), area1.start_addr);

    try sess.erase(0x0200_0000, 0x0200_00FF);
    const payload: [256]u8 = @splat(0x5A);
    try sess.write(0x0200_0000, &payload);
    var scratch: [128]u8 = undefined;
    try sess.verify(0x0200_0000, &payload, &scratch);
}

test "ra4t1 flash checksum error recovery and safety fence zero-wire rejection" {
    var mock = MockRom.init(.ra4t1_flash, .sci_uart);
    var sess = BootSession.init(mock.stream(), .sci_uart, .default_safe);

    try sess.handshake();
    const area0 = try sess.readAreaInfo(0);
    try std.testing.expectEqual(@as(u32, 0x0000_0000), area0.start_addr);
    try std.testing.expectEqual(@as(u32, 0x0003_FFFF), area0.end_addr);

    // Inject two transient checksum errors (0xC2); session recovers automatically.
    mock.inject_checksum_errors = 2;
    const data = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    try sess.write(0x0000_0000, &data);
    try std.testing.expectEqual(@as(u8, 0), mock.inject_checksum_errors);

    var readback: [8]u8 = undefined;
    try sess.read(0x0000_0000, &readback);
    try std.testing.expectEqualSlices(u8, &data, &readback);

    // Safety fence MUST reject protected Option-Setting, OTP, Initialize, and DLM lock
    // transitions BEFORE transmitting any wire bytes.
    const tx_before = mock.wire_tx_count;
    try std.testing.expectError(error.OptionMemoryBlocked, sess.write(0x0100_A100, &data));
    try std.testing.expectError(error.OptionMemoryBlocked, sess.erase(0x02E0_76A0, 0x02E0_76DF));
    try std.testing.expectError(error.FactoryReadOnlyBlocked, sess.write(0x0100_80F0, &data));
    try std.testing.expectError(error.InitializeBlocked, sess.initialize());
    try std.testing.expectError(error.DlmTransitionBlocked, sess.transitionDlm(.ssd, .lck_boot, null));
    try std.testing.expectEqual(tx_before, mock.wire_tx_count);
}
