//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Interactive raw J-Link OB USB (`0x1366`) packet & `EMU_CMD_HW_JTAG3` (`0xCF`)
//! SWD bitstream responder backed by `FullStackSim` for full-stack end-to-end
//! integration testing from USB packets through CoreSight SWD and SRAM loaders.

const std = @import("std");
const proto = @import("../proto/root.zig");
const sim_mod = @import("sim.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");

const jlink = proto.jlink_usb;
const jswd = proto.jlink_swd;

/// Interactive J-Link OB USB bulk responder executing bit-level `0xCF` SWD frames.
pub const SimJlinkResponder = struct {
    sim: *sim_mod.FullStackSim,
    rx_buf: [512]u8 = undefined,
    rx_head: usize = 0,
    rx_tail: usize = 0,
    swd_selected: bool = false,
    speed_khz: u16 = 1000,
    jtag3_frames: u32 = 0,

    pub fn packetTransport(self: *SimJlinkResponder) proto.wire.PacketTransport {
        return .{ .ptr = self, .vtable = &.{ .write = writeFn, .read = readFn, .max_packet_size = mpsFn } };
    }

    fn mpsFn(_: *anyopaque) u16 {
        return 64;
    }

    fn readFn(ptr: *anyopaque, buf: []u8, _: u32) proto.wire.PacketError!usize {
        const self: *SimJlinkResponder = @ptrCast(@alignCast(ptr));
        const avail = self.rx_tail - self.rx_head;
        if (avail == 0) return error.Timeout;
        const n = @min(buf.len, avail);
        @memcpy(buf[0..n], self.rx_buf[self.rx_head .. self.rx_head + n]);
        self.rx_head += n;
        if (self.rx_head == self.rx_tail) {
            self.rx_head = 0;
            self.rx_tail = 0;
        }
        return n;
    }

    fn writeFn(ptr: *anyopaque, data: []const u8, _: u32) proto.wire.PacketError!usize {
        const self: *SimJlinkResponder = @ptrCast(@alignCast(ptr));
        if (data.len == 0) return error.TransferFailed;
        switch (data[0]) {
            jlink.cmd_get_caps => {
                const caps: u32 = jlink.cap_get_hw_version | jlink.cap_select_if | jlink.cap_get_caps_ex;
                var out: [4]u8 = undefined;
                std.mem.writeInt(u32, &out, caps, .little);
                self.pushRx(&out);
            },
            jlink.cmd_get_caps_ex => self.pushRx(&@as([32]u8, @splat(0))),
            jlink.cmd_get_hw_version => self.pushRx(&.{ 0x01, 0x00, 0x00, 0x00 }),
            jlink.cmd_version => {
                const ver = "J-Link OB-RA4M2 compiled Aug 15 2024 12:00:00";
                var len_b: [2]u8 = undefined;
                std.mem.writeInt(u16, &len_b, @intCast(ver.len), .little);
                self.pushRx(&len_b);
                self.pushRx(ver);
            },
            jlink.cmd_select_if => {
                if (data.len >= 2 and data[1] == jlink.iface_swd) {
                    self.swd_selected = true;
                    self.sim.connected = true;
                    self.pushRx(&.{ 0x00, 0x00, 0x00, 0x00 });
                } else {
                    self.pushRx(&.{ 0x03, 0x00, 0x00, 0x00 });
                }
            },
            jlink.cmd_set_speed => {
                if (data.len >= 3) self.speed_khz = std.mem.readInt(u16, data[1..3], .little);
            },
            jlink.cmd_hw_reset0, jlink.cmd_hw_reset1 => {},
            jlink.cmd_get_hw_status => {
                var out: [8]u8 = @splat(0);
                std.mem.writeInt(u16, out[0..2], self.sim.vtref_mv, .little);
                out[6] = 1;
                out[7] = 1;
                self.pushRx(&out);
            },
            jlink.cmd_hw_jtag3 => self.handleJtag3(data),
            else => return error.TransferFailed,
        }
        return data.len;
    }

    fn handleJtag3(self: *SimJlinkResponder, data: []const u8) void {
        self.jtag3_frames += 1;
        if (data.len < 4) return;
        const bit_len: usize = std.mem.readInt(u16, data[2..4], .little);
        const byte_len = (bit_len + 7) / 8;
        if (data.len < 4 + 2 * byte_len) return;
        const dir_bytes = data[4 .. 4 + byte_len];
        const tx_bytes = data[4 + byte_len .. 4 + 2 * byte_len];

        var rx: [jswd.max_bytes]u8 = @splat(0);
        // SWJ line-reset / switch sequences drive all bits as outputs (dir == 1).
        var all_output = true;
        for (0..bit_len) |b| {
            if (((dir_bytes[b >> 3] >> @as(u3, @truncate(b))) & 1) == 0) {
                all_output = false;
                break;
            }
        }
        if (!all_output and bit_len >= 54) {
            self.execSwdBitFrame(tx_bytes, rx[0..byte_len]);
        }
        self.pushRx(rx[0..byte_len]);
        self.pushRx(&.{0x00});
    }

    fn execSwdBitFrame(self: *SimJlinkResponder, tx: []const u8, rx: []u8) void {
        const req_byte = tx[0];
        const port: swd.types.Port = @fromBackingInt(@as(u1, @truncate((req_byte >> 1) & 1)));
        const DirT = @FieldType(swd.types.TransferRequest, "dir");
        const dir: DirT = @fromBackingInt(@as(u1, @truncate((req_byte >> 2) & 1)));
        const addr: u4 = @truncate(((req_byte >> 3) & 0x3) << 2);
        var wdata: u32 = 0;
        if (dir == .write) {
            wdata = jswd.extractBits(tx, 13, 32) catch 0;
        }
        const val = self.sim.transfer(.{ .port = port, .dir = dir, .addr = addr, .wdata = wdata }) catch {
            jswd.writeBitsForTest(rx, 9, 0b100, 3); // FAULT
            return;
        };
        jswd.writeBitsForTest(rx, 9, 0b001, 3); // OK
        if (dir == .read) {
            jswd.writeBitsForTest(rx, 12, val, 32);
            jswd.writeBitsForTest(rx, 44, swd.types.wordParity(val), 1);
        }
    }

    fn pushRx(self: *SimJlinkResponder, bytes: []const u8) void {
        if (self.rx_tail + bytes.len > self.rx_buf.len) return;
        @memcpy(self.rx_buf[self.rx_tail .. self.rx_tail + bytes.len], bytes);
        self.rx_tail += bytes.len;
    }
};

/// Interactive CMSIS-DAP v2 packet responder backed by `FullStackSim`.
pub const SimCmsisDapResponder = struct {
    sim: *sim_mod.FullStackSim,
    rx_buf: [512]u8 = undefined,
    rx_len: usize = 0,

    pub fn packetTransport(self: *SimCmsisDapResponder) proto.wire.PacketTransport {
        return .{ .ptr = self, .vtable = &.{ .write = writeFn, .read = readFn, .max_packet_size = mpsFn } };
    }

    fn mpsFn(_: *anyopaque) u16 {
        return 512;
    }

    fn readFn(ptr: *anyopaque, buf: []u8, _: u32) proto.wire.PacketError!usize {
        const self: *SimCmsisDapResponder = @ptrCast(@alignCast(ptr));
        if (self.rx_len == 0) return error.Timeout;
        const n = @min(buf.len, self.rx_len);
        @memcpy(buf[0..n], self.rx_buf[0..n]);
        self.rx_len = 0;
        return n;
    }

    fn writeFn(ptr: *anyopaque, data: []const u8, _: u32) proto.wire.PacketError!usize {
        const self: *SimCmsisDapResponder = @ptrCast(@alignCast(ptr));
        if (data.len == 0) return error.TransferFailed;
        const cmd = data[0];
        switch (cmd) {
            proto.cmsis_dap.cmd_connect => {
                self.sim.connected = true;
                self.setRx(&.{ cmd, proto.cmsis_dap.port_swd });
            },
            proto.cmsis_dap.cmd_disconnect => {
                self.sim.connected = false;
                self.setRx(&.{ cmd, proto.cmsis_dap.dap_ok });
            },
            proto.cmsis_dap.cmd_transfer_configure,
            proto.cmsis_dap.cmd_swd_configure,
            proto.cmsis_dap.cmd_swj_clock,
            proto.cmsis_dap.cmd_swj_sequence,
            proto.cmsis_dap.cmd_write_abort,
            => self.setRx(&.{ cmd, proto.cmsis_dap.dap_ok }),
            proto.cmsis_dap.cmd_swj_pins => self.setRx(&.{ cmd, proto.cmsis_dap.pin_nreset }),
            proto.cmsis_dap.cmd_transfer => self.handleTransfer(data),
            else => self.setRx(&.{ cmd, 0xFF }),
        }
        return data.len;
    }

    fn handleTransfer(self: *SimCmsisDapResponder, data: []const u8) void {
        if (data.len < 4) return self.setRx(&.{ data[0], 0, 0x04 });
        const req_byte = data[3];
        const port: swd.types.Port = @fromBackingInt(@as(u1, @truncate(req_byte & 1)));
        const DirT = @FieldType(swd.types.TransferRequest, "dir");
        const dir: DirT = @fromBackingInt(@as(u1, @truncate((req_byte >> 1) & 1)));
        const addr: u4 = @truncate(req_byte & 0x0C);
        const wdata: u32 = if (dir == .write and data.len >= 8) std.mem.readInt(u32, data[4..8], .little) else 0;
        const val = self.sim.transfer(.{ .port = port, .dir = dir, .addr = addr, .wdata = wdata }) catch {
            self.setRx(&.{ data[0], 0, 0x04 });
            return;
        };
        if (dir == .read) {
            var out: [7]u8 = .{ data[0], 1, 0x01, 0, 0, 0, 0 };
            std.mem.writeInt(u32, out[3..7], val, .little);
            self.setRx(&out);
        } else {
            self.setRx(&.{ data[0], 1, 0x01 });
        }
    }

    fn setRx(self: *SimCmsisDapResponder, bytes: []const u8) void {
        @memcpy(self.rx_buf[0..bytes.len], bytes);
        self.rx_len = bytes.len;
    }
};

test "SimJlinkResponder runs bit-level J-Link OB 0xCF SWD into CoreSight health check" {
    var sim = sim_mod.FullStackSim.init(.ra8e1);
    var resp = SimJlinkResponder{ .sim = &sim };
    var jl = jlink.JlinkUsb.init(resp.packetTransport());
    var dp = swd.DebugPort.init(jl.swdWire());
    _ = try dp.connect(4_000_000, false);

    try std.testing.expect(jl.is_ob_ra4m2);
    try std.testing.expect(resp.jtag3_frames > 0);
    const rep = try swd.health.verifyReadOnly(&dp, .{ .v1 = 0 }, .ra8e1);
    try std.testing.expect(rep.isHealthy(.ra8e1));
    try std.testing.expectEqualStrings("R7FA8E1AFDCFB", rep.pnrText());
}
