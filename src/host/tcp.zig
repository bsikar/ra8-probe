//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Host OS TCP socket adapter for the GDB RSP server (`std.Io.net`).
//! Defaults to loopback `127.0.0.1:2331` (matching J-Link's default GDB port).

const std = @import("std");

pub const default_host = "127.0.0.1";
pub const default_port: u16 = 2331;

pub const ListenConfig = struct {
    /// IPv4 or IPv6 bind address; defaults to loopback-only `127.0.0.1`.
    host: []const u8 = default_host,
    /// TCP port to bind; defaults to `2331` (`0` selects an ephemeral port).
    port: u16 = default_port,
    reuse_address: bool = true,
};

pub const TcpError = error{
    InvalidAddress,
    ListenFailed,
    AcceptFailed,
    ConnectFailed,
    ReadFailed,
    WriteFailed,
    EndOfStream,
    Timeout,
};

/// Accepted or connected host TCP stream wrapping `std.Io.net.Stream`.
pub const TcpStream = struct {
    io: std.Io,
    inner: std.Io.net.Stream,

    pub fn read(self: *TcpStream, buf: []u8) TcpError!usize {
        var iov = [1][]u8{buf};
        const res = self.inner.readWithControl(self.io, &iov, &.{}) catch return error.ReadFailed;
        if (res.data_len == 0) return error.EndOfStream;
        return res.data_len;
    }

    pub fn readTimeout(self: *TcpStream, buf: []u8, timeout_ms: u32) TcpError!usize {
        var iov = [1][]u8{buf};
        const op_res = self.io.operateTimeout(
            .{ .net_read = .{
                .socket_handle = self.inner.socket.handle,
                .data = &iov,
            } },
            .{ .duration = .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake } },
        ) catch |err| switch (err) {
            error.Timeout => return error.Timeout,
            else => return error.ReadFailed,
        };
        const res = op_res.net_read catch return error.ReadFailed;
        if (res.data_len == 0) return error.EndOfStream;
        return res.data_len;
    }

    pub fn writeAll(self: *TcpStream, data: []const u8) TcpError!void {
        var write_buf: [512]u8 = undefined;
        var writer = self.inner.writer(self.io, &write_buf);
        writer.interface.writeAll(data) catch return error.WriteFailed;
        writer.interface.flush() catch return error.WriteFailed;
    }

    pub fn close(self: *TcpStream) void {
        self.inner.close(self.io);
    }
};

/// Loopback-by-default host TCP listener wrapping `std.Io.net.Server`.
pub const TcpListener = struct {
    io: std.Io,
    server: std.Io.net.Server,

    pub fn listen(io: std.Io, config: ListenConfig) TcpError!TcpListener {
        const addr = std.Io.net.IpAddress.parse(config.host, config.port) catch
            return error.InvalidAddress;
        const srv = addr.listen(io, .{ .reuse_address = config.reuse_address }) catch
            return error.ListenFailed;
        return .{ .io = io, .server = srv };
    }

    pub fn boundPort(self: *const TcpListener) u16 {
        return self.server.socket.address.getPort();
    }

    pub fn accept(self: *TcpListener) TcpError!TcpStream {
        const stream = self.server.accept(self.io) catch return error.AcceptFailed;
        return .{ .io = self.io, .inner = stream };
    }

    pub fn deinit(self: *TcpListener) void {
        self.server.deinit(self.io);
    }
};

/// Connect to a TCP server on loopback `127.0.0.1:<port>`.
pub fn connectLoopback(io: std.Io, port: u16) TcpError!TcpStream {
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const stream = addr.connect(io, .{ .mode = .stream }) catch return error.ConnectFailed;
    return .{ .io = io, .inner = stream };
}

test "ListenConfig defaults to loopback 127.0.0.1:2331" {
    const cfg = ListenConfig{};
    try std.testing.expectEqualStrings("127.0.0.1", cfg.host);
    try std.testing.expectEqual(@as(u16, 2331), cfg.port);
    try std.testing.expect(cfg.reuse_address);
}

test "TcpListener accepts loopback client and exchanges GDB RSP frames" {
    const io = std.testing.io;
    var listener = try TcpListener.listen(io, .{ .host = default_host, .port = 0 });
    defer listener.deinit();
    const port = listener.boundPort();
    try std.testing.expect(port != 0);

    const Client = struct {
        io: std.Io,
        port: u16,
        reply_buf: [64]u8 = undefined,
        reply_len: usize = 0,
        err: ?TcpError = null,

        fn run(self: *@This()) void {
            var conn = connectLoopback(self.io, self.port) catch |e| {
                self.err = e;
                return;
            };
            defer conn.close();
            conn.writeAll("$?#3f") catch |e| {
                self.err = e;
                return;
            };
            const n = conn.read(&self.reply_buf) catch |e| {
                self.err = e;
                return;
            };
            self.reply_len = n;
        }
    };

    var client = Client{ .io = io, .port = port };
    const thread = try std.Thread.spawn(.{}, Client.run, .{&client});

    var peer = try listener.accept();
    defer peer.close();
    var req_buf: [64]u8 = undefined;
    const req_len = try peer.read(&req_buf);
    try std.testing.expectEqualStrings("$?#3f", req_buf[0..req_len]);
    try peer.writeAll("+$T05thread:1;#8a");

    thread.join();
    if (client.err) |e| return e;
    try std.testing.expectEqualStrings("+$T05thread:1;#8a", client.reply_buf[0..client.reply_len]);
}

test "TcpStream.readTimeout returns Timeout when idle and reads bytes when available" {
    const io = std.testing.io;
    var listener = try TcpListener.listen(io, .{ .host = default_host, .port = 0 });
    defer listener.deinit();
    const port = listener.boundPort();

    const Client = struct {
        io: std.Io,
        port: u16,
        err: ?TcpError = null,

        fn run(self: *@This()) void {
            var conn = connectLoopback(self.io, self.port) catch |e| {
                self.err = e;
                return;
            };
            defer conn.close();
            std.Io.sleep(self.io, .fromMilliseconds(40), .awake) catch {};
            conn.writeAll(&.{0x03}) catch |e| {
                self.err = e;
                return;
            };
        }
    };

    var client = Client{ .io = io, .port = port };
    const thread = try std.Thread.spawn(.{}, Client.run, .{&client});

    var peer = try listener.accept();
    defer peer.close();
    var buf: [16]u8 = undefined;
    try std.testing.expectError(error.Timeout, peer.readTimeout(&buf, 5));

    var got: usize = 0;
    for (0..40) |_| {
        if (peer.readTimeout(&buf, 20)) |n| {
            got = n;
            break;
        } else |e| switch (e) {
            error.Timeout => continue,
            else => return e,
        }
    }
    thread.join();
    if (client.err) |e| return e;
    try std.testing.expectEqual(@as(usize, 1), got);
    try std.testing.expectEqual(@as(u8, 0x03), buf[0]);
}
