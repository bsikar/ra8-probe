//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Live host `ProbeSession` backend (`HostBackend`) wiring `src/main.zig` CLI
//! subcommands to native OS USB/HID/serial/TCP I/O (`ra8_probe_host`) and the
//! transport-agnostic protocol core (`ra8_probe.live`, `ra8_probe.gdb`,
//! `ra8_probe.boot`, `ra8_probe.rtt`).

const std = @import("std");
const probe = @import("ra8_probe");
const host = @import("ra8_probe_host");
const live_tx = @import("live_transport.zig");

const cli = probe.cli;
const SessionError = cli.session.SessionError;

/// Production host backend implementing `cli.ProbeSession` over native OS APIs.
pub const HostBackend = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    active_probe: ?*live_tx.ActiveProbe = null,
    engine: ?probe.live.LiveSwdEngine = null,

    pub fn init(gpa: std.mem.Allocator, io: std.Io) HostBackend {
        return .{ .gpa = gpa, .io = io };
    }

    pub fn deinit(self: *HostBackend) void {
        self.closeActive();
    }

    pub fn session(self: *HostBackend) cli.ProbeSession {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn closeActive(self: *HostBackend) void {
        if (self.engine) |*eng| {
            eng.detach();
            self.engine = null;
        }
        if (self.active_probe) |ap| {
            ap.closeAndDestroy(self.gpa);
            self.active_probe = null;
        }
    }

    const vtable = cli.ProbeSession.VTable{
        .listProbes = listProbesImpl,
        .connect = connectImpl,
        .disconnect = disconnectImpl,
        .readInfo = readInfoImpl,
        .readMem = readMemImpl,
        .writeMem = writeMemImpl,
        .programSegment = programSegmentImpl,
        .eraseRegion = eraseRegionImpl,
        .halt = haltImpl,
        .resumeCore = resumeCoreImpl,
        .reset = resetImpl,
        .powerCycleBoard = powerCycleImpl,
        .bootInfo = bootInfoImpl,
        .bootDlm = bootDlmImpl,
        .bootFlash = bootFlashImpl,
        .bootErase = bootEraseImpl,
        .readHostFile = readHostFileImpl,
        .runLeaseHook = runLeaseHookImpl,
        .sleepMs = sleepMsImpl,
        .nowMs = nowMsImpl,
        .serveGdb = serveGdbImpl,
        .faultDump = faultDumpImpl,
        .captureSwo = captureSwoImpl,
    };

    fn listProbesImpl(ptr: *anyopaque, alloc: std.mem.Allocator) SessionError![]probe.transport.ProbeInfo {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return live_tx.enumerateProbes(alloc, self.io);
    }

    fn connectImpl(ptr: *anyopaque, opts: cli.session.ConnectOpts) SessionError!probe.transport.ProbeInfo {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        self.closeActive();

        const matched = try live_tx.selectHostProbe(self.gpa, self.io, opts.serial);
        const ap = try live_tx.ActiveProbe.open(self.gpa, matched.info.kind, matched.usb_dev);
        errdefer ap.closeAndDestroy(self.gpa);

        const wire = try ap.swdWire();
        const eng = try probe.live.LiveSwdEngine.attach(wire, opts);
        self.active_probe = ap;
        self.engine = eng;
        self.engine.?.rebindPointers();
        return matched.info;
    }

    fn disconnectImpl(ptr: *anyopaque) void {
        @as(*HostBackend, @ptrCast(@alignCast(ptr))).closeActive();
    }

    fn readInfoImpl(ptr: *anyopaque, hint: ?probe.target.TargetInfo) SessionError!cli.session.TargetHealth {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.readInfo(hint) else error.Disconnected;
    }

    fn readMemImpl(ptr: *anyopaque, addr: u32, buf: []u8) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.readMem(addr, buf) else error.Disconnected;
    }

    fn writeMemImpl(ptr: *anyopaque, addr: u32, data: []const u8) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.writeMem(addr, data) else error.Disconnected;
    }

    fn programSegmentImpl(ptr: *anyopaque, dev: probe.target.DeviceId, addr: u32, data: []const u8) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.programSegment(dev, addr, data) else error.Disconnected;
    }

    fn eraseRegionImpl(
        ptr: *anyopaque,
        dev: probe.target.DeviceId,
        kind: cli.session.EraseKind,
        addr: ?u32,
        len: ?u32,
    ) SessionError!cli.session.EraseReport {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.eraseRegion(dev, kind, addr, len) else error.Disconnected;
    }

    fn haltImpl(ptr: *anyopaque) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.halt() else error.Disconnected;
    }

    fn resumeCoreImpl(ptr: *anyopaque) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.resumeCore() else error.Disconnected;
    }

    fn resetImpl(ptr: *anyopaque, halt_after: bool, mode: probe.swd.types.ResetMode) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.reset(halt_after, mode) else error.Disconnected;
    }

    fn faultDumpImpl(
        ptr: *anyopaque,
        sel: probe.swd.fault.CoreSelect,
        resume_after: bool,
    ) SessionError!cli.session.FaultDumpResult {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        return if (self.engine) |*e| e.faultDump(sel, resume_after) else error.Disconnected;
    }

    fn captureSwoImpl(
        ptr: *anyopaque,
        alloc: std.mem.Allocator,
        req: cli.session.SwoCaptureRequest,
        stream_out: ?*std.Io.Writer,
    ) SessionError!cli.session.SwoCaptureResult {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        const eng = &(self.engine orelse return error.Disconnected);
        const sess = self.session();
        if (req.uart_path) |path| {
            const p = host.serial.Port.open(path, .{ .baud_rate = req.baud_hz, .read_timeout_ms = 20 }) catch {
                return error.ProbeNotFound;
            };
            var adapter = live_tx.HostSerialAdapter{ .port = p };
            defer adapter.port.close();
            return eng.captureSwo(alloc, req, stream_out, sess.rttClock(), adapter.serialPort());
        }
        return eng.captureSwo(alloc, req, stream_out, sess.rttClock(), null);
    }

    fn powerCycleImpl(_: *anyopaque) SessionError!void {
        return error.Unsupported;
    }

    fn openBootSerial(port_opt: ?[]const u8) SessionError!live_tx.HostSerialAdapter {
        const path = port_opt orelse return error.ProbeNotFound;
        const p = host.serial.Port.open(path, .{ .baud_rate = 115_200, .read_timeout_ms = 1000 }) catch {
            return error.ProbeNotFound;
        };
        return .{ .port = p };
    }

    fn bootInfoImpl(_: *anyopaque, port_opt: ?[]const u8) SessionError!cli.session.BootInfo {
        var adapter = try openBootSerial(port_opt);
        defer adapter.port.close();
        return probe.live.session.runBootInfo(adapter.serialPort(), .usb_cdc);
    }

    fn bootDlmImpl(_: *anyopaque, port_opt: ?[]const u8, req: cli.session.BootDlmRequest) SessionError!cli.session.BootInfo {
        var adapter = try openBootSerial(port_opt);
        defer adapter.port.close();
        const policy = probe.boot.SafetyPolicy{
            .allow_initialize = req.initialize,
            .allow_dlm_transition = req.transition != null,
            .confirm_irreversible_lock = req.transition != null,
        };
        return probe.live.session.runBootDlm(adapter.serialPort(), .usb_cdc, req, policy);
    }

    fn bootFlashImpl(
        _: *anyopaque,
        port_opt: ?[]const u8,
        _: probe.target.DeviceId,
        addr: u32,
        data: []const u8,
    ) SessionError!void {
        var adapter = try openBootSerial(port_opt);
        defer adapter.port.close();
        return probe.live.session.runBootFlash(adapter.serialPort(), .usb_cdc, addr, data, .default_safe);
    }

    fn bootEraseImpl(
        _: *anyopaque,
        port_opt: ?[]const u8,
        dev: probe.target.DeviceId,
        addr: ?u32,
        len: ?u32,
    ) SessionError!u32 {
        var adapter = try openBootSerial(port_opt);
        defer adapter.port.close();
        return probe.live.session.runBootErase(adapter.serialPort(), .usb_cdc, dev, addr, len, .default_safe);
    }

    fn readHostFileImpl(ptr: *anyopaque, alloc: std.mem.Allocator, path: []const u8) SessionError![]u8 {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        var file = std.Io.Dir.cwd().openFile(self.io, path, .{}) catch return error.FileNotFound;
        defer file.close(self.io);
        const st = file.stat(self.io) catch return error.IoError;
        if (st.size > 32 * 1024 * 1024) return error.OutOfBounds;
        const buf = alloc.alloc(u8, @intCast(st.size)) catch return error.OutOfMemory;
        errdefer alloc.free(buf);
        var reader = file.reader(self.io, &.{});
        const n = reader.interface.readSliceShort(buf) catch return error.IoError;
        return alloc.realloc(buf, n) catch return error.OutOfMemory;
    }

    fn runLeaseHookImpl(
        ptr: *anyopaque,
        hook: []const u8,
        action: cli.session.LeaseAction,
        board: []const u8,
        serial: []const u8,
        token: ?[]const u8,
    ) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        var argv_buf: [5][]const u8 = .{ hook, @tagName(action), board, serial, "" };
        const argv: []const []const u8 = if (token) |tok| blk: {
            argv_buf[4] = tok;
            break :blk argv_buf[0..5];
        } else argv_buf[0..4];
        const res = std.process.run(self.gpa, self.io, .{ .argv = argv }) catch return error.LeaseHookFailed;
        defer self.gpa.free(res.stdout);
        defer self.gpa.free(res.stderr);
        switch (res.term) {
            .exited => |code| if (code != 0) return error.LeaseHookFailed,
            else => return error.LeaseHookFailed,
        }
    }

    fn sleepMsImpl(ptr: *anyopaque, ms: u32) void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        std.Io.sleep(self.io, .fromMilliseconds(ms), .awake) catch {};
    }

    fn nowMsImpl(ptr: *anyopaque) u64 {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        const ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        return if (ns <= 0) 0 else @intCast(@divTrunc(ns, std.time.ns_per_ms));
    }

    fn serveGdbImpl(
        ptr: *anyopaque,
        alloc: std.mem.Allocator,
        req: cli.session.GdbServeRequest,
        out: *std.Io.Writer,
        err_out: *std.Io.Writer,
    ) SessionError!void {
        const self: *HostBackend = @ptrCast(@alignCast(ptr));
        const eng = &(self.engine orelse return error.Disconnected);
        var listener = host.tcp.TcpListener.listen(self.io, .{ .host = req.host, .port = req.port }) catch return error.IoError;
        defer listener.deinit();

        const msg_writer = if (req.json) err_out else out;
        msg_writer.print("gdb: listening on {s}:{d} (target={s})\n", .{
            req.host,
            listener.boundPort(),
            @tagName(req.device),
        }) catch {};
        msg_writer.flush() catch {};

        var live_tgt = eng.makeGdbTarget(req.device, req.policy);
        while (true) {
            var peer = listener.accept() catch return error.IoError;
            defer peer.close();
            var tcp_wrap = live_tx.HostTcpStream{ .stream = &peer };
            probe.gdb.server.serveConnection(alloc, tcp_wrap.byteStream(), live_tgt.debugTarget(), req.policy) catch {};
            if (req.once) break;
        }
    }
};

test "HostTcpStream + LiveDebugTarget serve dual-core GDB RSP over real loopback TCP" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var sim = probe.live.sim.FullStackSim.init(.ra8d2);
    var eng = try probe.live.LiveSwdEngine.attach(sim.swdWire(), .{ .speed_khz = 1000 });
    defer eng.detach();
    var live_tgt = eng.makeGdbTarget(.ra8d2, .{});

    var listener = try host.tcp.TcpListener.listen(io, .{ .host = host.tcp.default_host, .port = 0 });
    defer listener.deinit();
    const port = listener.boundPort();

    const Client = struct {
        io: std.Io,
        port: u16,
        reply_buf: [256]u8 = undefined,
        reply_len: usize = 0,
        err: ?host.tcp.TcpError = null,

        fn run(self: *@This()) void {
            var conn = host.tcp.connectLoopback(self.io, self.port) catch |e| {
                self.err = e;
                return;
            };
            defer conn.close();
            conn.writeAll("$QStartNoAckMode#b0$qfThreadInfo#bb$D#44") catch |e| {
                self.err = e;
                return;
            };
            while (self.reply_len < self.reply_buf.len) {
                const n = conn.read(self.reply_buf[self.reply_len..]) catch break;
                self.reply_len += n;
            }
        }
    };

    var client = Client{ .io = io, .port = port };
    const thread = try std.Thread.spawn(.{}, Client.run, .{&client});

    {
        var peer = try listener.accept();
        defer peer.close();
        var wrap = live_tx.HostTcpStream{ .stream = &peer };
        try probe.gdb.server.serveConnection(alloc, wrap.byteStream(), live_tgt.debugTarget(), .{});
    }
    thread.join();

    if (client.err) |e| return e;
    const rx = client.reply_buf[0..client.reply_len];
    try std.testing.expect(std.mem.indexOf(u8, rx, "$m1,2#") != null);
    try std.testing.expect(std.mem.indexOf(u8, rx, "$OK#9a") != null);
}

test "HostBackend clock is monotonic and missing files fail cleanly" {
    var backend = HostBackend.init(std.testing.allocator, std.testing.io);
    defer backend.deinit();
    const s = backend.session();
    const t0 = s.nowMs();
    s.sleepMs(1);
    try std.testing.expect(s.nowMs() >= t0);
    try std.testing.expectError(error.FileNotFound, s.readHostFile(std.testing.allocator, "__nonexistent_ra8_probe_file__"));
}
