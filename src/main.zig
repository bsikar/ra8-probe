//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! CLI entrypoint for `ra8_probe`: injects host I/O (file reading, clock,
//! stdout/stderr, and future M1-M4 probe backends) into `ra8_probe.cli`.

const std = @import("std");
const probe = @import("ra8_probe");
const host = @import("ra8_probe_host");

const cli = probe.cli;
const SessionError = cli.session.SessionError;

const HostBackend = struct {
    io: std.Io,

    pub fn session(self: *HostBackend) cli.ProbeSession {
        return .{ .ptr = self, .vtable = &vtable };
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
    };

    fn listProbesImpl(_: *anyopaque, alloc: std.mem.Allocator) SessionError![]probe.transport.ProbeInfo {
        return alloc.alloc(probe.transport.ProbeInfo, 0) catch return error.OutOfMemory;
    }
    fn connectImpl(_: *anyopaque, _: cli.session.ConnectOpts) SessionError!probe.transport.ProbeInfo {
        return error.ProbeNotFound;
    }
    fn disconnectImpl(_: *anyopaque) void {}
    fn readInfoImpl(_: *anyopaque, _: ?probe.target.TargetInfo) SessionError!cli.session.TargetHealth {
        return error.Disconnected;
    }
    fn readMemImpl(_: *anyopaque, _: u32, _: []u8) SessionError!void {
        return error.Disconnected;
    }
    fn writeMemImpl(_: *anyopaque, _: u32, _: []const u8) SessionError!void {
        return error.Disconnected;
    }
    fn programSegmentImpl(_: *anyopaque, _: probe.target.DeviceId, _: u32, _: []const u8) SessionError!void {
        return error.Disconnected;
    }
    fn eraseRegionImpl(_: *anyopaque, _: probe.target.DeviceId, _: cli.session.EraseKind, _: ?u32, _: ?u32) SessionError!cli.session.EraseReport {
        return error.Disconnected;
    }
    fn haltImpl(_: *anyopaque) SessionError!void {
        return error.Disconnected;
    }
    fn resumeCoreImpl(_: *anyopaque) SessionError!void {
        return error.Disconnected;
    }
    fn resetImpl(_: *anyopaque, _: bool) SessionError!void {
        return error.Disconnected;
    }
    fn powerCycleImpl(_: *anyopaque) SessionError!void {
        return error.Unsupported;
    }
    fn bootInfoImpl(_: *anyopaque, _: ?[]const u8) SessionError!cli.session.BootInfo {
        return error.ProbeNotFound;
    }
    fn bootDlmImpl(_: *anyopaque, _: ?[]const u8, _: cli.session.BootDlmRequest) SessionError!cli.session.BootInfo {
        return error.ProbeNotFound;
    }
    fn bootFlashImpl(_: *anyopaque, _: ?[]const u8, _: probe.target.DeviceId, _: u32, _: []const u8) SessionError!void {
        return error.ProbeNotFound;
    }
    fn bootEraseImpl(_: *anyopaque, _: ?[]const u8, _: probe.target.DeviceId, _: ?u32, _: ?u32) SessionError!u32 {
        return error.ProbeNotFound;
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
        _: *anyopaque,
        _: []const u8,
        _: cli.session.LeaseAction,
        _: []const u8,
        _: []const u8,
        _: ?[]const u8,
    ) SessionError!void {
        return error.Unsupported;
    }
    fn sleepMsImpl(_: *anyopaque, _: u32) void {}
    fn nowMsImpl(_: *anyopaque) u64 {
        return 0;
    }
};

pub fn main(init: std.process.Init) !void {
    var it = try init.minimal.args.iterateAllocator(init.gpa);
    defer it.deinit();
    _ = it.next();

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(init.gpa);
    while (it.next()) |arg| try argv.append(init.gpa, arg);

    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buf);
    var stderr_buf: [2048]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writer(init.io, &stderr_buf);

    var backend = HostBackend{ .io = init.io };
    const exit_code = cli.run(
        init.gpa,
        argv.items,
        backend.session(),
        probe.version,
        @tagName(host.currentHostOs()),
        &stdout_writer.interface,
        &stderr_writer.interface,
    );

    try stdout_writer.interface.flush();
    try stderr_writer.interface.flush();
    if (exit_code != .ok) std.process.exit(exit_code.code());
}

test "main delegates to ra8_probe.cli with host OS metadata" {
    const alloc = std.testing.allocator;
    var mock = cli.MockSession.initDefault(.ra8d2);
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err: std.Io.Writer.Allocating = .init(alloc);
    defer err.deinit();
    const code = cli.run(alloc, &.{"--version"}, mock.session(), probe.version, @tagName(host.currentHostOs()), &out.writer, &err.writer);
    try std.testing.expectEqual(cli.ExitCode.ok, code);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), probe.version) != null);
}

test "cli references host boundary module" {
    _ = host.currentHostOs();
}

fn refAllDeclsRecursive(comptime T: type) void {
    switch (@typeInfo(T)) {
        .@"struct" => |info| {
            inline for (info.decl_names) |name| {
                const val = @field(T, name);
                if (@TypeOf(val) == type) {
                    refAllDeclsRecursive(val);
                } else {
                    _ = &val;
                }
            }
        },
        .@"enum" => |info| {
            inline for (info.decl_names) |name| {
                const val = @field(T, name);
                _ = &val;
            }
        },
        else => {},
    }
}

test {
    refAllDeclsRecursive(@This());
}
