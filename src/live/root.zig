//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Public facade for transport-agnostic live integration (`LiveSwdEngine`,
//! `LiveDebugTarget`, `loader_bridge`, ROM boot helpers) and full-stack
//! end-to-end integration tests exercising M0 through M6 over mocks.

const std = @import("std");
const boot = @import("../boot/root.zig");
const cli = @import("../cli/root.zig");
const gdb = @import("../gdb/root.zig");
const image = @import("../image/root.zig");
const proto = @import("../proto/root.zig");
const rtt = @import("../rtt/root.zig");
const safety = @import("../safety.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");
const transport = @import("../transport.zig");

pub const loader_bridge = @import("loader_bridge.zig");
pub const gdb_target = @import("gdb_target.zig");
pub const session = @import("session.zig");
pub const sim = @import("sim.zig");
pub const sim_jlink = @import("sim_jlink.zig");

pub const LiveSwdEngine = session.LiveSwdEngine;
pub const LiveDebugTarget = gdb_target.LiveDebugTarget;

/// Adapter wiring `LiveSwdEngine` + virtual files + virtual clock into `cli.ProbeSession`
/// so full-stack integration tests drive the real CLI over CMSIS-DAP / J-Link OB wire stacks.
const SimCliAdapter = struct {
    probe: transport.ProbeInfo,
    wire: transport.SwdWire,
    sim_ref: *sim.FullStackSim,
    eng: ?LiveSwdEngine = null,
    file_path: []const u8 = "",
    file_bytes: []const u8 = &.{},
    now_ms: u64 = 0,
    counter_addr: ?u32 = null,
    counter_step: u32 = 0,

    fn cliSession(self: *SimCliAdapter) cli.ProbeSession {
        return .{ .ptr = self, .vtable = &.{
            .listProbes = listProbes,
            .connect = connect,
            .disconnect = disconnect,
            .readInfo = readInfo,
            .readMem = readMem,
            .writeMem = writeMem,
            .programSegment = programSegment,
            .eraseRegion = eraseRegion,
            .halt = halt,
            .resumeCore = resumeCore,
            .reset = reset,
            .powerCycleBoard = powerCycle,
            .bootInfo = bootInfoStub,
            .bootDlm = bootDlmStub,
            .bootFlash = bootFlashStub,
            .bootErase = bootEraseStub,
            .readHostFile = readHostFile,
            .runLeaseHook = leaseHook,
            .sleepMs = sleepMs,
            .nowMs = nowMs,
            .faultDump = faultDump,
            .captureSwo = captureSwo,
        } };
    }

    fn listProbes(ptr: *anyopaque, alloc: std.mem.Allocator) cli.session.SessionError![]transport.ProbeInfo {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return alloc.dupe(transport.ProbeInfo, &.{self.probe}) catch return error.OutOfMemory;
    }
    fn connect(ptr: *anyopaque, opts: cli.session.ConnectOpts) cli.session.SessionError!transport.ProbeInfo {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        const picked = try cli.session.selectProbe(&.{self.probe}, opts.serial);
        self.eng = try LiveSwdEngine.attach(self.wire, opts);
        return picked;
    }
    fn disconnect(ptr: *anyopaque) void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        if (self.eng) |*e| {
            e.detach();
            self.eng = null;
        }
    }
    fn readInfo(ptr: *anyopaque, hint: ?target.TargetInfo) cli.session.SessionError!cli.session.TargetHealth {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.readInfo(hint) else error.Disconnected;
    }
    fn readMem(ptr: *anyopaque, addr: u32, buf: []u8) cli.session.SessionError!void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.readMem(addr, buf) else error.Disconnected;
    }
    fn writeMem(ptr: *anyopaque, addr: u32, data: []const u8) cli.session.SessionError!void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.writeMem(addr, data) else error.Disconnected;
    }
    fn programSegment(ptr: *anyopaque, dev: target.DeviceId, addr: u32, data: []const u8) cli.session.SessionError!void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.programSegment(dev, addr, data) else error.Disconnected;
    }
    fn eraseRegion(ptr: *anyopaque, dev: target.DeviceId, kind: cli.session.EraseKind, a: ?u32, l: ?u32) cli.session.SessionError!cli.session.EraseReport {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.eraseRegion(dev, kind, a, l) else error.Disconnected;
    }
    fn halt(ptr: *anyopaque) cli.session.SessionError!void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.halt() else error.Disconnected;
    }
    fn resumeCore(ptr: *anyopaque) cli.session.SessionError!void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.resumeCore() else error.Disconnected;
    }
    fn reset(ptr: *anyopaque, halt_after: bool, mode: swd.types.ResetMode) cli.session.SessionError!void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.reset(halt_after, mode) else error.Disconnected;
    }
    fn faultDump(ptr: *anyopaque, sel: swd.fault.CoreSelect, resume_after: bool) cli.session.SessionError!cli.session.FaultDumpResult {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        return if (self.eng) |*e| e.faultDump(sel, resume_after) else error.Disconnected;
    }
    fn captureSwo(ptr: *anyopaque, alloc: std.mem.Allocator, req: cli.session.SwoCaptureRequest, stream_out: ?*std.Io.Writer) cli.session.SessionError!cli.session.SwoCaptureResult {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        const sess = self.cliSession();
        return if (self.eng) |*e| e.captureSwo(alloc, req, stream_out, sess.rttClock(), null) else error.Disconnected;
    }
    fn powerCycle(_: *anyopaque) cli.session.SessionError!void {}
    fn bootInfoStub(_: *anyopaque, _: ?[]const u8) cli.session.SessionError!cli.session.BootInfo {
        return error.Unsupported;
    }
    fn bootDlmStub(_: *anyopaque, _: ?[]const u8, _: cli.session.BootDlmRequest) cli.session.SessionError!cli.session.BootInfo {
        return error.Unsupported;
    }
    fn bootFlashStub(_: *anyopaque, _: ?[]const u8, _: target.DeviceId, _: u32, _: []const u8) cli.session.SessionError!void {
        return error.Unsupported;
    }
    fn bootEraseStub(_: *anyopaque, _: ?[]const u8, _: target.DeviceId, _: ?u32, _: ?u32) cli.session.SessionError!u32 {
        return error.Unsupported;
    }
    fn readHostFile(ptr: *anyopaque, alloc: std.mem.Allocator, path: []const u8) cli.session.SessionError![]u8 {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        if (std.mem.eql(u8, path, self.file_path)) return alloc.dupe(u8, self.file_bytes) catch return error.OutOfMemory;
        return error.FileNotFound;
    }
    fn leaseHook(_: *anyopaque, _: []const u8, _: cli.session.LeaseAction, _: []const u8, _: []const u8, _: ?[]const u8) cli.session.SessionError!void {}
    fn sleepMs(ptr: *anyopaque, ms: u32) void {
        const self: *SimCliAdapter = @ptrCast(@alignCast(ptr));
        self.now_ms += ms;
        if (ms >= 500) {
            if (self.counter_addr) |addr| {
                const off = addr - self.sim_ref.info.sram_work_area.base;
                const cur = std.mem.readInt(u32, self.sim_ref.sram[off..][0..4], .little);
                std.mem.writeInt(u32, self.sim_ref.sram[off..][0..4], cur +% self.counter_step, .little);
            }
        }
    }
    fn nowMs(ptr: *anyopaque) u64 {
        return @as(*SimCliAdapter, @ptrCast(@alignCast(ptr))).now_ms;
    }
};

test "full-stack E2E: ELF -> safety fence -> CMSIS-DAP v2 -> dual-core SWD -> ra8_mram.bin -> memprobe + RTT" {
    const alloc = std.testing.allocator;
    var target_sim = sim.FullStackSim.init(.ra8d2);
    var dap_resp = sim.SimCmsisDapResponder{ .sim = &target_sim };
    var dap = proto.cmsis_dap.CmsisDap.init(dap_resp.packetTransport(), .v2_bulk);

    const payload = [_]u8{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
    const elf_bytes = try image.elf.buildTestElf(alloc, 0x0200_0000, &payload, "g_tick", 0x2200_3010);
    defer alloc.free(elf_bytes);

    var adapter = SimCliAdapter{
        .probe = transport.ProbeInfo.init(.cmsis_dap_v2, 0x2E8A, 0x000C, "000000001234", "CMSIS-DAP v2"),
        .wire = dap.swdWire(),
        .sim_ref = &target_sim,
        .file_path = "app.elf",
        .file_bytes = elf_bytes,
        .counter_addr = 0x2200_3010,
        .counter_step = 9,
    };

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err_w: std.Io.Writer.Allocating = .init(alloc);
    defer err_w.deinit();

    // 1. Flash + verify via real compiled Thumb-2 ra8_mram.bin over CMSIS-DAP v2.
    const fc = cli.run(alloc, &.{ "flash", "app.elf", "--target", "ra8d2", "--json" }, adapter.cliSession(), "0.1.0", "linux", &out.writer, &err_w.writer);
    try std.testing.expectEqual(cli.ExitCode.ok, fc);
    try std.testing.expectEqual(@as(u32, 1), target_sim.lpscr_clears);
    try std.testing.expect(target_sim.loader_programs > 0);
    try std.testing.expectEqualSlices(u8, &payload, target_sim.readNv(0, payload.len));

    // 2. memprobe symbol counter poll + JSON receipt.
    out.clearRetainingCapacity();
    const mc = cli.run(
        alloc,
        &.{ "memprobe", "--board", "ek-ra8d2", "--elf", "app.elf", "--symbol", "g_tick", "--min-advance", "5", "--seconds", "1", "--no-flash" },
        adapter.cliSession(),
        "0.1.0",
        "linux",
        &out.writer,
        &err_w.writer,
    );
    try std.testing.expectEqual(cli.ExitCode.ok, mc);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"PASS\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"delta\":9") != null);

    // 3. Live non-halting SEGGER RTT scrape over the same CMSIS-DAP v2 stack.
    var rtt_ram = rtt.MockRam{ .base = target.ra8d2.sram_work_area.base, .bytes = &target_sim.sram };
    try rtt_ram.writeSlice(0x2200_3200, "HIL_RTT_PASS\n");
    try rtt_ram.installBlock(0x2200_3100, .{ .buf_ptr = 0x2200_3200, .size = 128, .wr_off = 13, .rd_off = 0 }, null);
    out.clearRetainingCapacity();
    const rc = cli.run(alloc, &.{ "rtt", "--target", "ra8d2", "--addr", "0x22003100", "--until", "HIL_RTT_PASS", "--json" }, adapter.cliSession(), "0.1.0", "linux", &out.writer, &err_w.writer);
    try std.testing.expectEqual(cli.ExitCode.ok, rc);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"MATCHED\"") != null);
}

test "full-stack E2E: IHEX -> J-Link OB 0xCF -> RA8E1 & RA4T1 FACI loaders + multi-core GDB + ROM boot" {
    const alloc = std.testing.allocator;
    // 1. J-Link OB 0xCF -> RA8E1 FACI compiled .bin loader flash + verify.
    var sim_e1 = sim.FullStackSim.init(.ra8e1);
    var jl_resp = sim_jlink.SimJlinkResponder{ .sim = &sim_e1 };
    var jl = proto.jlink_usb.JlinkUsb.init(jl_resp.packetTransport());
    const hex_e1 = ":020000040200F8\n:04000000CAFEBABEBC\n:00000001FF\n";
    var ad_e1 = SimCliAdapter{
        .probe = transport.ProbeInfo.init(.jlink_ob_usb, 0x1366, 0x1024, "001083322193", "J-Link OB-RA4M2"),
        .wire = jl.swdWire(),
        .sim_ref = &sim_e1,
        .file_path = "e1.hex",
        .file_bytes = hex_e1,
    };
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err_w: std.Io.Writer.Allocating = .init(alloc);
    defer err_w.deinit();

    const code_e1 = cli.run(alloc, &.{ "flash", "e1.hex", "--target", "ra8e1", "--json" }, ad_e1.cliSession(), "0.1.0", "linux", &out.writer, &err_w.writer);
    try std.testing.expectEqual(cli.ExitCode.ok, code_e1);
    try std.testing.expect(sim_e1.loader_erases > 0 and sim_e1.loader_programs > 0);
    try std.testing.expectEqualSlices(u8, &.{ 0xCA, 0xFE, 0xBA, 0xBE }, sim_e1.readNv(0, 4));

    // 2. RA4T1 FACI compiled .bin loader flash + verify over SwdWire.
    var sim_4t = sim.FullStackSim.init(.ra4t1);
    var eng_4t = try LiveSwdEngine.attach(sim_4t.swdWire(), .{ .speed_khz = 1000 });
    defer eng_4t.detach();
    try eng_4t.programSegment(.ra4t1, 0x0000_0000, &.{ 0xDE, 0xAD, 0xC0, 0xDE });
    try std.testing.expect(sim_4t.loader_erases > 0 and sim_4t.loader_programs > 0);
    try std.testing.expectEqualSlices(u8, &.{ 0xDE, 0xAD, 0xC0, 0xDE }, sim_4t.readNv(0, 4));

    // 3. Multi-core GDB RSP over LiveSwdEngine -> LiveDebugTarget -> compiled ra8_mram.bin vFlashWrite.
    var sim_d2 = sim.FullStackSim.init(.ra8d2);
    var eng = try LiveSwdEngine.attach(sim_d2.swdWire(), .{ .speed_khz = 1000 });
    defer eng.detach();
    try std.testing.expectEqual(@as(u8, 2), eng.dual.coreCount());
    var live_gdb = eng.makeGdbTarget(.ra8d2, .{});
    var gdb_io = gdb.server.MockByteStream{};
    try gdb_io.feedPacket("QStartNoAckMode");
    try gdb_io.feedPacket("qfThreadInfo");
    try gdb_io.feedPacket("vFlashWrite:2e076a0:\x01\x02\x03\x04"); // GP-OTP refused (E0D)
    try gdb_io.feedPacket("vFlashWrite:2000000:\xde\xad\xbe\xef");
    try gdb_io.feedPacket("vFlashDone");
    try gdb_io.feedPacket("D");
    try gdb.server.serveConnection(alloc, gdb_io.stream(), live_gdb.debugTarget(), .{});
    try std.testing.expect(std.mem.indexOf(u8, gdb_io.sent(), "$m1,2#") != null);
    try std.testing.expect(std.mem.indexOf(u8, gdb_io.sent(), "$E0D#") != null);
    try std.testing.expectEqualSlices(u8, &.{ 0xDE, 0xAD, 0xBE, 0xEF }, sim_d2.readNv(0, 4));

    // 3. ROM boot over MockRom -> BootSession (RA4T1 SCI UART).
    var mock_rom = boot.mock_rom.MockRom.init(.ra4t1_flash, .sci_uart);
    var bs = boot.BootSession.init(mock_rom.stream(), .sci_uart, .default_safe);
    try bs.handshake();
    try bs.inquiry();
    const rep = try bs.inspectDlmAndIdau();
    try std.testing.expectEqual(boot.DlmState.ssd, rep.dlm_state);
    try std.testing.expectError(error.OptionMemoryBlocked, bs.write(0x0100_A100, &.{0x00}));
}

test "full-stack E2E: RA8P1 health/dual-core --core 1, fault-dump, nsrst/connect-under-reset, RTT stream/send, SWO, OSPI-B" {
    const alloc = std.testing.allocator;
    var target_sim = sim.FullStackSim.init(.ra8p1);
    target_sim.cores[0].regs[15] = 0x0200_2040;
    target_sim.cores[0].cfsr = (1 << 9) | (1 << 15); // PRECISERR | BFARVALID
    target_sim.cores[0].bfar = 0x4001_E000;
    target_sim.cores[0].hfsr = 1 << 30;
    target_sim.cores[1].regs[15] = 0x0208_0100;

    const ospi_payload = [_]u8{ 0x5A, 0xA5, 0x13, 0x37, 0xDE, 0xAD, 0xC0, 0xDE };
    const ospi_elf = try image.elf.buildTestElf(alloc, 0x9000_0000, &ospi_payload, null, 0);
    defer alloc.free(ospi_elf);

    var adapter = SimCliAdapter{
        .probe = transport.ProbeInfo.init(.jlink_ob_usb, 0x1366, 0x1024, "001086567198", "J-Link OB-RA4M2"),
        .wire = target_sim.swdWire(),
        .sim_ref = &target_sim,
        .file_path = "ospi_assets.elf",
        .file_bytes = ospi_elf,
    };

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    var err_w: std.Io.Writer.Allocating = .init(alloc);
    defer err_w.deinit();

    // 1. RA8P1 info on CPU0 and CPU1 (`--core 1`).
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "info", "--target", "ra8p1", "--core", "0", "--json" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"target\":\"ra8p1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"core\":0") != null);

    out.clearRetainingCapacity();
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "info", "--target", "ra8p1", "--core", "1", "--json" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"core\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"PASS\"") != null);

    // 2. fault-dump --core all --json reads CPU0 & CPU1 regs and decodes fault bits.
    out.clearRetainingCapacity();
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "fault-dump", "--target", "ra8p1", "--core", "all", "--json" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"FAULT\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"core_count\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "PRECISERR") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "BFARVALID") != null);

    // 3. --reset-mode nsrst and connect-under-reset drive wire setReset.
    out.clearRetainingCapacity();
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "reset", "--halt", "--reset-mode", "nsrst", "--json" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expect(target_sim.reset_pulses >= 1);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"mode\":\"nsrst\"") != null);

    out.clearRetainingCapacity();
    const pulses_before = target_sim.reset_pulses;
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "reset", "--halt", "--reset-mode", "connect-under-reset", "--json" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expect(target_sim.reset_pulses > pulses_before);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"mode\":\"connect-under-reset\"") != null);

    // 4. RTT --stream + --send down-channel write over FullStackSim.
    var rtt_ram = rtt.MockRam{ .base = target.ra8p1.sram_work_area.base, .bytes = &target_sim.sram };
    try rtt_ram.writeSlice(0x2200_3200, "STREAM_OK\n");
    try rtt_ram.installBlock(
        0x2200_3100,
        .{ .buf_ptr = 0x2200_3200, .size = 128, .wr_off = 10, .rd_off = 0 },
        .{ .buf_ptr = 0x2200_3300, .size = 64, .wr_off = 0, .rd_off = 0 },
    );
    out.clearRetainingCapacity();
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "rtt", "--target", "ra8p1", "--addr", "0x22003100", "--send", "cmd\n", "--stream", "--until", "STREAM_OK" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expectEqualStrings("STREAM_OK\n", out.written());
    try std.testing.expectEqualStrings("cmd\n", target_sim.sram[0x3300..0x3304]);

    // 5. SWO TPIU/ITM setup and stimulus port 0 decode over FullStackSim.
    var pkt: [5]u8 = undefined;
    for ("ITM_OK\n") |ch| {
        target_sim.feedSwo(swd.swo.encodeStimulusPacket(0, &.{ch}, &pkt));
    }
    out.clearRetainingCapacity();
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "swo", "--target", "ra8p1", "--baud", "2000000", "--until", "ITM_OK", "--json" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"status\":\"MATCHED\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "ITM_OK") != null);
    try std.testing.expectEqual(@as(u32, 239), target_sim.cores[0].tpiu_acpr);

    // 6. OSPI-B external NOR flash + verify via compiled Thumb-2 ra8_ospi_b.bin.
    out.clearRetainingCapacity();
    try std.testing.expectEqual(
        cli.ExitCode.ok,
        cli.run(alloc, &.{ "flash", "ospi_assets.elf", "--target", "ra8p1", "--json" }, adapter.cliSession(), "0.1.4", "linux", &out.writer, &err_w.writer),
    );
    try std.testing.expectEqualSlices(u8, &ospi_payload, target_sim.readOspi(0, ospi_payload.len));
}
