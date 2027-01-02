//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Full-stack deterministic target & wire simulator (`FullStackSim`) with
//! contiguous SRAM and non-volatile storage, dual-core CM85/CM33 registers,
//! Thumb-2 SRAM loader execution hook, and wire adapters for both CMSIS-DAP v2
//! and raw J-Link OB USB (`EMU_CMD_HW_JTAG3`) packet protocols.

const std = @import("std");
const loaders = @import("../loaders/root.zig");
const swd = @import("../swd/root.zig");
const target = @import("../target.zig");
const transport = @import("../transport.zig");

const flm = loaders.flm_abi;

/// Simulated Cortex-M core state attached to one MEM-AP.
pub const SimCore = struct {
    present: bool = false,
    cpuid: u32 = 0,
    dhcsr: u32 = 1 << 16, // S_REGRDY
    demcr: u32 = 0,
    dcrsr: u32 = 0,
    dcrdr: u32 = 0,
    ccr: u32 = 0,
    shcsr: u32 = 0,
    cfsr: u32 = 0,
    hfsr: u32 = 0,
    dfsr: u32 = 0,
    mmfar: u32 = 0,
    bfar: u32 = 0,
    afsr: u32 = 0,
    cpacr: u32 = 0,
    tpiu_acpr: u32 = 0,
    tpiu_sppr: u32 = 0,
    itm_tcr: u32 = 0,
    itm_ter0: u32 = 0,
    fpb_ctrl: u32 = (1 << 28) | (6 << 4),
    fpb_comp: [8]u32 = @splat(0),
    dwt_ctrl: u32 = 4 << 28,
    dwt_comp: [4]u32 = @splat(0),
    dwt_func: [4]u32 = @splat(0),
    regs: [128]u32 = @splat(0),
    csw: u32 = 0x2300_0002,
    tar: u32 = 0,
};

/// Contiguous target simulator backing end-to-end M0..M6 integration tests.
pub const FullStackSim = struct {
    device: target.DeviceId,
    info: target.TargetInfo,
    dpidr: u32 = swd.types.expected_swdp_dpidr,
    ctrl_stat: u32 = 0,
    select_reg: u32 = 0,
    rdbuff: u32 = 0,
    vtref_mv: u16 = 3310,
    connected: bool = false,
    cores: [2]SimCore = .{ .{}, .{} },
    sram: [16 * 1024]u8 = @splat(0),
    nv: [16 * 1024]u8 = @splat(0xFF),
    ospi: [8 * 1024]u8 = @splat(0xFF),
    pnr: [16]u8 = @splat(' '),
    lpscr: u8 = 0x05,
    prcr_unlocked: bool = false,
    lpscr_clears: u32 = 0,
    loader_calls: u32 = 0,
    loader_erases: u32 = 0,
    loader_programs: u32 = 0,
    reset_asserted: bool = false,
    reset_pulses: u32 = 0,
    swo_active: bool = false,
    swo_baud: u32 = 0,
    swo_buf: [512]u8 = @splat(0),
    swo_head: usize = 0,
    swo_tail: usize = 0,

    pub fn init(device: target.DeviceId) FullStackSim {
        const info = target.forDevice(device);
        var sim = FullStackSim{ .device = device, .info = info };
        sim.cores[0] = .{ .present = true, .cpuid = info.cpu0_cpuid };
        if (info.cpu1_cpuid) |c1| {
            sim.cores[1] = .{ .present = true, .cpuid = c1 };
        }
        const n = @min(sim.pnr.len, info.part_number.len);
        @memcpy(sim.pnr[0..n], info.part_number[0..n]);
        return sim;
    }

    pub fn swdWire(self: *FullStackSim) transport.SwdWire {
        return .{
            .ptr = self,
            .vtable = &.{
                .connect = wireConnect,
                .disconnect = wireDisconnect,
                .setClockHz = wireSetClock,
                .swjSequence = wireSwj,
                .transfer = wireTransfer,
                .setReset = wireSetReset,
                .readVtrefMv = wireVtref,
                .startSwo = wireStartSwo,
                .stopSwo = wireStopSwo,
                .readSwo = wireReadSwo,
            },
        };
    }

    pub fn readNv(self: *const FullStackSim, offset: usize, len: usize) []const u8 {
        return self.nv[offset .. offset + len];
    }

    pub fn writeSram(self: *FullStackSim, offset: usize, data: []const u8) void {
        @memcpy(self.sram[offset .. offset + data.len], data);
    }

    pub fn readOspi(self: *const FullStackSim, offset: usize, len: usize) []const u8 {
        return self.ospi[offset .. offset + len];
    }

    pub fn feedSwo(self: *FullStackSim, bytes: []const u8) void {
        const take = @min(bytes.len, self.swo_buf.len - self.swo_tail);
        @memcpy(self.swo_buf[self.swo_tail .. self.swo_tail + take], bytes[0..take]);
        self.swo_tail += take;
    }

    fn wireConnect(ptr: *anyopaque, _: u32) swd.types.SwdError!void {
        @as(*FullStackSim, @ptrCast(@alignCast(ptr))).connected = true;
    }
    fn wireDisconnect(ptr: *anyopaque) void {
        @as(*FullStackSim, @ptrCast(@alignCast(ptr))).connected = false;
    }
    fn wireSetClock(_: *anyopaque, hz: u32) swd.types.SwdError!u32 {
        return hz;
    }
    fn wireSwj(_: *anyopaque, _: u16, _: []const u8) swd.types.SwdError!void {}
    fn wireSetReset(ptr: *anyopaque, asserted: bool) swd.types.SwdError!void {
        const self: *FullStackSim = @ptrCast(@alignCast(ptr));
        if (asserted and !self.reset_asserted) self.reset_pulses += 1;
        if (!asserted and self.reset_asserted) {
            if ((self.cores[0].demcr & 1) != 0) {
                self.cores[0].dhcsr |= (1 << 17) | (1 << 16);
            } else {
                self.cores[0].dhcsr &= ~@as(u32, 1 << 17);
            }
        }
        self.reset_asserted = asserted;
    }
    fn wireVtref(ptr: *anyopaque) swd.types.SwdError!?u16 {
        return @as(*FullStackSim, @ptrCast(@alignCast(ptr))).vtref_mv;
    }
    fn wireStartSwo(ptr: *anyopaque, baud_hz: u32) swd.types.SwdError!u32 {
        const self: *FullStackSim = @ptrCast(@alignCast(ptr));
        self.swo_active = true;
        self.swo_baud = baud_hz;
        return baud_hz;
    }
    fn wireStopSwo(ptr: *anyopaque) void {
        @as(*FullStackSim, @ptrCast(@alignCast(ptr))).swo_active = false;
    }
    fn wireReadSwo(ptr: *anyopaque, out: []u8, _: u32) swd.types.SwdError!usize {
        const self: *FullStackSim = @ptrCast(@alignCast(ptr));
        if (!self.swo_active) return error.Disconnected;
        const avail = self.swo_tail - self.swo_head;
        if (avail == 0) return 0;
        const take = @min(avail, out.len);
        @memcpy(out[0..take], self.swo_buf[self.swo_head .. self.swo_head + take]);
        self.swo_head += take;
        return take;
    }

    pub fn transfer(self: *FullStackSim, req: swd.types.TransferRequest) swd.types.SwdError!u32 {
        if (!self.connected) return error.Disconnected;
        return if (req.port == .dp) self.handleDp(req) else self.handleAp(req);
    }

    fn wireTransfer(ptr: *anyopaque, req: swd.types.TransferRequest) swd.types.SwdError!u32 {
        return @as(*FullStackSim, @ptrCast(@alignCast(ptr))).transfer(req);
    }

    fn handleDp(self: *FullStackSim, req: swd.types.TransferRequest) u32 {
        if (req.dir == .read) {
            return switch (req.addr) {
                0x0 => self.dpidr,
                0x4 => self.ctrl_stat,
                0xC => self.rdbuff,
                else => 0,
            };
        }
        switch (req.addr) {
            0x4 => {
                self.ctrl_stat = req.wdata;
                if ((req.wdata & 0x5000_0000) == 0x5000_0000) self.ctrl_stat |= 0xA000_0000;
            },
            0x8 => self.select_reg = req.wdata,
            else => {},
        }
        return 0;
    }

    fn handleAp(self: *FullStackSim, req: swd.types.TransferRequest) u32 {
        const sel: swd.types.Select = @bitCast(self.select_reg);
        const prev = self.rdbuff;
        if (sel.apsel >= self.cores.len or !self.cores[sel.apsel].present) {
            if (req.dir == .read) self.rdbuff = 0;
            return prev;
        }
        const reg_off: u8 = (@as(u8, sel.apbanksel) << 4) | req.addr;
        const core = &self.cores[sel.apsel];
        if (req.dir == .read) {
            self.rdbuff = switch (reg_off) {
                swd.types.mem_ap.csw => core.csw,
                swd.types.mem_ap.tar => core.tar,
                swd.types.mem_ap.drw => self.readBusWord(sel.apsel, core),
                swd.types.mem_ap.idr => 0x8477_0001,
                else => 0,
            };
            return prev;
        }
        switch (reg_off) {
            swd.types.mem_ap.csw => core.csw = req.wdata,
            swd.types.mem_ap.tar => core.tar = req.wdata,
            swd.types.mem_ap.drw => self.writeBusWord(sel.apsel, core, req.wdata),
            else => {},
        }
        return 0;
    }

    fn readBusWord(self: *FullStackSim, ap_idx: u8, core: *SimCore) u32 {
        const addr = core.tar & ~@as(u32, 3);
        const val = self.readWordAt(ap_idx, addr);
        advanceTar(core);
        return val;
    }

    fn writeBusWord(self: *FullStackSim, ap_idx: u8, core: *SimCore, raw: u32) void {
        const size_code: u2 = @truncate(core.csw & 0x3);
        const addr = core.tar;
        if (addr == self.info.sysc_prcr and size_code == 1) {
            const sh: u5 = @intCast((addr & 2) * 8);
            const v: u16 = @truncate(raw >> sh);
            self.prcr_unlocked = (v == 0xA502 or v == 0xA503);
            advanceTar(core);
            return;
        }
        if (self.info.sysc_lpscr) |lpscr_addr| {
            if (addr == lpscr_addr and size_code == 0) {
                const sh: u5 = @intCast((addr & 3) * 8);
                const b: u8 = @truncate(raw >> sh);
                if (self.prcr_unlocked and b == 0) {
                    self.lpscr = 0;
                    self.lpscr_clears += 1;
                }
                advanceTar(core);
                return;
            }
        }
        if (addr >= 0xE000_0000) {
            self.writeCoreReg(ap_idx, addr & ~@as(u32, 3), raw);
            advanceTar(core);
            return;
        }
        self.writeMemWithLane(addr, size_code, raw);
        advanceTar(core);
    }

    fn readWordAt(self: *FullStackSim, ap_idx: u8, word_addr: u32) u32 {
        const core = &self.cores[ap_idx];
        if (word_addr >= 0xE000_0000) {
            return switch (word_addr) {
                swd.cortex_m.reg_cpuid => core.cpuid,
                swd.cortex_m.reg_dhcsr => core.dhcsr,
                swd.cortex_m.reg_dcrsr => core.dcrsr,
                swd.cortex_m.reg_dcrdr => core.dcrdr,
                swd.cortex_m.reg_demcr => core.demcr,
                swd.cortex_m.reg_ccr => core.ccr,
                0xE000_ED24 => core.shcsr,
                0xE000_ED28 => core.cfsr,
                0xE000_ED2C => core.hfsr,
                0xE000_ED30 => core.dfsr,
                0xE000_ED34 => core.mmfar,
                0xE000_ED38 => core.bfar,
                0xE000_ED3C => core.afsr,
                0xE000_ED88 => core.cpacr,
                0xE004_0010 => core.tpiu_acpr,
                0xE004_00F0 => core.tpiu_sppr,
                0xE000_0E00 => core.itm_ter0,
                0xE000_0E80 => core.itm_tcr,
                0xE000_2000 => core.fpb_ctrl,
                0xE000_1000 => core.dwt_ctrl,
                else => 0,
            };
        }
        if (word_addr >= self.info.pnr_addr and word_addr + 4 <= self.info.pnr_addr + 16) {
            const off = word_addr - self.info.pnr_addr;
            return std.mem.readInt(u32, self.pnr[off..][0..4], .little);
        }
        if (self.memSlice(word_addr, 4)) |s| return std.mem.readInt(u32, s[0..4], .little);
        return 0;
    }

    fn writeCoreReg(self: *FullStackSim, ap_idx: u8, word_addr: u32, raw: u32) void {
        const core = &self.cores[ap_idx];
        switch (word_addr) {
            swd.cortex_m.reg_dhcsr => {
                if ((raw >> 16) != 0xA05F) return;
                const prev_halt = (core.dhcsr & (1 << 17)) != 0;
                const want_halt = (raw & 0x3) == 0x3 or (raw & 0x5) == 0x5;
                core.dhcsr = (raw & 0xF) | (1 << 16) | (if (want_halt) @as(u32, 1 << 17) else 0);
                if (ap_idx == 0 and prev_halt and !want_halt) self.maybeRunLoader(core);
            },
            swd.cortex_m.reg_dcrdr => core.dcrdr = raw,
            swd.cortex_m.reg_dcrsr => {
                core.dcrsr = raw;
                const sel = raw & 0x7F;
                if ((raw & (1 << 16)) != 0) {
                    core.regs[sel] = core.dcrdr;
                } else {
                    core.dcrdr = core.regs[sel];
                }
            },
            swd.cortex_m.reg_demcr => core.demcr = raw,
            swd.cortex_m.reg_aircr => {
                if ((raw >> 16) == 0x05FA and (raw & 4) != 0 and (core.demcr & 1) != 0) {
                    core.dhcsr |= (1 << 17) | (1 << 16);
                }
            },
            0xE004_0010 => core.tpiu_acpr = raw,
            0xE004_00F0 => core.tpiu_sppr = raw,
            0xE000_0E00 => core.itm_ter0 = raw,
            0xE000_0E80 => core.itm_tcr = raw,
            else => {
                if (word_addr >= 0xE000_2008 and word_addr < 0xE000_2028) {
                    core.fpb_comp[(word_addr - 0xE000_2008) / 4] = raw;
                } else if (word_addr >= 0xE000_1020 and word_addr < 0xE000_1060) {
                    const slot = (word_addr - 0xE000_1020) / 0x10;
                    if ((word_addr & 0xF) == 0) core.dwt_comp[slot] = raw;
                    if ((word_addr & 0xF) == 8) core.dwt_func[slot] = raw;
                }
            },
        }
    }

    fn maybeRunLoader(self: *FullStackSim, core: *SimCore) void {
        const base = self.info.sram_work_area.base;
        if (!std.mem.eql(u8, self.sram[0..4], &flm.trampoline_bytes)) return;
        const pc = core.regs[15] & ~@as(u32, 1);
        if (pc < base + flm.TableOffset.init or pc > base + flm.TableOffset.verify) return;

        self.loader_calls += 1;
        const off = pc - base;
        var ret: u32 = flm.Status.ok;
        if (off == flm.TableOffset.erase_sector) {
            self.loader_erases += 1;
            const sec = @import("loader_bridge.zig").sectorSizeFor(self.device, core.regs[0]);
            if (self.nvSlice(core.regs[0], sec)) |dst| {
                @memset(dst, 0xFF);
            } else if (self.ospiSlice(core.regs[0], sec)) |dst| {
                @memset(dst, 0xFF);
            }
        } else if (off == flm.TableOffset.program_page) {
            self.loader_programs += 1;
            const dst = self.nvSlice(core.regs[0], core.regs[1]) orelse self.ospiSlice(core.regs[0], core.regs[1]);
            const src = self.sramSlice(core.regs[2], core.regs[1]);
            if (dst != null and src != null) {
                @memcpy(dst.?, src.?);
            } else {
                ret = flm.Status.err_out_of_range;
            }
        } else if (off == flm.TableOffset.verify) {
            ret = core.regs[0] +% core.regs[1];
        }
        core.regs[0] = ret;
        core.regs[15] = base + flm.TableOffset.trampoline;
        core.dhcsr |= (1 << 17) | (1 << 16);
    }

    fn writeMemWithLane(self: *FullStackSim, addr: u32, size_code: u2, raw: u32) void {
        const len: usize = switch (size_code) {
            0 => 1,
            1 => 2,
            else => 4,
        };
        const dst = self.memSlice(addr, len) orelse return;
        switch (size_code) {
            0 => {
                const sh: u5 = @intCast((addr & 3) * 8);
                dst[0] = @truncate(raw >> sh);
            },
            1 => {
                const sh: u5 = @intCast((addr & 2) * 8);
                std.mem.writeInt(u16, dst[0..2], @truncate(raw >> sh), .little);
            },
            else => std.mem.writeInt(u32, dst[0..4], raw, .little),
        }
    }

    fn memSlice(self: *FullStackSim, addr: u32, len: usize) ?[]u8 {
        if (self.sramSlice(addr, len)) |s| return s;
        if (self.nvSlice(addr, len)) |n| return n;
        return self.ospiSlice(addr, len);
    }

    fn ospiSlice(self: *FullStackSim, addr: u32, len: usize) ?[]u8 {
        const base: u32 = loaders.ra8_ospi_b.ospi_cs1_base;
        if (addr < base) return null;
        const off: usize = @intCast(addr - base);
        if (off + len > self.ospi.len) return null;
        return self.ospi[off .. off + len];
    }

    fn sramSlice(self: *FullStackSim, addr: u32, len: usize) ?[]u8 {
        const base = self.info.sram_work_area.base;
        if (addr < base) return null;
        const off: usize = @intCast(addr - base);
        if (off + len > self.sram.len) return null;
        return self.sram[off .. off + len];
    }

    fn nvSlice(self: *FullStackSim, addr: u32, len: usize) ?[]u8 {
        const base = self.info.code_nv.base;
        if (addr < base) return null;
        const off: usize = @intCast(addr - base);
        if (off + len > self.nv.len) return null;
        return self.nv[off .. off + len];
    }
};

fn advanceTar(core: *SimCore) void {
    if (((core.csw >> 4) & 0x3) == 0) return;
    const step: u32 = switch (core.csw & 0x3) {
        0 => 1,
        1 => 2,
        else => 4,
    };
    core.tar = (core.tar & ~@as(u32, 0x3FF)) | ((core.tar +% step) & 0x3FF);
}

/// Interactive CMSIS-DAP v2 packet responder backed by `FullStackSim`.
pub const SimCmsisDapResponder = @import("sim_jlink.zig").SimCmsisDapResponder;

test "FullStackSim exposes contiguous SRAM, NV, and dual-core SWD bus" {
    var sim = FullStackSim.init(.ra8d2);
    var dp = swd.DebugPort.init(sim.swdWire());
    const dpidr = try dp.connect(1_000_000, false);
    try std.testing.expectEqual(swd.types.expected_swdp_dpidr, dpidr.toRaw());
    var mem = swd.MemAp.init(&dp, .{ .v1 = 0 });
    try std.testing.expectEqual(target.ra8d2.cpu0_cpuid, try mem.read32(swd.cortex_m.reg_cpuid));
}
