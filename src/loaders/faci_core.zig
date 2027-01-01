//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Shared freestanding Renesas FACI Flash sequencer engine parameterized by MCU
//! Code/Data Flash geometry (`RA8E1` and `RA4T1`). Strictly refuses Option Flash
//! and factory read-only addresses before issuing any FACI write.

const std = @import("std");
const flm = @import("flm_abi.zig");
const mmio = @import("mmio.zig");

const Bus = mmio.Bus;

pub const default_faci_cmd_addr: u32 = 0x407E_0000;
pub const default_faci_reg_base: u32 = 0x407F_E000;
pub const default_fwepror_addr: u32 = 0x4001_E416;

pub const RegOff = struct {
    pub const fastat: u32 = 0x10;
    pub const fsaddr: u32 = 0x30;
    pub const feaddr: u32 = 0x34;
    pub const fmeprot: u32 = 0x44;
    pub const fstatr: u32 = 0x80;
    pub const fentryr: u32 = 0x84;
    pub const fpckar: u32 = 0xE4;
};

pub const Reg = struct {
    pub const fastat: u32 = default_faci_reg_base + RegOff.fastat;
    pub const fsaddr: u32 = default_faci_reg_base + RegOff.fsaddr;
    pub const feaddr: u32 = default_faci_reg_base + RegOff.feaddr;
    pub const fmeprot: u32 = default_faci_reg_base + RegOff.fmeprot;
    pub const fstatr: u32 = default_faci_reg_base + RegOff.fstatr;
    pub const fentryr: u32 = default_faci_reg_base + RegOff.fentryr;
    pub const fpckar: u32 = default_faci_reg_base + RegOff.fpckar;
};

pub const Cmd = struct {
    pub const block_erase: u8 = 0x20;
    pub const program: u8 = 0xE8;
    pub const status_clear: u8 = 0x50;
    pub const forced_stop: u8 = 0xB3;
    pub const confirm: u8 = 0xD0;
};

pub const fmeprot_unlock: u16 = 0xD900;
pub const fmeprot_lock: u16 = 0xD901;
pub const fwepror_permit: u8 = 0x01;
pub const fwepror_prohibit: u8 = 0x02;
pub const fentryr_read: u16 = 0xAA00;
pub const fentryr_code_pe: u16 = 0xAA01;
pub const fentryr_data_pe: u16 = 0xAA80;
pub const fentryr_pe_mask: u16 = 0x0081;
pub const fpckar_key: u16 = 0x1E00;

pub const fastat_cmdlk: u8 = 0x10;
pub const fstatr_frdy: u32 = 0x0000_8000;
pub const fstatr_err_mask: u32 = 0x00F0_7040;

const scb_ccr_addr: u32 = 0xE000_ED14;
const scb_ctr_addr: u32 = 0xE000_ED7C;
const scb_iciallu_addr: u32 = 0xE000_EF50;
const scb_dcimvac_addr: u32 = 0xE000_EF5C;
const scb_ccr_dc_bit: u32 = 1 << 16;
const scb_ccr_ic_bit: u32 = 1 << 17;

pub const poll_limit: u32 = 0x0010_0000;
pub const mode_poll_limit: u32 = 0x0001_0000;

pub const Region = enum { code, data };

pub const Config = struct {
    cmd_addr: u32 = default_faci_cmd_addr,
    reg_base: u32 = default_faci_reg_base,
    fwepror_addr: u32 = default_fwepror_addr,
    code_base: u32,
    code_size: u32,
    code_low_limit: u32,
    code_low_block_size: u32 = 0x2000,
    code_high_block_size: u32 = 0x8000,
    code_write_size: u32 = 128,
    data_base: u32,
    data_size: u32,
    data_block_size: u32 = 64,
    data_write_size: u32 = 4,
    default_fclk_mhz: u8 = 60,
    has_cache_maint: bool,
};

pub fn classifyRange(comptime cfg: Config, adr: u32, len: u32) ?Region {
    if (len == 0) return null;
    const end_excl: u64 = @as(u64, adr) + @as(u64, len);
    const code_lo: u64 = cfg.code_base;
    if (adr >= code_lo and end_excl <= code_lo + cfg.code_size) return .code;
    const data_lo: u64 = cfg.data_base;
    if (adr >= data_lo and end_excl <= data_lo + cfg.data_size) return .data;
    return null;
}

pub fn sectorSizeAt(comptime cfg: Config, adr: u32) ?u32 {
    const region = classifyRange(cfg, adr, 1) orelse return null;
    return switch (region) {
        .code => blk: {
            const rel = adr - cfg.code_base;
            const blk_sz = if (rel < cfg.code_low_limit) cfg.code_low_block_size else cfg.code_high_block_size;
            if ((rel & (blk_sz - 1)) != 0) break :blk null;
            break :blk blk_sz;
        },
        .data => blk: {
            const rel = adr - cfg.data_base;
            if ((rel & (cfg.data_block_size - 1)) != 0) break :blk null;
            break :blk cfg.data_block_size;
        },
    };
}

fn waitFrdy(comptime cfg: Config, limit: u32) u32 {
    var i: u32 = 0;
    while (i < limit) : (i += 1) {
        if ((Bus.read32(cfg.reg_base + RegOff.fstatr) & fstatr_frdy) != 0) return flm.Status.ok;
    }
    return flm.Status.err_timeout;
}

fn clearErrors(comptime cfg: Config) u32 {
    if ((Bus.read8(cfg.reg_base + RegOff.fastat) & fastat_cmdlk) != 0) {
        Bus.write8(cfg.cmd_addr, Cmd.status_clear);
        if (waitFrdy(cfg, mode_poll_limit) != flm.Status.ok) {
            Bus.write8(cfg.cmd_addr, Cmd.forced_stop);
            return waitFrdy(cfg, mode_poll_limit);
        }
    }
    return flm.Status.ok;
}

fn enterMode(comptime cfg: Config, mode_cmd: u16, expect_bits: u16) u32 {
    Bus.write16(cfg.reg_base + RegOff.fentryr, mode_cmd);
    var i: u32 = 0;
    while (i < mode_poll_limit) : (i += 1) {
        if ((Bus.read16(cfg.reg_base + RegOff.fentryr) & fentryr_pe_mask) == expect_bits) return flm.Status.ok;
    }
    return flm.Status.err_timeout;
}

fn exitPeMode(comptime cfg: Config) u32 {
    _ = waitFrdy(cfg, mode_poll_limit);
    if ((Bus.read8(cfg.reg_base + RegOff.fastat) & fastat_cmdlk) != 0) {
        Bus.write8(cfg.cmd_addr, Cmd.forced_stop);
        _ = waitFrdy(cfg, mode_poll_limit);
        Bus.write8(cfg.cmd_addr, Cmd.status_clear);
        _ = waitFrdy(cfg, mode_poll_limit);
    }
    const err = enterMode(cfg, fentryr_read, 0);
    Bus.write16(cfg.reg_base + RegOff.fmeprot, fmeprot_lock);
    Bus.write8(cfg.fwepror_addr, fwepror_prohibit);
    return err;
}

fn enterPeMode(comptime cfg: Config, region: Region) u32 {
    Bus.write8(cfg.fwepror_addr, fwepror_permit);
    if (region == .code) {
        Bus.write16(cfg.reg_base + RegOff.fmeprot, fmeprot_unlock);
        const err = enterMode(cfg, fentryr_code_pe, 0x0001);
        if (err != flm.Status.ok) return err;
        Bus.write16(cfg.reg_base + RegOff.fmeprot, fmeprot_unlock);
    } else {
        const err = enterMode(cfg, fentryr_data_pe, 0x0080);
        if (err != flm.Status.ok) return err;
    }
    return clearErrors(cfg);
}

fn invalidateCaches(comptime has_cache_maint: bool, adr: u32, len: u32) void {
    if (comptime !has_cache_maint) {
        Bus.dsb();
        Bus.isb();
        return;
    }
    const ccr = Bus.read32(scb_ccr_addr);
    if ((ccr & scb_ccr_dc_bit) != 0 and len > 0) {
        const ctr = Bus.read32(scb_ctr_addr);
        const dminline: u5 = @truncate((ctr >> 16) & 0x0F);
        const line: u32 = @as(u32, 4) << dminline;
        var cur: u32 = adr & ~(line - 1);
        const end_excl: u64 = @as(u64, adr) + @as(u64, len);
        Bus.dsb();
        while (@as(u64, cur) < end_excl) : (cur +%= line) Bus.write32(scb_dcimvac_addr, cur);
        Bus.dsb();
    }
    if ((ccr & scb_ccr_ic_bit) != 0) {
        Bus.dsb();
        Bus.write32(scb_iciallu_addr, 0);
        Bus.dsb();
        Bus.isb();
    }
}

fn checkStatusAndRecover(comptime cfg: Config) u32 {
    const st = Bus.read32(cfg.reg_base + RegOff.fstatr);
    const fa = Bus.read8(cfg.reg_base + RegOff.fastat);
    if ((st & fstatr_err_mask) != 0 or (fa & fastat_cmdlk) != 0) {
        Bus.write8(cfg.cmd_addr, Cmd.forced_stop);
        _ = waitFrdy(cfg, mode_poll_limit);
        Bus.write8(cfg.cmd_addr, Cmd.status_clear);
        _ = waitFrdy(cfg, mode_poll_limit);
        return flm.Status.err_hw_fault;
    }
    return flm.Status.ok;
}

pub fn init(comptime cfg: Config, adr: u32, clk: u32, fnc: u32) u32 {
    _ = adr;
    _ = fnc;
    const exit_err = exitPeMode(cfg);
    if (exit_err != flm.Status.ok) return exit_err;
    const mhz: u16 = if (clk == 0) cfg.default_fclk_mhz else @intCast(@min(@max(clk / 1_000_000, 1), 60));
    Bus.write16(cfg.reg_base + RegOff.fpckar, fpckar_key | mhz);
    return flm.Status.ok;
}

pub fn uninit(comptime cfg: Config, fnc: u32) u32 {
    _ = fnc;
    const err = exitPeMode(cfg);
    invalidateCaches(cfg.has_cache_maint, cfg.code_base, 0);
    return err;
}

pub fn eraseSector(comptime cfg: Config, adr: u32) u32 {
    const region = classifyRange(cfg, adr, 1) orelse return flm.Status.err_out_of_range;
    const blk_sz = sectorSizeAt(cfg, adr) orelse return flm.Status.err_alignment;
    const irq = Bus.irqDisable();
    defer Bus.irqRestore(irq);
    const enter_err = enterPeMode(cfg, region);
    if (enter_err != flm.Status.ok) return enter_err;
    Bus.write32(cfg.reg_base + RegOff.fsaddr, adr);
    Bus.write8(cfg.cmd_addr, Cmd.block_erase);
    Bus.write8(cfg.cmd_addr, Cmd.confirm);
    const wait_err = waitFrdy(cfg, poll_limit);
    const st_err = if (wait_err == flm.Status.ok) checkStatusAndRecover(cfg) else wait_err;
    const exit_err = exitPeMode(cfg);
    if (region == .code) invalidateCaches(cfg.has_cache_maint, adr, blk_sz);
    return if (st_err != flm.Status.ok) st_err else exit_err;
}

pub fn programPage(comptime cfg: Config, adr: u32, sz: u32, buf: [*]const u8) u32 {
    const region = classifyRange(cfg, adr, sz) orelse return flm.Status.err_out_of_range;
    const unit: u32 = if (region == .code) cfg.code_write_size else cfg.data_write_size;
    if ((adr & (unit - 1)) != 0 or (sz & (unit - 1)) != 0) return flm.Status.err_alignment;
    const irq = Bus.irqDisable();
    defer Bus.irqRestore(irq);
    const enter_err = enterPeMode(cfg, region);
    if (enter_err != flm.Status.ok) return enter_err;
    const count_hw: u8 = @intCast(unit / 2);
    var off: u32 = 0;
    var prog_err: u32 = flm.Status.ok;
    while (off < sz) : (off += unit) {
        Bus.write32(cfg.reg_base + RegOff.fsaddr, adr + off);
        Bus.write8(cfg.cmd_addr, Cmd.program);
        Bus.write8(cfg.cmd_addr, count_hw);
        var hw: u32 = 0;
        while (hw < count_hw) : (hw += 1) {
            const idx = off + hw * 2;
            Bus.write16(cfg.cmd_addr, @as(u16, buf[idx]) | (@as(u16, buf[idx + 1]) << 8));
        }
        Bus.write8(cfg.cmd_addr, Cmd.confirm);
        const w_err = waitFrdy(cfg, poll_limit);
        prog_err = if (w_err == flm.Status.ok) checkStatusAndRecover(cfg) else w_err;
        if (prog_err != flm.Status.ok) break;
    }
    const exit_err = exitPeMode(cfg);
    if (region == .code) invalidateCaches(cfg.has_cache_maint, adr, sz);
    return if (prog_err != flm.Status.ok) prog_err else exit_err;
}

pub fn verify(comptime cfg: Config, adr: u32, sz: u32, buf: [*]const u8) u32 {
    if (classifyRange(cfg, adr, sz) == null) return flm.verify_invalid_arg;
    var i: u32 = 0;
    while (i < sz) : (i += 1) {
        if (Bus.read8(adr + i) != buf[i]) return adr + i;
    }
    return adr + sz;
}

/// Host test FACI peripheral simulator wired into `mmio.MockBus.write_hook`.
pub const MockFaci = struct {
    cmd_addr: u32 = default_faci_cmd_addr,
    reg_base: u32 = default_faci_reg_base,
    phase: enum { idle, prog_count, prog_data, confirm_prog, confirm_erase } = .idle,
    fentryr: u16 = 0,
    fmeprot: u16 = 1,
    fsaddr: u32 = 0,
    prog_expected: u16 = 0,
    prog_filled: u16 = 0,
    prog_buf: [128]u8 = @splat(0xFF),
    code_base: u32,
    code_low_limit: u32,
    data_base: u32,
    inject_error: bool = false,
    erases: u32 = 0,
    programs: u32 = 0,

    pub fn install(self: *MockFaci, bus: *mmio.MockBus) void {
        bus.user_ctx = self;
        bus.write_hook = onWrite;
        bus.setReg(self.reg_base + RegOff.fstatr, fstatr_frdy);
        bus.setReg(self.reg_base + RegOff.fastat, 0);
        bus.setReg(self.reg_base + RegOff.fentryr, 0);
        bus.setReg(self.reg_base + RegOff.fmeprot, 1);
    }

    fn onWrite(bus: *mmio.MockBus, addr: u32, width: u8, val: u32) void {
        const self: *MockFaci = @ptrCast(@alignCast(bus.user_ctx.?));
        if (addr == self.cmd_addr) return self.handleCmd(bus, width, val);
        if (addr < self.reg_base) return;
        switch (addr - self.reg_base) {
            RegOff.fmeprot => if ((val >> 8) == 0xD9) {
                self.fmeprot = @truncate(val & 1);
                bus.setReg(self.reg_base + RegOff.fmeprot, self.fmeprot);
            },
            RegOff.fentryr => if ((val >> 8) == 0xAA) {
                self.fentryr = @truncate(val & fentryr_pe_mask);
                bus.setReg(self.reg_base + RegOff.fentryr, self.fentryr);
                if (self.fentryr == 0) self.phase = .idle;
            },
            RegOff.fsaddr => self.fsaddr = val,
            else => {},
        }
    }

    fn handleCmd(self: *MockFaci, bus: *mmio.MockBus, width: u8, val: u32) void {
        const byte: u8 = @truncate(val);
        if (self.phase == .idle and (byte == Cmd.status_clear or byte == Cmd.forced_stop)) {
            bus.setReg(self.reg_base + RegOff.fastat, 0);
            bus.setReg(self.reg_base + RegOff.fstatr, fstatr_frdy);
            return;
        }
        switch (self.phase) {
            .idle => self.phase = if (byte == Cmd.block_erase) .confirm_erase else if (byte == Cmd.program) .prog_count else .idle,
            .prog_count => {
                self.prog_expected = @as(u16, byte) * 2;
                self.prog_filled = 0;
                self.phase = .prog_data;
            },
            .prog_data => {
                const n: u16 = if (width == 2) 2 else 1;
                var i: u16 = 0;
                while (i < n and self.prog_filled < self.prog_expected) : (i += 1) {
                    self.prog_buf[self.prog_filled] = @truncate(val >> @intCast(i * 8));
                    self.prog_filled += 1;
                }
                if (self.prog_filled >= self.prog_expected) self.phase = .confirm_prog;
            },
            .confirm_erase => self.finishErase(bus, byte),
            .confirm_prog => self.finishProg(bus, byte),
        }
    }

    fn finishErase(self: *MockFaci, bus: *mmio.MockBus, byte: u8) void {
        self.phase = .idle;
        if (byte != Cmd.confirm or self.inject_error) return fail(self, bus);
        const is_code = (self.fentryr & 1) != 0;
        const blk: u32 = if (is_code) (if (self.fsaddr - self.code_base < self.code_low_limit) 0x2000 else 0x8000) else 64;
        var off: u32 = 0;
        while (off < blk) : (off += 1) bus.writeRaw(self.fsaddr + off, 1, 0xFF);
        self.erases += 1;
        bus.setReg(self.reg_base + RegOff.fstatr, fstatr_frdy);
    }

    fn finishProg(self: *MockFaci, bus: *mmio.MockBus, byte: u8) void {
        self.phase = .idle;
        if (byte != Cmd.confirm or self.inject_error) return fail(self, bus);
        for (self.prog_buf[0..self.prog_expected], 0..) |b, i| bus.writeRaw(self.fsaddr + @as(u32, @intCast(i)), 1, b);
        self.programs += 1;
        bus.setReg(self.reg_base + RegOff.fstatr, fstatr_frdy);
    }

    fn fail(self: *MockFaci, bus: *mmio.MockBus) void {
        bus.setReg(self.reg_base + RegOff.fastat, fastat_cmdlk);
        bus.setReg(self.reg_base + RegOff.fstatr, fstatr_frdy | 0x0000_1000);
    }
};

test "faci_core classifies bounds and rejects Option Flash" {
    const cfg = Config{
        .code_base = 0x0200_0000,
        .code_size = 0x0010_0000,
        .code_low_limit = 0x0001_0000,
        .data_base = 0x2700_0000,
        .data_size = 0x0000_3000,
        .has_cache_maint = true,
    };
    try std.testing.expectEqual(@as(?Region, .code), classifyRange(cfg, 0x0200_0000, 128));
    try std.testing.expectEqual(@as(?Region, .data), classifyRange(cfg, 0x2700_0000, 4));
    try std.testing.expectEqual(@as(?Region, null), classifyRange(cfg, 0x0300_A000, 128));
    try std.testing.expectEqual(@as(?Region, null), classifyRange(cfg, 0x2703_0050, 4));
    try std.testing.expectEqual(@as(?Region, null), classifyRange(cfg, 0x1200_0000, 128));
    try std.testing.expectEqual(@as(?u32, 0x2000), sectorSizeAt(cfg, 0x0200_2000));
    try std.testing.expectEqual(@as(?u32, 0x8000), sectorSizeAt(cfg, 0x0201_0000));
    try std.testing.expectEqual(@as(?u32, null), sectorSizeAt(cfg, 0x0201_2000));
}
