//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Shared Arm CoreSight ADIv5.2 / ADIv6 SWD transfer, register, and error types.

const std = @import("std");

/// Standard Arm CoreSight SW-DP DPIDR (DPv2, JEP106 designer 0x23B, part 0xBA).
pub const expected_swdp_dpidr: u32 = 0x6BA0_2477;

/// CoreSight SWD 3-bit ACK response (LSB-first on wire).
pub const Ack = enum(u3) {
    ok = 0b001,
    wait = 0b010,
    fault = 0b100,
    _,

    pub fn fromBits(bits: u3) Ack {
        return @fromBackingInt(@intCast(bits));
    }

    pub fn isOk(self: Ack) bool {
        return self == .ok;
    }
};

/// Debug Port (DP) vs Access Port (AP) selector bit (`APnDP`).
pub const Port = enum(u1) {
    dp = 0,
    ap = 1,
};

/// Transfer direction bit (`RnW`).
pub const Dir = enum(u1) {
    write = 0,
    read = 1,
};

/// 4-byte-aligned register address encoded in SWD request bits `A[3:2]`.
pub const DpAddr = enum(u4) {
    reg0 = 0x0,
    reg4 = 0x4,
    reg8 = 0x8,
    regc = 0xC,
};

/// Named Debug Port register reference including optional `DPBANKSEL` bank.
pub const DpRegRef = struct {
    addr: DpAddr,
    bank: ?u4 = null,
};

/// Canonical ADIv5.2 DP registers (`bank == null` means bank-independent).
pub const dp_reg = struct {
    pub const dpidr = DpRegRef{ .addr = .reg0, .bank = null };
    pub const abort = DpRegRef{ .addr = .reg0, .bank = null };
    pub const ctrl_stat = DpRegRef{ .addr = .reg4, .bank = 0 };
    pub const dlcr = DpRegRef{ .addr = .reg4, .bank = 1 };
    pub const targetid = DpRegRef{ .addr = .reg4, .bank = 2 };
    pub const dlpidr = DpRegRef{ .addr = .reg4, .bank = 3 };
    pub const eventstat = DpRegRef{ .addr = .reg4, .bank = 4 };
    pub const resend = DpRegRef{ .addr = .reg8, .bank = null };
    pub const select = DpRegRef{ .addr = .reg8, .bank = null };
    pub const rdbuff = DpRegRef{ .addr = .regc, .bank = null };
    pub const targetsel = DpRegRef{ .addr = .regc, .bank = null };
};

/// Access Port address seam supporting ADIv5 APv1 (`u8`) and ADIv6 APv2 (`u64`).
pub const ApAddress = union(enum) {
    v1: u8,
    v2: u64,

    pub fn isV1(self: ApAddress) bool {
        return self == .v1;
    }

    pub fn apSel(self: ApAddress) ?u8 {
        return switch (self) {
            .v1 => |idx| idx,
            .v2 => null,
        };
    }
};

/// Standard Arm MEM-AP register byte offsets (ADIv5 APv1).
pub const mem_ap = struct {
    pub const csw: u8 = 0x00;
    pub const tar: u8 = 0x04;
    pub const tar_hi: u8 = 0x08;
    pub const drw: u8 = 0x0C;
    pub const bd0: u8 = 0x10;
    pub const bd1: u8 = 0x14;
    pub const bd2: u8 = 0x18;
    pub const bd3: u8 = 0x1C;
    pub const cfg: u8 = 0xF4;
    pub const base: u8 = 0xF8;
    pub const idr: u8 = 0xFC;
};

/// MEM-AP CSW access transfer width.
pub const AccessSize = enum(u3) {
    byte8 = 0,
    half16 = 1,
    word32 = 2,
};

/// Single low-level SWD DP or AP register read/write transfer request.
pub const TransferRequest = struct {
    port: Port,
    dir: Dir,
    addr: u4,
    wdata: u32 = 0,

    pub fn dpRead(addr: DpAddr) TransferRequest {
        return .{ .port = .dp, .dir = .read, .addr = @backingInt(addr) };
    }

    pub fn dpWrite(addr: DpAddr, wdata: u32) TransferRequest {
        return .{ .port = .dp, .dir = .write, .addr = @backingInt(addr), .wdata = wdata };
    }

    pub fn apRead(reg_offset: u8) TransferRequest {
        return .{ .port = .ap, .dir = .read, .addr = @truncate(reg_offset & 0x0C) };
    }

    pub fn apWrite(reg_offset: u8, wdata: u32) TransferRequest {
        return .{
            .port = .ap,
            .dir = .write,
            .addr = @truncate(reg_offset & 0x0C),
            .wdata = wdata,
        };
    }

    /// Encode the 8-bit SWD packet request byte (`Start|APnDP|RnW|A[2:3]|Parity|Stop|Park`).
    pub fn swdRequestByte(self: TransferRequest) u8 {
        const apndp: u8 = @backingInt(self.port);
        const rnw: u8 = @backingInt(self.dir);
        const a2: u8 = (self.addr >> 2) & 1;
        const a3: u8 = (self.addr >> 3) & 1;
        const parity: u8 = apndp ^ rnw ^ a2 ^ a3;
        return 0x81 | (apndp << 1) | (rnw << 2) | (a2 << 3) | (a3 << 4) | (parity << 5);
    }
};

/// Decoded ADIv5.2 DPIDR register (`0x0`, read).
pub const Dpidr = packed struct(u32) {
    ra1: u1 = 1,
    designer: u11 = 0,
    version: u4 = 0,
    mindp: u1 = 0,
    reserved: u3 = 0,
    partno: u8 = 0,
    revision: u4 = 0,

    pub fn fromRaw(raw: u32) Dpidr {
        return @bitCast(raw);
    }

    pub fn toRaw(self: Dpidr) u32 {
        return @bitCast(self);
    }

    /// Arm Ltd JEP106 11-bit designer code (`cc=0x4, id=0x3B` -> `0x23B`).
    pub fn isArm(self: Dpidr) bool {
        return self.ra1 == 1 and self.designer == 0x23B;
    }
};

/// Decoded ADIv5.2 DP `CTRL/STAT` register (`0x4`, bank 0).
pub const CtrlStat = packed struct(u32) {
    orundetect: bool = false,
    stickyorun: bool = false,
    trnmode: u2 = 0,
    stickycmp: bool = false,
    stickyerr: bool = false,
    readok: bool = false,
    wdataerr: bool = false,
    masklane: u4 = 0,
    trncnt: u12 = 0,
    reserved24: u2 = 0,
    cdbgrstreq: bool = false,
    cdbgrstack: bool = false,
    cdbgpwrupreq: bool = false,
    cdbgpwrupack: bool = false,
    csyspwrupreq: bool = false,
    csyspwrupack: bool = false,

    pub fn fromRaw(raw: u32) CtrlStat {
        return @bitCast(raw);
    }

    pub fn toRaw(self: CtrlStat) u32 {
        return @bitCast(self);
    }

    pub fn hasStickyFault(self: CtrlStat) bool {
        return self.stickyorun or self.stickycmp or self.stickyerr or self.wdataerr;
    }
};

/// Decoded ADIv5.2 DP `ABORT` register (`0x0`, write).
pub const Abort = packed struct(u32) {
    dapabort: bool = false,
    stkcmpclr: bool = false,
    stkerrclr: bool = false,
    wderrclr: bool = false,
    orunerrclr: bool = false,
    reserved: u27 = 0,

    pub const clear_all = Abort{
        .stkcmpclr = true,
        .stkerrclr = true,
        .wderrclr = true,
        .orunerrclr = true,
    };

    pub fn toRaw(self: Abort) u32 {
        return @bitCast(self);
    }
};

/// Decoded ADIv5.2 DP `SELECT` register (`0x8`, write).
pub const Select = packed struct(u32) {
    dpbanksel: u4 = 0,
    apbanksel: u4 = 0,
    reserved: u16 = 0,
    apsel: u8 = 0,

    pub fn forApReg(ap_index: u8, reg_offset: u8, dp_bank: u4) Select {
        return .{
            .dpbanksel = dp_bank,
            .apbanksel = @truncate(reg_offset >> 4),
            .apsel = ap_index,
        };
    }

    pub fn toRaw(self: Select) u32 {
        return @bitCast(self);
    }
};

/// Compute even parity bit over all 32 bits of an SWD data word.
pub fn wordParity(word: u32) u1 {
    return @truncate(@popCount(word) & 1);
}

/// Target reset strategy exposed via `--reset-mode`.
pub const ResetMode = enum {
    sysresetreq,
    nsrst,
    connect_under_reset,

    pub fn parse(raw: []const u8) ?ResetMode {
        if (std.ascii.eqlIgnoreCase(raw, "sysresetreq")) return .sysresetreq;
        if (std.ascii.eqlIgnoreCase(raw, "nsrst")) return .nsrst;
        if (std.ascii.eqlIgnoreCase(raw, "connect-under-reset") or
            std.ascii.eqlIgnoreCase(raw, "connect_under_reset"))
        {
            return .connect_under_reset;
        }
        return null;
    }

    pub fn label(self: ResetMode) []const u8 {
        return switch (self) {
            .sysresetreq => "sysresetreq",
            .nsrst => "nsrst",
            .connect_under_reset => "connect-under-reset",
        };
    }
};

/// Shared SWD transport and CoreSight protocol error set.
pub const SwdError = error{
    AckWait,
    AckFault,
    ProtocolError,
    ParityError,
    StickyError,
    StickyOverrun,
    WriteDataError,
    Timeout,
    Disconnected,
    Unsupported,
    InvalidArgument,
    TransportIo,
    TargetLocked,
    ResetFailed,
};

test "Dpidr decodes expected Arm SW-DP v2 identifier 0x6BA02477" {
    const id = Dpidr.fromRaw(expected_swdp_dpidr);
    try std.testing.expectEqual(@as(u1, 1), id.ra1);
    try std.testing.expectEqual(@as(u11, 0x23B), id.designer);
    try std.testing.expectEqual(@as(u4, 2), id.version);
    try std.testing.expectEqual(@as(u1, 0), id.mindp);
    try std.testing.expectEqual(@as(u8, 0xBA), id.partno);
    try std.testing.expectEqual(@as(u4, 0x6), id.revision);
    try std.testing.expect(id.isArm());
    try std.testing.expectEqual(expected_swdp_dpidr, id.toRaw());
}

test "TransferRequest encodes SWD wire header bytes with odd/even parity" {
    // DPIDR read (DP=0, RnW=1, A=0x0) -> 0b1010_0101 = 0xA5
    try std.testing.expectEqual(@as(u8, 0xA5), TransferRequest.dpRead(.reg0).swdRequestByte());
    // ABORT write (DP=0, RnW=0, A=0x0) -> 0b1000_0001 = 0x81
    try std.testing.expectEqual(@as(u8, 0x81), TransferRequest.dpWrite(.reg0, 0x1E).swdRequestByte());
    // CTRL/STAT read (DP=0, RnW=1, A=0x4) -> 0b1000_1101 = 0x8D
    try std.testing.expectEqual(@as(u8, 0x8D), TransferRequest.dpRead(.reg4).swdRequestByte());
    // SELECT write (DP=0, RnW=0, A=0x8) -> 0b1011_0001 = 0xB1
    try std.testing.expectEqual(@as(u8, 0xB1), TransferRequest.dpWrite(.reg8, 0).swdRequestByte());
    // AP DRW read (AP=1, RnW=1, A=0xC) -> 0b1001_1111 = 0x9F
    try std.testing.expectEqual(@as(u8, 0x9F), TransferRequest.apRead(mem_ap.drw).swdRequestByte());
    // AP TAR write (AP=1, RnW=0, A=0x4) -> 0b1000_1011 = 0x8B
    try std.testing.expectEqual(@as(u8, 0x8B), TransferRequest.apWrite(mem_ap.tar, 0).swdRequestByte());
}

test "CtrlStat, Abort, Select, and ApAddress encode bitfields accurately" {
    const cs = CtrlStat{ .cdbgpwrupreq = true, .csyspwrupreq = true };
    try std.testing.expectEqual(@as(u32, 0x5000_0000), cs.toRaw());
    try std.testing.expect(!cs.hasStickyFault());
    try std.testing.expect(CtrlStat.fromRaw(0x0000_0020).hasStickyFault());

    try std.testing.expectEqual(@as(u32, 0x0000_001E), Abort.clear_all.toRaw());

    const sel = Select.forApReg(2, mem_ap.idr, 0);
    try std.testing.expectEqual(@as(u32, 0x0200_00F0), sel.toRaw());

    const ap1 = ApAddress{ .v1 = 0 };
    const ap2 = ApAddress{ .v2 = 0x0001_0000 };
    try std.testing.expect(ap1.isV1());
    try std.testing.expectEqual(@as(?u8, 0), ap1.apSel());
    try std.testing.expect(!ap2.isV1());
    try std.testing.expectEqual(@as(?u8, null), ap2.apSel());
    try std.testing.expectEqual(@as(u1, 0), wordParity(0x0000_0003));
    try std.testing.expectEqual(@as(u1, 1), wordParity(0x0000_0007));
}
