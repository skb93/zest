//! BLS12-381 precompiles (EIP-2537, Prague 0x0b–0x11) on top of blst.

const std = @import("std");
const Allocator = std.mem.Allocator;

// ---------------------------------------------------------------------------
// blst ABI (layouts match blst.h; limb_t = u64 on x86_64/aarch64)
// ---------------------------------------------------------------------------

const Fp = extern struct { l: [6]u64 };
const Fp2 = extern struct { fp: [2]Fp };
const Fp6 = extern struct { fp2: [3]Fp2 };
const Fp12 = extern struct { fp6: [2]Fp6 };
const P1 = extern struct { x: Fp, y: Fp, z: Fp };
const P1Affine = extern struct { x: Fp, y: Fp };
const P2 = extern struct { x: Fp2, y: Fp2, z: Fp2 };
const P2Affine = extern struct { x: Fp2, y: Fp2 };

extern fn blst_fp_from_bendian(ret: *Fp, a: *const [48]u8) void;
extern fn blst_bendian_from_fp(ret: *[48]u8, a: *const Fp) void;

extern fn blst_p1_affine_on_curve(p: *const P1Affine) bool;
extern fn blst_p1_affine_in_g1(p: *const P1Affine) bool;
extern fn blst_p1_from_affine(out: *P1, in: *const P1Affine) void;
extern fn blst_p1_to_affine(out: *P1Affine, in: *const P1) void;
extern fn blst_p1_add_or_double(out: *P1, a: *const P1, b: *const P1) void;
extern fn blst_p1_mult(out: *P1, p: *const P1, scalar: [*]const u8, nbits: usize) void;
extern fn blst_p1_is_inf(p: *const P1) bool;
extern fn blst_map_to_g1(out: *P1, u: *const Fp, v: ?*const Fp) void;

extern fn blst_p2_affine_on_curve(p: *const P2Affine) bool;
extern fn blst_p2_affine_in_g2(p: *const P2Affine) bool;
extern fn blst_p2_from_affine(out: *P2, in: *const P2Affine) void;
extern fn blst_p2_to_affine(out: *P2Affine, in: *const P2) void;
extern fn blst_p2_add_or_double(out: *P2, a: *const P2, b: *const P2) void;
extern fn blst_p2_mult(out: *P2, p: *const P2, scalar: [*]const u8, nbits: usize) void;
extern fn blst_p2_is_inf(p: *const P2) bool;
extern fn blst_map_to_g2(out: *P2, u: *const Fp2, v: ?*const Fp2) void;

extern fn blst_miller_loop(ret: *Fp12, q: *const P2Affine, p: *const P1Affine) void;
extern fn blst_final_exp(ret: *Fp12, f: *const Fp12) void;
extern fn blst_fp12_mul(ret: *Fp12, a: *const Fp12, b: *const Fp12) void;
extern fn blst_fp12_is_one(a: *const Fp12) bool;
extern fn blst_fp12_one() *const Fp12;

// ---------------------------------------------------------------------------
// Gas (EIP-2537; discount tables generated from the EIP text)
// ---------------------------------------------------------------------------

const g1_discount = [128]u16{ 1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576, 575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545, 544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531, 530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519 };
const g2_discount = [128]u16{ 1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704, 699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582, 580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549, 548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535, 534, 533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524 };
const g1_max_discount: u64 = 519;
const g2_max_discount: u64 = 524;

fn msmGas(len: usize, comptime pair_len: usize, mul_cost: u64, table: *const [128]u16, max_discount: u64) u64 {
    const k: u64 = len / pair_len;
    if (k == 0) return 0;
    const d: u64 = if (k <= 128) table[@intCast(k - 1)] else max_discount;
    return k * mul_cost * d / 1000;
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// p, big-endian.
const modulus = [48]u8{
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
};

const Invalid = error{InvalidInput};

fn decodeFp(in: *const [64]u8) Invalid!Fp {
    for (in[0..16]) |b| if (b != 0) return error.InvalidInput;
    const be = in[16..64];
    if (std.mem.order(u8, be, &modulus) != .lt) return error.InvalidInput;
    var fp: Fp = undefined;
    blst_fp_from_bendian(&fp, be);
    return fp;
}

fn decodeFp2(in: *const [128]u8) Invalid!Fp2 {
    return .{ .fp = .{ try decodeFp(in[0..64]), try decodeFp(in[64..128]) } };
}

fn encodeFp(out: *[64]u8, fp: *const Fp) void {
    @memset(out[0..16], 0);
    blst_bendian_from_fp(out[16..64], fp);
}

const G1 = struct {
    fn decode(in: *const [128]u8, subgroup: bool) Invalid!P1Affine {
        if (std.mem.allEqual(u8, in, 0)) return std.mem.zeroes(P1Affine);
        const p: P1Affine = .{ .x = try decodeFp(in[0..64]), .y = try decodeFp(in[64..128]) };
        if (!blst_p1_affine_on_curve(&p)) return error.InvalidInput;
        if (subgroup and !blst_p1_affine_in_g1(&p)) return error.InvalidInput;
        return p;
    }

    fn encode(out: *[128]u8, p: *const P1) void {
        if (blst_p1_is_inf(p)) {
            @memset(out, 0);
            return;
        }
        var a: P1Affine = undefined;
        blst_p1_to_affine(&a, p);
        encodeFp(out[0..64], &a.x);
        encodeFp(out[64..128], &a.y);
    }

    fn jacobian(a: *const P1Affine) P1 {
        var p: P1 = undefined;
        blst_p1_from_affine(&p, a);
        return p;
    }
};

const G2 = struct {
    fn decode(in: *const [256]u8, subgroup: bool) Invalid!P2Affine {
        if (std.mem.allEqual(u8, in, 0)) return std.mem.zeroes(P2Affine);
        const p: P2Affine = .{ .x = try decodeFp2(in[0..128]), .y = try decodeFp2(in[128..256]) };
        if (!blst_p2_affine_on_curve(&p)) return error.InvalidInput;
        if (subgroup and !blst_p2_affine_in_g2(&p)) return error.InvalidInput;
        return p;
    }

    fn encode(out: *[256]u8, p: *const P2) void {
        if (blst_p2_is_inf(p)) {
            @memset(out, 0);
            return;
        }
        var a: P2Affine = undefined;
        blst_p2_to_affine(&a, p);
        encodeFp(out[0..64], &a.x.fp[0]);
        encodeFp(out[64..128], &a.x.fp[1]);
        encodeFp(out[128..192], &a.y.fp[0]);
        encodeFp(out[192..256], &a.y.fp[1]);
    }

    fn jacobian(a: *const P2Affine) P2 {
        var p: P2 = undefined;
        blst_p2_from_affine(&p, a);
        return p;
    }
};

fn isInfAffine(p: anytype) bool {
    return std.mem.allEqual(u8, std.mem.asBytes(p), 0);
}

/// Big-endian 32-byte scalar to the little-endian form blst expects.
fn scalarLE(be: *const [32]u8) [32]u8 {
    var le: [32]u8 = undefined;
    for (0..32) |i| le[i] = be[31 - i];
    return le;
}

// ---------------------------------------------------------------------------
// Precompiles. Each returns gas used, or null on failure.
// ---------------------------------------------------------------------------

pub fn run(gpa: Allocator, id: u8, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    return switch (id) {
        0x0b => g1Add(gpa, in, gas, out),
        0x0c => g1Msm(gpa, in, gas, out),
        0x0d => g2Add(gpa, in, gas, out),
        0x0e => g2Msm(gpa, in, gas, out),
        0x0f => pairing(gpa, in, gas, out),
        0x10 => mapFpToG1(gpa, in, gas, out),
        0x11 => mapFp2ToG2(gpa, in, gas, out),
        else => unreachable,
    };
}

fn g1Add(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = 375;
    if (gas < cost or in.len != 256) return null;
    const a = G1.decode(in[0..128], false) catch return null;
    const b = G1.decode(in[128..256], false) catch return null;
    const aj = G1.jacobian(&a);
    const bj = G1.jacobian(&b);
    var r: P1 = undefined;
    blst_p1_add_or_double(&r, &aj, &bj);
    G1.encode(try out.addManyAsArray(gpa, 128), &r);
    return cost;
}

fn g2Add(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = 600;
    if (gas < cost or in.len != 512) return null;
    const a = G2.decode(in[0..256], false) catch return null;
    const b = G2.decode(in[256..512], false) catch return null;
    const aj = G2.jacobian(&a);
    const bj = G2.jacobian(&b);
    var r: P2 = undefined;
    blst_p2_add_or_double(&r, &aj, &bj);
    G2.encode(try out.addManyAsArray(gpa, 256), &r);
    return cost;
}

fn g1Msm(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = msmGas(in.len, 160, 12000, &g1_discount, g1_max_discount);
    if (gas < cost or in.len == 0 or in.len % 160 != 0) return null;
    var acc: P1 = std.mem.zeroes(P1);
    var i: usize = 0;
    while (i < in.len) : (i += 160) {
        const p = G1.decode(in[i..][0..128], true) catch return null;
        if (isInfAffine(&p)) continue;
        const s = scalarLE(in[i + 128 ..][0..32]);
        const t = G1.jacobian(&p);
        var m: P1 = undefined;
        blst_p1_mult(&m, &t, &s, 256);
        var sum: P1 = undefined;
        blst_p1_add_or_double(&sum, &acc, &m);
        acc = sum;
    }
    G1.encode(try out.addManyAsArray(gpa, 128), &acc);
    return cost;
}

fn g2Msm(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = msmGas(in.len, 288, 22500, &g2_discount, g2_max_discount);
    if (gas < cost or in.len == 0 or in.len % 288 != 0) return null;
    var acc: P2 = std.mem.zeroes(P2);
    var i: usize = 0;
    while (i < in.len) : (i += 288) {
        const p = G2.decode(in[i..][0..256], true) catch return null;
        if (isInfAffine(&p)) continue;
        const s = scalarLE(in[i + 256 ..][0..32]);
        const t = G2.jacobian(&p);
        var m: P2 = undefined;
        blst_p2_mult(&m, &t, &s, 256);
        var sum: P2 = undefined;
        blst_p2_add_or_double(&sum, &acc, &m);
        acc = sum;
    }
    G2.encode(try out.addManyAsArray(gpa, 256), &acc);
    return cost;
}

fn pairing(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const k: u64 = in.len / 384;
    const cost = 32600 * k + 37700;
    if (gas < cost or in.len == 0 or in.len % 384 != 0) return null;
    var acc: Fp12 = blst_fp12_one().*;
    var i: usize = 0;
    while (i < in.len) : (i += 384) {
        const p = G1.decode(in[i..][0..128], true) catch return null;
        const q = G2.decode(in[i + 128 ..][0..256], true) catch return null;
        if (isInfAffine(&p) or isInfAffine(&q)) continue;
        var ml: Fp12 = undefined;
        blst_miller_loop(&ml, &q, &p);
        var prod: Fp12 = undefined;
        blst_fp12_mul(&prod, &acc, &ml);
        acc = prod;
    }
    var fe: Fp12 = undefined;
    blst_final_exp(&fe, &acc);
    const res = try out.addManyAsArray(gpa, 32);
    @memset(res, 0);
    res[31] = @intFromBool(blst_fp12_is_one(&fe));
    return cost;
}

fn mapFpToG1(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = 5500;
    if (gas < cost or in.len != 64) return null;
    const u = decodeFp(in[0..64]) catch return null;
    var p: P1 = undefined;
    blst_map_to_g1(&p, &u, null);
    G1.encode(try out.addManyAsArray(gpa, 128), &p);
    return cost;
}

fn mapFp2ToG2(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = 23800;
    if (gas < cost or in.len != 128) return null;
    const u = decodeFp2(in[0..128]) catch return null;
    var p: P2 = undefined;
    blst_map_to_g2(&p, &u, null);
    G2.encode(try out.addManyAsArray(gpa, 256), &p);
    return cost;
}
