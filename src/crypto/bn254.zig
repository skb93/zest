//! BN254 (alt_bn128) for precompiles 0x06 ECADD, 0x07 ECMUL, 0x08 PAIRING
//! (EIP-196/197, gas per EIP-1108).
//!
//! Reference implementation, written for clarity and auditability first:
//! field elements are u256 reduced with a u512 modulo. It is the correctness
//! oracle for a later Montgomery/lazy-reduction version — do not micro-
//! optimise here.
//!
//! Tower: Fp2 = Fp[u]/(u²+1), Fp6 = Fp2[v]/(v³−ξ) with ξ = 9+u,
//! Fp12 = Fp6[w]/(w²−v). G2 lives on the D-twist y² = x³ + 3/ξ and is
//! untwisted by (x, y) ↦ (x·w², y·w³).

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const p: u256 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
pub const r: u256 = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
/// 6x+2 for x = 4965661367192848881.
const ate_loop_count: u128 = 29793968203157093288;

// ---------------------------------------------------------------------------
// Fp
// ---------------------------------------------------------------------------

pub const Fp = struct {
    v: u256,

    pub const zero: Fp = .{ .v = 0 };
    pub const one: Fp = .{ .v = 1 };

    pub fn from(x: u256) Fp {
        return .{ .v = x % p };
    }
    pub fn add(a: Fp, b: Fp) Fp {
        const s = a.v + b.v; // < 2^255, no overflow
        return .{ .v = if (s >= p) s - p else s };
    }
    pub fn sub(a: Fp, b: Fp) Fp {
        return .{ .v = if (a.v >= b.v) a.v - b.v else a.v + (p - b.v) };
    }
    pub fn neg(a: Fp) Fp {
        return .{ .v = if (a.v == 0) 0 else p - a.v };
    }
    pub fn mul(a: Fp, b: Fp) Fp {
        return .{ .v = @intCast((@as(u512, a.v) * b.v) % p) };
    }
    pub fn sqr(a: Fp) Fp {
        return a.mul(a);
    }
    pub fn dbl(a: Fp) Fp {
        return a.add(a);
    }
    pub fn isZero(a: Fp) bool {
        return a.v == 0;
    }
    pub fn eql(a: Fp, b: Fp) bool {
        return a.v == b.v;
    }
    pub fn pow(a: Fp, e: u256) Fp {
        var result = Fp.one;
        var base = a;
        var x = e;
        while (x != 0) : (x >>= 1) {
            if (x & 1 == 1) result = result.mul(base);
            base = base.sqr();
        }
        return result;
    }
    pub fn inv(a: Fp) Fp {
        return a.pow(p - 2);
    }
    pub fn small(n: u256) Fp {
        return .{ .v = n };
    }
};

// ---------------------------------------------------------------------------
// Fp2
// ---------------------------------------------------------------------------

pub const Fp2 = struct {
    c0: Fp,
    c1: Fp,

    pub const zero: Fp2 = .{ .c0 = Fp.zero, .c1 = Fp.zero };
    pub const one: Fp2 = .{ .c0 = Fp.one, .c1 = Fp.zero };
    pub const xi: Fp2 = .{ .c0 = Fp.small(9), .c1 = Fp.one };

    pub fn add(a: Fp2, b: Fp2) Fp2 {
        return .{ .c0 = a.c0.add(b.c0), .c1 = a.c1.add(b.c1) };
    }
    pub fn sub(a: Fp2, b: Fp2) Fp2 {
        return .{ .c0 = a.c0.sub(b.c0), .c1 = a.c1.sub(b.c1) };
    }
    pub fn neg(a: Fp2) Fp2 {
        return .{ .c0 = a.c0.neg(), .c1 = a.c1.neg() };
    }
    pub fn dbl(a: Fp2) Fp2 {
        return a.add(a);
    }
    pub fn mul(a: Fp2, b: Fp2) Fp2 {
        return .{
            .c0 = a.c0.mul(b.c0).sub(a.c1.mul(b.c1)),
            .c1 = a.c0.mul(b.c1).add(a.c1.mul(b.c0)),
        };
    }
    pub fn sqr(a: Fp2) Fp2 {
        return a.mul(a);
    }
    pub fn mulFp(a: Fp2, s: Fp) Fp2 {
        return .{ .c0 = a.c0.mul(s), .c1 = a.c1.mul(s) };
    }
    pub fn mulXi(a: Fp2) Fp2 {
        // (a0 + a1 u)(9 + u) = (9a0 − a1) + (a0 + 9a1) u
        const nine = Fp.small(9);
        return .{ .c0 = a.c0.mul(nine).sub(a.c1), .c1 = a.c0.add(a.c1.mul(nine)) };
    }
    pub fn conj(a: Fp2) Fp2 {
        return .{ .c0 = a.c0, .c1 = a.c1.neg() };
    }
    pub fn inv(a: Fp2) Fp2 {
        const n = a.c0.sqr().add(a.c1.sqr()).inv();
        return .{ .c0 = a.c0.mul(n), .c1 = a.c1.neg().mul(n) };
    }
    pub fn isZero(a: Fp2) bool {
        return a.c0.isZero() and a.c1.isZero();
    }
    pub fn eql(a: Fp2, b: Fp2) bool {
        return a.c0.eql(b.c0) and a.c1.eql(b.c1);
    }
    pub fn pow(a: Fp2, e: u256) Fp2 {
        var result = Fp2.one;
        var base = a;
        var x = e;
        while (x != 0) : (x >>= 1) {
            if (x & 1 == 1) result = result.mul(base);
            base = base.sqr();
        }
        return result;
    }
};

// ---------------------------------------------------------------------------
// Fp6 / Fp12
// ---------------------------------------------------------------------------

const Fp6 = struct {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,

    const zero: Fp6 = .{ .c0 = Fp2.zero, .c1 = Fp2.zero, .c2 = Fp2.zero };
    const one: Fp6 = .{ .c0 = Fp2.one, .c1 = Fp2.zero, .c2 = Fp2.zero };

    fn add(a: Fp6, b: Fp6) Fp6 {
        return .{ .c0 = a.c0.add(b.c0), .c1 = a.c1.add(b.c1), .c2 = a.c2.add(b.c2) };
    }
    fn sub(a: Fp6, b: Fp6) Fp6 {
        return .{ .c0 = a.c0.sub(b.c0), .c1 = a.c1.sub(b.c1), .c2 = a.c2.sub(b.c2) };
    }
    fn neg(a: Fp6) Fp6 {
        return .{ .c0 = a.c0.neg(), .c1 = a.c1.neg(), .c2 = a.c2.neg() };
    }
    fn mul(a: Fp6, b: Fp6) Fp6 {
        // v³ = ξ
        return .{
            .c0 = a.c0.mul(b.c0).add(a.c1.mul(b.c2).add(a.c2.mul(b.c1)).mulXi()),
            .c1 = a.c0.mul(b.c1).add(a.c1.mul(b.c0)).add(a.c2.mul(b.c2).mulXi()),
            .c2 = a.c0.mul(b.c2).add(a.c1.mul(b.c1)).add(a.c2.mul(b.c0)),
        };
    }
    fn mulByV(a: Fp6) Fp6 {
        return .{ .c0 = a.c2.mulXi(), .c1 = a.c0, .c2 = a.c1 };
    }
    fn inv(a: Fp6) Fp6 {
        const t0 = a.c0.sqr().sub(a.c1.mul(a.c2).mulXi());
        const t1 = a.c2.sqr().mulXi().sub(a.c0.mul(a.c1));
        const t2 = a.c1.sqr().sub(a.c0.mul(a.c2));
        const det = a.c0.mul(t0).add(a.c2.mul(t1).mulXi()).add(a.c1.mul(t2).mulXi());
        const di = det.inv();
        return .{ .c0 = t0.mul(di), .c1 = t1.mul(di), .c2 = t2.mul(di) };
    }
};

const Fp12 = struct {
    c0: Fp6,
    c1: Fp6,

    const one: Fp12 = .{ .c0 = Fp6.one, .c1 = Fp6.zero };

    fn mul(a: Fp12, b: Fp12) Fp12 {
        // w² = v
        return .{
            .c0 = a.c0.mul(b.c0).add(a.c1.mul(b.c1).mulByV()),
            .c1 = a.c0.mul(b.c1).add(a.c1.mul(b.c0)),
        };
    }
    fn sqr(a: Fp12) Fp12 {
        return a.mul(a);
    }
    fn conj(a: Fp12) Fp12 {
        return .{ .c0 = a.c0, .c1 = a.c1.neg() };
    }
    fn inv(a: Fp12) Fp12 {
        const t = a.c0.mul(a.c0).sub(a.c1.mul(a.c1).mulByV()).inv();
        return .{ .c0 = a.c0.mul(t), .c1 = a.c1.mul(t).neg() };
    }
    fn isOne(a: Fp12) bool {
        const e = Fp12.one;
        inline for (.{ "c0", "c1" }) |h| {
            inline for (.{ "c0", "c1", "c2" }) |k| {
                if (!@field(@field(a, h), k).eql(@field(@field(e, h), k))) return false;
            }
        }
        return true;
    }
    fn powBig(a: Fp12, comptime e: comptime_int) Fp12 {
        const bits = comptime blk: {
            @setEvalBranchQuota(100_000);
            var n: usize = 0;
            var x = e;
            while (x > 0) : (x >>= 1) n += 1;
            break :blk n;
        };
        const E = @Int(.unsigned, bits);
        const ev: E = e;
        var result = Fp12.one;
        var i: usize = bits;
        while (i > 0) {
            i -= 1;
            result = result.sqr();
            if ((ev >> @intCast(i)) & 1 == 1) result = result.mul(a);
        }
        return result;
    }
};

// ---------------------------------------------------------------------------
// Curves: G1 over Fp (y² = x³ + 3), G2 on the twist over Fp2 (y² = x³ + 3/ξ)
// ---------------------------------------------------------------------------

fn Jacobian(comptime F: type) type {
    return struct {
        const Self = @This();
        x: F,
        y: F,
        z: F,

        const inf: Self = .{ .x = F.one, .y = F.one, .z = F.zero };

        fn fromAffine(x: F, y: F) Self {
            return .{ .x = x, .y = y, .z = F.one };
        }
        fn isInf(a: Self) bool {
            return a.z.isZero();
        }
        fn dbl(a: Self) Self {
            if (a.isInf() or a.y.isZero()) return inf;
            const A = a.x.sqr();
            const B = a.y.sqr();
            const C = B.sqr();
            const D = a.x.add(B).sqr().sub(A).sub(C).dbl();
            const E = A.dbl().add(A);
            const Fv = E.sqr();
            const x3 = Fv.sub(D.dbl());
            const y3 = E.mul(D.sub(x3)).sub(C.dbl().dbl().dbl());
            const z3 = a.y.mul(a.z).dbl();
            return .{ .x = x3, .y = y3, .z = z3 };
        }
        fn add(a: Self, b: Self) Self {
            if (a.isInf()) return b;
            if (b.isInf()) return a;
            const z1z1 = a.z.sqr();
            const z2z2 = b.z.sqr();
            const u_1 = a.x.mul(z2z2);
            const u_2 = b.x.mul(z1z1);
            const s1 = a.y.mul(b.z).mul(z2z2);
            const s2 = b.y.mul(a.z).mul(z1z1);
            const h = u_2.sub(u_1);
            const rr = s2.sub(s1).dbl();
            if (h.isZero()) return if (rr.isZero()) a.dbl() else inf;
            const i = h.dbl().sqr();
            const j = h.mul(i);
            const v = u_1.mul(i);
            const x3 = rr.sqr().sub(j).sub(v.dbl());
            const y3 = rr.mul(v.sub(x3)).sub(s1.mul(j).dbl());
            const z3 = a.z.add(b.z).sqr().sub(z1z1).sub(z2z2).mul(h);
            return .{ .x = x3, .y = y3, .z = z3 };
        }
        fn mulScalar(a: Self, k: u256) Self {
            var acc = inf;
            var i: usize = 256;
            while (i > 0) {
                i -= 1;
                acc = acc.dbl();
                if ((k >> @intCast(i)) & 1 == 1) acc = acc.add(a);
            }
            return acc;
        }
        fn toAffine(a: Self) struct { x: F, y: F } {
            const zi = a.z.inv();
            const zi2 = zi.sqr();
            return .{ .x = a.x.mul(zi2), .y = a.y.mul(zi2).mul(zi) };
        }
    };
}

const G1 = Jacobian(Fp);
const G2 = Jacobian(Fp2);

/// 3 / ξ
fn twistB() Fp2 {
    return Fp2.xi.inv().mulFp(Fp.small(3));
}

const Invalid = error{InvalidInput};

fn readFp(b: *const [32]u8) Invalid!Fp {
    const v = std.mem.readInt(u256, b, .big);
    if (v >= p) return error.InvalidInput;
    return .{ .v = v };
}

const G1Affine = struct { x: Fp, y: Fp, inf: bool };

fn decodeG1(b: *const [64]u8) Invalid!G1Affine {
    const x = try readFp(b[0..32]);
    const y = try readFp(b[32..64]);
    if (x.isZero() and y.isZero()) return .{ .x = x, .y = y, .inf = true };
    // y² = x³ + 3
    if (!y.sqr().eql(x.sqr().mul(x).add(Fp.small(3)))) return error.InvalidInput;
    return .{ .x = x, .y = y, .inf = false };
}

const G2Affine = struct { x: Fp2, y: Fp2, inf: bool };

/// EIP-197 encodes Fp2 as (imaginary, real).
fn decodeG2(b: *const [128]u8, b2: Fp2) Invalid!G2Affine {
    const x: Fp2 = .{ .c1 = try readFp(b[0..32]), .c0 = try readFp(b[32..64]) };
    const y: Fp2 = .{ .c1 = try readFp(b[64..96]), .c0 = try readFp(b[96..128]) };
    if (x.isZero() and y.isZero()) return .{ .x = x, .y = y, .inf = true };
    if (!y.sqr().eql(x.sqr().mul(x).add(b2))) return error.InvalidInput;
    // Subgroup check: r·Q = O.
    if (!G2.fromAffine(x, y).mulScalar(r).isInf()) return error.InvalidInput;
    return .{ .x = x, .y = y, .inf = false };
}

fn encodeG1(out: *[64]u8, pt: G1) void {
    if (pt.isInf()) {
        @memset(out, 0);
        return;
    }
    const a = pt.toAffine();
    std.mem.writeInt(u256, out[0..32], a.x.v, .big);
    std.mem.writeInt(u256, out[32..64], a.y.v, .big);
}

/// Zero-padded fixed-size view of a precompile input.
fn padded(comptime n: usize, in: []const u8) [n]u8 {
    var buf: [n]u8 = @splat(0);
    const k = @min(n, in.len);
    @memcpy(buf[0..k], in[0..k]);
    return buf;
}

// ---------------------------------------------------------------------------
// Pairing (optimal ate)
// ---------------------------------------------------------------------------

const TwistPt = struct { x: Fp2, y: Fp2 };

/// Line through T and Q (or tangent at T when equal), on the twist,
/// evaluated at P ∈ G1 and embedded into Fp12:
///   l = yP − λ'·xP·w + (λ'·xT − yT)·w³,  with w³ = w·v.
fn line(t: TwistPt, q: TwistPt, px: Fp, py: Fp) struct { f: Fp12, sum: ?TwistPt } {
    var lambda: Fp2 = undefined;
    if (!t.x.eql(q.x)) {
        lambda = q.y.sub(t.y).mul(q.x.sub(t.x).inv());
    } else if (t.y.eql(q.y) and !t.y.isZero()) {
        const x2 = t.x.sqr();
        lambda = x2.dbl().add(x2).mul(t.y.dbl().inv());
    } else {
        // Vertical line x − xT·w² = xP − xT·v; T + Q = O.
        const f: Fp12 = .{
            .c0 = .{ .c0 = .{ .c0 = px, .c1 = Fp.zero }, .c1 = t.x.neg(), .c2 = Fp2.zero },
            .c1 = Fp6.zero,
        };
        return .{ .f = f, .sum = null };
    }
    const f: Fp12 = .{
        .c0 = .{ .c0 = .{ .c0 = py, .c1 = Fp.zero }, .c1 = Fp2.zero, .c2 = Fp2.zero },
        .c1 = .{ .c0 = lambda.mulFp(px).neg(), .c1 = lambda.mul(t.x).sub(t.y), .c2 = Fp2.zero },
    };
    const x3 = lambda.sqr().sub(t.x).sub(q.x);
    const y3 = lambda.mul(t.x.sub(x3)).sub(t.y);
    return .{ .f = f, .sum = .{ .x = x3, .y = y3 } };
}

fn millerLoop(q: TwistPt, px: Fp, py: Fp, gx: Fp2, gy: Fp2) Fp12 {
    var f = Fp12.one;
    var t: ?TwistPt = q;
    var i: usize = 64; // bit 64 is the top bit of 6x+2
    while (i > 0) {
        i -= 1;
        // Subgroup-checked inputs never reach O inside the loop (6x+2 < r).
        const tt = t orelse return Fp12.one;
        const d = line(tt, tt, px, py);
        f = f.sqr().mul(d.f);
        t = d.sum;
        if ((ate_loop_count >> @intCast(i)) & 1 == 1) {
            const a = line(t orelse return Fp12.one, q, px, py);
            f = f.mul(a.f);
            t = a.sum;
        }
    }
    // Q1 = π(Q), −Q2 = −π²(Q), where π(x, y) = (x̄·γx, ȳ·γy).
    const q1: TwistPt = .{ .x = q.x.conj().mul(gx), .y = q.y.conj().mul(gy) };
    const q2: TwistPt = .{ .x = q1.x.conj().mul(gx), .y = q1.y.conj().mul(gy).neg() };
    const l1 = line(t orelse return f, q1, px, py);
    f = f.mul(l1.f);
    const t2 = l1.sum orelse return f; // remaining line is vertical: killed by final exp
    return f.mul(line(t2, q2, px, py).f);
}

fn finalExp(f: Fp12) Fp12 {
    // f^((p^12−1)/r) = (f^(p^6−1))^((p^6+1)/r); f^(p^6) = conj(f).
    const f1 = f.conj().mul(f.inv());
    const P: comptime_int = p;
    const R: comptime_int = r;
    return f1.powBig(comptime (P * P * P * P * P * P + 1) / R);
}

// ---------------------------------------------------------------------------
// Precompiles
// ---------------------------------------------------------------------------

pub fn ecAdd(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = 150;
    if (gas < cost) return null;
    const buf = padded(128, in);
    const a = decodeG1(buf[0..64]) catch return null;
    const b = decodeG1(buf[64..128]) catch return null;
    const ja = if (a.inf) G1.inf else G1.fromAffine(a.x, a.y);
    const jb = if (b.inf) G1.inf else G1.fromAffine(b.x, b.y);
    encodeG1(try out.addManyAsArray(gpa, 64), ja.add(jb));
    return cost;
}

pub fn ecMul(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const cost = 6000;
    if (gas < cost) return null;
    const buf = padded(96, in);
    const a = decodeG1(buf[0..64]) catch return null;
    const k = std.mem.readInt(u256, buf[64..96], .big);
    const ja = if (a.inf) G1.inf else G1.fromAffine(a.x, a.y);
    encodeG1(try out.addManyAsArray(gpa, 64), ja.mulScalar(k));
    return cost;
}

pub fn ecPairing(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    if (in.len % 192 != 0) return null;
    const k: u64 = in.len / 192;
    const cost = 45000 + 34000 * k;
    if (gas < cost) return null;

    const b2 = twistB();
    const gx = Fp2.xi.pow((p - 1) / 3);
    const gy = Fp2.xi.pow((p - 1) / 2);
    var acc = Fp12.one;
    var i: usize = 0;
    while (i < in.len) : (i += 192) {
        const a = decodeG1(in[i..][0..64]) catch return null;
        const q = decodeG2(in[i + 64 ..][0..128], b2) catch return null;
        if (a.inf or q.inf) continue;
        acc = acc.mul(millerLoop(.{ .x = q.x, .y = q.y }, a.x, a.y, gx, gy));
    }
    const res = try out.addManyAsArray(gpa, 32);
    @memset(res, 0);
    res[31] = @intFromBool(finalExp(acc).isOne());
    return cost;
}

test "bn254 bilinearity" {
    // G1 generator (1, 2); G2 generator from EIP-197.
    const g1x = Fp.small(1);
    const g1y = Fp.small(2);
    const g2: TwistPt = .{
        .x = .{ .c0 = .{ .v = 0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed }, .c1 = .{ .v = 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2 } },
        .y = .{ .c0 = .{ .v = 0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa }, .c1 = .{ .v = 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b } },
    };
    const gx = Fp2.xi.pow((p - 1) / 3);
    const gy = Fp2.xi.pow((p - 1) / 2);
    // e(P, Q) · e(−P, Q) = 1
    const f = millerLoop(g2, g1x, g1y, gx, gy).mul(millerLoop(g2, g1x, g1y.neg(), gx, gy));
    try std.testing.expect(finalExp(f).isOne());
    // e(P, Q) ≠ 1
    try std.testing.expect(!finalExp(millerLoop(g2, g1x, g1y, gx, gy)).isOne());
    // e(2P, Q) = e(P, Q)²
    const p2 = G1.fromAffine(g1x, g1y).dbl().toAffine();
    const lhs = finalExp(millerLoop(g2, p2.x, p2.y, gx, gy));
    const e1 = finalExp(millerLoop(g2, g1x, g1y, gx, gy));
    try std.testing.expect(lhs.mul(e1.sqr().inv()).isOne());
}
