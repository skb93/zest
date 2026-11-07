//! BN254 (alt_bn128) for precompiles 0x06 ECADD, 0x07 ECMUL, 0x08 PAIRING
//! (EIP-196/197, gas per EIP-1108).
//!
//! The curve/tower/pairing code is generic over the base-field type and is
//! instantiated twice:
//!   * `reference` — `RefFp`: u256 values reduced with a u512 modulo and the
//!     plain final exponentiation. Slow, obviously correct; the test oracle.
//!   * `fast`      — `MontFp`: Montgomery multiplication (no division),
//!     binary-GCD inversion, Karatsuba towers and a Frobenius-based final
//!     exponentiation. Used by the precompiles.
//! Unit tests cross-check the two on random inputs.
//!
//! Tower: Fp2 = Fp[u]/(u²+1), Fp6 = Fp2[v]/(v³−ξ) with ξ = 9+u,
//! Fp12 = Fp6[w]/(w²−v). G2 lives on the D-twist y² = x³ + 3/ξ and is
//! untwisted by (x, y) ↦ (x·w², y·w³).

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const p: u256 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
pub const r: u256 = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
/// BN parameter x (called u in some papers); 6x+2 is the ate loop count.
const bn_x: u64 = 4965661367192848881;
const ate_loop_count: u128 = 6 * @as(u128, bn_x) + 2;

// ---------------------------------------------------------------------------
// Base fields
// ---------------------------------------------------------------------------

/// Reference field: canonical u256, reduction by u512 modulo.
pub const RefFp = struct {
    v: u256,

    pub const zero: RefFp = .{ .v = 0 };
    pub const one: RefFp = .{ .v = 1 };

    pub fn fromInt(x: u256) RefFp {
        return .{ .v = x % p };
    }
    pub fn toInt(a: RefFp) u256 {
        return a.v;
    }
    pub fn add(a: RefFp, b: RefFp) RefFp {
        const s = a.v + b.v;
        return .{ .v = if (s >= p) s - p else s };
    }
    pub fn sub(a: RefFp, b: RefFp) RefFp {
        return .{ .v = if (a.v >= b.v) a.v - b.v else a.v + (p - b.v) };
    }
    pub fn neg(a: RefFp) RefFp {
        return .{ .v = if (a.v == 0) 0 else p - a.v };
    }
    pub fn dbl(a: RefFp) RefFp {
        return a.add(a);
    }
    pub fn mul(a: RefFp, b: RefFp) RefFp {
        return .{ .v = @intCast((@as(u512, a.v) * b.v) % p) };
    }
    pub fn sqr(a: RefFp) RefFp {
        return a.mul(a);
    }
    pub fn isZero(a: RefFp) bool {
        return a.v == 0;
    }
    pub fn eql(a: RefFp, b: RefFp) bool {
        return a.v == b.v;
    }
    pub fn inv(a: RefFp) RefFp {
        var result = RefFp.one;
        var base = a;
        var e: u256 = p - 2;
        while (e != 0) : (e >>= 1) {
            if (e & 1 == 1) result = result.mul(base);
            base = base.sqr();
        }
        return result;
    }
};

/// Montgomery field: stores a·2^256 mod p. Multiplication is one u256×u256
/// product plus a REDC (two more products and a shift) — no division.
pub const MontFp = struct {
    v: u256,

    const R2: u256 = @intCast((1 << 512) % @as(comptime_int, p));
    /// −p⁻¹ mod 2^256 (Newton iteration; each step doubles the correct bits).
    const n_prime: u256 = blk: {
        var y: u256 = p; // correct mod 2^3 for odd p
        for (0..8) |_| y = y *% (2 -% p *% y);
        break :blk 0 -% y;
    };

    pub const zero: MontFp = .{ .v = 0 };
    pub const one: MontFp = .{ .v = @intCast((1 << 256) % @as(comptime_int, p)) };

    inline fn redc(t: u512) u256 {
        const m: u256 = @as(u256, @truncate(t)) *% n_prime;
        const u: u256 = @intCast((t + @as(u512, m) * p) >> 256);
        return if (u >= p) u - p else u;
    }

    pub fn fromInt(x: u256) MontFp {
        return .{ .v = redc(@as(u512, x % p) * R2) };
    }
    pub fn toInt(a: MontFp) u256 {
        return redc(a.v);
    }
    pub inline fn add(a: MontFp, b: MontFp) MontFp {
        const s = a.v + b.v;
        return .{ .v = if (s >= p) s - p else s };
    }
    pub inline fn sub(a: MontFp, b: MontFp) MontFp {
        return .{ .v = if (a.v >= b.v) a.v - b.v else a.v + (p - b.v) };
    }
    pub inline fn neg(a: MontFp) MontFp {
        return .{ .v = if (a.v == 0) 0 else p - a.v };
    }
    pub inline fn dbl(a: MontFp) MontFp {
        return a.add(a);
    }
    const p_limbs: [4]u64 = @bitCast(p);
    const n0: u64 = @truncate(n_prime);

    /// CIOS Montgomery multiplication on 4×64-bit limbs (little-endian).
    /// p < 2^254, so the running sum never needs a fifth carry limb.
    pub inline fn mul(a: MontFp, b: MontFp) MontFp {
        const x: [4]u64 = @bitCast(a.v);
        const y: [4]u64 = @bitCast(b.v);
        var t: [5]u64 = @splat(0);
        inline for (0..4) |i| {
            var c: u64 = 0;
            inline for (0..4) |j| {
                const uv = @as(u128, t[j]) + @as(u128, x[j]) * y[i] + c;
                t[j] = @truncate(uv);
                c = @intCast(uv >> 64);
            }
            t[4] +%= c;
            const m = t[0] *% n0;
            var uv = @as(u128, t[0]) + @as(u128, m) * p_limbs[0];
            c = @intCast(uv >> 64);
            inline for (1..4) |j| {
                uv = @as(u128, t[j]) + @as(u128, m) * p_limbs[j] + c;
                t[j - 1] = @truncate(uv);
                c = @intCast(uv >> 64);
            }
            t[3] = t[4] +% c;
            t[4] = 0;
        }
        const res: u256 = @bitCast(t[0..4].*);
        return .{ .v = if (res >= p) res - p else res };
    }
    pub inline fn sqr(a: MontFp) MontFp {
        return a.mul(a);
    }
    pub inline fn isZero(a: MontFp) bool {
        return a.v == 0;
    }
    pub inline fn eql(a: MontFp, b: MontFp) bool {
        return a.v == b.v;
    }
    /// Variable-time binary extended GCD — all BN254 precompile inputs are public.
    pub fn inv(a: MontFp) MontFp {
        const x = a.toInt();
        if (x == 0) return zero;
        var u = x;
        var v: u256 = p;
        var x1: u256 = 1;
        var x2: u256 = 0;
        while (u != 1 and v != 1) {
            while (u & 1 == 0) {
                u >>= 1;
                x1 = if (x1 & 1 == 0) x1 >> 1 else (x1 + p) >> 1;
            }
            while (v & 1 == 0) {
                v >>= 1;
                x2 = if (x2 & 1 == 0) x2 >> 1 else (x2 + p) >> 1;
            }
            if (u >= v) {
                u -= v;
                x1 = if (x1 >= x2) x1 - x2 else x1 + (p - x2);
            } else {
                v -= u;
                x2 = if (x2 >= x1) x2 - x1 else x2 + (p - x1);
            }
        }
        return fromInt(if (u == 1) x1 else x2);
    }
};

// ---------------------------------------------------------------------------
// Frobenius constants γ_k = ξ^(k(p−1)/6), computed at compile time with
// arbitrary-precision integers and stored canonically.
// ---------------------------------------------------------------------------

const Ci2 = [2]comptime_int;

fn ciMul(a: Ci2, b: Ci2) Ci2 {
    const P: comptime_int = p;
    return .{ @mod(a[0] * b[0] - a[1] * b[1], P), @mod(a[0] * b[1] + a[1] * b[0], P) };
}

fn ciPow(a: Ci2, e: comptime_int) Ci2 {
    var acc: Ci2 = .{ 1, 0 };
    var base = a;
    var x = e;
    while (x > 0) : (x >>= 1) {
        if (x & 1 == 1) acc = ciMul(acc, base);
        base = ciMul(base, base);
    }
    return acc;
}

const gamma_canonical: [6][2]u256 = blk: {
    @setEvalBranchQuota(10_000_000);
    const P: comptime_int = p;
    var g: [6][2]u256 = undefined;
    for (0..6) |k| {
        const c = ciPow(.{ 9, 1 }, @as(comptime_int, k) * (P - 1) / 6);
        g[k] = .{ c[0], c[1] };
    }
    break :blk g;
};

// ---------------------------------------------------------------------------
// Generic curve + pairing
// ---------------------------------------------------------------------------

pub fn Bn254(comptime Fp: type, comptime fast_final_exp: bool) type {
    return struct {
        pub const F = Fp;
        /// The fast instance multiplies with GLV; the reference keeps plain double-and-add.
        const use_glv = fast_final_exp;

        pub const Fp2 = struct {
            c0: Fp,
            c1: Fp,

            pub const zero: Fp2 = .{ .c0 = Fp.zero, .c1 = Fp.zero };
            pub const one: Fp2 = .{ .c0 = Fp.one, .c1 = Fp.zero };

            pub fn fromInts(a: u256, b: u256) Fp2 {
                return .{ .c0 = Fp.fromInt(a), .c1 = Fp.fromInt(b) };
            }
            pub inline fn add(a: Fp2, b: Fp2) Fp2 {
                return .{ .c0 = a.c0.add(b.c0), .c1 = a.c1.add(b.c1) };
            }
            pub inline fn sub(a: Fp2, b: Fp2) Fp2 {
                return .{ .c0 = a.c0.sub(b.c0), .c1 = a.c1.sub(b.c1) };
            }
            pub inline fn neg(a: Fp2) Fp2 {
                return .{ .c0 = a.c0.neg(), .c1 = a.c1.neg() };
            }
            pub inline fn dbl(a: Fp2) Fp2 {
                return a.add(a);
            }
            pub fn mul(a: Fp2, b: Fp2) Fp2 {
                // Karatsuba: 3 base multiplications.
                const v0 = a.c0.mul(b.c0);
                const v1 = a.c1.mul(b.c1);
                return .{
                    .c0 = v0.sub(v1),
                    .c1 = a.c0.add(a.c1).mul(b.c0.add(b.c1)).sub(v0).sub(v1),
                };
            }
            pub fn sqr(a: Fp2) Fp2 {
                const t = a.c0.mul(a.c1);
                return .{ .c0 = a.c0.add(a.c1).mul(a.c0.sub(a.c1)), .c1 = t.dbl() };
            }
            pub inline fn mulFp(a: Fp2, s: Fp) Fp2 {
                return .{ .c0 = a.c0.mul(s), .c1 = a.c1.mul(s) };
            }
            pub fn mulXi(a: Fp2) Fp2 {
                // (a0 + a1 u)(9 + u) = (9a0 − a1) + (a0 + 9a1) u, via shifts/adds.
                const a0_8 = a.c0.dbl().dbl().dbl();
                const a1_8 = a.c1.dbl().dbl().dbl();
                return .{ .c0 = a0_8.add(a.c0).sub(a.c1), .c1 = a1_8.add(a.c1).add(a.c0) };
            }
            pub inline fn conj(a: Fp2) Fp2 {
                return .{ .c0 = a.c0, .c1 = a.c1.neg() };
            }
            pub fn inv(a: Fp2) Fp2 {
                const n = a.c0.sqr().add(a.c1.sqr()).inv();
                return .{ .c0 = a.c0.mul(n), .c1 = a.c1.neg().mul(n) };
            }
            pub inline fn isZero(a: Fp2) bool {
                return a.c0.isZero() and a.c1.isZero();
            }
            pub inline fn eql(a: Fp2, b: Fp2) bool {
                return a.c0.eql(b.c0) and a.c1.eql(b.c1);
            }
        };

        const gamma: [6]Fp2 = blk: {
            var g: [6]Fp2 = undefined;
            for (0..6) |k| g[k] = Fp2.fromInts(gamma_canonical[k][0], gamma_canonical[k][1]);
            break :blk g;
        };
        const xi: Fp2 = Fp2.fromInts(9, 1);

        pub const Fp6 = struct {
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
                // Karatsuba over v³ = ξ: 6 Fp2 multiplications.
                const v0 = a.c0.mul(b.c0);
                const v1 = a.c1.mul(b.c1);
                const v2 = a.c2.mul(b.c2);
                return .{
                    .c0 = v0.add(a.c1.add(a.c2).mul(b.c1.add(b.c2)).sub(v1).sub(v2).mulXi()),
                    .c1 = a.c0.add(a.c1).mul(b.c0.add(b.c1)).sub(v0).sub(v1).add(v2.mulXi()),
                    .c2 = a.c0.add(a.c2).mul(b.c0.add(b.c2)).sub(v0).sub(v2).add(v1),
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
            fn eql(a: Fp6, b: Fp6) bool {
                return a.c0.eql(b.c0) and a.c1.eql(b.c1) and a.c2.eql(b.c2);
            }
        };

        pub const Fp12 = struct {
            c0: Fp6,
            c1: Fp6,

            pub const one: Fp12 = .{ .c0 = Fp6.one, .c1 = Fp6.zero };

            pub fn mul(a: Fp12, b: Fp12) Fp12 {
                // Karatsuba over w² = v: 3 Fp6 multiplications.
                const t0 = a.c0.mul(b.c0);
                const t1 = a.c1.mul(b.c1);
                return .{
                    .c0 = t0.add(t1.mulByV()),
                    .c1 = a.c0.add(a.c1).mul(b.c0.add(b.c1)).sub(t0).sub(t1),
                };
            }
            pub fn sqr(a: Fp12) Fp12 {
                // Complex squaring: 2 Fp6 multiplications.
                const t = a.c0.mul(a.c1);
                return .{
                    .c0 = a.c0.add(a.c1).mul(a.c0.add(a.c1.mulByV())).sub(t).sub(t.mulByV()),
                    .c1 = t.add(t),
                };
            }
            pub fn conj(a: Fp12) Fp12 {
                return .{ .c0 = a.c0, .c1 = a.c1.neg() };
            }
            pub fn inv(a: Fp12) Fp12 {
                const t = a.c0.mul(a.c0).sub(a.c1.mul(a.c1).mulByV()).inv();
                return .{ .c0 = a.c0.mul(t), .c1 = a.c1.mul(t).neg() };
            }
            /// f^p: conjugate each Fp2 coefficient of w^k and scale by γ_k.
            pub fn frob(a: Fp12) Fp12 {
                return .{
                    .c0 = .{ .c0 = a.c0.c0.conj(), .c1 = a.c0.c1.conj().mul(gamma[2]), .c2 = a.c0.c2.conj().mul(gamma[4]) },
                    .c1 = .{ .c0 = a.c1.c0.conj().mul(gamma[1]), .c1 = a.c1.c1.conj().mul(gamma[3]), .c2 = a.c1.c2.conj().mul(gamma[5]) },
                };
            }
            pub fn eql(a: Fp12, b: Fp12) bool {
                return a.c0.eql(b.c0) and a.c1.eql(b.c1);
            }
            pub fn isOne(a: Fp12) bool {
                return a.eql(Fp12.one);
            }
            /// Granger–Scott squaring, valid only in the cyclotomic subgroup
            /// (f^(p^6+1)(p^2+1)… i.e. after the easy part of the final exponentiation):
            /// 6 Fp2 multiplications instead of 12. Layout as in arkworks
            /// `Fp12::cyclotomic_square` for the same 2-over-3-over-2 tower.
            pub fn cyclotomicSqr(a: Fp12) Fp12 {
                const r0 = a.c0.c0;
                const r4 = a.c0.c1;
                const r3 = a.c0.c2;
                const r2 = a.c1.c0;
                const r1 = a.c1.c1;
                const r5 = a.c1.c2;
                var tmp = r0.mul(r1);
                const t0 = r0.add(r1).mul(r1.mulXi().add(r0)).sub(tmp).sub(tmp.mulXi());
                const t1 = tmp.dbl();
                tmp = r2.mul(r3);
                const t2 = r2.add(r3).mul(r3.mulXi().add(r2)).sub(tmp).sub(tmp.mulXi());
                const t3 = tmp.dbl();
                tmp = r4.mul(r5);
                const t4 = r4.add(r5).mul(r5.mulXi().add(r4)).sub(tmp).sub(tmp.mulXi());
                const t5 = tmp.dbl();
                const t5x = t5.mulXi();
                // z0 = 3t0 − 2r0, z1 = 3t1 + 2r1, z2 = 3ξt5 + 2r2, z3 = 3t4 − 2r3, z4 = 3t2 − 2r4, z5 = 3t3 + 2r5
                const z0 = t0.sub(r0).dbl().add(t0);
                const z1 = t1.add(r1).dbl().add(t1);
                const z2 = r2.add(t5x).dbl().add(t5x);
                const z3 = t4.sub(r3).dbl().add(t4);
                const z4 = t2.sub(r4).dbl().add(t2);
                const z5 = r5.add(t3).dbl().add(t3);
                return .{ .c0 = .{ .c0 = z0, .c1 = z4, .c2 = z3 }, .c1 = .{ .c0 = z2, .c1 = z1, .c2 = z5 } };
            }
            /// a^e for a in the cyclotomic subgroup (e > 0), cyclotomic squarings.
            fn powU64Cyc(a: Fp12, comptime e: u64) Fp12 {
                comptime std.debug.assert(e > 0);
                var result = a;
                var i: u6 = 63 - @clz(e);
                while (i > 0) {
                    i -= 1;
                    result = result.cyclotomicSqr();
                    if ((e >> i) & 1 == 1) result = result.mul(a);
                }
                return result;
            }
            fn powU64(a: Fp12, e: u64) Fp12 {
                var result = Fp12.one;
                var i: u7 = 64;
                while (i > 0) {
                    i -= 1;
                    result = result.sqr();
                    if ((e >> @intCast(i)) & 1 == 1) result = result.mul(a);
                }
                return result;
            }
            fn powBig(a: Fp12, comptime e: comptime_int) Fp12 {
                const bits = comptime blk: {
                    @setEvalBranchQuota(100_000);
                    var n: usize = 0;
                    var x = e;
                    while (x > 0) : (x >>= 1) n += 1;
                    break :blk n;
                };
                const ev: @Int(.unsigned, bits) = e;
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

        fn Jacobian(comptime Field: type) type {
            return struct {
                const Self = @This();
                x: Field,
                y: Field,
                z: Field,

                const inf: Self = .{ .x = Field.one, .y = Field.one, .z = Field.zero };

                fn fromAffine(x: Field, y: Field) Self {
                    return .{ .x = x, .y = y, .z = Field.one };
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
                    if (k == 0) return inf;
                    var acc = inf;
                    var i: usize = 256 - @as(usize, @clz(k));
                    while (i > 0) {
                        i -= 1;
                        acc = acc.dbl();
                        if ((k >> @intCast(i)) & 1 == 1) acc = acc.add(a);
                    }
                    return acc;
                }
                fn toAffine(a: Self) struct { x: Field, y: Field } {
                    const zi = a.z.inv();
                    const zi2 = zi.sqr();
                    return .{ .x = a.x.mul(zi2), .y = a.y.mul(zi2).mul(zi) };
                }
            };
        }

        const G1 = Jacobian(Fp);
        const G2 = Jacobian(Fp2);

        // ---------------- G1 scalar multiplication (GLV) ----------------
        //
        // φ(x, y) = (β·x, y) is an endomorphism of E(Fp) with φ(P) = λ·P on G1
        // (β³ = 1 in Fp, λ² + λ + 1 = 0 mod r; this (β, λ) pairing is checked by
        // a unit test). k is split as k ≡ k1 + k2·λ (mod r) with |k1|, |k2| < 2^128
        // using the short lattice basis (a1, b1), (a2, b2) of {(u, v) : u + v·λ ≡ 0},
        // then k·P = k1·P + k2·φ(P) is evaluated with interleaved width-5 wNAF:
        // 128 doublings instead of 254, and ~1/6 additions per bit per half.
        // Every G1 point has order r (cofactor 1), so k need not be reduced first.

        const glv_beta: Fp = Fp.fromInt(2203960485148121921418603742825762020974279258880205651966);
        pub const glv_lambda: u256 = 4407920970296243842393367215006156084916469457145843978461;
        const glv_a1: i512 = 9931322734385697763;
        const glv_b1: i512 = -147946756881789319000765030803803410728;
        const glv_a2: i512 = 147946756881789319010696353538189108491;
        const glv_b2: i512 = 9931322734385697763;
        /// floor(b2·2^256 / r) and floor(−b1·2^256 / r): c_i = (k·g_i) >> 256 is
        /// round-ish(k·b2 / r) etc. The approximation only perturbs k1, k2 by a few
        /// lattice units; the bound |k_i| < 2^128 is asserted.
        const glv_g1: u512 = (@as(u512, @intCast(glv_b2)) << 256) / r;
        const glv_g2: u512 = (@as(u512, @intCast(-glv_b1)) << 256) / r;

        pub const GlvSplit = struct { k1: u128, neg1: bool, k2: u128, neg2: bool };

        pub fn glvSplit(k: u256) GlvSplit {
            const c1: i512 = @intCast((@as(u512, k) * glv_g1) >> 256);
            const c2: i512 = @intCast((@as(u512, k) * glv_g2) >> 256);
            const k1: i512 = @as(i512, k) - c1 * glv_a1 - c2 * glv_a2;
            const k2: i512 = -c1 * glv_b1 - c2 * glv_b2;
            const m1 = @abs(k1);
            const m2 = @abs(k2);
            std.debug.assert(m1 >> 128 == 0 and m2 >> 128 == 0);
            return .{ .k1 = @intCast(m1), .neg1 = k1 < 0, .k2 = @intCast(m2), .neg2 = k2 < 0 };
        }

        const wnaf_w = 5;
        const wnaf_len = 130;

        /// Width-5 NAF digits of k (little-endian): odd values in [−15, 15] or 0,
        /// at least 4 zeros after every non-zero digit.
        fn wnaf(k: u128) [wnaf_len]i8 {
            var d: [wnaf_len]i8 = @splat(0);
            var v: u130 = k;
            var i: usize = 0;
            while (v != 0) : (i += 1) {
                if (v & 1 == 1) {
                    const m: i8 = @intCast(v & 31);
                    const digit: i8 = if (m >= 16) m - 32 else m;
                    d[i] = digit;
                    if (digit > 0) v -= @intCast(digit) else v += @intCast(-digit);
                }
                v >>= 1;
            }
            return d;
        }

        fn g1Neg(a: G1) G1 {
            return .{ .x = a.x, .y = a.y.neg(), .z = a.z };
        }

        pub fn g1MulGlv(a: G1, k: u256) G1 {
            if (k == 0 or a.isInf()) return G1.inf;
            const sp = glvSplit(k);
            // Odd multiples P, 3P, …, 15P (and their φ images), signs folded in.
            var t1: [8]G1 = undefined;
            const base = if (sp.neg1) g1Neg(a) else a;
            t1[0] = base;
            const two = base.dbl();
            for (1..8) |i| t1[i] = t1[i - 1].add(two);
            var t2: [8]G1 = undefined;
            for (&t2, t1) |*o, q| {
                const phi: G1 = .{ .x = q.x.mul(glv_beta), .y = q.y, .z = q.z };
                o.* = if (sp.neg1 != sp.neg2) g1Neg(phi) else phi;
            }
            const d1 = wnaf(sp.k1);
            const d2 = wnaf(sp.k2);
            var acc = G1.inf;
            var i: usize = wnaf_len;
            while (i > 0) {
                i -= 1;
                acc = acc.dbl();
                inline for (.{ .{ &d1, &t1 }, .{ &d2, &t2 } }) |dt| {
                    const dg = dt[0][i];
                    if (dg > 0) acc = acc.add(dt[1][@intCast(dg >> 1)]);
                    if (dg < 0) acc = acc.add(g1Neg(dt[1][@intCast((-dg) >> 1)]));
                }
            }
            return acc;
        }

        /// Test helper: compare GLV against plain double-and-add on k·G1.
        pub fn g1MulBoth(k: u256, x: Fp, y: Fp) struct { glv: struct { x: Fp, y: Fp, inf: bool }, plain: struct { x: Fp, y: Fp, inf: bool } } {
            const pt = G1.fromAffine(x, y);
            const a = g1MulGlv(pt, k);
            const b = pt.mulScalar(k);
            const aa = if (a.isInf()) null else a.toAffine();
            const bb = if (b.isInf()) null else b.toAffine();
            return .{
                .glv = if (aa) |q| .{ .x = q.x, .y = q.y, .inf = false } else .{ .x = Fp.zero, .y = Fp.zero, .inf = true },
                .plain = if (bb) |q| .{ .x = q.x, .y = q.y, .inf = false } else .{ .x = Fp.zero, .y = Fp.zero, .inf = true },
            };
        }

        /// 3 / ξ
        const twist_b: Fp2 = Fp2.fromInts(3, 0).mul(xi.inv());

        const Invalid = error{InvalidInput};

        fn readFp(b: *const [32]u8) Invalid!Fp {
            const v = std.mem.readInt(u256, b, .big);
            if (v >= p) return error.InvalidInput;
            return Fp.fromInt(v);
        }

        const G1Affine = struct { x: Fp, y: Fp, inf: bool };

        fn decodeG1(b: *const [64]u8) Invalid!G1Affine {
            const x = try readFp(b[0..32]);
            const y = try readFp(b[32..64]);
            if (x.isZero() and y.isZero()) return .{ .x = x, .y = y, .inf = true };
            if (!y.sqr().eql(x.sqr().mul(x).add(Fp.fromInt(3)))) return error.InvalidInput;
            return .{ .x = x, .y = y, .inf = false };
        }

        const G2Affine = struct { x: Fp2, y: Fp2, inf: bool };

        /// EIP-197 encodes Fp2 as (imaginary, real).
        fn decodeG2(b: *const [128]u8) Invalid!G2Affine {
            const x: Fp2 = .{ .c1 = try readFp(b[0..32]), .c0 = try readFp(b[32..64]) };
            const y: Fp2 = .{ .c1 = try readFp(b[64..96]), .c0 = try readFp(b[96..128]) };
            if (x.isZero() and y.isZero()) return .{ .x = x, .y = y, .inf = true };
            if (!y.sqr().eql(x.sqr().mul(x).add(twist_b))) return error.InvalidInput;
            if (!g2InSubgroupJ(G2.fromAffine(x, y))) return error.InvalidInput;
            return .{ .x = x, .y = y, .inf = false };
        }

        fn encodeG1(out: *[64]u8, pt: G1) void {
            if (pt.isInf()) {
                @memset(out, 0);
                return;
            }
            const a = pt.toAffine();
            std.mem.writeInt(u256, out[0..32], a.x.toInt(), .big);
            std.mem.writeInt(u256, out[32..64], a.y.toInt(), .big);
        }

        // ---------------- pairing ----------------

        pub const TwistPt = struct { x: Fp2, y: Fp2 };

        /// Line through T and Q (tangent when equal) on the twist, evaluated at
        /// P and embedded into Fp12: l = yP − λ'·xP·w + (λ'·xT − yT)·w³.
        fn line(t: TwistPt, q: TwistPt, px: Fp, py: Fp) struct { f: Fp12, sum: ?TwistPt } {
            var lambda: Fp2 = undefined;
            if (!t.x.eql(q.x)) {
                lambda = q.y.sub(t.y).mul(q.x.sub(t.x).inv());
            } else if (t.y.eql(q.y) and !t.y.isZero()) {
                const x2 = t.x.sqr();
                lambda = x2.dbl().add(x2).mul(t.y.dbl().inv());
            } else {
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

        /// Homogeneous projective point on the twist: x = X/Z, y = Y/Z.
        const ProjPt = struct { x: Fp2, y: Fp2, z: Fp2 };

        const two_inv: Fp = Fp.fromInt(2).inv();
        const three_b: Fp2 = twist_b.dbl().add(twist_b);

        /// Doubling step: T ← 2T and the tangent line at T evaluated at P.
        /// Line (scaled by Fp2 factors that the final exponentiation removes):
        ///   l = 2YZ·yP − 3X²·xP·w + (Y² − 3b'Z²)·w³
        fn doubleStep(t: *ProjPt, px: Fp, py: Fp) Fp12 {
            const X = t.x;
            const Y = t.y;
            const Z = t.z;
            const A = X.mul(Y).mulFp(two_inv);
            const B = Y.sqr();
            const C = Z.sqr();
            const E = three_b.mul(C);
            const Fv = E.dbl().add(E);
            const G = B.add(Fv).mulFp(two_inv);
            const H = Y.add(Z).sqr().sub(B.add(C)); // 2YZ
            const X2 = X.sqr();
            t.* = .{
                .x = A.mul(B.sub(Fv)),
                .y = G.sqr().sub(E.sqr().dbl().add(E.sqr())),
                .z = B.mul(H),
            };
            return .{
                .c0 = .{ .c0 = H.mulFp(py), .c1 = Fp2.zero, .c2 = Fp2.zero },
                .c1 = .{ .c0 = X2.dbl().add(X2).mulFp(px).neg(), .c1 = B.sub(E), .c2 = Fp2.zero },
            };
        }

        /// Mixed addition step: T ← T + Q (Q affine) and the line through them.
        ///   θ = Y − yQ·Z, λ = X − xQ·Z;  l = λ·yP − θ·xP·w + (θ·xQ − λ·yQ)·w³
        fn addStep(t: *ProjPt, q: TwistPt, px: Fp, py: Fp) Fp12 {
            const theta = t.y.sub(q.y.mul(t.z));
            const lam = t.x.sub(q.x.mul(t.z));
            const C = theta.sqr();
            const D = lam.sqr();
            const E = D.mul(lam);
            const Fv = t.z.mul(C);
            const G = t.x.mul(D);
            const H = E.add(Fv).sub(G.dbl());
            const y_e = t.y.mul(E);
            t.* = .{ .x = lam.mul(H), .y = theta.mul(G.sub(H)).sub(y_e), .z = t.z.mul(E) };
            return .{
                .c0 = .{ .c0 = lam.mulFp(py), .c1 = Fp2.zero, .c2 = Fp2.zero },
                .c1 = .{ .c0 = theta.mulFp(px).neg(), .c1 = theta.mul(q.x).sub(lam.mul(q.y)), .c2 = Fp2.zero },
            };
        }

        /// Optimal-ate Miller loop with T in projective coordinates (no inversions).
        pub fn millerLoop(q: TwistPt, px: Fp, py: Fp) Fp12 {
            var f = Fp12.one;
            var t: ProjPt = .{ .x = q.x, .y = q.y, .z = Fp2.one };
            var i: usize = 64; // bit 64 is the top bit of 6x+2
            while (i > 0) {
                i -= 1;
                f = f.sqr().mul(doubleStep(&t, px, py));
                if ((ate_loop_count >> @intCast(i)) & 1 == 1) f = f.mul(addStep(&t, q, px, py));
            }
            const q1: TwistPt = .{ .x = q.x.conj().mul(gamma[2]), .y = q.y.conj().mul(gamma[3]) };
            const q2: TwistPt = .{ .x = q1.x.conj().mul(gamma[2]), .y = q1.y.conj().mul(gamma[3]).neg() };
            f = f.mul(addStep(&t, q1, px, py));
            return f.mul(addStep(&t, q2, px, py));
        }

        pub fn millerLoopAffine(q: TwistPt, px: Fp, py: Fp) Fp12 {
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
            // Q1 = π(Q), −Q2 = −π²(Q), with π(x, y) = (x̄·γ₂, ȳ·γ₃).
            const q1: TwistPt = .{ .x = q.x.conj().mul(gamma[2]), .y = q.y.conj().mul(gamma[3]) };
            const q2: TwistPt = .{ .x = q1.x.conj().mul(gamma[2]), .y = q1.y.conj().mul(gamma[3]).neg() };
            const l1 = line(t orelse return f, q1, px, py);
            f = f.mul(l1.f);
            const t2 = l1.sum orelse return f; // remaining line is vertical: killed by final exp
            return f.mul(line(t2, q2, px, py).f);
        }

        pub fn finalExp(f: Fp12) Fp12 {
            return if (fast_final_exp) finalExpFast(f) else finalExpPlain(f);
        }

        /// f^((p^12−1)/r) = (f^(p^6−1))^((p^6+1)/r), straight exponentiation.
        pub fn finalExpPlain(f: Fp12) Fp12 {
            const f1 = f.conj().mul(f.inv());
            const P: comptime_int = p;
            const R: comptime_int = r;
            return f1.powBig(comptime (P * P * P * P * P * P + 1) / R);
        }

        /// Easy part (p^6−1)(p^2+1) via conjugation/Frobenius, then the hard
        /// part (p^4−p^2+1)/r with the standard BN addition chain in x.
        pub fn finalExpFast(in: Fp12) Fp12 {
            var t1 = in.conj().mul(in.inv());
            t1 = t1.frob().frob().mul(t1);

            const fp = t1.frob();
            const fp2 = fp.frob();
            const fp3 = fp2.frob();
            // Everything below lives in the cyclotomic subgroup.
            const fu = t1.powU64Cyc(bn_x);
            const fu2 = fu.powU64Cyc(bn_x);
            const fu3 = fu2.powU64Cyc(bn_x);
            const y3 = fu.frob().conj();
            const fu2p = fu2.frob();
            const fu3p = fu3.frob();
            const y2 = fu2.frob().frob();

            const y0 = fp.mul(fp2).mul(fp3);
            const y1 = t1.conj();
            const y5 = fu2.conj();
            const y4 = fu.mul(fu2p).conj();
            const y6 = fu3.mul(fu3p).conj();

            var t0 = y6.cyclotomicSqr().mul(y4).mul(y5);
            var u = y3.mul(y5).mul(t0);
            t0 = t0.mul(y2);
            u = u.cyclotomicSqr().mul(t0).cyclotomicSqr();
            t0 = u.mul(y1);
            u = u.mul(y0);
            t0 = t0.cyclotomicSqr().mul(u);
            return t0;
        }

        // ---------------- precompiles ----------------

        fn padded(comptime n: usize, in: []const u8) [n]u8 {
            var buf: [n]u8 = @splat(0);
            const k = @min(n, in.len);
            @memcpy(buf[0..k], in[0..k]);
            return buf;
        }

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
            encodeG1(try out.addManyAsArray(gpa, 64), if (use_glv) g1MulGlv(ja, k) else ja.mulScalar(k));
            return cost;
        }

        pub fn ecPairing(gpa: Allocator, in: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
            if (in.len % 192 != 0) return null;
            const k: u64 = in.len / 192;
            const cost = 45000 + 34000 * k;
            if (gas < cost) return null;
            var acc = Fp12.one;
            var i: usize = 0;
            while (i < in.len) : (i += 192) {
                const a = decodeG1(in[i..][0..64]) catch return null;
                const q = decodeG2(in[i + 64 ..][0..128]) catch return null;
                if (a.inf or q.inf) continue;
                acc = acc.mul(millerLoop(.{ .x = q.x, .y = q.y }, a.x, a.y));
            }
            const res = try out.addManyAsArray(gpa, 32);
            @memset(res, 0);
            res[31] = @intFromBool(finalExp(acc).isOne());
            return cost;
        }

        /// ψ = untwist ∘ Frobenius ∘ twist on E'(Fp2), in Jacobian coordinates:
        /// (X, Y, Z) ↦ (X̄·γ₂, Ȳ·γ₃, Z̄) (affine x = X/Z² so conjugating Z is consistent).
        fn psi(a: G2) G2 {
            return .{ .x = a.x.conj().mul(gamma[2]), .y = a.y.conj().mul(gamma[3]), .z = a.z.conj() };
        }

        /// Q ∈ G2 ⇔ [x+1]Q + ψ([x]Q) + ψ²([x]Q) = ψ³([2x]Q) for BN curves
        /// (El Housni–Guillevic–Piellard, eprint 2022/348, §5.1; as in gnark-crypto).
        /// One 63-bit scalar multiplication instead of the 254-bit [r]Q.
        /// The reference instance keeps [r]Q = O; unit tests compare both on
        /// subgroup points, random twist points and G2 + cofactor-torsion mixes.
        fn g2InSubgroupJ(q: G2) bool {
            if (!use_glv) return q.mulScalar(r).isInf();
            if (q.isInf()) return true;
            const xq = q.mulScalar(bn_x);
            const lhs = xq.add(q).add(psi(xq)).add(psi(psi(xq)));
            const rhs = psi(psi(psi(xq.dbl())));
            return g2Eql(lhs, rhs);
        }

        /// Projective equality of Jacobian points (X1·Z2² = X2·Z1², Y1·Z2³ = Y2·Z1³).
        fn g2Eql(a: G2, b: G2) bool {
            if (a.isInf() or b.isInf()) return a.isInf() and b.isInf();
            const z1z1 = a.z.sqr();
            const z2z2 = b.z.sqr();
            if (!a.x.mul(z2z2).eql(b.x.mul(z1z1))) return false;
            return a.y.mul(z2z2.mul(b.z)).eql(b.y.mul(z1z1.mul(a.z)));
        }

        /// Bench/test helper: the G2 subgroup check used by `decodeG2`.
        pub fn g2InSubgroup(q: TwistPt) bool {
            return g2InSubgroupJ(G2.fromAffine(q.x, q.y));
        }

        /// Test helper: the plain [r]Q = O check.
        pub fn g2InSubgroupPlain(q: TwistPt) bool {
            return G2.fromAffine(q.x, q.y).mulScalar(r).isInf();
        }

        /// Test helper: [k]Q (+ T) in affine, for building subgroup / non-subgroup points.
        pub fn g2MulAdd(q: TwistPt, k: u256, t: ?TwistPt) ?TwistPt {
            var acc = G2.fromAffine(q.x, q.y).mulScalar(k);
            if (t) |tt| acc = acc.add(G2.fromAffine(tt.x, tt.y));
            if (acc.isInf()) return null;
            const a = acc.toAffine();
            return .{ .x = a.x, .y = a.y };
        }

        /// Test helper: a point on the twist with the given x, if x³ + b' is a square
        /// (Fp2 square root for p ≡ 3 mod 4, Adj–Rodríguez-Henríquez Alg. 9).
        pub fn twistPointAt(x: Fp2) ?TwistPt {
            const rhs = x.sqr().mul(x).add(twist_b);
            const a1 = fp2Pow(rhs, (p - 3) / 4);
            const alpha = a1.sqr().mul(rhs);
            const a0 = alpha.conj().mul(alpha); // α^p · α
            const minus_one = Fp2.one.neg();
            if (a0.eql(minus_one)) return null;
            const x0 = a1.mul(rhs);
            const y = if (alpha.eql(minus_one))
                Fp2.mul(.{ .c0 = Fp.zero, .c1 = Fp.one }, x0)
            else
                fp2Pow(Fp2.one.add(alpha), (p - 1) / 2).mul(x0);
            if (!y.sqr().eql(rhs)) return null;
            return .{ .x = x, .y = y };
        }

        fn fp2Pow(a: Fp2, e: u256) Fp2 {
            var acc = Fp2.one;
            var i: usize = 256;
            while (i > 0) {
                i -= 1;
                acc = acc.sqr();
                if ((e >> @intCast(i)) & 1 == 1) acc = acc.mul(a);
            }
            return acc;
        }

        /// Test helper: G1 and G2 generators.
        pub fn generators() struct { g1x: Fp, g1y: Fp, g2: TwistPt } {
            return .{
                .g1x = Fp.fromInt(1),
                .g1y = Fp.fromInt(2),
                .g2 = .{
                    .x = Fp2.fromInts(0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed, 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2),
                    .y = Fp2.fromInts(0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa, 0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b),
                },
            };
        }

        /// Test helper: k·G1 in affine.
        pub fn g1Mul(k: u256) struct { x: Fp, y: Fp } {
            const g = generators();
            const pt = G1.fromAffine(g.g1x, g.g1y).mulScalar(k).toAffine();
            return .{ .x = pt.x, .y = pt.y };
        }
    };
}

pub const reference = Bn254(RefFp, false);
// `reference.millerLoopAffine` + `finalExpPlain` is the independent oracle;
// `fast` uses the projective loop and the Frobenius final exponentiation.
pub const fast = Bn254(MontFp, true);

pub const ecAdd = fast.ecAdd;
pub const ecMul = fast.ecMul;
pub const ecPairing = fast.ecPairing;

// ---------------------------------------------------------------------------
// Tests: fast vs reference oracle
// ---------------------------------------------------------------------------

const testing = std.testing;

test "MontFp matches RefFp on random operands" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const rnd = prng.random();
    for (0..2000) |_| {
        const a = rnd.int(u256) % p;
        const b = rnd.int(u256) % p;
        const ma = MontFp.fromInt(a);
        const mb = MontFp.fromInt(b);
        const ra = RefFp.fromInt(a);
        const rb = RefFp.fromInt(b);
        try testing.expectEqual(ra.mul(rb).toInt(), ma.mul(mb).toInt());
        try testing.expectEqual(ra.add(rb).toInt(), ma.add(mb).toInt());
        try testing.expectEqual(ra.sub(rb).toInt(), ma.sub(mb).toInt());
        if (a != 0) try testing.expectEqual(ra.inv().toInt(), ma.inv().toInt());
    }
}

test "fast and plain final exponentiation agree" {
    const B = fast;
    const g = B.generators();
    const f = B.millerLoop(g.g2, g.g1x, g.g1y);
    try testing.expect(B.finalExpFast(f).eql(B.finalExpPlain(f)));
}

test "bn254 bilinearity (fast and reference)" {
    inline for (.{ reference, fast }) |B| {
        const g = B.generators();
        // e(P, Q) · e(−P, Q) = 1
        const f = B.millerLoop(g.g2, g.g1x, g.g1y).mul(B.millerLoop(g.g2, g.g1x, g.g1y.neg()));
        try testing.expect(B.finalExp(f).isOne());
        try testing.expect(!B.finalExp(B.millerLoop(g.g2, g.g1x, g.g1y)).isOne());
        // e(5P, Q) = e(P, Q)^5
        const p5 = B.g1Mul(5);
        const lhs = B.finalExp(B.millerLoop(g.g2, p5.x, p5.y));
        const e1 = B.finalExp(B.millerLoop(g.g2, g.g1x, g.g1y));
        try testing.expect(lhs.eql(e1.sqr().sqr().mul(e1)));
    }
}

fn expectSamePairing(e_ref: reference.Fp12, e_fast: fast.Fp12) !void {
    inline for (.{ "c0", "c1" }) |h| inline for (.{ "c0", "c1", "c2" }) |k| inline for (.{ "c0", "c1" }) |m| {
        try testing.expectEqual(@field(@field(@field(e_ref, h), k), m).toInt(), @field(@field(@field(e_fast, h), k), m).toInt());
    };
}

test "fast pairing (projective loop) equals affine reference, several points" {
    const gr = reference.generators();
    const gf = fast.generators();
    // Several G1 multiples, including k = r−1 (i.e. −G1).
    for ([_]u256{ 1, 2, 5, 123456789, r - 1 }) |k| {
        const pr = reference.g1Mul(k);
        const pf = fast.g1Mul(k);
        const e_ref = reference.finalExpPlain(reference.millerLoopAffine(gr.g2, pr.x, pr.y));
        const e_fast = fast.finalExp(fast.millerLoop(gf.g2, pf.x, pf.y));
        try expectSamePairing(e_ref, e_fast);
        // Affine loop on the fast field must agree too (isolates field vs loop bugs).
        try expectSamePairing(e_ref, fast.finalExp(fast.millerLoopAffine(gf.g2, pf.x, pf.y)));
    }
}

test "GLV constants: beta is a cube root of unity, lambda a root of x^2+x+1, phi(G) = lambda*G" {
    const P: comptime_int = p;
    const R: comptime_int = r;
    const beta: u512 = 2203960485148121921418603742825762020974279258880205651966;
    try testing.expectEqual(@as(u512, 1), beta * beta % P * beta % P);
    const lam: u512 = fast.glv_lambda;
    try testing.expectEqual(@as(u512, 0), (lam * lam + lam + 1) % R);
    // φ(G) = (β·1, 2) must equal λ·G (plain double-and-add on the reference field).
    const lg = reference.g1Mul(fast.glv_lambda);
    try testing.expectEqual(@as(u256, @intCast(beta)), lg.x.toInt());
    try testing.expectEqual(@as(u256, 2), lg.y.toInt());
}

test "GLV split reconstructs k mod r with 128-bit halves" {
    var prng = std.Random.DefaultPrng.init(0x61b);
    const rnd = prng.random();
    const R: i1024 = r;
    const lam: i1024 = fast.glv_lambda;
    var ks: [2006]u256 = undefined;
    for (ks[0..2000]) |*k| k.* = rnd.int(u256);
    ks[2000..].* = .{ 0, 1, r - 1, r, r + 1, std.math.maxInt(u256) };
    for (ks) |k| {
        const sp = fast.glvSplit(k);
        const k1: i1024 = if (sp.neg1) -@as(i1024, sp.k1) else sp.k1;
        const k2: i1024 = if (sp.neg2) -@as(i1024, sp.k2) else sp.k2;
        try testing.expectEqual(@mod(@as(i1024, k), R), @mod(k1 + k2 * lam, R));
    }
}

test "GLV ecMul equals plain double-and-add (fast field) and the reference" {
    var prng = std.Random.DefaultPrng.init(0xec301);
    const rnd = prng.random();
    const g = fast.generators();
    var ks: [310]u256 = undefined;
    for (ks[0..300]) |*k| k.* = switch (rnd.uintLessThan(u8, 4)) {
        0 => rnd.int(u256),
        1 => rnd.int(u256) % r,
        2 => rnd.int(u128),
        else => rnd.int(u16),
    };
    ks[300..].* = .{ 0, 1, 2, 15, 16, r - 1, r, r + 1, fast.glv_lambda, std.math.maxInt(u256) };
    // Base points: G and a few random multiples of it.
    var bases: [4]struct { x: fast.F, y: fast.F } = undefined;
    bases[0] = .{ .x = g.g1x, .y = g.g1y };
    for (bases[1..]) |*b| {
        const q = fast.g1Mul(rnd.int(u256) % r);
        b.* = .{ .x = q.x, .y = q.y };
    }
    for (bases) |b| for (ks) |k| {
        const res = fast.g1MulBoth(k, b.x, b.y);
        try testing.expectEqual(res.plain.inf, res.glv.inf);
        if (!res.plain.inf) {
            try testing.expectEqual(res.plain.x.toInt(), res.glv.x.toInt());
            try testing.expectEqual(res.plain.y.toInt(), res.glv.y.toInt());
        }
    };
    // And one end-to-end check against the reference field for k·G.
    for (ks[0..20]) |k| {
        const a = fast.g1Mul(k);
        const res = fast.g1MulBoth(k, g.g1x, g.g1y);
        if (k % r == 0) continue;
        const ref = reference.g1Mul(k);
        try testing.expectEqual(ref.x.toInt(), res.glv.x.toInt());
        try testing.expectEqual(ref.y.toInt(), res.glv.y.toInt());
        try testing.expectEqual(a.x.toInt(), res.glv.x.toInt());
    }
}

test "cyclotomic squaring equals Fp12 squaring in the cyclotomic subgroup; finalExp agrees" {
    const B = fast;
    var prng = std.Random.DefaultPrng.init(0xc1c10);
    const rnd = prng.random();
    const g = B.generators();
    for (0..6) |_| {
        const q = B.g1Mul(rnd.int(u256) % r);
        const f = B.millerLoop(g.g2, q.x, q.y);
        // Easy part: f^((p^6−1)(p^2+1)) is in the cyclotomic subgroup.
        var c = f.conj().mul(f.inv());
        c = c.frob().frob().mul(c);
        var x = c;
        for (0..5) |_| {
            try testing.expect(x.cyclotomicSqr().eql(x.sqr()));
            x = x.sqr().mul(c);
        }
        try testing.expect(B.finalExpFast(f).eql(B.finalExpPlain(f)));
    }
}

test "G2 subgroup check (psi endomorphism) agrees with [r]Q = O" {
    const B = fast;
    var prng = std.Random.DefaultPrng.init(0x62);
    const rnd = prng.random();
    const g = B.generators();
    // In G2: multiples of the generator.
    for ([_]u256{ 1, 2, 3, r - 1, rnd.int(u256) % r, rnd.int(u256) % r }) |k| {
        const q = B.g2MulAdd(g.g2, k, null).?;
        try testing.expect(B.g2InSubgroupPlain(q));
        try testing.expect(B.g2InSubgroup(q));
    }
    // Random twist points (almost surely outside G2), their cofactor-torsion parts
    // T = [r]P, and mixes G2 + T: both checks must agree on every one.
    var found: usize = 0;
    var outside: usize = 0;
    while (found < 24) {
        const x = B.Fp2{ .c0 = B.F.fromInt(rnd.int(u256) % p), .c1 = B.F.fromInt(rnd.int(u256) % p) };
        const pt = B.twistPointAt(x) orelse continue;
        found += 1;
        const plain = B.g2InSubgroupPlain(pt);
        try testing.expectEqual(plain, B.g2InSubgroup(pt));
        if (!plain) outside += 1;
        if (B.g2MulAdd(pt, r, null)) |t| {
            try testing.expectEqual(B.g2InSubgroupPlain(t), B.g2InSubgroup(t));
            try testing.expect(!B.g2InSubgroup(t));
            const mix = B.g2MulAdd(g.g2, rnd.int(u256) % r, t) orelse continue;
            try testing.expect(!B.g2InSubgroupPlain(mix));
            try testing.expect(!B.g2InSubgroup(mix));
        }
    }
    try testing.expect(outside >= 20);
}
