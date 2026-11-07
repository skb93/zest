//! Fast u256 division / modular arithmetic for the EVM.
//!
//! LLVM lowers integer division wider than 128 bits to a bit-serial
//! shift-subtract loop (one iteration per bit: 256 for u256, 512 for the
//! u512 MULMOD reduction). These helpers use Knuth's algorithm D on 64-bit
//! limbs (Hacker's Delight `divmnu64`), with u64/u128 fast paths.

const std = @import("std");
const builtin = @import("builtin");

comptime {
    // u256 <-> [4]u64 limb casts below assume little-endian limb order.
    std.debug.assert(builtin.cpu.arch.endian() == .little);
}

inline fn limbs(x: u256) [4]u64 {
    return @bitCast(x);
}

inline fn fromLimbs(l: [4]u64) u256 {
    return @bitCast(l);
}

const QR = struct { q: u64, r: u64 };

/// (hi·2^64 + lo) divided by d, for hi < d (so the quotient fits in 64
/// bits). One `div` instruction on x86-64; a u128 division (a compiler_rt
/// call: LLVM cannot prove the quotient fits) elsewhere.
inline fn div128(hi: u64, lo: u64, d: u64) QR {
    std.debug.assert(hi < d);
    if (builtin.cpu.arch == .x86_64 and !@inComptime()) {
        var q: u64 = undefined;
        var r: u64 = undefined;
        asm ("divq %[d]"
            : [q] "={rax}" (q),
              [r] "={rdx}" (r),
            : [d] "r" (d),
              [lo] "{rax}" (lo),
              [hi] "{rdx}" (hi),
            : .{ .cc = true });
        return .{ .q = q, .r = r };
    }
    const n = (@as(u128, hi) << 64) | lo;
    return .{ .q = @truncate(n / d), .r = @truncate(n % d) };
}

/// floor((2^128 − 1) / d) − 2^64 for a normalised d (top bit set): the
/// reciprocal `div128Pre` divides by (Möller & Granlund 2011, Algorithm 4).
inline fn reciprocal(d: u64) u64 {
    return div128(~d, std.math.maxInt(u64), d).q;
}

/// `div128(hi, lo, d)` for a normalised d with v = reciprocal(d): two
/// multiplications instead of a `div` (Möller & Granlund 2011, Algorithm 4).
inline fn div128Pre(hi: u64, lo: u64, d: u64, v: u64) QR {
    std.debug.assert(hi < d and d >> 63 == 1);
    const qq = @as(u128, v) * hi +% ((@as(u128, hi +% 1) << 64) | lo);
    var q1: u64 = @truncate(qq >> 64);
    const q0: u64 = @truncate(qq);
    var r = lo -% q1 *% d;
    if (r > q0) {
        q1 -%= 1;
        r +%= d;
    }
    if (r >= d) {
        q1 += 1;
        r -= d;
    }
    return .{ .q = q1, .r = r };
}

/// u128 / u128 and remainder (b != 0), via `div128` when b fits in 64 bits.
inline fn divRem128(a: u128, b: u128) struct { q: u128, r: u128 } {
    if (b >> 64 == 0) {
        const d: u64 = @truncate(b);
        const hi: u64 = @truncate(a >> 64);
        const q1 = hi / d;
        const x = div128(hi % d, @truncate(a), d);
        return .{ .q = (@as(u128, q1) << 64) | x.q, .r = x.r };
    }
    return .{ .q = a / b, .r = a % b };
}

/// q = u / v and r = u % v for little-endian limbs; v != 0.
/// q has the length of u; r has 4 limbs.
fn divRem(comptime m: usize, u: *const [m]u64, v: *const [4]u64, q: *[m]u64, r: *[4]u64) void {
    @memset(q, 0);
    var n: usize = 4;
    while (v[n - 1] == 0) n -= 1; // v != 0 ⇒ n >= 1

    if (n == 1) {
        // Divide u·2^s by d·2^s (normalised, so the reciprocal applies):
        // same quotient, remainder scaled by 2^s.
        const s: u6 = @intCast(@clz(v[0]));
        const d = v[0] << s;
        const inv = reciprocal(d);
        var rem: u64 = 0;
        var i: usize = m;
        if (s == 0) {
            while (i > 0) {
                i -= 1;
                const x = div128Pre(rem, u[i], d, inv); // rem < d
                q[i] = x.q;
                rem = x.r;
            }
        } else {
            const rs: u6 = @intCast(64 - @as(u7, s));
            rem = u[m - 1] >> rs; // < 2^s <= d
            while (i > 0) {
                i -= 1;
                const lo = (u[i] << s) | (if (i > 0) u[i - 1] >> rs else 0);
                const x = div128Pre(rem, lo, d, inv);
                q[i] = x.q;
                rem = x.r;
            }
        }
        r.* = .{ rem >> s, 0, 0, 0 };
        return;
    }

    // Normalise so the divisor's top limb has its high bit set.
    const s: u6 = @intCast(@clz(v[n - 1]));
    var vn: [4]u64 = undefined;
    var un: [m + 1]u64 = undefined;
    if (s == 0) {
        @memcpy(vn[0..n], v[0..n]);
        @memcpy(un[0..m], u[0..m]);
        un[m] = 0;
    } else {
        const rs: u6 = @intCast(64 - @as(u7, s));
        var i: usize = n - 1;
        while (i > 0) : (i -= 1) vn[i] = (v[i] << s) | (v[i - 1] >> rs);
        vn[0] = v[0] << s;
        un[m] = u[m - 1] >> rs;
        i = m - 1;
        while (i > 0) : (i -= 1) un[i] = (u[i] << s) | (u[i - 1] >> rs);
        un[0] = u[0] << s;
    }

    if (m < n) unreachable; // callers pass m >= 4 >= n
    const b: u128 = 1 << 64;
    var j: usize = m - n + 1;
    // Several quotient digits share the divisor's top limb: divide by its
    // reciprocal instead of one `div` per digit.
    const pre = j > 1;
    const v_top = if (pre) reciprocal(vn[n - 1]) else 0;
    while (j > 0) {
        j -= 1;
        const num = (@as(u128, un[j + n]) << 64) | un[j + n - 1];
        // un[j + n] <= vn[n - 1]; only equality gives a quotient >= 2^64.
        var qhat: u128 = undefined;
        var rhat: u128 = undefined;
        if (un[j + n] < vn[n - 1]) {
            const x = if (pre) div128Pre(un[j + n], un[j + n - 1], vn[n - 1], v_top) else div128(un[j + n], un[j + n - 1], vn[n - 1]);
            qhat = x.q;
            rhat = x.r;
        } else {
            qhat = num / vn[n - 1];
            rhat = num - qhat * vn[n - 1];
        }
        while (qhat >= b or qhat * vn[n - 2] > ((rhat << 64) | un[j + n - 2])) {
            qhat -= 1;
            rhat += vn[n - 1];
            if (rhat >= b) break;
        }
        // Multiply and subtract: un[j..j+n] -= qhat * vn.
        var k: i128 = 0;
        var t: i128 = 0;
        for (0..n) |i| {
            const p: u128 = qhat * vn[i];
            t = @as(i128, un[i + j]) - k - @as(i128, @as(u64, @truncate(p)));
            un[i + j] = @truncate(@as(u128, @bitCast(t)));
            k = @as(i128, @intCast(p >> 64)) - (t >> 64);
        }
        t = @as(i128, un[j + n]) - k;
        un[j + n] = @truncate(@as(u128, @bitCast(t)));

        q[j] = @truncate(qhat);
        if (t < 0) {
            // qhat was one too large: add the divisor back.
            q[j] -%= 1;
            var c: u128 = 0;
            for (0..n) |i| {
                const sum = @as(u128, un[i + j]) + vn[i] + c;
                un[i + j] = @truncate(sum);
                c = sum >> 64;
            }
            un[j + n] +%= @truncate(c);
        }
    }

    // Un-normalise the remainder.
    r.* = .{ 0, 0, 0, 0 };
    if (s == 0) {
        @memcpy(r[0..n], un[0..n]);
    } else {
        const rs: u6 = @intCast(64 - @as(u7, s));
        for (0..n) |i| r[i] = (un[i] >> s) | (un[i + 1] << rs);
    }
}

/// a / b, 0 when b == 0 (EVM DIV).
pub fn div(a: u256, b: u256) u256 {
    if (b == 0 or b > a) return 0;
    if (a >> 64 == 0) return @as(u64, @truncate(a)) / @as(u64, @truncate(b));
    if (a >> 128 == 0) return divRem128(@truncate(a), @truncate(b)).q;
    var q: [4]u64 = undefined;
    var r: [4]u64 = undefined;
    divRem(4, &limbs(a), &limbs(b), &q, &r);
    return fromLimbs(q);
}

/// a % b, 0 when b == 0 (EVM MOD).
pub fn mod(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    if (b > a) return a;
    if (a >> 64 == 0) return @as(u64, @truncate(a)) % @as(u64, @truncate(b));
    if (a >> 128 == 0) return divRem128(@truncate(a), @truncate(b)).r;
    var q: [4]u64 = undefined;
    var r: [4]u64 = undefined;
    divRem(4, &limbs(a), &limbs(b), &q, &r);
    return fromLimbs(r);
}

/// Signed division truncating toward zero (EVM SDIV; b == 0 ⇒ 0,
/// MIN / -1 ⇒ MIN by wrapping).
pub fn sdiv(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    const an = a >> 255 == 1;
    const bn = b >> 255 == 1;
    const ua = if (an) 0 -% a else a;
    const ub = if (bn) 0 -% b else b;
    const q = div(ua, ub);
    return if (an != bn) 0 -% q else q;
}

/// Signed remainder with the dividend's sign (EVM SMOD; b == 0 ⇒ 0).
pub fn smod(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    const an = a >> 255 == 1;
    const ua = if (an) 0 -% a else a;
    const ub = if (b >> 255 == 1) 0 -% b else b;
    const r = mod(ua, ub);
    return if (an) 0 -% r else r;
}

/// (a + b) % n without intermediate overflow; 0 when n == 0 (EVM ADDMOD).
pub fn addmod(a: u256, b: u256, n: u256) u256 {
    if (n == 0) return 0;
    const s = @addWithOverflow(a, b);
    if (s[1] == 0) return mod(s[0], n);
    // 257-bit sum.
    const l = limbs(s[0]);
    const u: [5]u64 = .{ l[0], l[1], l[2], l[3], 1 };
    var q: [5]u64 = undefined;
    var r: [4]u64 = undefined;
    divRem(5, &u, &limbs(n), &q, &r);
    return fromLimbs(r);
}

/// (a * b) % n over the full 512-bit product; 0 when n == 0 (EVM MULMOD).
pub fn mulmod(a: u256, b: u256, n: u256) u256 {
    if (n == 0) return 0;
    if ((a | b) >> 128 == 0) return mod(a * b, n);
    const x = limbs(a);
    const y = limbs(b);
    var p: [8]u64 = @splat(0);
    for (0..4) |i| {
        var c: u64 = 0;
        for (0..4) |j| {
            const t = @as(u128, x[i]) * y[j] + p[i + j] + c;
            p[i + j] = @truncate(t);
            c = @truncate(t >> 64);
        }
        p[i + 4] = c;
    }
    var q: [8]u64 = undefined;
    var r: [4]u64 = undefined;
    divRem(8, &p, &limbs(n), &q, &r);
    return fromLimbs(r);
}

// ---------------------------------------------------------------------------
// Tests: compare against the compiler's (bit-serial, obviously correct) wide
// integer division on structured random inputs.
// ---------------------------------------------------------------------------

fn refSdiv(a: u256, b: u256) u256 {
    const ai: i256 = @bitCast(a);
    const bi: i256 = @bitCast(b);
    return if (bi == 0) 0 else if (bi == -1) @bitCast(-%ai) else @bitCast(@divTrunc(ai, bi));
}

fn refSmod(a: u256, b: u256) u256 {
    const ai: i256 = @bitCast(a);
    const bi: i256 = @bitCast(b);
    return if (bi == 0 or bi == -1) 0 else @bitCast(@rem(ai, bi));
}

/// Random value with a random number of significant limbs and limb shapes
/// that hit the normalisation / qhat-correction corner cases.
fn sample(rng: std.Random) u256 {
    var l: [4]u64 = .{ 0, 0, 0, 0 };
    const nl = rng.uintAtMost(usize, 4);
    for (0..nl) |i| {
        l[i] = switch (rng.uintLessThan(u8, 6)) {
            0 => 0,
            1 => std.math.maxInt(u64),
            2 => @as(u64, 1) << rng.int(u6),
            3 => std.math.maxInt(u64) - rng.uintLessThan(u64, 4),
            4 => rng.int(u64) >> rng.int(u6),
            else => rng.int(u64),
        };
    }
    return fromLimbs(l);
}

test "bigint div/mod/addmod/mulmod match wide-integer reference" {
    var prng = std.Random.DefaultPrng.init(0x7a657374);
    const rng = prng.random();
    for (0..200_000) |_| {
        const a = sample(rng);
        const b = sample(rng);
        const n = sample(rng);
        try std.testing.expectEqual(if (b == 0) 0 else a / b, div(a, b));
        try std.testing.expectEqual(if (b == 0) 0 else a % b, mod(a, b));
        try std.testing.expectEqual(refSdiv(a, b), sdiv(a, b));
        try std.testing.expectEqual(refSmod(a, b), smod(a, b));
        const am: u256 = if (n == 0) 0 else @intCast((@as(u257, a) + b) % n);
        try std.testing.expectEqual(am, addmod(a, b, n));
        const mm: u256 = if (n == 0) 0 else @intCast((@as(u512, a) * b) % n);
        try std.testing.expectEqual(mm, mulmod(a, b, n));
    }
}

test "div128Pre matches div128" {
    var prng = std.Random.DefaultPrng.init(0x707265);
    const rng = prng.random();
    for (0..1_000_000) |i| {
        const d: u64 = switch (i % 4) {
            0 => (1 << 63) | rng.int(u64),
            1 => std.math.maxInt(u64) - rng.uintLessThan(u64, 3),
            2 => (1 << 63) + rng.uintLessThan(u64, 3),
            else => (1 << 63) | (rng.int(u64) >> rng.int(u6)),
        };
        const hi: u64 = switch (rng.uintLessThan(u8, 3)) {
            0 => d - 1 - rng.uintLessThan(u64, 2),
            1 => rng.uintLessThan(u64, 4),
            else => rng.uintLessThan(u64, d),
        };
        const lo: u64 = if (rng.boolean()) rng.int(u64) else std.math.maxInt(u64) - rng.uintLessThan(u64, 2);
        try std.testing.expectEqual(div128(hi, lo, d), div128Pre(hi, lo, d, reciprocal(d)));
    }
}

test "bigint edge values" {
    const max = std.math.maxInt(u256);
    const min_i: u256 = 1 << 255;
    const vals = [_]u256{ 0, 1, 2, 3, max, max - 1, min_i, min_i - 1, min_i + 1, 1 << 64, (1 << 64) - 1, 1 << 128, (1 << 128) - 1, 1 << 192, (1 << 192) + 1, 0xffff_ffff_ffff_ffff_0000_0000_0000_0000_ffff_ffff_ffff_ffff };
    for (vals) |a| for (vals) |b| {
        try std.testing.expectEqual(if (b == 0) 0 else a / b, div(a, b));
        try std.testing.expectEqual(if (b == 0) 0 else a % b, mod(a, b));
        try std.testing.expectEqual(refSdiv(a, b), sdiv(a, b));
        try std.testing.expectEqual(refSmod(a, b), smod(a, b));
        for (vals) |n| {
            const am: u256 = if (n == 0) 0 else @intCast((@as(u257, a) + b) % n);
            try std.testing.expectEqual(am, addmod(a, b, n));
            const mm: u256 = if (n == 0) 0 else @intCast((@as(u512, a) * b) % n);
            try std.testing.expectEqual(mm, mulmod(a, b, n));
        }
    };
}
