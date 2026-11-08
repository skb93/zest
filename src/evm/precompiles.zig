//! Precompiled contracts (Cancun: 0x01–0x0a; Prague adds EIP-2537 0x0b–0x11; Osaka P256VERIFY).
//!
//! Implemented: ecrecover, sha256, ripemd160, identity, modexp, blake2f,
//! bn254 add/mul/pairing (pure Zig reference), KZG point evaluation
//! (c-kzg-4844), BLS12-381 (blst). Unknown ids return `error.NotImplemented`
//! so the test runner reports them as unsupported, never as passes.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const secp = @import("../secp256k1.zig");
const ripemd = @import("../ripemd160.zig");
const bls = @import("../crypto/bls12_381.zig");
const kzg = @import("../crypto/kzg.zig");
const bn254 = @import("../crypto/bn254.zig");
const p256 = @import("../crypto/p256.zig");
const Fork = @import("interpreter.zig").Fork;

pub const last: u8 = 0x11;
/// Last precompile before Prague (EIP-4844 point evaluation, Cancun); 0x0b–0x11 are EIP-2537 (Prague).
pub const last_cancun: u8 = 0x0a;

/// Last precompile before Cancun (0x09 BLAKE2F).
pub const last_shanghai: u8 = 0x09;

fn lastOf(fork: Fork) u16 {
    return if (fork.atLeast(.prague)) last else if (fork.atLeast(.cancun)) last_cancun else last_shanghai;
}

/// EIP-7951 P256VERIFY (Osaka).
pub const p256_verify: u16 = 0x100;

pub fn index(fork: Fork, addr: P.Address) ?u16 {
    for (addr[0..18]) |b| if (b != 0) return null;
    const id = std.mem.readInt(u16, addr[18..20], .big);
    if (id >= 1 and id <= lastOf(fork)) return id;
    if (id == p256_verify and fork.atLeast(.osaka)) return id;
    return null;
}

/// Addresses warmed at the start of every transaction (EIP-2929).
pub fn warmSet(fork: Fork, buf: *[last + 1]u16) []const u16 {
    var n: usize = 0;
    var id: u16 = 1;
    while (id <= lastOf(fork)) : (id += 1) {
        buf[n] = id;
        n += 1;
    }
    if (fork.atLeast(.osaka)) {
        buf[n] = p256_verify;
        n += 1;
    }
    return buf[0..n];
}

pub fn address(id: u16) P.Address {
    var a: P.Address = @splat(0);
    std.mem.writeInt(u16, a[18..20], id, .big);
    return a;
}

inline fn words(len: usize) u64 {
    return (@as(u64, len) + 31) / 32;
}

/// Run precompile `id`. Returns gas used, or null on failure (all gas consumed).
pub fn run(gpa: Allocator, fork: Fork, id: u16, input: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    switch (id) {
        0x01 => {
            const cost = 3000;
            if (gas < cost) return null;
            var buf: [128]u8 = @splat(0);
            const n = @min(input.len, 128);
            @memcpy(buf[0..n], input[0..n]);
            const v = P.u256FromBytes(buf[32..64]);
            if (v != 27 and v != 28) return cost;
            const r = P.u256FromBytes(buf[64..96]);
            const s = P.u256FromBytes(buf[96..128]);
            if (secp.recoverAddress(buf[0..32].*, @intCast(v - 27), r, s)) |addr| {
                try out.appendNTimes(gpa, 0, 12);
                try out.appendSlice(gpa, &addr);
            }
            return cost;
        },
        0x02 => {
            const cost = 60 + 12 * words(input.len);
            if (gas < cost) return null;
            var h: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(input, &h, .{});
            try out.appendSlice(gpa, &h);
            return cost;
        },
        0x03 => {
            const cost = 600 + 120 * words(input.len);
            if (gas < cost) return null;
            try out.appendNTimes(gpa, 0, 12);
            try out.appendSlice(gpa, &ripemd.hash(input));
            return cost;
        },
        0x04 => {
            const cost = 15 + 3 * words(input.len);
            if (gas < cost) return null;
            try out.appendSlice(gpa, input);
            return cost;
        },
        0x05 => return modexp(gpa, fork, input, gas, out),
        0x06 => return bn254.ecAdd(gpa, input, gas, out),
        0x07 => return bn254.ecMul(gpa, input, gas, out),
        0x08 => return bn254.ecPairing(gpa, input, gas, out),
        0x09 => {
            if (input.len != 213) return null;
            const rounds = std.mem.readInt(u32, input[0..4], .big);
            if (gas < rounds) return null;
            if (input[212] > 1) return null;
            var h: [8]u64 = undefined;
            var m: [16]u64 = undefined;
            for (&h, 0..) |*x, i| x.* = std.mem.readInt(u64, input[4 + i * 8 ..][0..8], .little);
            for (&m, 0..) |*x, i| x.* = std.mem.readInt(u64, input[68 + i * 8 ..][0..8], .little);
            const t0 = std.mem.readInt(u64, input[196..204], .little);
            const t1 = std.mem.readInt(u64, input[204..212], .little);
            blake2f(&h, &m, t0, t1, input[212] == 1, rounds);
            for (h) |x| {
                var b: [8]u8 = undefined;
                std.mem.writeInt(u64, &b, x, .little);
                try out.appendSlice(gpa, &b);
            }
            return rounds;
        },
        0x0a => {
            const cost = 50000;
            if (gas < cost or input.len != 192) return null;
            const commitment = input[96..144];
            var vh: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(commitment, &vh, .{});
            vh[0] = 0x01;
            if (!std.mem.eql(u8, &vh, input[0..32])) return null;
            const verdict = kzg.verifyProof(commitment[0..48], input[32..64], input[64..96], input[144..192]) catch
                @panic("KZG trusted setup failed to load");
            switch (verdict) {
                .valid => {},
                .invalid, .malformed => return null,
            }
            try out.appendSlice(gpa, &P.u256ToBytes(kzg.field_elements_per_blob));
            try out.appendSlice(gpa, &P.u256ToBytes(kzg.bls_modulus));
            return cost;
        },
        0x0b...0x11 => return bls.run(gpa, @intCast(id), input, gas, out),
        p256_verify => {
            const cost = 6900;
            if (gas < cost) return null;
            if (input.len == 160 and p256.verify(input[0..160])) {
                try out.appendNTimes(gpa, 0, 31);
                try out.append(gpa, 1);
            }
            return cost;
        },
        else => return error.NotImplemented,
    }
}

// ---------------------------------------------------------------------------
// MODEXP (EIP-198, gas per EIP-2565)
// ---------------------------------------------------------------------------

/// Read a 32-byte big-endian length field at `off`, zero-padded.
fn readLen(input: []const u8, off: usize) u256 {
    var buf: [32]u8 = @splat(0);
    if (off < input.len) {
        const n = @min(32, input.len - off);
        @memcpy(buf[0..n], input[off..][0..n]);
    }
    return P.u256FromBytes(&buf);
}

/// `len` bytes of `input` starting at `off`, zero-padded, as a fresh slice.
fn slicePadded(gpa: Allocator, input: []const u8, off: u64, len: u64) ![]u8 {
    const out = try gpa.alloc(u8, @intCast(len));
    @memset(out, 0);
    if (off < input.len) {
        const o: usize = @intCast(off);
        const n = @min(out.len, input.len - o);
        @memcpy(out[0..n], input[o..][0..n]);
    }
    return out;
}

fn modexp(gpa: Allocator, fork: Fork, input: []const u8, gas: u64, out: *std.ArrayList(u8)) !?u64 {
    const osaka = fork.atLeast(.osaka);
    const blen256 = readLen(input, 0);
    const elen256 = readLen(input, 32);
    const mlen256 = readLen(input, 64);

    // Multiplication complexity is zero when both base and modulus are empty:
    // the call then costs the 200 minimum no matter how long the exponent is.
    // EIP-7823 (Osaka): every length is capped at 1024 bytes.
    if (osaka and (blen256 > 1024 or elen256 > 1024 or mlen256 > 1024)) return null;
    const min_gas: u64 = if (osaka) 500 else 200;
    if (!osaka and blen256 == 0 and mlen256 == 0) return if (gas < min_gas) null else min_gas;
    // Any non-trivial length beyond 2^32 costs far more than 2^64 gas.
    const limit = std.math.maxInt(u32);
    if (blen256 > limit or elen256 > limit or mlen256 > limit) return null;
    const blen: u64 = @intCast(blen256);
    const elen: u64 = @intCast(elen256);
    const mlen: u64 = @intCast(mlen256);

    // Iteration count from the first (up to) 32 bytes of the exponent.
    var ehead: [32]u8 = @splat(0);
    {
        const off = 96 + blen;
        const n = @min(elen, 32);
        if (off < input.len) {
            const o: usize = @intCast(off);
            const avail = @min(n, input.len - o);
            @memcpy(ehead[32 - n ..][0..avail], input[o..][0..avail]);
        }
    }
    const ehead_v = P.u256FromBytes(&ehead);
    const ebits: u64 = 256 - @as(u64, @clz(ehead_v));
    var iters: u64 = if (elen <= 32)
        (if (ehead_v == 0) 0 else ebits - 1)
    else
        (if (osaka) @as(u64, 16) else 8) * (elen - 32) + (if (ebits > 0) ebits - 1 else 0);
    if (iters == 0) iters = 1;

    const max_len = @max(blen, mlen);
    const wl = (max_len + 7) / 8;
    // EIP-7883 (Osaka): complexity floor of 16, doubled above 32 bytes, no /3 divisor.
    const mult: u128 = if (osaka) (if (max_len <= 32) 16 else 2 * @as(u128, wl) * wl) else @as(u128, wl) * wl;
    const raw = if (osaka) mult * iters else mult * iters / 3;
    const cost: u64 = if (raw > std.math.maxInt(u64)) std.math.maxInt(u64) else @max(min_gas, @as(u64, @intCast(raw)));
    if (gas < cost) return null;
    if (mlen == 0) return cost;

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const base_b = try slicePadded(ar, input, 96, blen);
    const exp_b = try slicePadded(ar, input, 96 + blen, elen);
    const mod_b = try slicePadded(ar, input, 96 + blen + elen, mlen);

    const res = try ar.alloc(u8, @intCast(mlen));
    try bigModexp(ar, base_b, exp_b, mod_b, res);
    try out.appendSlice(gpa, res);
    return cost;
}

const Big = std.math.big.int.Managed;
const Limb = std.math.big.Limb;

fn bigFromBytes(ar: Allocator, b: []const u8) !Big {
    const limb_bytes = @sizeOf(Limb);
    const n = (b.len + limb_bytes - 1) / limb_bytes;
    const limbs = try ar.alloc(Limb, @max(n, 1));
    @memset(limbs, 0);
    for (b, 0..) |byte, i| {
        const pos = b.len - 1 - i; // little-endian byte position
        limbs[pos / limb_bytes] |= @as(Limb, byte) << @intCast((pos % limb_bytes) * 8);
    }
    var len = limbs.len;
    while (len > 1 and limbs[len - 1] == 0) len -= 1;
    var m = try Big.init(ar);
    try m.copy(.{ .limbs = limbs[0..len], .positive = true });
    return m;
}

fn bigModexp(ar: Allocator, base_b: []const u8, exp_b: []const u8, mod_b: []const u8, res: []u8) !void {
    @memset(res, 0);
    var m = try bigFromBytes(ar, mod_b);
    if (m.eqlZero()) return;
    var b = try bigFromBytes(ar, base_b);
    var q = try Big.init(ar);
    var tmp = try Big.init(ar);
    try tmp.copy(b.toConst());
    try q.divTrunc(&b, &tmp, &m); // b := base mod m
    var acc = try Big.init(ar);
    try tmp.set(1);
    try q.divTrunc(&acc, &tmp, &m); // acc := 1 mod m (0 when m == 1)

    for (exp_b) |byte| {
        var bit: u4 = 8;
        while (bit > 0) {
            bit -= 1;
            try tmp.sqr(&acc);
            try q.divTrunc(&acc, &tmp, &m);
            if ((byte >> @intCast(bit)) & 1 == 1) {
                try tmp.mul(&acc, &b);
                try q.divTrunc(&acc, &tmp, &m);
            }
        }
    }
    acc.toConst().writeTwosComplement(res, .big);
}

// ---------------------------------------------------------------------------
// BLAKE2b compression function F (EIP-152)
// ---------------------------------------------------------------------------

const blake_iv = [8]u64{
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
};

const sigma = [10][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    .{ 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    .{ 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    .{ 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    .{ 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    .{ 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    .{ 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    .{ 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    .{ 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
};

inline fn g(v: *[16]u64, a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) void {
    v[a] = v[a] +% v[b] +% x;
    v[d] = std.math.rotr(u64, v[d] ^ v[a], 32);
    v[c] = v[c] +% v[d];
    v[b] = std.math.rotr(u64, v[b] ^ v[c], 24);
    v[a] = v[a] +% v[b] +% y;
    v[d] = std.math.rotr(u64, v[d] ^ v[a], 16);
    v[c] = v[c] +% v[d];
    v[b] = std.math.rotr(u64, v[b] ^ v[c], 63);
}

fn blake2f(h: *[8]u64, m: *const [16]u64, t0: u64, t1: u64, final: bool, rounds: u32) void {
    var v: [16]u64 = undefined;
    v[0..8].* = h.*;
    v[8..16].* = blake_iv;
    v[12] ^= t0;
    v[13] ^= t1;
    if (final) v[14] = ~v[14];
    var i: u32 = 0;
    while (i < rounds) : (i += 1) {
        const s = &sigma[i % 10];
        g(&v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (0..8) |k| h[k] ^= v[k] ^ v[k + 8];
}

test "modexp small" {
    var out: [1]u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try bigModexp(arena.allocator(), &.{3}, &.{5}, &.{7}, &out); // 3^5 mod 7 = 243 mod 7 = 5
    try std.testing.expectEqual(@as(u8, 5), out[0]);
}
