//! Keccak-256 (the Ethereum variant: original Keccak padding 0x01, not SHA-3's 0x06).
//!
//! A one-shot hasher specialised for the sizes the client hashes all the time
//! (32/64-byte keys, trie nodes up to ~600 bytes, code). Compared with
//! `std.crypto.hash.sha3.Keccak256` it keeps the 25 lanes in local variables
//! for the whole permutation (two rounds per loop iteration, ping-ponging
//! between two lane sets so no lane is ever moved), fuses θ/ρ/π/χ/ι per output
//! plane in the style of XKCP's `KeccakP-1600-64.macros`, and absorbs input
//! straight from the caller's buffer without the streaming wrapper's copies.
//! ~11–16% faster than std across 32 B … 4 KB on the Xeon 6246 (`zest-bench keccak`).
//!
//! Plain 64-bit scalar code only (no SIMD, in particular no AVX-512): the
//! compiler is free to use BMI1 `andn` / BMI2 `rorx` where the target has them.

const std = @import("std");

pub const Hash = [32]u8;

const rate = 136; // bytes absorbed per permutation: 200 − 2·32 (capacity 512 bits)

const RC = [24]u64{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

/// ρ rotation offsets, indexed by lane x + 5y.
const rho = [25]u6{
    0,  1,  62, 28, 27,
    36, 44, 6,  55, 20,
    3,  10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2,  61, 56, 14,
};

inline fn rotl(x: u64, comptime n: u6) u64 {
    return std.math.rotl(u64, x, n);
}

/// One round A → E (θ, ρ, π, χ, ι). All indices are comptime, so after
/// inlining both arrays live entirely in registers / spill slots.
inline fn round(a: *const [25]u64, e: *[25]u64, rc: u64) void {
    var c: [5]u64 = undefined;
    inline for (0..5) |x| c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    var d: [5]u64 = undefined;
    inline for (0..5) |x| d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
    // Output plane Y: B[X,Y] = rotl(A[x,y] ^ D[x], rho[x,y]) with x = (X + 3Y) % 5, y = X.
    inline for (0..5) |Y| {
        var b: [5]u64 = undefined;
        inline for (0..5) |X| {
            const x = (X + 3 * Y) % 5;
            const y = X;
            b[X] = rotl(a[x + 5 * y] ^ d[x], rho[x + 5 * y]);
        }
        inline for (0..5) |X| e[X + 5 * Y] = b[X] ^ (~b[(X + 1) % 5] & b[(X + 2) % 5]);
    }
    e[0] ^= rc;
}

/// Keccak-f[1600] on a lane array (little-endian lane order), two rounds per
/// loop iteration (~1.5 KB of code; a fully unrolled version is 17 KB and
/// measured ~7% slower).
pub fn permute(s: *[25]u64) void {
    @setEvalBranchQuota(20000);
    var a = s.*;
    var e: [25]u64 = undefined;
    var i: usize = 0;
    while (i < 24) : (i += 2) {
        round(&a, &e, RC[i]);
        round(&e, &a, RC[i + 1]);
    }
    s.* = a;
}

inline fn absorbBlock(s: *[25]u64, block: *const [rate]u8) void {
    inline for (0..rate / 8) |i| s[i] ^= std.mem.readInt(u64, block[i * 8 ..][0..8], .little);
}

/// keccak256(data).
pub fn hash(data: []const u8) Hash {
    var s: [25]u64 = @splat(0);
    var in = data;
    while (in.len >= rate) {
        absorbBlock(&s, in[0..rate]);
        permute(&s);
        in = in[rate..];
    }
    // Last (partial) block with Keccak padding: 0x01 … 0x80.
    var last: [rate]u8 = @splat(0);
    @memcpy(last[0..in.len], in);
    last[in.len] ^= 0x01;
    last[rate - 1] ^= 0x80;
    absorbBlock(&s, &last);
    permute(&s);
    var out: Hash = undefined;
    inline for (0..4) |i| std.mem.writeInt(u64, out[i * 8 ..][0..8], s[i], .little);
    return out;
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const StdKeccak = std.crypto.hash.sha3.Keccak256;

fn stdHash(data: []const u8) Hash {
    var h: Hash = undefined;
    StdKeccak.hash(data, &h, .{});
    return h;
}

test "keccak256 known answers" {
    const P = @import("primitives.zig");
    try testing.expectEqual(P.hexBytes(32, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"), hash(""));
    try testing.expectEqual(P.hexBytes(32, "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"), hash("abc"));
    try testing.expectEqual(P.hexBytes(32, "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"), hash(&.{0x80}));
}

test "keccak256 matches std on random inputs, lengths 0..1000 and rate boundaries" {
    var prng = std.Random.DefaultPrng.init(0x6b656363616b);
    const rnd = prng.random();
    var buf: [1200]u8 = undefined;
    // Every length 0..1000 (covers 135/136/137, 271/272/273, ...), several random fillings each.
    for (0..1001) |len| {
        for (0..3) |_| {
            rnd.bytes(buf[0..len]);
            try testing.expectEqual(stdHash(buf[0..len]), hash(buf[0..len]));
        }
    }
    // Extra rate-boundary stress with special byte patterns (all-zero, all-0xff) and unaligned slices.
    for ([_]usize{ 0, 1, 31, 32, 33, 63, 64, 65, 134, 135, 136, 137, 271, 272, 273, 543, 544, 545, 1088, 1199 }) |len| {
        for ([_]u8{ 0x00, 0xff, 0x01, 0x80 }) |fill| {
            @memset(buf[0..len], fill);
            try testing.expectEqual(stdHash(buf[0..len]), hash(buf[0..len]));
        }
        if (len + 1 <= buf.len) {
            rnd.bytes(buf[0 .. len + 1]);
            try testing.expectEqual(stdHash(buf[1 .. len + 1]), hash(buf[1 .. len + 1]));
        }
    }
}

test "permute matches std KeccakF(1600)" {
    var prng = std.Random.DefaultPrng.init(42);
    const rnd = prng.random();
    for (0..200) |_| {
        var s: [25]u64 = undefined;
        for (&s) |*l| l.* = rnd.int(u64);
        var ref = std.crypto.core.keccak.KeccakF(1600){ .st = s };
        ref.permute();
        permute(&s);
        try testing.expectEqual(ref.st, s);
    }
}
