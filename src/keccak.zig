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
// Batch hashing: four independent messages per 4-way permutation (AVX2).

const simd = @import("keccak_simd");

/// Inputs per sorting window of `keccakMany` (stack-sized bookkeeping).
const window = 64;
/// Benchmark switch (`zest-bench rootab`): hash every batch with the scalar
/// hasher, for same-process A/B runs. The results are identical either way.
pub var force_scalar = false;
/// Groups with fewer real messages than this go to the scalar hasher.
pub const min_simd_group = 2;

/// Padded block count of a message.
inline fn blocksOf(len: usize) usize {
    return len / rate + 1;
}

/// `outputs[i] = hash(inputs[i])` for independent messages of any length.
/// Messages are grouped four at a time, sorted by block count within windows
/// of 64 so the lanes of one 4-way permutation finish together; a lane that
/// finishes early just rides along. Leftover singletons are hashed scalar.
pub fn keccakMany(inputs: []const []const u8, outputs: []Hash) void {
    std.debug.assert(inputs.len == outputs.len);
    if (force_scalar) {
        for (inputs, outputs) |in, *out| out.* = hash(in);
        return;
    }
    var done: usize = 0;
    while (done < inputs.len) {
        const n = @min(inputs.len - done, window);
        manyWindow(inputs[done..][0..n], outputs[done..][0..n]);
        done += n;
    }
}

fn manyWindow(inputs: []const []const u8, outputs: []Hash) void {
    const n = inputs.len;
    if (n < min_simd_group or !simd.enabled) {
        for (inputs, outputs) |in, *out| out.* = hash(in);
        return;
    }
    // Counting sort of the indices by block count (≥ 8 blocks share a bucket).
    const buckets = 8;
    var count: [buckets + 1]u8 = @splat(0);
    for (inputs) |in| count[@min(blocksOf(in.len), buckets)] += 1;
    var start: [buckets + 1]u8 = undefined;
    var acc: u8 = 0;
    for (0..buckets + 1) |b| {
        start[b] = acc;
        acc += count[b];
    }
    var order: [window]u8 = undefined;
    for (inputs, 0..) |in, i| {
        const b = @min(blocksOf(in.len), buckets);
        order[start[b]] = @intCast(i);
        start[b] += 1;
    }
    var i: usize = 0;
    while (i < n) {
        const m = @min(4, n - i);
        if (m < min_simd_group) {
            for (order[i..n]) |k| outputs[k] = hash(inputs[k]);
            return;
        }
        var msgs: [4][]const u8 = @splat("");
        var outs: [4]*Hash = undefined;
        var discard: [4]Hash = undefined;
        for (0..4) |j| {
            if (j < m) {
                msgs[j] = inputs[order[i + j]];
                outs[j] = &outputs[order[i + j]];
            } else outs[j] = &discard[j];
        }
        simd.hash4(&msgs, &outs);
        i += m;
    }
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

test "4-way permute matches std KeccakF(1600) per lane" {
    var prng = std.Random.DefaultPrng.init(0x34776179);
    const rnd = prng.random();
    for (0..100) |_| {
        var lanes: [25][4]u64 = undefined;
        var ref: [4]std.crypto.core.keccak.KeccakF(1600) = undefined;
        for (0..25) |i| {
            for (0..4) |j| {
                const w = rnd.int(u64);
                lanes[i][j] = w;
                ref[j].st[i] = w;
            }
        }
        var s: simd.State = undefined;
        for (&s, lanes) |*v, l| v.* = l;
        simd.permute(&s);
        for (&lanes, s) |*l, v| l.* = v;
        for (0..4) |j| {
            ref[j].permute();
            for (0..25) |i| try testing.expectEqual(ref[j].st[i], lanes[i][j]);
        }
    }
}

/// Batch result must equal both the scalar hasher and std, message by message.
fn checkBatch(inputs: []const []const u8) !void {
    var outs: [200]Hash = undefined;
    keccakMany(inputs, outs[0..inputs.len]);
    for (inputs, outs[0..inputs.len]) |in, o| {
        try testing.expectEqual(stdHash(in), o);
        try testing.expectEqual(hash(in), o);
    }
}

test "keccakMany matches scalar and std: every batch size, mixed lengths 0..2000, unaligned" {
    var prng = std.Random.DefaultPrng.init(0x6d616e79);
    const rnd = prng.random();
    const pool = try testing.allocator.alloc(u8, 2100 * 8);
    defer testing.allocator.free(pool);
    rnd.bytes(pool);
    const boundaries = [_]usize{ 0, 1, 31, 32, 33, 135, 136, 137, 271, 272, 273, 407, 408, 409, 543, 544, 545, 1087, 1088, 1089, 2000 };
    var inputs: [200][]const u8 = undefined;
    // Batch sizes 1..140 (crosses the 64-message window twice; every 4-group remainder).
    for (1..141) |n| {
        for (0..3) |round_| {
            for (inputs[0..n], 0..) |*in, k| {
                const len = switch (round_) {
                    0 => rnd.uintAtMost(usize, 2000), // mixed lengths
                    1 => boundaries[rnd.uintLessThan(usize, boundaries.len)],
                    else => rnd.uintAtMost(usize, 140), // single-block heavy (trie nodes)
                };
                const off = rnd.uintAtMost(usize, 7) + (k % 8) * 2100; // unaligned starts
                in.* = pool[off..][0..len];
            }
            try checkBatch(inputs[0..n]);
        }
    }
    // Every length 0..2000 at least once, four equal-length lanes and four consecutive lengths.
    for (0..2001) |len| {
        for (0..4) |j| inputs[j] = pool[j * 2100 + (len & 7) ..][0..len];
        try checkBatch(inputs[0..4]);
        for (0..4) |j| inputs[j] = pool[j * 2100 + 1 ..][0..@min(len + j, 2000)];
        try checkBatch(inputs[0..4]);
    }
    // Rate boundaries with special byte patterns in every lane position.
    var fills: [4][600]u8 = undefined;
    for ([_]u8{ 0x00, 0xff, 0x01, 0x80 }, 0..) |fill, j| @memset(&fills[j], fill);
    for (boundaries) |len| {
        if (len > 600) continue;
        for (0..4) |rot| {
            for (0..4) |j| inputs[j] = fills[(j + rot) % 4][0..len];
            try checkBatch(inputs[0..4]);
        }
    }
}
