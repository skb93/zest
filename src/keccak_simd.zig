//! 4-way Keccak-f[1600]: four independent states, lane i of state j in
//! element j of `s[i]` (`@Vector(4, u64)` = one 256-bit AVX2 register).
//!
//! This file is its own build module (`keccak_simd` in build.zig) compiled for
//! the host CPU *minus every AVX-512 feature*: on the Xeon 6246 the AVX-512
//! frequency licence costs more than the SIMD gains (see README). Without
//! AVX-512VL the compiler cannot use `vprolq`/`vpternlogq` or ymm16–31, so a
//! rotation is shift+shift+or (or one `vpshufb` for multiples of 8) and χ is
//! `vpandn`+`vpxor`. The entry points are `noinline` on purpose: LLVM may
//! inline a callee with fewer target features into a caller with more, and
//! the inlined copy would then be compiled with the caller's (AVX-512) ones.
//!
//! Everything that touches the vector state (zeroing, absorbing, extracting
//! the digests) stays in this module, or the caller's AVX-512 code generation
//! would handle it (it did: `vpermpd zmm` lane extraction).
//! Callers go through `keccak.zig` (`keccakMany`); the differential tests live there.

const std = @import("std");
const builtin = @import("builtin");

comptime {
    // build.zig strips AVX-512 from this module; fail loudly if that ever regresses.
    if (builtin.cpu.arch == .x86_64 and std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f))
        @compileError("keccak_simd must be compiled without AVX-512 (see build.zig noAvx512)");
}

/// Worth using only with 256-bit vectors: compiled for SSE2 only (a portable
/// build) the 4-way kernel measured no faster than four scalar hashes.
pub const enabled = builtin.cpu.arch == .x86_64 and std.Target.x86.featureSetHas(builtin.cpu.features, .avx2);

pub const V = @Vector(4, u64);
pub const State = [25]V;
pub const rate = 136;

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

inline fn rotl(x: V, comptime n: u6) V {
    if (n == 0) return x;
    return (x << @splat(n)) | (x >> @splat(@as(u6, @intCast(64 - @as(u7, n)))));
}

/// One round A → E, the same θ/ρ/π/χ/ι plane-fused schedule as the scalar `keccak.round`.
inline fn round(a: *const State, e: *State, rc: u64) void {
    var c: [5]V = undefined;
    inline for (0..5) |x| c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    var d: [5]V = undefined;
    inline for (0..5) |x| d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
    inline for (0..5) |Y| {
        var b: [5]V = undefined;
        inline for (0..5) |X| {
            const x = (X + 3 * Y) % 5;
            const y = X;
            b[X] = rotl(a[x + 5 * y] ^ d[x], rho[x + 5 * y]);
        }
        inline for (0..5) |X| e[X + 5 * Y] = b[X] ^ (~b[(X + 1) % 5] & b[(X + 2) % 5]);
    }
    e[0] ^= @as(V, @splat(rc));
}

inline fn permuteInline(s: *State) void {
    @setEvalBranchQuota(20000);
    var a = s.*;
    var e: State = undefined;
    var i: usize = 0;
    while (i < 24) : (i += 2) {
        round(&a, &e, RC[i]);
        round(&e, &a, RC[i + 1]);
    }
    s.* = a;
}

/// Keccak-f[1600] on all four states.
pub noinline fn permute(s: *State) void {
    permuteInline(s);
}

/// XOR one 136-byte block per state into `s` (state j takes `blocks[j]`), then permute.
inline fn absorbPermute(s: *State, blocks: *const [4][*]const u8) void {
    inline for (0..rate / 8) |i| {
        const w: V = .{
            std.mem.readInt(u64, blocks[0][i * 8 ..][0..8], .little),
            std.mem.readInt(u64, blocks[1][i * 8 ..][0..8], .little),
            std.mem.readInt(u64, blocks[2][i * 8 ..][0..8], .little),
            std.mem.readInt(u64, blocks[3][i * 8 ..][0..8], .little),
        };
        s[i] ^= w;
    }
    permuteInline(s);
}

const zero_block: [rate]u8 = @splat(0);

/// keccak256 of four messages in one 4-way state: `outs[j].* = keccak256(msgs[j])`.
/// Lengths may differ; a lane that has absorbed its last block rides along
/// (absorbing zero blocks) until the longest one is done.
pub noinline fn hash4(msgs: *const [4][]const u8, outs: *const [4]*[32]u8) void {
    var s: State = @splat(@splat(0));
    var last: [4]usize = undefined; // index of each lane's final (padded) block
    var tails: [4][rate]u8 = undefined;
    var max_last: usize = 0;
    for (0..4) |j| {
        const len = msgs[j].len;
        last[j] = len / rate;
        max_last = @max(max_last, last[j]);
        const rem = len - last[j] * rate;
        tails[j] = @splat(0);
        @memcpy(tails[j][0..rem], msgs[j][last[j] * rate ..]);
        tails[j][rem] ^= 0x01;
        tails[j][rate - 1] ^= 0x80;
    }
    for (0..max_last + 1) |b| {
        var ptrs: [4][*]const u8 = undefined;
        for (0..4) |j| {
            ptrs[j] = if (b < last[j]) msgs[j].ptr + b * rate else if (b == last[j]) &tails[j] else &zero_block;
        }
        absorbPermute(&s, &ptrs);
        inline for (0..4) |j| if (b == last[j]) {
            inline for (0..4) |w| std.mem.writeInt(u64, outs[j][w * 8 ..][0..8], s[w][j], .little);
        };
    }
}
