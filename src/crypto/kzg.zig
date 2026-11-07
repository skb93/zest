//! KZG point evaluation (EIP-4844 precompile 0x0a) via c-kzg-4844.

const std = @import("std");
const setup = @import("trusted_setup");

/// Verifier-only load: the 65 G2 monomial points (+ a consistency pairing against
/// [τ]G1). The full c-kzg load (8,192 G1 decompressions + FK20 tables) took ~1.7 s and
/// is never needed by the precompile.
extern fn zest_kzg_load(g1m: [*]const u8, g1m_len: u64, g2m: [*]const u8, g2m_len: u64) c_int;
extern fn zest_kzg_verify_proof(commitment: *const [48]u8, z: *const [32]u8, y: *const [32]u8, proof: *const [48]u8) c_int;

var state: std.atomic.Value(u8) = .init(0); // 0 = not loaded, 1 = loading, 2 = ready, 3 = failed

/// Load the mainnet trusted setup once (thread-safe).
pub fn ensureLoaded() !void {
    while (true) {
        switch (state.load(.acquire)) {
            2 => return,
            3 => return error.TrustedSetupLoadFailed,
            1 => std.atomic.spinLoopHint(),
            else => if (state.cmpxchgStrong(0, 1, .acquire, .monotonic) == null) {
                const rc = zest_kzg_load(
                    setup.g1_monomial_bytes.ptr,
                    setup.g1_monomial_bytes.len,
                    setup.g2_monomial_bytes.ptr,
                    setup.g2_monomial_bytes.len,
                );
                state.store(if (rc == 0) 2 else 3, .release);
            },
        }
    }
}

pub const Verdict = enum { valid, invalid, malformed };

pub fn verifyProof(commitment: *const [48]u8, z: *const [32]u8, y: *const [32]u8, proof: *const [48]u8) !Verdict {
    try ensureLoaded();
    return switch (zest_kzg_verify_proof(commitment, z, y, proof)) {
        1 => .valid,
        0 => .invalid,
        else => .malformed,
    };
}

pub const field_elements_per_blob: u256 = 4096;
pub const bls_modulus: u256 = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

// ---------------------------------------------------------------------------
// Differential test: verifier-only settings vs the full c-kzg settings.
// ---------------------------------------------------------------------------

extern fn zest_kzg_load_full(g1m: [*]const u8, g1m_len: u64, g1l: [*]const u8, g1l_len: u64, g2m: [*]const u8, g2m_len: u64) c_int;
extern fn zest_kzg_full_verify_proof(commitment: *const [48]u8, z: *const [32]u8, y: *const [32]u8, proof: *const [48]u8) c_int;
extern fn zest_kzg_full_prove(blob: [*]const u8, z: *const [32]u8, commitment: *[48]u8, proof: *[48]u8, y: *[32]u8) c_int;

/// A field element < BLS modulus as 32 big-endian bytes (top byte cleared).
fn randomFr(rnd: std.Random) [32]u8 {
    var b: [32]u8 = undefined;
    rnd.bytes(&b);
    b[0] &= 0x3f;
    return b;
}

test "verifier-only KZG settings agree with full c-kzg settings" {
    const testing = std.testing;
    try ensureLoaded();
    try testing.expectEqual(@as(c_int, 0), zest_kzg_load_full(
        setup.g1_monomial_bytes.ptr,
        setup.g1_monomial_bytes.len,
        setup.g1_lagrange_bytes.ptr,
        setup.g1_lagrange_bytes.len,
        setup.g2_monomial_bytes.ptr,
        setup.g2_monomial_bytes.len,
    ));
    var prng = std.Random.DefaultPrng.init(0x4844);
    const rnd = prng.random();
    const blob = try testing.allocator.alloc(u8, 4096 * 32);
    defer testing.allocator.free(blob);
    for (0..3) |_| {
        for (0..4096) |i| blob[i * 32 ..][0..32].* = randomFr(rnd);
        for (0..3) |_| {
            const z = randomFr(rnd);
            var c: [48]u8 = undefined;
            var pf: [48]u8 = undefined;
            var y: [32]u8 = undefined;
            try testing.expectEqual(@as(c_int, 0), zest_kzg_full_prove(blob.ptr, &z, &c, &pf, &y));
            // Valid proof: both accept.
            try testing.expectEqual(Verdict.valid, try verifyProof(&c, &z, &y, &pf));
            try testing.expectEqual(@as(c_int, 1), zest_kzg_full_verify_proof(&c, &z, &y, &pf));
            // Wrong value / wrong point: both reject identically.
            var y2 = y;
            y2[31] ^= 1;
            try testing.expectEqual(Verdict.invalid, try verifyProof(&c, &z, &y2, &pf));
            try testing.expectEqual(@as(c_int, 0), zest_kzg_full_verify_proof(&c, &z, &y2, &pf));
            var z2 = z;
            z2[31] ^= 1;
            try testing.expectEqual(Verdict.invalid, try verifyProof(&c, &z2, &y, &pf));
            try testing.expectEqual(@as(c_int, 0), zest_kzg_full_verify_proof(&c, &z2, &y, &pf));
            // Non-canonical field element: both report malformed.
            var zbad = z;
            zbad[0] = 0xff;
            try testing.expectEqual(Verdict.malformed, try verifyProof(&c, &zbad, &y, &pf));
            try testing.expectEqual(@as(c_int, -1), zest_kzg_full_verify_proof(&c, &zbad, &y, &pf));
        }
    }
}
