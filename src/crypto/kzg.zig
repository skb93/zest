//! KZG point evaluation (EIP-4844 precompile 0x0a) via c-kzg-4844.

const std = @import("std");
const setup = @import("trusted_setup");

extern fn zest_kzg_load(g1m: [*]const u8, g1m_len: u64, g1l: [*]const u8, g1l_len: u64, g2m: [*]const u8, g2m_len: u64) c_int;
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
                    setup.g1_lagrange_bytes.ptr,
                    setup.g1_lagrange_bytes.len,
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
