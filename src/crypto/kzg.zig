//! KZG via c-kzg-4844 (v2.1.8, vendored): point evaluation for the EIP-4844
//! precompile 0x0a (verifier-only settings, `verifyProof`), and the blob pool's
//! checks (full settings, loaded once on first use, `ensureFull`): EIP-4844 blob
//! proofs (`verifyBlobProofBatch`) and EIP-7594 cell proofs
//! (`verifyCellProofBatch`, `computeCellsAndProofs`).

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
// Full settings: blob pool (EIP-4844 blob proofs, EIP-7594 cell proofs).
// ---------------------------------------------------------------------------

pub const bytes_per_blob = 131_072;
pub const bytes_per_cell = 2048;
/// EIP-7594: an extended blob has 128 cells, each with its own proof.
pub const cells_per_ext_blob = 128;
pub const Blob = [bytes_per_blob]u8;
pub const Cell = [bytes_per_cell]u8;
pub const Bytes48 = [48]u8;

extern fn zest_kzg_load_full(g1m: [*]const u8, g1m_len: u64, g1l: [*]const u8, g1l_len: u64, g2m: [*]const u8, g2m_len: u64) c_int;
extern fn zest_kzg_verify_blob_proof_batch(blobs: [*]const u8, commitments: [*]const u8, proofs: [*]const u8, n: u64) c_int;
extern fn zest_kzg_verify_blob_proof(blob: *const Blob, commitment: *const Bytes48, proof: *const Bytes48) c_int;
extern fn zest_kzg_verify_cell_proof_batch(commitments: [*]const u8, cell_indices: [*]const u64, cells: [*]const u8, proofs: [*]const u8, n: u64) c_int;
extern fn zest_kzg_compute_cells_and_proofs(blob: *const Blob, cells: ?[*]u8, proofs: ?[*]u8) c_int;
extern fn zest_kzg_blob_to_commitment(blob: *const Blob, commitment: *Bytes48) c_int;
extern fn zest_kzg_compute_blob_proof(blob: *const Blob, commitment: *const Bytes48, proof: *Bytes48) c_int;

var full_state: std.atomic.Value(u8) = .init(0); // as `state`

/// Load the full mainnet trusted setup once (thread-safe): 4,096 + 4,096 G1 points,
/// 65 G2 points and the FK20 tables (~1.7 s on this host, paid by the first blob tx).
pub fn ensureFull() !void {
    while (true) {
        switch (full_state.load(.acquire)) {
            2 => return,
            3 => return error.TrustedSetupLoadFailed,
            1 => std.atomic.spinLoopHint(),
            else => if (full_state.cmpxchgStrong(0, 1, .acquire, .monotonic) == null) {
                const rc = zest_kzg_load_full(
                    setup.g1_monomial_bytes.ptr,
                    setup.g1_monomial_bytes.len,
                    setup.g1_lagrange_bytes.ptr,
                    setup.g1_lagrange_bytes.len,
                    setup.g2_monomial_bytes.ptr,
                    setup.g2_monomial_bytes.len,
                );
                full_state.store(if (rc == 0) 2 else 3, .release);
            },
        }
    }
}

fn verdict(rc: c_int) Verdict {
    return switch (rc) {
        1 => .valid,
        0 => .invalid,
        else => .malformed,
    };
}

/// EIP-4844 `verify_blob_kzg_proof_batch`: one proof per blob (Cancun/Prague network form).
pub fn verifyBlobProofBatch(blobs: []const Blob, commitments: []const Bytes48, proofs: []const Bytes48) !Verdict {
    if (blobs.len != commitments.len or blobs.len != proofs.len) return .malformed;
    try ensureFull();
    if (blobs.len == 0) return .valid;
    return verdict(zest_kzg_verify_blob_proof_batch(@ptrCast(blobs.ptr), @ptrCast(commitments.ptr), @ptrCast(proofs.ptr), blobs.len));
}

/// EIP-4844 `verify_blob_kzg_proof` (one blob).
pub fn verifyBlobProof(blob: *const Blob, commitment: *const Bytes48, proof: *const Bytes48) !Verdict {
    try ensureFull();
    return verdict(zest_kzg_verify_blob_proof(blob, commitment, proof));
}

/// EIP-7594 `verify_cell_kzg_proof_batch`: `cells[i]` is cell `cell_indices[i]` of the
/// blob committed to by `commitments[i]`, with proof `proofs[i]`.
pub fn verifyCellProofBatch(commitments: []const Bytes48, cell_indices: []const u64, cells: []const Cell, proofs: []const Bytes48) !Verdict {
    const n = cells.len;
    if (commitments.len != n or cell_indices.len != n or proofs.len != n) return .malformed;
    try ensureFull();
    if (n == 0) return .valid;
    return verdict(zest_kzg_verify_cell_proof_batch(@ptrCast(commitments.ptr), cell_indices.ptr, @ptrCast(cells.ptr), @ptrCast(proofs.ptr), n));
}

pub const MalformedBlob = error{MalformedBlob};

/// EIP-7594 `compute_cells_and_kzg_proofs`; `cells` may be null (proofs only).
pub fn computeCellsAndProofs(blob: *const Blob, cells: ?*[cells_per_ext_blob]Cell, proofs: *[cells_per_ext_blob]Bytes48) !void {
    try ensureFull();
    if (zest_kzg_compute_cells_and_proofs(blob, if (cells) |c| @ptrCast(c) else null, @ptrCast(proofs)) != 0) return error.MalformedBlob;
}

/// EIP-7594 `compute_cells`: the 128 cells of the extended blob (no proofs: one FFT,
/// what a verifier of a network-form sidecar needs).
pub fn computeCells(blob: *const Blob, cells: *[cells_per_ext_blob]Cell) !void {
    try ensureFull();
    if (zest_kzg_compute_cells_and_proofs(blob, @ptrCast(cells), null) != 0) return error.MalformedBlob;
}

pub fn blobToCommitment(blob: *const Blob) !Bytes48 {
    try ensureFull();
    var c: Bytes48 = undefined;
    if (zest_kzg_blob_to_commitment(blob, &c) != 0) return error.MalformedBlob;
    return c;
}

/// EIP-4844 `compute_blob_kzg_proof`.
pub fn computeBlobProof(blob: *const Blob, commitment: *const Bytes48) !Bytes48 {
    try ensureFull();
    var p: Bytes48 = undefined;
    if (zest_kzg_compute_blob_proof(blob, commitment, &p) != 0) return error.MalformedBlob;
    return p;
}

// ---------------------------------------------------------------------------
// Differential test: verifier-only settings vs the full c-kzg settings.
// ---------------------------------------------------------------------------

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
    try ensureFull();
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

test "blob and cell proofs: compute, verify, mutate" {
    const testing = std.testing;
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x7594);
    const rnd = prng.random();
    const blobs = try gpa.alloc(Blob, 2);
    defer gpa.free(blobs);
    for (blobs) |*b| for (0..4096) |i| {
        b[i * 32 ..][0..32].* = randomFr(rnd);
    };
    var cs: [2]Bytes48 = undefined;
    var ps: [2]Bytes48 = undefined;
    for (blobs, &cs, &ps) |*b, *c, *p| {
        c.* = try blobToCommitment(b);
        p.* = try computeBlobProof(b, c);
        try testing.expectEqual(Verdict.valid, try verifyBlobProof(b, c, p));
    }
    try testing.expectEqual(Verdict.valid, try verifyBlobProofBatch(blobs, &cs, &ps));
    var bad = ps;
    bad[1] = ps[0];
    try testing.expectEqual(Verdict.invalid, try verifyBlobProofBatch(blobs, &cs, &bad));
    try testing.expectEqual(Verdict.malformed, try verifyBlobProofBatch(blobs, cs[0..1], &ps));

    const cells = try gpa.create([cells_per_ext_blob]Cell);
    defer gpa.destroy(cells);
    var proofs: [cells_per_ext_blob]Bytes48 = undefined;
    try computeCellsAndProofs(&blobs[0], cells, &proofs);
    // The first 64 cells are the blob itself (the extension is the second half).
    try testing.expectEqualSlices(u8, blobs[0][0..bytes_per_cell], &cells[0]);
    var proofs_only: [cells_per_ext_blob]Bytes48 = undefined;
    try computeCellsAndProofs(&blobs[0], null, &proofs_only);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&proofs), std.mem.asBytes(&proofs_only));
    var idx: [cells_per_ext_blob]u64 = undefined;
    for (&idx, 0..) |*x, i| x.* = i;
    const com: [cells_per_ext_blob]Bytes48 = @splat(cs[0]);
    try testing.expectEqual(Verdict.valid, try verifyCellProofBatch(&com, &idx, cells, &proofs));
    var wrong = proofs;
    wrong[5] = proofs[6];
    try testing.expectEqual(Verdict.invalid, try verifyCellProofBatch(&com, &idx, cells, &wrong));
    idx[3] = 128;
    try testing.expectEqual(Verdict.malformed, try verifyCellProofBatch(&com, &idx, cells, &proofs));
}
