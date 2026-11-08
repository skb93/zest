//! Blob transactions in their network form (the form `eth_sendRawTransaction`
//! and eth/68 `PooledTransactions` carry; a block body holds only the canonical
//! `0x03 ‖ rlp(tx_payload_body)`):
//!
//!   EIP-4844 (Cancun, Prague), sidecar version 0:
//!     0x03 ‖ rlp([tx_payload_body, blobs, commitments, proofs])
//!       one KZG blob proof per blob (`verify_blob_kzg_proof_batch`)
//!   EIP-7594 (Osaka), sidecar version 1:
//!     0x03 ‖ rlp([tx_payload_body, wrapper_version = 1, blobs, commitments, cell_proofs])
//!       128 cell proofs per blob (CELLS_PER_EXT_BLOB), blob-major: cell_proofs[i·128 + j]
//!       = proof of cell j of blob i (`compute_cells` + `verify_cell_kzg_proof_batch`)
//!
//! `tx_payload_body` is the 14-field type-3 list. The two forms are told apart
//! from the canonical one by the first element of the outer list (a list here,
//! an integer chain id there) and from each other by the element count (4 / 5).
//! `decode` checks structure only (sizes, counts, wrapper version); `verify`
//! checks the content against the tx: versioned hash i = 0x01 ‖ sha256(commitment
//! i)[1..32], blob count = hash count = commitment count, proof count = blobs
//! (v0) or 128 × blobs (v1), and every KZG proof.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const txdec = @import("tx.zig");
const kzg = @import("../crypto/kzg.zig");
const Hash = P.Hash;

pub const versioned_hash_version_kzg: u8 = 0x01;
pub const cells_per_blob = kzg.cells_per_ext_blob;

pub const Error = txdec.Error || error{
    /// Not `0x03 ‖ rlp([list, ...])`.
    NotNetworkForm,
    /// Wrapper version other than 1 in the 5-element form.
    UnsupportedWrapperVersion,
    /// A blob is not 131,072 bytes or a commitment / proof not 48.
    InvalidSidecarItem,
    /// Blob, commitment, versioned-hash or proof counts disagree.
    SidecarCountMismatch,
    /// Versioned hash ≠ 0x01 ‖ sha256(commitment)[1..].
    VersionedHashMismatch,
    /// A KZG proof does not verify (or a point / field element is malformed).
    InvalidBlobProof,
    TrustedSetupLoadFailed,
    MalformedBlob,
};

/// Blobs with their commitments and proofs, contiguous (owned by whoever
/// allocated them; `decode` copies out of the wire bytes).
pub const Sidecar = struct {
    /// 0 = EIP-4844 blob proofs, 1 = EIP-7594 cell proofs.
    version: u8,
    blobs: []const kzg.Blob,
    commitments: []const kzg.Bytes48,
    /// `blobs.len` proofs (version 0) or `128 · blobs.len` cell proofs (version 1).
    proofs: []const kzg.Bytes48,

    /// Bytes held (the pool's size accounting).
    pub fn byteSize(s: *const Sidecar) usize {
        return s.blobs.len * kzg.bytes_per_blob + (s.commitments.len + s.proofs.len) * 48;
    }

    pub fn proofsPerBlob(s: *const Sidecar) usize {
        return if (s.version == 0) 1 else cells_per_blob;
    }

    /// Deep copy into `ar`.
    pub fn clone(s: *const Sidecar, ar: Allocator) Allocator.Error!Sidecar {
        return .{
            .version = s.version,
            .blobs = try ar.dupe(kzg.Blob, s.blobs),
            .commitments = try ar.dupe(kzg.Bytes48, s.commitments),
            .proofs = try ar.dupe(kzg.Bytes48, s.proofs),
        };
    }
};

pub const Network = struct {
    /// The tx as a block carries it (`encoding` = `0x03 ‖ tx_payload_body`, in `ar`).
    d: txdec.Decoded,
    sidecar: Sidecar,
};

pub fn versionedHash(commitment: *const kzg.Bytes48) Hash {
    var h: Hash = undefined;
    std.crypto.hash.sha2.Sha256.hash(commitment, &h, .{});
    h[0] = versioned_hash_version_kzg;
    return h;
}

/// `raw` is a type-3 tx in a network form (cheap structural test, no full decode).
pub fn isNetworkForm(raw: []const u8) bool {
    if (raw.len < 2 or raw[0] != 0x03) return false;
    const outer = rlp.decode(raw[1..]) catch return false;
    var it = outer.list() catch return false;
    const first = (it.next() catch return false) orelse return false;
    return first.kind == .list;
}

fn item(it: *rlp.Iterator) Error!rlp.Item {
    return (try it.next()) orelse error.InvalidFieldCount;
}

fn fixedItems(comptime n: usize, ar: Allocator, list_item: rlp.Item) Error![][n]u8 {
    var it = try list_item.list();
    const out = try ar.alloc([n]u8, try it.count());
    for (out) |*o| {
        const b = try (try item(&it)).bytes();
        if (b.len != n) return error.InvalidSidecarItem;
        o.* = b[0..n].*;
    }
    return out;
}

/// Decode a network-form blob tx (structure only, see the file comment):
/// recovers the sender, copies the sidecar into `ar`. KZG is `verify`'s job.
pub fn decode(ar: Allocator, raw: []const u8, chain_id: u256) Error!Network {
    if (raw.len < 2 or raw[0] != 0x03) return error.NotNetworkForm;
    const outer = try rlp.validate(raw[1..]);
    var it = try outer.list();
    const n = try it.count();
    const body = try item(&it);
    if (body.kind != .list) return error.NotNetworkForm;
    var version: u8 = 0;
    switch (n) {
        4 => {},
        5 => {
            const v = try (try item(&it)).uint(u64);
            if (v != 1) return error.UnsupportedWrapperVersion;
            version = 1;
        },
        else => return error.InvalidFieldCount,
    }
    const blobs = try fixedItems(kzg.bytes_per_blob, ar, try item(&it));
    const commitments = try fixedItems(48, ar, try item(&it));
    const proofs = try fixedItems(48, ar, try item(&it));

    const env = try ar.alloc(u8, 1 + body.raw.len);
    env[0] = 0x03;
    @memcpy(env[1..], body.raw);
    const d = try txdec.decode(ar, .{ .kind = .bytes, .payload = env, .raw = env }, chain_id);
    if (d.tx_type != 3) return error.NotNetworkForm;
    return .{ .d = d, .sidecar = .{ .version = version, .blobs = blobs, .commitments = commitments, .proofs = proofs } };
}

/// Counts, versioned hashes and KZG proofs of `sc` against the tx's `blob_hashes`.
/// `scratch` is for temporaries (v1: the extended cells, 256 KiB per blob).
pub fn verify(scratch: Allocator, sc: *const Sidecar, blob_hashes: []const Hash) Error!void {
    const n = sc.blobs.len;
    if (n != blob_hashes.len or n != sc.commitments.len) return error.SidecarCountMismatch;
    if (sc.proofs.len != n * sc.proofsPerBlob()) return error.SidecarCountMismatch;
    for (sc.commitments, blob_hashes) |*c, *h| {
        if (!std.mem.eql(u8, &versionedHash(c), h)) return error.VersionedHashMismatch;
    }
    if (n == 0) return;
    const v: kzg.Verdict = switch (sc.version) {
        0 => try kzg.verifyBlobProofBatch(sc.blobs, sc.commitments, sc.proofs),
        1 => b: {
            const m = n * cells_per_blob;
            const cells = try scratch.alloc(kzg.Cell, m);
            defer scratch.free(cells);
            const coms = try scratch.alloc(kzg.Bytes48, m);
            defer scratch.free(coms);
            const idx = try scratch.alloc(u64, m);
            defer scratch.free(idx);
            for (sc.blobs, 0..) |*blob, i| {
                kzg.computeCells(blob, cells[i * cells_per_blob ..][0..cells_per_blob]) catch return error.InvalidBlobProof;
                for (0..cells_per_blob) |j| {
                    coms[i * cells_per_blob + j] = sc.commitments[i];
                    idx[i * cells_per_blob + j] = j;
                }
            }
            break :b try kzg.verifyCellProofBatch(coms, idx, cells, sc.proofs);
        },
        else => return error.UnsupportedWrapperVersion,
    };
    if (v != .valid) return error.InvalidBlobProof;
}

/// The network form of the canonical blob tx `envelope` (`0x03 ‖ rlp(body)`) with `sc`.
pub fn encode(ar: Allocator, envelope: []const u8, sc: *const Sidecar) Allocator.Error![]u8 {
    std.debug.assert(envelope.len > 1 and envelope[0] == 0x03);
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(ar, envelope.len + sc.byteSize() + 16 + 8 * (sc.blobs.len + sc.commitments.len + sc.proofs.len));
    try out.append(ar, 0x03);
    const m = try rlp.beginList(&out, ar);
    try out.appendSlice(ar, envelope[1..]);
    if (sc.version != 0) try rlp.appendUint(&out, ar, @as(u64, sc.version));
    inline for (.{ "blobs", "commitments", "proofs" }) |field| {
        const lm = try rlp.beginList(&out, ar);
        for (@field(sc, field)) |*x| try rlp.appendBytes(&out, ar, x);
        rlp.endList(&out, lm);
    }
    rlp.endList(&out, m);
    return out.items;
}

/// Version 0 → 1: the 128 cell proofs of every blob (EIP-7594 `compute_cells_and_kzg_proofs`;
/// one FK20 run per blob). Commitments and blobs are unchanged.
pub fn toCellProofs(ar: Allocator, sc: *const Sidecar) Error!Sidecar {
    if (sc.version == 1) return sc.*;
    const proofs = try ar.alloc(kzg.Bytes48, sc.blobs.len * cells_per_blob);
    for (sc.blobs, 0..) |*blob, i| try kzg.computeCellsAndProofs(blob, null, proofs[i * cells_per_blob ..][0..cells_per_blob]);
    return .{ .version = 1, .blobs = sc.blobs, .commitments = sc.commitments, .proofs = proofs };
}

/// Test / tooling helper: a sidecar for `blobs` (commitments + proofs computed), in `ar`.
pub fn makeSidecar(ar: Allocator, blobs: []const kzg.Blob, version: u8) Error!Sidecar {
    const coms = try ar.alloc(kzg.Bytes48, blobs.len);
    for (coms, blobs) |*c, *b| c.* = try kzg.blobToCommitment(b);
    if (version == 0) {
        const ps = try ar.alloc(kzg.Bytes48, blobs.len);
        for (ps, blobs, coms) |*p, *b, *c| p.* = try kzg.computeBlobProof(b, c);
        return .{ .version = 0, .blobs = blobs, .commitments = coms, .proofs = ps };
    }
    const v0: Sidecar = .{ .version = 0, .blobs = blobs, .commitments = coms, .proofs = &.{} };
    return toCellProofs(ar, &v0);
}

/// Test / tooling helper: a deterministic valid blob (every field element < the BLS modulus).
pub fn testBlob(out: *kzg.Blob, seed: u64) void {
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(out);
    for (0..kzg.bytes_per_blob / 32) |i| out[i * 32] &= 0x3f;
}

/// Test / tooling helper: a signed type-3 tx (canonical envelope) in `ar`.
pub fn signBlobTx(ar: Allocator, sk: *const [32]u8, chain_id: u256, nonce: u64, tip: u256, fee_cap: u256, gas: u64, to: P.Address, value: u256, blob_fee_cap: u256, hashes: []const Hash) ![]const u8 {
    const secp = @import("../p2p/secp.zig");
    var fields: std.ArrayList(u8) = .empty;
    try rlp.appendUint(&fields, ar, chain_id);
    try rlp.appendUint(&fields, ar, nonce);
    try rlp.appendUint(&fields, ar, tip);
    try rlp.appendUint(&fields, ar, fee_cap);
    try rlp.appendUint(&fields, ar, gas);
    try rlp.appendBytes(&fields, ar, &to);
    try rlp.appendUint(&fields, ar, value);
    try rlp.appendBytes(&fields, ar, "");
    try rlp.appendListHeader(&fields, ar, 0); // empty access list
    try rlp.appendUint(&fields, ar, blob_fee_cap);
    const hm = try rlp.beginList(&fields, ar);
    for (hashes) |*h| try rlp.appendBytes(&fields, ar, h);
    rlp.endList(&fields, hm);
    var unsigned: std.ArrayList(u8) = .empty;
    try unsigned.append(ar, 3);
    try rlp.appendListHeader(&unsigned, ar, fields.items.len);
    try unsigned.appendSlice(ar, fields.items);
    const sig = try secp.sign(sk, &P.keccak(unsigned.items));
    try rlp.appendUint(&fields, ar, sig[64]);
    try rlp.appendUint(&fields, ar, P.u256FromSlice(sig[0..32]));
    try rlp.appendUint(&fields, ar, P.u256FromSlice(sig[32..64]));
    var out: std.ArrayList(u8) = .empty;
    try out.append(ar, 3);
    try rlp.appendListHeader(&out, ar, fields.items.len);
    try out.appendSlice(ar, fields.items);
    return out.items;
}

/// Test / tooling helper: `nblobs` deterministic blobs, their sidecar (`version`), and the
/// signed network-form tx carrying them.
pub fn makeNetworkTx(ar: Allocator, sk: *const [32]u8, chain_id: u256, nonce: u64, tip: u256, fee_cap: u256, blob_fee_cap: u256, nblobs: usize, seed: u64, version: u8) !struct { raw: []u8, sidecar: Sidecar, envelope: []const u8 } {
    const blobs = try ar.alloc(kzg.Blob, nblobs);
    for (blobs, 0..) |*b, i| testBlob(b, seed *% 1000 +% i);
    const sc = try makeSidecar(ar, blobs, version);
    const hs = try ar.alloc(Hash, nblobs);
    for (hs, sc.commitments) |*h, *c| h.* = versionedHash(c);
    const env = try signBlobTx(ar, sk, chain_id, nonce, tip, fee_cap, 21000, @splat(0x77), 0, blob_fee_cap, hs);
    return .{ .raw = try encode(ar, env, &sc), .sidecar = sc, .envelope = env };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "network form: round trip, verify, mutations (both versions)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk: [32]u8 = @splat(0x42);
    for ([_]u8{ 0, 1 }) |version| {
        const t = try makeNetworkTx(ar, &sk, 1, 0, 1, 100, 10, 2, 7, version);
        try testing.expect(isNetworkForm(t.raw));
        try testing.expect(!isNetworkForm(t.envelope));
        const n = try decode(ar, t.raw, 1);
        try testing.expectEqual(version, n.sidecar.version);
        try testing.expectEqualSlices(u8, t.envelope, n.d.encoding);
        try testing.expectEqual(P.keccak(t.envelope), n.d.hash);
        try testing.expectEqual(@as(usize, 2), n.sidecar.blobs.len);
        try testing.expectEqual(@as(usize, 2 * n.sidecar.proofsPerBlob()), n.sidecar.proofs.len);
        try verify(testing.allocator, &n.sidecar, n.d.tx.blob_hashes.?);
        // Re-encoding gives the same bytes.
        try testing.expectEqualSlices(u8, t.raw, try encode(ar, n.d.encoding, &n.sidecar));

        // Mutation: commitments swapped (hashes no longer match).
        var sc = try n.sidecar.clone(ar);
        const coms = @constCast(sc.commitments);
        std.mem.swap(kzg.Bytes48, &coms[0], &coms[1]);
        try testing.expectError(error.VersionedHashMismatch, verify(testing.allocator, &sc, n.d.tx.blob_hashes.?));
        // Wrong commitment whose versioned hash the tx does carry: a third blob's
        // commitment, signed into the tx → the proof check fails.
        {
            var other: kzg.Blob = undefined;
            testBlob(&other, 999);
            sc = try n.sidecar.clone(ar);
            @constCast(sc.commitments)[1] = try kzg.blobToCommitment(&other);
            var hs = try ar.dupe(Hash, n.d.tx.blob_hashes.?);
            hs[1] = versionedHash(&sc.commitments[1]);
            try testing.expectError(error.InvalidBlobProof, verify(testing.allocator, &sc, hs));
        }
        // Wrong (cell) proof.
        sc = try n.sidecar.clone(ar);
        const ps = @constCast(sc.proofs);
        ps[ps.len - 1] = ps[0];
        try testing.expectError(error.InvalidBlobProof, verify(testing.allocator, &sc, n.d.tx.blob_hashes.?));
        // Blob byte flipped.
        sc = try n.sidecar.clone(ar);
        @constCast(sc.blobs)[0][100] ^= 1;
        try testing.expectError(error.InvalidBlobProof, verify(testing.allocator, &sc, n.d.tx.blob_hashes.?));
        // Versioned hash version byte 0x02.
        {
            var hs = try ar.dupe(Hash, n.d.tx.blob_hashes.?);
            hs[0][0] = 0x02;
            try testing.expectError(error.VersionedHashMismatch, verify(testing.allocator, &n.sidecar, hs));
        }
        // Counts: a proof missing, a blob missing.
        sc = n.sidecar;
        sc.proofs = sc.proofs[0 .. sc.proofs.len - 1];
        try testing.expectError(error.SidecarCountMismatch, verify(testing.allocator, &sc, n.d.tx.blob_hashes.?));
        sc = n.sidecar;
        sc.blobs = sc.blobs[0..1];
        try testing.expectError(error.SidecarCountMismatch, verify(testing.allocator, &sc, n.d.tx.blob_hashes.?));
    }
    // Wrapper version 2 (and 0 in the 5-element form) → rejected at decode.
    {
        const t = try makeNetworkTx(ar, &sk, 1, 0, 1, 100, 10, 1, 8, 1);
        var sc = t.sidecar;
        sc.version = 2;
        try testing.expectError(error.UnsupportedWrapperVersion, decode(ar, try encode(ar, t.envelope, &sc), 1));
        // A version-1 sidecar sent as version 0 (4 elements): 128 proofs for one blob.
        sc.version = 0;
        const n0 = try decode(ar, try encode(ar, t.envelope, &sc), 1);
        try testing.expectError(error.SidecarCountMismatch, verify(testing.allocator, &n0.sidecar, n0.d.tx.blob_hashes.?));
    }
    // v0 → v1 conversion yields the proofs a v1 sender would have sent.
    {
        const t0 = try makeNetworkTx(ar, &sk, 1, 0, 1, 100, 10, 1, 9, 0);
        const t1 = try makeNetworkTx(ar, &sk, 1, 0, 1, 100, 10, 1, 9, 1);
        const conv = try toCellProofs(ar, &t0.sidecar);
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(t1.sidecar.proofs), std.mem.sliceAsBytes(conv.proofs));
    }
    // Truncated / bad item sizes.
    {
        const t = try makeNetworkTx(ar, &sk, 1, 0, 1, 100, 10, 1, 10, 0);
        try testing.expectError(error.Truncated, decode(ar, t.raw[0 .. t.raw.len - 1], 1));
        // A 47-byte proof.
        var out: std.ArrayList(u8) = .empty;
        try out.append(ar, 0x03);
        const m = try rlp.beginList(&out, ar);
        try out.appendSlice(ar, t.envelope[1..]);
        for ([_][]const kzg.Bytes48{ &.{}, t.sidecar.commitments }, 0..) |xs, k| {
            const lm = try rlp.beginList(&out, ar);
            if (k == 0) for (t.sidecar.blobs) |*b| try rlp.appendBytes(&out, ar, b);
            for (xs) |*x| try rlp.appendBytes(&out, ar, x);
            rlp.endList(&out, lm);
        }
        const lm = try rlp.beginList(&out, ar);
        try rlp.appendBytes(&out, ar, t.sidecar.proofs[0][0..47]);
        rlp.endList(&out, lm);
        rlp.endList(&out, m);
        try testing.expectError(error.InvalidSidecarItem, decode(ar, out.items, 1));
        try testing.expectError(error.WrongChainId, decode(ar, t.raw, 5));
    }
}
