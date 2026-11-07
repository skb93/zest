//! secp256k1 public-key recovery (ecrecover).
//!
//! Fast path: bitcoin-core/libsecp256k1 v0.6.0 (vendored, MIT; see
//! `vendor/libsecp256k1/VENDORED.md`), the library geth and reth use. The
//! previous pure-Zig implementation on top of Zig's std curve arithmetic stays
//! as `recoverAddressZig`, the differential oracle in the tests below.
//!
//! Both functions accept any s in [1, n) (high-s is a caller rule: tx.zig and
//! EIP-7702 reject it, the ECRECOVER precompile does not) and reject r or s
//! outside [1, n), an r that is not the x of a curve point, and a recovered
//! point at infinity.

const std = @import("std");
const P = @import("primitives.zig");
const Curve = std.crypto.ecc.Secp256k1;
const Scalar = Curve.scalar.Scalar;

/// Curve order n.
pub const n: u256 = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
pub const half_n: u256 = n / 2;

const Context = opaque {};
const RecoverableSig = extern struct { data: [65]u8 };
const PubKey = extern struct { data: [64]u8 };
extern const secp256k1_context_static: *const Context;
extern fn secp256k1_ecdsa_recoverable_signature_parse_compact(ctx: *const Context, sig: *RecoverableSig, input64: *const [64]u8, recid: c_int) c_int;
extern fn secp256k1_ecdsa_recover(ctx: *const Context, pubkey: *PubKey, sig: *const RecoverableSig, msg32: *const [32]u8) c_int;
extern fn secp256k1_ec_pubkey_serialize(ctx: *const Context, output: [*]u8, outputlen: *usize, pubkey: *const PubKey, flags: c_uint) c_int;
const SECP256K1_EC_UNCOMPRESSED: c_uint = 1 << 1;

/// Recover the signer's address from a 32-byte message hash and signature.
/// `recid` is the y-parity (0 or 1). Returns null for any invalid signature.
pub fn recoverAddress(msg: P.Hash, recid: u1, r: u256, s: u256) ?P.Address {
    if (r == 0 or r >= n or s == 0 or s >= n) return null;
    var rs: [64]u8 = undefined;
    std.mem.writeInt(u256, rs[0..32], r, .big);
    std.mem.writeInt(u256, rs[32..64], s, .big);
    const ctx = secp256k1_context_static;
    var sig: RecoverableSig = undefined;
    if (secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &sig, &rs, recid) != 1) return null;
    var pk: PubKey = undefined;
    if (secp256k1_ecdsa_recover(ctx, &pk, &sig, &msg) != 1) return null;
    var out: [65]u8 = undefined;
    var out_len: usize = out.len;
    if (secp256k1_ec_pubkey_serialize(ctx, &out, &out_len, &pk, SECP256K1_EC_UNCOMPRESSED) != 1 or out_len != 65) return null;
    const h = P.keccak(out[1..]);
    return h[12..32].*;
}

/// Pure-Zig reference implementation (std curve arithmetic, ~5× slower).
pub fn recoverAddressZig(msg: P.Hash, recid: u1, r: u256, s: u256) ?P.Address {
    if (r == 0 or r >= n or s == 0 or s >= n) return null;
    const r_bytes = P.u256ToBytes(r);
    const s_bytes = P.u256ToBytes(s);

    // R = (r, y) with y chosen by parity. r < n < p, so r is a valid x.
    const x = Curve.Fe.fromBytes(r_bytes, .big) catch return null;
    const y = Curve.recoverY(x, recid == 1) catch return null;
    const R = Curve.fromAffineCoordinates(.{ .x = x, .y = y }) catch return null;

    // z = msg mod n
    var wide: [48]u8 = @splat(0);
    @memcpy(wide[16..], &msg);
    const z = Scalar.fromBytes48(wide, .big);
    const r_s = Scalar.fromBytes(r_bytes, .big) catch return null;
    const s_s = Scalar.fromBytes(s_bytes, .big) catch return null;

    // Q = r^-1 (s·R − z·G)
    const rinv = r_s.invert();
    const u_g = z.mul(rinv).neg();
    const u_r = s_s.mul(rinv);
    const Q = Curve.mulDoubleBasePublic(Curve.basePoint, u_g.toBytes(.big), R, u_r.toBytes(.big), .big) catch return null;

    const pubkey = Q.toUncompressedSec1();
    const h = P.keccak(pubkey[1..]);
    return h[12..32].*;
}

test "recover known signature" {
    // Transaction signing example from EIP-155 (chain id 1, nonce 9).
    const msg = P.hexBytes(32, "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
    const r: u256 = 0x28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276;
    const s: u256 = 0x67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83;
    const want = P.hexBytes(20, "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f");
    try std.testing.expectEqualSlices(u8, &want, &(recoverAddress(msg, 0, r, s) orelse return error.RecoverFailed));
    try std.testing.expectEqualSlices(u8, &want, &(recoverAddressZig(msg, 0, r, s) orelse return error.RecoverFailed));
}

fn randScalar(rnd: std.Random) Scalar {
    var b: [48]u8 = undefined;
    rnd.bytes(&b);
    return Scalar.fromBytes48(b, .big);
}

fn expectSame(msg: P.Hash, recid: u1, r: u256, s: u256) !void {
    const a = recoverAddress(msg, recid, r, s);
    const b = recoverAddressZig(msg, recid, r, s);
    if (a == null or b == null) {
        if (a != null or b != null) {
            std.debug.print("mismatch: msg {x} recid {d} r {x} s {x}: libsecp {any} zig {any}\n", .{ &msg, recid, r, s, a, b });
            return error.Mismatch;
        }
        return;
    }
    try std.testing.expectEqualSlices(u8, &b.?, &a.?);
}

test "differential: libsecp256k1 vs pure-Zig recovery" {
    var prng = std.Random.DefaultPrng.init(0x7e57_5ec9);
    const rnd = prng.random();
    const p: u256 = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f;
    var valid: usize = 0;
    for (0..1500) |i| {
        var msg: P.Hash = undefined;
        rnd.bytes(&msg);
        if (i % 50 == 0) msg = if (i % 100 == 0) @splat(0) else @splat(0xff); // z = 0 / z ≥ n
        if (i % 3 != 0) {
            // A genuine signature: d, k random; r = (k·G).x, s = k⁻¹(z + r·d).
            const d = randScalar(rnd);
            const k = randScalar(rnd);
            const R = (Curve.basePoint.mul(k.toBytes(.big), .big) catch continue).affineCoordinates();
            const rx = std.mem.readInt(u256, &R.x.toBytes(.big), .big);
            if (rx >= n) continue;
            const r_s = Scalar.fromBytes(R.x.toBytes(.big), .big) catch unreachable;
            var wide: [48]u8 = @splat(0);
            @memcpy(wide[16..], &msg);
            const z = Scalar.fromBytes48(wide, .big);
            const s_s = k.invert().mul(z.add(r_s.mul(d)));
            const s = std.mem.readInt(u256, &s_s.toBytes(.big), .big);
            const recid: u1 = @intFromBool(R.y.isOdd());
            const want = recoverAddressZig(msg, recid, rx, s);
            // The recovered key must be d·G (both parities of s give it back).
            const Q = (Curve.basePoint.mul(d.toBytes(.big), .big) catch unreachable).toUncompressedSec1();
            const addr = P.keccak(Q[1..])[12..32].*;
            if (s != 0) {
                try std.testing.expectEqualSlices(u8, &addr, &(want orelse return error.RecoverFailed));
                valid += 1;
            }
            try expectSame(msg, recid, rx, s);
            try expectSame(msg, ~recid, rx, s); // wrong parity: a different key
            try expectSame(msg, ~recid, rx, n -% s); // high-s twin: same key
            try expectSame(msg, recid, rx, s ^ (@as(u256, 1) << @intCast(rnd.int(u8)))); // bit flip
        } else {
            // Arbitrary (r, s): about half the r values are not on the curve.
            const r = rnd.int(u256) % (n + 2);
            const s = rnd.int(u256) % (n + 2);
            try expectSame(msg, rnd.int(u1), r, s);
        }
    }
    try std.testing.expect(valid > 900);
    // Edge values of r and s.
    const edges = [_]u256{ 0, 1, 2, half_n, half_n + 1, n - 1, n, n + 1, p - 1, p, std.math.maxInt(u256) };
    var msg: P.Hash = undefined;
    rnd.bytes(&msg);
    for (edges) |r| for (edges) |s| for ([_]u1{ 0, 1 }) |v| try expectSame(msg, v, r, s);
}
