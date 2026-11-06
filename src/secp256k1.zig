//! secp256k1 public-key recovery (ecrecover) on top of Zig's std curve
//! arithmetic. Pure Zig for now; swapping in libsecp256k1 is a later
//! optimisation once benchmarks show it matters.

const std = @import("std");
const P = @import("primitives.zig");
const Curve = std.crypto.ecc.Secp256k1;
const Scalar = Curve.scalar.Scalar;

/// Curve order n.
pub const n: u256 = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
pub const half_n: u256 = n / 2;

/// Recover the signer's address from a 32-byte message hash and signature.
/// `recid` is the y-parity (0 or 1). Returns null for any invalid signature.
pub fn recoverAddress(msg: P.Hash, recid: u1, r: u256, s: u256) ?P.Address {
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
    const addr = recoverAddress(msg, 0, r, s) orelse return error.RecoverFailed;
    try std.testing.expectEqualSlices(u8, &P.hexBytes(20, "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"), &addr);
}
