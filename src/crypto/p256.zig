//! secp256r1 (P-256) signature verification for EIP-7951 P256VERIFY (Osaka).
//! Input: hash(32) ‖ r(32) ‖ s(32) ‖ qx(32) ‖ qy(32), all big-endian.

const std = @import("std");
const Curve = std.crypto.ecc.P256;
const Scalar = Curve.scalar.Scalar;

/// Curve order n.
const n: u256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;

pub fn verify(in: *const [160]u8) bool {
    const h = in[0..32];
    const r = std.mem.readInt(u256, in[32..64], .big);
    const s = std.mem.readInt(u256, in[64..96], .big);
    if (r == 0 or r >= n or s == 0 or s >= n) return false;

    // Public key: coordinates must be canonical field elements, on the curve,
    // and not the point at infinity.
    const qx = Curve.Fe.fromBytes(in[96..128].*, .big) catch return false;
    const qy = Curve.Fe.fromBytes(in[128..160].*, .big) catch return false;
    const Q = Curve.fromAffineCoordinates(.{ .x = qx, .y = qy }) catch return false;

    // z = hash mod n (the hash is used as-is; no truncation needed for 256-bit n).
    var wide: [48]u8 = @splat(0);
    @memcpy(wide[16..], h);
    const z = Scalar.fromBytes48(wide, .big);
    const s_inv = (Scalar.fromBytes(in[64..96].*, .big) catch return false).invert();
    const r_s = Scalar.fromBytes(in[32..64].*, .big) catch return false;
    const u_1 = z.mul(s_inv);
    const u_2 = r_s.mul(s_inv);

    const R = Curve.mulDoubleBasePublic(Curve.basePoint, u_1.toBytes(.big), Q, u_2.toBytes(.big), .big) catch return false;
    const rx = std.mem.readInt(u256, &R.affineCoordinates().x.toBytes(.big), .big);
    return rx % n == r;
}

test "p256 verify (Wycheproof-style known-good vector)" {
    // NIST CAVP-derived vector used in the EIP-7951 test suite (valid signature).
    const hex = "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4d" ++
        "a73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac" ++
        "36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d60" ++
        "4aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff3" ++
        "7618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e";
    var in: [160]u8 = undefined;
    _ = try std.fmt.hexToBytes(&in, hex);
    try std.testing.expect(verify(&in));
    in[0] ^= 1;
    try std.testing.expect(!verify(&in));
}
