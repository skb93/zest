//! secp256k1 for devp2p: node keys, ECDH (raw shared x-coordinate) and recoverable
//! signatures, on the vendored libsecp256k1 v0.6.0 (`ecdh` + `recovery` modules; MIT).
//!
//! Public keys are 64 bytes (uncompressed point without the 0x04 prefix), the form devp2p
//! uses for node ids. Signatures are 65 bytes `r ‖ s ‖ recid` (recid 0/1), the RLPx `sig`.

const std = @import("std");

pub const SecretKey = [32]u8;
pub const PublicKey = [64]u8;
pub const Signature = [65]u8;

pub const Error = error{ InvalidSecretKey, InvalidPublicKey, InvalidSignature };

const Context = opaque {};
const PubKey = extern struct { data: [64]u8 };
const RecoverableSig = extern struct { data: [65]u8 };
const HashFn = *const fn (out: [*]u8, x32: [*]const u8, y32: [*]const u8, data: ?*anyopaque) callconv(.c) c_int;

extern const secp256k1_context_static: *const Context;
extern fn secp256k1_context_create(flags: c_uint) ?*Context;
extern fn secp256k1_context_destroy(ctx: *Context) void;
extern fn secp256k1_context_randomize(ctx: *Context, seed32: ?*const [32]u8) c_int;
extern fn secp256k1_ec_seckey_verify(ctx: *const Context, seckey: *const [32]u8) c_int;
extern fn secp256k1_ec_pubkey_create(ctx: *const Context, pk: *PubKey, seckey: *const [32]u8) c_int;
extern fn secp256k1_ec_pubkey_parse(ctx: *const Context, pk: *PubKey, input: [*]const u8, len: usize) c_int;
extern fn secp256k1_ec_pubkey_serialize(ctx: *const Context, out: [*]u8, len: *usize, pk: *const PubKey, flags: c_uint) c_int;
extern fn secp256k1_ecdh(ctx: *const Context, out: [*]u8, pk: *const PubKey, seckey: *const [32]u8, hashfp: ?HashFn, data: ?*anyopaque) c_int;
extern fn secp256k1_ecdsa_sign_recoverable(ctx: *const Context, sig: *RecoverableSig, msg32: *const [32]u8, seckey: *const [32]u8, noncefp: ?*const anyopaque, ndata: ?*const anyopaque) c_int;
extern fn secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx: *const Context, out64: *[64]u8, recid: *c_int, sig: *const RecoverableSig) c_int;
extern fn secp256k1_ecdsa_recoverable_signature_parse_compact(ctx: *const Context, sig: *RecoverableSig, in64: *const [64]u8, recid: c_int) c_int;
extern fn secp256k1_ecdsa_recover(ctx: *const Context, pk: *PubKey, sig: *const RecoverableSig, msg32: *const [32]u8) c_int;
const PlainSig = extern struct { data: [64]u8 };
extern fn secp256k1_ecdsa_signature_parse_compact(ctx: *const Context, sig: *PlainSig, in64: *const [64]u8) c_int;
extern fn secp256k1_ecdsa_verify(ctx: *const Context, sig: *const PlainSig, msg32: *const [32]u8, pk: *const PubKey) c_int;

const SECP256K1_CONTEXT_NONE: c_uint = 1;
const SECP256K1_EC_UNCOMPRESSED: c_uint = 1 << 1;
const SECP256K1_EC_COMPRESSED: c_uint = (1 << 1) | (1 << 8);

/// Signing and key generation need a context with the generator tables built (the static
/// context only verifies / multiplies arbitrary points). Created once, never freed.
var signing_ctx: std.atomic.Value(?*Context) = .init(null);

fn signCtx() *const Context {
    if (signing_ctx.load(.acquire)) |c| return c;
    const c = secp256k1_context_create(SECP256K1_CONTEXT_NONE) orelse @panic("secp256k1_context_create");
    if (signing_ctx.cmpxchgStrong(null, c, .acq_rel, .acquire)) |winner| {
        secp256k1_context_destroy(c);
        return winner.?;
    }
    return c;
}

/// Seed the signing context's side-channel blinding (optional; call once with fresh entropy).
pub fn randomize(seed: *const [32]u8) void {
    _ = secp256k1_context_randomize(@constCast(signCtx()), seed);
}

fn parse(pub64: *const PublicKey) Error!PubKey {
    var in: [65]u8 = undefined;
    in[0] = 0x04;
    @memcpy(in[1..], pub64);
    var pk: PubKey = undefined;
    if (secp256k1_ec_pubkey_parse(secp256k1_context_static, &pk, &in, in.len) != 1) return error.InvalidPublicKey;
    return pk;
}

fn serialize(pk: *const PubKey) PublicKey {
    var out: [65]u8 = undefined;
    var len: usize = out.len;
    _ = secp256k1_ec_pubkey_serialize(secp256k1_context_static, &out, &len, pk, SECP256K1_EC_UNCOMPRESSED);
    std.debug.assert(len == 65 and out[0] == 0x04);
    return out[1..65].*;
}

pub fn isValidSecretKey(sk: *const SecretKey) bool {
    return secp256k1_ec_seckey_verify(secp256k1_context_static, sk) == 1;
}

/// Check that 64 bytes are a point on the curve.
pub fn isValidPublicKey(pub64: *const PublicKey) bool {
    _ = parse(pub64) catch return false;
    return true;
}

pub fn publicKey(sk: *const SecretKey) Error!PublicKey {
    var pk: PubKey = undefined;
    if (secp256k1_ec_pubkey_create(signCtx(), &pk, sk) != 1) return error.InvalidSecretKey;
    return serialize(&pk);
}

/// A fresh secret key from `io`'s secure entropy (rejection-sampled into [1, n)).
pub fn generateSecretKey(io: std.Io) !SecretKey {
    while (true) {
        var sk: SecretKey = undefined;
        try io.randomSecure(&sk);
        if (isValidSecretKey(&sk)) return sk;
    }
}

fn copyX(out: [*]u8, x32: [*]const u8, _: [*]const u8, _: ?*anyopaque) callconv(.c) c_int {
    @memcpy(out[0..32], x32[0..32]);
    return 1;
}

/// ECDH as RLPx uses it: the x-coordinate of sk·P, unhashed.
pub fn ecdh(sk: *const SecretKey, remote: *const PublicKey) Error![32]u8 {
    const pk = try parse(remote);
    var out: [32]u8 = undefined;
    if (secp256k1_ecdh(secp256k1_context_static, &out, &pk, sk, copyX, null) != 1) return error.InvalidSecretKey;
    return out;
}

/// Deterministic (RFC 6979) recoverable signature over a 32-byte hash: r ‖ s ‖ recid, low-s.
pub fn sign(sk: *const SecretKey, msg: *const [32]u8) Error!Signature {
    const ctx = signCtx();
    var rs: RecoverableSig = undefined;
    if (secp256k1_ecdsa_sign_recoverable(ctx, &rs, msg, sk, null, null) != 1) return error.InvalidSecretKey;
    var out: Signature = undefined;
    var recid: c_int = undefined;
    _ = secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, out[0..64], &recid, &rs);
    out[64] = @intCast(recid);
    return out;
}

/// The public key that produced `sig` over `msg`.
pub fn recover(sig: *const Signature, msg: *const [32]u8) Error!PublicKey {
    if (sig[64] > 1) return error.InvalidSignature;
    var rs: RecoverableSig = undefined;
    if (secp256k1_ecdsa_recoverable_signature_parse_compact(secp256k1_context_static, &rs, sig[0..64], sig[64]) != 1)
        return error.InvalidSignature;
    var pk: PubKey = undefined;
    if (secp256k1_ecdsa_recover(secp256k1_context_static, &pk, &rs, msg) != 1) return error.InvalidSignature;
    return serialize(&pk);
}

/// 33-byte SEC1 compressed form (the ENR "secp256k1" entry).
pub fn compress(pub64: *const PublicKey) Error![33]u8 {
    const pk = try parse(pub64);
    var out: [33]u8 = undefined;
    var len: usize = out.len;
    _ = secp256k1_ec_pubkey_serialize(secp256k1_context_static, &out, &len, &pk, SECP256K1_EC_COMPRESSED);
    std.debug.assert(len == 33);
    return out;
}

/// Inverse of `compress` (rejects points not on the curve and other prefixes).
pub fn decompress(c: *const [33]u8) Error!PublicKey {
    if (c[0] != 0x02 and c[0] != 0x03) return error.InvalidPublicKey;
    var pk: PubKey = undefined;
    if (secp256k1_ec_pubkey_parse(secp256k1_context_static, &pk, c, c.len) != 1) return error.InvalidPublicKey;
    return serialize(&pk);
}

/// Verify a 64-byte `r ‖ s` signature over `msg` (the ENR "v4" scheme). High-s is rejected,
/// as go-ethereum's `VerifySignature` does.
pub fn verify(sig: *const [64]u8, msg: *const [32]u8, pub64: *const PublicKey) bool {
    const pk = parse(pub64) catch return false;
    var s: PlainSig = undefined;
    if (secp256k1_ecdsa_signature_parse_compact(secp256k1_context_static, &s, sig) != 1) return false;
    return secp256k1_ecdsa_verify(secp256k1_context_static, &s, msg, &pk) == 1;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "compressed keys and plain verify" {
    const k = hex.bytes(32, "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");
    const p = try publicKey(&k);
    const c = try compress(&p);
    try testing.expectEqualSlices(u8, &hex.bytes(33, "03ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f3258cd3138"), &c);
    try testing.expectEqual(p, try decompress(&c));
    var bad = c;
    bad[0] = 0x04;
    try testing.expectError(error.InvalidPublicKey, decompress(&bad));
    var msg: [32]u8 = @splat(0x33);
    const sig = try sign(&k, &msg);
    try testing.expect(verify(sig[0..64], &msg, &p));
    msg[5] ^= 1;
    try testing.expect(!verify(sig[0..64], &msg, &p));
}
const hex = @import("hex.zig");

test "public key, ECDH symmetry, sign/recover round trip" {
    const a = hex.bytes(32, "49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee");
    const b = hex.bytes(32, "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");
    const pa = try publicKey(&a);
    const pb = try publicKey(&b);
    // Against the pure-Zig std curve as an oracle.
    const Curve = std.crypto.ecc.Secp256k1;
    const want_b = (try Curve.basePoint.mul(b, .big)).toUncompressedSec1();
    try testing.expectEqualSlices(u8, want_b[1..], &pb);
    try testing.expectEqual(try ecdh(&a, &pb), try ecdh(&b, &pa));
    // ECDH x equals the oracle's (b·A).x
    const A = try Curve.fromSec1(&([_]u8{4} ++ pa));
    const shared = (try A.mul(b, .big)).affineCoordinates().x.toBytes(.big);
    try testing.expectEqual(shared, try ecdh(&b, &pa));

    var msg: [32]u8 = @splat(0x5a);
    const sig = try sign(&a, &msg);
    try testing.expectEqual(pa, try recover(&sig, &msg));
    msg[0] ^= 1;
    try testing.expect(!std.mem.eql(u8, &pa, &(recover(&sig, &msg) catch return)));
}

test "invalid inputs" {
    const zero: SecretKey = @splat(0);
    try testing.expect(!isValidSecretKey(&zero));
    try testing.expectError(error.InvalidSecretKey, publicKey(&zero));
    var bad: PublicKey = @splat(0);
    bad[63] = 7;
    try testing.expect(!isValidPublicKey(&bad));
    try testing.expectError(error.InvalidPublicKey, ecdh(&hex.bytes(32, "49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee"), &bad));
    var sig: Signature = @splat(0);
    sig[64] = 2;
    try testing.expectError(error.InvalidSignature, recover(&sig, &@as([32]u8, @splat(1))));
}
