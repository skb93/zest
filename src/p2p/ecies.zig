//! ECIES as RLPx uses it (devp2p rlpx.md "ECIES Encryption"; go-ethereum crypto/ecies):
//!
//!   S = (r·K_B).x                         ECDH, raw x-coordinate
//!   kE ‖ kM = KDF(S, 32)                  NIST SP 800-56 concat KDF, SHA-256, counter = 1, no other info
//!   c = AES-128-CTR(kE, iv, m)
//!   d = HMAC-SHA256(sha256(kM), iv ‖ c ‖ auth_data)
//!   message = R (65 bytes, 0x04 ‖ x ‖ y) ‖ iv (16) ‖ c ‖ d (32)

const std = @import("std");
const secp = @import("secp.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Aes128 = std.crypto.core.aes.Aes128;
const AesCtx128 = std.crypto.core.aes.AesEncryptCtx(Aes128);

pub const overhead = 65 + 16 + 32;

pub const Error = error{ InvalidCiphertext, InvalidMac } || secp.Error;

/// NIST SP 800-56 concatenation KDF with SHA-256 for 32 bytes of output (one block).
pub fn kdf(z: *const [32]u8) [32]u8 {
    var h = Sha256.init(.{});
    h.update(&.{ 0, 0, 0, 1 });
    h.update(z);
    return h.finalResult();
}

const Keys = struct { enc: [16]u8, mac: [32]u8 };

fn deriveKeys(shared: *const [32]u8) Keys {
    const k = kdf(shared);
    var mac: [32]u8 = undefined;
    Sha256.hash(k[16..32], &mac, .{});
    return .{ .enc = k[0..16].*, .mac = mac };
}

fn tag(mac_key: *const [32]u8, iv_c: []const u8, auth_data: []const u8) [32]u8 {
    var h = HmacSha256.init(mac_key);
    h.update(iv_c);
    h.update(auth_data);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Deterministic encryption with a given ephemeral key and IV (tests; `encrypt` picks them).
/// `out.len` must be `plaintext.len + overhead`; returns `out`.
pub fn encryptWith(
    eph_sk: *const secp.SecretKey,
    iv: *const [16]u8,
    remote: *const secp.PublicKey,
    plaintext: []const u8,
    auth_data: []const u8,
    out: []u8,
) Error![]u8 {
    std.debug.assert(out.len == plaintext.len + overhead);
    const shared = try secp.ecdh(eph_sk, remote);
    const keys = deriveKeys(&shared);
    out[0] = 0x04;
    out[1..65].* = try secp.publicKey(eph_sk);
    out[65..81].* = iv.*;
    const c = out[81 .. 81 + plaintext.len];
    std.crypto.core.modes.ctr(AesCtx128, Aes128.initEnc(keys.enc), c, plaintext, iv.*, .big);
    out[81 + plaintext.len ..][0..32].* = tag(&keys.mac, out[65 .. 81 + plaintext.len], auth_data);
    return out;
}

pub fn encrypt(io: std.Io, remote: *const secp.PublicKey, plaintext: []const u8, auth_data: []const u8, out: []u8) ![]u8 {
    const eph = try secp.generateSecretKey(io);
    var iv: [16]u8 = undefined;
    try io.randomSecure(&iv);
    return encryptWith(&eph, &iv, remote, plaintext, auth_data, out);
}

/// Authenticate and decrypt `msg` into `out` (`out.len >= msg.len - overhead`); returns the plaintext.
pub fn decrypt(sk: *const secp.SecretKey, msg: []const u8, auth_data: []const u8, out: []u8) Error![]u8 {
    if (msg.len < overhead or msg[0] != 0x04) return error.InvalidCiphertext;
    const shared = try secp.ecdh(sk, msg[1..65]);
    const keys = deriveKeys(&shared);
    const body = msg[65 .. msg.len - 32];
    const want = tag(&keys.mac, body, auth_data);
    if (!std.crypto.timing_safe.eql([32]u8, want, msg[msg.len - 32 ..][0..32].*)) return error.InvalidMac;
    const n = body.len - 16;
    std.crypto.core.modes.ctr(AesCtx128, Aes128.initEnc(keys.enc), out[0..n], body[16..], body[0..16].*, .big);
    return out[0..n];
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig");

test "ECIES round trip, auth data and tamper detection" {
    const sk = hex.bytes(32, "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");
    const pk = try secp.publicKey(&sk);
    const eph = hex.bytes(32, "869d6ecf5211f1cc60418a13b9d870b22959d0c16f02bec714c960dd2298a32d");
    const iv: [16]u8 = @splat(0x11);
    const m = "the quick brown fox jumps over the lazy dog, 57 bytes...";
    var ct: [m.len + overhead]u8 = undefined;
    _ = try encryptWith(&eph, &iv, &pk, m, "ad", &ct);
    var pt: [m.len]u8 = undefined;
    try testing.expectEqualStrings(m, try decrypt(&sk, &ct, "ad", &pt));
    try testing.expectError(error.InvalidMac, decrypt(&sk, &ct, "ae", &pt));
    for ([_]usize{ 65, 70, 81, ct.len - 1 }) |i| {
        var bad = ct;
        bad[i] ^= 0x01;
        try testing.expectError(error.InvalidMac, decrypt(&sk, &bad, "ad", &pt));
    }
    const other = hex.bytes(32, "49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee");
    try testing.expectError(error.InvalidMac, decrypt(&other, &ct, "ad", &pt));
}

test "concat KDF known answer" {
    // sha256(00000001 ‖ 32 zero bytes)
    var in: [36]u8 = @splat(0);
    in[3] = 1;
    var want: [32]u8 = undefined;
    Sha256.hash(&in, &want, .{});
    try testing.expectEqual(want, kdf(&@as([32]u8, @splat(0))));
}
