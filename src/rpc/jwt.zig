//! Engine API authentication (execution-apis `src/engine/authentication.md`):
//! every HTTP request carries `Authorization: Bearer <JWT>`, the JWT is signed
//! with HS256 under a shared 256-bit secret (a hex file, `jwt.hex`), and its
//! `iat` (issued-at, seconds) must be within ±60 s of the server's clock.
//!
//! Only HS256 is accepted (the spec's minimum); `none` and every other `alg`
//! are rejected. Claims other than `iat` (`id`, `clv`, `exp`, ...) are ignored,
//! as the spec requires for unknown claims. The signature is checked before the
//! claims are parsed, in constant time.

const std = @import("std");
const Allocator = std.mem.Allocator;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const b64 = std.base64.url_safe_no_pad;

pub const Secret = [32]u8;

/// Maximum allowed |now - iat|, seconds.
pub const iat_window: i64 = 60;

pub const Error = error{
    /// No `Authorization` header, or not `Bearer <token>`.
    MissingToken,
    /// Not three base64url parts, or a part / its JSON does not decode.
    MalformedToken,
    /// `alg` is not HS256 (includes `none`).
    UnsupportedAlgorithm,
    InvalidSignature,
    MissingIat,
    /// `iat` more than `iat_window` seconds away from now.
    StaleIat,
};

pub const SecretError = error{InvalidSecret};

/// Parse the contents of a JWT secret file: 64 hex digits, optional `0x`,
/// surrounding whitespace ignored. Anything else is an error (the spec: the
/// client must not expose the authenticated port with an unusable secret).
pub fn parseSecret(text: []const u8) SecretError!Secret {
    var s = std.mem.trim(u8, text, " \t\r\n");
    if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X")) s = s[2..];
    if (s.len != 64) return error.InvalidSecret;
    var out: Secret = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch return error.InvalidSecret;
    return out;
}

/// Verify the value of an `Authorization` header (null: header absent).
/// `now` = Unix time, seconds.
pub fn verifyHeader(secret: *const Secret, header: ?[]const u8, now: i64) Error!void {
    const h = header orelse return error.MissingToken;
    const prefix = "Bearer ";
    if (h.len <= prefix.len or !std.ascii.eqlIgnoreCase(h[0..prefix.len], prefix)) return error.MissingToken;
    return verify(secret, std.mem.trim(u8, h[prefix.len..], " \t"), now);
}

/// Verify a compact JWT (`header.payload.signature`).
pub fn verify(secret: *const Secret, token: []const u8, now: i64) Error!void {
    const d1 = std.mem.indexOfScalar(u8, token, '.') orelse return error.MalformedToken;
    const d2 = d1 + 1 + (std.mem.indexOfScalar(u8, token[d1 + 1 ..], '.') orelse return error.MalformedToken);
    const header_b64 = token[0..d1];
    const payload_b64 = token[d1 + 1 .. d2];
    const sig_b64 = token[d2 + 1 ..];
    if (std.mem.indexOfScalar(u8, sig_b64, '.') != null) return error.MalformedToken;
    if (header_b64.len > 512 or payload_b64.len > 2048) return error.MalformedToken;

    // Header: {"alg":"HS256", ...}. Checked first so `alg: none` is rejected as such.
    var hbuf: [384]u8 = undefined;
    const header_json = decodePart(&hbuf, header_b64) orelse return error.MalformedToken;
    var fba_buf: [8192]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&fba_buf);
    const hv = std.json.parseFromSliceLeaky(std.json.Value, fba.allocator(), header_json, .{}) catch return error.MalformedToken;
    if (hv != .object) return error.MalformedToken;
    const alg = hv.object.get("alg") orelse return error.UnsupportedAlgorithm;
    if (alg != .string or !std.mem.eql(u8, alg.string, "HS256")) return error.UnsupportedAlgorithm;

    // Signature over the ASCII `header.payload`.
    var sig: [HmacSha256.mac_length]u8 = undefined;
    if ((b64.Decoder.calcSizeForSlice(sig_b64) catch return error.MalformedToken) != sig.len) return error.InvalidSignature;
    b64.Decoder.decode(&sig, sig_b64) catch return error.MalformedToken;
    var want: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&want, token[0..d2], secret);
    if (!std.crypto.timing_safe.eql([HmacSha256.mac_length]u8, sig, want)) return error.InvalidSignature;

    // Claims: only `iat` matters.
    var pbuf: [1536]u8 = undefined;
    const payload_json = decodePart(&pbuf, payload_b64) orelse return error.MalformedToken;
    fba.reset();
    const pv = std.json.parseFromSliceLeaky(std.json.Value, fba.allocator(), payload_json, .{}) catch return error.MalformedToken;
    if (pv != .object) return error.MalformedToken;
    const iat_v = pv.object.get("iat") orelse return error.MissingIat;
    const iat: i64 = switch (iat_v) {
        .integer => |x| x,
        else => return error.MissingIat,
    };
    const diff = std.math.sub(i64, now, iat) catch return error.StaleIat;
    if (diff > iat_window or diff < -iat_window) return error.StaleIat;
}

fn decodePart(buf: []u8, part: []const u8) ?[]const u8 {
    const n = b64.Decoder.calcSizeForSlice(part) catch return null;
    if (n > buf.len) return null;
    b64.Decoder.decode(buf[0..n], part) catch return null;
    return buf[0..n];
}

/// Sign a token `{"alg":"HS256","typ":"JWT"}.{"iat":<iat>}` (clients, tests).
pub fn sign(buf: []u8, secret: *const Secret, iat: i64) error{NoSpaceLeft}![]const u8 {
    var claims_buf: [64]u8 = undefined;
    const claims = std.fmt.bufPrint(&claims_buf, "{{\"iat\":{d}}}", .{iat}) catch unreachable;
    return signRaw(buf, secret, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", claims);
}

/// Sign arbitrary header / claims JSON (tests build malformed tokens with it).
pub fn signRaw(buf: []u8, secret: *const Secret, header_json: []const u8, claims_json: []const u8) error{NoSpaceLeft}![]const u8 {
    const hl = b64.Encoder.calcSize(header_json.len);
    const pl = b64.Encoder.calcSize(claims_json.len);
    const sl = b64.Encoder.calcSize(HmacSha256.mac_length);
    if (buf.len < hl + pl + sl + 2) return error.NoSpaceLeft;
    _ = b64.Encoder.encode(buf[0..hl], header_json);
    buf[hl] = '.';
    _ = b64.Encoder.encode(buf[hl + 1 ..][0..pl], claims_json);
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, buf[0 .. hl + 1 + pl], secret);
    buf[hl + 1 + pl] = '.';
    _ = b64.Encoder.encode(buf[hl + pl + 2 ..][0..sl], &mac);
    return buf[0 .. hl + pl + sl + 2];
}

// ---------------------------------------------------------------------------

const testing = std.testing;

const test_secret = parseSecret("0x7365637265747365637265747365637265747365637265747365637265747365") catch unreachable;

test "secret file parsing" {
    const s = try parseSecret(" 7365637265747365637265747365637265747365637265747365637265747365\n");
    try testing.expectEqualSlices(u8, &test_secret, &s);
    try testing.expectError(error.InvalidSecret, parseSecret("0x1234"));
    try testing.expectError(error.InvalidSecret, parseSecret(""));
    try testing.expectError(error.InvalidSecret, parseSecret("zz65637265747365637265747365637265747365637265747365637265747365"));
    try testing.expectError(error.InvalidSecret, parseSecret("7365637265747365637265747365637265747365637265747365637265747365ab"));
}

test "jwt: valid, stale, wrong secret, missing" {
    var buf: [256]u8 = undefined;
    const now: i64 = 1_762_500_000;
    const tok = try sign(&buf, &test_secret, now);
    try verify(&test_secret, tok, now);
    try verify(&test_secret, tok, now + 60);
    try verify(&test_secret, tok, now - 60);
    try testing.expectError(error.StaleIat, verify(&test_secret, tok, now + 61)); // expired
    try testing.expectError(error.StaleIat, verify(&test_secret, tok, now - 61)); // from the future

    var other = test_secret;
    other[0] ^= 1;
    try testing.expectError(error.InvalidSignature, verify(&other, tok, now));

    // Header forms.
    var hb: [300]u8 = undefined;
    const hdr = try std.fmt.bufPrint(&hb, "Bearer {s}", .{tok});
    try verifyHeader(&test_secret, hdr, now);
    try testing.expectError(error.MissingToken, verifyHeader(&test_secret, null, now));
    try testing.expectError(error.MissingToken, verifyHeader(&test_secret, "Bearer ", now));
    try testing.expectError(error.MissingToken, verifyHeader(&test_secret, tok, now));
    try testing.expectError(error.MissingToken, verifyHeader(&test_secret, "Basic dXNlcjpwYXNz", now));

    // Tampering: any byte of header/payload/signature.
    var t2: [256]u8 = undefined;
    for (0..tok.len) |i| {
        if (tok[i] == '.') continue;
        @memcpy(t2[0..tok.len], tok);
        t2[i] = if (tok[i] == 'A') 'B' else 'A';
        if (verify(&test_secret, t2[0..tok.len], now)) |_| return error.TestUnexpectedResult else |_| {}
    }
    try testing.expectError(error.MalformedToken, verify(&test_secret, "abc", now));
    try testing.expectError(error.MalformedToken, verify(&test_secret, "a.b", now));
    try testing.expectError(error.MalformedToken, verify(&test_secret, "a.b.c.d", now));
}

test "jwt: algorithm and claims" {
    var buf: [512]u8 = undefined;
    const now: i64 = 1_762_500_000;
    // alg none (with or without a signature) and other algorithms are rejected.
    const none = try signRaw(&buf, &test_secret, "{\"alg\":\"none\",\"typ\":\"JWT\"}", "{\"iat\":1762500000}");
    try testing.expectError(error.UnsupportedAlgorithm, verify(&test_secret, none, now));
    const hs512 = try signRaw(&buf, &test_secret, "{\"alg\":\"HS512\"}", "{\"iat\":1762500000}");
    try testing.expectError(error.UnsupportedAlgorithm, verify(&test_secret, hs512, now));
    const noalg = try signRaw(&buf, &test_secret, "{\"typ\":\"JWT\"}", "{\"iat\":1762500000}");
    try testing.expectError(error.UnsupportedAlgorithm, verify(&test_secret, noalg, now));
    // iat missing / not an integer.
    const noiat = try signRaw(&buf, &test_secret, "{\"alg\":\"HS256\"}", "{\"id\":\"cl\"}");
    try testing.expectError(error.MissingIat, verify(&test_secret, noiat, now));
    const striat = try signRaw(&buf, &test_secret, "{\"alg\":\"HS256\"}", "{\"iat\":\"1762500000\"}");
    try testing.expectError(error.MissingIat, verify(&test_secret, striat, now));
    // Extra claims are ignored.
    const extra = try signRaw(&buf, &test_secret, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", "{\"iat\":1762500010,\"id\":\"lighthouse\",\"clv\":\"v8\"}");
    try verify(&test_secret, extra, now);
    // Not JSON.
    const garbage = try signRaw(&buf, &test_secret, "{\"alg\":\"HS256\"}", "iat=1");
    try testing.expectError(error.MalformedToken, verify(&test_secret, garbage, now));
}
