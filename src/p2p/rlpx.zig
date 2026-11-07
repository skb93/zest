//! RLPx transport (devp2p rlpx.md, EIP-8): the auth/ack handshake and the frame codec.
//!
//! Handshake (initiator A → recipient B):
//!   auth = size(u16 BE) ‖ ecies(B, [sig, A-pub, A-nonce, 4, ...] ‖ padding, auth_data = size)
//!   sig  = sign(A-ephemeral, ecdh(A, B) ^ A-nonce)            (B recovers A's ephemeral key)
//!   ack  = size(u16 BE) ‖ ecies(A, [B-ephemeral-pub, B-nonce, 4, ...] ‖ padding, size)
//! Pre-EIP-8 packets (fixed 307 / 210 bytes, no size prefix, no RLP) are decoded too.
//!
//! Secrets:
//!   ephemeral-key = ecdh(own ephemeral, remote ephemeral)
//!   shared = keccak(ephemeral-key ‖ keccak(resp-nonce ‖ init-nonce))
//!   aes = keccak(ephemeral-key ‖ shared);  mac = keccak(ephemeral-key ‖ aes)
//!   initiator: egress = keccak.init((mac ^ resp-nonce) ‖ auth), ingress = keccak.init((mac ^ init-nonce) ‖ ack)
//!
//! Frames: header-ct(16) ‖ header-mac(16) ‖ frame-ct(16·k) ‖ frame-mac(16), AES-256-CTR (IV 0, one
//! stream per direction, both from `aes`), MACs from a running keccak state and AES-256(mac) per
//! rlpx.md "MAC". `Session` is generic over the MAC state so go-ethereum's frame test vector
//! (which uses a constant fake hash) can run unchanged.

const std = @import("std");
const rlp = @import("../rlp.zig");
const secp = @import("secp.zig");
const ecies = @import("ecies.zig");
const Keccak256 = std.crypto.hash.sha3.Keccak256;
const Aes256 = std.crypto.core.aes.Aes256;
const Allocator = std.mem.Allocator;

pub const Error = error{
    /// Handshake packet could not be decrypted or authenticated.
    BadHandshake,
    /// Decrypted handshake body is not the expected RLP shape.
    BadHandshakeBody,
    /// A frame's header or body MAC did not verify.
    BadMac,
    /// Frame header or size invalid.
    BadFrame,
    TooLarge,
} || secp.Error;

fn keccak(parts: []const []const u8) [32]u8 {
    var h = Keccak256.init(.{});
    for (parts) |p| h.update(p);
    return h.finalResult();
}

fn xor32(a: [32]u8, b: [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    for (&out, a, b) |*o, x, y| o.* = x ^ y;
    return out;
}

pub const auth_version = 4;
/// Pre-EIP-8 sizes: ECIES overhead + 194-byte auth plaintext / 97-byte ack plaintext.
pub const legacy_auth_len = ecies.overhead + 194;
pub const legacy_ack_len = ecies.overhead + 97;
/// Largest handshake packet accepted (the u16 size prefix allows 64 KiB; real ones are < 1 KiB).
pub const max_handshake_len = 2048;

pub const AuthMsg = struct {
    signature: secp.Signature,
    initiator_pub: secp.PublicKey,
    nonce: [32]u8,
    version: u64,
    /// Encoded additional list elements (forward compatibility), a slice of the plaintext.
    rest: []const u8 = &.{},
};

pub const AckMsg = struct {
    ephemeral_pub: secp.PublicKey,
    nonce: [32]u8,
    version: u64,
    rest: []const u8 = &.{},
};

fn fixedBytes(comptime n: usize, it: *rlp.Iterator) Error![n]u8 {
    const item = (it.next() catch return error.BadHandshakeBody) orelse return error.BadHandshakeBody;
    const b = item.bytes() catch return error.BadHandshakeBody;
    if (b.len != n) return error.BadHandshakeBody;
    return b[0..n].*;
}

/// Lenient integer for version fields (implementations must ignore version mismatches).
fn looseUint(it: *rlp.Iterator) Error!u64 {
    const item = (it.next() catch return error.BadHandshakeBody) orelse return error.BadHandshakeBody;
    const b = item.bytes() catch return error.BadHandshakeBody;
    var v: u64 = 0;
    for (b[0..@min(b.len, 8)]) |c| v = (v << 8) | c;
    return v;
}

/// Parse the plaintext auth body: an RLP list prefix followed by arbitrary padding.
pub fn parseAuthBody(plain: []const u8) Error!AuthMsg {
    const pre = rlp.decodePrefix(plain) catch return error.BadHandshakeBody;
    var it = pre.item.list() catch return error.BadHandshakeBody;
    var m: AuthMsg = undefined;
    m.signature = try fixedBytes(65, &it);
    m.initiator_pub = try fixedBytes(64, &it);
    m.nonce = try fixedBytes(32, &it);
    m.version = try looseUint(&it);
    m.rest = it.rest;
    return m;
}

pub fn parseAckBody(plain: []const u8) Error!AckMsg {
    const pre = rlp.decodePrefix(plain) catch return error.BadHandshakeBody;
    var it = pre.item.list() catch return error.BadHandshakeBody;
    var m: AckMsg = undefined;
    m.ephemeral_pub = try fixedBytes(64, &it);
    m.nonce = try fixedBytes(32, &it);
    m.version = try looseUint(&it);
    m.rest = it.rest;
    return m;
}

/// Decrypt an EIP-8 packet (`size ‖ ciphertext`, the whole packet) into `buf`.
fn openEip8(sk: *const secp.SecretKey, packet: []const u8, buf: []u8) Error![]const u8 {
    if (packet.len < 2) return error.BadHandshake;
    const size = std.mem.readInt(u16, packet[0..2], .big);
    if (packet.len != 2 + @as(usize, size)) return error.BadHandshake;
    return ecies.decrypt(sk, packet[2..], packet[0..2], buf) catch return error.BadHandshake;
}

/// True when a handshake packet starting with `first` is in the pre-EIP-8 format. EIP-8 packets
/// start with their big-endian size, < 0x0400 for anything below 1 KiB; legacy ones with the ECIES
/// point tag 0x04. (zest never sends packets ≥ 1 KiB and caps reads at `max_handshake_len`.)
pub fn isLegacy(first: u8) bool {
    return first == 0x04;
}

/// Decrypt and parse an auth packet (either format). `buf` holds the plaintext (≥ packet.len).
pub fn readAuth(sk: *const secp.SecretKey, packet: []const u8, buf: []u8) Error!AuthMsg {
    if (packet.len > 0 and isLegacy(packet[0])) {
        if (packet.len != legacy_auth_len) return error.BadHandshake;
        const p = ecies.decrypt(sk, packet, &.{}, buf) catch return error.BadHandshake;
        // sig(65) ‖ keccak(ephemeral-pub)(32) ‖ pub(64) ‖ nonce(32) ‖ 0x00
        return .{ .signature = p[0..65].*, .initiator_pub = p[97..161].*, .nonce = p[161..193].*, .version = auth_version };
    }
    return parseAuthBody(try openEip8(sk, packet, buf));
}

pub fn readAck(sk: *const secp.SecretKey, packet: []const u8, buf: []u8) Error!AckMsg {
    if (packet.len > 0 and isLegacy(packet[0])) {
        if (packet.len != legacy_ack_len) return error.BadHandshake;
        const p = ecies.decrypt(sk, packet, &.{}, buf) catch return error.BadHandshake;
        // ephemeral-pub(64) ‖ nonce(32) ‖ 0x00
        return .{ .ephemeral_pub = p[0..64].*, .nonce = p[64..96].*, .version = auth_version };
    }
    return parseAckBody(try openEip8(sk, packet, buf));
}

/// Number of bytes the stream must deliver for a handshake packet, given its first two bytes.
pub fn packetLen(first2: [2]u8, legacy_len: usize) Error!usize {
    if (isLegacy(first2[0])) return legacy_len;
    const size = std.mem.readInt(u16, &first2, .big);
    if (size < ecies.overhead or 2 + @as(usize, size) > max_handshake_len) return error.BadHandshake;
    return 2 + @as(usize, size);
}

pub const Secrets = struct {
    aes: [32]u8,
    mac: [32]u8,
    egress: Keccak256,
    ingress: Keccak256,
};

/// One side's handshake state. Fill the fields, then call `makeAuth`/`handleAck` (initiator)
/// or `handleAuth`/`makeAck` (recipient), then `secrets`.
pub const Handshake = struct {
    initiator: bool,
    static_sk: secp.SecretKey,
    /// Initiator: the dialed node's id. Recipient: learned from the auth message.
    remote_pub: secp.PublicKey = undefined,
    eph_sk: secp.SecretKey,
    /// Own nonce: init-nonce for the initiator, resp-nonce for the recipient.
    nonce: [32]u8,
    remote_nonce: [32]u8 = undefined,
    remote_eph_pub: secp.PublicKey = undefined,
    /// The exact auth / ack packets on the wire (MAC initialisation input).
    auth: [max_handshake_len]u8 = undefined,
    auth_len: usize = 0,
    ack: [max_handshake_len]u8 = undefined,
    ack_len: usize = 0,
    /// Remote handshake version (informational).
    remote_version: u64 = 0,

    pub fn initRandom(io: std.Io, initiator: bool, static_sk: secp.SecretKey) !Handshake {
        var h: Handshake = .{ .initiator = initiator, .static_sk = static_sk, .eph_sk = try secp.generateSecretKey(io), .nonce = undefined };
        try io.randomSecure(&h.nonce);
        return h;
    }

    fn sigMessage(self: *const Handshake, init_nonce: *const [32]u8) Error![32]u8 {
        return xor32(try secp.ecdh(&self.static_sk, &self.remote_pub), init_nonce.*);
    }

    /// EIP-8 auth body (RLP list, no padding).
    pub fn authBody(self: *const Handshake, gpa: Allocator) ![]u8 {
        const sig = try secp.sign(&self.eph_sk, &try self.sigMessage(&self.nonce));
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        const m = try rlp.beginList(&out, gpa);
        try rlp.appendBytes(&out, gpa, &sig);
        try rlp.appendBytes(&out, gpa, &try secp.publicKey(&self.static_sk));
        try rlp.appendBytes(&out, gpa, &self.nonce);
        try rlp.appendUint(&out, gpa, @as(u64, auth_version));
        rlp.endList(&out, m);
        return out.toOwnedSlice(gpa);
    }

    pub fn ackBody(self: *const Handshake, gpa: Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        const m = try rlp.beginList(&out, gpa);
        try rlp.appendBytes(&out, gpa, &try secp.publicKey(&self.eph_sk));
        try rlp.appendBytes(&out, gpa, &self.nonce);
        try rlp.appendUint(&out, gpa, @as(u64, auth_version));
        rlp.endList(&out, m);
        return out.toOwnedSlice(gpa);
    }

    /// Seal `body ‖ padding` for `remote` as an EIP-8 packet into `dst`; returns its length.
    fn seal(io: std.Io, remote: *const secp.PublicKey, body: []const u8, pad_len: usize, dst: []u8) !usize {
        var plain: [max_handshake_len]u8 = undefined;
        const n = body.len + pad_len;
        if (2 + n + ecies.overhead > dst.len) return error.TooLarge;
        @memcpy(plain[0..body.len], body);
        try io.randomSecure(plain[body.len..n]);
        const size: u16 = @intCast(n + ecies.overhead);
        std.mem.writeInt(u16, dst[0..2], size, .big);
        _ = try ecies.encrypt(io, remote, plain[0..n], dst[0..2], dst[2 .. 2 + size]);
        return 2 + size;
    }

    fn padLen(io: std.Io) usize {
        var b: [1]u8 = undefined;
        io.random(&b);
        return 100 + @as(usize, b[0] % 100); // EIP-8: make the size vary
    }

    /// Initiator: build and remember the auth packet; returns it.
    pub fn makeAuth(self: *Handshake, io: std.Io, gpa: Allocator) ![]const u8 {
        std.debug.assert(self.initiator);
        const body = try self.authBody(gpa);
        defer gpa.free(body);
        self.auth_len = try seal(io, &self.remote_pub, body, padLen(io), &self.auth);
        return self.auth[0..self.auth_len];
    }

    /// Recipient: process a received auth packet (remembered for the MACs).
    pub fn handleAuth(self: *Handshake, packet: []const u8) Error!void {
        std.debug.assert(!self.initiator);
        if (packet.len > self.auth.len) return error.BadHandshake;
        var buf: [max_handshake_len]u8 = undefined;
        const m = try readAuth(&self.static_sk, packet, &buf);
        @memcpy(self.auth[0..packet.len], packet);
        self.auth_len = packet.len;
        try self.acceptAuth(&m);
    }

    /// Recipient: take the remote identity, nonce and (recovered) ephemeral key from an auth.
    pub fn acceptAuth(self: *Handshake, m: *const AuthMsg) Error!void {
        if (!secp.isValidPublicKey(&m.initiator_pub)) return error.InvalidPublicKey;
        self.remote_pub = m.initiator_pub;
        self.remote_nonce = m.nonce;
        self.remote_version = m.version;
        self.remote_eph_pub = try secp.recover(&m.signature, &try self.sigMessage(&m.nonce));
    }

    pub fn makeAck(self: *Handshake, io: std.Io, gpa: Allocator) ![]const u8 {
        std.debug.assert(!self.initiator);
        const body = try self.ackBody(gpa);
        defer gpa.free(body);
        self.ack_len = try seal(io, &self.remote_pub, body, padLen(io), &self.ack);
        return self.ack[0..self.ack_len];
    }

    /// Initiator: process the received ack packet.
    pub fn handleAck(self: *Handshake, packet: []const u8) Error!void {
        std.debug.assert(self.initiator);
        if (packet.len > self.ack.len) return error.BadHandshake;
        var buf: [max_handshake_len]u8 = undefined;
        const m = try readAck(&self.static_sk, packet, &buf);
        if (!secp.isValidPublicKey(&m.ephemeral_pub)) return error.InvalidPublicKey;
        @memcpy(self.ack[0..packet.len], packet);
        self.ack_len = packet.len;
        self.remote_eph_pub = m.ephemeral_pub;
        self.remote_nonce = m.nonce;
        self.remote_version = m.version;
    }

    pub fn secrets(self: *const Handshake) Error!Secrets {
        const eph = try secp.ecdh(&self.eph_sk, &self.remote_eph_pub);
        const init_nonce = if (self.initiator) self.nonce else self.remote_nonce;
        const resp_nonce = if (self.initiator) self.remote_nonce else self.nonce;
        const shared = keccak(&.{ &eph, &keccak(&.{ &resp_nonce, &init_nonce }) });
        const aes = keccak(&.{ &eph, &shared });
        const mac = keccak(&.{ &eph, &aes });
        var s: Secrets = .{ .aes = aes, .mac = mac, .egress = .init(.{}), .ingress = .init(.{}) };
        // MAC for what the initiator sends: (mac ^ resp-nonce) ‖ auth; for what it receives:
        // (mac ^ init-nonce) ‖ ack. The recipient has the same two states, swapped.
        var to_recipient = Keccak256.init(.{});
        to_recipient.update(&xor32(mac, resp_nonce));
        to_recipient.update(self.auth[0..self.auth_len]);
        var to_initiator = Keccak256.init(.{});
        to_initiator.update(&xor32(mac, init_nonce));
        to_initiator.update(self.ack[0..self.ack_len]);
        if (self.initiator) {
            s.egress = to_recipient;
            s.ingress = to_initiator;
        } else {
            s.egress = to_initiator;
            s.ingress = to_recipient;
        }
        return s;
    }
};

// --- frame codec ---------------------------------------------------------------------------

/// Running keccak256 MAC state: `digest` reads the current hash without finalising.
pub const KeccakMac = struct {
    h: Keccak256,
    pub fn update(self: *KeccakMac, b: []const u8) void {
        self.h.update(b);
    }
    pub fn digest(self: *const KeccakMac) [32]u8 {
        var c = self.h;
        return c.finalResult();
    }
};

/// AES-256-CTR keystream with a 128-bit big-endian counter starting at 0 (IV = 0), applied in
/// whole 16-byte blocks (every RLPx frame part is a multiple of 16).
const CtrStream = struct {
    ctx: std.crypto.core.aes.AesEncryptCtx(Aes256),
    counter: u128 = 0,

    fn apply(self: *CtrStream, buf: []u8) void {
        std.debug.assert(buf.len % 16 == 0);
        var iv: [16]u8 = undefined;
        std.mem.writeInt(u128, &iv, self.counter, .big);
        std.crypto.core.modes.ctr(@TypeOf(self.ctx), self.ctx, buf, buf, iv, .big);
        self.counter +%= buf.len / 16;
    }
};

/// Frame header: 3-byte size, RLP [capability-id = 0, context-id = 0], zero padding.
const header_data = [_]u8{ 0xc2, 0x80, 0x80 };
/// Largest frame-data size (24-bit field).
pub const max_frame_size = (1 << 24) - 1;

inline fn padded(n: usize) usize {
    return (n + 15) & ~@as(usize, 15);
}

/// Wire length of a frame carrying `n` bytes of frame-data.
pub fn frameLen(n: usize) usize {
    return 32 + padded(n) + 16;
}

pub fn Session(comptime Mac: type) type {
    return struct {
        const Self = @This();
        enc: CtrStream,
        dec: CtrStream,
        mac_cipher: std.crypto.core.aes.AesEncryptCtx(Aes256),
        egress: Mac,
        ingress: Mac,

        pub fn init(aes: [32]u8, mac: [32]u8, egress: Mac, ingress: Mac) Self {
            return .{
                .enc = .{ .ctx = Aes256.initEnc(aes) },
                .dec = .{ .ctx = Aes256.initEnc(aes) },
                .mac_cipher = Aes256.initEnc(mac),
                .egress = egress,
                .ingress = ingress,
            };
        }

        fn updateHeaderMac(self: *Self, m: *Mac, header_ct: *const [16]u8) [16]u8 {
            var seed: [16]u8 = undefined;
            self.mac_cipher.encrypt(&seed, m.digest()[0..16]);
            for (&seed, header_ct) |*s, c| s.* ^= c;
            m.update(&seed);
            return m.digest()[0..16].*;
        }

        fn updateBodyMac(self: *Self, m: *Mac, body_ct: []const u8) [16]u8 {
            m.update(body_ct);
            const prev = m.digest()[0..16].*;
            var seed: [16]u8 = undefined;
            self.mac_cipher.encrypt(&seed, &prev);
            for (&seed, prev) |*s, p| s.* ^= p;
            m.update(&seed);
            return m.digest()[0..16].*;
        }

        /// Encrypt and MAC one frame carrying `data` into `out` (`out.len == frameLen(data.len)`).
        pub fn seal(self: *Self, data: []const u8, out: []u8) Error!void {
            if (data.len > max_frame_size) return error.TooLarge;
            std.debug.assert(out.len == frameLen(data.len));
            const hdr = out[0..16];
            @memset(hdr, 0);
            std.mem.writeInt(u24, hdr[0..3], @intCast(data.len), .big);
            @memcpy(hdr[3..6], &header_data);
            self.enc.apply(hdr);
            out[16..32].* = self.updateHeaderMac(&self.egress, hdr);
            const body = out[32 .. 32 + padded(data.len)];
            @memcpy(body[0..data.len], data);
            @memset(body[data.len..], 0);
            self.enc.apply(body);
            out[32 + body.len ..][0..16].* = self.updateBodyMac(&self.egress, body);
        }

        /// Verify and decrypt a 32-byte frame header; returns the frame-data size.
        pub fn openHeader(self: *Self, hdr: *[32]u8) Error!usize {
            const want = self.updateHeaderMac(&self.ingress, hdr[0..16]);
            if (!std.crypto.timing_safe.eql([16]u8, want, hdr[16..32].*)) return error.BadMac;
            self.dec.apply(hdr[0..16]);
            return std.mem.readInt(u24, hdr[0..3], .big);
        }

        /// Bytes that follow the header for a frame of `size` (padded ciphertext + MAC).
        pub fn bodyLen(size: usize) usize {
            return padded(size) + 16;
        }

        /// Verify and decrypt the body (`buf.len == bodyLen(size)`) in place; returns frame-data.
        pub fn openBody(self: *Self, buf: []u8, size: usize) Error![]u8 {
            if (buf.len != bodyLen(size)) return error.BadFrame;
            const ct = buf[0 .. buf.len - 16];
            const want = self.updateBodyMac(&self.ingress, ct);
            if (!std.crypto.timing_safe.eql([16]u8, want, buf[buf.len - 16 ..][0..16].*)) return error.BadMac;
            self.dec.apply(ct);
            return ct[0..size];
        }
    };
}

pub const KeccakSession = Session(KeccakMac);

pub fn sessionFromSecrets(s: Secrets) KeccakSession {
    return .init(s.aes, s.mac, .{ .h = s.egress }, .{ .h = s.ingress });
}

// ---------------------------------------------------------------------------
// Tests: EIP-8 handshake vectors, go-ethereum's frame vector, round trips, mutations.

const testing = std.testing;
const hex = @import("hex.zig");

const key_a = hex.bytes(32, "49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee");
const key_b = hex.bytes(32, "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");
const eph_a = hex.bytes(32, "869d6ecf5211f1cc60418a13b9d870b22959d0c16f02bec714c960dd2298a32d");
const eph_b = hex.bytes(32, "e238eb8e04fee6511ab04c6dd3c89ce097b11f25d584863ac2b6d5b35b1847e4");
const nonce_a = hex.bytes(32, "7e968bba13b6c50e2c4cd7f241cc0d64d1ac25c7f5952df231ac6a2bda8ee5d6");
const nonce_b = hex.bytes(32, "559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd");
// go-ethereum p2p/rlpx TestHandshakeForwardCompatibility: the signature inside every auth vector.
const auth_signature = hex.bytes(65, "299ca6acfd35e3d72d8ba3d1e2b60b5561d5af5218eb5bc182045769eb4226910a301acae3b369fffc4a4899d6b02531e89fd4fe36a2cf0d93607ba470b50f7800");

// EIP-8 "RLPx Handshake" test vectors (A initiates, B receives).
const auth1 =
    \\048ca79ad18e4b0659fab4853fe5bc58eb83992980f4c9cc147d2aa31532efd29a3d3dc6a3d89eaf
    \\913150cfc777ce0ce4af2758bf4810235f6e6ceccfee1acc6b22c005e9e3a49d6448610a58e98744
    \\ba3ac0399e82692d67c1f58849050b3024e21a52c9d3b01d871ff5f210817912773e610443a9ef14
    \\2e91cdba0bd77b5fdf0769b05671fc35f83d83e4d3b0b000c6b2a1b1bba89e0fc51bf4e460df3105
    \\c444f14be226458940d6061c296350937ffd5e3acaceeaaefd3c6f74be8e23e0f45163cc7ebd7622
    \\0f0128410fd05250273156d548a414444ae2f7dea4dfca2d43c057adb701a715bf59f6fb66b2d1d2
    \\0f2c703f851cbf5ac47396d9ca65b6260bd141ac4d53e2de585a73d1750780db4c9ee4cd4d225173
    \\a4592ee77e2bd94d0be3691f3b406f9bba9b591fc63facc016bfa8
;
const auth2 =
    \\01b304ab7578555167be8154d5cc456f567d5ba302662433674222360f08d5f1534499d3678b513b
    \\0fca474f3a514b18e75683032eb63fccb16c156dc6eb2c0b1593f0d84ac74f6e475f1b8d56116b84
    \\9634a8c458705bf83a626ea0384d4d7341aae591fae42ce6bd5c850bfe0b999a694a49bbbaf3ef6c
    \\da61110601d3b4c02ab6c30437257a6e0117792631a4b47c1d52fc0f8f89caadeb7d02770bf999cc
    \\147d2df3b62e1ffb2c9d8c125a3984865356266bca11ce7d3a688663a51d82defaa8aad69da39ab6
    \\d5470e81ec5f2a7a47fb865ff7cca21516f9299a07b1bc63ba56c7a1a892112841ca44b6e0034dee
    \\70c9adabc15d76a54f443593fafdc3b27af8059703f88928e199cb122362a4b35f62386da7caad09
    \\c001edaeb5f8a06d2b26fb6cb93c52a9fca51853b68193916982358fe1e5369e249875bb8d0d0ec3
    \\6f917bc5e1eafd5896d46bd61ff23f1a863a8a8dcd54c7b109b771c8e61ec9c8908c733c0263440e
    \\2aa067241aaa433f0bb053c7b31a838504b148f570c0ad62837129e547678c5190341e4f1693956c
    \\3bf7678318e2d5b5340c9e488eefea198576344afbdf66db5f51204a6961a63ce072c8926c
;
const auth3 =
    \\01b8044c6c312173685d1edd268aa95e1d495474c6959bcdd10067ba4c9013df9e40ff45f5bfd6f7
    \\2471f93a91b493f8e00abc4b80f682973de715d77ba3a005a242eb859f9a211d93a347fa64b597bf
    \\280a6b88e26299cf263b01b8dfdb712278464fd1c25840b995e84d367d743f66c0e54a586725b7bb
    \\f12acca27170ae3283c1073adda4b6d79f27656993aefccf16e0d0409fe07db2dc398a1b7e8ee93b
    \\cd181485fd332f381d6a050fba4c7641a5112ac1b0b61168d20f01b479e19adf7fdbfa0905f63352
    \\bfc7e23cf3357657455119d879c78d3cf8c8c06375f3f7d4861aa02a122467e069acaf513025ff19
    \\6641f6d2810ce493f51bee9c966b15c5043505350392b57645385a18c78f14669cc4d960446c1757
    \\1b7c5d725021babbcd786957f3d17089c084907bda22c2b2675b4378b114c601d858802a55345a15
    \\116bc61da4193996187ed70d16730e9ae6b3bb8787ebcaea1871d850997ddc08b4f4ea668fbf3740
    \\7ac044b55be0908ecb94d4ed172ece66fd31bfdadf2b97a8bc690163ee11f5b575a4b44e36e2bfb2
    \\f0fce91676fd64c7773bac6a003f481fddd0bae0a1f31aa27504e2a533af4cef3b623f4791b2cca6
    \\d490
;
const ack1 =
    \\049f8abcfa9c0dc65b982e98af921bc0ba6e4243169348a236abe9df5f93aa69d99cadddaa387662
    \\b0ff2c08e9006d5a11a278b1b3331e5aaabf0a32f01281b6f4ede0e09a2d5f585b26513cb794d963
    \\5a57563921c04a9090b4f14ee42be1a5461049af4ea7a7f49bf4c97a352d39c8d02ee4acc416388c
    \\1c66cec761d2bc1c72da6ba143477f049c9d2dde846c252c111b904f630ac98e51609b3b1f58168d
    \\dca6505b7196532e5f85b259a20c45e1979491683fee108e9660edbf38f3add489ae73e3dda2c71b
    \\d1497113d5c755e942d1
;
const ack2 =
    \\01ea0451958701280a56482929d3b0757da8f7fbe5286784beead59d95089c217c9b917788989470
    \\b0e330cc6e4fb383c0340ed85fab836ec9fb8a49672712aeabbdfd1e837c1ff4cace34311cd7f4de
    \\05d59279e3524ab26ef753a0095637ac88f2b499b9914b5f64e143eae548a1066e14cd2f4bd7f814
    \\c4652f11b254f8a2d0191e2f5546fae6055694aed14d906df79ad3b407d94692694e259191cde171
    \\ad542fc588fa2b7333313d82a9f887332f1dfc36cea03f831cb9a23fea05b33deb999e85489e645f
    \\6aab1872475d488d7bd6c7c120caf28dbfc5d6833888155ed69d34dbdc39c1f299be1057810f34fb
    \\e754d021bfca14dc989753d61c413d261934e1a9c67ee060a25eefb54e81a4d14baff922180c395d
    \\3f998d70f46f6b58306f969627ae364497e73fc27f6d17ae45a413d322cb8814276be6ddd13b885b
    \\201b943213656cde498fa0e9ddc8e0b8f8a53824fbd82254f3e2c17e8eaea009c38b4aa0a3f306e8
    \\797db43c25d68e86f262e564086f59a2fc60511c42abfb3057c247a8a8fe4fb3ccbadde17514b7ac
    \\8000cdb6a912778426260c47f38919a91f25f4b5ffb455d6aaaf150f7e5529c100ce62d6d92826a7
    \\1778d809bdf60232ae21ce8a437eca8223f45ac37f6487452ce626f549b3b5fdee26afd2072e4bc7
    \\5833c2464c805246155289f4
;
const ack3 =
    \\01f004076e58aae772bb101ab1a8e64e01ee96e64857ce82b1113817c6cdd52c09d26f7b90981cd7
    \\ae835aeac72e1573b8a0225dd56d157a010846d888dac7464baf53f2ad4e3d584531fa203658fab0
    \\3a06c9fd5e35737e417bc28c1cbf5e5dfc666de7090f69c3b29754725f84f75382891c561040ea1d
    \\dc0d8f381ed1b9d0d4ad2a0ec021421d847820d6fa0ba66eaf58175f1b235e851c7e2124069fbc20
    \\2888ddb3ac4d56bcbd1b9b7eab59e78f2e2d400905050f4a92dec1c4bdf797b3fc9b2f8e84a482f3
    \\d800386186712dae00d5c386ec9387a5e9c9a1aca5a573ca91082c7d68421f388e79127a5177d4f8
    \\590237364fd348c9611fa39f78dcdceee3f390f07991b7b47e1daa3ebcb6ccc9607811cb17ce51f1
    \\c8c2c5098dbdd28fca547b3f58c01a424ac05f869f49c6a34672ea2cbbc558428aa1fe48bbfd6115
    \\8b1b735a65d99f21e70dbc020bfdface9f724a0d1fb5895db971cc81aa7608baa0920abb0a565c9c
    \\436e2fd13323428296c86385f2384e408a31e104670df0791d93e743a3a5194ee6b076fb6323ca59
    \\3011b7348c16cf58f66b9633906ba54a2ee803187344b394f75dd2e663a57b956cb830dd7a908d4f
    \\39a2336a61ef9fda549180d4ccde21514d117b6c6fd07a9102b5efe710a32af4eeacae2cb3b1dec0
    \\35b9593b48b9d3ca4c13d245d5f04169b0b1
;

fn unhex(s: []const u8) ![]u8 {
    return hex.alloc(testing.allocator, s);
}

test "EIP-8 vectors: auth messages (legacy, EIP-8 v4, EIP-8 v56 with extra elements)" {
    const pub_a = try secp.publicKey(&key_a);
    var buf: [max_handshake_len]u8 = undefined;
    const cases = [_]struct { in: []const u8, version: u64, rest: []const u8 }{
        .{ .in = auth1, .version = 4, .rest = "" },
        .{ .in = auth2, .version = 4, .rest = "" },
        .{ .in = auth3, .version = 56, .rest = &.{ 0x01, 0x02, 0xc2, 0x04, 0x05 } },
    };
    for (cases, 0..) |c, i| {
        const pkt = try unhex(c.in);
        defer testing.allocator.free(pkt);
        try testing.expectEqual(i == 0, isLegacy(pkt[0]));
        try testing.expectEqual(pkt.len, try packetLen(pkt[0..2].*, legacy_auth_len));
        const m = try readAuth(&key_b, pkt, &buf);
        try testing.expectEqual(auth_signature, m.signature);
        try testing.expectEqual(pub_a, m.initiator_pub);
        try testing.expectEqual(nonce_a, m.nonce);
        try testing.expectEqual(c.version, m.version);
        try testing.expectEqualSlices(u8, c.rest, m.rest);
        // The wrong key cannot open it; a flipped ciphertext byte fails the ECIES MAC.
        try testing.expectError(error.BadHandshake, readAuth(&key_a, pkt, &buf));
        pkt[pkt.len / 2] ^= 0x01;
        try testing.expectError(error.BadHandshake, readAuth(&key_b, pkt, &buf));
    }
}

test "EIP-8 vectors: ack messages" {
    const eph_pub_b = try secp.publicKey(&eph_b);
    var buf: [max_handshake_len]u8 = undefined;
    const cases = [_]struct { in: []const u8, version: u64, rest: []const u8 }{
        .{ .in = ack1, .version = 4, .rest = "" },
        .{ .in = ack2, .version = 4, .rest = "" },
        .{ .in = ack3, .version = 57, .rest = &.{ 0x06, 0xc2, 0x07, 0x08, 0x81, 0xfa } },
    };
    for (cases) |c| {
        const pkt = try unhex(c.in);
        defer testing.allocator.free(pkt);
        try testing.expectEqual(pkt.len, try packetLen(pkt[0..2].*, legacy_ack_len));
        const m = try readAck(&key_a, pkt, &buf);
        try testing.expectEqual(eph_pub_b, m.ephemeral_pub);
        try testing.expectEqual(nonce_b, m.nonce);
        try testing.expectEqual(c.version, m.version);
        try testing.expectEqualSlices(u8, c.rest, m.rest);
    }
}

const want_aes = hex.bytes(32, "80e8632c05fed6fc2a13b0f8d31a3cf645366239170ea067065aba8e28bac487");
const want_mac = hex.bytes(32, "2ea74ec5dae199227dff1af715362700e989d889d7a493cb0639691efb8e5f98");
const want_foo_ingress = hex.bytes(32, "0c7ec6340062cc46f5e9f1e3cf86f8c8c403c5a0964f5df0ebd34a75ddc86db5");

test "EIP-8 vectors: secrets for (Auth2, Ack2) on both sides, signature reproduced" {
    const a2 = try unhex(auth2);
    defer testing.allocator.free(a2);
    const k2 = try unhex(ack2);
    defer testing.allocator.free(k2);

    // Recipient B: the auth's signature must recover A's ephemeral key.
    var b: Handshake = .{ .initiator = false, .static_sk = key_b, .eph_sk = eph_b, .nonce = nonce_b };
    try b.handleAuth(a2);
    try testing.expectEqual(try secp.publicKey(&eph_a), b.remote_eph_pub);
    try testing.expectEqual(try secp.publicKey(&key_a), b.remote_pub);
    @memcpy(b.ack[0..k2.len], k2);
    b.ack_len = k2.len;
    const sb = try b.secrets();
    try testing.expectEqual(want_aes, sb.aes);
    try testing.expectEqual(want_mac, sb.mac);
    var ing = sb.ingress;
    ing.update("foo");
    try testing.expectEqual(want_foo_ingress, ing.finalResult());

    // Initiator A from the same packets: same secrets, and A's egress is B's ingress.
    var a: Handshake = .{ .initiator = true, .static_sk = key_a, .eph_sk = eph_a, .nonce = nonce_a, .remote_pub = try secp.publicKey(&key_b) };
    @memcpy(a.auth[0..a2.len], a2);
    a.auth_len = a2.len;
    try a.handleAck(k2);
    const sa = try a.secrets();
    try testing.expectEqual(want_aes, sa.aes);
    try testing.expectEqual(want_mac, sa.mac);
    var eg = sa.egress;
    eg.update("foo");
    try testing.expectEqual(want_foo_ingress, eg.finalResult());

    // A's own auth body (zest signs with RFC 6979 nonces, the vectors' signer did not, so the
    // signatures differ) carries a signature B recovers to the same ephemeral key.
    const body = try a.authBody(testing.allocator);
    defer testing.allocator.free(body);
    const m = try parseAuthBody(body);
    try testing.expect(!std.mem.eql(u8, &auth_signature, &m.signature));
    try testing.expectEqual(nonce_a, m.nonce);
    try testing.expectEqual(@as(u64, 4), m.version);
    var b2: Handshake = .{ .initiator = false, .static_sk = key_b, .eph_sk = eph_b, .nonce = nonce_b };
    try b2.acceptAuth(&m);
    try testing.expectEqual(try secp.publicKey(&eph_a), b2.remote_eph_pub);
}

test "mutation: a changed nonce or auth byte changes the derived secrets" {
    const a2 = try unhex(auth2);
    defer testing.allocator.free(a2);
    const k2 = try unhex(ack2);
    defer testing.allocator.free(k2);
    var b: Handshake = .{ .initiator = false, .static_sk = key_b, .eph_sk = eph_b, .nonce = nonce_b };
    try b.handleAuth(a2);
    @memcpy(b.ack[0..k2.len], k2);
    b.ack_len = k2.len;
    var b2 = b;
    b2.nonce[0] ^= 1;
    try testing.expect(!std.mem.eql(u8, &want_aes, &(try b2.secrets()).aes));
    var b3 = b;
    b3.auth[5] ^= 1; // MAC init input
    var ing = (try b3.secrets()).ingress;
    ing.update("foo");
    try testing.expect(!std.mem.eql(u8, &want_foo_ingress, &ing.finalResult()));
}

/// go-ethereum's fake MAC for TestFrameReadWrite: Write ignores input, Sum returns a constant.
const FakeMac = struct {
    pub fn update(_: *FakeMac, _: []const u8) void {}
    pub fn digest(_: *const FakeMac) [32]u8 {
        return @splat(1);
    }
};

test "frame codec: go-ethereum TestFrameReadWrite golden frame" {
    const empty = keccak(&.{});
    var s = Session(FakeMac).init(empty, empty, .{}, .{});
    // msg code 8 (RLP 0x08) + RLP [1, 2, 3, 4]
    const data = [_]u8{ 0x08, 0xc4, 0x01, 0x02, 0x03, 0x04 };
    var out: [frameLen(data.len)]u8 = undefined;
    try s.seal(&data, &out);
    const golden = hex.bytes(64, "00828ddae471818bb0bfa6b551d1cb42" ++ "01010101010101010101010101010101" ++
        "ba628a4ba590cb43f7848f41c4382885" ++ "01010101010101010101010101010101");
    try testing.expectEqual(golden, out);
    var r = Session(FakeMac).init(empty, empty, .{}, .{});
    var frame = golden;
    const size = try r.openHeader(frame[0..32]);
    try testing.expectEqual(data.len, size);
    try testing.expectEqualSlices(u8, &data, try r.openBody(frame[32..], size));
}

test "frame codec: two frames with real keccak MACs (vector from tools/rlpx-testpeer.py)" {
    // aes = keccak(""), mac = keccak("mac"), egress state = keccak.init("egress"). Produced by the
    // independent Python implementation (rlpx-testpeer.py `Session`, `cryptography` AES); its first
    // header ciphertext equals go-ethereum's golden frame (same AES key and header). Pins the MAC
    // seed construction, which the fake-hash golden vector cannot see.
    const want = hex.bytes(160, "00828ddae471818bb0bfa6b551d1cb42ced4fc52420091dc362284d493a73f25ba628a4ba590cb43f7848f41c4382885" ++
        "653641827f043369a4d1fee81bafe304348acd09790d44bf3451aa1fa87ad6de7bfb9577651683faaffabf39795269b3" ++
        "c5a557085e0cb3d3269ef3b7defebf55b9dfd07b7349783b50dfe7f6dcb7854fc1427679f2575ddc6d8750c88a38cefe" ++
        "1ccabba9e5a7683f12d25f1b173456de");
    var eg = Keccak256.init(.{});
    eg.update("egress");
    var w = KeccakSession.init(keccak(&.{}), keccak(&.{"mac"}), .{ .h = eg }, .{ .h = Keccak256.init(.{}) });
    const d1 = [_]u8{ 0x08, 0xc4, 0x01, 0x02, 0x03, 0x04 };
    var d2: [40]u8 = undefined;
    for (&d2, 0..) |*x, i| x.* = @intCast(i);
    var out: [160]u8 = undefined;
    try w.seal(&d1, out[0..64]);
    try w.seal(&d2, out[64..160]);
    try testing.expectEqual(want, out);
    // The receiving side (ingress = the sender's egress init) opens both.
    var r = KeccakSession.init(keccak(&.{}), keccak(&.{"mac"}), .{ .h = Keccak256.init(.{}) }, .{ .h = eg });
    var buf = want;
    try testing.expectEqualSlices(u8, &d1, try r.openBody(buf[32..64], try r.openHeader(buf[0..32])));
    try testing.expectEqualSlices(u8, &d2, try r.openBody(buf[96..160], try r.openHeader(buf[64..96])));
}

test "handshake + frames: in-memory initiator/recipient, then MAC mutations fail" {
    const io = testing.io;
    var a = try Handshake.initRandom(io, true, key_a);
    a.remote_pub = try secp.publicKey(&key_b);
    var b = try Handshake.initRandom(io, false, key_b);
    const auth = try a.makeAuth(io, testing.allocator);
    try testing.expectEqual(auth.len, try packetLen(auth[0..2].*, legacy_auth_len));
    try b.handleAuth(auth);
    try testing.expectEqual(try secp.publicKey(&key_a), b.remote_pub);
    const ack = try b.makeAck(io, testing.allocator);
    try a.handleAck(ack);
    const sa = try a.secrets();
    const sb = try b.secrets();
    try testing.expectEqual(sa.aes, sb.aes);
    try testing.expectEqual(sa.mac, sb.mac);
    var ta = sessionFromSecrets(sa);
    var tb = sessionFromSecrets(sb);

    // Several frames each way (the CTR streams and MAC states carry over between frames).
    var prng = std.Random.DefaultPrng.init(42);
    const rnd = prng.random();
    var data: [3000]u8 = undefined;
    var wire: [frameLen(3000)]u8 = undefined;
    for ([_]usize{ 1, 15, 16, 17, 100, 3000, 0 }) |n| {
        rnd.bytes(data[0..n]);
        const w = wire[0..frameLen(n)];
        try ta.seal(data[0..n], w);
        const size = try tb.openHeader(w[0..32]);
        try testing.expectEqual(n, size);
        try testing.expectEqualSlices(u8, data[0..n], try tb.openBody(w[32..], size));
        try tb.seal(data[0..n], w);
        try testing.expectEqualSlices(u8, data[0..n], try ta.openBody(w[32..], try ta.openHeader(w[0..32])));
    }
    // Mutations: corrupt the header MAC, the header ciphertext, the body MAC, the body.
    for (0..4) |which| {
        var x = ta;
        var y = tb;
        const w = wire[0..frameLen(40)];
        try x.seal(data[0..40], w);
        const idx: usize = switch (which) {
            0 => 20, // header-mac
            1 => 2, // header-ciphertext
            2 => w.len - 1, // frame-mac
            else => 40, // frame-ciphertext
        };
        w[idx] ^= 0x80;
        const r = y.openHeader(w[0..32]);
        if (which < 2) {
            try testing.expectError(error.BadMac, r);
        } else {
            try testing.expectError(error.BadMac, y.openBody(w[32..], try r));
        }
    }
}
