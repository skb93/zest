//! Ethereum Node Records (EIP-778) with the "v4" identity scheme, and the "eth" entry
//! (devp2p enr-entries/eth.md: `[[fork-hash, fork-next], ...]`).
//!
//!   record  = [signature, seq, k₁, v₁, k₂, v₂, ...]     (≤ 300 bytes, keys sorted + unique)
//!   content = [seq, k₁, v₁, ...];  signature = r ‖ s of sign(keccak256(content))
//!
//! `decode` verifies the signature against the record's own "secp256k1" key and rejects
//! unsorted/duplicate keys, oversize records and malformed known entries. Unknown keys are kept
//! only as raw bytes (forward compatibility).

const std = @import("std");
const rlp = @import("../rlp.zig");
const keccak = @import("../keccak.zig").hash;
const secp = @import("secp.zig");
const forkid = @import("forkid.zig");
const Allocator = std.mem.Allocator;

pub const max_size = 300;

pub const Error = error{ BadRecord, BadSignature, TooLarge, UnknownScheme } || Allocator.Error;

pub const Record = struct {
    seq: u64,
    pubkey: secp.PublicKey,
    ip4: ?[4]u8 = null,
    tcp: ?u16 = null,
    udp: ?u16 = null,
    ip6: ?[16]u8 = null,
    tcp6: ?u16 = null,
    udp6: ?u16 = null,
    /// The "eth" entry's fork id, when present.
    eth: ?forkid.ForkId = null,
    /// A "snap" key is present (value not interpreted).
    snap: bool = false,

    /// Kademlia node id: keccak256 of the uncompressed public key.
    pub fn nodeId(self: *const Record) [32]u8 {
        return keccak(&self.pubkey);
    }
};

fn bad(_: anyerror) Error {
    return error.BadRecord;
}

fn port(v: rlp.Item) Error!u16 {
    return v.uint(u16) catch |e| bad(e);
}

fn fixedBytes(comptime n: usize, v: rlp.Item) Error![n]u8 {
    const b = v.bytes() catch |e| return bad(e);
    if (b.len != n) return error.BadRecord;
    return b[0..n].*;
}

/// Decode the value of an "eth" entry: a list whose first element is `[hash, next]`.
pub fn decodeEthEntry(v: rlp.Item) Error!forkid.ForkId {
    var outer = v.list() catch |e| return bad(e);
    const first = (outer.next() catch |e| return bad(e)) orelse return error.BadRecord;
    var it = first.list() catch |e| return bad(e);
    const h = (it.next() catch |e| return bad(e)) orelse return error.BadRecord;
    const n = (it.next() catch |e| return bad(e)) orelse return error.BadRecord;
    return .{ .hash = try fixedBytes(4, h), .next = n.uint(u64) catch |e| return bad(e) };
}

/// The keccak256 of `content` = `[seq, k, v, ...]`, given the record's list payload after the
/// signature item.
fn contentHash(after_sig: []const u8) [32]u8 {
    var hdr: [9]u8 = undefined;
    const hl = rlp.writeHeader(&hdr, 0xc0, after_sig.len);
    var h = std.crypto.hash.sha3.Keccak256.init(.{});
    h.update(hdr[0..hl]);
    h.update(after_sig);
    return h.finalResult();
}

/// Decode and verify a record (binary RLP form).
pub fn decode(raw: []const u8) Error!Record {
    if (raw.len > max_size) return error.TooLarge;
    const top = rlp.decode(raw) catch |e| return bad(e);
    var it = top.list() catch |e| return bad(e);
    const sig_item = (it.next() catch |e| return bad(e)) orelse return error.BadRecord;
    const sig = sig_item.bytes() catch |e| return bad(e);
    const after_sig = it.rest;
    const seq_item = (it.next() catch |e| return bad(e)) orelse return error.BadRecord;
    var r: Record = .{ .seq = seq_item.uint(u64) catch |e| return bad(e), .pubkey = undefined };

    var prev_key: ?[]const u8 = null;
    var scheme_v4 = false;
    var have_key = false;
    while (it.next() catch |e| return bad(e)) |k_item| {
        const k = k_item.bytes() catch |e| return bad(e);
        const v = (it.next() catch |e| return bad(e)) orelse return error.BadRecord;
        if (prev_key) |p| if (std.mem.order(u8, p, k) != .lt) return error.BadRecord; // sorted, unique
        prev_key = k;
        if (std.mem.eql(u8, k, "id")) {
            const id = v.bytes() catch |e| return bad(e);
            if (!std.mem.eql(u8, id, "v4")) return error.UnknownScheme;
            scheme_v4 = true;
        } else if (std.mem.eql(u8, k, "secp256k1")) {
            r.pubkey = secp.decompress(&try fixedBytes(33, v)) catch return error.BadRecord;
            have_key = true;
        } else if (std.mem.eql(u8, k, "ip")) {
            r.ip4 = try fixedBytes(4, v);
        } else if (std.mem.eql(u8, k, "ip6")) {
            r.ip6 = try fixedBytes(16, v);
        } else if (std.mem.eql(u8, k, "tcp")) {
            r.tcp = try port(v);
        } else if (std.mem.eql(u8, k, "udp")) {
            r.udp = try port(v);
        } else if (std.mem.eql(u8, k, "tcp6")) {
            r.tcp6 = try port(v);
        } else if (std.mem.eql(u8, k, "udp6")) {
            r.udp6 = try port(v);
        } else if (std.mem.eql(u8, k, "eth")) {
            r.eth = try decodeEthEntry(v);
        } else if (std.mem.eql(u8, k, "snap")) {
            r.snap = true;
        }
    }
    if (!scheme_v4) return error.UnknownScheme;
    if (!have_key or sig.len != 64) return error.BadRecord;
    if (!secp.verify(sig[0..64], &contentHash(after_sig), &r.pubkey)) return error.BadSignature;
    return r;
}

/// Decode the text form `enr:<base64url, no padding>`.
pub fn decodeText(buf: *[max_size]u8, text: []const u8) Error!struct { raw: []const u8, record: Record } {
    const prefix = "enr:";
    if (!std.mem.startsWith(u8, text, prefix)) return error.BadRecord;
    const b64 = text[prefix.len..];
    const dec = std.base64.url_safe_no_pad.Decoder;
    const n = dec.calcSizeForSlice(b64) catch return error.BadRecord;
    if (n > max_size) return error.TooLarge;
    dec.decode(buf[0..n], b64) catch return error.BadRecord;
    return .{ .raw = buf[0..n], .record = try decode(buf[0..n]) };
}

/// One key/value pair to encode; `value` is already RLP-encoded.
pub const Pair = struct { key: []const u8, value: []const u8 };

/// Build and sign a record. `pairs` must not contain "id" or "secp256k1" (added here) and are
/// sorted together with them.
pub fn encode(gpa: Allocator, sk: *const secp.SecretKey, seq: u64, extra: []const Pair) Error![]u8 {
    var pairs: std.ArrayList(Pair) = .empty;
    defer pairs.deinit(gpa);
    const pub64 = secp.publicKey(sk) catch return error.BadRecord;
    const ck = secp.compress(&pub64) catch return error.BadRecord;
    var ck_rlp: [34]u8 = undefined;
    ck_rlp[0] = 0x80 + 33;
    @memcpy(ck_rlp[1..], &ck);
    try pairs.append(gpa, .{ .key = "id", .value = &[_]u8{ 0x82, 'v', '4' } });
    try pairs.append(gpa, .{ .key = "secp256k1", .value = &ck_rlp });
    try pairs.appendSlice(gpa, extra);
    std.mem.sort(Pair, pairs.items, {}, struct {
        fn lt(_: void, a: Pair, b: Pair) bool {
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.lt);

    var body: std.ArrayList(u8) = .empty; // seq, k, v, ... (list payload of `content`)
    defer body.deinit(gpa);
    try rlp.appendUint(&body, gpa, seq);
    for (pairs.items, 0..) |p, i| {
        if (i > 0 and std.mem.eql(u8, pairs.items[i - 1].key, p.key)) return error.BadRecord;
        try rlp.appendBytes(&body, gpa, p.key);
        try body.appendSlice(gpa, p.value);
    }
    const s = secp.sign(sk, &contentHash(body.items)) catch return error.BadRecord;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try rlp.appendListHeader(&out, gpa, 66 + body.items.len);
    try rlp.appendBytes(&out, gpa, s[0..64]);
    try out.appendSlice(gpa, body.items);
    if (out.items.len > max_size) return error.TooLarge;
    return out.toOwnedSlice(gpa);
}

/// RLP of an "eth" entry value: `[[hash, next]]`.
pub fn ethEntry(buf: *[16]u8, id: forkid.ForkId) []const u8 {
    var tmp: [16]u8 = undefined;
    var n: usize = 0;
    tmp[0] = 0x84;
    @memcpy(tmp[1..5], &id.hash);
    n = 5;
    if (id.next == 0) {
        tmp[n] = 0x80;
        n += 1;
    } else if (id.next < 0x80) {
        tmp[n] = @intCast(id.next);
        n += 1;
    } else {
        const lz = @clz(id.next) / 8;
        const len: usize = 8 - lz;
        tmp[n] = @intCast(0x80 + len);
        var be: [8]u8 = undefined;
        std.mem.writeInt(u64, &be, id.next, .big);
        @memcpy(tmp[n + 1 ..][0..len], be[lz..]);
        n += 1 + len;
    }
    // inner list [hash, next] wrapped in the outer list.
    buf[0] = @intCast(0xc0 + n + 1);
    buf[1] = @intCast(0xc0 + n);
    @memcpy(buf[2..][0..n], tmp[0..n]);
    return buf[0 .. n + 2];
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig");

const vector_text = "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8";
const vector_key = hex.bytes(32, "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");

test "EIP-778 vector decodes and verifies" {
    var buf: [max_size]u8 = undefined;
    const d = try decodeText(&buf, vector_text);
    const r = d.record;
    try testing.expectEqual(@as(u64, 1), r.seq);
    try testing.expectEqual([4]u8{ 127, 0, 0, 1 }, r.ip4.?);
    try testing.expectEqual(@as(?u16, 30303), r.udp);
    try testing.expectEqual(@as(?u16, null), r.tcp);
    try testing.expectEqual(try secp.publicKey(&vector_key), r.pubkey);
    try testing.expectEqualSlices(u8, &hex.bytes(32, "a448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7"), &r.nodeId());
    // The signature in the vector is r ‖ s of the RFC 6979 signature.
    try testing.expectEqualSlices(u8, &hex.bytes(64, "7098ad865b00a582051940cb9cf36836572411a47278783077011599ed5cd16b76f2635f4e234738f30813a89eb9137e3e3df5266e3a1f11df72ecf1145ccb9c"), d.raw[4..68]);
}

test "EIP-778 vector re-encodes byte for byte" {
    var buf: [max_size]u8 = undefined;
    const d = try decodeText(&buf, vector_text);
    const pairs = [_]Pair{
        .{ .key = "ip", .value = &[_]u8{ 0x84, 127, 0, 0, 1 } },
        .{ .key = "udp", .value = &[_]u8{ 0x82, 0x76, 0x5f } },
    };
    const enc = try encode(testing.allocator, &vector_key, 1, &pairs);
    defer testing.allocator.free(enc);
    try testing.expectEqualSlices(u8, d.raw, enc);
}

test "ENR mutations are rejected" {
    var buf: [max_size]u8 = undefined;
    const d = try decodeText(&buf, vector_text);
    var m: [max_size]u8 = undefined;
    // Any flipped byte in the signature or content → BadSignature or BadRecord, never accepted.
    for (3..d.raw.len) |i| {
        @memcpy(m[0..d.raw.len], d.raw);
        m[i] ^= 0x01;
        if (decode(m[0..d.raw.len])) |_| {
            return error.TestUnexpectedResult;
        } else |_| {}
    }
    // Unsorted keys (swap "ip" and "id" positions is not possible without re-signing; build one).
    const pairs = [_]Pair{.{ .key = "udp", .value = &[_]u8{ 0x82, 0x76, 0x5f } }};
    const enc = try encode(testing.allocator, &vector_key, 7, &pairs);
    defer testing.allocator.free(enc);
    const r = try decode(enc);
    try testing.expectEqual(@as(u64, 7), r.seq);
    try testing.expectError(error.BadRecord, encode(testing.allocator, &vector_key, 1, &.{ pairs[0], pairs[0] }));
    // Oversize.
    var big: [max_size + 1]u8 = @splat(0);
    try testing.expectError(error.TooLarge, decode(&big));
}

test "eth entry round trip, extra elements ignored" {
    var b: [16]u8 = undefined;
    const ids = [_]forkid.ForkId{ .{ .hash = .{ 1, 2, 3, 4 }, .next = 0 }, .{ .hash = .{ 0xff, 0, 0, 1 }, .next = 5 }, .{ .hash = .{ 9, 9, 9, 9 }, .next = 1_762_955_544 } };
    for (ids) |id| {
        const e = ethEntry(&b, id);
        try testing.expectEqualDeep(id, try decodeEthEntry(try rlp.decode(e)));
    }
    // [[hash, next, extra], extra]
    const fwd = [_]u8{ 0xcb, 0xc8, 0x84, 1, 2, 3, 4, 0x05, 0x82, 0xab, 0xcd, 0x07 };
    try testing.expectEqualDeep(forkid.ForkId{ .hash = .{ 1, 2, 3, 4 }, .next = 5 }, try decodeEthEntry(try rlp.decode(&fwd)));
    // A record carrying an eth entry.
    const pairs = [_]Pair{.{ .key = "eth", .value = ethEntry(&b, ids[2]) }};
    const enc = try encode(testing.allocator, &vector_key, 2, &pairs);
    defer testing.allocator.free(enc);
    try testing.expectEqualDeep(ids[2], (try decode(enc)).eth.?);
}
