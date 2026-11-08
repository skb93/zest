//! Node Discovery Protocol v4 (devp2p discv4.md, EIP-8 forward compatibility, EIP-868 ENR
//! extension): the packet codec and a Kademlia table. The UDP driver (bonding, lookups,
//! ENR requests) is `disc.zig`.
//!
//!   packet = hash ‖ signature ‖ packet-type ‖ packet-data
//!   hash = keccak256(signature ‖ packet-type ‖ packet-data)
//!   signature = sign(keccak256(packet-type ‖ packet-data))      (65 bytes r ‖ s ‖ v)
//!
//! Decoding checks the hash, recovers the sender from the signature, ignores extra list
//! elements and trailing data after the list (EIP-8), and rejects expired packets.

const std = @import("std");
const rlp = @import("../rlp.zig");
const keccak = @import("../keccak.zig").hash;
const secp = @import("secp.zig");
const Allocator = std.mem.Allocator;

pub const max_packet = 1280;
pub const head_len = 32 + 65 + 1;
/// Expiration we put on our packets (seconds from now).
pub const expiration_s = 20;
/// Most nodes a Neighbors packet may carry here (geth sends ≤ 12, the size limit allows ~16).
pub const max_neighbors = 32;

pub const Error = error{ TooShort, TooLarge, BadHash, BadSignature, BadPacket, UnknownType, Expired };

pub const Type = enum(u8) {
    ping = 1,
    pong = 2,
    find_node = 3,
    neighbors = 4,
    enr_request = 5,
    enr_response = 6,
};

/// An IPv4 (len 4) or IPv6 (len 16) address; len 0 = unspecified/absent.
pub const Ip = struct {
    len: u8 = 0,
    b: [16]u8 = @splat(0),

    pub fn v4(a: [4]u8) Ip {
        var ip: Ip = .{ .len = 4 };
        @memcpy(ip.b[0..4], &a);
        return ip;
    }

    pub fn slice(self: *const Ip) []const u8 {
        return self.b[0..self.len];
    }

    pub fn eql(a: Ip, b: Ip) bool {
        return a.len == b.len and std.mem.eql(u8, a.slice(), b.slice());
    }

    pub fn fromAddress(a: std.Io.net.IpAddress) Ip {
        return switch (a) {
            .ip4 => |x| v4(x.bytes),
            .ip6 => |x| blk: {
                // IPv4-mapped (::ffff:a.b.c.d) → IPv4.
                if (std.mem.allEqual(u8, x.bytes[0..10], 0) and x.bytes[10] == 0xff and x.bytes[11] == 0xff)
                    break :blk v4(x.bytes[12..16].*);
                break :blk .{ .len = 16, .b = x.bytes };
            },
        };
    }

    pub fn toAddress(self: Ip, port: u16) ?std.Io.net.IpAddress {
        return switch (self.len) {
            4 => .{ .ip4 = .{ .bytes = self.b[0..4].*, .port = port } },
            16 => .{ .ip6 = .{ .bytes = self.b, .port = port } },
            else => null,
        };
    }

    /// A public unicast IPv4 address: not unspecified, loopback, private (RFC 1918), CGNAT,
    /// link-local, multicast, reserved or documentation. Discovery only contacts these.
    pub fn isPublicV4(self: Ip) bool {
        if (self.len != 4) return false;
        const a = self.b[0];
        const b = self.b[1];
        if (a == 0 or a == 10 or a == 127 or a >= 224) return false;
        if (a == 100 and b >= 64 and b < 128) return false;
        if (a == 169 and b == 254) return false;
        if (a == 172 and b >= 16 and b < 32) return false;
        if (a == 192 and b == 168) return false;
        if (a == 192 and b == 0 and (self.b[2] == 0 or self.b[2] == 2)) return false;
        if (a == 198 and (b == 18 or b == 19)) return false;
        if (a == 198 and b == 51 and self.b[2] == 100) return false;
        if (a == 203 and b == 0 and self.b[2] == 113) return false;
        return true;
    }

    pub fn format(self: Ip, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.len) {
            4 => try w.print("{d}.{d}.{d}.{d}", .{ self.b[0], self.b[1], self.b[2], self.b[3] }),
            16 => {
                var i: usize = 0;
                while (i < 16) : (i += 2) try w.print("{s}{x}", .{ if (i == 0) "" else ":", std.mem.readInt(u16, self.b[i..][0..2], .big) });
            },
            else => try w.writeAll("-"),
        }
    }
};

pub const Endpoint = struct { ip: Ip = .{}, udp: u16 = 0, tcp: u16 = 0 };

pub const Node = struct {
    ip: Ip,
    udp: u16,
    tcp: u16,
    id: secp.PublicKey,

    pub fn endpoint(self: *const Node) Endpoint {
        return .{ .ip = self.ip, .udp = self.udp, .tcp = self.tcp };
    }
};

pub const Ping = struct { version: u64 = 4, from: Endpoint, to: Endpoint, expiration: u64, enr_seq: ?u64 = null };
pub const Pong = struct { to: Endpoint, ping_hash: [32]u8, expiration: u64, enr_seq: ?u64 = null };
pub const FindNode = struct { target: secp.PublicKey, expiration: u64 };
pub const Neighbors = struct { nodes: []const Node, expiration: u64 };
pub const EnrRequest = struct { expiration: u64 };
pub const EnrResponse = struct { request_hash: [32]u8, record: []const u8 };

pub const Packet = union(Type) {
    ping: Ping,
    pong: Pong,
    find_node: FindNode,
    neighbors: Neighbors,
    enr_request: EnrRequest,
    enr_response: EnrResponse,

    pub fn expiration(self: Packet) ?u64 {
        return switch (self) {
            .enr_response => null,
            inline else => |p| p.expiration,
        };
    }
};

pub const Decoded = struct {
    hash: [32]u8,
    /// Recovered from the signature: the sender's node key.
    sender: secp.PublicKey,
    packet: Packet,
};

// --- decoding ----------------------------------------------------------------------------

fn next(it: *rlp.Iterator) Error!rlp.Item {
    return (it.next() catch return error.BadPacket) orelse error.BadPacket;
}

fn optNext(it: *rlp.Iterator) Error!?rlp.Item {
    return it.next() catch error.BadPacket;
}

fn uintOf(comptime T: type, item: rlp.Item) Error!T {
    return item.uint(T) catch error.BadPacket;
}

fn bytesOf(item: rlp.Item) Error![]const u8 {
    return item.bytes() catch error.BadPacket;
}

fn fixedOf(comptime n: usize, item: rlp.Item) Error![n]u8 {
    const b = try bytesOf(item);
    if (b.len != n) return error.BadPacket;
    return b[0..n].*;
}

fn ipOf(item: rlp.Item) Error!Ip {
    const b = try bytesOf(item);
    var ip: Ip = .{};
    switch (b.len) {
        0, 4, 16 => {
            ip.len = @intCast(b.len);
            @memcpy(ip.b[0..b.len], b);
        },
        else => return error.BadPacket,
    }
    return ip;
}

/// An expiration may be any non-negative integer (geth reads it as u64); oversize → BadPacket.
fn expOf(item: rlp.Item) Error!u64 {
    return uintOf(u64, item);
}

fn endpointOf(item: rlp.Item) Error!Endpoint {
    var it = item.list() catch return error.BadPacket;
    return .{ .ip = try ipOf(try next(&it)), .udp = try uintOf(u16, try next(&it)), .tcp = try uintOf(u16, try next(&it)) };
}

/// Decode and authenticate a datagram. `now` (UNIX seconds) rejects expired packets; null skips
/// the check (test vectors carry 2006 expirations). Neighbors' nodes are written to `nodes`.
pub fn decode(buf: []const u8, now: ?u64, nodes: []Node) Error!Decoded {
    if (buf.len > max_packet) return error.TooLarge;
    if (buf.len < head_len + 1) return error.TooShort;
    const want = keccak(buf[32..]);
    if (!std.mem.eql(u8, &want, buf[0..32])) return error.BadHash;
    const sig: *const secp.Signature = buf[32..97];
    const sender = secp.recover(sig, &keccak(buf[97..])) catch return error.BadSignature;
    const data = buf[98..];
    // Extra data after the list is ignored (EIP-8).
    const top = (rlp.decodePrefix(data) catch return error.BadPacket).item;
    var it = top.list() catch return error.BadPacket;
    const packet: Packet = switch (buf[97]) {
        1 => blk: {
            const version = try uintOf(u64, try next(&it));
            const from = try endpointOf(try next(&it));
            const to = try endpointOf(try next(&it));
            const exp = try expOf(try next(&it));
            // enr-seq is optional; a non-integer 5th element is an EIP-8 extra and ignored.
            const seq: ?u64 = if (try optNext(&it)) |s| (s.uint(u64) catch null) else null;
            break :blk .{ .ping = .{ .version = version, .from = from, .to = to, .expiration = exp, .enr_seq = seq } };
        },
        2 => blk: {
            const to = try endpointOf(try next(&it));
            const h = try fixedOf(32, try next(&it));
            const exp = try expOf(try next(&it));
            const seq: ?u64 = if (try optNext(&it)) |s| (s.uint(u64) catch null) else null;
            break :blk .{ .pong = .{ .to = to, .ping_hash = h, .expiration = exp, .enr_seq = seq } };
        },
        3 => .{ .find_node = .{ .target = try fixedOf(64, try next(&it)), .expiration = try expOf(try next(&it)) } },
        4 => blk: {
            var nit = (try next(&it)).list() catch return error.BadPacket;
            var n: usize = 0;
            while (nit.next() catch return error.BadPacket) |ni| {
                if (n == nodes.len) return error.BadPacket;
                var f = ni.list() catch return error.BadPacket;
                nodes[n] = .{ .ip = try ipOf(try next(&f)), .udp = try uintOf(u16, try next(&f)), .tcp = try uintOf(u16, try next(&f)), .id = try fixedOf(64, try next(&f)) };
                n += 1;
            }
            break :blk .{ .neighbors = .{ .nodes = nodes[0..n], .expiration = try expOf(try next(&it)) } };
        },
        5 => .{ .enr_request = .{ .expiration = try expOf(try next(&it)) } },
        6 => blk: {
            const h = try fixedOf(32, try next(&it));
            const rec = try next(&it);
            if (rec.kind != .list) return error.BadPacket;
            break :blk .{ .enr_response = .{ .request_hash = h, .record = rec.raw } };
        },
        else => return error.UnknownType,
    };
    if (now) |t| if (packet.expiration()) |e| if (e < t) return error.Expired;
    return .{ .hash = buf[0..32].*, .sender = sender, .packet = packet };
}

// --- encoding ----------------------------------------------------------------------------

fn appendEndpoint(out: *std.ArrayList(u8), gpa: Allocator, e: Endpoint) Allocator.Error!void {
    const m = try rlp.beginList(out, gpa);
    try rlp.appendBytes(out, gpa, e.ip.slice());
    try rlp.appendUint(out, gpa, e.udp);
    try rlp.appendUint(out, gpa, e.tcp);
    rlp.endList(out, m);
}

pub const Encoded = struct { bytes: []const u8, hash: [32]u8 };

/// Sign and frame `p` into `out`.
pub fn encode(out: *[max_packet]u8, sk: *const secp.SecretKey, p: Packet) (Error || secp.Error)!Encoded {
    var mem: [4 * max_packet]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&mem);
    const gpa = fba.allocator();
    var d: std.ArrayList(u8) = .empty;
    encodeData(&d, gpa, p) catch return error.TooLarge;
    if (head_len + d.items.len > max_packet) return error.TooLarge;
    out[97] = @intFromEnum(p);
    @memcpy(out[98..][0..d.items.len], d.items);
    const end = 98 + d.items.len;
    const sig = try secp.sign(sk, &keccak(out[97..end]));
    @memcpy(out[32..97], &sig);
    const h = keccak(out[32..end]);
    @memcpy(out[0..32], &h);
    return .{ .bytes = out[0..end], .hash = h };
}

fn encodeData(d: *std.ArrayList(u8), gpa: Allocator, p: Packet) Allocator.Error!void {
    const m = try rlp.beginList(d, gpa);
    switch (p) {
        .ping => |x| {
            try rlp.appendUint(d, gpa, x.version);
            try appendEndpoint(d, gpa, x.from);
            try appendEndpoint(d, gpa, x.to);
            try rlp.appendUint(d, gpa, x.expiration);
            if (x.enr_seq) |s| try rlp.appendUint(d, gpa, s);
        },
        .pong => |x| {
            try appendEndpoint(d, gpa, x.to);
            try rlp.appendBytes(d, gpa, &x.ping_hash);
            try rlp.appendUint(d, gpa, x.expiration);
            if (x.enr_seq) |s| try rlp.appendUint(d, gpa, s);
        },
        .find_node => |x| {
            try rlp.appendBytes(d, gpa, &x.target);
            try rlp.appendUint(d, gpa, x.expiration);
        },
        .neighbors => |x| {
            const nm = try rlp.beginList(d, gpa);
            for (x.nodes) |n| {
                const one = try rlp.beginList(d, gpa);
                try rlp.appendBytes(d, gpa, n.ip.slice());
                try rlp.appendUint(d, gpa, n.udp);
                try rlp.appendUint(d, gpa, n.tcp);
                try rlp.appendBytes(d, gpa, &n.id);
                rlp.endList(d, one);
            }
            rlp.endList(d, nm);
            try rlp.appendUint(d, gpa, x.expiration);
        },
        .enr_request => |x| try rlp.appendUint(d, gpa, x.expiration),
        .enr_response => |x| {
            try rlp.appendBytes(d, gpa, &x.request_hash);
            try d.appendSlice(gpa, x.record);
        },
    }
    rlp.endList(d, m);
}

// --- Kademlia table ----------------------------------------------------------------------

pub const bucket_size = 16;
pub const n_buckets = 256;

/// log₂ of the XOR distance between two node ids (keccak256 of the keys), 0 if equal.
pub fn logDistance(a: *const [32]u8, b: *const [32]u8) u16 {
    for (a, b, 0..) |x, y, i| {
        const z = x ^ y;
        if (z != 0) return @intCast((32 - i) * 8 - @clz(z));
    }
    return 0;
}

/// a is closer to target than b.
pub fn closer(target: *const [32]u8, a: *const [32]u8, b: *const [32]u8) bool {
    for (target, a, b) |t, x, y| {
        const dx = t ^ x;
        const dy = t ^ y;
        if (dx != dy) return dx < dy;
    }
    return false;
}

pub const Table = struct {
    self_id: [32]u8,
    buckets: [n_buckets]Bucket = @splat(.{}),

    pub const Entry = struct { node: Node, id: [32]u8 };
    const Bucket = struct { entries: [bucket_size]Entry = undefined, len: u8 = 0 };

    pub const AddResult = union(enum) {
        added,
        /// Already present: moved to the tail (most recently seen), endpoint updated.
        updated,
        /// Bucket full: the least recently seen entry (to revalidate with a Ping).
        full: Entry,
        self,
    };

    pub fn init(self_pub: *const secp.PublicKey) Table {
        return .{ .self_id = keccak(self_pub) };
    }

    fn bucketOf(self: *Table, id: *const [32]u8) ?*Bucket {
        const d = logDistance(&self.self_id, id);
        if (d == 0) return null;
        return &self.buckets[d - 1];
    }

    pub fn add(self: *Table, node: Node) AddResult {
        const id = keccak(&node.id);
        const b = self.bucketOf(&id) orelse return .self;
        const live = b.entries[0..b.len];
        for (live, 0..) |e, i| {
            if (!std.mem.eql(u8, &e.id, &id)) continue;
            std.mem.copyForwards(Entry, b.entries[i .. b.len - 1], b.entries[i + 1 .. b.len]);
            b.entries[b.len - 1] = .{ .node = node, .id = id };
            return .updated;
        }
        if (b.len == bucket_size) return .{ .full = b.entries[0] };
        b.entries[b.len] = .{ .node = node, .id = id };
        b.len += 1;
        return .added;
    }

    pub fn remove(self: *Table, id: *const [32]u8) bool {
        const b = self.bucketOf(id) orelse return false;
        for (b.entries[0..b.len], 0..) |e, i| {
            if (!std.mem.eql(u8, &e.id, id)) continue;
            std.mem.copyForwards(Entry, b.entries[i .. b.len - 1], b.entries[i + 1 .. b.len]);
            b.len -= 1;
            return true;
        }
        return false;
    }

    pub fn contains(self: *Table, id: *const [32]u8) bool {
        const b = self.bucketOf(id) orelse return false;
        for (b.entries[0..b.len]) |e| if (std.mem.eql(u8, &e.id, id)) return true;
        return false;
    }

    pub fn len(self: *const Table) usize {
        var n: usize = 0;
        for (self.buckets) |b| n += b.len;
        return n;
    }

    /// Up to `out.len` entries closest to `target` (a node id hash), nearest first.
    pub fn closest(self: *const Table, target: *const [32]u8, out: []Entry) []Entry {
        var n: usize = 0;
        for (self.buckets) |b| for (b.entries[0..b.len]) |e| {
            // insertion into the sorted prefix
            var i = n;
            if (n < out.len) {
                n += 1;
            } else if (!closer(target, &e.id, &out[n - 1].id)) continue else i = n - 1;
            while (i > 0 and closer(target, &e.id, &out[i - 1].id)) : (i -= 1) out[i] = out[i - 1];
            out[i] = e;
        };
        return out[0..n];
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig");

const vec_key = hex.bytes(32, "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");

fn vec(comptime s: []const u8) ![]u8 {
    return hex.alloc(testing.allocator, s);
}

const ping_v4 =
    \\e9614ccfd9fc3e74360018522d30e1419a143407ffcce748de3e22116b7e8dc92ff74788c0b6663a
    \\aa3d67d641936511c8f8d6ad8698b820a7cf9e1be7155e9a241f556658c55428ec0563514365799a
    \\4be2be5a685a80971ddcfa80cb422cdd0101ec04cb847f000001820cfa8215a8d790000000000000
    \\000000000000000000018208ae820d058443b9a3550102
;
const ping_v555 =
    \\577be4349c4dd26768081f58de4c6f375a7a22f3f7adda654d1428637412c3d7fe917cadc56d4e5e
    \\7ffae1dbe3efffb9849feb71b262de37977e7c7a44e677295680e9e38ab26bee2fcbae207fba3ff3
    \\d74069a50b902a82c9903ed37cc993c50001f83e82022bd79020010db83c4d001500000000abcdef
    \\12820cfa8215a8d79020010db885a308d313198a2e037073488208ae82823a8443b9a355c5010203
    \\040531b9019afde696e582a78fa8d95ea13ce3297d4afb8ba6433e4154caa5ac6431af1b80ba7602
    \\3fa4090c408f6b4bc3701562c031041d4702971d102c9ab7fa5eed4cd6bab8f7af956f7d565ee191
    \\7084a95398b6a21eac920fe3dd1345ec0a7ef39367ee69ddf092cbfe5b93e5e568ebc491983c09c7
    \\6d922dc3
;
const pong_vec =
    \\09b2428d83348d27cdf7064ad9024f526cebc19e4958f0fdad87c15eb598dd61d08423e0bf66b206
    \\9869e1724125f820d851c136684082774f870e614d95a2855d000f05d1648b2d5945470bc187c2d2
    \\216fbe870f43ed0909009882e176a46b0102f846d79020010db885a308d313198a2e037073488208
    \\ae82823aa0fbc914b16819237dcd8801d7e53f69e9719adecb3cc0e790c57e91ca4461c9548443b9
    \\a355c6010203c2040506a0c969a58f6f9095004c0177a6b47f451530cab38966a25cca5cb58f0555
    \\42124e
;
const findnode_vec =
    \\c7c44041b9f7c7e41934417ebac9a8e1a4c6298f74553f2fcfdcae6ed6fe53163eb3d2b52e39fe91
    \\831b8a927bf4fc222c3902202027e5e9eb812195f95d20061ef5cd31d502e47ecb61183f74a504fe
    \\04c51e73df81f25c4d506b26db4517490103f84eb840ca634cae0d49acb401d8a4c6b6fe8c55b70d
    \\115bf400769cc1400f3258cd31387574077f301b421bc84df7266c44e9e6d569fc56be0081290476
    \\7bf5ccd1fc7f8443b9a35582999983999999280dc62cc8255c73471e0a61da0c89acdc0e035e260a
    \\dd7fc0c04ad9ebf3919644c91cb247affc82b69bd2ca235c71eab8e49737c937a2c396
;
const neighbors_vec =
    \\c679fc8fe0b8b12f06577f2e802d34f6fa257e6137a995f6f4cbfc9ee50ed3710faf6e66f932c4c8
    \\d81d64343f429651328758b47d3dbc02c4042f0fff6946a50f4a49037a72bb550f3a7872363a83e1
    \\b9ee6469856c24eb4ef80b7535bcf99c0004f9015bf90150f84d846321163782115c82115db84031
    \\55e1427f85f10a5c9a7755877748041af1bcd8d474ec065eb33df57a97babf54bfd2103575fa8291
    \\15d224c523596b401065a97f74010610fce76382c0bf32f84984010203040101b840312c55512422
    \\cf9b8a4097e9a6ad79402e87a15ae909a4bfefa22398f03d20951933beea1e4dfa6f968212385e82
    \\9f04c2d314fc2d4e255e0d3bc08792b069dbf8599020010db83c4d001500000000abcdef12820d05
    \\820d05b84038643200b172dcfef857492156971f0e6aa2c538d8b74010f8e140811d53b98c765dd2
    \\d96126051913f44582e8c199ad7c6d6819e9a56483f637feaac9448aacf8599020010db885a308d3
    \\13198a2e037073488203e78203e8b8408dcab8618c3253b558d459da53bd8fa68935a719aff8b811
    \\197101a4b2b47dd2d47295286fc00cc081bb542d760717d1bdd6bec2c37cd72eca367d6dd3b9df73
    \\8443b9a355010203b525a138aa34383fec3d2719a0
;
/// All five EIP-8 vectors expire at 0x43b9a355.
const vec_exp: u64 = 0x43b9a355;

test "EIP-8 discovery vectors: ping v4 and v555 with extra elements and trailing data" {
    var nodes: [max_neighbors]Node = undefined;
    const signer = try secp.publicKey(&vec_key);
    {
        const b = try vec(ping_v4);
        defer testing.allocator.free(b);
        const d = try decode(b, null, &nodes);
        try testing.expectEqual(signer, d.sender);
        const p = d.packet.ping;
        try testing.expectEqual(@as(u64, 4), p.version);
        try testing.expect(p.from.ip.eql(.v4(.{ 127, 0, 0, 1 })));
        try testing.expectEqual(@as(u16, 3322), p.from.udp);
        try testing.expectEqual(@as(u16, 5544), p.from.tcp);
        try testing.expectEqual(@as(u8, 16), p.to.ip.len);
        try testing.expectEqual(@as(u8, 1), p.to.ip.b[15]);
        try testing.expectEqual(@as(u16, 2222), p.to.udp);
        try testing.expectEqual(@as(u16, 3333), p.to.tcp);
        try testing.expectEqual(vec_exp, p.expiration);
        // Fifth element 0x01 reads as an enr-seq of 1 (EIP-868 field position); the sixth is extra.
        try testing.expectEqual(@as(?u64, 1), p.enr_seq);
    }
    {
        const b = try vec(ping_v555);
        defer testing.allocator.free(b);
        const d = try decode(b, null, &nodes);
        try testing.expectEqual(signer, d.sender);
        const p = d.packet.ping;
        try testing.expectEqual(@as(u64, 555), p.version);
        try testing.expectEqual(@as(u8, 16), p.from.ip.len);
        try testing.expectEqualSlices(u8, &hex.bytes(16, "20010db83c4d001500000000abcdef12"), p.from.ip.slice());
        try testing.expectEqual(@as(u16, 3322), p.from.udp);
        try testing.expectEqualSlices(u8, &hex.bytes(16, "20010db885a308d313198a2e03707348"), p.to.ip.slice());
        try testing.expectEqual(@as(u16, 33338), p.to.tcp);
        try testing.expectEqual(vec_exp, p.expiration);
        try testing.expectEqual(@as(?u64, null), p.enr_seq); // fifth element is a list: ignored extra
    }
}

test "EIP-8 discovery vectors: pong, findnode, neighbours" {
    var nodes: [max_neighbors]Node = undefined;
    const signer = try secp.publicKey(&vec_key);
    {
        const b = try vec(pong_vec);
        defer testing.allocator.free(b);
        const d = try decode(b, null, &nodes);
        try testing.expectEqual(signer, d.sender);
        const p = d.packet.pong;
        try testing.expectEqualSlices(u8, &hex.bytes(16, "20010db885a308d313198a2e03707348"), p.to.ip.slice());
        try testing.expectEqual(@as(u16, 2222), p.to.udp);
        try testing.expectEqual(@as(u16, 33338), p.to.tcp);
        try testing.expectEqualSlices(u8, &hex.bytes(32, "fbc914b16819237dcd8801d7e53f69e9719adecb3cc0e790c57e91ca4461c954"), &p.ping_hash);
        try testing.expectEqual(vec_exp, p.expiration);
    }
    {
        const b = try vec(findnode_vec);
        defer testing.allocator.free(b);
        const d = try decode(b, null, &nodes);
        try testing.expectEqual(signer, d.sender);
        const p = d.packet.find_node;
        try testing.expectEqualSlices(u8, &hex.bytes(64, "ca634cae0d49acb401d8a4c6b6fe8c55b70d115bf400769cc1400f3258cd31387574077f301b421bc84df7266c44e9e6d569fc56be00812904767bf5ccd1fc7f"), &p.target);
        try testing.expectEqual(vec_exp, p.expiration);
    }
    {
        const b = try vec(neighbors_vec);
        defer testing.allocator.free(b);
        const d = try decode(b, null, &nodes);
        try testing.expectEqual(signer, d.sender);
        const p = d.packet.neighbors;
        try testing.expectEqual(@as(usize, 4), p.nodes.len);
        try testing.expect(p.nodes[0].ip.eql(.v4(.{ 99, 33, 22, 55 })));
        try testing.expectEqual(@as(u16, 4444), p.nodes[0].udp);
        try testing.expectEqual(@as(u16, 4445), p.nodes[0].tcp);
        try testing.expectEqual(@as(u8, 0x31), p.nodes[0].id[0]);
        try testing.expect(p.nodes[1].ip.eql(.v4(.{ 1, 2, 3, 4 })));
        try testing.expectEqual(@as(u16, 1), p.nodes[1].udp);
        try testing.expectEqual(@as(u8, 16), p.nodes[2].ip.len);
        try testing.expectEqual(@as(u16, 3333), p.nodes[2].udp);
        try testing.expectEqual(@as(u16, 999), p.nodes[3].udp);
        try testing.expectEqual(@as(u16, 1000), p.nodes[3].tcp);
        try testing.expectEqual(vec_exp, p.expiration);
    }
}

test "mutations: bad hash, bad signature, expired, truncated, unknown type" {
    var nodes: [max_neighbors]Node = undefined;
    const signer = try secp.publicKey(&vec_key);
    inline for (.{ ping_v4, ping_v555, pong_vec, findnode_vec, neighbors_vec }) |v| {
        const b = try vec(v);
        defer testing.allocator.free(b);
        // Expiration: accepted at the expiry second, rejected one second later.
        _ = try decode(b, vec_exp, &nodes);
        try testing.expectError(error.Expired, decode(b, vec_exp + 1, &nodes));
        // Any flipped hash byte → BadHash.
        for (0..32) |i| {
            b[i] ^= 0x80;
            try testing.expectError(error.BadHash, decode(b, null, &nodes));
            b[i] ^= 0x80;
        }
        // A flipped byte anywhere after the hash, with the hash recomputed: the signature no longer
        // recovers to the signer (or the packet is malformed) — never accepted as the signer's.
        for (32..b.len) |i| {
            b[i] ^= 0x04;
            const h = keccak(b[32..]);
            const saved = b[0..32].*;
            @memcpy(b[0..32], &h);
            if (decode(b, null, &nodes)) |d| {
                try testing.expect(!std.mem.eql(u8, &d.sender, &signer));
            } else |_| {}
            @memcpy(b[0..32], &saved);
            b[i] ^= 0x04;
        }
        for (0..head_len + 1) |n| try testing.expectError(error.TooShort, decode(b[0..n], null, &nodes));
    }
    // A zeroed signature does not recover.
    const b = try vec(ping_v4);
    defer testing.allocator.free(b);
    @memset(b[32..97], 0);
    @memcpy(b[0..32], &keccak(b[32..]));
    try testing.expectError(error.BadSignature, decode(b, null, &nodes));
}

test "encode/decode round trip for every type" {
    var nodes: [max_neighbors]Node = undefined;
    var out: [max_packet]u8 = undefined;
    const k = hex.bytes(32, "49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee");
    const me = try secp.publicKey(&k);
    const ep: Endpoint = .{ .ip = .v4(.{ 203, 0, 113, 9 }), .udp = 30303, .tcp = 30303 };
    const ns = [_]Node{ .{ .ip = .v4(.{ 1, 2, 3, 4 }), .udp = 1, .tcp = 0, .id = me }, .{ .ip = .{ .len = 16, .b = @splat(0x20) }, .udp = 65535, .tcp = 9, .id = @splat(3) } };
    const rec = [_]u8{ 0xc3, 0x01, 0x02, 0x03 };
    const pkts = [_]Packet{
        .{ .ping = .{ .from = ep, .to = .{}, .expiration = 1_800_000_000, .enr_seq = 5 } },
        .{ .ping = .{ .from = ep, .to = ep, .expiration = 1_800_000_000 } },
        .{ .pong = .{ .to = ep, .ping_hash = @splat(9), .expiration = 1_800_000_000, .enr_seq = 0 } },
        .{ .find_node = .{ .target = me, .expiration = 1_800_000_000 } },
        .{ .neighbors = .{ .nodes = &ns, .expiration = 1_800_000_000 } },
        .{ .enr_request = .{ .expiration = 1_800_000_000 } },
        .{ .enr_response = .{ .request_hash = @splat(1), .record = &rec } },
    };
    for (pkts) |p| {
        const e = try encode(&out, &k, p);
        const d = try decode(e.bytes, 1_799_999_999, &nodes);
        try testing.expectEqual(me, d.sender);
        try testing.expectEqual(e.hash, d.hash);
        try testing.expectEqualDeep(p, d.packet);
    }
    try testing.expectError(error.Expired, decode((try encode(&out, &k, pkts[0])).bytes, 1_800_000_001, &nodes));
}

test "log distance and table" {
    var a: [32]u8 = @splat(0);
    var b: [32]u8 = @splat(0);
    try testing.expectEqual(@as(u16, 0), logDistance(&a, &b));
    b[31] = 1;
    try testing.expectEqual(@as(u16, 1), logDistance(&a, &b));
    b[0] = 0x80;
    try testing.expectEqual(@as(u16, 256), logDistance(&a, &b));
    b = @splat(0);
    b[30] = 0x05;
    try testing.expectEqual(@as(u16, 11), logDistance(&a, &b));

    const me = try secp.publicKey(&vec_key);
    var t: Table = .init(&me);
    try testing.expectEqual(Table.AddResult.self, t.add(.{ .ip = .{}, .udp = 0, .tcp = 0, .id = me }));
    // Fill with derived keys; every entry lands in the bucket of its log distance.
    var keys: [200]secp.PublicKey = undefined;
    var full: usize = 0;
    for (&keys, 0..) |*pk, i| {
        var sk: secp.SecretKey = @splat(0);
        sk[31] = @intCast(i + 1);
        sk[0] = 1;
        pk.* = try secp.publicKey(&sk);
        switch (t.add(.{ .ip = .v4(.{ 1, 1, 1, 1 }), .udp = @intCast(i + 1), .tcp = 0, .id = pk.* })) {
            .added => {},
            .full => full += 1,
            else => return error.TestUnexpectedResult,
        }
    }
    try testing.expectEqual(@as(usize, 200), t.len() + full);
    try testing.expect(full > 0); // log distances cluster at 253..256: buckets overflow
    for (t.buckets, 0..) |bk, i| for (bk.entries[0..bk.len]) |e| try testing.expectEqual(@as(u16, @intCast(i + 1)), logDistance(&t.self_id, &e.id));
    // Re-adding moves to the tail.
    const first = t.buckets[255].entries[0];
    try testing.expectEqual(Table.AddResult.updated, t.add(first.node));
    try testing.expectEqualDeep(first, t.buckets[255].entries[t.buckets[255].len - 1]);
    // closest() equals a brute-force sort.
    const target = keccak("target");
    var out: [bucket_size]Table.Entry = undefined;
    const got = t.closest(&target, &out);
    try testing.expectEqual(@as(usize, bucket_size), got.len);
    var all: std.ArrayList(Table.Entry) = .empty;
    defer all.deinit(testing.allocator);
    for (t.buckets) |bk| try all.appendSlice(testing.allocator, bk.entries[0..bk.len]);
    std.mem.sort(Table.Entry, all.items, &target, struct {
        fn lt(tg: *const [32]u8, x: Table.Entry, y: Table.Entry) bool {
            return closer(tg, &x.id, &y.id);
        }
    }.lt);
    for (got, all.items[0..bucket_size]) |g, w| try testing.expectEqual(g.id, w.id);
    try testing.expect(t.remove(&got[0].id));
    try testing.expect(!t.contains(&got[0].id));
    try testing.expect(!t.remove(&got[0].id));
}

test "public IPv4 filter" {
    try testing.expect(Ip.v4(.{ 8, 8, 8, 8 }).isPublicV4());
    try testing.expect(Ip.v4(.{ 65, 21, 201, 146 }).isPublicV4());
    for ([_][4]u8{ .{ 192, 168, 86, 69 }, .{ 10, 0, 0, 1 }, .{ 127, 0, 0, 1 }, .{ 172, 17, 0, 2 }, .{ 0, 0, 0, 0 }, .{ 100, 64, 1, 1 }, .{ 169, 254, 1, 1 }, .{ 224, 0, 0, 1 }, .{ 255, 255, 255, 255 } }) |a|
        try testing.expect(!Ip.v4(a).isPublicV4());
    try testing.expect(!(Ip{ .len = 16 }).isPublicV4());
}
