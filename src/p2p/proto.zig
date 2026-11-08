//! Message payloads: the "p2p" base capability (Hello, Disconnect, Ping, Pong; rlpx.md) and the
//! eth Status message (caps/eth.md, eth/68 and eth/69). Decoders keep slices into the payload
//! and ignore additional list elements (forward compatibility, EIP-8).

const std = @import("std");
const rlp = @import("../rlp.zig");
const forkid = @import("forkid.zig");
const Allocator = std.mem.Allocator;

pub const Error = error{BadMessage} || Allocator.Error;

pub const p2p_version = 5;

pub const MsgId = struct {
    pub const hello = 0x00;
    pub const disconnect = 0x01;
    pub const ping = 0x02;
    pub const pong = 0x03;
    /// First id after the reserved p2p range; shared capabilities follow in alphabetical order.
    pub const base = 0x10;
};

pub const Cap = struct {
    name: []const u8,
    version: u64,
};

pub const max_caps = 32;

pub const Hello = struct {
    version: u64,
    client_id: []const u8,
    caps: []const Cap,
    listen_port: u64,
    id: [64]u8,
};

fn bad(_: anyerror) Error {
    return error.BadMessage;
}

fn next(it: *rlp.Iterator) Error!rlp.Item {
    return (it.next() catch |e| return bad(e)) orelse error.BadMessage;
}

fn uintOf(item: rlp.Item) Error!u64 {
    return item.uint(u64) catch |e| bad(e);
}

fn bytesOf(item: rlp.Item) Error![]const u8 {
    return item.bytes() catch |e| bad(e);
}

pub fn encodeHello(gpa: Allocator, h: Hello) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, h.version);
    try rlp.appendBytes(&out, gpa, h.client_id);
    const cm = try rlp.beginList(&out, gpa);
    for (h.caps) |c| {
        const one = try rlp.beginList(&out, gpa);
        try rlp.appendBytes(&out, gpa, c.name);
        try rlp.appendUint(&out, gpa, c.version);
        rlp.endList(&out, one);
    }
    rlp.endList(&out, cm);
    try rlp.appendUint(&out, gpa, h.listen_port);
    try rlp.appendBytes(&out, gpa, &h.id);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

/// Decode a Hello; capabilities go into `caps_buf` (more than `max_caps` → BadMessage).
pub fn decodeHello(payload: []const u8, caps_buf: *[max_caps]Cap) Error!Hello {
    const top = rlp.decode(payload) catch |e| return bad(e);
    var it = top.list() catch |e| return bad(e);
    var h: Hello = undefined;
    h.version = try uintOf(try next(&it));
    h.client_id = try bytesOf(try next(&it));
    var cit = (try next(&it)).list() catch |e| return bad(e);
    var n: usize = 0;
    while (cit.next() catch |e| return bad(e)) |c| {
        if (n == max_caps) return error.BadMessage;
        var pit = c.list() catch |e| return bad(e);
        caps_buf[n] = .{ .name = try bytesOf(try next(&pit)), .version = try uintOf(try next(&pit)) };
        n += 1;
    }
    h.caps = caps_buf[0..n];
    h.listen_port = try uintOf(try next(&it));
    const id = try bytesOf(try next(&it));
    if (id.len != 64) return error.BadMessage;
    h.id = id[0..64].*;
    return h;
}

/// Highest version of `name` that both sides offer, or null.
pub fn sharedVersion(ours: []const Cap, theirs: []const Cap, name: []const u8) ?u64 {
    var best: ?u64 = null;
    for (ours) |a| {
        if (!std.mem.eql(u8, a.name, name)) continue;
        for (theirs) |b| {
            if (std.mem.eql(u8, b.name, name) and b.version == a.version and (best == null or a.version > best.?)) best = a.version;
        }
    }
    return best;
}

pub const DisconnectReason = enum(u8) {
    requested = 0x00,
    tcp_error = 0x01,
    protocol_breach = 0x02,
    useless_peer = 0x03,
    too_many_peers = 0x04,
    already_connected = 0x05,
    incompatible_version = 0x06,
    null_identity = 0x07,
    client_quitting = 0x08,
    unexpected_identity = 0x09,
    connected_to_self = 0x0a,
    ping_timeout = 0x0b,
    subprotocol = 0x10,
    _,
};

/// RLP [reason] for every reason byte: `c1 rr` below 0x80 (0 encodes as 0x80), `c2 81 rr` above.
/// (Fuzzing: `decodeDisconnect` accepts any u8, and the old 2-byte form encoded 0x80–0xff as
/// invalid RLP.) Static storage: the slice is valid forever.
pub fn encodeDisconnect(reason: DisconnectReason) []const u8 {
    const r = @intFromEnum(reason);
    return disconnect_rlp[r][0 .. 2 + @as(usize, @intFromBool(r >= 0x80))];
}

const disconnect_rlp: [256][3]u8 = blk: {
    var t: [256][3]u8 = undefined;
    for (&t, 0..) |*e, i| e.* = if (i == 0) .{ 0xc1, 0x80, 0 } else if (i < 0x80) .{ 0xc1, i, 0 } else .{ 0xc2, 0x81, i };
    break :blk t;
};

/// Accepts `[reason]`, `[]`, and the legacy bare `reason` some clients send.
pub fn decodeDisconnect(payload: []const u8) Error!?DisconnectReason {
    const top = rlp.decode(payload) catch |e| return bad(e);
    const item = switch (top.kind) {
        .bytes => top,
        .list => blk: {
            var it = top.list() catch |e| return bad(e);
            break :blk (it.next() catch |e| return bad(e)) orelse return null;
        },
    };
    const v = try uintOf(item);
    if (v > 0xff) return error.BadMessage;
    return @enumFromInt(@as(u8, @intCast(v)));
}

/// Ping and Pong carry an empty list.
pub const empty_list = [_]u8{0xc0};

// --- eth ---------------------------------------------------------------------------------

pub const eth_status = 0x00; // relative to the eth capability's offset

pub const Status = struct {
    version: u64,
    network_id: u64,
    genesis: [32]u8,
    fork_id: forkid.ForkId,
    /// eth/68 and below: total difficulty and best block hash.
    td: u256 = 0,
    best_hash: [32]u8 = @splat(0),
    /// eth/69+: the block range the peer serves.
    earliest: u64 = 0,
    latest: u64 = 0,
    latest_hash: [32]u8 = @splat(0),
};

fn appendForkId(out: *std.ArrayList(u8), gpa: Allocator, id: forkid.ForkId) Allocator.Error!void {
    const m = try rlp.beginList(out, gpa);
    try rlp.appendBytes(out, gpa, &id.hash);
    try rlp.appendUint(out, gpa, id.next);
    rlp.endList(out, m);
}

pub fn encodeStatus(gpa: Allocator, s: Status) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, s.version);
    try rlp.appendUint(&out, gpa, s.network_id);
    if (s.version >= 69) {
        try rlp.appendBytes(&out, gpa, &s.genesis);
        try appendForkId(&out, gpa, s.fork_id);
        try rlp.appendUint(&out, gpa, s.earliest);
        try rlp.appendUint(&out, gpa, s.latest);
        try rlp.appendBytes(&out, gpa, &s.latest_hash);
    } else {
        try rlp.appendUint(&out, gpa, s.td);
        try rlp.appendBytes(&out, gpa, &s.best_hash);
        try rlp.appendBytes(&out, gpa, &s.genesis);
        try appendForkId(&out, gpa, s.fork_id);
    }
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

fn hash32(item: rlp.Item) Error![32]u8 {
    const b = try bytesOf(item);
    if (b.len != 32) return error.BadMessage;
    return b[0..32].*;
}

fn decodeForkId(item: rlp.Item) Error!forkid.ForkId {
    var it = item.list() catch |e| return bad(e);
    const h = try bytesOf(try next(&it));
    if (h.len != 4) return error.BadMessage;
    return .{ .hash = h[0..4].*, .next = try uintOf(try next(&it)) };
}

/// Decode a Status for the negotiated eth `version` (the layout changed in eth/69).
pub fn decodeStatus(payload: []const u8, version: u64) Error!Status {
    const top = rlp.decode(payload) catch |e| return bad(e);
    var it = top.list() catch |e| return bad(e);
    var s: Status = .{ .version = try uintOf(try next(&it)), .network_id = undefined, .genesis = undefined, .fork_id = undefined };
    s.network_id = try uintOf(try next(&it));
    if (version >= 69) {
        s.genesis = try hash32(try next(&it));
        s.fork_id = try decodeForkId(try next(&it));
        s.earliest = try uintOf(try next(&it));
        s.latest = try uintOf(try next(&it));
        s.latest_hash = try hash32(try next(&it));
    } else {
        s.td = (try next(&it)).uint(u256) catch |e| return bad(e);
        s.best_hash = try hash32(try next(&it));
        s.genesis = try hash32(try next(&it));
        s.fork_id = try decodeForkId(try next(&it));
    }
    return s;
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig");

test "EIP-8 vector: Hello advertising version 22 with extra list elements" {
    const pkt = try hex.alloc(testing.allocator,
        \\f87137916b6e6574682f76302e39312f706c616e39cdc5836574683dc6846d6f726b1682270fb840
        \\fda1cff674c90c9a197539fe3dfb53086ace64f83ed7c6eabec741f7f381cc803e52ab2cd55d5569
        \\bce4347107a310dfd5f88a010cd2ffd1005ca406f1842877c883666f6f836261720304
    );
    defer testing.allocator.free(pkt);
    var caps: [max_caps]Cap = undefined;
    const h = try decodeHello(pkt, &caps);
    try testing.expectEqual(@as(u64, 0x37), h.version);
    try testing.expectEqualStrings("kneth/v0.91/plan9", h.client_id);
    try testing.expectEqual(2, h.caps.len);
    try testing.expectEqualStrings("eth", h.caps[0].name);
    try testing.expectEqual(@as(u64, 61), h.caps[0].version);
    try testing.expectEqualStrings("mork", h.caps[1].name);
    try testing.expectEqual(@as(u64, 22), h.caps[1].version);
    try testing.expectEqual(@as(u64, 9999), h.listen_port);
    try testing.expectEqual(@as(u8, 0xfd), h.id[0]);
    try testing.expectEqual(@as(u8, 0x77), h.id[63]);
}

test "Hello round trip and capability negotiation" {
    const ours = [_]Cap{ .{ .name = "eth", .version = 68 }, .{ .name = "eth", .version = 69 } };
    const h: Hello = .{ .version = p2p_version, .client_id = "zest/v0.0.1", .caps = &ours, .listen_port = 0, .id = @splat(7) };
    const enc = try encodeHello(testing.allocator, h);
    defer testing.allocator.free(enc);
    var caps: [max_caps]Cap = undefined;
    const d = try decodeHello(enc, &caps);
    try testing.expectEqualStrings(h.client_id, d.client_id);
    try testing.expectEqual(h.id, d.id);
    try testing.expectEqual(@as(?u64, 69), sharedVersion(&ours, d.caps, "eth"));
    const reth_like = [_]Cap{ .{ .name = "eth", .version = 66 }, .{ .name = "eth", .version = 67 }, .{ .name = "eth", .version = 68 }, .{ .name = "snap", .version = 1 } };
    try testing.expectEqual(@as(?u64, 68), sharedVersion(&ours, &reth_like, "eth"));
    try testing.expectEqual(@as(?u64, null), sharedVersion(&ours, &reth_like, "snap"));
    // Truncations are rejected, never read past the end.
    for (0..enc.len) |n| try testing.expectError(error.BadMessage, decodeHello(enc[0..n], &caps));
}

test "Disconnect encodings" {
    try testing.expectEqualSlices(u8, &.{ 0xc1, 0x08 }, encodeDisconnect(.client_quitting));
    try testing.expectEqualSlices(u8, &.{ 0xc1, 0x80 }, encodeDisconnect(.requested));
    // Every reason byte round-trips (0x80–0xff need the long string form).
    for (0..256) |i| {
        const r: DisconnectReason = @enumFromInt(@as(u8, @intCast(i)));
        try testing.expectEqual(r, (try decodeDisconnect(encodeDisconnect(r))).?);
    }
    try testing.expectEqual(DisconnectReason.client_quitting, (try decodeDisconnect(&.{ 0xc1, 0x08 })).?);
    try testing.expectEqual(DisconnectReason.requested, (try decodeDisconnect(&.{ 0xc1, 0x80 })).?);
    try testing.expectEqual(DisconnectReason.too_many_peers, (try decodeDisconnect(&.{0x04})).?); // legacy bare byte
    try testing.expectEqual(@as(?DisconnectReason, null), try decodeDisconnect(&.{0xc0}));
}

test "Status eth/68 and eth/69 round trip" {
    const fid = forkid.forkId(&forkid.mainnet, 0, 0);
    const s68: Status = .{ .version = 68, .network_id = 1, .genesis = forkid.mainnet.genesis, .fork_id = fid, .td = forkid.mainnet_genesis_td, .best_hash = forkid.mainnet.genesis };
    const e68 = try encodeStatus(testing.allocator, s68);
    defer testing.allocator.free(e68);
    try testing.expectEqualDeep(s68, try decodeStatus(e68, 68));
    const s69: Status = .{ .version = 69, .network_id = 1, .genesis = forkid.mainnet.genesis, .fork_id = fid, .earliest = 0, .latest = 23_000_000, .latest_hash = @splat(0xab) };
    const e69 = try encodeStatus(testing.allocator, s69);
    defer testing.allocator.free(e69);
    try testing.expectEqualDeep(s69, try decodeStatus(e69, 69));
    // A 68 payload is not a valid 69 Status and vice versa.
    try testing.expectError(error.BadMessage, decodeStatus(e68, 69));
    try testing.expectError(error.BadMessage, decodeStatus(e69, 68));
}
