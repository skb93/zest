//! snap/1 wire protocol (devp2p caps/snap.md as of snap/1; go-ethereum
//! eth/protocols/snap): message codecs, the capability's message-id offset,
//! slim ↔ full account bodies.
//!
//! Message ids are relative to the snap offset. Capabilities share the id
//! space after the p2p base (0x10) in alphabetical order, so snap follows eth:
//! offset = 0x10 + eth's length (eth/68: 17 ids, eth/69: 18 — BlockRangeUpdate).
//!
//!   0x00 GetAccountRange  [id, root, origin, limit, bytes]
//!   0x01 AccountRange     [id, [[hash, slim-body], …], [proof-node, …]]
//!   0x02 GetStorageRanges [id, root, [account-hash, …], origin (B, 0|32), limit (B, 0|32), bytes]
//!   0x03 StorageRanges    [id, [[[slot-hash, slot-data], …], …], [proof-node, …]]
//!   0x04 GetByteCodes     [id, [code-hash, …], bytes]
//!   0x05 ByteCodes        [id, [code, …]]
//!   0x06 GetTrieNodes     [id, root, [[account-path, storage-path, …], …], bytes]
//!   0x07 TrieNodes        [id, [node, …]]
//!
//! Slim account body = [nonce, balance, storage-root or "", code-hash or ""]
//! (an RLP list, embedded raw). Slot data = the trie leaf value (RLP of the
//! minimal big-endian value). Trie node paths are hex-prefix ("compact")
//! encoded nibble paths without the leaf flag; in a storage path set the first
//! element is the 32-byte account hash (geth `ServiceGetTrieNodesQuery`).
//! Every decoder validates the whole message before allocating per item
//! (counts bounded by the payload size), never panics on malformed input.

const std = @import("std");
const Allocator = std.mem.Allocator;
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const keccak = @import("../keccak.zig").hash;

pub const Hash = [32]u8;
pub const version = 1;
pub const length = 8;
/// geth `softResponseLimit`.
pub const soft_response_limit = 2 << 20;
pub const max_code_lookups = 1024;
pub const max_trie_node_lookups = 1024;
/// Items of one list in a snap message (proof nodes, codes, trie nodes, path sets, slot lists):
/// far above anything a 2 MiB answer or a 1,024-item request holds.
pub const max_list_items = 16_384;

pub const empty_code_hash: Hash = keccak("");

pub const Code = struct {
    pub const get_account_range = 0x00;
    pub const account_range = 0x01;
    pub const get_storage_ranges = 0x02;
    pub const storage_ranges = 0x03;
    pub const get_byte_codes = 0x04;
    pub const byte_codes = 0x05;
    pub const get_trie_nodes = 0x06;
    pub const trie_nodes = 0x07;
};

/// Number of message ids of an eth version (the snap offset follows them).
pub fn ethLength(eth_version: u64) u64 {
    return if (eth_version >= 69) 18 else 17;
}

pub const Error = error{BadMessage} || Allocator.Error;

pub const AccountRangeReq = struct { root: Hash, origin: Hash, limit: Hash, bytes: u64 };
pub const StorageRangesReq = struct {
    root: Hash,
    accounts: []const Hash,
    /// Empty = 0x00…; else 32 bytes (large-contract mode, first account only).
    origin: []const u8 = &.{},
    /// Empty = 0xff…; else 32 bytes.
    limit: []const u8 = &.{},
    bytes: u64,
};
pub const ByteCodesReq = struct { hashes: []const Hash, bytes: u64 };
pub const TrieNodesReq = struct { root: Hash, paths: []const []const []const u8, bytes: u64 };

pub const Request = union(enum) {
    account_range: AccountRangeReq,
    storage_ranges: StorageRangesReq,
    byte_codes: ByteCodesReq,
    trie_nodes: TrieNodesReq,

    pub fn code(r: Request) u64 {
        return switch (r) {
            .account_range => Code.get_account_range,
            .storage_ranges => Code.get_storage_ranges,
            .byte_codes => Code.get_byte_codes,
            .trie_nodes => Code.get_trie_nodes,
        };
    }

    /// Deep copy into `gpa` (freed with `free`).
    pub fn dupe(r: Request, gpa: Allocator) Allocator.Error!Request {
        return switch (r) {
            .account_range => r,
            .storage_ranges => |s| blk: {
                const acc = try gpa.dupe(Hash, s.accounts);
                errdefer gpa.free(acc);
                const o = try gpa.dupe(u8, s.origin);
                errdefer gpa.free(o);
                const l = try gpa.dupe(u8, s.limit);
                break :blk .{ .storage_ranges = .{ .root = s.root, .accounts = acc, .origin = o, .limit = l, .bytes = s.bytes } };
            },
            .byte_codes => |b| .{ .byte_codes = .{ .hashes = try gpa.dupe(Hash, b.hashes), .bytes = b.bytes } },
            .trie_nodes => |t| blk: {
                const sets = try gpa.alloc([]const []const u8, t.paths.len);
                var n: usize = 0;
                errdefer {
                    for (sets[0..n]) |s| freeSet(gpa, s);
                    gpa.free(sets);
                }
                for (t.paths) |set| {
                    const s = try gpa.alloc([]const u8, set.len);
                    var m: usize = 0;
                    errdefer {
                        for (s[0..m]) |x| gpa.free(x);
                        gpa.free(s);
                    }
                    for (set) |p| {
                        s[m] = try gpa.dupe(u8, p);
                        m += 1;
                    }
                    sets[n] = s;
                    n += 1;
                }
                break :blk .{ .trie_nodes = .{ .root = t.root, .paths = sets, .bytes = t.bytes } };
            },
        };
    }

    pub fn free(r: Request, gpa: Allocator) void {
        switch (r) {
            .account_range => {},
            .storage_ranges => |s| {
                gpa.free(s.accounts);
                gpa.free(s.origin);
                gpa.free(s.limit);
            },
            .byte_codes => |b| gpa.free(b.hashes),
            .trie_nodes => |t| {
                for (t.paths) |s| freeSet(gpa, s);
                gpa.free(t.paths);
            },
        }
    }

    fn freeSet(gpa: Allocator, s: []const []const u8) void {
        for (s) |x| gpa.free(x);
        gpa.free(s);
    }
};

fn appendHashes(out: *std.ArrayList(u8), gpa: Allocator, hs: []const Hash) !void {
    const l = try rlp.beginList(out, gpa);
    for (hs) |*h| try rlp.appendBytes(out, gpa, h);
    rlp.endList(out, l);
}

pub fn encodeRequest(gpa: Allocator, id: u64, req: Request) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    switch (req) {
        .account_range => |a| {
            try rlp.appendBytes(&out, gpa, &a.root);
            try rlp.appendBytes(&out, gpa, &a.origin);
            try rlp.appendBytes(&out, gpa, &a.limit);
            try rlp.appendUint(&out, gpa, a.bytes);
        },
        .storage_ranges => |s| {
            try rlp.appendBytes(&out, gpa, &s.root);
            try appendHashes(&out, gpa, s.accounts);
            try rlp.appendBytes(&out, gpa, s.origin);
            try rlp.appendBytes(&out, gpa, s.limit);
            try rlp.appendUint(&out, gpa, s.bytes);
        },
        .byte_codes => |b| {
            try appendHashes(&out, gpa, b.hashes);
            try rlp.appendUint(&out, gpa, b.bytes);
        },
        .trie_nodes => |t| {
            try rlp.appendBytes(&out, gpa, &t.root);
            const l = try rlp.beginList(&out, gpa);
            for (t.paths) |set| {
                const s = try rlp.beginList(&out, gpa);
                for (set) |p| try rlp.appendBytes(&out, gpa, p);
                rlp.endList(&out, s);
            }
            rlp.endList(&out, l);
            try rlp.appendUint(&out, gpa, t.bytes);
        },
    }
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

fn next(it: *rlp.Iterator) Error!rlp.Item {
    return (it.next() catch return error.BadMessage) orelse error.BadMessage;
}

fn hash32(item: rlp.Item) Error!Hash {
    const b = item.bytes() catch return error.BadMessage;
    if (b.len != 32) return error.BadMessage;
    return b[0..32].*;
}

fn uintOf(item: rlp.Item) Error!u64 {
    return item.uint(u64) catch error.BadMessage;
}

fn hashList(ar: Allocator, item: rlp.Item) Error![]Hash {
    var it = item.list() catch return error.BadMessage;
    const n = it.count() catch return error.BadMessage;
    const out = try ar.alloc(Hash, n);
    for (out) |*h| h.* = try hash32(try next(&it));
    return out;
}

fn bytesList(ar: Allocator, item: rlp.Item) Error![]const []const u8 {
    var it = item.list() catch return error.BadMessage;
    const n = it.count() catch return error.BadMessage;
    // 16 MiB of 1-byte items would otherwise allocate 268 MiB of slices before any check (review #11).
    if (n > max_list_items) return error.BadMessage;
    const out = try ar.alloc([]const u8, n);
    for (out) |*x| x.* = (try next(&it)).bytes() catch return error.BadMessage;
    return out;
}

fn top(payload: []const u8) Error!rlp.Iterator {
    const t = rlp.validate(payload) catch return error.BadMessage;
    return t.list() catch error.BadMessage;
}

/// Decode a request (serving side / tests). Slices point into `payload` or `ar`.
pub fn decodeRequest(ar: Allocator, code: u64, payload: []const u8) Error!struct { id: u64, req: Request } {
    var it = try top(payload);
    const id = try uintOf(try next(&it));
    const req: Request = switch (code) {
        Code.get_account_range => .{ .account_range = .{
            .root = try hash32(try next(&it)),
            .origin = try hash32(try next(&it)),
            .limit = try hash32(try next(&it)),
            .bytes = try uintOf(try next(&it)),
        } },
        Code.get_storage_ranges => blk: {
            const root = try hash32(try next(&it));
            const accounts = try hashList(ar, try next(&it));
            const o = (try next(&it)).bytes() catch return error.BadMessage;
            const l = (try next(&it)).bytes() catch return error.BadMessage;
            if ((o.len != 0 and o.len != 32) or (l.len != 0 and l.len != 32)) return error.BadMessage;
            break :blk .{ .storage_ranges = .{ .root = root, .accounts = accounts, .origin = o, .limit = l, .bytes = try uintOf(try next(&it)) } };
        },
        Code.get_byte_codes => .{ .byte_codes = .{ .hashes = try hashList(ar, try next(&it)), .bytes = try uintOf(try next(&it)) } },
        Code.get_trie_nodes => blk: {
            const root = try hash32(try next(&it));
            var sit = (try next(&it)).list() catch return error.BadMessage;
            const n = sit.count() catch return error.BadMessage;
            const sets = try ar.alloc([]const []const u8, n);
            for (sets) |*s| s.* = try bytesList(ar, try next(&sit));
            break :blk .{ .trie_nodes = .{ .root = root, .paths = sets, .bytes = try uintOf(try next(&it)) } };
        },
        else => return error.BadMessage,
    };
    // Trailing fields are allowed (forward compatibility), as in eth.
    return .{ .id = id, .req = req };
}

// --- accounts ------------------------------------------------------------------------------

pub const Account = struct {
    nonce: u64 = 0,
    balance: u256 = 0,
    storage_root: Hash = trie.empty_root,
    code_hash: Hash = empty_code_hash,
};

fn u256Of(item: rlp.Item) Error!u256 {
    return item.uint(u256) catch error.BadMessage;
}

/// Parse a slim (or full) account body: 4-item list, roots empty or 32 bytes.
pub fn parseAccount(body: rlp.Item) Error!Account {
    var it = body.list() catch return error.BadMessage;
    var a: Account = .{
        .nonce = try uintOf(try next(&it)),
        .balance = try u256Of(try next(&it)),
    };
    const sr = (try next(&it)).bytes() catch return error.BadMessage;
    const ch = (try next(&it)).bytes() catch return error.BadMessage;
    if (it.rest.len != 0) return error.BadMessage;
    if (sr.len == 32) a.storage_root = sr[0..32].* else if (sr.len != 0) return error.BadMessage;
    if (ch.len == 32) a.code_hash = ch[0..32].* else if (ch.len != 0) return error.BadMessage;
    return a;
}

/// Full (consensus) account RLP = the account trie leaf value.
pub fn fullAccount(out: *std.ArrayList(u8), gpa: Allocator, a: Account) Allocator.Error!void {
    const m = try rlp.beginList(out, gpa);
    try rlp.appendUint(out, gpa, a.nonce);
    try rlp.appendUint(out, gpa, a.balance);
    try rlp.appendBytes(out, gpa, &a.storage_root);
    try rlp.appendBytes(out, gpa, &a.code_hash);
    rlp.endList(out, m);
}

pub fn slimAccount(out: *std.ArrayList(u8), gpa: Allocator, a: Account) Allocator.Error!void {
    const m = try rlp.beginList(out, gpa);
    try rlp.appendUint(out, gpa, a.nonce);
    try rlp.appendUint(out, gpa, a.balance);
    try rlp.appendBytes(out, gpa, if (std.mem.eql(u8, &a.storage_root, &trie.empty_root)) "" else &a.storage_root);
    try rlp.appendBytes(out, gpa, if (std.mem.eql(u8, &a.code_hash, &empty_code_hash)) "" else &a.code_hash);
    rlp.endList(out, m);
}

pub const AccountRange = struct {
    id: u64,
    hashes: []Hash,
    accounts: []Account,
    /// Full account RLP per account (trie leaf values), in `ar`.
    leaves: []const []const u8,
    proof: []const []const u8,
};

pub fn decodeAccountRange(ar: Allocator, payload: []const u8) Error!AccountRange {
    var it = try top(payload);
    const id = try uintOf(try next(&it));
    var ait = (try next(&it)).list() catch return error.BadMessage;
    const n = ait.count() catch return error.BadMessage;
    const proof = try bytesList(ar, try next(&it));
    const hashes = try ar.alloc(Hash, n);
    const accounts = try ar.alloc(Account, n);
    const leaves = try ar.alloc([]const u8, n);
    var buf: std.ArrayList(u8) = .empty;
    for (hashes, accounts, leaves) |*h, *a, *l| {
        var e = (try next(&ait)).list() catch return error.BadMessage;
        h.* = try hash32(try next(&e));
        a.* = try parseAccount(try next(&e));
        if (e.rest.len != 0) return error.BadMessage;
        buf = .empty;
        try fullAccount(&buf, ar, a.*);
        l.* = buf.items;
    }
    return .{ .id = id, .hashes = hashes, .accounts = accounts, .leaves = leaves, .proof = proof };
}

pub const SlotList = struct { hashes: []Hash, values: []const []const u8 };

pub const StorageRanges = struct {
    id: u64,
    slots: []SlotList,
    proof: []const []const u8,
};

pub fn decodeStorageRanges(ar: Allocator, payload: []const u8) Error!StorageRanges {
    var it = try top(payload);
    const id = try uintOf(try next(&it));
    var lit = (try next(&it)).list() catch return error.BadMessage;
    const proof = try bytesList(ar, try next(&it));
    const n = lit.count() catch return error.BadMessage;
    if (n > max_list_items) return error.BadMessage;
    const slots = try ar.alloc(SlotList, n);
    for (slots) |*sl| {
        var sit = (try next(&lit)).list() catch return error.BadMessage;
        const m = sit.count() catch return error.BadMessage;
        sl.hashes = try ar.alloc(Hash, m);
        const vals = try ar.alloc([]const u8, m);
        for (sl.hashes, vals) |*h, *v| {
            var e = (try next(&sit)).list() catch return error.BadMessage;
            h.* = try hash32(try next(&e));
            v.* = (try next(&e)).bytes() catch return error.BadMessage;
            if (e.rest.len != 0) return error.BadMessage;
        }
        sl.values = vals;
    }
    return .{ .id = id, .slots = slots, .proof = proof };
}

/// `[id, [bytes, …]]` (ByteCodes, TrieNodes).
pub fn decodeBytesResponse(ar: Allocator, payload: []const u8) Error!struct { id: u64, items: []const []const u8 } {
    var it = try top(payload);
    const id = try uintOf(try next(&it));
    return .{ .id = id, .items = try bytesList(ar, try next(&it)) };
}

/// Slot data (trie leaf value) → its value: a canonical RLP byte string of
/// 1..32 bytes without leading zero (zero slots are never stored).
pub fn slotValue(data: []const u8) Error!u256 {
    const it = rlp.decode(data) catch return error.BadMessage;
    const b = it.bytes() catch return error.BadMessage;
    if (b.len == 0 or b.len > 32 or b[0] == 0) return error.BadMessage;
    var v: u256 = 0;
    for (b) |c| v = (v << 8) | c;
    return v;
}

// --- responses (serving side; the in-process test server) ---------------------------------

pub fn encodeAccountRange(gpa: Allocator, id: u64, hashes: []const Hash, accounts: []const Account, proof: []const []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    const l = try rlp.beginList(&out, gpa);
    for (hashes, accounts) |*h, a| {
        const e = try rlp.beginList(&out, gpa);
        try rlp.appendBytes(&out, gpa, h);
        try slimAccount(&out, gpa, a);
        rlp.endList(&out, e);
    }
    rlp.endList(&out, l);
    try appendBytesList(&out, gpa, proof);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

pub fn encodeStorageRanges(gpa: Allocator, id: u64, slots: []const SlotList, proof: []const []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    const l = try rlp.beginList(&out, gpa);
    for (slots) |sl| {
        const s = try rlp.beginList(&out, gpa);
        for (sl.hashes, sl.values) |*h, v| {
            const e = try rlp.beginList(&out, gpa);
            try rlp.appendBytes(&out, gpa, h);
            try rlp.appendBytes(&out, gpa, v);
            rlp.endList(&out, e);
        }
        rlp.endList(&out, s);
    }
    rlp.endList(&out, l);
    try appendBytesList(&out, gpa, proof);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

pub fn encodeBytesResponse(gpa: Allocator, id: u64, items: []const []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    try appendBytesList(&out, gpa, items);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

fn appendBytesList(out: *std.ArrayList(u8), gpa: Allocator, items: []const []const u8) !void {
    const l = try rlp.beginList(out, gpa);
    for (items) |x| try rlp.appendBytes(out, gpa, x);
    rlp.endList(out, l);
}

/// The empty answer to a snap request we cannot serve (same id): `[id, [], []]`
/// for ranges, `[id, []]` for codes / trie nodes. Null if `code` is no request.
pub fn emptyAnswer(gpa: Allocator, code: u64, payload: []const u8) Error!?struct { code: u64, payload: []u8 } {
    const resp: u64 = switch (code) {
        Code.get_account_range, Code.get_storage_ranges, Code.get_byte_codes, Code.get_trie_nodes => code + 1,
        else => return null,
    };
    var it = try top(payload);
    const id = try uintOf(try next(&it));
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    try out.append(gpa, 0xc0);
    if (resp == Code.account_range or resp == Code.storage_ranges) try out.append(gpa, 0xc0);
    rlp.endList(&out, m);
    return .{ .code = resp, .payload = try out.toOwnedSlice(gpa) };
}

/// Hex-prefix ("compact") encoding of a node path (no leaf flag), as GetTrieNodes wants it.
pub fn compactPath(ar: Allocator, nibbles: []const u8) Allocator.Error![]u8 {
    const out = try ar.alloc(u8, 1 + nibbles.len / 2);
    const n = trie.hexPrefix(out, nibbles, false);
    return out[0..n];
}

/// Inverse of `compactPath` (rejects the leaf flag and bad nibbles).
pub fn decodeCompactPath(out: *[64]u8, b: []const u8) Error![]u8 {
    if (b.len == 0 or b.len > 33) return error.BadMessage;
    const flag = b[0] >> 4;
    if (flag > 1) return error.BadMessage;
    var n: usize = 0;
    if (flag == 1) {
        out[0] = b[0] & 0x0f;
        n = 1;
    } else if (b[0] & 0x0f != 0) return error.BadMessage;
    for (b[1..]) |x| {
        if (n + 2 > 64) return error.BadMessage;
        out[n] = x >> 4;
        out[n + 1] = x & 0x0f;
        n += 2;
    }
    return out[0..n];
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "snap: request round trips, offsets, empty answers" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const gpa = testing.allocator;
    try testing.expectEqual(@as(u64, 0x10 + 17), 0x10 + ethLength(68));
    try testing.expectEqual(@as(u64, 0x10 + 18), 0x10 + ethLength(69));
    const accs = [_]Hash{ @splat(1), @splat(2) };
    const p1 = try compactPath(ar, &.{ 1, 2, 3 });
    const p2 = try compactPath(ar, &.{});
    const set0 = [_][]const u8{p1};
    const set1 = [_][]const u8{ &accs[0], p2, p1 };
    const sets = [_][]const []const u8{ &set0, &set1 };
    const reqs = [_]Request{
        .{ .account_range = .{ .root = @splat(9), .origin = @splat(0), .limit = @splat(0xff), .bytes = 512 * 1024 } },
        .{ .storage_ranges = .{ .root = @splat(9), .accounts = &accs, .origin = &accs[0], .limit = &.{}, .bytes = 1000 } },
        .{ .byte_codes = .{ .hashes = &accs, .bytes = 7 } },
        .{ .trie_nodes = .{ .root = @splat(3), .paths = &sets, .bytes = 99 } },
    };
    for (reqs) |r| {
        const d = try r.dupe(gpa);
        defer d.free(gpa);
        const enc = try encodeRequest(gpa, 77, d);
        defer gpa.free(enc);
        const back = try decodeRequest(ar, r.code(), enc);
        try testing.expectEqual(@as(u64, 77), back.id);
        const enc2 = try encodeRequest(gpa, 77, back.req);
        defer gpa.free(enc2);
        try testing.expectEqualSlices(u8, enc, enc2);
        for (0..enc.len) |n| try testing.expect(std.meta.isError(decodeRequest(ar, r.code(), enc[0..n])));
        const e = (try emptyAnswer(gpa, r.code(), enc)).?;
        defer gpa.free(e.payload);
        try testing.expectEqual(r.code() + 1, e.code);
        try testing.expectEqual(@as(u64, 77), (try decodeBytesResponse(ar, if (e.code == Code.byte_codes or e.code == Code.trie_nodes) e.payload else e.payload[0..e.payload.len])).id);
    }
    var pb: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, try decodeCompactPath(&pb, p1));
    try testing.expectEqual(@as(usize, 0), (try decodeCompactPath(&pb, p2)).len);
    try testing.expectError(error.BadMessage, decodeCompactPath(&pb, &.{0x20}));
}

test "snap: AccountRange / StorageRanges / ByteCodes encode-decode, slim accounts, malformed input" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const gpa = testing.allocator;
    const hashes = [_]Hash{ @splat(1), @splat(2), @splat(3) };
    const accounts = [_]Account{
        .{},
        .{ .nonce = 5, .balance = 1 << 100, .code_hash = @splat(7) },
        .{ .nonce = 1, .storage_root = @splat(8) },
    };
    const proof = [_][]const u8{ "node-a", "node-bb" };
    const enc = try encodeAccountRange(gpa, 5, &hashes, &accounts, &proof);
    defer gpa.free(enc);
    const d = try decodeAccountRange(ar, enc);
    try testing.expectEqual(@as(u64, 5), d.id);
    try testing.expectEqual(@as(usize, 3), d.hashes.len);
    for (accounts, d.accounts, d.leaves) |a, b, leaf| {
        try testing.expectEqual(a, b);
        var full: std.ArrayList(u8) = .empty;
        try fullAccount(&full, ar, a);
        try testing.expectEqualSlices(u8, full.items, leaf);
        try testing.expectEqual(a, try parseAccount(try rlp.decode(leaf)));
    }
    try testing.expectEqualStrings("node-bb", d.proof[1]);
    for (0..enc.len) |n| try testing.expect(std.meta.isError(decodeAccountRange(ar, enc[0..n])));

    const v1 = [_][]const u8{ &.{0x01}, &.{ 0x82, 0x01, 0x00 } };
    const lists = [_]SlotList{ .{ .hashes = @constCast(hashes[0..2]), .values = &v1 }, .{ .hashes = @constCast(hashes[0..0]), .values = &.{} } };
    const se = try encodeStorageRanges(gpa, 6, &lists, &proof);
    defer gpa.free(se);
    const sd = try decodeStorageRanges(ar, se);
    try testing.expectEqual(@as(usize, 2), sd.slots.len);
    try testing.expectEqual(@as(u256, 1), try slotValue(sd.slots[0].values[0]));
    try testing.expectEqual(@as(u256, 256), try slotValue(sd.slots[0].values[1]));
    try testing.expectError(error.BadMessage, slotValue(&.{0x80}));
    try testing.expectError(error.BadMessage, slotValue(&.{ 0x82, 0x00, 0x01 }));
    for (0..se.len) |n| try testing.expect(std.meta.isError(decodeStorageRanges(ar, se[0..n])));

    const codes = [_][]const u8{ "", "\x60\x00" };
    const ce = try encodeBytesResponse(gpa, 9, &codes);
    defer gpa.free(ce);
    const cd = try decodeBytesResponse(ar, ce);
    try testing.expectEqual(@as(usize, 2), cd.items.len);
    try testing.expectEqualSlices(u8, "\x60\x00", cd.items[1]);
    // Bad account bodies: 31-byte root, 5 fields.
    try testing.expectError(error.BadMessage, parseAccount(try rlp.decode(&[_]u8{ 0xc5, 0x80, 0x80, 0x80, 0x80, 0x80 })));
}
