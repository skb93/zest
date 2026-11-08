//! eth/68 + eth/69 block download messages (devp2p caps/eth.md) and the checks zest applies to
//! every response before keeping it:
//!
//!   GetBlockHeaders (0x03) [request-id, [origin (number | hash), limit, skip, reverse]]
//!   BlockHeaders    (0x04) [request-id, [header₁, ...]]
//!   GetBlockBodies  (0x05) [request-id, [hash₁, ...]]
//!   BlockBodies     (0x06) [request-id, [[txs, ommers, withdrawals?], ...]]
//!
//! Headers: canonical RLP, count ≤ limit, numbers follow origin/skip/reverse, a hash origin is
//! the first header's hash, and with skip 0 each header links to its neighbour by parent hash.
//! Bodies: transactions root, ommers hash and withdrawals root recomputed against the header.
//! Header layouts are recognised by field count (15 Frontier … 21 Prague), so this works on
//! any post-London chain without the full `chain/block.zig` decoder (which is Prague-only).

const std = @import("std");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const keccak = @import("../keccak.zig").hash;
const Allocator = std.mem.Allocator;

/// Message codes relative to the eth capability offset.
pub const Code = struct {
    pub const status = 0x00;
    pub const new_block_hashes = 0x01;
    pub const transactions = 0x02;
    pub const get_block_headers = 0x03;
    pub const block_headers = 0x04;
    pub const get_block_bodies = 0x05;
    pub const block_bodies = 0x06;
    pub const new_block = 0x07;
    pub const new_pooled_transaction_hashes = 0x08;
    pub const get_pooled_transactions = 0x09;
    pub const pooled_transactions = 0x0a;
    pub const get_receipts = 0x0f;
    pub const receipts = 0x10;
    /// eth/69
    pub const block_range_update = 0x11;
};

/// Serving limits used by go-ethereum and reth; requests stay within them.
pub const max_headers = 1024;
pub const max_bodies = 1024;
/// Soft response size limit (eth.md: ~2 MiB).
pub const soft_response_limit = 2 << 20;

pub const Error = error{ BadMessage, BadHeader, BadBody, TooMany, WrongNumber, WrongHash, BrokenChain, RootMismatch } || Allocator.Error;

pub const Origin = union(enum) { number: u64, hash: [32]u8 };

pub const HeadersRequest = struct {
    origin: Origin,
    limit: u64,
    skip: u64 = 0,
    reverse: bool = false,
};

fn bad(_: anyerror) Error {
    return error.BadMessage;
}

fn next(it: *rlp.Iterator) Error!rlp.Item {
    return (it.next() catch |e| return bad(e)) orelse error.BadMessage;
}

pub fn encodeGetBlockHeaders(gpa: Allocator, id: u64, req: HeadersRequest) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    const q = try rlp.beginList(&out, gpa);
    switch (req.origin) {
        .number => |n| try rlp.appendUint(&out, gpa, n),
        .hash => |h| try rlp.appendBytes(&out, gpa, &h),
    }
    try rlp.appendUint(&out, gpa, req.limit);
    try rlp.appendUint(&out, gpa, req.skip);
    try rlp.appendUint(&out, gpa, @as(u8, @intFromBool(req.reverse)));
    rlp.endList(&out, q);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

pub fn decodeGetBlockHeaders(payload: []const u8) Error!struct { id: u64, req: HeadersRequest } {
    const top = rlp.decode(payload) catch |e| return bad(e);
    var it = top.list() catch |e| return bad(e);
    const id = (try next(&it)).uint(u64) catch |e| return bad(e);
    var q = (try next(&it)).list() catch |e| return bad(e);
    const o = try next(&q);
    const ob = o.bytes() catch |e| return bad(e);
    const origin: Origin = if (ob.len == 32) .{ .hash = ob[0..32].* } else .{ .number = o.uint(u64) catch |e| return bad(e) };
    const limit = (try next(&q)).uint(u64) catch |e| return bad(e);
    const skip = (try next(&q)).uint(u64) catch |e| return bad(e);
    const rev = (try next(&q)).uint(u8) catch |e| return bad(e);
    if (rev > 1) return error.BadMessage;
    return .{ .id = id, .req = .{ .origin = origin, .limit = limit, .skip = skip, .reverse = rev == 1 } };
}

pub fn encodeGetBlockBodies(gpa: Allocator, id: u64, hashes: []const [32]u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    const l = try rlp.beginList(&out, gpa);
    for (hashes) |h| try rlp.appendBytes(&out, gpa, &h);
    rlp.endList(&out, l);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

/// `[request-id, [item, ...]]` with already-encoded items (BlockHeaders, BlockBodies, and the
/// empty answers zest gives to requests it cannot serve).
pub fn encodeResponse(gpa: Allocator, id: u64, items: []const []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    const l = try rlp.beginList(&out, gpa);
    for (items) |x| try out.appendSlice(gpa, x);
    rlp.endList(&out, l);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

/// The request id of any `[request-id, ...]` message (also used to answer requests).
pub fn requestId(payload: []const u8) Error!u64 {
    const top = rlp.decode(payload) catch |e| return bad(e);
    var it = top.list() catch |e| return bad(e);
    return (try next(&it)).uint(u64) catch |e| bad(e);
}

/// `[request-id, [items...]]` → id and an iterator over the items. Fully validated RLP.
pub fn decodeResponse(payload: []const u8) Error!struct { id: u64, items: rlp.Iterator, count: usize } {
    const top = rlp.validate(payload) catch |e| return bad(e);
    var it = top.list() catch |e| return bad(e);
    const id = (try next(&it)).uint(u64) catch |e| return bad(e);
    const items = (try next(&it)).list() catch |e| return bad(e);
    return .{ .id = id, .items = items, .count = items.count() catch |e| return bad(e) };
}

/// The header fields the download checks need.
pub const Header = struct {
    raw: []const u8,
    hash: [32]u8,
    parent_hash: [32]u8,
    ommers_hash: [32]u8,
    transactions_root: [32]u8,
    number: u64,
    timestamp: u64,
    /// Bounds the transaction count of the body (every tx costs ≥ 21000 gas). Headers built
    /// by hand (tests) may leave the default: no bound.
    gas_limit: u64 = std.math.maxInt(u64),
    /// Shanghai+ (≥ 17 fields).
    withdrawals_root: ?[32]u8,
    fields: u8,
};

fn hash32(item: rlp.Item) Error![32]u8 {
    const b = item.bytes() catch return error.BadHeader;
    if (b.len != 32) return error.BadHeader;
    return b[0..32].*;
}

/// Parse a header item (15..21 fields, canonical RLP, fixed-size fields checked).
pub fn parseHeader(item: rlp.Item) Error!Header {
    _ = rlp.validate(item.raw) catch return error.BadHeader;
    var it = item.list() catch return error.BadHeader;
    var f: [21]rlp.Item = undefined;
    var n: usize = 0;
    while (it.next() catch return error.BadHeader) |x| {
        if (n == f.len) return error.BadHeader;
        f[n] = x;
        n += 1;
    }
    if (n < 15) return error.BadHeader;
    const sizes = [_]usize{ 32, 32, 20, 32, 32, 32, 256 };
    for (sizes, 0..) |sz, i| {
        const b = f[i].bytes() catch return error.BadHeader;
        if (b.len != sz) return error.BadHeader;
    }
    for ([_]usize{ 7, 8, 9, 10, 11 }) |i| _ = f[i].uint(u256) catch return error.BadHeader;
    _ = f[12].bytes() catch return error.BadHeader; // extraData (fuzzing: a list was accepted)
    _ = try hash32(f[13]);
    if ((f[14].bytes() catch return error.BadHeader).len != 8) return error.BadHeader;
    // Later forks' fields, typed as go-ethereum decodes them: baseFee (London), withdrawalsRoot
    // (Shanghai, below), blobGasUsed + excessBlobGas (Cancun), parentBeaconRoot, requestsHash.
    if (n > 15) _ = f[15].uint(u256) catch return error.BadHeader;
    for (@min(n, 17)..@min(n, 19)) |i| _ = f[i].uint(u64) catch return error.BadHeader;
    for (@min(n, 19)..n) |i| _ = try hash32(f[i]);
    return .{
        .raw = item.raw,
        .hash = keccak(item.raw),
        .parent_hash = try hash32(f[0]),
        .ommers_hash = try hash32(f[1]),
        .transactions_root = try hash32(f[4]),
        .number = f[8].uint(u64) catch return error.BadHeader,
        .timestamp = f[11].uint(u64) catch return error.BadHeader,
        .gas_limit = f[9].uint(u64) catch return error.BadHeader,
        .withdrawals_root = if (n >= 17) try hash32(f[16]) else null,
        .fields = @intCast(n),
    };
}

/// Check a BlockHeaders answer against its request (headers already parsed, in order).
/// `fewer` answers are allowed (peers may truncate); an empty answer is allowed too.
pub fn verifyHeaders(req: HeadersRequest, hs: []const Header) Error!void {
    if (hs.len > req.limit) return error.TooMany;
    if (hs.len == 0) return;
    const start: u64 = switch (req.origin) {
        .number => |n| n,
        .hash => |h| blk: {
            if (!std.mem.eql(u8, &h, &hs[0].hash)) return error.WrongHash;
            break :blk hs[0].number;
        },
    };
    const step = std.math.add(u64, req.skip, 1) catch return error.BadMessage;
    for (hs, 0..) |h, i| {
        const off = std.math.mul(u64, i, step) catch return error.WrongNumber;
        const want = if (req.reverse) std.math.sub(u64, start, off) catch return error.WrongNumber else std.math.add(u64, start, off) catch return error.WrongNumber;
        if (h.number != want) return error.WrongNumber;
        if (req.skip == 0 and i > 0) {
            const child, const parent = if (req.reverse) .{ hs[i - 1], h } else .{ h, hs[i - 1] };
            if (!std.mem.eql(u8, &child.parent_hash, &parent.hash)) return error.BrokenChain;
        }
    }
}

pub const BodyInfo = struct { txs: usize, withdrawals: usize };

/// Check one BlockBodies element against its header: transactions root, ommers hash, and
/// withdrawals root (present iff the header has one).
pub fn verifyBody(gpa: Allocator, h: *const Header, body: rlp.Item) Error!BodyInfo {
    var it = body.list() catch return error.BadBody;
    const txs = (it.next() catch return error.BadBody) orelse return error.BadBody;
    const ommers = (it.next() catch return error.BadBody) orelse return error.BadBody;
    const ws = it.next() catch return error.BadBody;
    if ((it.next() catch return error.BadBody) != null) return error.BadBody;

    var tx_vals: std.ArrayList([]const u8) = .empty;
    defer tx_vals.deinit(gpa);
    var tit = txs.list() catch return error.BadBody;
    // Resource limit (fuzzing: a body of 16 MiB of empty lists — "legacy txs" to the root check —
    // made the transactions trie of ~16M entries, GBs of memory): at most gas_limit / 21000 txs.
    if ((tit.count() catch return error.BadBody) > h.gas_limit / 21_000) return error.BadBody;
    while (tit.next() catch return error.BadBody) |t| {
        // A typed transaction is a byte string (type ‖ payload): the trie value is its content.
        // A legacy one is a list: the trie value is its encoding. An empty string would be an
        // empty trie value — i.e. no entry — so appending empty "transactions" left the root
        // unchanged and the padded body verified (fuzz finding); a type byte ≥ 0x7f is no
        // typed transaction (EIP-2718).
        if (t.kind == .bytes and (t.payload.len < 2 or t.payload[0] >= 0x7f)) return error.BadBody;
        try tx_vals.append(gpa, if (t.kind == .bytes) t.payload else t.raw);
    }
    const tx_root = trie.orderedRoot(gpa, tx_vals.items) catch return error.OutOfMemory;
    if (!std.mem.eql(u8, &tx_root, &h.transactions_root)) return error.RootMismatch;
    if (ommers.kind != .list) return error.BadBody;
    if (!std.mem.eql(u8, &keccak(ommers.raw), &h.ommers_hash)) return error.RootMismatch;

    var nw: usize = 0;
    if (h.withdrawals_root) |want| {
        const w = ws orelse return error.BadBody;
        var w_vals: std.ArrayList([]const u8) = .empty;
        defer w_vals.deinit(gpa);
        var wit = w.list() catch return error.BadBody;
        while (wit.next() catch return error.BadBody) |x| {
            if (x.kind != .list) return error.BadBody;
            // [index, validator, address, amount]: also bounds the entry count by size (≥ 25 bytes each).
            if (((x.list() catch return error.BadBody).count() catch return error.BadBody) != 4) return error.BadBody;
            try w_vals.append(gpa, x.raw);
        }
        nw = w_vals.items.len;
        const got = trie.orderedRoot(gpa, w_vals.items) catch return error.OutOfMemory;
        if (!std.mem.eql(u8, &got, &want)) return error.RootMismatch;
    } else if (ws != null) return error.BadBody;
    return .{ .txs = tx_vals.items.len, .withdrawals = nw };
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig");

const empty_trie = hex.bytes(32, "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
const empty_ommers = hex.bytes(32, "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

/// Test helper: a synthetic 20-field (Cancun) header.
pub fn makeHeader(ar: Allocator, parent: [32]u8, number: u64, tx_root: [32]u8, w_root: [32]u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    try rlp.appendBytes(&out, ar, &parent);
    try rlp.appendBytes(&out, ar, &empty_ommers);
    try rlp.appendBytes(&out, ar, &@as([20]u8, @splat(0)));
    try rlp.appendBytes(&out, ar, &@as([32]u8, @splat(7)));
    try rlp.appendBytes(&out, ar, &tx_root);
    try rlp.appendBytes(&out, ar, &empty_trie);
    try rlp.appendBytes(&out, ar, &@as([256]u8, @splat(0)));
    try rlp.appendUint(&out, ar, @as(u64, 0));
    try rlp.appendUint(&out, ar, number);
    try rlp.appendUint(&out, ar, @as(u64, 30_000_000));
    try rlp.appendUint(&out, ar, @as(u64, 0));
    try rlp.appendUint(&out, ar, 1_700_000_000 + 12 * number);
    try rlp.appendBytes(&out, ar, "zest");
    try rlp.appendBytes(&out, ar, &@as([32]u8, @splat(0)));
    try rlp.appendBytes(&out, ar, &@as([8]u8, @splat(0)));
    try rlp.appendUint(&out, ar, @as(u64, 7));
    try rlp.appendBytes(&out, ar, &w_root);
    try rlp.appendUint(&out, ar, @as(u64, 0));
    try rlp.appendUint(&out, ar, @as(u64, 0));
    try rlp.appendBytes(&out, ar, &@as([32]u8, @splat(0)));
    rlp.endList(&out, m);
    return out.items;
}

fn chain(ar: Allocator, n: usize) ![]Header {
    const hs = try ar.alloc(Header, n);
    var parent: [32]u8 = @splat(0);
    for (hs, 0..) |*h, i| {
        h.* = try parseHeader(try rlp.decode(try makeHeader(ar, parent, i, empty_trie, empty_trie)));
        parent = h.hash;
    }
    return hs;
}

test "GetBlockHeaders / GetBlockBodies / responses round trip" {
    const gpa = testing.allocator;
    const reqs = [_]HeadersRequest{
        .{ .origin = .{ .number = 0 }, .limit = 192 },
        .{ .origin = .{ .number = 1_000 }, .limit = 5, .skip = 9, .reverse = true },
        .{ .origin = .{ .hash = @splat(0xaa) }, .limit = 1 },
    };
    for (reqs, 0..) |r, i| {
        const e = try encodeGetBlockHeaders(gpa, 77 + i, r);
        defer gpa.free(e);
        const d = try decodeGetBlockHeaders(e);
        try testing.expectEqual(@as(u64, 77 + i), d.id);
        try testing.expectEqualDeep(r, d.req);
        try testing.expectEqual(@as(u64, 77 + i), try requestId(e));
    }
    const hashes = [_][32]u8{ @splat(1), @splat(2) };
    const b = try encodeGetBlockBodies(gpa, 9, &hashes);
    defer gpa.free(b);
    const d = try decodeResponse(b);
    try testing.expectEqual(@as(u64, 9), d.id);
    try testing.expectEqual(@as(usize, 2), d.count);
    const empty = try encodeResponse(gpa, 5, &.{});
    defer gpa.free(empty);
    try testing.expectEqualSlices(u8, &.{ 0xc2, 0x05, 0xc0 }, empty);
}

test "header chain checks: forward, reverse, skip, by hash; mutations rejected" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const hs = try chain(ar, 20);
    try verifyHeaders(.{ .origin = .{ .number = 0 }, .limit = 20 }, hs);
    try verifyHeaders(.{ .origin = .{ .number = 0 }, .limit = 25 }, hs); // short answer ok
    try verifyHeaders(.{ .origin = .{ .hash = hs[0].hash }, .limit = 20 }, hs);
    try testing.expectError(error.TooMany, verifyHeaders(.{ .origin = .{ .number = 0 }, .limit = 19 }, hs));
    try testing.expectError(error.WrongNumber, verifyHeaders(.{ .origin = .{ .number = 1 }, .limit = 20 }, hs));
    try testing.expectError(error.WrongHash, verifyHeaders(.{ .origin = .{ .hash = hs[1].hash }, .limit = 20 }, hs));
    // reverse
    var rev: [20]Header = undefined;
    for (&rev, 0..) |*r, i| r.* = hs[19 - i];
    try verifyHeaders(.{ .origin = .{ .number = 19 }, .limit = 20, .reverse = true }, &rev);
    try testing.expectError(error.WrongNumber, verifyHeaders(.{ .origin = .{ .number = 0 }, .limit = 20 }, &rev));
    // skip 4 reverse: 19, 14, 9, 4
    const sk = [_]Header{ hs[19], hs[14], hs[9], hs[4] };
    try verifyHeaders(.{ .origin = .{ .number = 19 }, .limit = 4, .skip = 4, .reverse = true }, &sk);
    try testing.expectError(error.WrongNumber, verifyHeaders(.{ .origin = .{ .number = 19 }, .limit = 4, .skip = 3, .reverse = true }, &sk));
    // A header from another chain at the right height breaks the parent link.
    var forked = try ar.dupe(Header, hs);
    forked[10] = try parseHeader(try rlp.decode(try makeHeader(ar, @splat(0xee), 10, empty_trie, empty_trie)));
    try testing.expectError(error.BrokenChain, verifyHeaders(.{ .origin = .{ .number = 0 }, .limit = 20 }, forked));
    // Malformed headers.
    const raw = try makeHeader(ar, @splat(0), 1, empty_trie, empty_trie);
    try testing.expectError(error.BadHeader, parseHeader(.{ .kind = .list, .payload = raw[3..100], .raw = raw[0..100] }));
    // Fuzz regression: fields of the wrong RLP kind (extraData, baseFee as lists) were accepted.
    _ = try parseHeader(try rlp.decode(raw));
    const extra = std.mem.indexOf(u8, raw, "\x84zest").?;
    raw[extra] = 0xc4; // extraData = list of four single bytes
    try testing.expectError(error.BadHeader, parseHeader(try rlp.decode(raw)));
    raw[extra] = 0x84;
    const base_fee = std.mem.indexOf(u8, raw, "\x88\x00\x00\x00\x00\x00\x00\x00\x00\x07").? + 9;
    raw[base_fee] = 0xc0; // baseFee = []
    try testing.expectError(error.BadHeader, parseHeader(try rlp.decode(raw)));
}

test "body roots: transactions, ommers, withdrawals; mutations rejected" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    // One typed tx (opaque bytes 0x02 ‖ rlp), one legacy-shaped list, two withdrawals.
    var body: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&body, ar);
    const tm = try rlp.beginList(&body, ar);
    const typed = [_]u8{ 0x02, 0xc3, 0x01, 0x02, 0x03 };
    try rlp.appendBytes(&body, ar, &typed);
    const legacy = [_]u8{ 0xc4, 0x01, 0x02, 0x03, 0x04 };
    try body.appendSlice(ar, &legacy);
    rlp.endList(&body, tm);
    try rlp.appendListHeader(&body, ar, 0); // ommers
    const wm = try rlp.beginList(&body, ar);
    var w_raw: [2][]const u8 = undefined;
    for (0..2) |i| {
        const at = body.items.len;
        const one = try rlp.beginList(&body, ar);
        try rlp.appendUint(&body, ar, @as(u64, i));
        try rlp.appendUint(&body, ar, @as(u64, 100 + i));
        try rlp.appendBytes(&body, ar, &@as([20]u8, @splat(0x42)));
        try rlp.appendUint(&body, ar, @as(u64, 32_000_000_000));
        rlp.endList(&body, one);
        w_raw[i] = try ar.dupe(u8, body.items[at..]);
    }
    rlp.endList(&body, wm);
    rlp.endList(&body, m);
    const tx_root = try trie.orderedRoot(ar, &.{ &typed, &legacy });
    const w_root = try trie.orderedRoot(ar, &w_raw);
    const h = try parseHeader(try rlp.decode(try makeHeader(ar, @splat(0), 1, tx_root, w_root)));
    const info = try verifyBody(ar, &h, try rlp.decode(body.items));
    try testing.expectEqual(@as(usize, 2), info.txs);
    try testing.expectEqual(@as(usize, 2), info.withdrawals);
    // Flip any single byte of the body: rejected (malformed or a root mismatch).
    const buf = try ar.dupe(u8, body.items);
    var rejected: usize = 0;
    for (0..buf.len) |i| {
        buf[i] ^= 0x01;
        if (rlp.decode(buf)) |it| {
            if (verifyBody(ar, &h, it)) |_| {} else |_| rejected += 1;
        } else |_| rejected += 1;
        buf[i] ^= 0x01;
    }
    try testing.expectEqual(buf.len, rejected);
    // Wrong header roots.
    const h2 = try parseHeader(try rlp.decode(try makeHeader(ar, @splat(0), 1, empty_trie, w_root)));
    try testing.expectError(error.RootMismatch, verifyBody(ar, &h2, try rlp.decode(body.items)));
    const h3 = try parseHeader(try rlp.decode(try makeHeader(ar, @splat(0), 1, tx_root, empty_trie)));
    try testing.expectError(error.RootMismatch, verifyBody(ar, &h3, try rlp.decode(body.items)));
    // Missing withdrawals list when the header has a root.
    try testing.expectError(error.BadBody, verifyBody(ar, &h2, try rlp.decode(&[_]u8{ 0xc2, 0xc0, 0xc0 })));
    // A withdrawals list when the header (pre-Shanghai, 16 fields) has none.
    var pre = h2;
    pre.withdrawals_root = null;
    try testing.expectError(error.BadBody, verifyBody(ar, &pre, try rlp.decode(&[_]u8{ 0xc3, 0xc0, 0xc0, 0xc0 })));
    _ = try verifyBody(ar, &pre, try rlp.decode(&[_]u8{ 0xc2, 0xc0, 0xc0 }));
    // Fuzz regression: an empty string appended to the transactions is an empty trie value
    // (no entry), so the root did not change and the padded body verified.
    for ([_][]const u8{ &.{0x80}, &.{0x02}, &.{ 0x82, 0x7f, 0xc0 } }) |junk| {
        var padded: std.ArrayList(u8) = .empty;
        const pm = try rlp.beginList(&padded, ar);
        const ptm = try rlp.beginList(&padded, ar);
        try rlp.appendBytes(&padded, ar, &typed);
        try padded.appendSlice(ar, &legacy);
        try padded.appendSlice(ar, junk);
        rlp.endList(&padded, ptm);
        try rlp.appendListHeader(&padded, ar, 0);
        const pwm = try rlp.beginList(&padded, ar);
        for (w_raw) |w| try padded.appendSlice(ar, w);
        rlp.endList(&padded, pwm);
        rlp.endList(&padded, pm);
        try testing.expectError(error.BadBody, verifyBody(ar, &h, try rlp.decode(padded.items)));
    }
}
