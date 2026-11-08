//! Serving block data to peers (eth/68 + eth/69): GetBlockHeaders, GetBlockBodies and
//! GetReceipts answered from a `Provider` (the chain database in a node — `sync/chainstore.zig`
//! — or an in-memory chain in tests), plus what we announce about ourselves (Status head,
//! eth/69 BlockRangeUpdate).
//!
//! Limits (go-ethereum / reth serving defaults):
//!   * at most `max_headers` (1024) headers, `max_bodies` (1024) bodies, `max_receipts` (1024)
//!     blocks of receipts per answer, whatever the request asks for;
//!   * a soft byte limit (`soft_bytes`, 2 MiB): items are added while the answer is below it
//!     (so one item may cross it, as in geth);
//!   * at most `max_request_items` (4096) hashes are even looked at in a bodies / receipts
//!     request (a 1 MB request of hashes is answered from its first 1024 anyway).
//! Semantics:
//!   * headers by number: origin, origin ± (skip+1), … on the canonical chain, stopping at the
//!     first number we do not have (above our head, below block 0, u64 overflow);
//!   * headers by hash: the header with that hash (canonical or not); the walk continues by
//!     number only if that header is canonical. Unknown hash → empty answer;
//!   * bodies / receipts: in request order, stopping at the first hash we do not have (the
//!     answer is a prefix of the request, which is what requesters can map back without
//!     guessing — reth does the same; geth skips unknown hashes);
//!   * receipts: eth/68 = consensus encodings (typed: `type ‖ rlp`, as a byte string); eth/69
//!     (EIP-7642) = `[tx-type, post-state-or-status, cumulative-gas, logs]` (no bloom).
//! A malformed request is `error.BadRequest` (the session disconnects with protocol_breach).

const std = @import("std");
const rlp = @import("../rlp.zig");
const eth = @import("eth.zig");
const Allocator = std.mem.Allocator;

pub const max_headers = eth.max_headers;
pub const max_bodies = eth.max_bodies;
pub const max_receipts = 1024;
pub const soft_bytes = eth.soft_response_limit;
pub const max_request_items = 4096;

pub const Limits = struct {
    headers: u64 = max_headers,
    bodies: usize = max_bodies,
    receipts: usize = max_receipts,
    bytes: usize = soft_bytes,
};

/// What we serve: blocks `earliest..number`, the head `number` / `hash` / `time`.
pub const Head = struct { earliest: u64, number: u64, hash: [32]u8, time: u64 };

/// One consistent read snapshot (one request). Slices stay valid until `end`.
pub const View = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        canonicalHash: *const fn (*anyopaque, number: u64) anyerror!?[32]u8,
        /// Header RLP by hash (any stored block).
        header: *const fn (*anyopaque, hash: *const [32]u8) anyerror!?[]const u8,
        /// The eth BlockBodies entry `[txs, ommers, withdrawals?]`.
        body: *const fn (*anyopaque, hash: *const [32]u8) anyerror!?[]const u8,
        /// The eth/68 Receipts entry: list of consensus receipt encodings.
        receipts: *const fn (*anyopaque, hash: *const [32]u8) anyerror!?[]const u8,
        end: *const fn (*anyopaque) void,
    };

    pub fn canonicalHash(v: View, n: u64) !?[32]u8 {
        return v.vt.canonicalHash(v.ptr, n);
    }
    pub fn header(v: View, h: *const [32]u8) !?[]const u8 {
        return v.vt.header(v.ptr, h);
    }
    pub fn body(v: View, h: *const [32]u8) !?[]const u8 {
        return v.vt.body(v.ptr, h);
    }
    pub fn receipts(v: View, h: *const [32]u8) !?[]const u8 {
        return v.vt.receipts(v.ptr, h);
    }
    pub fn end(v: View) void {
        v.vt.end(v.ptr);
    }
};

/// Shared by every session thread: must be thread-safe.
pub const Provider = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        /// Null: nothing to serve yet.
        head: *const fn (*anyopaque) ?Head,
        begin: *const fn (*anyopaque) anyerror!View,
    };

    pub fn head(p: Provider) ?Head {
        return p.vt.head(p.ptr);
    }
    pub fn begin(p: Provider) !View {
        return p.vt.begin(p.ptr);
    }
};

pub const Answer = struct {
    /// eth message code of the answer (relative to the eth offset).
    code: u64,
    /// `[request-id, [...]]` (caller frees with the allocator given to `answer`).
    payload: []u8,
    items: usize,
};

pub const Error = error{BadRequest} || Allocator.Error;

/// Answer a request with eth code `code` (relative), or null if it is not one we serve.
/// `eth_version` picks the receipt layout.
pub fn answer(gpa: Allocator, p: Provider, eth_version: u64, code: u64, payload: []const u8, lim: Limits) !?Answer {
    switch (code) {
        eth.Code.get_block_headers, eth.Code.get_block_bodies, eth.Code.get_receipts => {},
        else => return null,
    }
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const v = try p.begin();
    defer v.end();
    var items: std.ArrayList([]const u8) = .empty;
    var id: u64 = undefined;
    const out_code: u64 = switch (code) {
        eth.Code.get_block_headers => blk: {
            const q = eth.decodeGetBlockHeaders(payload) catch return error.BadRequest;
            id = q.id;
            try headers(ar, v, q.req, lim, &items);
            break :blk eth.Code.block_headers;
        },
        eth.Code.get_block_bodies => blk: {
            var hashes: [max_request_items][32]u8 = undefined;
            const hs = try requestHashes(payload, &id, &hashes);
            try bodies(ar, v, hs, lim, &items);
            break :blk eth.Code.block_bodies;
        },
        else => blk: {
            var hashes: [max_request_items][32]u8 = undefined;
            const hs = try requestHashes(payload, &id, &hashes);
            try receipts(ar, v, hs, eth_version, lim, &items);
            break :blk eth.Code.receipts;
        },
    };
    return .{ .code = out_code, .payload = try eth.encodeResponse(gpa, id, items.items), .items = items.items.len };
}

/// `[request-id, [hash₁, …]]`: the first `max_request_items` hashes.
fn requestHashes(payload: []const u8, id: *u64, buf: *[max_request_items][32]u8) Error![]const [32]u8 {
    var d = eth.decodeResponse(payload) catch return error.BadRequest;
    id.* = d.id;
    var n: usize = 0;
    while (n < buf.len) {
        const x = (d.items.next() catch return error.BadRequest) orelse break;
        const b = x.bytes() catch return error.BadRequest;
        if (b.len != 32) return error.BadRequest;
        buf[n] = b[0..32].*;
        n += 1;
    }
    return buf[0..n];
}

fn headerNumber(raw: []const u8) ?u64 {
    const h = eth.parseHeader(rlp.decode(raw) catch return null) catch return null;
    return h.number;
}

/// GetBlockHeaders → the header RLPs to send (slices into the view / `ar`).
pub fn headers(ar: Allocator, v: View, req: eth.HeadersRequest, lim: Limits, out: *std.ArrayList([]const u8)) !void {
    const limit = @min(req.limit, lim.headers);
    if (limit == 0) return;
    var bytes: usize = 0;
    var first: u64 = undefined;
    switch (req.origin) {
        .number => |n| first = n,
        .hash => |h| {
            const raw = try v.header(&h) orelse return;
            const n = headerNumber(raw) orelse return;
            try out.append(ar, raw);
            bytes += raw.len;
            // Continue by number only along the canonical chain.
            const c = try v.canonicalHash(n) orelse return;
            if (!std.mem.eql(u8, &c, &h)) return;
            first = n;
        },
    }
    const step: ?u64 = std.math.add(u64, req.skip, 1) catch null;
    var i: u64 = if (req.origin == .hash) 1 else 0;
    while (i < limit and bytes < lim.bytes) : (i += 1) {
        const off = if (i == 0) 0 else std.math.mul(u64, i, step orelse break) catch break;
        const num = (if (req.reverse) std.math.sub(u64, first, off) else std.math.add(u64, first, off)) catch break;
        const hash = try v.canonicalHash(num) orelse break;
        const raw = try v.header(&hash) orelse break;
        try out.append(ar, raw);
        bytes += raw.len;
    }
}

pub fn bodies(ar: Allocator, v: View, hashes: []const [32]u8, lim: Limits, out: *std.ArrayList([]const u8)) !void {
    var bytes: usize = 0;
    for (hashes[0..@min(hashes.len, lim.bodies)]) |*h| {
        if (bytes >= lim.bytes) break;
        const b = try v.body(h) orelse break;
        try out.append(ar, b);
        bytes += b.len;
    }
}

pub fn receipts(ar: Allocator, v: View, hashes: []const [32]u8, eth_version: u64, lim: Limits, out: *std.ArrayList([]const u8)) !void {
    var bytes: usize = 0;
    for (hashes[0..@min(hashes.len, lim.receipts)]) |*h| {
        if (bytes >= lim.bytes) break;
        const r = try v.receipts(h) orelse break;
        const item = if (eth_version >= 69) try receipts69(ar, r) else r;
        try out.append(ar, item);
        bytes += item.len;
    }
}

/// A block's eth/68 Receipts entry (list of consensus encodings) → the eth/69 one: each
/// receipt `[tx-type, status, cumulative-gas, logs]`.
pub fn receipts69(ar: Allocator, entry: []const u8) ![]const u8 {
    var it = try (try rlp.decode(entry)).list();
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    while (try it.next()) |item| {
        // Typed: a byte string `type ‖ rlp([status, gas, bloom, logs])`; legacy: the list.
        const ty: u8, const inner = if (item.kind == .bytes) blk: {
            if (item.payload.len < 2) return error.BadReceipt;
            break :blk .{ item.payload[0], try rlp.decode(item.payload[1..]) };
        } else .{ 0, item };
        var f = try inner.list();
        const status = (try f.next()) orelse return error.BadReceipt;
        const gas = (try f.next()) orelse return error.BadReceipt;
        _ = (try f.next()) orelse return error.BadReceipt; // bloom
        const logs = (try f.next()) orelse return error.BadReceipt;
        const r = try rlp.beginList(&out, ar);
        try rlp.appendUint(&out, ar, ty);
        try out.appendSlice(ar, status.raw);
        try out.appendSlice(ar, gas.raw);
        try out.appendSlice(ar, logs.raw);
        rlp.endList(&out, r);
    }
    rlp.endList(&out, m);
    return out.items;
}

/// eth/69 BlockRangeUpdate payload `[earliest, latest, latest-hash]`.
pub fn encodeRangeUpdate(gpa: Allocator, h: Head) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, h.earliest);
    try rlp.appendUint(&out, gpa, h.number);
    try rlp.appendBytes(&out, gpa, &h.hash);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------
// In-memory provider (tests): a canonical chain of block RLPs plus side headers.

pub const MemChain = struct {
    gpa: Allocator,
    arena: std.heap.ArenaAllocator,
    /// Canonical: header RLP, body entry, receipts entry per number.
    hdrs: std.ArrayList([]const u8) = .empty,
    hashes: std.ArrayList([32]u8) = .empty,
    bods: std.ArrayList([]const u8) = .empty,
    rcpts: std.ArrayList([]const u8) = .empty,
    /// Every header by hash (canonical and side) → index into `all`.
    by_hash: std.AutoHashMapUnmanaged([32]u8, struct { hdr: []const u8, body: []const u8, rcpt: []const u8 }) = .empty,
    mu: std.Io.Mutex = .init,

    pub fn init(gpa: Allocator) MemChain {
        return .{ .gpa = gpa, .arena = .init(gpa) };
    }
    pub fn deinit(self: *MemChain) void {
        self.by_hash.deinit(self.gpa);
        self.hdrs.deinit(self.gpa);
        self.hashes.deinit(self.gpa);
        self.bods.deinit(self.gpa);
        self.rcpts.deinit(self.gpa);
        self.arena.deinit();
    }

    /// Add a block: canonical (appended at the next number) or a side block.
    pub fn add(self: *MemChain, hdr: []const u8, body: []const u8, rcpt: []const u8, canonical: bool) !void {
        const ar = self.arena.allocator();
        const h = try ar.dupe(u8, hdr);
        const b = try ar.dupe(u8, body);
        const r = try ar.dupe(u8, rcpt);
        const hash = @import("../keccak.zig").hash(h);
        try self.by_hash.put(self.gpa, hash, .{ .hdr = h, .body = b, .rcpt = r });
        if (canonical) {
            try self.hdrs.append(self.gpa, h);
            try self.hashes.append(self.gpa, hash);
            try self.bods.append(self.gpa, b);
            try self.rcpts.append(self.gpa, r);
        }
    }

    pub fn provider(self: *MemChain) Provider {
        return .{ .ptr = self, .vt = &.{ .head = pHead, .begin = pBegin } };
    }

    fn pHead(p: *anyopaque) ?Head {
        const self: *MemChain = @ptrCast(@alignCast(p));
        const n = self.hashes.items.len;
        if (n == 0) return null;
        return .{ .earliest = 0, .number = n - 1, .hash = self.hashes.items[n - 1], .time = 0 };
    }
    fn pBegin(p: *anyopaque) anyerror!View {
        return .{ .ptr = p, .vt = &.{ .canonicalHash = vCanon, .header = vHeader, .body = vBody, .receipts = vRcpt, .end = vEnd } };
    }
    fn vCanon(p: *anyopaque, n: u64) anyerror!?[32]u8 {
        const self: *MemChain = @ptrCast(@alignCast(p));
        return if (n < self.hashes.items.len) self.hashes.items[@intCast(n)] else null;
    }
    fn vHeader(p: *anyopaque, h: *const [32]u8) anyerror!?[]const u8 {
        const self: *MemChain = @ptrCast(@alignCast(p));
        return if (self.by_hash.get(h.*)) |e| e.hdr else null;
    }
    fn vBody(p: *anyopaque, h: *const [32]u8) anyerror!?[]const u8 {
        const self: *MemChain = @ptrCast(@alignCast(p));
        return if (self.by_hash.get(h.*)) |e| e.body else null;
    }
    fn vRcpt(p: *anyopaque, h: *const [32]u8) anyerror!?[]const u8 {
        const self: *MemChain = @ptrCast(@alignCast(p));
        return if (self.by_hash.get(h.*)) |e| e.rcpt else null;
    }
    fn vEnd(_: *anyopaque) void {}
};

// ---------------------------------------------------------------------------

const testing = std.testing;
const keccak = @import("../keccak.zig").hash;

/// A chain 0..n-1 of eth.makeHeader headers; bodies = `[[], [], [w(i)]]` padded to `pad` bytes
/// of withdrawal address data; receipts: one legacy + one typed receipt per block.
fn testChain(mc: *MemChain, n: usize, pad: usize) ![][32]u8 {
    const ar = mc.arena.allocator();
    var parent: [32]u8 = @splat(0);
    const out = try ar.alloc([32]u8, n);
    for (0..n) |i| {
        var body: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&body, ar);
        try rlp.appendListHeader(&body, ar, 0);
        try rlp.appendListHeader(&body, ar, 0);
        const wl = try rlp.beginList(&body, ar);
        const pl = try ar.alloc(u8, pad);
        @memset(pl, @truncate(i));
        try rlp.appendBytes(&body, ar, pl);
        rlp.endList(&body, wl);
        rlp.endList(&body, m);
        const hdr = try eth.makeHeader(ar, parent, i, @splat(1), @splat(2));
        // Receipts: legacy [status, gas, bloom, logs] and type-2 bytes.
        var inner: std.ArrayList(u8) = .empty;
        const im = try rlp.beginList(&inner, ar);
        try rlp.appendUint(&inner, ar, @as(u64, 1));
        try rlp.appendUint(&inner, ar, @as(u64, 21000 + i));
        try rlp.appendBytes(&inner, ar, &@as([256]u8, @splat(0)));
        try rlp.appendListHeader(&inner, ar, 0);
        rlp.endList(&inner, im);
        var typed: std.ArrayList(u8) = .empty;
        try typed.append(ar, 0x02);
        try typed.appendSlice(ar, inner.items);
        var rc: std.ArrayList(u8) = .empty;
        const rm = try rlp.beginList(&rc, ar);
        try rc.appendSlice(ar, inner.items);
        try rlp.appendBytes(&rc, ar, typed.items);
        rlp.endList(&rc, rm);
        try mc.add(hdr, body.items, rc.items, true);
        parent = keccak(hdr);
        out[i] = parent;
    }
    return out;
}

fn numbersOf(payload: []const u8) ![]u64 {
    var d = try eth.decodeResponse(payload);
    const out = try testing.allocator.alloc(u64, d.count);
    for (out) |*o| o.* = (try eth.parseHeader((try d.items.next()).?)).number;
    return out;
}

fn askHeaders(p: Provider, req: eth.HeadersRequest, lim: Limits) ![]u64 {
    const q = try eth.encodeGetBlockHeaders(testing.allocator, 9, req);
    defer testing.allocator.free(q);
    const a = (try answer(testing.allocator, p, 69, eth.Code.get_block_headers, q, lim)).?;
    defer testing.allocator.free(a.payload);
    try testing.expectEqual(@as(u64, eth.Code.block_headers), a.code);
    try testing.expectEqual(@as(u64, 9), try eth.requestId(a.payload));
    return numbersOf(a.payload);
}

fn expectNums(want: []const u64, got: []u64) !void {
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u64, want, got);
}

test "serve headers: by number, skip, reverse, limits, unknown → empty" {
    var mc = MemChain.init(testing.allocator);
    defer mc.deinit();
    const hashes = try testChain(&mc, 2000, 8);
    const p = mc.provider();
    try expectNums(&.{ 0, 1, 2 }, try askHeaders(p, .{ .origin = .{ .number = 0 }, .limit = 3 }, .{}));
    try expectNums(&.{ 5, 8, 11, 14 }, try askHeaders(p, .{ .origin = .{ .number = 5 }, .limit = 4, .skip = 2 }, .{}));
    try expectNums(&.{ 10, 7, 4, 1 }, try askHeaders(p, .{ .origin = .{ .number = 10 }, .limit = 9, .skip = 2, .reverse = true }, .{}));
    try expectNums(&.{ 3, 2, 1, 0 }, try askHeaders(p, .{ .origin = .{ .number = 3 }, .limit = 10, .reverse = true }, .{}));
    // Above the head: stops (1998, 1999 exist).
    try expectNums(&.{ 1998, 1999 }, try askHeaders(p, .{ .origin = .{ .number = 1998 }, .limit = 10 }, .{}));
    try expectNums(&.{}, try askHeaders(p, .{ .origin = .{ .number = 2000 }, .limit = 10 }, .{}));
    try expectNums(&.{}, try askHeaders(p, .{ .origin = .{ .number = 0 }, .limit = 0 }, .{}));
    // Skip overflow / huge skip: only the origin.
    try expectNums(&.{7}, try askHeaders(p, .{ .origin = .{ .number = 7 }, .limit = 5, .skip = std.math.maxInt(u64) }, .{}));
    try expectNums(&.{7}, try askHeaders(p, .{ .origin = .{ .number = 7 }, .limit = 5, .skip = std.math.maxInt(u64) - 1 }, .{}));
    // Count limit: 1024 at most, whatever is asked.
    {
        const got = try askHeaders(p, .{ .origin = .{ .number = 0 }, .limit = 5000 }, .{});
        defer testing.allocator.free(got);
        try testing.expectEqual(@as(usize, max_headers), got.len);
        for (got, 0..) |n, i| try testing.expectEqual(@as(u64, i), n);
    }
    // Byte limit: items added while below it.
    {
        const one = mc.hdrs.items[0].len;
        const got = try askHeaders(p, .{ .origin = .{ .number = 0 }, .limit = 100 }, .{ .bytes = one * 10 + 1 });
        defer testing.allocator.free(got);
        try testing.expectEqual(@as(usize, 11), got.len);
    }
    // By hash: canonical → walk on; unknown → empty; side block → itself only.
    try expectNums(&.{ 100, 101, 102 }, try askHeaders(p, .{ .origin = .{ .hash = hashes[100] }, .limit = 3 }, .{}));
    try expectNums(&.{ 100, 98, 96 }, try askHeaders(p, .{ .origin = .{ .hash = hashes[100] }, .limit = 3, .skip = 1, .reverse = true }, .{}));
    try expectNums(&.{}, try askHeaders(p, .{ .origin = .{ .hash = @splat(0x77) }, .limit = 3 }, .{}));
    const side = try eth.makeHeader(mc.arena.allocator(), hashes[49], 50, @splat(9), @splat(9));
    try mc.add(side, "\xc3\xc0\xc0\xc0", "\xc0", false);
    try expectNums(&.{50}, try askHeaders(p, .{ .origin = .{ .hash = keccak(side) }, .limit = 3 }, .{}));
    // Every served header hashes to the canonical hash of its number.
    {
        const q = try eth.encodeGetBlockHeaders(testing.allocator, 1, .{ .origin = .{ .number = 300 }, .limit = 64, .skip = 3 });
        defer testing.allocator.free(q);
        const a = (try answer(testing.allocator, p, 68, eth.Code.get_block_headers, q, .{})).?;
        defer testing.allocator.free(a.payload);
        var d = try eth.decodeResponse(a.payload);
        var k: u64 = 0;
        while (try d.items.next()) |it| : (k += 1) {
            const h = try eth.parseHeader(it);
            try testing.expectEqual(300 + 4 * k, h.number);
            try testing.expectEqualSlices(u8, &hashes[@intCast(h.number)], &h.hash);
        }
        try testing.expectEqual(@as(u64, 64), k);
    }
    // Malformed request.
    try testing.expectError(error.BadRequest, answer(testing.allocator, p, 69, eth.Code.get_block_headers, "\xc3\x01\xc0\x01", .{}));
    // Not a request we serve.
    try testing.expect((try answer(testing.allocator, p, 69, eth.Code.get_pooled_transactions, "\xc2\x01\xc0", .{})) == null);
}

fn askHashes(p: Provider, code: u64, version: u64, hs: []const [32]u8, lim: Limits) !Answer {
    const q = try eth.encodeGetBlockBodies(testing.allocator, 5, hs);
    defer testing.allocator.free(q);
    return (try answer(testing.allocator, p, version, code, q, lim)).?;
}

test "serve bodies + receipts: order, unknown hash stops, limits, eth/69 receipt layout" {
    var mc = MemChain.init(testing.allocator);
    defer mc.deinit();
    const hashes = try testChain(&mc, 1500, 3000);
    const p = mc.provider();
    {
        const a = try askHashes(p, eth.Code.get_block_bodies, 69, &.{ hashes[3], hashes[1], hashes[2] }, .{});
        defer testing.allocator.free(a.payload);
        try testing.expectEqual(@as(u64, eth.Code.block_bodies), a.code);
        var d = try eth.decodeResponse(a.payload);
        try testing.expectEqual(@as(usize, 3), d.count);
        for ([_]usize{ 3, 1, 2 }) |i| try testing.expectEqualSlices(u8, mc.bods.items[i], (try d.items.next()).?.raw);
    }
    {
        // Unknown in the middle → prefix; unknown first → empty.
        const a = try askHashes(p, eth.Code.get_block_bodies, 69, &.{ hashes[3], @splat(0x55), hashes[2] }, .{});
        defer testing.allocator.free(a.payload);
        try testing.expectEqual(@as(usize, 1), a.items);
        const b = try askHashes(p, eth.Code.get_receipts, 68, &.{ @splat(0x55), hashes[2] }, .{});
        defer testing.allocator.free(b.payload);
        try testing.expectEqual(@as(usize, 0), b.items);
        try testing.expectEqual(@as(u64, eth.Code.receipts), b.code);
    }
    {
        // 1500 hashes: count limit 1024; byte limit: ~2 KB bodies → 2 MiB / 2 KB.
        const a = try askHashes(p, eth.Code.get_block_bodies, 69, hashes, .{ .bytes = std.math.maxInt(usize) });
        defer testing.allocator.free(a.payload);
        try testing.expectEqual(@as(usize, max_bodies), a.items);
        const b = try askHashes(p, eth.Code.get_block_bodies, 69, hashes, .{});
        defer testing.allocator.free(b.payload);
        const one = mc.bods.items[0].len;
        try testing.expectEqual((soft_bytes + one - 1) / one, b.items);
        try testing.expect(b.payload.len < soft_bytes + 2 * one);
    }
    {
        // Receipts: eth/68 = the stored entry; eth/69 = [type, status, gas, logs].
        const a = try askHashes(p, eth.Code.get_receipts, 68, &.{hashes[7]}, .{});
        defer testing.allocator.free(a.payload);
        var d = try eth.decodeResponse(a.payload);
        try testing.expectEqualSlices(u8, mc.rcpts.items[7], (try d.items.next()).?.raw);
        const b = try askHashes(p, eth.Code.get_receipts, 69, &.{hashes[7]}, .{});
        defer testing.allocator.free(b.payload);
        var e = try eth.decodeResponse(b.payload);
        var rs = try (try e.items.next()).?.list();
        for ([_]u8{ 0, 2 }) |ty| {
            var f = try (try rs.next()).?.list();
            try testing.expectEqual(@as(u64, ty), try (try f.next()).?.uint(u64));
            try testing.expectEqual(@as(u64, 1), try (try f.next()).?.uint(u64));
            try testing.expectEqual(@as(u64, 21007), try (try f.next()).?.uint(u64));
            try testing.expectEqual(@as(usize, 0), try (try (try f.next()).?.list()).count());
            try testing.expect((try f.next()) == null);
        }
        try testing.expect((try rs.next()) == null);
    }
    // Malformed: a 31-byte "hash".
    try testing.expectError(error.BadRequest, answer(testing.allocator, p, 69, eth.Code.get_block_bodies, "\xe2\x01\xe0\x9f" ++ &@as([31]u8, @splat(0)), .{}));
    // Range update payload.
    const ru = try encodeRangeUpdate(testing.allocator, .{ .earliest = 0, .number = 1499, .hash = hashes[1499], .time = 0 });
    defer testing.allocator.free(ru);
    var it = try (try rlp.decode(ru)).list();
    try testing.expectEqual(@as(u64, 0), try (try it.next()).?.uint(u64));
    try testing.expectEqual(@as(u64, 1499), try (try it.next()).?.uint(u64));
    try testing.expectEqualSlices(u8, &hashes[1499], try (try it.next()).?.bytes());
}
