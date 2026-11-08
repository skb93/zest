//! Receipts and transaction lookup for the user RPC, behind a small interface
//! so the store can move from memory to the chain database (`db/chaindb.zig`)
//! without touching the RPC methods.
//!
//! `ChainData` (a type-erased pointer + vtable). Receipts are the consensus
//! encodings (`type ‖ rlp([status, cumulativeGas, bloom, logs])`, what
//! `blk.execute` leaves in `State.last_receipts` and what `chaindb` stores),
//! decoded on demand by `decodeReceipt`:
//!   * `putBlock(block, receipts)` — called by the importer (`engine.Node`,
//!     newPayload VALID) once per executed block, side chains included;
//!     `receipts[i]` belongs to `block.txs[i]`. Blocks are never removed
//!     (reorgs only move the canonical chain, which the caller tracks).
//!   * `receipts(ar, block_hash)` — the block's receipts, or null if the block
//!     was not executed by this node (or its receipts were pruned). The base /
//!     genesis block has none; callers treat a block without txs as empty.
//!   * `txLocations(ar, tx_hash)` — the (block hash, index) pairs that hold the
//!     transaction; more than one only when side chains include the same tx.
//!     The caller picks the one on the canonical chain.
//! Headers, bodies and the head come from the block tree.
//!
//! Implementations: `Mem` (in memory: slices into the importer's per-block
//! arenas, nothing copied) and `ChainDb` (over a `chaindb.Reader`: receipts
//! and the canonical tx index of the persisted tree; `putBlock` is a no-op
//! because `Tree.commitBlock` already stores them in the block's transaction).

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const blk = @import("../chain/block.zig");
const chaindb = @import("../db/chaindb.zig");
const state_mod = @import("../evm/state.zig");
const Hash = P.Hash;

pub const TxLoc = struct { block: Hash, index: u32 };

pub const Error = Allocator.Error || error{StateStore};

pub const ChainData = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        putBlock: *const fn (ptr: *anyopaque, block: *const blk.Block, receipts: []const []const u8) Error!void,
        receipts: *const fn (ptr: *anyopaque, ar: Allocator, block_hash: Hash) Error!?[]const []const u8,
        txLocations: *const fn (ptr: *anyopaque, ar: Allocator, tx_hash: Hash) Error![]const TxLoc,
    };

    pub fn putBlock(c: ChainData, block: *const blk.Block, rs: []const []const u8) Error!void {
        std.debug.assert(rs.len == block.txs.len);
        return c.vtable.putBlock(c.ptr, block, rs);
    }
    pub fn receipts(c: ChainData, ar: Allocator, block_hash: Hash) Error!?[]const []const u8 {
        return c.vtable.receipts(c.ptr, ar, block_hash);
    }
    pub fn txLocations(c: ChainData, ar: Allocator, tx_hash: Hash) Error![]const TxLoc {
        return c.vtable.txLocations(c.ptr, ar, tx_hash);
    }
};

/// A decoded receipt (the fields the RPC needs; gas used = difference of
/// consecutive cumulative values).
pub const Receipt = struct {
    tx_type: u8,
    status: bool,
    cumulative_gas: u64,
    bloom: blk.Bloom,
    logs: []const state_mod.Log,
};

/// Decode one consensus receipt encoding (logs point into `enc` / `ar`).
pub fn decodeReceipt(ar: Allocator, enc: []const u8) (Allocator.Error || error{BadReceipt})!Receipt {
    if (enc.len == 0) return error.BadReceipt;
    const typed = enc[0] < 0xc0;
    const item = rlp.validate(if (typed) enc[1..] else enc) catch return error.BadReceipt;
    var it = item.list() catch return error.BadReceipt;
    const next = struct {
        fn f(i: *rlp.Iterator) error{BadReceipt}!rlp.Item {
            return (i.next() catch return error.BadReceipt) orelse error.BadReceipt;
        }
    }.f;
    var r: Receipt = .{ .tx_type = if (typed) enc[0] else 0, .status = undefined, .cumulative_gas = undefined, .bloom = undefined, .logs = &.{} };
    r.status = ((try next(&it)).uint(u8) catch return error.BadReceipt) == 1;
    r.cumulative_gas = (try next(&it)).uint(u64) catch return error.BadReceipt;
    const bloom = (try next(&it)).bytes() catch return error.BadReceipt;
    if (bloom.len != 256) return error.BadReceipt;
    r.bloom = bloom[0..256].*;
    var lit = (try next(&it)).list() catch return error.BadReceipt;
    const logs = try ar.alloc(state_mod.Log, lit.count() catch return error.BadReceipt);
    for (logs) |*l| {
        var f = (try next(&lit)).list() catch return error.BadReceipt;
        const addr = (try next(&f)).bytes() catch return error.BadReceipt;
        if (addr.len != 20) return error.BadReceipt;
        var tit = (try next(&f)).list() catch return error.BadReceipt;
        const topics = try ar.alloc(Hash, tit.count() catch return error.BadReceipt);
        for (topics) |*t| {
            const b = (try next(&tit)).bytes() catch return error.BadReceipt;
            if (b.len != 32) return error.BadReceipt;
            t.* = b[0..32].*;
        }
        l.* = .{ .address = addr[0..20].*, .topics = topics, .data = (try next(&f)).bytes() catch return error.BadReceipt };
    }
    r.logs = logs;
    return r;
}

/// In-memory `ChainData`. Receipt slices must outlive it.
pub const Mem = struct {
    gpa: Allocator,
    by_block: std.AutoHashMapUnmanaged(Hash, []const []const u8) = .empty,
    /// Usually one location per tx; side chains can add more.
    by_tx: std.AutoHashMapUnmanaged(Hash, std.ArrayList(TxLoc)) = .empty,

    pub fn init(gpa: Allocator) Mem {
        return .{ .gpa = gpa };
    }

    pub fn deinit(m: *Mem) void {
        var it = m.by_tx.valueIterator();
        while (it.next()) |l| l.deinit(m.gpa);
        m.by_tx.deinit(m.gpa);
        m.by_block.deinit(m.gpa);
    }

    pub fn chainData(m: *Mem) ChainData {
        return .{ .ptr = m, .vtable = &vtable };
    }

    const vtable: ChainData.VTable = .{ .putBlock = putBlock, .receipts = receipts, .txLocations = txLocations };

    fn putBlock(ptr: *anyopaque, block: *const blk.Block, rs: []const []const u8) Error!void {
        const m: *Mem = @ptrCast(@alignCast(ptr));
        const bh = block.header.hash;
        const gop = try m.by_block.getOrPut(m.gpa, bh);
        if (gop.found_existing) return; // already imported (same content: the hash commits to it)
        gop.value_ptr.* = rs;
        errdefer _ = m.by_block.remove(bh);
        try m.by_tx.ensureUnusedCapacity(m.gpa, @intCast(block.txs.len));
        for (block.txs, 0..) |*t, i| {
            const g = m.by_tx.getOrPutAssumeCapacity(t.hash);
            if (!g.found_existing) g.value_ptr.* = .empty;
            try g.value_ptr.append(m.gpa, .{ .block = bh, .index = @intCast(i) });
        }
    }

    fn receipts(ptr: *anyopaque, _: Allocator, bh: Hash) Error!?[]const []const u8 {
        const m: *Mem = @ptrCast(@alignCast(ptr));
        return m.by_block.get(bh);
    }

    fn txLocations(ptr: *anyopaque, _: Allocator, th: Hash) Error![]const TxLoc {
        const m: *Mem = @ptrCast(@alignCast(ptr));
        return if (m.by_tx.getPtr(th)) |l| l.items else &.{};
    }
};

/// `ChainData` over the persisted chain (`chaindb`): reads go through a
/// `chaindb.Reader` of the store's own transaction (`Reader.of`), so they see
/// what the importer committed. Only canonical txs are indexed there.
pub const ChainDb = struct {
    db: *chaindb.Db,
    /// A read hit expired history (the caller maps it to error 4444 and clears it).
    expired_hit: bool = false,

    pub fn chainData(c: *ChainDb) ChainData {
        return .{ .ptr = c, .vtable = &vtable };
    }

    const vtable: ChainData.VTable = .{ .putBlock = putBlock, .receipts = receipts, .txLocations = txLocations };

    fn putBlock(_: *anyopaque, _: *const blk.Block, _: []const []const u8) Error!void {} // `Tree.commitBlock` stores them

    fn receipts(ptr: *anyopaque, ar: Allocator, bh: Hash) Error!?[]const []const u8 {
        const c: *ChainDb = @ptrCast(@alignCast(ptr));
        const r = chaindb.Reader.of(c.db) catch return error.StateStore;
        return r.receipts(ar, &bh) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.HistoryExpired => {
                c.expired_hit = true;
                return null;
            },
            else => error.StateStore,
        };
    }

    fn txLocations(ptr: *anyopaque, ar: Allocator, th: Hash) Error![]const TxLoc {
        const c: *ChainDb = @ptrCast(@alignCast(ptr));
        const r = chaindb.Reader.of(c.db) catch return error.StateStore;
        const loc = (r.txLocation(&th) catch return error.StateStore) orelse return &.{};
        const out = try ar.alloc(TxLoc, 1);
        out[0] = .{ .block = loc.block_hash, .index = loc.index };
        return out;
    }
};

const testing = std.testing;

test "chaindata: Mem stores receipts per block and every location of a tx" {
    const gpa = testing.allocator;
    var m = Mem.init(gpa);
    defer m.deinit();
    const cd = m.chainData();
    var b1 = std.mem.zeroes(blk.Block);
    b1.header.hash = @splat(1);
    var txs = [_]@import("../chain/tx.zig").Decoded{ undefined, undefined };
    txs[0].hash = @splat(0xa0);
    txs[1].hash = @splat(0xa1);
    b1.txs = &txs;
    const rs = [_][]const u8{ "r0", "r1" };
    try cd.putBlock(&b1, &rs);
    try cd.putBlock(&b1, &rs); // idempotent
    var b2 = b1;
    b2.header.hash = @splat(2); // a side block with the same txs
    try cd.putBlock(&b2, &rs);
    try testing.expectEqualStrings("r1", (try cd.receipts(gpa, @splat(1))).?[1]);
    try testing.expect((try cd.receipts(gpa, @splat(3))) == null);
    const locs = try cd.txLocations(gpa, @splat(0xa1));
    try testing.expectEqual(@as(usize, 2), locs.len);
    try testing.expectEqual(@as(u32, 1), locs[0].index);
    try testing.expectEqualSlices(u8, &@as(Hash, @splat(2)), &locs[1].block);
    try testing.expectEqual(@as(usize, 0), (try cd.txLocations(gpa, @splat(0xff))).len);
}

test "chaindata: decodeReceipt inverts blk.encodeReceipt" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const topics = [_]Hash{ @splat(7), @splat(8) };
    const logs = [_]state_mod.Log{ .{ .address = @splat(0x11), .topics = &topics, .data = "hello" }, .{ .address = @splat(0x22), .topics = &.{}, .data = "" } };
    var bloom: blk.Bloom = @splat(0);
    bloom[3] = 0x40;
    for ([_]u8{ 0, 2, 4 }) |ty| for ([_]bool{ true, false }) |ok| {
        const enc = try blk.encodeReceipt(ar, ty, ok, 123_456, &bloom, &logs);
        const r = try decodeReceipt(ar, enc);
        try testing.expectEqual(ty, r.tx_type);
        try testing.expectEqual(ok, r.status);
        try testing.expectEqual(@as(u64, 123_456), r.cumulative_gas);
        try testing.expectEqualSlices(u8, &bloom, &r.bloom);
        try testing.expectEqual(@as(usize, 2), r.logs.len);
        try testing.expectEqualSlices(u8, "hello", r.logs[0].data);
        try testing.expectEqualSlices(u8, &topics[1], &r.logs[0].topics[1]);
        try testing.expectEqual(@as(usize, 0), r.logs[1].topics.len);
        // Re-encoding gives the same bytes.
        try testing.expectEqualSlices(u8, enc, try blk.encodeReceipt(ar, r.tx_type, r.status, r.cumulative_gas, &r.bloom, r.logs));
    };
    try testing.expectError(error.BadReceipt, decodeReceipt(ar, &.{ 0x02, 0xc0 }));
    try testing.expectError(error.BadReceipt, decodeReceipt(ar, ""));
}
