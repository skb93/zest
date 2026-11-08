//! Chain data on disk: headers, bodies, receipts, the canonical index, the
//! tx-hash index and the fork-choice pointers.
//!
//! The tables live in the state store's LMDB environment (`statedb.Db`), not
//! in a sibling environment, so that a block's chain data and its state
//! commit are ONE LMDB write transaction: the writers below put into the
//! open write transaction (`Db.writeTxn`) and the state commit
//! (`Db.commitBlock`) commits both. LMDB transactions cannot span
//! environments; with two, a crash between the two commits would leave the
//! state ahead of (or behind) the chain data, and the overlapped-sync
//! recovery (`lmdb.rollbackToPreviousSnapshot`, one environment's meta page)
//! would roll one back without the other.
//!
//! Tables (format version 3, `statedb.format_version`):
//!
//!   hdr     block hash                → header RLP (keccak = the hash)
//!   body    block hash                → body RLP, the eth/68 BlockBodies entry:
//!                                       [[tx…], [], [withdrawal…]] (a typed tx as
//!                                       a byte string type ‖ payload, a legacy tx
//!                                       as its list). The base has none.
//!   rcpt    block hash                → receipts RLP, the eth/68 Receipts entry:
//!                                       [receipt…] in consensus encoding (typed:
//!                                       byte string type ‖ rlp, legacy: the list)
//!   blocks  number (8 B BE) ‖ hash    → block RLP length (u64 BE): every stored
//!                                       block, side chains included, in number order
//!   canon   number (8 B BE)           → hash of the canonical block (base..head)
//!   txidx   tx hash                   → block hash ‖ index (u32 BE), canonical
//!                                       blocks only (rewritten on reorg)
//!   meta    "forkchoice"              → head ‖ safe ‖ finalized hashes (zero = unset)
//!           "chain_base"              → number ‖ hash of the base (the oldest block
//!                                       whose state the store was built from)
//!
//! Invariants (checked by `verify`): the state head (`Db.getHead`) is a
//! stored block whose header's state root is the store's; every block
//! whose state was ever committed is stored (it was written in that commit);
//! `canon` holds exactly the head's branch from the base to the fork-choice
//! head, and `txidx` exactly the transactions of those blocks. The state
//! may sit on another stored block than the fork-choice head (a payload is
//! executed before the consensus layer makes it the head); `Tree.open`
//! moves it there.

const std = @import("std");
const Allocator = std.mem.Allocator;
const lmdb = @import("lmdb.zig");
const statedb = @import("statedb.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const P = @import("../primitives.zig");
const blk = @import("../chain/block.zig");

pub const Hash = [32]u8;
pub const Db = statedb.Db;
pub const zero_hash: Hash = @splat(0);

pub const ForkChoice = struct { head: Hash, safe: Hash = zero_hash, finalized: Hash = zero_hash };
pub const BlockRef = struct { number: u64, hash: Hash };
pub const TxLocation = struct { block_hash: Hash, index: u32 };

pub const Options = struct {
    /// Keep the tx-hash → (block, index) index for canonical blocks.
    tx_index: bool = true,
    /// What `prune` does with the receipts of canonical blocks below the
    /// finalized block. Only `.keep` exists today (EIP-4444-style expiry
    /// is a later policy).
    receipts: enum { keep } = .keep,
};

fn numKey(n: u64) [8]u8 {
    var k: [8]u8 = undefined;
    std.mem.writeInt(u64, &k, n, .big);
    return k;
}

fn blockKey(n: u64, hash: *const Hash) [40]u8 {
    var k: [40]u8 = undefined;
    std.mem.writeInt(u64, k[0..8], n, .big);
    k[8..40].* = hash.*;
    return k;
}

/// The consensus hash of each transaction in a stored body.
fn bodyTxHashes(ar: Allocator, body: []const u8) ![]Hash {
    var it = try (try rlp.decode(body)).list();
    var txs = try (try it.next() orelse return error.Corrupt).list();
    const out = try ar.alloc(Hash, try txs.count());
    for (out) |*h| {
        const item = (try txs.next()).?;
        h.* = P.keccak(if (item.kind == .bytes) item.payload else item.raw);
    }
    return out;
}

pub fn encodeBody(ar: Allocator, b: *const blk.Block) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    const tm = try rlp.beginList(&out, ar);
    for (b.txs) |*d| {
        if (d.tx_type == 0) try out.appendSlice(ar, d.encoding) else try rlp.appendBytes(&out, ar, d.encoding);
    }
    rlp.endList(&out, tm);
    try rlp.appendListHeader(&out, ar, 0); // ommers
    const wm = try rlp.beginList(&out, ar);
    for (b.withdrawals_raw) |w| try out.appendSlice(ar, w);
    rlp.endList(&out, wm);
    rlp.endList(&out, m);
    return out.items;
}

/// Length of the block's RLP encoding (the `raw_len` of `blk.execute`).
pub fn blockRlpLen(ar: Allocator, b: *const blk.Block) !u64 {
    const payload = (try blk.encodeHeader(ar, &b.header)).len + (try rlp.decode(try encodeBody(ar, b))).payload.len;
    var lh: [9]u8 = undefined;
    return rlp.writeHeader(&lh, 0xc0, payload) + payload;
}

pub fn encodeReceipts(ar: Allocator, receipts: []const []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    for (receipts) |r| {
        if (r.len > 0 and r[0] < 0x80) try rlp.appendBytes(&out, ar, r) else try out.appendSlice(ar, r);
    }
    rlp.endList(&out, m);
    return out.items;
}

pub fn decodeReceipts(ar: Allocator, raw: []const u8) ![]const []const u8 {
    var it = try (try rlp.decode(raw)).list();
    const out = try ar.alloc([]const u8, try it.count());
    for (out) |*r| {
        const item = (try it.next()).?;
        r.* = if (item.kind == .bytes) item.payload else item.raw;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

pub const StoredBlock = struct { block: blk.Block, raw_len: u64 };
pub const TxReceipt = struct { block_hash: Hash, number: u64, index: u32, receipt: []const u8 };

/// Reads over one LMDB transaction: the store's own (`of`, sees the open
/// write transaction) or a read-only snapshot for another thread (`begin` /
/// `end`; the environment is MDB_NOTLS, so any thread may hold one).
/// Slices returned without an allocator point into the map: valid until
/// the transaction ends or writes.
pub const Reader = struct {
    t: lmdb.Txn,
    d: Db.ChainDbis,
    meta: lmdb.Dbi,
    owned: bool = false,

    pub fn of(db: *Db) !Reader {
        return .{ .t = try db.tx(), .d = db.chain, .meta = db.meta };
    }

    pub fn begin(db: *Db) !Reader {
        return .{ .t = try db.env.begin(true), .d = db.chain, .meta = db.meta, .owned = true };
    }

    pub fn end(r: Reader) void {
        if (r.owned) r.t.abort();
    }

    pub fn forkChoice(r: Reader) !?ForkChoice {
        const v = try r.t.get(r.meta, "forkchoice") orelse return null;
        if (v.len != 96) return error.Corrupt;
        return .{ .head = v[0..32].*, .safe = v[32..64].*, .finalized = v[64..96].* };
    }

    pub fn base(r: Reader) !?BlockRef {
        const v = try r.t.get(r.meta, "chain_base") orelse return null;
        if (v.len != 40) return error.Corrupt;
        return .{ .number = std.mem.readInt(u64, v[0..8], .big), .hash = v[8..40].* };
    }

    pub fn canonicalHash(r: Reader, number: u64) !?Hash {
        const v = try r.t.get(r.d.canon, &numKey(number)) orelse return null;
        if (v.len != 32) return error.Corrupt;
        return v[0..32].*;
    }

    /// Highest canonical number (null: no canonical block).
    pub fn canonicalTop(r: Reader) !?u64 {
        const c = try r.t.cursor(r.d.canon);
        defer c.close();
        const kv = try c.get(.last, null, null) orelse return null;
        if (kv.key.len != 8) return error.Corrupt;
        return std.mem.readInt(u64, kv.key[0..8], .big);
    }

    pub fn hasBlock(r: Reader, hash: *const Hash) !bool {
        return (try r.t.get(r.d.hdr, hash)) != null;
    }

    pub fn headerRaw(r: Reader, hash: *const Hash) !?[]const u8 {
        return r.t.get(r.d.hdr, hash);
    }

    /// The decoded header, its bytes copied into `ar`.
    pub fn header(r: Reader, ar: Allocator, hash: *const Hash) !?blk.Header {
        const raw = try r.headerRaw(hash) orelse return null;
        const h = try blk.decodeHeader(try rlp.validate(try ar.dupe(u8, raw)));
        if (!std.mem.eql(u8, &h.hash, hash)) return error.Corrupt;
        return h;
    }

    pub fn bodyRaw(r: Reader, hash: *const Hash) !?[]const u8 {
        return r.t.get(r.d.body, hash);
    }

    /// RLP length stored with block `number` (`hash`).
    pub fn rawLen(r: Reader, number: u64, hash: *const Hash) !?u64 {
        const v = try r.t.get(r.d.blocks, &blockKey(number, hash)) orelse return null;
        if (v.len != 8) return error.Corrupt;
        return std.mem.readInt(u64, v[0..8], .big);
    }

    /// The full block, decoded (senders recovered) into `ar`. A block
    /// without a stored body (the base) comes back with an empty body when
    /// its header commits to one, else `error.BodyMissing`.
    pub fn block(r: Reader, ar: Allocator, hash: *const Hash, chain_id: u256) !?StoredBlock {
        const hraw = try r.headerRaw(hash) orelse return null;
        const braw = try r.bodyRaw(hash) orelse {
            const h = try r.header(ar, hash) orelse return null;
            if (!std.mem.eql(u8, &h.transactions_root, &trie.empty_root) or !std.mem.eql(u8, &h.withdrawals_root, &trie.empty_root)) return error.BodyMissing;
            return .{ .block = .{ .header = h, .txs = &.{}, .withdrawals = &.{}, .withdrawals_raw = &.{} }, .raw_len = 0 };
        };
        // Block RLP = list(header ‖ the body's three items).
        const body_item = try rlp.decode(braw);
        var full: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&full, ar);
        try full.appendSlice(ar, hraw);
        try full.appendSlice(ar, body_item.payload);
        rlp.endList(&full, m);
        const b = try blk.decodeBlock(ar, full.items, chain_id);
        if (!std.mem.eql(u8, &b.header.hash, hash)) return error.Corrupt;
        return .{ .block = b, .raw_len = full.items.len };
    }

    pub fn blockByNumber(r: Reader, ar: Allocator, number: u64, chain_id: u256) !?StoredBlock {
        const h = try r.canonicalHash(number) orelse return null;
        return r.block(ar, &h, chain_id);
    }

    /// Receipts (consensus encodings) of block `hash`, copied into `ar`.
    pub fn receipts(r: Reader, ar: Allocator, hash: *const Hash) !?[]const []const u8 {
        const raw = try r.t.get(r.d.rcpt, hash) orelse return null;
        return try decodeReceipts(ar, try ar.dupe(u8, raw));
    }

    pub fn txLocation(r: Reader, tx_hash: *const Hash) !?TxLocation {
        const v = try r.t.get(r.d.txidx, tx_hash) orelse return null;
        if (v.len != 36) return error.Corrupt;
        return .{ .block_hash = v[0..32].*, .index = std.mem.readInt(u32, v[32..36], .big) };
    }

    /// The receipt of a canonical transaction (null: unknown tx, or its
    /// block's receipts are gone).
    pub fn receiptByTxHash(r: Reader, ar: Allocator, tx_hash: *const Hash) !?TxReceipt {
        const loc = try r.txLocation(tx_hash) orelse return null;
        const h = try r.header(ar, &loc.block_hash) orelse return error.Corrupt;
        const rs = try r.receipts(ar, &loc.block_hash) orelse return null;
        if (loc.index >= rs.len) return error.Corrupt;
        return .{ .block_hash = loc.block_hash, .number = h.number, .index = loc.index, .receipt = rs[loc.index] };
    }
};

// ---------------------------------------------------------------------------
// Writes (into the open write transaction; the caller commits)
// ---------------------------------------------------------------------------

fn putHeader(t: lmdb.Txn, d: Db.ChainDbis, ar: Allocator, h: *const blk.Header) ![]const u8 {
    const enc = try blk.encodeHeader(ar, h);
    if (!std.mem.eql(u8, &P.keccak(enc), &h.hash)) return error.HeaderHashMismatch;
    try t.put(d.hdr, &h.hash, enc, 0);
    return enc;
}

/// Store an executed block (header, body, receipts, number index). Must
/// precede the block's state commit in the same transaction.
pub fn putBlock(db: *Db, ar: Allocator, b: *const blk.Block, raw_len: u64, receipts: []const []const u8) !void {
    if (receipts.len != b.txs.len) return error.ReceiptCount;
    const t = try db.writeTxn();
    const d = db.chain;
    const hdr = try putHeader(t, d, ar, &b.header);
    const body = try encodeBody(ar, b);
    // The stored parts must rebuild the block exactly: its RLP length is a
    // consensus input (EIP-7934) and `Reader.block` re-derives it.
    const payload = hdr.len + (try rlp.decode(body)).payload.len;
    var lh: [9]u8 = undefined;
    if (rlp.writeHeader(&lh, 0xc0, payload) + payload != raw_len) return error.BlockLengthMismatch;
    try t.put(d.body, &b.header.hash, body, 0);
    try t.put(d.rcpt, &b.header.hash, try encodeReceipts(ar, receipts), 0);
    var v: [8]u8 = undefined;
    std.mem.writeInt(u64, &v, raw_len, .big);
    try t.put(d.blocks, &blockKey(b.header.number, &b.header.hash), &v, 0);
}

/// Store the base block (header only) and make it the canonical chain and
/// the fork-choice head: the chain-data half of `Db.commitBase`. Every other
/// block and pointer is dropped (nothing leads back from a new base).
pub fn putBase(db: *Db, ar: Allocator, h: *const blk.Header) !void {
    const t = try db.writeTxn();
    const d = db.chain;
    inline for (.{ d.hdr, d.body, d.rcpt, d.blocks, d.canon, d.txidx }) |x| try t.drop(x);
    _ = try putHeader(t, d, ar, h);
    var v: [8]u8 = @splat(0);
    try t.put(d.blocks, &blockKey(h.number, &h.hash), &v, 0);
    try t.put(d.canon, &numKey(h.number), &h.hash, 0);
    var b: [40]u8 = undefined;
    std.mem.writeInt(u64, b[0..8], h.number, .big);
    b[8..40].* = h.hash;
    try t.put(db.meta, "chain_base", &b, 0);
    try putForkChoice(db, .{ .head = h.hash });
}

pub fn putForkChoice(db: *Db, fc: ForkChoice) !void {
    const t = try db.writeTxn();
    var v: [96]u8 = undefined;
    v[0..32].* = fc.head;
    v[32..64].* = fc.safe;
    v[64..96].* = fc.finalized;
    try t.put(db.meta, "forkchoice", &v, 0);
}

/// Make `head` (a stored block) the top of the canonical index: walk its
/// branch down to the first block that is already canonical (the fork
/// point), drop every canonical entry above the fork point (and the tx
/// index entries of those blocks), then index the new branch. Returns the
/// fork point's number.
pub fn setCanonical(db: *Db, ar: Allocator, opts: Options, head: *const Hash) !u64 {
    const t = try db.writeTxn();
    const r: Reader = .{ .t = t, .d = db.chain, .meta = db.meta };
    const base = try r.base() orelse return error.NoChainData;
    var path: std.ArrayList(BlockRef) = .empty;
    var cur = head.*;
    const fork: u64 = while (true) {
        const h = try r.header(ar, &cur) orelse return error.UnknownBlock;
        if (try r.canonicalHash(h.number)) |c| {
            if (std.mem.eql(u8, &c, &cur)) break h.number;
        }
        if (h.number <= base.number) return error.NotOnBase;
        try path.append(ar, .{ .number = h.number, .hash = cur });
        cur = h.parent_hash;
    };
    // Old canonical blocks above the fork point.
    if (try r.canonicalTop()) |top| {
        var n = top;
        while (n > fork) : (n -= 1) {
            const old = (try r.canonicalHash(n)).?;
            if (opts.tx_index) {
                if (try r.bodyRaw(&old)) |body| {
                    for (try bodyTxHashes(ar, body)) |th| {
                        // Only if it still points here (the same tx may be in the new branch too: re-added below).
                        if (try r.txLocation(&th)) |loc| {
                            if (std.mem.eql(u8, &loc.block_hash, &old)) _ = try t.del(db.chain.txidx, &th, null);
                        }
                    }
                }
            }
            _ = try t.del(db.chain.canon, &numKey(n), null);
        }
    }
    var i = path.items.len;
    while (i > 0) {
        i -= 1;
        const e = path.items[i];
        try t.put(db.chain.canon, &numKey(e.number), &e.hash, 0);
        if (opts.tx_index) {
            const body = try r.bodyRaw(&e.hash) orelse return error.BodyMissing;
            for (try bodyTxHashes(ar, body), 0..) |th, j| {
                var v: [36]u8 = undefined;
                v[0..32].* = e.hash;
                std.mem.writeInt(u32, v[32..36], @intCast(j), .big);
                try t.put(db.chain.txidx, &th, &v, 0);
            }
        }
    }
    return fork;
}

pub const PruneStats = struct {
    blocks: usize = 0,
    changesets_to: ?u64 = null,
    /// Nothing done: the state head is on a branch that would be dropped
    /// (move the state to the head first).
    deferred: bool = false,
};

/// Finalized block `fin` (canonical): drop every stored block that cannot
/// become canonical any more — non-canonical blocks at or below its
/// number, and blocks above it that do not descend from it — and the
/// changesets of blocks ≤ its number (`Db.pruneChangesetsTo`; the
/// head − `history` limit of `Db.commitBlock` still applies). Canonical
/// blocks and their receipts are kept (`Options.receipts`).
pub fn prune(db: *Db, ar: Allocator, fin: *const Hash) !PruneStats {
    const t = try db.writeTxn();
    const r: Reader = .{ .t = t, .d = db.chain, .meta = db.meta };
    const fh = try r.header(ar, fin) orelse return error.UnknownBlock;
    if (!std.mem.eql(u8, &((try r.canonicalHash(fh.number)) orelse zero_hash), fin)) return error.NotCanonical;
    var stats: PruneStats = .{};
    var dead: std.ArrayList([40]u8) = .empty;
    var live: std.AutoHashMapUnmanaged(Hash, void) = .empty;
    try live.put(ar, fin.*, {});
    {
        const c = try t.cursor(db.chain.blocks);
        defer c.close();
        var it = try c.get(.first, null, null);
        while (it) |kv| : (it = try c.get(.next, null, null)) {
            if (kv.key.len != 40) return error.Corrupt;
            const n = std.mem.readInt(u64, kv.key[0..8], .big);
            const hash: Hash = kv.key[8..40].*;
            if (n <= fh.number) {
                const canon = (try r.canonicalHash(n)) orelse zero_hash;
                if (!std.mem.eql(u8, &canon, &hash)) try dead.append(ar, kv.key[0..40].*);
                continue;
            }
            const h = try r.header(ar, &hash) orelse return error.Corrupt;
            if (live.contains(h.parent_hash)) try live.put(ar, hash, {}) else try dead.append(ar, kv.key[0..40].*);
        }
    }
    if (try db.getHead()) |sh| {
        for (dead.items) |k| if (std.mem.eql(u8, k[8..40], &sh.hash)) return .{ .deferred = true };
    }
    for (dead.items) |k| {
        const hash = k[8..40];
        _ = try t.del(db.chain.hdr, hash, null);
        _ = try t.del(db.chain.body, hash, null);
        _ = try t.del(db.chain.rcpt, hash, null);
        _ = try t.del(db.chain.blocks, &k, null);
    }
    stats.blocks = dead.items.len;
    try db.pruneChangesetsTo(fh.number);
    stats.changesets_to = fh.number;
    return stats;
}

// ---------------------------------------------------------------------------
// Consistency check (tests, crash test)
// ---------------------------------------------------------------------------

pub const Verified = struct { canonical: u64, txs: u64, stored: u64, state_head: BlockRef };

/// Check the invariants in the header comment; returns what was checked.
pub fn verify(db: *Db, ar: Allocator, opts: Options) !Verified {
    const r = try Reader.of(db);
    const base = try r.base() orelse return error.NoChainData;
    const fc = try r.forkChoice() orelse return error.NoChainData;
    const sh = try db.getHead() orelse return error.NoState;
    // The state head is a stored block with the store's root.
    const shh = try r.header(ar, &sh.hash) orelse return error.StateHeadNotStored;
    if (shh.number != sh.number or !std.mem.eql(u8, &shh.state_root, &sh.state_root)) return error.StateHeadMismatch;
    // Canonical: exactly the fork-choice head's branch, base..head.
    const hh = try r.header(ar, &fc.head) orelse return error.HeadNotStored;
    var txs: u64 = 0;
    var cur = hh;
    while (true) {
        const c = try r.canonicalHash(cur.number) orelse return error.CanonicalHole;
        if (!std.mem.eql(u8, &c, &cur.hash)) return error.CanonicalMismatch;
        if (cur.number != base.number) {
            const body = try r.bodyRaw(&cur.hash) orelse return error.BodyMissing;
            for (try bodyTxHashes(ar, body), 0..) |th, j| {
                txs += 1;
                if (!opts.tx_index) continue;
                const loc = try r.txLocation(&th) orelse return error.TxIndexMissing;
                if (!std.mem.eql(u8, &loc.block_hash, &cur.hash) or loc.index != j) return error.TxIndexMismatch;
            }
            if (try r.t.get(r.d.rcpt, &cur.hash) == null) return error.ReceiptsMissing;
        }
        if (cur.number == base.number) {
            if (!std.mem.eql(u8, &cur.hash, &base.hash)) return error.NotOnBase;
            break;
        }
        cur = try r.header(ar, &cur.parent_hash) orelse return error.ParentNotStored;
    }
    const canonical = hh.number - base.number + 1;
    if ((try r.t.stat(r.d.canon)).entries != canonical) return error.CanonicalExtra;
    if (opts.tx_index and (try r.t.stat(r.d.txidx)).entries != txs) return error.TxIndexExtra;
    for ([_]Hash{ fc.safe, fc.finalized }) |p| {
        if (std.mem.eql(u8, &p, &zero_hash)) continue;
        const ph = try r.header(ar, &p) orelse return error.ForkChoiceNotStored;
        const c = try r.canonicalHash(ph.number) orelse return error.ForkChoiceNotCanonical;
        if (!std.mem.eql(u8, &c, &p)) return error.ForkChoiceNotCanonical;
    }
    // Every stored block has its parts; above the base, a stored parent.
    var stored: u64 = 0;
    const c = try r.t.cursor(r.d.blocks);
    defer c.close();
    var it = try c.get(.first, null, null);
    while (it) |kv| : (it = try c.get(.next, null, null)) {
        stored += 1;
        const hash: Hash = kv.key[8..40].*;
        const h = try r.header(ar, &hash) orelse return error.HeaderMissing;
        if (h.number != std.mem.readInt(u64, kv.key[0..8], .big)) return error.Corrupt;
        if (h.number == base.number) continue;
        if (h.number < base.number) return error.BelowBase;
        if (try r.bodyRaw(&hash) == null) return error.BodyMissing;
        if (try r.t.get(r.d.rcpt, &hash) == null) return error.ReceiptsMissing;
    }
    if ((try r.t.stat(r.d.hdr)).entries != stored) return error.HeaderExtra;
    return .{ .canonical = canonical, .txs = txs, .stored = stored, .state_head = .{ .number = sh.number, .hash = sh.hash } };
}
