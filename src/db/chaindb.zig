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
//! Tables (format version 4, `statedb.format_version`):
//!
//!   hdr     block hash                → header RLP (keccak = the hash)
//!   body    block hash                → body RLP, the eth/68 BlockBodies entry:
//!                                       [[tx…], [], [withdrawal…]] (a typed tx as
//!                                       a byte string type ‖ payload, a legacy tx
//!                                       as its list). The base has none.
//!   rcpt    block hash                → receipts, compact (v4): 0x00 ‖ the eth/69
//!                                       Receipts entry [[tx-type, status-or-root,
//!                                       cumulative-gas, logs]…] (EIP-7642: no
//!                                       blooms; `receipts` recomputes them from the
//!                                       logs and rebuilds the consensus encodings).
//!                                       A value written by format v3 is the eth/68
//!                                       entry [receipt…] in consensus encoding
//!                                       (first byte ≥ 0xc0); both are read.
//!   blocks  number (8 B BE) ‖ hash    → block RLP length (u64 BE): every stored
//!                                       block, side chains included, in number order
//!   canon   number (8 B BE)           → hash of the canonical block (base..head)
//!   txidx   tx hash                   → block hash ‖ index (u32 BE), canonical
//!                                       blocks only (rewritten on reorg)
//!   meta    "forkchoice"              → head ‖ safe ‖ finalized hashes (zero = unset)
//!           "chain_base"              → number ‖ hash of the base (the oldest block
//!                                       whose state the store was built from)
//!           "history_tail"            → number (8 B BE): history expiry (below);
//!                                       absent = base + 1 (nothing expired)
//!           "prune_floor"             → number (8 B BE): every stored block at or
//!                                       below it is canonical (`prune` resumes
//!                                       above it); absent = the base's number
//!           "chain_anchor"            → number (8 B BE) of the lowest anchor header
//!                                       (`putAnchoredBase`: a snap-synced base with
//!                                       the headers right below it in `hdr` + `canon`
//!                                       only, for BLOCKHASH and header serving);
//!                                       absent = no anchors
//!
//! History expiry (EIP-4444 style, `Options.history`): the bodies, receipts
//! and tx-index entries of canonical blocks in (base, tail) are deleted;
//! headers, `blocks` and `canon` are always kept (the chain stays verifiable
//! and BLOCKHASH / number → hash keep working). The tail only moves up, in
//! bounded batches (`expire`): at finalization inside the fork-choice
//! transaction (`prune`), or on its own (`Tree.expireHistory`) to catch up.
//! It never passes the finalized block or the state head's meeting point
//! with the canonical chain, so a restart (`Tree.open`) and every reorg the
//! fork choice still allows find their bodies. Reads of expired data
//! (`Reader.block`, `Reader.receipts`, `Reader.receipts69`) answer
//! `error.HistoryExpired`, distinct from "unknown" (null); `Reader.historyRange`
//! is the eth/69 `earliestBlock` / `latestBlock`.
//!
//! Invariants (checked by `verify`): the state head (`Db.getHead`) is a
//! stored block whose header's state root is the store's; every block
//! whose state was ever committed is stored (it was written in that commit);
//! `canon` holds exactly the head's branch from the base to the fork-choice
//! head, and `txidx` exactly the transactions of those blocks at or above
//! the tail; canonical blocks below the tail have no body or receipts. The
//! state may sit on another stored block than the fork-choice head (a
//! payload is executed before the consensus layer makes it the head);
//! `Tree.open` moves it there.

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

/// Which canonical history (bodies, receipts, tx index) to keep.
pub const History = union(enum) {
    /// Everything (no expiry).
    full,
    /// Blocks numbered ≥ N (e.g. a preset below: post-merge history only).
    since_block: u64,
    /// The last N blocks up to and including the finalized block (N ≥ 1;
    /// everything above the finalized block is kept anyway).
    keep_last: u64,
};

/// A named history cutoff: the first block whose history is kept, with its
/// canonical hash (checked before anything is deleted: a store of another
/// network expires nothing and `expire` fails with `CutoffHashMismatch`).
pub const Cutoff = struct { number: u64, hash: Hash };

/// Pre-merge history expiry ("partial history expiry", July 2025), the
/// prune points of go-ethereum `core/history/historymode.go`
/// (`staticPrunePoints[KeepPostMerge]`, the `--history.chain postmerge` mode):
/// "Any pruning should truncate *up to* but excluding the given block". The
/// block is the merge's terminal PoW block (mainnet 15537393 has difficulty
/// 11055787484078698, its child 15537394 is the first PoS block, difficulty 0;
/// both hashes re-checked on Blockscout 2026-11-08). reth's documented flags
/// (`--prune.bodies.pre-merge --prune.receipts.before 15537394`) cut one block
/// higher; keeping the terminal PoW block is the conservative choice.
pub const pre_merge = struct {
    pub const mainnet: Cutoff = .{ .number = 15537393, .hash = P.hexBytes(32, "55b11b918355b1ef9c5db810302ebad0bf2544255b530cdce90674d5887bb286") };
    pub const sepolia: Cutoff = .{ .number = 1450409, .hash = P.hexBytes(32, "229f6b18ca1552f1d5146deceb5387333f40dc6275aebee3f2c5c4ece07d02db") };
};

pub const Options = struct {
    /// Keep the tx-hash → (block, index) index for canonical blocks.
    tx_index: bool = true,
    /// History expiry policy (see the file comment).
    history: History = .full,
    /// `since_block`: the canonical hash required at block N before
    /// anything is expired (null: not checked). Set by `since`.
    cutoff_hash: ?Hash = null,
    /// Bound of one expiry batch in the fork-choice transaction (blocks,
    /// and transactions whose index entries are deleted). Steady state needs
    /// at least the blocks finalized per update (32 on mainnet); 0 = no
    /// expiry at finalization (only `Tree.expireHistory`).
    expire_blocks: u32 = 64,
    expire_txs: u32 = 16384,
    /// Bound of one `prune` scan over not-yet-pruned blocks at or below the
    /// finalized one (`blocks` entries; the rest waits for the next
    /// finalization). Blocks above the finalized one are always all scanned.
    prune_scan: u32 = 1 << 16,

    /// Keep history from a named cutoff on (e.g. `.since(pre_merge.mainnet)`).
    pub fn since(c: Cutoff) Options {
        return .{ .history = .{ .since_block = c.number }, .cutoff_hash = c.hash };
    }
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

/// The eth/68 Receipts entry of one block: [receipt…], consensus encodings
/// (typed: a byte string type ‖ rlp, legacy: the list). Format v3's `rcpt`
/// value.
pub fn encodeReceipts(ar: Allocator, receipts: []const []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    for (receipts) |r| {
        if (r.len > 0 and r[0] < 0x80) try rlp.appendBytes(&out, ar, r) else try out.appendSlice(ar, r);
    }
    rlp.endList(&out, m);
    return out.items;
}

/// Inverse of `encodeReceipts` (slices into `raw`).
pub fn decodeReceipts(ar: Allocator, raw: []const u8) ![]const []const u8 {
    var it = try (try rlp.decode(raw)).list();
    const out = try ar.alloc([]const u8, try it.count());
    for (out) |*r| {
        const item = (try it.next()).?;
        r.* = if (item.kind == .bytes) item.payload else item.raw;
    }
    return out;
}

/// First byte of a compact (format v4) `rcpt` value; a v3 value is an RLP
/// list (≥ 0xc0).
pub const compact_receipts_tag: u8 = 0x00;

/// One consensus receipt (type ‖ rlp([status, cumulative gas, bloom, logs])
/// or the legacy list) as its eth/69 form [type, status, cumulative gas,
/// logs], appended to `out`. The bloom is dropped (`receiptFrom69` recomputes it).
fn appendReceipt69(out: *std.ArrayList(u8), ar: Allocator, r: []const u8) !void {
    if (r.len == 0) return error.Corrupt;
    const typed = r[0] < 0x80;
    const tx_type: u8 = if (typed) r[0] else 0;
    var f = try (try rlp.decode(if (typed) r[1..] else r)).list();
    if (try f.count() != 4) return error.Corrupt;
    const status = (try f.next()).?;
    const gas = (try f.next()).?;
    const bloom = (try f.next()).?;
    const logs = (try f.next()).?;
    if (bloom.kind != .bytes or bloom.payload.len != 256 or logs.kind != .list) return error.Corrupt;
    const m = try rlp.beginList(out, ar);
    try rlp.appendUint(out, ar, tx_type);
    try out.appendSlice(ar, status.raw);
    try out.appendSlice(ar, gas.raw);
    try out.appendSlice(ar, logs.raw);
    rlp.endList(out, m);
}

/// The eth/69 Receipts entry of one block (EIP-7642: [[tx-type,
/// post-state-or-status, cumulative-gas, logs]…]) from consensus encodings.
pub fn encodeReceipts69(ar: Allocator, receipts: []const []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    for (receipts) |r| try appendReceipt69(&out, ar, r);
    rlp.endList(&out, m);
    return out.items;
}

/// The stored (format v4) `rcpt` value: tag ‖ eth/69 entry.
pub fn encodeReceiptsCompact(ar: Allocator, receipts: []const []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.append(ar, compact_receipts_tag);
    const m = try rlp.beginList(&out, ar);
    for (receipts) |r| try appendReceipt69(&out, ar, r);
    rlp.endList(&out, m);
    return out.items;
}

/// The logs bloom of an RLP logs list [[address, [topic…], data]…].
pub fn logsBloom(logs: rlp.Item) !blk.Bloom {
    var bloom: blk.Bloom = @splat(0);
    var it = try logs.list();
    while (try it.next()) |log| {
        var f = try log.list();
        const addr = (try f.next()) orelse return error.Corrupt;
        const topics = (try f.next()) orelse return error.Corrupt;
        if (addr.kind != .bytes or addr.payload.len != 20) return error.Corrupt;
        blk.addToBloom(&bloom, addr.payload);
        var ti = try topics.list();
        while (try ti.next()) |t| {
            if (t.kind != .bytes or t.payload.len != 32) return error.Corrupt;
            blk.addToBloom(&bloom, t.payload);
        }
    }
    return bloom;
}

/// One eth/69 receipt → its consensus encoding (bloom recomputed), in `ar`.
pub fn receiptFrom69(ar: Allocator, item: rlp.Item) ![]const u8 {
    var f = try item.list();
    if (try f.count() != 4) return error.Corrupt;
    const tx_type = try ((try f.next()).?).uint(u8);
    const status = (try f.next()).?;
    const gas = (try f.next()).?;
    const logs = (try f.next()).?;
    if (tx_type >= 0x7f or logs.kind != .list) return error.Corrupt;
    const bloom = try logsBloom(logs);
    var out: std.ArrayList(u8) = .empty;
    if (tx_type != 0) try out.append(ar, tx_type);
    const m = try rlp.beginList(&out, ar);
    try out.appendSlice(ar, status.raw);
    try out.appendSlice(ar, gas.raw);
    try rlp.appendBytes(&out, ar, &bloom);
    try out.appendSlice(ar, logs.raw);
    rlp.endList(&out, m);
    return out.items;
}

/// A stored `rcpt` value (either format) → the consensus encodings, in `ar`.
pub fn decodeStoredReceipts(ar: Allocator, raw: []const u8) ![]const []const u8 {
    if (raw.len == 0) return error.Corrupt;
    if (raw[0] != compact_receipts_tag) return decodeReceipts(ar, try ar.dupe(u8, raw)); // format v3
    var it = try (try rlp.decode(raw[1..])).list();
    const out = try ar.alloc([]const u8, try it.count());
    for (out) |*r| r.* = try receiptFrom69(ar, (try it.next()).?);
    return out;
}

/// A stored `rcpt` value (either format) → the eth/69 Receipts entry, in `ar`.
pub fn storedReceipts69(ar: Allocator, raw: []const u8) ![]const u8 {
    if (raw.len == 0) return error.Corrupt;
    if (raw[0] == compact_receipts_tag) {
        _ = try rlp.decode(raw[1..]);
        return ar.dupe(u8, raw[1..]);
    }
    return encodeReceipts69(ar, try decodeReceipts(ar, raw));
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

pub const StoredBlock = struct { block: blk.Block, raw_len: u64 };
/// eth/69 `earliestBlock` / `latestBlock`: canonical blocks in this range
/// have their bodies and receipts (`earliest` = the base when nothing is
/// expired: the base itself has no stored body, e.g. genesis).
pub const HistoryRange = struct { earliest: u64, latest: u64 };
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

    /// History expiry: the first block above the base whose body and
    /// receipts may still be stored (canonical blocks in (base, tail) have none).
    pub fn historyTail(r: Reader) !u64 {
        if (try r.t.get(r.meta, "history_tail")) |v| {
            if (v.len != 8) return error.Corrupt;
            return std.mem.readInt(u64, v[0..8], .big);
        }
        const b = try r.base() orelse return error.NoChainData;
        return b.number + 1;
    }

    /// Is block `number`'s history (body, receipts, tx index) expired?
    pub fn isExpired(r: Reader, number: u64) !bool {
        const b = try r.base() orelse return false;
        return number > b.number and number < try r.historyTail();
    }

    pub fn historyRange(r: Reader) !HistoryRange {
        const b = try r.base() orelse return error.NoChainData;
        const tail = try r.historyTail();
        return .{ .earliest = if (tail > b.number + 1) tail else b.number, .latest = (try r.canonicalTop()) orelse b.number };
    }

    /// Lowest anchor header below the base (`putAnchoredBase`), or null.
    pub fn anchor(r: Reader) !?u64 {
        const v = try r.t.get(r.meta, "chain_anchor") orelse return null;
        if (v.len != 8) return error.Corrupt;
        return std.mem.readInt(u64, v[0..8], .big);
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
    /// without a stored body (the base, an expired block) comes back with an
    /// empty body when its header commits to one, else
    /// `error.HistoryExpired` (expired) or `error.BodyMissing`.
    pub fn block(r: Reader, ar: Allocator, hash: *const Hash, chain_id: u256) !?StoredBlock {
        const hraw = try r.headerRaw(hash) orelse return null;
        const braw = try r.bodyRaw(hash) orelse {
            const h = try r.header(ar, hash) orelse return null;
            if (!std.mem.eql(u8, &h.transactions_root, &trie.empty_root) or !std.mem.eql(u8, &h.withdrawals_root, &trie.empty_root))
                return if (try r.isExpired(h.number)) error.HistoryExpired else error.BodyMissing;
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

    /// The stored `rcpt` value of a block (either format), or
    /// `error.HistoryExpired` for an expired block; null: not stored.
    fn receiptsRaw(r: Reader, ar: Allocator, hash: *const Hash) !?[]const u8 {
        if (try r.t.get(r.d.rcpt, hash)) |v| return v;
        const h = try r.header(ar, hash) orelse return null;
        return if (try r.isExpired(h.number)) error.HistoryExpired else null;
    }

    /// Receipts (consensus encodings, blooms recomputed from the logs) of
    /// block `hash`, in `ar`. `error.HistoryExpired` for an expired block.
    pub fn receipts(r: Reader, ar: Allocator, hash: *const Hash) !?[]const []const u8 {
        const raw = try r.receiptsRaw(ar, hash) orelse return null;
        return try decodeStoredReceipts(ar, raw);
    }

    /// The block's eth/69 Receipts entry (no blooms: what eth/69
    /// `GetReceipts` sends, the stored bytes for a format-v4 value), in `ar`.
    pub fn receipts69(r: Reader, ar: Allocator, hash: *const Hash) !?[]const u8 {
        const raw = try r.receiptsRaw(ar, hash) orelse return null;
        return try storedReceipts69(ar, raw);
    }

    pub fn txLocation(r: Reader, tx_hash: *const Hash) !?TxLocation {
        const v = try r.t.get(r.d.txidx, tx_hash) orelse return null;
        if (v.len != 36) return error.Corrupt;
        return .{ .block_hash = v[0..32].*, .index = std.mem.readInt(u32, v[32..36], .big) };
    }

    /// The receipt of a canonical transaction (null: unknown tx; the tx
    /// index of expired blocks is deleted, so their txs are unknown here:
    /// `historyRange` tells RPC whether "not found" may mean "expired").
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
    try t.put(d.rcpt, &b.header.hash, try encodeReceiptsCompact(ar, receipts), 0);
    var v: [8]u8 = undefined;
    std.mem.writeInt(u64, &v, raw_len, .big);
    try t.put(d.blocks, &blockKey(b.header.number, &b.header.hash), &v, 0);
    // Normally above the floor (a new block's parent is the finalized block
    // or newer); a block attached lower must be visible to the next prune.
    try lowerPruneFloor(t, .{ .t = t, .d = d, .meta = db.meta }, b.header.number);
}

/// `prune` has dropped every non-canonical block at or below this number.
fn pruneFloor(r: Reader) !u64 {
    if (try r.t.get(r.meta, "prune_floor")) |v| {
        if (v.len != 8) return error.Corrupt;
        return std.mem.readInt(u64, v[0..8], .big);
    }
    // No base (blocks stored without one, e.g. `zest-import --chain-db`): 0.
    const b = try r.base() orelse return 0;
    return b.number;
}

fn putPruneFloor(t: lmdb.Txn, meta: lmdb.Dbi, n: u64) !void {
    var v: [8]u8 = undefined;
    std.mem.writeInt(u64, &v, n, .big);
    try t.put(meta, "prune_floor", &v, 0);
}

/// A block at `n` may be (or become) non-canonical: keep the floor below it.
fn lowerPruneFloor(t: lmdb.Txn, r: Reader, n: u64) !void {
    if (n <= try pruneFloor(r)) try putPruneFloor(t, r.meta, n -| 1);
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
    _ = try t.del(db.meta, "history_tail", null); // nothing expired above a new base
    _ = try t.del(db.meta, "prune_floor", null);
    _ = try t.del(db.meta, "chain_anchor", null);
    try putForkChoice(db, .{ .head = h.hash });
}

/// The base block's own body and receipts (`putAnchoredBase`): consensus
/// receipt encodings, already checked against the header by the caller.
pub const BaseBlock = struct { block: *const blk.Block, raw_len: u64, receipts: []const []const u8 };

/// Snap-sync hand-off: the base is a recent block (the snap pivot) whose
/// state was downloaded, not executed. `putBase`, plus:
///  * `anchors`: the headers right below the base (oldest first, numbers
///    contiguous, each the parent of the next, the last one the base's
///    parent; checked here), in `hdr` and `canon` only — they are not stored
///    blocks (`blocks`): no state, no body — so BLOCKHASH (`Tree.ancestry`
///    reads the canonical index below the tree's root: ≤ 256 hashes) and
///    header serving reach below the base; meta "chain_anchor" = the lowest;
///  * `full`: the base's body and receipts, so the base block itself is
///    served (eth/69 earliestBlock = the base) and its txs are indexed.
/// In the open write transaction (commit it with the state's base commit).
pub fn putAnchoredBase(db: *Db, ar: Allocator, base: *const blk.Header, anchors: []const blk.Header, full: ?BaseBlock) !void {
    if (anchors.len > base.number) return error.BadAnchors;
    var want = base.parent_hash;
    var i = anchors.len;
    while (i > 0) {
        i -= 1;
        const a = &anchors[i];
        if (a.number != base.number - (anchors.len - i) or !std.mem.eql(u8, &a.hash, &want)) return error.BadAnchors;
        want = a.parent_hash;
    }
    if (full) |f| {
        if (!std.mem.eql(u8, &f.block.header.hash, &base.hash)) return error.BadAnchors;
        if (f.receipts.len != f.block.txs.len) return error.ReceiptCount;
    }
    try putBase(db, ar, base);
    const t = try db.writeTxn();
    const d = db.chain;
    for (anchors) |*a| {
        _ = try putHeader(t, d, ar, a);
        try t.put(d.canon, &numKey(a.number), &a.hash, 0);
    }
    if (anchors.len > 0) try t.put(db.meta, "chain_anchor", &numKey(anchors[0].number), 0);
    const f = full orelse return;
    const body = try encodeBody(ar, f.block);
    const hdr = try blk.encodeHeader(ar, base);
    const payload = hdr.len + (try rlp.decode(body)).payload.len;
    var lh: [9]u8 = undefined;
    if (rlp.writeHeader(&lh, 0xc0, payload) + payload != f.raw_len) return error.BlockLengthMismatch;
    try t.put(d.body, &base.hash, body, 0);
    try t.put(d.rcpt, &base.hash, try encodeReceiptsCompact(ar, f.receipts), 0);
    var v: [8]u8 = undefined;
    std.mem.writeInt(u64, &v, f.raw_len, .big);
    try t.put(d.blocks, &blockKey(base.number, &base.hash), &v, 0);
    for (try bodyTxHashes(ar, body), 0..) |th, j| {
        var x: [36]u8 = undefined;
        x[0..32].* = base.hash;
        std.mem.writeInt(u32, x[32..36], @intCast(j), .big);
        try t.put(d.txidx, &th, &x, 0);
    }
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
        if (top > fork) try lowerPruneFloor(t, r, fork + 1); // they become side blocks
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
    /// `blocks` entries visited (incremental: only those above the previous
    /// prune floor), and the floor after this call.
    scanned: u64 = 0,
    floor: u64 = 0,
    changesets_to: ?u64 = null,
    /// Nothing done: the state head is on a branch that would be dropped
    /// (move the state to the head first).
    deferred: bool = false,
    /// History expiry batch run with it (`expire`).
    expired: ExpireStats = .{},
};

/// Finalized block `fin` (canonical): drop every stored block that cannot
/// become canonical any more — non-canonical blocks at or below its
/// number, and blocks above it that do not descend from it — and the
/// changesets of blocks ≤ its number (`Db.pruneChangesetsTo`; the
/// head − `history` limit of `Db.commitBlock` still applies). Canonical
/// blocks are kept; then one history-expiry batch (`expire`, bounded by
/// `opts.expire_blocks` / `expire_txs`) runs in the same transaction.
///
/// Incremental: the scan starts above the prune floor (meta "prune_floor":
/// every stored block at or below it is canonical; `putBlock` and
/// `setCanonical` lower it when that stops being true), visits at most
/// `opts.prune_scan` entries up to the finalized number (if it stops early
/// the floor stops there and the next call resumes), and always every block
/// above the finalized one. A call costs O(blocks since the last call +
/// unfinalized blocks), not O(stored blocks).
pub fn prune(db: *Db, ar: Allocator, opts: Options, fin: *const Hash) !PruneStats {
    const t = try db.writeTxn();
    const r: Reader = .{ .t = t, .d = db.chain, .meta = db.meta };
    const fh = try r.header(ar, fin) orelse return error.UnknownBlock;
    if (!std.mem.eql(u8, &((try r.canonicalHash(fh.number)) orelse zero_hash), fin)) return error.NotCanonical;
    var stats: PruneStats = .{};
    var dead: std.ArrayList([40]u8) = .empty;
    var live: std.AutoHashMapUnmanaged(Hash, void) = .empty;
    try live.put(ar, fin.*, {});
    const old_floor = try pruneFloor(r);
    var floor = @max(old_floor, fh.number); // lowered below if the scan stops early
    {
        const c = try t.cursor(db.chain.blocks);
        defer c.close();
        var it = try c.get(.set_range, &numKey(@min(old_floor, fh.number) + 1), null);
        var cur_n: ?u64 = null; // number being scanned (≤ finalized)
        var low: u64 = 0;
        while (it) |kv| {
            if (kv.key.len != 40) return error.Corrupt;
            const n = std.mem.readInt(u64, kv.key[0..8], .big);
            const hash: Hash = kv.key[8..40].*;
            if (n <= fh.number) {
                if (cur_n == null or n != cur_n.?) {
                    if (low >= opts.prune_scan) {
                        // Bound reached at a number boundary: blocks below n are done.
                        floor = n - 1;
                        it = try c.get(.set_range, &numKey(fh.number + 1), null);
                        continue;
                    }
                    cur_n = n;
                }
                low += 1;
                stats.scanned += 1;
                const canon = (try r.canonicalHash(n)) orelse zero_hash;
                if (!std.mem.eql(u8, &canon, &hash)) try dead.append(ar, kv.key[0..40].*);
            } else {
                stats.scanned += 1;
                const h = try r.header(ar, &hash) orelse return error.Corrupt;
                if (live.contains(h.parent_hash)) try live.put(ar, hash, {}) else try dead.append(ar, kv.key[0..40].*);
            }
            it = try c.get(.next, null, null);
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
    if (floor != old_floor) try putPruneFloor(t, db.meta, floor);
    stats.floor = floor;
    try db.pruneChangesetsTo(fh.number);
    stats.changesets_to = fh.number;
    if (opts.expire_blocks > 0) stats.expired = try expire(db, ar, opts, opts.expire_blocks, opts.expire_txs);
    return stats;
}

pub const ExpireStats = struct {
    /// Blocks expired / tx-index entries deleted by this batch.
    blocks: u64 = 0,
    txs: u64 = 0,
    /// The history tail after the batch, and where the policy wants it now.
    tail: u64 = 0,
    target: u64 = 0,
    /// `since_block` with a cutoff hash: the cutoff block is not canonical yet.
    waiting: bool = false,

    pub fn done(s: ExpireStats) bool {
        return s.tail >= s.target;
    }
};

/// Where `opts.history` wants the tail now (blocks below it expire), capped
/// at the finalized block and at the block where the state head's branch
/// meets the canonical chain (both keep their bodies: `Tree.open` restores
/// from there, and reorgs never reach below the finalized block).
fn expiryTarget(r: Reader, ar: Allocator, db: *Db, opts: Options, stats: *ExpireStats) !?u64 {
    if (opts.history == .full) return null;
    const fc = try r.forkChoice() orelse return null;
    if (std.mem.eql(u8, &fc.finalized, &zero_hash)) return null;
    const base = try r.base() orelse return error.NoChainData;
    const fh = try r.header(ar, &fc.finalized) orelse return error.Corrupt;
    var want: u64 = switch (opts.history) {
        .full => unreachable,
        .since_block => |n| n,
        .keep_last => |n| (fh.number + 1) -| @max(n, 1),
    };
    if (opts.history == .since_block) if (opts.cutoff_hash) |ch| {
        // Nothing is deleted before the cutoff block is canonical with the
        // expected hash (below the base there is nothing to delete).
        if (want >= base.number) {
            const c = try r.canonicalHash(want) orelse {
                stats.waiting = true;
                return null;
            };
            if (!std.mem.eql(u8, &c, &ch)) return error.CutoffHashMismatch;
        }
    };
    want = @min(want, fh.number);
    // The state head's branch meets the canonical chain at `cur`.
    const sh = try db.getHead() orelse return null;
    var cur = try r.header(ar, &sh.hash) orelse return error.Corrupt;
    while (true) {
        const c = try r.canonicalHash(cur.number) orelse zero_hash;
        if (std.mem.eql(u8, &c, &cur.hash)) break;
        if (cur.number <= base.number) return null;
        cur = try r.header(ar, &cur.parent_hash) orelse return error.Corrupt;
    }
    return @min(want, cur.number);
}

/// One history-expiry batch in the open write transaction: move the tail up
/// towards the policy's target (`expiryTarget`), at most `max_blocks` blocks
/// and (after the first block) `max_txs` tx-index entries, deleting each
/// canonical block's body, receipts and tx-index entries (headers, `blocks`
/// and `canon` stay). Opens the write transaction only when there is work;
/// the caller commits (`Tree.setForkChoice` / `Tree.expireHistory`).
pub fn expire(db: *Db, ar: Allocator, opts: Options, max_blocks: u64, max_txs: u64) !ExpireStats {
    var stats: ExpireStats = .{};
    const r0 = try Reader.of(db);
    stats.tail = try r0.historyTail();
    stats.target = stats.tail;
    const target = try expiryTarget(r0, ar, db, opts, &stats) orelse return stats;
    stats.target = @max(target, stats.tail);
    if (stats.tail >= target or max_blocks == 0) return stats;
    const t = try db.writeTxn();
    const r: Reader = .{ .t = t, .d = db.chain, .meta = db.meta };
    var tail = stats.tail;
    while (tail < target and stats.blocks < max_blocks and (stats.blocks == 0 or stats.txs < max_txs)) : (tail += 1) {
        const hash = try r.canonicalHash(tail) orelse return error.CanonicalHole;
        if (try r.bodyRaw(&hash)) |body| {
            for (try bodyTxHashes(ar, body)) |th| {
                // Only if it points here (a tx invalid in this block may sit in a later one).
                if (try r.txLocation(&th)) |loc| {
                    if (std.mem.eql(u8, &loc.block_hash, &hash)) {
                        _ = try t.del(db.chain.txidx, &th, null);
                        stats.txs += 1;
                    }
                }
            }
        }
        _ = try t.del(db.chain.body, &hash, null);
        _ = try t.del(db.chain.rcpt, &hash, null);
        stats.blocks += 1;
    }
    var v: [8]u8 = undefined;
    std.mem.writeInt(u64, &v, tail, .big);
    try t.put(db.meta, "history_tail", &v, 0);
    stats.tail = tail;
    return stats;
}

// ---------------------------------------------------------------------------
// Consistency check (tests, crash test)
// ---------------------------------------------------------------------------

pub const Verified = struct { canonical: u64, txs: u64, stored: u64, state_head: BlockRef, expired: u64 = 0, anchors: u64 = 0 };

/// Check the invariants in the header comment; returns what was checked.
pub fn verify(db: *Db, ar: Allocator, opts: Options) !Verified {
    const r = try Reader.of(db);
    const base = try r.base() orelse return error.NoChainData;
    const fc = try r.forkChoice() orelse return error.NoChainData;
    const sh = try db.getHead() orelse return error.NoState;
    // The state head is a stored block with the store's root.
    const shh = try r.header(ar, &sh.hash) orelse return error.StateHeadNotStored;
    if (shh.number != sh.number or !std.mem.eql(u8, &shh.state_root, &sh.state_root)) return error.StateHeadMismatch;
    // History expiry: canonical blocks in (base, tail) have no body or
    // receipts (and no tx index entries: counted below), and the tail never
    // passes the finalized block.
    const tail = try r.historyTail();
    if (tail <= base.number) return error.TailBelowBase;
    if (tail > base.number + 1) {
        if (std.mem.eql(u8, &fc.finalized, &zero_hash)) return error.ExpiredWithoutFinalized;
        const fh = try r.header(ar, &fc.finalized) orelse return error.ForkChoiceNotStored;
        if (tail > fh.number) return error.TailAboveFinalized;
    }
    // Anchors (snap hand-off): canonical headers below the base, hash-linked to it.
    const lo = (try r.anchor()) orelse base.number;
    if (lo > base.number) return error.Corrupt;
    {
        var bh = try r.header(ar, &base.hash) orelse return error.HeaderMissing;
        while (bh.number > lo) {
            const c = try r.canonicalHash(bh.number - 1) orelse return error.CanonicalHole;
            if (!std.mem.eql(u8, &c, &bh.parent_hash)) return error.AnchorMismatch;
            const ah = try r.header(ar, &c) orelse return error.HeaderMissing;
            if (ah.number != bh.number - 1) return error.AnchorMismatch;
            bh = ah;
        }
    }
    const anchors = base.number - lo;
    // A snap-synced base may carry its own body + receipts (`putAnchoredBase`).
    const base_full = (try r.bodyRaw(&base.hash)) != null;
    if (base_full and try r.t.get(r.d.rcpt, &base.hash) == null) return error.ReceiptsMissing;
    // Canonical: exactly the fork-choice head's branch, base..head.
    const hh = try r.header(ar, &fc.head) orelse return error.HeadNotStored;
    var txs: u64 = 0;
    var expired: u64 = 0;
    var cur = hh;
    while (true) {
        const c = try r.canonicalHash(cur.number) orelse return error.CanonicalHole;
        if (!std.mem.eql(u8, &c, &cur.hash)) return error.CanonicalMismatch;
        if (cur.number != base.number and cur.number < tail) {
            expired += 1;
            if (try r.bodyRaw(&cur.hash) != null) return error.ExpiredBodyKept;
            if (try r.t.get(r.d.rcpt, &cur.hash) != null) return error.ExpiredReceiptsKept;
        } else if (cur.number != base.number or base_full) {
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
    if ((try r.t.stat(r.d.canon)).entries != canonical + anchors) return error.CanonicalExtra;
    if (opts.tx_index and (try r.t.stat(r.d.txidx)).entries != txs) return error.TxIndexExtra;
    for ([_]Hash{ fc.safe, fc.finalized }) |p| {
        if (std.mem.eql(u8, &p, &zero_hash)) continue;
        const ph = try r.header(ar, &p) orelse return error.ForkChoiceNotStored;
        const c = try r.canonicalHash(ph.number) orelse return error.ForkChoiceNotCanonical;
        if (!std.mem.eql(u8, &c, &p)) return error.ForkChoiceNotCanonical;
    }
    // Every stored block has its parts; above the base, a stored parent.
    // At or below the prune floor every stored block is canonical.
    const floor = try pruneFloor(r);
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
        const canonical_here = std.mem.eql(u8, &((try r.canonicalHash(h.number)) orelse zero_hash), &hash);
        if (h.number <= floor and !canonical_here) return error.SideBlockBelowPruneFloor;
        if (h.number < tail and canonical_here) continue; // expired (checked above)
        if (try r.bodyRaw(&hash) == null) return error.BodyMissing;
        if (try r.t.get(r.d.rcpt, &hash) == null) return error.ReceiptsMissing;
    }
    if ((try r.t.stat(r.d.hdr)).entries != stored + anchors) return error.HeaderExtra;
    // Bodies / receipts: every stored block but the base (unless it carries
    // its own: a snap-synced base) and the expired ones.
    const no_base: u64 = if (base_full) 0 else 1;
    if ((try r.t.stat(r.d.body)).entries + expired + no_base != stored) return error.BodyExtra;
    if ((try r.t.stat(r.d.rcpt)).entries + expired + no_base != stored) return error.ReceiptsExtra;
    return .{ .canonical = canonical, .txs = txs, .stored = stored, .state_head = .{ .number = sh.number, .hash = sh.hash }, .expired = expired, .anchors = anchors };
}

// ---------------------------------------------------------------------------
// Tests: compact receipts, history expiry
// ---------------------------------------------------------------------------

const testing = std.testing;
const Log = @import("../evm/state.zig").Log;

fn testLog(ar: Allocator, seed: u8, ntopics: usize, data_len: usize) !Log {
    const topics = try ar.alloc(Hash, ntopics);
    for (topics, 0..) |*t, i| t.* = @splat(seed +% @as(u8, @intCast(i)));
    const data = try ar.alloc(u8, data_len);
    @memset(data, seed);
    return .{ .address = @splat(seed), .topics = topics, .data = data };
}

/// A consensus receipt the way `blk.execute` builds one (bloom from the logs).
fn testReceipt(ar: Allocator, tx_type: u8, ok: bool, cum: u64, logs: []const Log) ![]const u8 {
    var bloom: blk.Bloom = @splat(0);
    for (logs) |l| {
        blk.addToBloom(&bloom, &l.address);
        for (l.topics) |t| blk.addToBloom(&bloom, &t);
    }
    return blk.encodeReceipt(ar, tx_type, ok, cum, &bloom, logs);
}

test "receipts: compact form (eth/69, no blooms) rebuilds every consensus receipt exactly" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var rs: std.ArrayList([]const u8) = .empty;
    // Every tx type, failed + successful, no logs / many logs / long data.
    for ([_]u8{ 0, 1, 2, 3, 4 }, 0..) |ty, i| {
        const logs = [_]Log{ try testLog(ar, @intCast(i * 7), 0, 0), try testLog(ar, @intCast(i * 7 + 1), 4, 300), try testLog(ar, @intCast(i * 7 + 2), 1, 55) };
        try rs.append(ar, try testReceipt(ar, ty, i % 2 == 0, 21000 * (i + 1), logs[0 .. i % 4]));
    }
    try rs.append(ar, try testReceipt(ar, 2, true, 1 << 40, &.{}));
    // Pre-Byzantium: a 32-byte post-state root instead of the status.
    {
        const l = [_]Log{try testLog(ar, 9, 2, 3)};
        const full = try testReceipt(ar, 0, true, 0, &l);
        var fit = try (try rlp.decode(full)).list();
        _ = try fit.next();
        _ = try fit.next();
        const bloom = (try fit.next()).?;
        const logs = (try fit.next()).?;
        var out: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&out, ar);
        const root: Hash = @splat(0x5a);
        try rlp.appendBytes(&out, ar, &root);
        try rlp.appendUint(&out, ar, @as(u64, 90000));
        try out.appendSlice(ar, bloom.raw);
        try out.appendSlice(ar, logs.raw);
        rlp.endList(&out, m);
        try rs.append(ar, out.items);
    }
    const compact = try encodeReceiptsCompact(ar, rs.items);
    try testing.expectEqual(compact_receipts_tag, compact[0]);
    const back = try decodeStoredReceipts(ar, compact);
    try testing.expectEqual(rs.items.len, back.len);
    for (rs.items, back) |a, b| try testing.expectEqualSlices(u8, a, b);
    // 256 + 3 bytes of bloom per receipt are gone (+ the type byte, - the typed wrapper).
    const v3 = try encodeReceipts(ar, rs.items);
    try testing.expect(v3.len - compact.len >= rs.items.len * 250);
    // A v3 value reads the same, and both give the same eth/69 entry.
    for (try decodeStoredReceipts(ar, v3), rs.items) |a, b| try testing.expectEqualSlices(u8, b, a);
    try testing.expectEqualSlices(u8, compact[1..], try storedReceipts69(ar, v3));
    try testing.expectEqualSlices(u8, compact[1..], try storedReceipts69(ar, compact));
    try testing.expectEqualSlices(u8, compact[1..], try encodeReceipts69(ar, rs.items));
    // eth/69 receipt = [type, status, cumulative gas, logs].
    var it = try (try rlp.decode(compact[1..])).list();
    var f = try (try it.next()).?.list();
    try testing.expectEqual(@as(u8, 0), try (try f.next()).?.uint(u8));
    _ = try it.next();
    f = try (try it.next()).?.list();
    try testing.expectEqual(@as(u8, 2), try (try f.next()).?.uint(u8));
    // The receipts root survives the round trip.
    try testing.expectEqualSlices(u8, &(try trie.orderedRoot(ar, rs.items)), &(try trie.orderedRoot(ar, back)));
    // Malformed: not a 4-field receipt.
    const bad = [_]u8{ 0xc3, 0x80, 0x80, 0x80 };
    try testing.expectError(error.Corrupt, encodeReceiptsCompact(ar, &.{&bad}));
}

/// A store with synthetic blocks (signed txs, synthetic receipts, no
/// execution: every block's state is the empty state, committed through
/// `Db.apply(&.{})` + `commitBlock`, so `verify` and `Tree.open` see a real
/// state head).
const TestChain = struct {
    tmp: testing.TmpDir,
    buf: [128]u8 = undefined,
    path: [:0]const u8 = undefined,
    db: Db = undefined,
    arena: std.heap.ArenaAllocator,
    root: Hash = undefined,
    g: blk.Header = undefined,
    opts: Options = .{},
    nonce: u64 = 0,

    const TB = struct { block: blk.Block, raw_len: u64, receipts: []const []const u8 };
    const sk: [32]u8 = @splat(0x42);

    fn dbOpts() statedb.Options {
        return .{ .threads = 1, .history = 64, .lmdb = .{ .no_sync = true, .map_size = 1 << 28 } };
    }

    fn init(c: *TestChain, opts: Options) !void {
        c.* = .{ .tmp = testing.tmpDir(.{}), .arena = .init(testing.allocator), .opts = opts };
        c.path = try std.fmt.bufPrintSentinel(&c.buf, ".zig-cache/tmp/{s}", .{c.tmp.sub_path}, 0);
        c.db = try Db.open(testing.allocator, c.path, dbOpts());
        const ar = c.arena.allocator();
        c.root = try c.db.apply(&.{});
        var g: blk.Header = std.mem.zeroes(blk.Header);
        g.extra_data = &.{};
        g.state_root = c.root;
        g.transactions_root = trie.empty_root;
        g.receipts_root = trie.empty_root;
        g.withdrawals_root = trie.empty_root;
        g.ommers_hash = blk.empty_ommers_hash;
        g.gas_limit = 30_000_000;
        g.hash = P.keccak(try blk.encodeHeader(ar, &g));
        c.g = g;
        try putBase(&c.db, ar, &g);
        try c.db.commitBase(0, g.hash);
    }

    fn deinit(c: *TestChain) void {
        c.db.close();
        c.arena.deinit();
        c.tmp.cleanup();
    }

    fn reopen(c: *TestChain) !void {
        c.db.close();
        c.db = try Db.open(testing.allocator, c.path, dbOpts());
    }

    /// A child of `parent` with `ntx` txs (fresh nonces); `salt` tells sibling branches apart.
    fn child(c: *TestChain, parent: *const blk.Header, salt: u8, ntx: usize) !TB {
        const ar = c.arena.allocator();
        const txs = try ar.alloc([]const u8, ntx);
        const rcpts = try ar.alloc([]const u8, ntx);
        for (txs, rcpts, 0..) |*tx, *rc, i| {
            tx.* = try @import("../chain/pool.zig").signDynamicFee(ar, &sk, 1, c.nonce, 1, 10, 21000, @as(P.Address, @splat(salt)), salt, "");
            c.nonce += 1;
            const logs = [_]Log{ try testLog(ar, salt +% @as(u8, @intCast(i)), 2, 40), try testLog(ar, salt, 1, 0) };
            rc.* = try testReceipt(ar, if (i % 3 == 0) 0 else 2, i % 4 != 1, 21000 * (i + 1), logs[0 .. i % 3]);
        }
        var h = parent.*;
        h.parent_hash = parent.hash;
        h.number = parent.number + 1;
        h.timestamp = 12 * h.number;
        h.extra_data = try ar.dupe(u8, &.{salt});
        h.transactions_root = try trie.orderedRoot(ar, txs);
        h.receipts_root = try trie.orderedRoot(ar, rcpts);
        h.hash = P.keccak(try blk.encodeHeader(ar, &h));
        var raw: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&raw, ar);
        try raw.appendSlice(ar, try blk.encodeHeader(ar, &h));
        const tm = try rlp.beginList(&raw, ar);
        for (txs) |tx| try rlp.appendBytes(&raw, ar, tx);
        rlp.endList(&raw, tm);
        try rlp.appendListHeader(&raw, ar, 0);
        try rlp.appendListHeader(&raw, ar, 0);
        rlp.endList(&raw, m);
        const b = try blk.decodeBlock(ar, raw.items, 1);
        return .{ .block = b, .raw_len = raw.items.len, .receipts = rcpts };
    }

    fn chain(c: *TestChain, parent: *const blk.Header, salt: u8, n: usize, ntx: usize) ![]TB {
        const out = try c.arena.allocator().alloc(TB, n);
        var p = parent;
        for (out) |*b| {
            b.* = try c.child(p, salt, ntx);
            p = &b.block.header;
        }
        return out;
    }

    /// Store `b` with its (empty) state commit: the state head moves to it.
    fn commit(c: *TestChain, b: *const TB) !void {
        var a = std.heap.ArenaAllocator.init(testing.allocator);
        defer a.deinit();
        const sh = (try c.db.getHead()).?;
        if (sh.number + 1 != b.block.header.number) try c.db.unwind(b.block.header.number - 1);
        try putBlock(&c.db, a.allocator(), &b.block, b.raw_len, b.receipts);
        _ = try c.db.apply(&.{});
        try c.db.commitBlock(b.block.header.number, b.block.header.hash);
    }

    /// `Tree.persistForkChoice`: canonical index, pointers, prune (+ one
    /// expiry batch) when `fin` moved; one transaction.
    fn forkChoice(c: *TestChain, head: *const TB, fin: ?*const TB) !PruneStats {
        var a = std.heap.ArenaAllocator.init(testing.allocator);
        defer a.deinit();
        const ar = a.allocator();
        const r = try Reader.of(&c.db);
        const old = (try r.forkChoice()).?.finalized;
        const f = if (fin) |x| x.block.header.hash else zero_hash;
        _ = try setCanonical(&c.db, ar, c.opts, &head.block.header.hash);
        try putForkChoice(&c.db, .{ .head = head.block.header.hash, .safe = f, .finalized = f });
        const ps = if (fin != null and !std.mem.eql(u8, &old, &f)) try prune(&c.db, ar, c.opts, &f) else PruneStats{};
        try c.db.commitWrites();
        return ps;
    }

    /// `Tree.expireHistory`: a batch in its own transaction.
    fn expireStep(c: *TestChain, max_blocks: u64) !ExpireStats {
        var a = std.heap.ArenaAllocator.init(testing.allocator);
        defer a.deinit();
        const s = expire(&c.db, a.allocator(), c.opts, max_blocks, 1 << 20) catch |e| {
            c.db.abort();
            return e;
        };
        if (s.blocks > 0) try c.db.commitWrites();
        return s;
    }

    fn verifyNow(c: *TestChain) !Verified {
        var a = std.heap.ArenaAllocator.init(testing.allocator);
        defer a.deinit();
        const v = try verify(&c.db, a.allocator(), c.opts);
        c.db.abort();
        return v;
    }

    /// Block `b` (canonical) has its history (`present`) or answers HistoryExpired;
    /// its header and canonical hash stay either way.
    fn expectHistory(c: *TestChain, b: *const TB, present: bool) !void {
        var a = std.heap.ArenaAllocator.init(testing.allocator);
        defer a.deinit();
        const ar = a.allocator();
        defer c.db.abort();
        const r = try Reader.of(&c.db);
        const n = b.block.header.number;
        try testing.expectEqualSlices(u8, &b.block.header.hash, &(try r.canonicalHash(n)).?);
        try testing.expectEqual(n, (try r.header(ar, &b.block.header.hash)).?.number);
        try testing.expectEqual(!present, try r.isExpired(n));
        if (present) {
            const sb = (try r.blockByNumber(ar, n, 1)).?;
            try testing.expectEqual(b.raw_len, sb.raw_len);
            const rs = (try r.receipts(ar, &b.block.header.hash)).?;
            for (rs, b.receipts) |x, y| try testing.expectEqualSlices(u8, y, x);
            try testing.expectEqualSlices(u8, &b.block.header.receipts_root, &(try trie.orderedRoot(ar, rs)));
            for (b.block.txs, 0..) |*tx, i| {
                const tr = (try r.receiptByTxHash(ar, &tx.hash)).?;
                try testing.expectEqual(@as(u32, @intCast(i)), tr.index);
            }
        } else {
            try testing.expectError(error.HistoryExpired, r.blockByNumber(ar, n, 1));
            try testing.expectError(error.HistoryExpired, r.receipts(ar, &b.block.header.hash));
            try testing.expectError(error.HistoryExpired, r.receipts69(ar, &b.block.header.hash));
            for (b.block.txs) |*tx| try testing.expectEqual(@as(?TxLocation, null), try r.txLocation(&tx.hash));
        }
    }

    fn tail(c: *TestChain) !u64 {
        defer c.db.abort();
        return (try Reader.of(&c.db)).historyTail();
    }
};

test "history expiry: keep_last(N) moves the tail at finalization in bounded batches" {
    var c: TestChain = undefined;
    try c.init(.{ .history = .{ .keep_last = 3 }, .expire_blocks = 2 });
    defer c.deinit();
    const a = try c.chain(&c.g, 1, 10, 3);
    for (a) |*b| try c.commit(b);
    _ = try c.forkChoice(&a[9], null);
    // No finalized block: nothing expires.
    try testing.expectEqual(@as(u64, 0), (try c.expireStep(100)).blocks);
    try testing.expectEqual(@as(u64, 1), try c.tail());
    // Finalize block 3 (a[2]): keep 1..3 → the target is 1: nothing.
    _ = try c.forkChoice(&a[9], &a[2]);
    try testing.expectEqual(@as(u64, 1), try c.tail());
    // Finalize block 7: target 5 (keep 5, 6, 7); one batch = 2 blocks.
    var ps = try c.forkChoice(&a[9], &a[6]);
    try testing.expectEqual(@as(u64, 2), ps.expired.blocks);
    try testing.expectEqual(@as(u64, 6), ps.expired.txs);
    try testing.expectEqual(@as(u64, 3), ps.expired.tail);
    try testing.expectEqual(@as(u64, 5), ps.expired.target);
    try testing.expect(!ps.expired.done());
    try testing.expectEqual(@as(u64, 2), (try c.verifyNow()).expired);
    try c.expectHistory(&a[1], false);
    try c.expectHistory(&a[2], true);
    // The catch-up path finishes it; a further step has nothing to do.
    const s = try c.expireStep(100);
    try testing.expectEqual(@as(u64, 2), s.blocks);
    try testing.expect(s.done());
    try testing.expectEqual(@as(u64, 0), (try c.expireStep(100)).blocks);
    try testing.expectEqual(@as(u64, 5), try c.tail());
    for (a[0..4]) |*b| try c.expectHistory(b, false);
    for (a[4..]) |*b| try c.expectHistory(b, true);
    const v = try c.verifyNow();
    try testing.expectEqual(@as(u64, 4), v.expired);
    try testing.expectEqual(@as(u64, 6 * 3), v.txs);
    {
        defer c.db.abort();
        const r = try Reader.of(&c.db);
        const range = try r.historyRange();
        try testing.expectEqual(@as(u64, 5), range.earliest);
        try testing.expectEqual(@as(u64, 10), range.latest);
    }
    // The tx cap bounds a batch (after its first block): 3 txs per block.
    c.opts.expire_blocks = 100;
    c.opts.expire_txs = 4;
    ps = try c.forkChoice(&a[9], &a[9]); // target 8
    try testing.expectEqual(@as(u64, 2), ps.expired.blocks);
    try testing.expectEqual(@as(u64, 7), try c.tail());
    _ = try c.verifyNow();
    // keep_last never expires the finalized block itself (keep_last 0 = 1).
    c.opts.history = .{ .keep_last = 0 };
    c.opts.expire_txs = 1 << 20;
    _ = try c.expireStep(100);
    try testing.expectEqual(@as(u64, 10), try c.tail());
    try c.expectHistory(&a[8], false);
    try c.expectHistory(&a[9], true);
    _ = try c.verifyNow();
}

test "history expiry: since_block(N) boundaries, cutoff hash, presets" {
    var c: TestChain = undefined;
    try c.init(.{ .history = .{ .since_block = 5 }, .expire_blocks = 100 });
    defer c.deinit();
    const a = try c.chain(&c.g, 1, 9, 2);
    for (a) |*b| try c.commit(b);
    // Capped at the finalized block (3): 1, 2 expire, 3 is kept.
    _ = try c.forkChoice(&a[8], &a[2]);
    try testing.expectEqual(@as(u64, 3), try c.tail());
    try c.expectHistory(&a[1], false);
    try c.expectHistory(&a[2], true);
    _ = try c.verifyNow();
    // Finalized above N: exactly the blocks below N expire.
    _ = try c.forkChoice(&a[8], &a[7]);
    try testing.expectEqual(@as(u64, 5), try c.tail());
    try c.expectHistory(&a[3], false);
    try c.expectHistory(&a[4], true);
    try testing.expectEqual(@as(u64, 4), (try c.verifyNow()).expired);
    _ = try c.forkChoice(&a[8], &a[8]);
    try testing.expectEqual(@as(u64, 5), try c.tail());

    // A cutoff hash that does not match: refused, nothing deleted.
    var d: TestChain = undefined;
    try d.init(Options.since(.{ .number = 4, .hash = @splat(0xee) }));
    defer d.deinit();
    const b = try d.chain(&d.g, 2, 6, 1);
    for (b) |*x| try d.commit(x);
    try testing.expectError(error.CutoffHashMismatch, d.forkChoice(&b[5], &b[5]));
    d.db.abort();
    try testing.expectEqual(@as(u64, 1), try d.tail());
    _ = try d.verifyNow();
    // The right hash: fine. A cutoff above the canonical chain: waits.
    d.opts.cutoff_hash = b[3].block.header.hash;
    const ps = try d.forkChoice(&b[5], &b[5]);
    try testing.expectEqual(@as(u64, 3), ps.expired.blocks);
    try testing.expectEqual(@as(u64, 4), try d.tail());
    d.opts.history = .{ .since_block = 7 };
    const s = try d.expireStep(100);
    try testing.expect(s.waiting and s.blocks == 0);
    _ = try d.verifyNow();
    // The presets: geth's prune points (first kept block = the terminal PoW block).
    const pm = Options.since(pre_merge.mainnet);
    try testing.expectEqual(@as(u64, 15537393), pm.history.since_block);
    try testing.expectEqualSlices(u8, &P.hexBytes(32, "55b11b918355b1ef9c5db810302ebad0bf2544255b530cdce90674d5887bb286"), &pm.cutoff_hash.?);
    try testing.expectEqual(@as(u64, 1450409), Options.since(pre_merge.sepolia).history.since_block);
}

test "history expiry: reorg near the cutoff, state head off the canonical chain, restart with Tree.open" {
    const gpa = testing.allocator;
    const State = @import("../evm/state.zig").State;
    const Tree = @import("../chain/tree.zig").Tree;
    const spec: @import("../chain/spec.zig").ChainSpec = .{ .chain_id = 1, .forks = &.{} };
    var c: TestChain = undefined;
    try c.init(.{ .history = .{ .keep_last = 1 }, .expire_blocks = 100 });
    defer c.deinit();
    // A = 1..6, B = 5..8 off A4.
    const a = try c.chain(&c.g, 1, 6, 2);
    const b = try c.chain(&a[3].block.header, 2, 4, 2);
    for (a) |*x| try c.commit(x);
    _ = try c.forkChoice(&a[5], null);
    // The state moves to B (B5..B7) while the head stays A6 and A4 is
    // finalized: expiry stops below A4 (the cap is min(finalized, where the
    // state branch meets canon) = 4).
    for (b[0..3]) |*x| try c.commit(x);
    var ps = try c.forkChoice(&a[5], &a[3]);
    try testing.expectEqual(@as(u64, 4), ps.expired.tail);
    _ = try c.verifyNow();
    // Reorg to B7: canonical index + tx index rewritten above A4; A4 (the
    // fork point, finalized) keeps its history.
    _ = try c.forkChoice(&b[2], &a[3]);
    try c.expectHistory(&a[3], true);
    for (b[0..3]) |*x| try c.expectHistory(x, true);
    {
        defer c.db.abort();
        const r = try Reader.of(&c.db);
        for (a[4].block.txs) |*tx| try testing.expectEqual(@as(?TxLocation, null), try r.txLocation(&tx.hash));
    }
    _ = try c.verifyNow();
    // Finalize B6: A5, A6 pruned (side), A4 and B5 expire.
    try c.commit(&b[3]);
    ps = try c.forkChoice(&b[3], &b[1]);
    try testing.expectEqual(@as(usize, 2), ps.blocks);
    try testing.expectEqual(@as(u64, 2), ps.expired.blocks);
    try testing.expectEqual(@as(u64, 6), try c.tail());
    try c.expectHistory(&a[3], false);
    try c.expectHistory(&b[0], false);
    try c.expectHistory(&b[1], true);
    const v = try c.verifyNow();
    try testing.expectEqual(@as(u64, 5), v.expired);
    try testing.expectEqual(@as(u64, 9), v.stored); // G, A1..A4, B5..B8
    // Restart: the tail is persisted; `Tree.open` restores from the finalized block.
    try c.reopen();
    try testing.expectEqual(@as(u64, 6), try c.tail());
    var st = State.init(gpa);
    defer st.deinit();
    st.attach(&c.db);
    try st.enableTracking();
    {
        var t = try Tree.open(gpa, &spec, &st, .{ .chain = c.opts });
        defer t.deinit();
        try testing.expectEqualSlices(u8, &b[1].block.header.hash, &t.base);
        try testing.expectEqual(@as(usize, 2), t.restored);
        try testing.expect(!t.repaired);
        // Nothing to catch up; the BLOCKHASH window still reaches below the tail.
        try testing.expectEqual(@as(u64, 0), (try t.expireHistory(100, 1 << 20)).blocks);
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const anc = try t.ancestry(arena.allocator(), b[3].block.header.hash);
        try testing.expectEqual(@as(u64, 0), anc.base);
        try testing.expectEqualSlices(u8, &a[0].block.header.hash, &anc.hashes[1]);
        // Finalizing B8 through the tree expires B6, B7 (keep_last 1).
        try t.setForkChoice(b[3].block.header.hash, b[3].block.header.hash, b[3].block.header.hash);
        try testing.expectEqual(@as(u64, 2), t.expired);
    }
    try testing.expectEqual(@as(u64, 8), try c.tail());
    try testing.expectEqual(@as(u64, 7), (try c.verifyNow()).expired);
    // Switching the policy to `full` later keeps what is left (no regrowth).
    c.opts.history = .full;
    try testing.expectEqual(@as(u64, 0), (try c.expireStep(100)).blocks);
    _ = try c.verifyNow();
}

test "history expiry: verify catches expired data left behind or deleted too far" {
    var c: TestChain = undefined;
    try c.init(.{ .history = .{ .keep_last = 2 }, .expire_blocks = 100 });
    defer c.deinit();
    const a = try c.chain(&c.g, 1, 5, 2);
    for (a) |*x| try c.commit(x);
    _ = try c.forkChoice(&a[4], &a[4]); // tail 4
    _ = try c.verifyNow();
    const ar = c.arena.allocator();
    const t = try c.db.writeTxn();
    // A tx-index entry of an expired block back: extra.
    var v: [36]u8 = undefined;
    v[0..32].* = a[0].block.header.hash;
    std.mem.writeInt(u32, v[32..36], 0, .big);
    try t.put(c.db.chain.txidx, &a[0].block.txs[0].hash, &v, 0);
    try testing.expectError(error.TxIndexExtra, verify(&c.db, ar, c.opts));
    _ = try t.del(c.db.chain.txidx, &a[0].block.txs[0].hash, null);
    // A body below the tail: kept by mistake.
    try t.put(c.db.chain.body, &a[1].block.header.hash, try encodeBody(ar, &a[1].block), 0);
    try testing.expectError(error.ExpiredBodyKept, verify(&c.db, ar, c.opts));
    _ = try t.del(c.db.chain.body, &a[1].block.header.hash, null);
    // The tail above the finalized block.
    var tv: [8]u8 = undefined;
    std.mem.writeInt(u64, &tv, 6, .big);
    try t.put(c.db.meta, "history_tail", &tv, 0);
    try testing.expectError(error.TailAboveFinalized, verify(&c.db, ar, c.opts));
    std.mem.writeInt(u64, &tv, 4, .big);
    try t.put(c.db.meta, "history_tail", &tv, 0);
    // A canonical entry / header of an expired block gone.
    _ = try t.del(c.db.chain.canon, &numKey(2), null);
    try testing.expectError(error.CanonicalHole, verify(&c.db, ar, c.opts));
    try t.put(c.db.chain.canon, &numKey(2), &a[1].block.header.hash, 0);
    _ = try verify(&c.db, ar, c.opts);
    _ = try t.del(c.db.chain.hdr, &a[1].block.header.hash, null);
    try testing.expectError(error.ParentNotStored, verify(&c.db, ar, c.opts));
    c.db.abort();
    _ = try c.verifyNow();
}

test "receipts: a format-v3 rcpt value (with blooms) is read like a v4 one" {
    var c: TestChain = undefined;
    try c.init(.{});
    defer c.deinit();
    const a = try c.chain(&c.g, 1, 2, 4);
    for (a) |*x| try c.commit(x);
    _ = try c.forkChoice(&a[1], null);
    // Rewrite block 1's receipts as format v3 stored them.
    const ar = c.arena.allocator();
    const t = try c.db.writeTxn();
    try t.put(c.db.chain.rcpt, &a[0].block.header.hash, try encodeReceipts(ar, a[0].receipts), 0);
    try c.db.commitWrites();
    for (a) |*x| try c.expectHistory(x, true);
    defer c.db.abort();
    const r = try Reader.of(&c.db);
    try testing.expectEqualSlices(u8, try encodeReceipts69(ar, a[0].receipts), (try r.receipts69(ar, &a[0].block.header.hash)).?);
    // The v4 value is the eth/69 entry itself.
    const raw = (try c.db.tx()).get(c.db.chain.rcpt, &a[1].block.header.hash) catch null;
    try testing.expectEqualSlices(u8, try encodeReceipts69(ar, a[1].receipts), raw.?[1..]);
}

test "prune: incremental (a later prune visits only the blocks since the last one), bounded scan, floor kept honest" {
    var c: TestChain = undefined;
    try c.init(.{});
    defer c.deinit();
    // A = 1..40, side S = 11..13 off A10.
    const a = try c.chain(&c.g, 1, 40, 0);
    const s = try c.chain(&a[9].block.header, 2, 3, 0);
    for (a[0..10]) |*x| try c.commit(x);
    for (s) |*x| try c.commit(x);
    for (a[10..]) |*x| try c.commit(x);
    _ = try c.forkChoice(&a[39], null);
    // First prune: everything above the base is visited; S dies.
    var ps = try c.forkChoice(&a[39], &a[19]);
    try testing.expectEqual(@as(u64, 43), ps.scanned);
    try testing.expectEqual(@as(usize, 3), ps.blocks);
    try testing.expectEqual(@as(u64, 20), ps.floor);
    // The next ones: only the blocks above the previous floor.
    ps = try c.forkChoice(&a[39], &a[29]);
    try testing.expectEqual(@as(u64, 20), ps.scanned);
    try testing.expectEqual(@as(u64, 30), ps.floor);
    const b = try c.chain(&a[39].block.header, 3, 10, 0);
    for (b) |*x| try c.commit(x);
    ps = try c.forkChoice(&b[9], &a[39]);
    try testing.expectEqual(@as(u64, 10 + 10), ps.scanned);
    _ = try c.verifyNow();
    // A side block attached below the floor (parent A14) lowers it: the next prune finds it.
    {
        const x = try c.child(&a[13].block.header, 4, 0);
        try putBlock(&c.db, c.arena.allocator(), &x.block, x.raw_len, x.receipts);
        try c.db.commitWrites();
        _ = try c.verifyNow();
        ps = try c.forkChoice(&b[9], &b[0]);
        try testing.expectEqual(@as(usize, 1), ps.blocks);
        try testing.expectEqual(@as(u64, 50 - 14 + 1), ps.scanned); // 15..50 + the side block
        try testing.expectEqual(@as(u64, 41), ps.floor);
    }
    // A bounded scan stops at a number boundary and resumes on the next call.
    c.opts.prune_scan = 4;
    ps = try c.forkChoice(&b[9], &b[9]); // fin 50: 42..50 below, nothing above
    try testing.expectEqual(@as(u64, 4), ps.scanned);
    try testing.expectEqual(@as(u64, 45), ps.floor);
    _ = try c.verifyNow();
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        ps = try prune(&c.db, arena.allocator(), c.opts, &b[9].block.header.hash);
        try c.db.commitWrites();
    }
    try testing.expectEqual(@as(u64, 49), ps.floor);
    _ = try c.verifyNow();
    // `verify` holds the floor to its promise.
    {
        const x = try c.child(&a[19].block.header, 5, 0);
        try putBlock(&c.db, c.arena.allocator(), &x.block, x.raw_len, x.receipts);
        try putPruneFloor(try c.db.writeTxn(), c.db.meta, 49);
        try testing.expectError(error.SideBlockBelowPruneFloor, verify(&c.db, c.arena.allocator(), c.opts));
        c.db.abort();
    }
    _ = try c.verifyNow();
}
