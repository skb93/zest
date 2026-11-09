//! Serving snap/1 (GetAccountRange / GetStorageRanges / GetByteCodes / GetTrieNodes) from the
//! disk state store (`db/statedb.zig`), answered on the session threads (`peers.zig`).
//!
//! Scope: **the head state only** — the state root in the store's `meta "head"` of the read
//! snapshot the request runs in. Requests for any other root get the empty answer (snap.md:
//! "the responder does not have that state"); bytecodes are root-independent. geth serves the
//! last 128 states (diff layers); zest's changesets would allow it (the store's `Walk` takes an
//! overlay — the pre-values of the accounts / slots changed in the last k blocks), but that is
//! not done: a geth-style syncer picks a pivot ~64 blocks below its peers' head and will move
//! on to other peers for it; zest's own syncer and any syncer that asks for the latest root are
//! served. Each request runs in its own read-only LMDB transaction (MDB_NOTLS: any thread), so
//! serving never blocks block execution and an answer is always consistent with one head.
//!
//! Semantics and limits = go-ethereum's `eth/protocols/snap/handler.go`:
//!   * the byte budget of every request is capped at `soft_response_limit` (2 MiB);
//!   * AccountRange: accounts from `origin` while ≤ budget; the first account ≥ `limit` is still
//!     included (the range proof needs it); proofs of `origin` and of the last returned account,
//!     always (deduplicated); slim account bodies;
//!   * StorageRanges: per requested account, its slots from `origin` (first account only) up to
//!     `limit`; stops at the budget (with a 10 % hard limit for a single account); no list for an
//!     account without storage (geth); a proof only when the last list is cut or `origin` ≠ 0;
//!   * ByteCodes: ≤ 1,024 hashes looked at, unknown ones skipped, the empty code hash → "";
//!   * TrieNodes: ≤ 1,024 nodes looked up, path sets `[path]` (account trie) or
//!     `[account-hash, path…]` (a storage trie); one entry per path, empty where no node
//!     starts there; a set whose account is unknown gives no entries; an empty set = bad request.
//! A malformed request is `error.BadRequest` (the session disconnects with protocol_breach).

const std = @import("std");
const Allocator = std.mem.Allocator;
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const snap = @import("snap.zig");
const statedb = @import("../db/statedb.zig");
const lmdb = @import("../db/lmdb.zig");

const Hash = snap.Hash;
const zero: Hash = @splat(0);
const ones: Hash = @splat(0xff);

pub const Answer = struct {
    /// Response code relative to the snap offset.
    code: u64,
    /// gpa-owned.
    payload: []u8,
    items: usize,
};

/// What the session threads call (thread-safe).
pub const Server = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        /// `code` is relative to the snap offset; null if it is no snap request.
        answer: *const fn (ptr: *anyopaque, gpa: Allocator, code: u64, payload: []const u8) anyerror!?Answer,
    };

    pub fn answer(s: Server, gpa: Allocator, code: u64, payload: []const u8) !?Answer {
        return s.vt.answer(s.ptr, gpa, code, payload);
    }
};

pub const Stats = struct {
    requests: [4]std.atomic.Value(u64) = @splat(.init(0)),
    /// Answers for a root we do not have (empty answers).
    unknown_root: std.atomic.Value(u64) = .init(0),
    items: std.atomic.Value(u64) = .init(0),
    bytes: std.atomic.Value(u64) = .init(0),
};

/// snap/1 over a `statedb.Db` (the head state).
pub const DiskServer = struct {
    db: *statedb.Db,
    stats: Stats = .{},

    pub fn server(self: *DiskServer) Server {
        return .{ .ptr = self, .vt = &.{ .answer = answerFn } };
    }

    fn answerFn(ptr: *anyopaque, gpa: Allocator, code: u64, payload: []const u8) anyerror!?Answer {
        const self: *DiskServer = @ptrCast(@alignCast(ptr));
        return self.answer(gpa, code, payload);
    }

    /// Head (number, hash, root) of a read snapshot.
    pub fn headOf(self: *const DiskServer, t: lmdb.Txn) !?statedb.Head {
        const v = try t.get(self.db.meta, "head") orelse return null;
        if (v.len != 72) return error.Corrupt;
        return .{ .number = std.mem.readInt(u64, v[0..8], .big), .hash = v[8..40].*, .state_root = v[40..72].* };
    }

    pub fn answer(self: *DiskServer, gpa: Allocator, code: u64, payload: []const u8) !?Answer {
        switch (code) {
            snap.Code.get_account_range, snap.Code.get_storage_ranges, snap.Code.get_byte_codes, snap.Code.get_trie_nodes => {},
            else => return null,
        }
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const ar = arena.allocator();
        const q = snap.decodeRequest(ar, code, payload) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BadRequest,
        };
        _ = self.stats.requests[@intCast(code / 2)].fetchAdd(1, .monotonic);
        const t = try self.db.env.begin(true);
        defer t.abort();
        const head = try self.headOf(t);
        const root: ?Hash = if (head) |h| h.state_root else null;
        var items: usize = 0;
        const out: []u8 = switch (q.req) {
            .account_range => |r| blk: {
                if (root == null or !std.mem.eql(u8, &r.root, &root.?)) {
                    _ = self.stats.unknown_root.fetchAdd(1, .monotonic);
                    break :blk try snap.encodeAccountRange(gpa, q.id, &.{}, &.{}, &.{});
                }
                break :blk try self.accountRange(gpa, ar, t, q.id, r, &items);
            },
            .storage_ranges => |r| blk: {
                if (root == null or !std.mem.eql(u8, &r.root, &root.?)) {
                    _ = self.stats.unknown_root.fetchAdd(1, .monotonic);
                    break :blk try snap.encodeStorageRanges(gpa, q.id, &.{}, &.{});
                }
                break :blk try self.storageRanges(gpa, ar, t, q.id, r, &items);
            },
            .byte_codes => |r| try self.byteCodes(gpa, ar, t, q.id, r, &items),
            .trie_nodes => |r| blk: {
                if (root == null or !std.mem.eql(u8, &r.root, &root.?)) {
                    _ = self.stats.unknown_root.fetchAdd(1, .monotonic);
                    break :blk try snap.encodeBytesResponse(gpa, q.id, &.{});
                }
                break :blk try self.trieNodes(gpa, ar, t, q.id, r, &items);
            },
        };
        _ = self.stats.items.fetchAdd(items, .monotonic);
        _ = self.stats.bytes.fetchAdd(out.len, .monotonic);
        return .{ .code = code + 1, .payload = out, .items = items };
    }

    fn budget(b: u64) u64 {
        return @min(b, snap.soft_response_limit);
    }

    /// Proof nodes of `keys` (deduplicated by content).
    const ProofSet = struct {
        nodes: std.ArrayList([]const u8) = .empty,
        seen: std.StringHashMapUnmanaged(void) = .empty,

        fn add(ps: *ProofSet, ar: Allocator, list: []const []const u8) !void {
            for (list) |n| {
                const gop = try ps.seen.getOrPut(ar, n);
                if (!gop.found_existing) try ps.nodes.append(ar, n);
            }
        }
    };

    fn accountRange(self: *DiskServer, gpa: Allocator, ar: Allocator, t: lmdb.Txn, id: u64, r: snap.AccountRangeReq, items: *usize) ![]u8 {
        const limit_bytes = budget(r.bytes);
        var hashes: std.ArrayList(Hash) = .empty;
        var accts: std.ArrayList(snap.Account) = .empty;
        var size: u64 = 0;
        {
            const c = try t.cursor(self.db.acct);
            defer c.close();
            var it = try c.get(.set_range, &r.origin, null);
            var slim: std.ArrayList(u8) = .empty;
            while (it) |kv| : (it = try c.get(.next, null, null)) {
                if (kv.key.len != 32) return error.Corrupt;
                const a = try statedb.decodeAccount(kv.val);
                const sa: snap.Account = .{ .nonce = a.nonce, .balance = a.balance, .storage_root = a.storage_root, .code_hash = a.code_hash };
                slim.clearRetainingCapacity();
                try snap.slimAccount(&slim, ar, sa);
                try hashes.append(ar, kv.key[0..32].*);
                try accts.append(ar, sa);
                size += 32 + slim.items.len;
                if (std.mem.order(u8, kv.key[0..32], &r.limit) != .lt or size > limit_bytes) break;
            }
        }
        var ps: ProofSet = .{};
        var tmp: std.ArrayList([]const u8) = .empty;
        try self.db.proveAccountTxn(t, ar, &r.origin, &tmp);
        try ps.add(ar, tmp.items);
        if (hashes.items.len > 0) {
            tmp = .empty;
            try self.db.proveAccountTxn(t, ar, &hashes.items[hashes.items.len - 1], &tmp);
            try ps.add(ar, tmp.items);
        }
        items.* = hashes.items.len;
        return snap.encodeAccountRange(gpa, id, hashes.items, accts.items, ps.nodes.items);
    }

    fn storageRanges(self: *DiskServer, gpa: Allocator, ar: Allocator, t: lmdb.Txn, id: u64, r: snap.StorageRangesReq, items: *usize) ![]u8 {
        const limit_bytes = budget(r.bytes);
        const hard = limit_bytes + limit_bytes / 10;
        var lists: std.ArrayList(snap.SlotList) = .empty;
        var proof: []const []const u8 = &.{};
        var size: u64 = 0;
        const c = try t.cursor(self.db.stor);
        defer c.close();
        for (r.accounts, 0..) |*acct, ai| {
            if (size >= limit_bytes) break;
            const origin: Hash = if (ai == 0 and r.origin.len == 32) r.origin[0..32].* else zero;
            const limit: Hash = if (ai == 0 and r.limit.len == 32) r.limit[0..32].* else ones;
            var ks: std.ArrayList(Hash) = .empty;
            var vs: std.ArrayList([]const u8) = .empty;
            var abort = false;
            var it = try c.get(.get_both_range, acct, &origin);
            while (it) |kv| : (it = try c.get(.next_dup, null, null)) {
                if (kv.val.len < 32) return error.Corrupt;
                if (size >= hard) {
                    abort = true;
                    break;
                }
                var enc: std.ArrayList(u8) = .empty;
                try rlp.appendUint(&enc, ar, beInt(kv.val[32..]));
                try ks.append(ar, kv.val[0..32].*);
                try vs.append(ar, enc.items);
                size += 32 + enc.items.len;
                if (std.mem.order(u8, kv.val[0..32], &limit) != .lt) {
                    abort = true;
                    break;
                }
            }
            if (ks.items.len > 0) {
                try lists.append(ar, .{ .hashes = ks.items, .values = vs.items });
                items.* += ks.items.len;
            }
            if (!std.mem.eql(u8, &origin, &zero) or (abort and ks.items.len > 0)) {
                var ps: ProofSet = .{};
                var tmp: std.ArrayList([]const u8) = .empty;
                try self.db.proveStorageTxn(t, ar, acct, &origin, &tmp);
                try ps.add(ar, tmp.items);
                if (ks.items.len > 0) {
                    tmp = .empty;
                    try self.db.proveStorageTxn(t, ar, acct, &ks.items[ks.items.len - 1], &tmp);
                    try ps.add(ar, tmp.items);
                }
                proof = ps.nodes.items;
                break;
            }
        }
        return snap.encodeStorageRanges(gpa, id, lists.items, proof);
    }

    fn byteCodes(self: *DiskServer, gpa: Allocator, ar: Allocator, t: lmdb.Txn, id: u64, r: snap.ByteCodesReq, items: *usize) ![]u8 {
        const limit_bytes = budget(r.bytes);
        var out: std.ArrayList([]const u8) = .empty;
        var size: u64 = 0;
        for (r.hashes[0..@min(r.hashes.len, snap.max_code_lookups)]) |*h| {
            if (std.mem.eql(u8, h, &snap.empty_code_hash)) {
                try out.append(ar, "");
            } else if (try t.get(self.db.code, h)) |code| {
                try out.append(ar, try ar.dupe(u8, code));
                size += code.len;
            } else continue;
            if (size > limit_bytes) break;
        }
        items.* = out.items.len;
        return snap.encodeBytesResponse(gpa, id, out.items);
    }

    fn trieNodes(self: *DiskServer, gpa: Allocator, ar: Allocator, t: lmdb.Txn, id: u64, r: snap.TrieNodesReq, items: *usize) ![]u8 {
        const limit_bytes = budget(r.bytes);
        var out: std.ArrayList([]const u8) = .empty;
        var size: u64 = 0;
        var loads: usize = 0;
        // geth `ServiceGetTrieNodesQuery`: one entry per requested path — the node, or an
        // empty item when no node starts there (also for a path too long to be one); a storage
        // path set whose account we do not have is skipped (no entries); only an empty path
        // set is a bad request.
        outer: for (r.paths) |set| {
            if (set.len == 0) return error.BadRequest;
            if (set.len == 1) {
                loads += 1;
                const n = try nodeAtCompact(self.db, t, ar, null, set[0]);
                try out.append(ar, n);
                size += n.len;
                if (size > limit_bytes or loads >= snap.max_trie_node_lookups) break;
                continue;
            }
            // The account as geth's `common.BytesToHash`: the last 32 bytes, left-padded.
            var akey: Hash = @splat(0);
            const ab = set[0][set[0].len -| 32..];
            @memcpy(akey[32 - ab.len ..], ab);
            loads += 1;
            const acct = if (try t.get(self.db.acct, &akey)) |v| try statedb.decodeAccount(v) else continue;
            const has_storage = !std.mem.eql(u8, &acct.storage_root, &trie.empty_root);
            for (set[1..]) |p| {
                loads += 1;
                const n: []const u8 = if (has_storage) try nodeAtCompact(self.db, t, ar, &akey, p) else "";
                try out.append(ar, n);
                size += n.len;
                if (size > limit_bytes or loads >= snap.max_trie_node_lookups) break :outer;
            }
        }
        items.* = out.items.len;
        return snap.encodeBytesResponse(gpa, id, out.items);
    }
};

/// The node at compact path `cpath` ("" when there is none or the path cannot name a node).
fn nodeAtCompact(db: *statedb.Db, t: lmdb.Txn, ar: Allocator, storage: ?*const Hash, cpath: []const u8) ![]const u8 {
    var pb: [64]u8 = undefined;
    const path = snap.decodeCompactPath(&pb, cpath) catch return "";
    return (try db.nodeAtTxn(t, ar, storage, path)) orelse "";
}

fn beInt(b: []const u8) u256 {
    var v: u256 = 0;
    for (b) |x| v = (v << 8) | x;
    return v;
}
