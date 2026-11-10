//! Disk-backed Ethereum state: flat hashed state + a pruned branch cache.
//!
//! Layout (one LMDB environment):
//!
//!   acct   keccak(address)                → slim account (nonce, balance,
//!                                            code hash, storage root; empty
//!                                            code / storage omitted)
//!   stor   keccak(address)  [DUPSORT]     → keccak(slot) ‖ minimal BE value
//!   code   code hash                      → bytecode
//!   atrie  0x00 ‖ nibble path             → branch record (account trie)
//!   strie  keccak(address) ‖ nibble path  → branch record (storage tries)
//!   undo   block number (8 B, BE)         → changeset (how to undo that block)
//!   meta   "head"                         → block number ‖ hash ‖ state root
//!          "version"                      → on-disk format (u32 BE, `format_version`)
//!          "forkchoice", "chain_base"     → chain pointers (`chaindb.zig`)
//!   hdr, body, rcpt, blocks, canon, txidx → chain data (`chaindb.zig`), in the
//!          same environment so a block's chain data and its state commit
//!          are one LMDB transaction
//!
//! Format versions: 1 = no `undo` table, no "version" key (before 2026-11-07);
//! 2 = changesets + head written on every commit; 3 = chain tables (2026-11-08).
//! Versions 1 and 2 are upgraded in place on open (both changes are additive:
//! blocks committed before an upgrade cannot be undone, and an upgraded
//! store has no chain data, so `chain.tree.Tree.open` refuses it with
//! `error.NoChainData`: start it again from a base with `Tree.commitBase`).
//! A higher version is refused (`error.UnsupportedFormat`).
//!
//! Changesets (`undo`): every committed block stores the state before it —
//! for each changed account its previous value (or "absent"), the previous
//! values of its changed slots (or, when the block wiped or deleted the
//! account's storage, all of its previous slots), and the code hashes the
//! block inserted. Branch records are *not* stored: they are a function of
//! the flat state, so `unwind` re-applies the inverse changes with `apply`,
//! which rewrites exactly the records the block invalidated (tests compare
//! every table byte for byte with the state before the block). The last
//! `Options.history` blocks are kept; older changesets are pruned on commit.
//!
//! State is keyed by hash so the flat tables are already in trie order (and
//! in the order snap sync delivers them). No leaf nodes are stored, and
//! branch records exist only for subtrees with at least `record_min` leaves.
//! A record holds the branch's own reference and, for each child subtree
//! with at least `ref_min` leaves, the extension path down to the child's
//! top branch plus that branch's reference and leaf count. Smaller subtrees
//! are re-derived from the flat state with a short range scan.
//!
//! Each block is applied in a single write transaction: `apply` writes the
//! flat changes, recomputes every touched storage root and the state root,
//! and rewrites the branch records it invalidated. Commit makes the block
//! durable; abort is an exact rollback.
//!
//! Roots are computed from the pre-block state with the block's changes as
//! an in-memory overlay, never from the transaction's own writes. On a clean
//! transaction the pre-block state is the last commit, so worker threads
//! (each with its own LMDB read transaction) walk and hash independent tries
//! — and the 16 top-level subtrees of large ones — while the calling thread
//! writes the flat state. Storage roots come first (phase 1), then the
//! account trie (phase 2), then the record writes that depend on them.
//!
//! Overlapped commit (`Options.overlap_sync`): the environment runs with
//! MDB_NOSYNC; `commit` returns without fsync and a background thread runs
//! `mdb_env_sync` (msync of the map) while the next block executes. The
//! next transaction's *first write* waits for that sync. Crash guarantee:
//! after a crash (process or machine) the store opens at a committed block
//! at most two blocks behind the last `commit` — never a torn mix.
//!
//! Why. While write transaction T runs, LMDB reuses only pages freed by
//! transactions ≤ T-2 (mdb.c `mdb_page_alloc`: freeDB records with txnid <
//! `mdb_find_oldest` ≤ T-1); a page freed by transaction X belonged to tree
//! X-1, so T never overwrites trees T-1 and T-2. With the wait rule, at any
//! instant either (a) the last commit C is synced: both meta pages (C, C-1)
//! and their trees are durable and the running transaction C+1 leaves them
//! alone; or (b) the sync of C is in flight and nothing was written since
//! commit C: on disk, C's meta slot holds C or still C-2, the other slot
//! C-1; trees C-1 and C-2 were durable before commit C and transaction C
//! only overwrote trees ≤ C-3. Either way the *older* on-disk meta page
//! names an intact, durable tree; only the newer one may name a tree whose
//! pages did not all reach the disk (MDB_NOSYNC + MDB_WRITEMAP: the kernel
//! flushes map pages in any order). A marker file (`unsynced_marker`, made
//! durable on open, removed after the final sync on `close`) says the store
//! may be ahead of the disk; `open` then rolls the environment back to the
//! older meta page (`lmdb.rollbackToPreviousSnapshot`, what LMDB 1.0's
//! MDB_PREVSNAPSHOT does). Assumes, like LMDB itself, that a meta page
//! write (136 bytes in one sector) is atomic.

const std = @import("std");
const must = P.must;
const Allocator = std.mem.Allocator;
const lmdb = @import("lmdb.zig");
const bld = @import("builder.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const P = @import("../primitives.zig");

pub const Hash = [32]u8;
const NodeRef = trie.NodeRef;

pub const Account = struct {
    nonce: u64 = 0,
    balance: u256 = 0,
    code_hash: Hash = P.empty_code_hash,
    storage_root: Hash = trie.empty_root,
};

pub const max_account_len = 2 + 8 + 32 + 32 + 32;

/// [flags|nonce_len][balance_len][nonce][balance][code_hash?][storage_root?]
pub fn encodeAccount(out: *[max_account_len]u8, a: Account) []const u8 {
    const has_code = !std.mem.eql(u8, &a.code_hash, &P.empty_code_hash);
    const has_storage = !std.mem.eql(u8, &a.storage_root, &trie.empty_root);
    const nb = minBytes(u64, a.nonce);
    const bb = minBytes(u256, a.balance);
    out[0] = @as(u8, @intCast(nb.len)) | (if (has_code) @as(u8, 0x10) else 0) | (if (has_storage) @as(u8, 0x20) else 0);
    out[1] = @intCast(bb.len);
    var o: usize = 2;
    @memcpy(out[o..][0..nb.len], nb.slice());
    o += nb.len;
    @memcpy(out[o..][0..bb.len], bb.slice());
    o += bb.len;
    if (has_code) {
        @memcpy(out[o..][0..32], &a.code_hash);
        o += 32;
    }
    if (has_storage) {
        @memcpy(out[o..][0..32], &a.storage_root);
        o += 32;
    }
    return out[0..o];
}

pub fn decodeAccount(b: []const u8) error{Corrupt}!Account {
    if (b.len < 2) return error.Corrupt;
    const nl = b[0] & 0x0f;
    const bl = b[1];
    if (nl > 8 or bl > 32) return error.Corrupt;
    var a: Account = .{};
    var o: usize = 2;
    if (b.len < o + nl + bl) return error.Corrupt;
    a.nonce = @intCast(beInt(b[o..][0..nl]));
    o += nl;
    a.balance = beInt(b[o..][0..bl]);
    o += bl;
    if (b[0] & 0x10 != 0) {
        if (b.len < o + 32) return error.Corrupt;
        a.code_hash = b[o..][0..32].*;
        o += 32;
    }
    if (b[0] & 0x20 != 0) {
        if (b.len < o + 32) return error.Corrupt;
        a.storage_root = b[o..][0..32].*;
        o += 32;
    }
    if (o != b.len) return error.Corrupt;
    return a;
}

fn MinBytes(comptime n: usize) type {
    return struct {
        buf: [n]u8,
        len: usize,
        fn slice(m: *const @This()) []const u8 {
            return m.buf[n - m.len ..];
        }
    };
}

fn minBytes(comptime T: type, v: T) MinBytes(@sizeOf(T)) {
    var r: MinBytes(@sizeOf(T)) = .{ .buf = undefined, .len = (@bitSizeOf(T) - @clz(v) + 7) / 8 };
    std.mem.writeInt(T, &r.buf, v, .big);
    return r;
}

fn beInt(b: []const u8) u256 {
    var v: u256 = 0;
    for (b) |c| v = (v << 8) | c;
    return v;
}

pub fn accountLeaf(out: *std.ArrayList(u8), gpa: Allocator, a: Account) !void {
    out.clearRetainingCapacity();
    const m = try rlp.beginList(out, gpa);
    try rlp.appendUint(out, gpa, a.nonce);
    try rlp.appendUint(out, gpa, a.balance);
    try rlp.appendBytes(out, gpa, &a.storage_root);
    try rlp.appendBytes(out, gpa, &a.code_hash);
    rlp.endList(out, m);
}

pub const SlotChange = struct { key: Hash, value: u256 };

pub const AccountChange = struct {
    key: Hash, // keccak(address)
    /// New account (its storage_root is ignored and recomputed); null = delete.
    account: ?Account,
    /// Drop every existing slot first (account deleted or re-created).
    wipe_storage: bool = false,
    /// Sorted by key; value 0 deletes the slot.
    slots: []const SlotChange = &.{},
    /// Bytecode to store under account.code_hash (new deployments).
    code: ?[]const u8 = null,
};

pub const Head = struct { number: u64, hash: Hash, state_root: Hash };

/// This thread's point reads (`getAccount` / `getStorage` / `getCode`) go through this read
/// transaction instead of the write transaction: prefetch workers (`chain/prefetch.zig`)
/// executing a block speculatively on the last commit.
pub threadlocal var read_txn: ?lmdb.Txn = null;

pub const Options = struct {
    /// Persist a branch record when its subtree has at least this many leaves.
    /// 64 vs 16: trie cache 3.5 vs 16.6 B/leaf, no measurable block-time
    /// difference on the synthetic benchmark (tools/bench.zig --disk).
    record_min: u64 = 64,
    /// Keep a child's reference in its parent record from this many leaves.
    ref_min: u64 = 2,
    /// Threads for the root computation, the caller included (0: the CPUs
    /// this process may run on, at most 8).
    threads: usize = 0,
    /// Use the extra threads only for blocks that change at least this many
    /// keys (accounts + slots); smaller blocks run on the caller alone.
    parallel_min: usize = 256,
    /// With extra threads, split a trie with at least this many changed keys
    /// into one task per top-level nibble.
    split_min: usize = 128,
    /// Keep changesets for this many recent blocks: `unwind` can return to
    /// any block ≥ head − history. 0 disables changesets.
    history: u64 = 128,
    /// Commit without fsync and sync in the background (see "Overlapped
    /// commit" above). Implies MDB_NOSYNC; `lmdb.no_sync` is ignored.
    overlap_sync: bool = false,
    lmdb: lmdb.Env.Options = .{},
};

/// 1: state; 2: + changesets (`undo`); 3: + chain tables; 4: compact
/// receipts (no blooms) + history expiry (`chaindb.zig`). Every step is
/// readable by the next one's code (v3 receipt values stay readable), so
/// older stores are upgraded in place by rewriting the version.
pub const format_version: u32 = 4;

/// Present while an overlapped-sync store may be ahead of the disk.
pub const unsynced_marker = "zest-unsynced";

/// The pre-state of one account, collected while a transaction applies changes.
const PendingAcct = struct {
    /// At the start of the transaction (storage root dropped); null = absent.
    pre: ?Account,
    /// `slots` holds the account's whole storage at the start of the
    /// transaction (it was wiped or deleted since); otherwise only the
    /// previous values of the slots changed so far (0 = absent).
    complete: bool = false,
    slots: std.AutoArrayHashMapUnmanaged(Hash, u256) = .empty,
};

/// The changeset being collected for the open transaction.
const Pending = struct {
    arena: std.heap.ArenaAllocator,
    accounts: std.AutoArrayHashMapUnmanaged(Hash, PendingAcct) = .empty,
    /// Code entries the transaction inserted.
    codes: std.ArrayList(Hash) = .empty,
    /// An `apply` ran in this transaction (it becomes a block on commit).
    active: bool = false,
    /// State root before the first apply (null: unknown, e.g. a store that
    /// predates the head record).
    pre_root: ?Hash = null,
    /// State root after the last apply.
    root: Hash = undefined,

    fn reset(p: *Pending) void {
        p.accounts = .empty;
        p.codes = .empty;
        p.active = false;
        p.pre_root = null;
        _ = p.arena.reset(.{ .retain_with_limit = 16 << 20 });
    }
};

/// A decoded changeset: how to turn the state after block `number` back
/// into the state before it.
pub const Changeset = struct {
    hash: Hash, // of the block it undoes
    root: Hash, // state root after that block
    prev: ?Head, // head before the block (null: there was none)
    pre_root: ?Hash, // state root before the block, if known
    /// Inverse changes, sorted by key (feed to `apply`).
    changes: []AccountChange,
    /// Code entries to delete (inserted by the block).
    codes: []const Hash,
};

fn blockKey(n: u64) [8]u8 {
    var k: [8]u8 = undefined;
    std.mem.writeInt(u64, &k, n, .big);
    return k;
}

pub const Db = struct {
    gpa: Allocator,
    env: lmdb.Env,
    meta: lmdb.Dbi,
    acct: lmdb.Dbi,
    stor: lmdb.Dbi,
    code: lmdb.Dbi,
    atrie: lmdb.Dbi,
    strie: lmdb.Dbi,
    undo: lmdb.Dbi,
    /// Chain tables (`chaindb.zig`).
    chain: ChainDbis,
    opts: Options,
    txn: ?lmdb.Txn = null,
    /// The open write transaction holds writes (it is no longer the last
    /// committed state, so roots can't be computed from a read snapshot).
    dirty: bool = false,
    /// Per-thread scratch for the root computation; [0] is the caller's.
    workers: []Worker,
    /// Time spent in `apply`, summed over calls (ns).
    timing: Timing = .{},
    /// The last `apply`: its account keys (sorted) and each live account's resulting
    /// storage root (what `writeAccounts` stored), so the caller can refresh cached
    /// storage roots after the commit without reading the accounts back. In the
    /// workers[0] arena: valid until the next `apply`.
    applied_keys: []const Hash = &.{},
    applied_roots: []const Hash = &.{},
    /// Changeset of the open transaction.
    pending: Pending,
    /// Off while `unwind` applies a changeset (nothing to record).
    recording: bool = true,
    /// The environment directory (for the overlapped-sync marker).
    dir: [:0]u8,
    /// Overlapped sync: the background `mdb_env_sync` of the last commit.
    sync_thread: ?std.Thread = null,
    /// Its result (heap cell: the thread may outlive a move of `Db`). Sticky:
    /// after a failed sync every write fails.
    sync_rc: *c_int,
    /// Called around every commit of a transaction that wrote something
    /// (the crash test records which commits landed).
    commit_hook: ?CommitHook = null,
    /// Committed write transactions (diagnostics).
    commits: u64 = 0,
    /// Point reads through `getAccount` / `getStorage` / `getCode` (the executor's cache
    /// misses; diagnostics): counts and time spent (ns), summed.
    reads: Reads = .{},

    pub const Reads = struct {
        accounts: u64 = 0,
        slots: u64 = 0,
        codes: u64 = 0,
        ns: u64 = 0,

        fn note(r: *Reads, which: *u64, t0: u64) void {
            if (read_txn != null) return; // a prefetch worker's (diagnostics are the executor's)
            which.* += 1;
            r.ns += nowNs() - t0;
        }
    };

    pub const ChainDbis = struct { hdr: lmdb.Dbi, body: lmdb.Dbi, rcpt: lmdb.Dbi, blocks: lmdb.Dbi, canon: lmdb.Dbi, txidx: lmdb.Dbi };

    pub const CommitHook = struct {
        ctx: *anyopaque,
        /// `landed` false: about to commit (`head` = the head it will hold);
        /// true: committed (`head` read back from a fresh read transaction).
        f: *const fn (ctx: *anyopaque, landed: bool, head: ?Head) void,
    };

    pub const Timing = struct {
        applies: u64 = 0,
        /// Storage roots (with the flat writes on this thread alongside).
        storage: u64 = 0,
        flat_writes: u64 = 0,
        /// Account root (with account + storage record writes alongside).
        accounts: u64 = 0,
        account_writes: u64 = 0,
        /// Everything else: setup, combining split tries, account-trie records.
        rest: u64 = 0,
        /// Overlapped sync: time the first write of a transaction waited
        /// for the previous commit's background sync (inside `apply`).
        sync_wait: u64 = 0,
    };

    /// `path` must be an existing directory.
    pub fn open(gpa: Allocator, path: [:0]const u8, opts: Options) !Db {
        std.debug.assert(opts.ref_min >= 2 and opts.record_min >= opts.ref_min);
        // Killed while the environment was first created: nothing was ever
        // committed, start fresh (`lmdb.removeUnfinishedCreate`).
        _ = try lmdb.removeUnfinishedCreate(path);
        // A store left by an overlapped-sync session that did not close
        // cleanly may be ahead of the disk: go back to the older meta page,
        // which always names a durable tree (see "Overlapped commit").
        const unsynced = lmdb.fileExists(path, unsynced_marker);
        if (unsynced) _ = try lmdb.rollbackToPreviousSnapshot(path);
        var lopts = opts.lmdb;
        if (opts.overlap_sync) {
            lopts.no_sync = true;
            try lmdb.createDurable(path, unsynced_marker);
        } else if (unsynced) {
            lmdb.removeFile(path, unsynced_marker);
            try lmdb.syncDir(path);
        }
        const env = try lmdb.Env.open(path, lopts);
        errdefer env.close();
        const t = try env.begin(false);
        errdefer t.abort();
        const c = lmdb.flags.create;
        const nthreads = if (opts.threads != 0) opts.threads else @min(8, std.Thread.getCpuCount() catch 1);
        const workers = try gpa.alloc(Worker, @max(1, nthreads));
        errdefer gpa.free(workers);
        for (workers) |*w| w.* = .init(gpa, opts.record_min);
        const dir = try gpa.dupeSentinel(u8, path, 0);
        errdefer gpa.free(dir);
        const rc = try gpa.create(c_int);
        errdefer gpa.destroy(rc);
        rc.* = 0;
        const db: Db = .{
            .gpa = gpa,
            .env = env,
            .meta = try t.openDb("meta", c),
            .acct = try t.openDb("acct", c),
            .stor = try t.openDb("stor", c | lmdb.flags.dupsort),
            .code = try t.openDb("code", c),
            .atrie = try t.openDb("atrie", c),
            .strie = try t.openDb("strie", c),
            .undo = try t.openDb("undo", c),
            .chain = .{
                .hdr = try t.openDb("hdr", c),
                .body = try t.openDb("body", c),
                .rcpt = try t.openDb("rcpt", c),
                .blocks = try t.openDb("blocks", c),
                .canon = try t.openDb("canon", c),
                .txidx = try t.openDb("txidx", c),
            },
            .opts = opts,
            .workers = workers,
            .pending = .{ .arena = .init(gpa) },
            .dir = dir,
            .sync_rc = rc,
        };
        const old: ?u32 = if (try t.get(db.meta, "version")) |v| (if (v.len == 4) std.mem.readInt(u32, v[0..4], .big) else return error.UnsupportedFormat) else null;
        if (old != null and old.? > format_version) return error.UnsupportedFormat;
        if (old == null or old.? < format_version) {
            // New store, or version 1..3 (additive changes / both receipt
            // formats read: upgrade in place).
            var v: [4]u8 = undefined;
            std.mem.writeInt(u32, &v, format_version, .big);
            try t.put(db.meta, "version", &v, 0);
        }
        try t.commit();
        if (opts.overlap_sync) try env.sync();
        return db;
    }

    pub fn close(db: *Db) void {
        db.abort();
        if (db.opts.overlap_sync) {
            const ok = if (db.waitSync()) |_| true else |_| false;
            if (ok and lmdb.syncRaw(db.env) == 0) lmdb.removeFile(db.dir, unsynced_marker);
        }
        for (db.workers) |*w| w.deinit();
        db.gpa.free(db.workers);
        db.pending.arena.deinit();
        db.gpa.free(db.dir);
        db.gpa.destroy(db.sync_rc);
        db.env.close();
    }

    /// The current write transaction (begun lazily).
    pub fn tx(db: *Db) !lmdb.Txn {
        if (db.txn) |t| return t;
        db.txn = try db.env.begin(false);
        db.dirty = false;
        return must(db.txn, "open transaction");
    }

    /// Commit the open transaction. If it applied changes it is recorded as
    /// the next block — head number + 1 (0 on an empty store), zero hash —
    /// exactly like `commitBlock`.
    pub fn commit(db: *Db) !void {
        if (db.txn == null) return;
        if (!db.pending.active) return db.commitTxn();
        const prev = try db.getHead();
        return db.commitBlock(if (prev) |h| h.number + 1 else 0, @splat(0));
    }

    /// Commit the open transaction's changes as block `number` (`hash`): the
    /// head becomes (number, hash, root of the last `apply`), the block's
    /// changeset is stored and changesets older than `history` blocks are
    /// pruned, all atomically. `number` must follow the current head.
    pub fn commitBlock(db: *Db, number: u64, hash: Hash) !void {
        const t = try db.tx();
        if (!db.pending.active) return error.NothingApplied;
        const prev = try db.getHead();
        if (prev) |h| if (number != h.number + 1) return error.NonSequentialBlock;
        try db.waitSync();
        const head: Head = .{ .number = number, .hash = hash, .state_root = db.pending.root };
        try db.pruneChangesets(t, number);
        if (db.opts.history > 0) {
            var arena_state = std.heap.ArenaAllocator.init(db.gpa);
            defer arena_state.deinit();
            const v = try db.encodeChangeset(arena_state.allocator(), head, prev);
            try t.put(db.undo, &blockKey(number), v, 0);
        }
        try db.writeHead(t, head);
        try db.commitTxn();
    }

    /// Commit the open transaction's changes as a new base, e.g. after
    /// importing a state: head = (number, hash, root of the last `apply`),
    /// no changeset, every existing changeset dropped (none leads back from
    /// here).
    pub fn commitBase(db: *Db, number: u64, hash: Hash) !void {
        const t = try db.tx();
        if (!db.pending.active) return error.NothingApplied;
        try db.waitSync();
        try t.drop(db.undo);
        try db.writeHead(t, .{ .number = number, .hash = hash, .state_root = db.pending.root });
        try db.commitTxn();
    }

    pub fn abort(db: *Db) void {
        const t = db.txn orelse return;
        db.txn = null;
        db.pending.reset();
        t.abort();
    }

    fn commitTxn(db: *Db) !void {
        const t = db.txn orelse return;
        const wrote = db.dirty;
        const hook = if (wrote) db.commit_hook else null;
        if (hook) |h| h.f(h.ctx, false, db.getHead() catch null);
        db.txn = null;
        db.pending.reset();
        try t.commit();
        if (wrote) db.commits += 1;
        if (db.opts.overlap_sync and wrote) db.startSync();
        if (hook) |h| {
            const rt = db.env.begin(true) catch return;
            defer rt.abort();
            const v = rt.get(db.meta, "head") catch null;
            h.f(h.ctx, true, if (v) |x| (if (x.len == 72) Head{ .number = std.mem.readInt(u64, x[0..8], .big), .hash = x[8..40].*, .state_root = x[40..72].* } else null) else null);
        }
    }

    /// The open write transaction, for writes outside the state tables
    /// (chain data, `chaindb.zig`) that must commit with it. Like any first
    /// write of a transaction it waits for the overlapped sync of the last
    /// commit, and it marks the transaction as writing (its commit then
    /// syncs). Call it after the block's `apply`: in a transaction marked
    /// writing, later roots are computed without the read snapshot
    /// (correct, single-threaded).
    pub fn writeTxn(db: *Db) !lmdb.Txn {
        const t = try db.tx();
        try db.waitSync();
        db.dirty = true;
        return t;
    }

    /// Commit a transaction that wrote no state (e.g. a fork-choice update);
    /// one that applied state changes must be committed as a block.
    pub fn commitWrites(db: *Db) !void {
        if (db.pending.active) return error.UncommittedBlock;
        try db.commitTxn();
    }

    /// Delete the changesets of blocks ≤ `limit` (e.g. the finalized block:
    /// nothing at or below it is unwound to). In the open write transaction.
    pub fn pruneChangesetsTo(db: *Db, limit: u64) !void {
        const t = try db.writeTxn();
        const c = try t.cursor(db.undo);
        defer c.close();
        var it = try c.get(.first, null, null);
        while (it) |kv| {
            if (kv.key.len != 8 or std.mem.readInt(u64, kv.key[0..8], .big) > limit) break;
            try c.del(false);
            it = try c.get(.next, null, null);
        }
    }

    /// `sync_rc` while the background sync runs.
    const sync_running: c_int = 0x7fff_fff0;

    fn syncMain(env: lmdb.Env, rc: *c_int) void {
        @atomicStore(c_int, rc, lmdb.syncRaw(env), .release);
    }

    fn startSync(db: *Db) void {
        std.debug.assert(db.sync_thread == null);
        if (db.sync_rc.* != 0) return;
        db.sync_rc.* = sync_running;
        db.sync_thread = std.Thread.spawn(.{}, syncMain, .{ db.env, db.sync_rc }) catch {
            syncMain(db.env, db.sync_rc);
            return;
        };
    }

    /// Overlapped sync: the last commit's background sync is still running (a write now
    /// would wait for it, `waitSync`).
    pub fn syncInFlight(db: *const Db) bool {
        return db.sync_thread != null and @atomicLoad(c_int, db.sync_rc, .acquire) == sync_running;
    }

    /// Overlapped sync: before the first write of a transaction, wait until
    /// the previous commit is durable.
    fn waitSync(db: *Db) !void {
        if (db.sync_thread) |th| {
            const t0 = nowNs();
            th.join();
            db.sync_thread = null;
            db.timing.sync_wait += nowNs() - t0;
        }
        if (db.sync_rc.* != 0) {
            try lmdb.checkCode(db.sync_rc.*);
            return error.Lmdb;
        }
    }

    fn writeHead(db: *Db, t: lmdb.Txn, h: Head) !void {
        var v: [72]u8 = undefined;
        std.mem.writeInt(u64, v[0..8], h.number, .big);
        v[8..40].* = h.hash;
        v[40..72].* = h.state_root;
        db.dirty = true;
        try t.put(db.meta, "head", &v, 0);
    }

    /// Delete the changesets of blocks ≤ head − history.
    fn pruneChangesets(db: *Db, t: lmdb.Txn, head: u64) !void {
        if (head < db.opts.history) return;
        const limit = head - db.opts.history;
        const c = try t.cursor(db.undo);
        defer c.close();
        var it = try c.get(.first, null, null);
        while (it) |kv| {
            if (kv.key.len != 8 or std.mem.readInt(u64, kv.key[0..8], .big) > limit) break;
            db.dirty = true;
            try c.del(false);
            it = try c.get(.next, null, null); // NEXT after a delete yields the following item
        }
    }

    // ------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------

    /// The transaction point reads use: this thread's `read_txn` if set (a prefetch
    /// worker), else the write transaction.
    fn readTxn(db: *Db) !lmdb.Txn {
        return read_txn orelse db.tx();
    }

    pub fn getAccount(db: *Db, key: *const Hash) !?Account {
        const t0 = nowNs();
        defer db.reads.note(&db.reads.accounts, t0);
        const v = try (try db.readTxn()).get(db.acct, key) orelse return null;
        return try decodeAccount(v);
    }

    pub fn getStorage(db: *Db, akey: *const Hash, skey: *const Hash) !u256 {
        const t0 = nowNs();
        defer db.reads.note(&db.reads.slots, t0);
        const c = try (try db.readTxn()).cursor(db.stor);
        defer c.close();
        const kv = try c.get(.get_both_range, akey, skey) orelse return 0;
        if (kv.val.len < 32 or !std.mem.eql(u8, kv.val[0..32], skey)) return 0;
        return beInt(kv.val[32..]);
    }

    /// Points into the map: copy before the next write.
    pub fn getCode(db: *Db, code_hash: *const Hash) !?[]const u8 {
        const t0 = nowNs();
        defer db.reads.note(&db.reads.codes, t0);
        return (try db.readTxn()).get(db.code, code_hash);
    }

    /// Prefetch: read the branch records a root walk through the account (`storage`
    /// null) or storage-trie leaf `key` would visit (paths of 1..`max_depth` nibbles), so
    /// their pages are in memory when `apply` needs them. `t`: a read transaction.
    pub fn touchRecordPath(db: *Db, t: lmdb.Txn, storage: ?*const Hash, key: *const Hash, max_depth: usize) void {
        var buf: [32 + 64]u8 = undefined;
        const pre: usize = if (storage) |k| blk: {
            @memcpy(buf[0..32], k);
            break :blk 32;
        } else blk: {
            buf[0] = 0;
            break :blk 1;
        };
        const depth = @min(max_depth, 64);
        for (0..depth) |i| buf[pre + i] = if (i % 2 == 0) key[i / 2] >> 4 else key[i / 2] & 0x0f;
        const dbi = if (storage != null) db.strie else db.atrie;
        var d: usize = 1;
        while (d <= depth) : (d += 1) _ = t.get(dbi, buf[0 .. pre + d]) catch return;
    }

    /// Store bytecodes the state references but the store lacks (fetched from peers;
    /// `codes[i]` must hash to `hashes[i]` — the caller checked). One committed transaction
    /// with nothing else in it: no block, no changeset (an unwind never deletes them). Call
    /// between blocks (no applied changes open).
    pub fn putMissingCodes(db: *Db, hashes: []const Hash, codes: []const []const u8) !void {
        const t = try db.writeTxn();
        for (hashes, codes) |*h, c| t.put(db.code, h, c, lmdb.flags.nooverwrite) catch |e| switch (e) {
            error.LmdbKeyExist => {},
            else => return e,
        };
        try db.commitWrites();
    }

    // ------------------------------------------------------------------
    // Merkle proofs (EIP-1186) from the flat state + branch records
    // ------------------------------------------------------------------

    /// Proof of account `key` (= keccak(address)) in the account trie of the
    /// open transaction's state (the last commit when clean): the RLP of every
    /// node on the path, root first, hashed nodes only plus the root (geth
    /// `Trie.Prove`); an absent key gets the exclusion proof. See `proveIn`.
    pub fn proveAccount(db: *Db, ar: Allocator, key: *const Hash, out: *std.ArrayList([]const u8)) !void {
        const cur = try db.getAccount(key);
        const ch = [1]AccountChange{.{ .key = key.*, .account = cur }};
        const sroots = [1]?Hash{null};
        const changed = [1]Hash{key.*};
        const job: Job = .{ .sp = .accounts, .changed = &changed, .accounts = &ch, .sroots = &sroots };
        try db.proveIn(ar, &job, key, out);
    }

    /// Proof of slot `skey` (= keccak(slot)) in the storage trie of account `akey`.
    pub fn proveStorage(db: *Db, ar: Allocator, akey: *const Hash, skey: *const Hash, out: *std.ArrayList([]const u8)) !void {
        const v = try db.getStorage(akey, skey);
        const sl = [1]SlotChange{.{ .key = skey.*, .value = v }};
        const changed = [1]Hash{skey.*};
        const job: Job = .{ .sp = .{ .storage = akey }, .changed = &changed, .slots = &sl };
        try db.proveIn(ar, &job, skey, out);
    }

    /// The nodes on `key`'s path are rebuilt, not stored (no leaves or
    /// extension nodes are on disk; records may stop above the key when
    /// `record_min` > 1). The root walk is run with `key` as the only "changed"
    /// key, overlaid with its *current* value: it then descends exactly the
    /// records on the key's path, emits every subtree off the path as one
    /// opaque item (its recorded ref) and the small subtree around the key as
    /// leaves from the flat state. Every node on the path is then built from
    /// that item stream by `bld.Builder.node` at the node's depth (its
    /// encoding is the builder's level-0 buffer); the walk never places the
    /// key's path inside an opaque item, so each such node is fully known.
    fn proveIn(db: *Db, ar: Allocator, job: *const Job, key: *const Hash, out: *std.ArrayList([]const u8)) !void {
        return db.proveInTxn(try db.tx(), ar, job, key, out);
    }

    // --- read-only variants on a caller's transaction (snap/1 serving, `p2p/snapserve.zig`;
    // additive, agent 41, 2026-11-09). `t` may be any read transaction of this environment
    // (MDB_NOTLS: any thread); nothing here touches `db.txn`, the workers or the pending
    // changeset, so session threads can serve while the executor commits blocks.

    /// `proveAccount` against `t`'s snapshot.
    pub fn proveAccountTxn(db: *Db, t: lmdb.Txn, ar: Allocator, key: *const Hash, out: *std.ArrayList([]const u8)) !void {
        const cur: ?Account = if (try t.get(db.acct, key)) |v| try decodeAccount(v) else null;
        const ch = [1]AccountChange{.{ .key = key.*, .account = cur }};
        const sroots = [1]?Hash{null};
        const changed = [1]Hash{key.*};
        const job: Job = .{ .sp = .accounts, .changed = &changed, .accounts = &ch, .sroots = &sroots };
        try db.proveInTxn(t, ar, &job, key, out);
    }

    /// `proveStorage` against `t`'s snapshot.
    pub fn proveStorageTxn(db: *Db, t: lmdb.Txn, ar: Allocator, akey: *const Hash, skey: *const Hash, out: *std.ArrayList([]const u8)) !void {
        var v: u256 = 0;
        {
            const c = try t.cursor(db.stor);
            defer c.close();
            if (try c.get(.get_both_range, akey, skey)) |kv| {
                if (kv.val.len >= 32 and std.mem.eql(u8, kv.val[0..32], skey)) v = beInt(kv.val[32..]);
            }
        }
        const sl = [1]SlotChange{.{ .key = skey.*, .value = v }};
        const changed = [1]Hash{skey.*};
        const job: Job = .{ .sp = .{ .storage = akey }, .changed = &changed, .slots = &sl };
        try db.proveInTxn(t, ar, &job, skey, out);
    }

    /// RLP of the trie node that starts at nibble `path` of the account trie (`storage` null)
    /// or of `storage`'s storage trie, as stored in `t`'s snapshot (geth `trie.GetNode`
    /// semantics: null when no node starts exactly there — no key with that prefix, or `path`
    /// ends inside an extension or leaf key). Like a proof: the walk runs with the first key
    /// under `path` as the only "changed" key (overlaid with its own value), so every record on
    /// the way down is descended and the node at `path` is built from known children.
    pub fn nodeAtTxn(db: *Db, t: lmdb.Txn, ar: Allocator, storage: ?*const Hash, path: []const u8) !?[]const u8 {
        if (path.len > 64) return null;
        for (path) |n| if (n > 15) return null;
        const lb = Walk.lowerBound(path);
        var key: Hash = undefined;
        var job: Job = undefined;
        if (storage) |akey| {
            const c = try t.cursor(db.stor);
            defer c.close();
            const kv = try c.get(.get_both_range, akey, &lb) orelse return null;
            if (kv.val.len < 32) return error.Corrupt;
            key = kv.val[0..32].*;
            if (!Walk.hasNibblePrefix(&key, path)) return null;
            const sl = try ar.alloc(SlotChange, 1);
            sl[0] = .{ .key = key, .value = beInt(kv.val[32..]) };
            const ch = try ar.alloc(Hash, 1);
            ch[0] = key;
            job = .{ .sp = .{ .storage = akey }, .changed = ch, .slots = sl };
        } else {
            const c = try t.cursor(db.acct);
            defer c.close();
            const kv = try c.get(.set_range, &lb, null) orelse return null;
            if (kv.key.len != 32) return error.Corrupt;
            key = kv.key[0..32].*;
            if (!Walk.hasNibblePrefix(&key, path)) return null;
            const ac = try ar.alloc(AccountChange, 1);
            ac[0] = .{ .key = key, .account = try decodeAccount(kv.val) };
            const sr = try ar.alloc(?Hash, 1);
            sr[0] = null;
            const ch = try ar.alloc(Hash, 1);
            ch[0] = key;
            job = .{ .sp = .accounts, .changed = ch, .accounts = ac, .sroots = sr };
        }
        var w: Walk = .{ .db = db, .t = t, .ar = ar, .job = &job };
        defer w.deinit();
        try w.emitAll();
        var b = bld.Builder.init(ar);
        b.min_built = std.math.maxInt(u64);
        defer b.deinit();
        const kn = bld.nibbles(&key);
        var items: []const bld.Item = w.items.items;
        var depth: usize = 0;
        while (items.len > 0) {
            if (depth == path.len) {
                if (items.len == 1 and items[0].ref != null and items[0].path.len == depth) return error.OpaqueOnProofPath;
                _ = try b.node(items, depth, 0);
                return try ar.dupe(u8, b.scratch.items[0].items);
            }
            if (items.len == 1) return null; // `path` ends inside a leaf's key
            const p0 = items[0].path[depth..];
            const lcp = std.mem.indexOfDiff(u8, p0, items[items.len - 1].path[depth..]) orelse return error.Corrupt;
            if (lcp > 0) {
                if (depth + lcp > path.len) return null; // inside an extension
                depth += lcp;
                continue;
            }
            const nib = kn[depth];
            var lo: usize = 0;
            while (lo < items.len and items[lo].path[depth] < nib) lo += 1;
            var hi = lo;
            while (hi < items.len and items[hi].path[depth] == nib) hi += 1;
            items = items[lo..hi];
            depth += 1;
        }
        return null;
    }

    fn proveInTxn(db: *Db, t: lmdb.Txn, ar: Allocator, job: *const Job, key: *const Hash, out: *std.ArrayList([]const u8)) !void {
        var w: Walk = .{ .db = db, .t = t, .ar = ar, .job = job };
        defer w.deinit();
        try w.emitAll();
        var b = bld.Builder.init(ar);
        b.min_built = std.math.maxInt(u64);
        defer b.deinit();
        const kn = bld.nibbles(key);
        var items: []const bld.Item = w.items.items;
        var depth: usize = 0;
        var first = true;
        while (items.len > 0) {
            if (items.len == 1 and items[0].ref != null and items[0].path.len == depth) return error.OpaqueOnProofPath;
            const r = try b.node(items, depth, 0);
            if (first or r.ref.is_hash) try out.append(ar, try ar.dupe(u8, b.scratch.items[0].items));
            first = false;
            const p0 = items[0].path[depth..];
            if (items.len == 1) {
                // A leaf ends the path; an extension above an opaque branch
                // (which cannot be on the key's path) ends an exclusion proof.
                if (items[0].ref != null and std.mem.startsWith(u8, kn[depth..], p0)) return error.OpaqueOnProofPath;
                return;
            }
            const lcp = std.mem.indexOfDiff(u8, p0, items[items.len - 1].path[depth..]) orelse return error.Corrupt;
            if (lcp > 0) { // extension: the key must follow it
                if (!std.mem.eql(u8, kn[depth..][0..lcp], p0[0..lcp])) return;
                depth += lcp;
                continue;
            }
            const nib = kn[depth];
            var lo: usize = 0;
            while (lo < items.len and items[lo].path[depth] < nib) lo += 1;
            var hi = lo;
            while (hi < items.len and items[hi].path[depth] == nib) hi += 1;
            items = items[lo..hi];
            depth += 1;
        }
    }

    pub fn getHead(db: *Db) !?Head {
        const v = try (try db.tx()).get(db.meta, "head") orelse return null;
        if (v.len != 72) return error.Corrupt;
        return .{ .number = std.mem.readInt(u64, v[0..8], .big), .hash = v[8..40].*, .state_root = v[40..72].* };
    }

    // ------------------------------------------------------------------
    // Changesets and unwinding
    // ------------------------------------------------------------------

    /// Undo committed blocks until the head is block `to` (the state, branch
    /// records, code table and head become exactly what they were after
    /// that block). One transaction per undone block, so a crash part-way
    /// leaves the store at an intermediate block. Fails without changing
    /// anything if a needed changeset was pruned (`error.ChangesetPruned`).
    /// The open transaction must not hold writes.
    pub fn unwind(db: *Db, to: u64) !void {
        if (db.txn != null and db.dirty) return error.UncommittedChanges;
        const head = try db.getHead() orelse return error.NoHead;
        if (to > head.number) return error.UnwindAhead;
        {
            const t = try db.tx();
            var n = to + 1;
            while (n <= head.number) : (n += 1) {
                if (try t.get(db.undo, &blockKey(n)) == null) return error.ChangesetPruned;
            }
        }
        var n = head.number;
        while (n > to) : (n -= 1) try db.unwindOne(n);
    }

    fn unwindOne(db: *Db, number: u64) !void {
        errdefer db.abort();
        var arena_state = std.heap.ArenaAllocator.init(db.gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        const t = try db.tx();
        const head = try db.getHead() orelse return error.NoHead;
        if (head.number != number) return error.Corrupt;
        const key = blockKey(number);
        const raw = try t.get(db.undo, &key) orelse return error.ChangesetPruned;
        const cs = try decodeChangeset(ar, try ar.dupe(u8, raw));
        if (!std.mem.eql(u8, &cs.hash, &head.hash) or !std.mem.eql(u8, &cs.root, &head.state_root)) return error.Corrupt;
        db.recording = false;
        defer db.recording = true;
        const root = try db.apply(cs.changes);
        const want = if (cs.prev) |p| p.state_root else cs.pre_root;
        if (want) |w| if (!std.mem.eql(u8, &root, &w)) return error.UnwindRootMismatch;
        for (cs.codes) |h| _ = try t.del(db.code, &h, null);
        _ = try t.del(db.undo, &key, null);
        if (cs.prev) |p| try db.writeHead(t, p) else _ = try t.del(db.meta, "head", null);
        try db.commitTxn();
    }

    /// The stored changeset of block `number` (null: none). Copied into `ar`.
    pub fn changeset(db: *Db, ar: Allocator, number: u64) !?Changeset {
        const raw = try (try db.tx()).get(db.undo, &blockKey(number)) orelse return null;
        return try decodeChangeset(ar, try ar.dupe(u8, raw));
    }

    /// Record the transaction-start value of account `key` (first touch).
    /// Returns its entry, or null if the account was absent (undone by
    /// deleting it: nothing more to record).
    fn recordAccount(db: *Db, t: lmdb.Txn, pa: Allocator, key: *const Hash) !?*PendingAcct {
        const gop = try db.pending.accounts.getOrPut(pa, key.*);
        if (!gop.found_existing) {
            var pre: ?Account = null;
            if (try t.get(db.acct, key)) |v| {
                var a = try decodeAccount(v);
                a.storage_root = trie.empty_root; // recomputed on undo
                pre = a;
            }
            gop.value_ptr.* = .{ .pre = pre };
        }
        return if (gop.value_ptr.pre == null) null else gop.value_ptr;
    }

    /// Before a wipe: every slot not yet recorded still has its
    /// transaction-start value.
    fn recordAllSlots(c: lmdb.Cursor, pa: Allocator, e: *PendingAcct, key: *const Hash) !void {
        var it = try c.get(.set, key, null);
        while (it) |kv| : (it = try c.get(.next_dup, null, null)) {
            const g = try e.slots.getOrPut(pa, kv.val[0..32].*);
            if (!g.found_existing) g.value_ptr.* = beInt(kv.val[32..]);
        }
        e.complete = true;
    }

    /// Changeset value:
    ///   flags u8 (1: previous head follows, 2: pre-state root follows)
    ///   block hash [32], state root after the block [32]
    ///   [previous head: number u64 BE, hash [32], state root [32]] | [pre-state root [32]]
    ///   varint n, n × account (sorted by key):
    ///     key [32], flags u8 (1: existed, 2: complete storage),
    ///     if existed: len u8 + slim account (no storage root), varint m,
    ///                 m × slot (sorted): key [32], len u8 + minimal BE value
    ///                 (len 0 = absent; complete storage lists non-zero slots only)
    ///   varint k, k × inserted code hash [32]
    fn encodeChangeset(db: *Db, ar: Allocator, head: Head, prev: ?Head) ![]u8 {
        const p = &db.pending;
        var out: std.ArrayList(u8) = .empty;
        const pre_root: ?Hash = if (prev) |h| h.state_root else p.pre_root;
        try out.append(ar, if (prev != null) 1 else if (pre_root != null) 2 else 0);
        try out.appendSlice(ar, &head.hash);
        try out.appendSlice(ar, &head.state_root);
        if (prev) |h| {
            try out.appendSlice(ar, &blockKey(h.number));
            try out.appendSlice(ar, &h.hash);
            try out.appendSlice(ar, &h.state_root);
        } else if (pre_root) |r| try out.appendSlice(ar, &r);

        const keys = p.accounts.keys();
        const order = try ar.alloc(u32, keys.len);
        for (order, 0..) |*o, i| o.* = @intCast(i);
        std.sort.pdq(u32, order, keys, struct {
            fn f(k: []const Hash, a: u32, b: u32) bool {
                return hashLess({}, k[a], k[b]);
            }
        }.f);
        try putVarint(&out, ar, keys.len);
        var abuf: [max_account_len]u8 = undefined;
        for (order) |i| {
            const e = &p.accounts.values()[i];
            try out.appendSlice(ar, &keys[i]);
            const pre = e.pre orelse {
                try out.append(ar, 0);
                continue;
            };
            try out.append(ar, if (e.complete) 3 else 1);
            const enc = encodeAccount(&abuf, pre);
            try out.append(ar, @intCast(enc.len));
            try out.appendSlice(ar, enc);
            const skeys = e.slots.keys();
            const svals = e.slots.values();
            var sorder: std.ArrayList(u32) = try .initCapacity(ar, skeys.len);
            for (svals, 0..) |v, j| if (!e.complete or v != 0) sorder.appendAssumeCapacity(@intCast(j));
            std.sort.pdq(u32, sorder.items, skeys, struct {
                fn f(k: []const Hash, a: u32, b: u32) bool {
                    return hashLess({}, k[a], k[b]);
                }
            }.f);
            try putVarint(&out, ar, sorder.items.len);
            for (sorder.items) |j| {
                try out.appendSlice(ar, &skeys[j]);
                const mb = minBytes(u256, svals[j]);
                try out.append(ar, @intCast(mb.len));
                try out.appendSlice(ar, mb.slice());
            }
        }
        try putVarint(&out, ar, p.codes.items.len);
        for (p.codes.items) |h| try out.appendSlice(ar, &h);
        return out.items;
    }

    // ------------------------------------------------------------------
    // Apply a block's changes and recompute the state root
    // ------------------------------------------------------------------

    /// `changes` must be sorted by key, keys unique. Returns the new state root.
    ///
    /// Every root is computed from a *base* state plus the changes as an
    /// in-memory overlay, so the walks never see their own writes. When the
    /// write transaction is still clean, the base is a read snapshot (the
    /// last commit): the walks run on worker threads while this thread
    /// writes the flat changes. Otherwise (a second `apply` in the same
    /// transaction) the base is the write transaction itself, and all writes
    /// wait until every root is known.
    pub fn apply(db: *Db, changes: []const AccountChange) !Hash {
        const t_start = nowNs();
        defer {
            db.timing.applies += 1;
            db.timing.rest +%= nowNs() - t_start;
        }
        const wt = try db.tx();
        const snap = !db.dirty;
        if (db.recording and !db.pending.active) {
            // The transaction's first apply: it becomes a block on commit.
            db.pending.pre_root = if (try db.getHead()) |h| h.state_root else if ((try wt.stat(db.acct)).entries == 0) trie.empty_root else null;
            db.pending.active = true;
        }
        if (!snap) try db.waitSync(); // (snapshot path: before the flat writes, below)
        db.dirty = true; // from here on the transaction holds (on error: may hold) writes
        for (db.workers) |*wk| _ = wk.arena.reset(.{ .retain_with_limit = 64 << 20 });
        const ar = db.workers[0].arena.allocator();

        // Storage roots: computed (a job), emptied (wiped), or kept (null).
        const sroots = try ar.alloc(?Hash, changes.len);
        const akeys = try ar.alloc(Hash, changes.len);
        const out_roots = try ar.alloc(Hash, changes.len);
        db.applied_keys = &.{};
        db.applied_roots = &.{};
        var nkeys: usize = changes.len;
        var nstor: usize = 0;
        for (changes, sroots, akeys) |ch, *r, *k| {
            k.* = ch.key;
            r.* = null;
            if (ch.account == null) continue;
            nkeys += ch.slots.len;
            if (ch.slots.len > 0) nstor += 1 else if (ch.wipe_storage) r.* = trie.empty_root;
        }
        const nthreads = if (snap and nkeys >= db.opts.parallel_min) db.workers.len else 1;
        const split_min = if (nthreads > 1) db.opts.split_min else std.math.maxInt(usize);

        const sjobs = try ar.alloc(Job, nstor);
        {
            var j: usize = 0;
            for (changes, 0..) |*ch, i| if (ch.account != null and ch.slots.len > 0) {
                const keys = try ar.alloc(Hash, ch.slots.len);
                for (ch.slots, keys) |s, *k| k.* = s.key;
                sjobs[j] = .{ .sp = .{ .storage = &ch.key }, .changed = keys, .fresh = ch.wipe_storage, .slots = ch.slots, .change = i };
                j += 1;
            };
        }
        // Largest first, for balance across threads.
        std.sort.pdq(Job, sjobs, {}, struct {
            fn f(_: void, a: Job, b: Job) bool {
                return a.changed.len > b.changed.len;
            }
        }.f);
        var ajob: Job = .{ .sp = .accounts, .changed = akeys, .accounts = changes, .sroots = sroots };
        const stasks = try makeTasks(ar, sjobs, split_min);
        const atasks = try makeTasks(ar, (&ajob)[0..1], split_min);

        if (snap) {
            const Flat = struct {
                db: *Db,
                t: lmdb.Txn,
                changes: []const AccountChange,
                fn run(m: @This()) !void {
                    // The roots are computed from read snapshots meanwhile.
                    try m.db.waitSync();
                    try m.db.writeFlat(m.t, m.changes);
                }
            };
            db.timing.storage += try db.runPhase(stasks, nthreads, wt, true, Flat{ .db = db, .t = wt, .changes = changes }, &db.timing.flat_writes);
            for (sjobs) |*j| {
                try db.finishJob(j);
                sroots[j.change] = j.root;
            }
            const Rest = struct {
                db: *Db,
                t: lmdb.Txn,
                changes: []const AccountChange,
                sroots: []const ?Hash,
                sjobs: []const Job,
                out_roots: []Hash,
                fn run(m: @This()) !void {
                    try m.db.writeAccounts(m.t, m.changes, m.sroots, m.out_roots);
                    for (m.sjobs) |*j| try m.db.writeRecords(m.t, j);
                }
            };
            db.timing.accounts += try db.runPhase(atasks, nthreads, wt, true, Rest{ .db = db, .t = wt, .changes = changes, .sroots = sroots, .sjobs = sjobs, .out_roots = out_roots }, &db.timing.account_writes);
            try db.finishJob(&ajob);
            try db.writeRecords(wt, &ajob);
        } else {
            const None = struct {
                fn run(_: @This()) !void {}
            };
            db.timing.storage += try db.runPhase(stasks, 1, wt, false, None{}, null);
            for (sjobs) |*j| {
                try db.finishJob(j);
                sroots[j.change] = j.root;
            }
            db.timing.accounts += try db.runPhase(atasks, 1, wt, false, None{}, null);
            try db.finishJob(&ajob);
            try db.writeFlat(wt, changes);
            try db.writeAccounts(wt, changes, sroots, out_roots);
            for (sjobs) |*j| try db.writeRecords(wt, j);
            try db.writeRecords(wt, &ajob);
        }
        if (db.recording) db.pending.root = ajob.root;
        db.applied_keys = akeys;
        db.applied_roots = out_roots;
        return ajob.root;
    }

    /// Flat state: slots, deletions, wipes, code. Not the account records
    /// (they need the storage roots).
    fn writeFlat(db: *Db, t: lmdb.Txn, changes: []const AccountChange) !void {
        var vbuf: [64]u8 = undefined;
        const stor_cur = try t.cursor(db.stor);
        defer stor_cur.close();
        // Changeset: the transaction-start value of everything overwritten
        // here (the account records are written later, by writeAccounts).
        const record = db.recording and db.opts.history > 0;
        const pa = db.pending.arena.allocator();
        for (changes) |ch| {
            const rec: ?*PendingAcct = if (record) try db.recordAccount(t, pa, &ch.key) else null;
            if (ch.wipe_storage or ch.account == null) {
                if (rec) |e| if (!e.complete) try recordAllSlots(stor_cur, pa, e, &ch.key);
                _ = try t.del(db.stor, &ch.key, null);
                try deletePrefix(t, db.strie, &ch.key);
            }
            const a = ch.account orelse {
                _ = try t.del(db.acct, &ch.key, null);
                continue;
            };
            for (ch.slots) |s| {
                var prev: u256 = 0;
                if (try stor_cur.get(.get_both_range, &ch.key, &s.key)) |kv| {
                    if (std.mem.eql(u8, kv.val[0..32], &s.key)) {
                        prev = beInt(kv.val[32..]);
                        try stor_cur.del(false);
                    }
                }
                if (rec) |e| if (!e.complete) {
                    const g = try e.slots.getOrPut(pa, s.key);
                    if (!g.found_existing) g.value_ptr.* = prev;
                };
                if (s.value != 0) {
                    const mb = minBytes(u256, s.value);
                    @memcpy(vbuf[0..32], &s.key);
                    @memcpy(vbuf[32..][0..mb.len], mb.slice());
                    try t.put(db.stor, &ch.key, vbuf[0 .. 32 + mb.len], 0);
                }
            }
            if (ch.code) |code| {
                if (t.put(db.code, &a.code_hash, code, lmdb.flags.nooverwrite)) |_| {
                    if (record) try db.pending.codes.append(pa, a.code_hash);
                } else |e| switch (e) {
                    error.LmdbKeyExist => {},
                    else => return e,
                }
            }
        }
    }

    /// Account records; an unchanged storage root is read from the base.
    /// Runs before any account record of this call is written.
    fn writeAccounts(db: *Db, t: lmdb.Txn, changes: []const AccountChange, sroots: []const ?Hash, out_roots: []Hash) !void {
        var buf: [max_account_len]u8 = undefined;
        for (changes, sroots, out_roots) |ch, r, *o| {
            o.* = trie.empty_root;
            var a = ch.account orelse continue;
            a.storage_root = r orelse if (try t.get(db.acct, &ch.key)) |v| (try decodeAccount(v)).storage_root else trie.empty_root;
            o.* = a.storage_root;
            try t.put(db.acct, &ch.key, encodeAccount(&buf, a), 0);
        }
    }

    /// Rewrite the records of rebuilt branches; delete the descended ones
    /// that no longer qualify (merged away or shrunk below record_min).
    fn writeRecords(db: *Db, t: lmdb.Txn, job: *const Job) !void {
        const nodes = db.nodesDbi(job.sp);
        for (job.tasks) |*task| try putPart(t, nodes, &task.out);
        try putPart(t, nodes, &job.top);
    }

    fn putPart(t: lmdb.Txn, nodes: lmdb.Dbi, p: *const Part) !void {
        for (p.dels) |k| _ = try t.del(nodes, k, null);
        for (p.puts) |r| try t.put(nodes, r.key, r.val, 0);
    }

    /// Run `tasks` on `nthreads` threads (this one included, after
    /// `main_work.run()`). `snap`: each thread reads from its own read
    /// transaction; otherwise from `wt` (single-threaded only). Returns its
    /// duration (ns) and adds `main_work`'s to `main_ns`.
    fn runPhase(db: *Db, tasks: []Task, nthreads: usize, wt: lmdb.Txn, snap: bool, main_work: anytype, main_ns: ?*u64) !u64 {
        std.debug.assert(snap or nthreads == 1);
        const t0 = nowNs();
        var ctx: PhaseCtx = .{ .db = db, .tasks = tasks, .snap = snap, .wt = wt };
        const extra = @min(nthreads - 1, tasks.len, db.workers.len - 1, 8);
        var threads: [8]?std.Thread = @splat(null);
        for (0..extra) |i| threads[i] = std.Thread.spawn(.{}, workerLoop, .{ &ctx, &db.workers[i + 1] }) catch null;
        var err: ?anyerror = null;
        main_work.run() catch |e| {
            err = e;
            ctx.next.store(tasks.len, .monotonic); // stop the workers early
        };
        if (main_ns) |m| m.* += nowNs() - t0;
        if (err == null) workerLoop(&ctx, &db.workers[0]);
        for (threads[0..extra]) |th| if (th) |x| x.join();
        if (err) |e| return e;
        if (db.workers[0].err) |e| return e;
        for (threads[0..extra], db.workers[1 .. extra + 1]) |th, wk| if (th != null) if (wk.err) |e| return e;
        const dt = nowNs() - t0;
        db.timing.rest -%= dt; // counted here, not in `rest`
        return dt;
    }

    /// Combine a job's task results into its root (and the root branch's
    /// record, for a split trie).
    fn finishJob(db: *Db, job: *Job) !void {
        const t0 = &job.tasks[0].out;
        if (job.tasks.len == 1 or t0.no_split) {
            job.root = t0.root;
            return;
        }
        var items: [16]bld.Item = undefined;
        var n: usize = 0;
        for (job.tasks) |*task| if (task.out.item) |it| {
            items[n] = it;
            n += 1;
        };
        const wk = &db.workers[0];
        const ar = wk.arena.allocator();
        job.root = try wk.builder.root(items[0..n]);
        const root_key: []const []const u8 = if (t0.root_record) &.{try nodeKey(ar, job.sp, "")} else &.{};
        try db.collect(ar, job.sp, wk.builder.built.items, root_key, &job.top);
    }

    /// Records for `built`; `descended` minus the rewritten ones become deletions.
    fn collect(db: *Db, ar: Allocator, sp: Space, built: []const bld.Built, descended: []const []const u8, out: *Part) !void {
        const puts = try ar.alloc(Rec, built.len);
        var n: usize = 0;
        var kept: std.StringHashMapUnmanaged(void) = .empty;
        try kept.ensureTotalCapacity(ar, @intCast(built.len));
        for (built) |b| {
            if (b.count < db.opts.record_min) continue;
            var rec: std.ArrayList(u8) = try .initCapacity(ar, 640);
            try encodeRecord(&rec, ar, b, db.opts.ref_min);
            puts[n] = .{ .key = try nodeKey(ar, sp, b.path), .val = rec.items };
            kept.putAssumeCapacity(puts[n].key, {});
            n += 1;
        }
        var dels: std.ArrayList([]const u8) = .empty;
        for (descended) |k| if (!kept.contains(k)) try dels.append(ar, k);
        out.puts = puts[0..n];
        out.dels = dels.items;
    }

    const Space = union(enum) {
        accounts,
        storage: *const Hash, // keccak(address)
    };

    fn nodesDbi(db: *Db, sp: Space) lmdb.Dbi {
        return switch (sp) {
            .accounts => db.atrie,
            .storage => db.strie,
        };
    }

    fn nodeKey(ar: Allocator, sp: Space, path: []const u8) ![]u8 {
        const pre: []const u8 = switch (sp) {
            .accounts => &.{0},
            .storage => |k| k,
        };
        const out = try ar.alloc(u8, pre.len + path.len);
        @memcpy(out[0..pre.len], pre);
        @memcpy(out[pre.len..], path);
        return out;
    }

    // ------------------------------------------------------------------
    // Snap sync support (`snapshot.zig`; additive, agent 30, 2026-11-08)
    // ------------------------------------------------------------------

    /// Key of the branch record at nibble `path` of the account trie
    /// (`storage` null) or of `storage`'s storage trie.
    pub fn snapRecordKey(ar: Allocator, storage: ?*const Hash, path: []const u8) ![]u8 {
        return nodeKey(ar, if (storage) |k| .{ .storage = k } else .accounts, path);
    }

    /// The record value a freshly built branch gets (`builder.Built`).
    pub fn snapRecordValue(db: *const Db, out: *std.ArrayList(u8), ar: Allocator, b: bld.Built) !void {
        try encodeRecord(out, ar, b, db.opts.ref_min);
    }

    /// Reference (and leaf count) of the node that sits in the slot at nibble
    /// path `path` of the local trie, from the flat state and the branch
    /// records (as committed in the open transaction); null if no key has
    /// that prefix. For `path` = "" this is the root node's reference.
    pub fn snapSlotRef(db: *Db, gpa: Allocator, storage: ?*const Hash, path: []const u8) !?struct { ref: NodeRef, count: u64 } {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        const t = try db.tx();
        const sp: Space = if (storage) |k| .{ .storage = k } else .accounts;
        const job: Job = .{ .sp = sp, .changed = &.{} };
        var w: Walk = .{ .db = db, .t = t, .ar = ar, .job = &job };
        defer w.deinit();
        const pre = try nodeKey(ar, sp, path);
        const base_len = pre.len - path.len;
        const c = try t.cursor(db.nodesDbi(sp));
        const kv = try c.get(.set_range, pre, null);
        var top: ?struct { path: []const u8, rec: Record } = null;
        if (kv) |x| if (std.mem.startsWith(u8, x.key, pre)) {
            top = .{ .path = try ar.dupe(u8, x.key[base_len..]), .rec = try decodeRecord(ar, try ar.dupe(u8, x.val)) };
        };
        c.close();
        if (top) |tp| try w.emitAround(path, tp.path, tp.rec) else try w.scan(path, path, null);
        if (w.items.items.len == 0) return null;
        var b = bld.Builder.init(ar);
        defer b.deinit();
        const r = try b.node(w.items.items, path.len, 0);
        return .{ .ref = r.ref, .count = r.count };
    }

    /// Commit the open transaction as a new base whose state was written
    /// directly (snap sync: flat tables + records built by `snapshot.zig`,
    /// root already checked): head = (number, hash, root), changesets dropped.
    pub fn snapCommitBase(db: *Db, number: u64, hash: Hash, root: Hash) !void {
        if (db.pending.active) return error.UncommittedBlock;
        const t = try db.writeTxn();
        try t.drop(db.undo);
        try db.writeHead(t, .{ .number = number, .hash = hash, .state_root = root });
        try db.commitTxn();
    }

    // ------------------------------------------------------------------
    // Reference implementation and consistency checks (tests, --verify-root)
    // ------------------------------------------------------------------

    /// State root recomputed from the flat tables alone (storage roots too).
    /// Errors with `StorageRootMismatch` if a cached storage root is stale.
    pub fn referenceRoot(db: *Db, gpa: Allocator) !Hash {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        const t = try db.tx();
        var entries: std.ArrayList(trie.Entry) = .empty;
        const c = try t.cursor(db.acct);
        defer c.close();
        var it = try c.get(.first, null, null);
        while (it) |kv| : (it = try c.get(.next, null, null)) {
            var a = try decodeAccount(kv.val);
            const key = try ar.dupe(u8, kv.key);
            const sroot = try db.referenceStorageRoot(ar, key[0..32]);
            if (!std.mem.eql(u8, &sroot, &a.storage_root)) return error.StorageRootMismatch;
            a.storage_root = sroot;
            var leaf: std.ArrayList(u8) = .empty;
            try accountLeaf(&leaf, ar, a);
            try entries.append(ar, .{ .key = key, .value = leaf.items });
        }
        return trie.root(ar, entries.items);
    }

    fn referenceStorageRoot(db: *Db, ar: Allocator, akey: *const Hash) !Hash {
        var entries: std.ArrayList(trie.Entry) = .empty;
        const c = try (try db.tx()).cursor(db.stor);
        defer c.close();
        var it = try c.get(.set, akey, null);
        while (it) |kv| : (it = try c.get(.next_dup, null, null)) {
            var enc: std.ArrayList(u8) = .empty;
            try rlp.appendUint(&enc, ar, beInt(kv.val[32..]));
            try entries.append(ar, .{ .key = try ar.dupe(u8, kv.val[0..32]), .value = enc.items });
        }
        return trie.root(ar, entries.items);
    }

    /// Verify every branch record against the flat state (expensive).
    pub fn checkRecords(db: *Db, gpa: Allocator) !usize {
        var n: usize = 0;
        inline for (.{ db.atrie, db.strie }, 0..) |dbi, which| {
            const t = try db.tx();
            const c = try t.cursor(dbi);
            defer c.close();
            var it = try c.get(.first, null, null);
            while (it) |kv| : (it = try c.get(.next, null, null)) {
                var arena_state = std.heap.ArenaAllocator.init(gpa);
                defer arena_state.deinit();
                const ar = arena_state.allocator();
                const key = try ar.dupe(u8, kv.key);
                const rec = try decodeRecord(ar, try ar.dupe(u8, kv.val));
                const sp: Space = if (which == 0) .accounts else .{ .storage = key[0..32] };
                const path = if (which == 0) key[1..] else key[32..];
                const job: Job = .{ .sp = sp, .changed = &.{} };
                var w: Walk = .{ .db = db, .t = t, .ar = ar, .job = &job };
                defer w.deinit();
                try w.scan(path, path, null);
                if (w.items.items.len < 2) return error.RecordForNonBranch;
                var b = bld.Builder.init(gpa);
                defer b.deinit();
                const r = try b.node(w.items.items, path.len, 0);
                if (!std.meta.eql(r.ref, rec.ref) or r.count != rec.count) return error.StaleRecord;
                if (r.count < db.opts.record_min) return error.UnneededRecord;
                n += 1;
            }
        }
        return n;
    }

    pub const Sizes = struct {
        accounts: usize,
        slots: usize,
        records_account: usize,
        records_storage: usize,
        changesets: usize,
        bytes: [7]usize, // meta, acct, stor, code, atrie, strie, undo (B-tree pages × page size)
        /// hdr, body, rcpt, blocks, canon, txidx (B-tree pages × page size)
        chain_bytes: [6]usize,
        file_bytes: usize, // pages in use × page size
    };

    /// Write a compacted copy (free pages dropped, pages packed) into the
    /// existing empty directory `path`. Its size is the true footprint.
    pub fn copyCompact(db: *Db, path: [:0]const u8) !void {
        db.abort();
        try db.env.copyCompact(path);
    }

    pub fn sizes(db: *Db) !Sizes {
        const t = try db.tx();
        var s: Sizes = undefined;
        inline for (.{ db.meta, db.acct, db.stor, db.code, db.atrie, db.strie, db.undo }, 0..) |d, i| {
            const st = try t.stat(d);
            s.bytes[i] = (st.branch_pages + st.leaf_pages + st.overflow_pages) * st.psize;
            switch (i) {
                1 => s.accounts = st.entries,
                2 => s.slots = st.entries,
                4 => s.records_account = st.entries,
                5 => s.records_storage = st.entries,
                6 => s.changesets = st.entries,
                else => {},
            }
        }
        inline for (.{ db.chain.hdr, db.chain.body, db.chain.rcpt, db.chain.blocks, db.chain.canon, db.chain.txidx }, 0..) |d, i| {
            const st = try t.stat(d);
            s.chain_bytes[i] = (st.branch_pages + st.leaf_pages + st.overflow_pages) * st.psize;
        }
        s.file_bytes = (db.env.info().last_pgno + 1) * 4096;
        return s;
    }
};

fn nowNs() u64 {
    if (@import("builtin").os.tag != .linux) return 0;
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn deletePrefix(t: lmdb.Txn, dbi: lmdb.Dbi, prefix: []const u8) !void {
    const c = try t.cursor(dbi);
    defer c.close();
    var it = try c.get(.set_range, prefix, null);
    while (it) |kv| {
        if (!std.mem.startsWith(u8, kv.key, prefix)) break;
        try c.del(false);
        it = try c.get(.next, null, null); // LMDB: NEXT after a delete yields the following item
    }
}

// ---------------------------------------------------------------------------
// Root jobs: one per changed trie, optionally split into 16 tasks
// ---------------------------------------------------------------------------

const Rec = struct { key: []const u8, val: []const u8 };

/// One task's output: the records to rewrite/delete and its trie part.
const Part = struct {
    puts: []const Rec = &.{},
    dels: []const []const u8 = &.{},
    /// Whole-trie task (or `no_split`): the trie root.
    root: Hash = undefined,
    /// Split task: the trie's top branch isn't at the root path, so task 0
    /// computed the whole trie and the others did nothing.
    no_split: bool = false,
    /// Split task: a record existed at the root path (it was descended).
    root_record: bool = false,
    /// Split task: this nibble's subtree as one item (null = empty slot).
    item: ?bld.Item = null,
};

const Job = struct {
    sp: Db.Space,
    /// Changed keys, sorted (the overlay's keys).
    changed: []const Hash,
    /// Ignore the base state of this trie (storage wiped).
    fresh: bool = false,
    /// Overlay values, parallel to `changed`: slots (storage) or account
    /// changes plus their storage roots (accounts; null = keep the base's).
    slots: []const SlotChange = &.{},
    accounts: []const AccountChange = &.{},
    sroots: []const ?Hash = &.{},
    change: usize = 0, // storage job: index of its account change
    tasks: []Task = &.{},
    root: Hash = undefined,
    top: Part = .{}, // split job: the root branch's record
};

const Task = struct {
    job: *Job,
    part: u8, // nibble, or `whole`
    out: Part = .{},
    const whole = 16;
};

fn makeTasks(ar: Allocator, jobs: []Job, split_min: usize) ![]Task {
    var n: usize = 0;
    for (jobs) |j| n += if (j.changed.len >= split_min) 16 else 1;
    const tasks = try ar.alloc(Task, n);
    var i: usize = 0;
    for (jobs) |*j| {
        const k: usize = if (j.changed.len >= split_min) 16 else 1;
        j.tasks = tasks[i..][0..k];
        for (j.tasks, 0..) |*t, nib| t.* = .{ .job = j, .part = if (k == 1) Task.whole else @intCast(nib) };
        i += k;
    }
    return tasks;
}

const Worker = struct {
    builder: bld.Builder,
    arena: std.heap.ArenaAllocator,
    err: ?anyerror = null,

    fn init(gpa: Allocator, record_min: u64) Worker {
        var b = bld.Builder.init(gpa);
        b.min_built = record_min;
        return .{ .builder = b, .arena = .init(gpa) };
    }

    fn deinit(w: *Worker) void {
        w.builder.deinit();
        w.arena.deinit();
    }
};

const PhaseCtx = struct {
    db: *Db,
    tasks: []Task,
    snap: bool,
    wt: lmdb.Txn,
    next: std.atomic.Value(usize) = .init(0),
};

fn workerLoop(ctx: *PhaseCtx, wk: *Worker) void {
    wk.err = null;
    const src = if (ctx.snap) ctx.db.env.begin(true) catch |e| {
        wk.err = e;
        return;
    } else ctx.wt;
    defer if (ctx.snap) src.abort();
    while (true) {
        const i = ctx.next.fetchAdd(1, .monotonic);
        if (i >= ctx.tasks.len) return;
        runTask(ctx.db, src, wk, &ctx.tasks[i]) catch |e| {
            wk.err = e;
            ctx.next.store(ctx.tasks.len, .monotonic);
            return;
        };
    }
}

fn runTask(db: *Db, src: lmdb.Txn, wk: *Worker, task: *Task) !void {
    const ar = wk.arena.allocator();
    const job = task.job;
    var w: Walk = .{ .db = db, .t = src, .ar = ar, .job = job };
    defer w.deinit();
    const b = &wk.builder;
    if (task.part == Task.whole) {
        try w.emitAll();
        task.out.root = try b.root(w.items.items);
        return db.collect(ar, job.sp, b.built.items, w.descended.items, &task.out);
    }
    const top: ?Walk.Top = if (job.fresh) null else try w.topRecord();
    if (top) |t| if (t.path.len != 0) {
        task.out.no_split = true;
        if (task.part != 0) return;
        try w.emitAround("", t.path, t.rec);
        task.out.root = try b.root(w.items.items);
        return db.collect(ar, job.sp, b.built.items, w.descended.items, &task.out);
    };
    const nib: u4 = @intCast(task.part);
    if (top) |t| {
        task.out.root_record = true;
        try w.emitChild("", t.rec, nib);
    } else {
        const p: [1]u8 = .{nib};
        try w.scan(&p, &p, null);
    }
    b.built.clearRetainingCapacity();
    const items = w.items.items;
    if (items.len == 1) {
        task.out.item = items[0];
    } else if (items.len > 1) {
        const r = try b.node(items, 1, 0);
        const t = must(r.top, "top branch of a subtree with ≥ 2 leaves"); // ≥ 2 leaves: a branch at or below the slot
        task.out.item = .{ .path = t.path, .ref = t.ref, .count = r.count };
    }
    try db.collect(ar, job.sp, b.built.items, w.descended.items, &task.out);
}

// ---------------------------------------------------------------------------
// Branch records
// ---------------------------------------------------------------------------

const Child = struct {
    nibble: u4,
    ext: []const u8, // nibbles from the child slot down to the child's top branch
    ref: NodeRef, // of that branch
    count: u64,
};

const Record = struct {
    ref: NodeRef,
    count: u64,
    mask: u16, // non-empty children
    children: []const Child, // subtrees with ≥ ref_min leaves, by nibble

    fn childAt(r: *const Record, nib: u4) ?Child {
        for (r.children) |c| if (c.nibble == nib) return c;
        return null;
    }
};

fn putVarint(out: *std.ArrayList(u8), ar: Allocator, v: u64) !void {
    var x = v;
    while (x >= 0x80) : (x >>= 7) try out.append(ar, @as(u8, @truncate(x)) | 0x80);
    try out.append(ar, @intCast(x));
}

fn getVarint(b: []const u8, o: *usize) !u64 {
    var v: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        if (o.* >= b.len) return error.Corrupt;
        const c = b[o.*];
        o.* += 1;
        v |= @as(u64, c & 0x7f) << shift;
        if (c & 0x80 == 0) return v;
        if (shift >= 56) return error.Corrupt;
        shift += 7;
    }
}

fn putRef(out: *std.ArrayList(u8), ar: Allocator, r: NodeRef) !void {
    try out.append(ar, r.len);
    try out.appendSlice(ar, r.buf[0..r.len]);
}

fn getRef(b: []const u8, o: *usize) !NodeRef {
    if (o.* >= b.len) return error.Corrupt;
    const l = b[o.*];
    o.* += 1;
    if (l > 32 or o.* + l > b.len) return error.Corrupt;
    var r: NodeRef = .{ .len = l, .is_hash = l == 32, .buf = undefined };
    @memcpy(r.buf[0..l], b[o.*..][0..l]);
    o.* += l;
    return r;
}

fn encodeRecord(out: *std.ArrayList(u8), ar: Allocator, b: bld.Built, ref_min: u64) !void {
    try putRef(out, ar, b.ref);
    try putVarint(out, ar, b.count);
    var mask: u16 = 0;
    var n: u8 = 0;
    for (b.children, 0..) |c, i| if (c.count > 0) {
        mask |= @as(u16, 1) << @intCast(i);
        if (c.count >= ref_min) n += 1;
    };
    try out.appendSlice(ar, &std.mem.toBytes(std.mem.nativeToLittle(u16, mask)));
    try out.append(ar, n);
    for (b.children, 0..) |c, i| if (c.count >= ref_min) {
        try out.append(ar, @intCast(i));
        try out.append(ar, @intCast(c.ext.len));
        try out.appendSlice(ar, c.ext);
        try putRef(out, ar, c.branch_ref);
        try putVarint(out, ar, c.count);
    };
}

/// `b` must outlive the record (ext slices point into it).
fn decodeRecord(ar: Allocator, b: []const u8) !Record {
    var o: usize = 0;
    var r: Record = undefined;
    r.ref = try getRef(b, &o);
    r.count = try getVarint(b, &o);
    if (o + 3 > b.len) return error.Corrupt;
    r.mask = std.mem.readInt(u16, b[o..][0..2], .little);
    const n = b[o + 2];
    o += 3;
    const ch = try ar.alloc(Child, n);
    for (ch) |*c| {
        if (o + 2 > b.len) return error.Corrupt;
        c.nibble = @intCast(b[o] & 0x0f);
        const el = b[o + 1];
        o += 2;
        if (o + el > b.len) return error.Corrupt;
        c.ext = b[o..][0..el];
        o += el;
        c.ref = try getRef(b, &o);
        c.count = try getVarint(b, &o);
    }
    if (o != b.len) return error.Corrupt;
    r.children = ch;
    return r;
}

/// See `Db.encodeChangeset`. `b` must outlive the result.
fn decodeChangeset(ar: Allocator, b: []const u8) !Changeset {
    const need = struct {
        fn f(buf: []const u8, at: usize, n: usize) !void {
            if (at + n > buf.len) return error.Corrupt;
        }
    }.f;
    try need(b, 0, 65);
    const fl = b[0];
    var cs: Changeset = .{ .hash = b[1..33].*, .root = b[33..65].*, .prev = null, .pre_root = null, .changes = &.{}, .codes = &.{} };
    var o: usize = 65;
    if (fl & 1 != 0) {
        try need(b, o, 72);
        const h: Head = .{ .number = std.mem.readInt(u64, b[o..][0..8], .big), .hash = b[o + 8 ..][0..32].*, .state_root = b[o + 40 ..][0..32].* };
        cs.prev = h;
        cs.pre_root = h.state_root;
        o += 72;
    } else if (fl & 2 != 0) {
        try need(b, o, 32);
        cs.pre_root = b[o..][0..32].*;
        o += 32;
    }
    const n = try getVarint(b, &o);
    if (n > b.len) return error.Corrupt;
    const changes = try ar.alloc(AccountChange, @intCast(n));
    for (changes) |*ch| {
        try need(b, o, 33);
        const key = b[o..][0..32].*;
        const af = b[o + 32];
        o += 33;
        if (af & 1 == 0) {
            ch.* = .{ .key = key, .account = null };
            continue;
        }
        try need(b, o, 1);
        const len = b[o];
        o += 1;
        try need(b, o, len);
        const a = try decodeAccount(b[o..][0..len]);
        o += len;
        const m = try getVarint(b, &o);
        if (m > b.len) return error.Corrupt;
        const slots = try ar.alloc(SlotChange, @intCast(m));
        for (slots) |*s| {
            try need(b, o, 33);
            s.key = b[o..][0..32].*;
            const l = b[o + 32];
            o += 33;
            if (l > 32) return error.Corrupt;
            try need(b, o, l);
            s.value = beInt(b[o..][0..l]);
            o += l;
        }
        ch.* = .{ .key = key, .account = a, .wipe_storage = af & 2 != 0, .slots = slots };
    }
    const k = try getVarint(b, &o);
    if (k > b.len / 32) return error.Corrupt;
    try need(b, o, @as(usize, @intCast(k)) * 32);
    const codes = try ar.alloc(Hash, @intCast(k));
    for (codes) |*h| {
        h.* = b[o..][0..32].*;
        o += 32;
    }
    if (o != b.len) return error.Corrupt;
    cs.changes = changes;
    cs.codes = codes;
    return cs;
}

// ---------------------------------------------------------------------------
// The walker: emits the minimal item stream for the builder
// ---------------------------------------------------------------------------

/// Walks one trie of the base state (`t`: a read snapshot or the write
/// transaction, never written during the walk) with the job's changes
/// overlaid. Values read from `t` stay valid for the walk.
const Walk = struct {
    db: *Db,
    t: lmdb.Txn,
    ar: Allocator,
    job: *const Job,
    items: std.ArrayList(bld.Item) = .empty,
    descended: std.ArrayList([]const u8) = .empty,
    cur: ?lmdb.Cursor = null, // flat-state cursor, reused across scans

    const Top = struct { path: []const u8, rec: Record };

    fn deinit(w: *Walk) void {
        if (w.cur) |c| c.close();
    }

    fn flatCursor(w: *Walk) !lmdb.Cursor {
        if (w.cur) |c| return c;
        w.cur = try w.t.cursor(switch (w.job.sp) {
            .accounts => w.db.acct,
            .storage => w.db.stor,
        });
        return must(w.cur, "flat-state cursor");
    }

    fn concat(w: *Walk, a: []const u8, b: []const u8) ![]u8 {
        const out = try w.ar.alloc(u8, a.len + b.len);
        @memcpy(out[0..a.len], a);
        @memcpy(out[a.len..], b);
        return out;
    }

    /// Smallest 32-byte key with nibble prefix `p`.
    fn lowerBound(p: []const u8) Hash {
        var k: Hash = @splat(0);
        for (p, 0..) |n, i| {
            if (i & 1 == 0) k[i / 2] = n << 4 else k[i / 2] |= n;
        }
        return k;
    }

    fn hasNibblePrefix(k: *const Hash, p: []const u8) bool {
        for (p, 0..) |n, i| {
            const kn = if (i & 1 == 0) k[i / 2] >> 4 else k[i / 2] & 0x0f;
            if (kn != n) return false;
        }
        return true;
    }

    /// Index of the first changed key ≥ `lb`.
    fn changedFrom(w: *const Walk, lb: *const Hash) usize {
        const ch = w.job.changed;
        var lo: usize = 0;
        var hi: usize = ch.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (std.mem.order(u8, &ch[mid], lb) == .lt) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    fn hasChange(w: *const Walk, p: []const u8) bool {
        const lb = lowerBound(p);
        const i = w.changedFrom(&lb);
        return i < w.job.changed.len and hasNibblePrefix(&w.job.changed[i], p);
    }

    /// Next nibble path after the subtree at `p`, or null at the end.
    fn successor(w: *Walk, p: []const u8) !?[]u8 {
        var n = p.len;
        while (n > 0) : (n -= 1) {
            if (p[n - 1] != 15) {
                const out = try w.ar.dupe(u8, p[0..n]);
                out[n - 1] += 1;
                return out;
            }
        }
        return null;
    }

    /// The trie's topmost record (records are ancestor-closed, so it is the
    /// first one in key order).
    fn topRecord(w: *Walk) !?Top {
        const pre = try Db.nodeKey(w.ar, w.job.sp, "");
        const c = try w.t.cursor(w.db.nodesDbi(w.job.sp));
        defer c.close();
        const kv = try c.get(.set_range, pre, null) orelse return null;
        if (!std.mem.startsWith(u8, kv.key, pre)) return null;
        return .{ .path = try w.ar.dupe(u8, kv.key[pre.len..]), .rec = try decodeRecord(w.ar, kv.val) };
    }

    fn emitAll(w: *Walk) !void {
        if (w.job.fresh) return w.scan("", "", null);
        const top = try w.topRecord() orelse return w.scan("", "", null);
        try w.emitAround("", top.path, top.rec);
    }

    /// Emit the subtree at prefix `p`, whose top branch (pre-change) is the
    /// recorded branch at `b` (p is a prefix of b). New keys may have landed
    /// under p but outside b; pick those up from the flat state.
    fn emitAround(w: *Walk, p: []const u8, b: []const u8, rec: Record) !void {
        if (b.len > p.len) try w.scan(p, p, b);
        try w.emitRecorded(b, rec);
        if (b.len > p.len) if (try w.successor(b)) |s| if (std.mem.startsWith(u8, s, p)) try w.scan(p, s, null);
    }

    fn emitRecorded(w: *Walk, b: []const u8, rec: Record) anyerror!void {
        if (!w.hasChange(b)) {
            return w.items.append(w.ar, .{ .path = b, .ref = rec.ref, .count = rec.count });
        }
        try w.descended.append(w.ar, try Db.nodeKey(w.ar, w.job.sp, b));
        for (0..16) |nib| try w.emitChild(b, rec, @intCast(nib));
    }

    /// Emit child slot `nib` of the recorded branch at `b` (which changed).
    fn emitChild(w: *Walk, b: []const u8, rec: Record, nib: u4) anyerror!void {
        const slot = try w.concat(b, &.{nib});
        const changed = w.hasChange(slot);
        if (rec.childAt(nib)) |ch| {
            const top = try w.concat(slot, ch.ext);
            if (!changed) {
                try w.items.append(w.ar, .{ .path = top, .ref = ch.ref, .count = ch.count });
            } else if (ch.count >= w.db.opts.record_min) {
                const v = try w.t.get(w.db.nodesDbi(w.job.sp), try Db.nodeKey(w.ar, w.job.sp, top)) orelse return error.MissingRecord;
                try w.emitAround(slot, top, try decodeRecord(w.ar, v));
            } else try w.scan(slot, slot, null);
        } else if (changed or rec.mask & (@as(u16, 1) << nib) != 0) {
            try w.scan(slot, slot, null);
        }
    }

    /// Emit every leaf with nibble prefix `p`, starting at `start`, stopping
    /// before the subtree `stop` (if given): the base's flat entries merged
    /// with the overlay (an overlay entry replaces or deletes the base's).
    fn scan(w: *Walk, p: []const u8, start: []const u8, stop: ?[]const u8) !void {
        const lb = lowerBound(start);
        const stop_lb: ?Hash = if (stop) |s| lowerBound(s) else null;
        const ov = w.job.changed;
        var oi = w.changedFrom(&lb);
        var base: ?lmdb.KV = null;
        if (!w.job.fresh) {
            const c = try w.flatCursor();
            base = switch (w.job.sp) {
                .accounts => try c.get(.set_range, &lb, null),
                .storage => |akey| try c.get(.get_both_range, akey, &lb),
            };
        }
        while (true) {
            var bk: ?*const Hash = null;
            if (base) |kv| {
                const k: *const Hash = switch (w.job.sp) {
                    .accounts => kv.key[0..32],
                    .storage => kv.val[0..32],
                };
                if (inRange(k, p, stop_lb)) bk = k else base = null;
            }
            const ok: ?*const Hash = if (oi < ov.len and inRange(&ov[oi], p, stop_lb)) &ov[oi] else null;
            const ord: std.math.Order = if (bk == null and ok == null)
                break
            else if (ok == null)
                .lt
            else if (bk == null)
                .gt
            else
                std.mem.order(u8, must(bk, "base key (checked non-null above)"), must(ok, "overlay key (checked non-null above)"));
            switch (ord) {
                .lt => try w.pushBase(must(bk, "base key"), must(base, "base entry").val),
                .gt => try w.pushOverlay(oi, null),
                .eq => try w.pushOverlay(oi, must(base, "base entry").val),
            }
            if (ord != .gt) base = try must(w.cur, "flat-state cursor").get(switch (w.job.sp) {
                .accounts => .next,
                .storage => .next_dup,
            }, null, null);
            if (ord != .lt) oi += 1;
        }
    }

    fn inRange(k: *const Hash, p: []const u8, stop_lb: ?Hash) bool {
        if (!hasNibblePrefix(k, p)) return false;
        if (stop_lb) |s| if (std.mem.order(u8, k, &s) != .lt) return false;
        return true;
    }

    fn pushBase(w: *Walk, k: *const Hash, v: []const u8) !void {
        switch (w.job.sp) {
            .accounts => try w.pushAccount(k, try decodeAccount(v)),
            .storage => try w.pushSlot(k, beInt(v[32..])),
        }
    }

    fn pushOverlay(w: *Walk, i: usize, base_val: ?[]const u8) !void {
        switch (w.job.sp) {
            .accounts => {
                const ch = &w.job.accounts[i];
                var a = ch.account orelse return; // deleted
                a.storage_root = w.job.sroots[i] orelse
                    if (base_val) |v| (try decodeAccount(v)).storage_root else trie.empty_root;
                try w.pushAccount(&ch.key, a);
            },
            .storage => {
                const s = &w.job.slots[i];
                if (s.value != 0) try w.pushSlot(&s.key, s.value);
            },
        }
    }

    fn pushAccount(w: *Walk, k: *const Hash, a: Account) !void {
        var leaf: std.ArrayList(u8) = try .initCapacity(w.ar, 120);
        try accountLeaf(&leaf, w.ar, a);
        try w.pushLeaf(k, leaf.items);
    }

    fn pushSlot(w: *Walk, k: *const Hash, v: u256) !void {
        var enc: std.ArrayList(u8) = try .initCapacity(w.ar, 34);
        try rlp.appendUint(&enc, w.ar, v);
        try w.pushLeaf(k, enc.items);
    }

    fn pushLeaf(w: *Walk, k: *const Hash, value: []const u8) !void {
        const path = try w.ar.alloc(u8, 64);
        path[0..64].* = bld.nibbles(k);
        try w.items.append(w.ar, .{ .path = path, .value = value });
    }
};

// ---------------------------------------------------------------------------
// Tests: random blocks against an in-memory model and the reference root
// ---------------------------------------------------------------------------

const testing = std.testing;

const Model = struct {
    const Slots = std.AutoArrayHashMapUnmanaged(Hash, u256);
    accounts: std.AutoArrayHashMapUnmanaged(Hash, struct { a: Account, slots: Slots }) = .empty,

    fn deinit(m: *Model, gpa: Allocator) void {
        for (m.accounts.values()) |*v| v.slots.deinit(gpa);
        m.accounts.deinit(gpa);
    }

    fn root(m: *Model, gpa: Allocator) !Hash {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        var entries: std.ArrayList(trie.Entry) = .empty;
        for (m.accounts.keys(), m.accounts.values()) |*k, *v| {
            var se: std.ArrayList(trie.Entry) = .empty;
            for (v.slots.keys(), v.slots.values()) |*sk, sv| {
                var enc: std.ArrayList(u8) = .empty;
                try rlp.appendUint(&enc, ar, sv);
                try se.append(ar, .{ .key = sk, .value = enc.items });
            }
            var a = v.a;
            a.storage_root = try trie.root(ar, se.items);
            var leaf: std.ArrayList(u8) = .empty;
            try accountLeaf(&leaf, ar, a);
            try entries.append(ar, .{ .key = k, .value = leaf.items });
        }
        return trie.root(ar, entries.items);
    }
};

fn tmpPath(buf: []u8, tmp: *const std.testing.TmpDir) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
}

fn hashLess(_: void, a: Hash, b: Hash) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

/// Random blocks over small key universes (so prefixes collide and the
/// structure churns), mirrored in an in-memory model.
const Gen = struct {
    prng: std.Random.DefaultPrng,
    model: Model = .{},
    akeys: [120]Hash = undefined,
    skeys: [200]Hash = undefined,
    /// Accounts with k[2] & 3 == 0 draw slots from a universe sharing the
    /// first byte: their tries' top branch sits below the root path.
    skeys_b: [120]Hash = undefined,

    fn init(seed: u64) Gen {
        var g: Gen = .{ .prng = .init(seed) };
        const rnd = g.prng.random();
        for (&g.akeys, 0..) |*k, i| {
            rnd.bytes(k);
            if (i % 3 == 0) k[0] = 0x77;
            if (i % 9 == 0) k[1] = 0x88;
        }
        for (&g.skeys, 0..) |*k, i| {
            rnd.bytes(k);
            if (i % 4 == 0) k[0] = 0x11;
        }
        for (&g.skeys_b, 0..) |*k, i| {
            rnd.bytes(k);
            k[0] = 0x5a;
            if (i % 3 == 0) k[1] = 0x33;
        }
        return g;
    }

    fn deinit(g: *Gen, gpa: Allocator) void {
        g.model.deinit(gpa);
    }

    /// The changes (sorted, allocated in `ar`) of block `block`; the model
    /// is updated. Accounts are deleted, wiped, re-created, given code.
    fn next(g: *Gen, gpa: Allocator, ar: Allocator, block: usize) ![]AccountChange {
        const rnd = g.prng.random();
        const model = &g.model;
        var picked: std.AutoArrayHashMapUnmanaged(Hash, void) = .empty;
        const n = 1 + rnd.uintLessThan(usize, if (block == 0) 120 else 25);
        for (0..n) |_| try picked.put(ar, g.akeys[rnd.uintLessThan(usize, g.akeys.len)], {});
        var changes: std.ArrayList(AccountChange) = .empty;
        for (picked.keys()) |k| {
            const exists = model.accounts.contains(k);
            const r = rnd.uintLessThan(u8, 10);
            if (exists and r == 0) {
                var kv = model.accounts.fetchSwapRemove(k).?;
                kv.value.slots.deinit(gpa);
                try changes.append(ar, .{ .key = k, .account = null });
                continue;
            }
            const wipe = exists and r == 1;
            const gop = try model.accounts.getOrPut(gpa, k);
            if (!gop.found_existing) gop.value_ptr.* = .{ .a = .{}, .slots = .empty };
            const e = gop.value_ptr;
            if (wipe) e.slots.clearRetainingCapacity();
            e.a.nonce +%= rnd.uintLessThan(u64, 3);
            e.a.balance = rnd.int(u64);
            var code: ?[]const u8 = null;
            if (rnd.uintLessThan(u8, 8) == 0) {
                const c = try ar.alloc(u8, 5);
                rnd.bytes(c);
                e.a.code_hash = P.keccak(c);
                code = c;
            }
            var sl: std.AutoArrayHashMapUnmanaged(Hash, u256) = .empty;
            const ns = if (rnd.boolean()) rnd.uintLessThan(usize, if (block < 3) 150 else 12) else 0;
            for (0..ns) |_| {
                const sk = if (k[2] & 3 == 0) g.skeys_b[rnd.uintLessThan(usize, g.skeys_b.len)] else g.skeys[rnd.uintLessThan(usize, g.skeys.len)];
                const v: u256 = if (rnd.uintLessThan(u8, 4) == 0) 0 else rnd.int(u32);
                try sl.put(ar, sk, v);
                if (v == 0) _ = e.slots.swapRemove(sk) else try e.slots.put(gpa, sk, v);
            }
            const slots = try ar.alloc(SlotChange, sl.count());
            for (slots, sl.keys(), sl.values()) |*s, sk, sv| s.* = .{ .key = sk, .value = sv };
            std.sort.pdq(SlotChange, slots, {}, struct {
                fn f(_: void, a: SlotChange, b: SlotChange) bool {
                    return hashLess({}, a.key, b.key);
                }
            }.f);
            try changes.append(ar, .{ .key = k, .account = e.a, .wipe_storage = wipe, .slots = slots, .code = code });
        }
        std.sort.pdq(AccountChange, changes.items, {}, struct {
            fn f(_: void, a: AccountChange, b: AccountChange) bool {
                return hashLess({}, a.key, b.key);
            }
        }.f);
        return changes.items;
    }
};

fn runRandomBlocks(cfg: Options, seed: u64) !void {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = tmpPath(&pbuf, &tmp);
    var opts = cfg;
    opts.lmdb = .{ .no_sync = true, .map_size = 1 << 30 };
    var db = try Db.open(gpa, path, opts);
    defer db.close();
    var gen = Gen.init(seed);
    defer gen.deinit(gpa);
    const model = &gen.model;

    for (0..60) |block| {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        const changes = try gen.next(gpa, ar, block);
        const want = try model.root(gpa);
        if (block % 7 == 3) {
            // A rejected block: compute, then abort; nothing may change.
            const before = try db.referenceRoot(gpa);
            _ = try db.apply(changes);
            db.abort();
            try testing.expectEqual(before, try db.referenceRoot(gpa));
            db.abort();
        }
        const got = try db.apply(changes);
        try testing.expectEqual(want, got);
        try testing.expectEqual(want, try db.referenceRoot(gpa));
        if (block % 5 == 1) {
            // Applied again in the same (now dirty) transaction: computed
            // from the transaction itself, idempotent.
            try testing.expectEqual(want, try db.apply(changes));
            try testing.expectEqual(want, try db.referenceRoot(gpa));
        }
        if (block % 10 == 0 or block % 5 == 1) _ = try db.checkRecords(gpa);
        // Some blocks stay uncommitted: the next block is applied on top of
        // them in the same transaction (not the last commit + its changes).
        if (block % 7 != 5) try db.commit();
    }
    _ = try db.checkRecords(gpa);
    const final = try model.root(gpa);

    // Reopen from disk: the same root, no rebuild.
    db.close();
    db = try Db.open(gpa, path, opts);
    try testing.expectEqual(final, try db.referenceRoot(gpa));
    db.abort();
}

test "statedb: random blocks, record_min 2" {
    try runRandomBlocks(.{ .record_min = 2, .ref_min = 2, .threads = 1 }, 1);
}
test "statedb: random blocks, record_min 4" {
    try runRandomBlocks(.{ .record_min = 4, .ref_min = 2, .threads = 1 }, 2);
}
test "statedb: random blocks, record_min 16, ref_min 4" {
    try runRandomBlocks(.{ .record_min = 16, .ref_min = 4, .threads = 1 }, 3);
}
// Parallel: every trie with ≥ split_min changed keys is split per nibble.
test "statedb: random blocks, 4 threads, every trie split, record_min 2" {
    try runRandomBlocks(.{ .record_min = 2, .ref_min = 2, .threads = 4, .parallel_min = 0, .split_min = 1 }, 4);
}
test "statedb: random blocks, 3 threads, split from 8 keys, record_min 4" {
    try runRandomBlocks(.{ .record_min = 4, .ref_min = 2, .threads = 3, .parallel_min = 0, .split_min = 8 }, 5);
}
test "statedb: random blocks, 2 threads, split from 4 keys, record_min 16, ref_min 4" {
    try runRandomBlocks(.{ .record_min = 16, .ref_min = 4, .threads = 2, .parallel_min = 0, .split_min = 4 }, 6);
}

// ---------------------------------------------------------------------------
// Changesets: unwind to every depth, re-apply, pruning
// ---------------------------------------------------------------------------

/// Digest of every state table byte for byte (flat state, code, records).
fn fingerprint(db: *Db) !Hash {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    const t = try db.tx();
    inline for (.{ db.acct, db.stor, db.code, db.atrie, db.strie }, 0..) |d, i| {
        h.update(&.{@as(u8, i)});
        const c = try t.cursor(d);
        defer c.close();
        var it = try c.get(.first, null, null);
        while (it) |kv| : (it = try c.get(.next, null, null)) {
            var lens: [8]u8 = undefined;
            std.mem.writeInt(u32, lens[0..4], @intCast(kv.key.len), .little);
            std.mem.writeInt(u32, lens[4..8], @intCast(kv.val.len), .little);
            h.update(&lens);
            h.update(kv.key);
            h.update(kv.val);
        }
    }
    var out: Hash = undefined;
    h.final(&out);
    return out;
}

fn fakeHash(n: u64) Hash {
    return P.keccak(&blockKey(n));
}

/// A committed block of the unwind tests: one or two generated blocks'
/// changes applied in one transaction (the changeset then merges them).
const TestBlock = struct { lists: []const []const AccountChange, root: Hash, print: Hash };

fn commitTestBlock(db: *Db, b: *const TestBlock, n: u64, twice: bool, reject_first: bool) !void {
    if (reject_first) {
        for (b.lists) |l| _ = try db.apply(l);
        db.abort();
    }
    for (b.lists) |l| {
        _ = try db.apply(l);
        if (twice) _ = try db.apply(l); // dirty transaction: pre-values must not be re-recorded
    }
    try db.commitBlock(n, fakeHash(n));
}

fn expectAt(db: *Db, n: u64, b: *const TestBlock) !void {
    const gpa = testing.allocator;
    const h = (try db.getHead()).?;
    try testing.expectEqual(n, h.number);
    try testing.expectEqual(fakeHash(n), h.hash);
    try testing.expectEqual(b.root, h.state_root);
    try testing.expectEqual(b.root, try db.referenceRoot(gpa));
    try testing.expectEqual(b.print, try fingerprint(db));
    _ = try db.checkRecords(gpa);
    db.abort();
}

fn runUnwind(cfg: Options, seed: u64) !void {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = tmpPath(&pbuf, &tmp);
    var opts = cfg;
    opts.history = 1000;
    opts.lmdb = .{ .no_sync = true, .map_size = 1 << 30 };
    var db = try Db.open(gpa, path, opts);
    defer db.close();
    var gen = Gen.init(seed);
    defer gen.deinit(gpa);
    var keep = std.heap.ArenaAllocator.init(gpa);
    defer keep.deinit();
    const ka = keep.allocator();

    const N = 36;
    var blocks: [N]TestBlock = undefined;
    var g: usize = 0;
    for (&blocks, 0..) |*b, n| {
        const k: usize = if (n % 6 == 4) 2 else 1;
        const lists = try ka.alloc([]const AccountChange, k);
        for (lists) |*l| {
            l.* = try gen.next(gpa, ka, g);
            g += 1;
        }
        b.lists = lists;
        b.root = try gen.model.root(gpa);
        try commitTestBlock(&db, b, n, n % 5 == 1, n % 7 == 3);
        b.print = try fingerprint(&db);
        try expectAt(&db, n, b);
    }
    // Changesets live on disk.
    db.close();
    db = try Db.open(gpa, path, opts);

    // Every depth, one block at a time.
    var n: u64 = N - 1;
    while (n > 0) {
        n -= 1;
        try db.unwind(n);
        try expectAt(&db, n, &blocks[n]);
    }
    try testing.expectError(error.UnwindAhead, db.unwind(1));
    // Re-applied: the same roots, byte for byte.
    for (1..N) |m| {
        try commitTestBlock(&db, &blocks[m], m, m % 3 == 0, false);
        try expectAt(&db, m, &blocks[m]);
    }
    // Multi-block unwinds and partial re-applies.
    var prng = std.Random.DefaultPrng.init(seed ^ 0x5eed);
    const rnd = prng.random();
    var head: u64 = N - 1;
    for (0..10) |_| {
        const to = rnd.uintLessThan(u64, head + 1);
        try db.unwind(to);
        try expectAt(&db, to, &blocks[to]);
        const up = to + rnd.uintLessThan(u64, N - to);
        for (to + 1..up + 1) |m| try commitTestBlock(&db, &blocks[m], m, false, false);
        try expectAt(&db, up, &blocks[up]);
        head = up;
    }
    try testing.expectError(error.NonSequentialBlock, blk: {
        _ = try db.apply(blocks[0].lists[0]);
        break :blk db.commitBlock(head + 2, fakeHash(head + 2));
    });
    db.abort();
}

test "changesets: unwind to every depth and re-apply, record_min 2" {
    try runUnwind(.{ .record_min = 2, .ref_min = 2, .threads = 1 }, 21);
}
test "changesets: unwind to every depth and re-apply, record_min 4, 3 threads, split from 8 keys" {
    try runUnwind(.{ .record_min = 4, .ref_min = 2, .threads = 3, .parallel_min = 0, .split_min = 8 }, 22);
}
test "changesets: unwind to every depth and re-apply, record_min 16, ref_min 4, every trie split" {
    try runUnwind(.{ .record_min = 16, .ref_min = 4, .threads = 2, .parallel_min = 0, .split_min = 1 }, 23);
}
test "changesets: unwind with overlapped sync" {
    try runUnwind(.{ .record_min = 4, .ref_min = 2, .threads = 2, .parallel_min = 0, .split_min = 8, .overlap_sync = true }, 24);
}
test "statedb: random blocks with overlapped sync" {
    try runRandomBlocks(.{ .record_min = 2, .ref_min = 2, .threads = 2, .parallel_min = 0, .split_min = 4, .overlap_sync = true }, 25);
}

test "changesets: pruned beyond the history depth; commitBase drops them" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = tmpPath(&pbuf, &tmp);
    var db = try Db.open(gpa, path, .{ .record_min = 4, .ref_min = 2, .threads = 1, .history = 5, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
    defer db.close();
    var gen = Gen.init(31);
    defer gen.deinit(gpa);
    var keep = std.heap.ArenaAllocator.init(gpa);
    defer keep.deinit();
    const ka = keep.allocator();
    var roots: [20]Hash = undefined;
    var prints: [20]Hash = undefined;
    for (0..20) |n| {
        _ = try db.apply(try gen.next(gpa, ka, n));
        try db.commit(); // numbered by the store: 0, 1, ...
        roots[n] = try gen.model.root(gpa);
        prints[n] = try fingerprint(&db);
        const h = (try db.getHead()).?;
        try testing.expectEqual(@as(u64, n), h.number);
        try testing.expectEqual(roots[n], h.state_root);
        try testing.expectEqual(@min(n + 1, 5), (try db.sizes()).changesets);
        db.abort();
    }
    // Blocks 15..19 can be undone: back to 14, not to 13.
    try testing.expectError(error.ChangesetPruned, db.unwind(13));
    try testing.expectEqual(prints[19], try fingerprint(&db));
    try testing.expectEqual(@as(u64, 19), (try db.getHead()).?.number);
    db.abort();
    try db.unwind(16);
    try testing.expectEqual(prints[16], try fingerprint(&db));
    try db.unwind(14);
    try testing.expectEqual(roots[14], try db.referenceRoot(gpa));
    try testing.expectEqual(prints[14], try fingerprint(&db));
    try testing.expectEqual(@as(usize, 0), (try db.sizes()).changesets);
    try testing.expectError(error.ChangesetPruned, db.unwind(13));
    db.abort();
    // A new base: no way back past it.
    _ = try db.apply(try gen.next(gpa, ka, 99));
    try db.commitBase(1000, fakeHash(1000));
    try testing.expectEqual(@as(u64, 1000), (try db.getHead()).?.number);
    try testing.expectEqual(@as(usize, 0), (try db.sizes()).changesets);
    try testing.expectError(error.ChangesetPruned, db.unwind(999));
    db.abort();
}

test "statedb: format version (v1..v3 upgraded in place, unknown versions refused)" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = tmpPath(&pbuf, &tmp);
    const opts: Options = .{ .threads = 1, .lmdb = .{ .no_sync = true, .map_size = 1 << 26 } };
    {
        var db = try Db.open(gpa, path, opts);
        defer db.close();
        const t = try db.tx();
        try testing.expectEqual(format_version, std.mem.readInt(u32, (try t.get(db.meta, "version")).?[0..4], .big));
        _ = try t.del(db.meta, "version", null); // as written by version 1
        db.dirty = true;
        try db.commit();
    }
    {
        // Version 2 (no chain tables): upgraded in place too.
        var db = try Db.open(gpa, path, opts);
        defer db.close();
        const t = try db.tx();
        try testing.expectEqual(format_version, std.mem.readInt(u32, (try t.get(db.meta, "version")).?[0..4], .big));
        var v: [4]u8 = undefined;
        std.mem.writeInt(u32, &v, 2, .big);
        try t.put(db.meta, "version", &v, 0);
        db.dirty = true;
        try db.commit();
    }
    {
        // Version 3 (receipts with blooms): upgraded in place.
        var db = try Db.open(gpa, path, opts);
        defer db.close();
        const t = try db.tx();
        try testing.expectEqual(format_version, std.mem.readInt(u32, (try t.get(db.meta, "version")).?[0..4], .big));
        var v: [4]u8 = undefined;
        std.mem.writeInt(u32, &v, 3, .big);
        try t.put(db.meta, "version", &v, 0);
        db.dirty = true;
        try db.commit();
    }
    {
        var db = try Db.open(gpa, path, opts);
        defer db.close();
        const t = try db.tx();
        try testing.expectEqual(format_version, std.mem.readInt(u32, (try t.get(db.meta, "version")).?[0..4], .big));
        var v: [4]u8 = undefined;
        std.mem.writeInt(u32, &v, format_version + 1, .big);
        try t.put(db.meta, "version", &v, 0);
        db.dirty = true;
        try db.commit();
    }
    try testing.expectError(error.UnsupportedFormat, Db.open(gpa, path, opts));
}

test "overlapped sync: killed at random points, the store reopens at a committed block" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    const N = 400;
    // Expected state root after each block, from the model alone.
    const roots = try gpa.alloc(Hash, N);
    defer gpa.free(roots);
    {
        var gen = Gen.init(41);
        defer gen.deinit(gpa);
        for (roots, 0..) |*r, n| {
            var arena_state = std.heap.ArenaAllocator.init(gpa);
            defer arena_state.deinit();
            _ = try gen.next(gpa, arena_state.allocator(), n);
            r.* = try gen.model.root(gpa);
        }
    }
    const opts: Options = .{ .record_min = 4, .ref_min = 2, .threads = 2, .parallel_min = 0, .split_min = 8, .overlap_sync = true, .lmdb = .{ .map_size = 1 << 30 } };
    // The child publishes [0] the block it is committing, [1] the last block
    // whose `commit` returned (-1: none).
    const shared: *[2]std.atomic.Value(i64) = @ptrCast(@alignCast(std.c.mmap(null, 4096, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0)));
    var recovered: usize = 0;
    for (0..8) |trial| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var pbuf: [128]u8 = undefined;
        const path = tmpPath(&pbuf, &tmp);
        shared[0].store(-1, .seq_cst);
        shared[1].store(-1, .seq_cst);
        const pid = std.c.fork();
        if (pid == 0) {
            // Child: commit blocks until killed.
            const a = std.heap.page_allocator;
            var db = Db.open(a, path, opts) catch std.c._exit(2);
            var gen = Gen.init(41);
            var n: usize = 0;
            while (true) : (n += 1) {
                if (n == N) {
                    const ts: std.c.timespec = .{ .sec = 10, .nsec = 0 };
                    _ = std.c.nanosleep(&ts, null);
                    continue;
                }
                var arena_state = std.heap.ArenaAllocator.init(a);
                defer arena_state.deinit();
                _ = db.apply(gen.next(a, arena_state.allocator(), n) catch std.c._exit(3)) catch std.c._exit(4);
                shared[0].store(@intCast(n), .seq_cst);
                db.commit() catch std.c._exit(5);
                shared[1].store(@intCast(n), .seq_cst);
            }
        }
        try testing.expect(pid > 0);
        // Kill point: progress-based, so host load cannot change what is
        // tested. Trial 0 kills after a short delay alone (anywhere from
        // opening the store to the first commits, possibly before any);
        // trial t ≥ 1 first waits until the child's commit of block 50·t
        // returned, then kills after a 1–4 ms jitter (inside or between the
        // following commits): a committed store is guaranteed to exist.
        if (trial > 0) {
            const target: i64 = @intCast(50 * trial);
            var waited: usize = 0;
            while (shared[1].load(.seq_cst) < target) : (waited += 1) {
                var st: c_int = 0;
                if (std.c.waitpid(pid, &st, std.c.W.NOHANG) == pid) return error.ChildExited;
                if (waited > 300_000) { // 60 s: the child is stuck
                    _ = std.c.kill(pid, .KILL);
                    _ = std.c.waitpid(pid, &st, 0);
                    return error.ChildStuck;
                }
                const poll: std.c.timespec = .{ .sec = 0, .nsec = 200 * std.time.ns_per_us };
                _ = std.c.nanosleep(&poll, null);
            }
        }
        const ts: std.c.timespec = .{ .sec = 0, .nsec = @intCast((if (trial == 0) 5 else 1 + trial % 4) * std.time.ns_per_ms) };
        _ = std.c.nanosleep(&ts, null);
        _ = std.c.kill(pid, .KILL);
        var status: c_int = 0;
        _ = std.c.waitpid(pid, &status, 0);
        try testing.expect(status & 0x7f == 9); // killed, not exited with an error
        try testing.expect(lmdb.fileExists(path, unsynced_marker));
        var db = try Db.open(gpa, path, opts);
        defer db.close();
        // Rolled back to the previous snapshot: one commit behind the last
        // one that landed (the page cache survives a killed process, so the
        // newest is intact here; after a power loss it may not be). Killed
        // inside `commit`, LMDB's commit may or may not have landed.
        const committing = shared[0].load(.seq_cst);
        const done = shared[1].load(.seq_cst);
        const head = try db.getHead();
        const got: i64 = if (head) |x| @intCast(x.number) else -1;
        if (trial > 0) try testing.expect(done >= @as(i64, @intCast(50 * trial)));
        if (committing == done) {
            try testing.expectEqual(@max(done - 1, -1), got);
        } else {
            try testing.expect(got == @max(done - 1, -1) or got == done);
        }
        const h = head orelse {
            db.abort();
            continue;
        };
        recovered += 1;
        try testing.expectEqual(roots[h.number], h.state_root);
        try testing.expectEqual(h.state_root, try db.referenceRoot(gpa));
        _ = try db.checkRecords(gpa);
        db.abort();
        if (h.number > 0) {
            // Changesets survived too.
            const to = h.number - @min(h.number, 3);
            try db.unwind(to);
            try testing.expectEqual(roots[to], try db.referenceRoot(gpa));
            db.abort();
        }
    }
    // Trials 1..7 killed after ≥ 50 committed blocks: all reopen at one.
    try testing.expect(recovered >= 7);
}

/// Key whose first byte is `b0` (so its first nibble is b0 >> 4).
fn testKey(b0: u8, i: u8) Hash {
    var k: Hash = @splat(i);
    k[0] = b0;
    k[1] = 0x11 *% i;
    return k;
}

test "statedb: split tries whose root record shrinks away or collapses" {
    // Split tries rebuild their root branch on the caller: its record must be
    // rewritten or deleted exactly like the others.
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = tmpPath(&pbuf, &tmp);
    var db = try Db.open(gpa, path, .{ .record_min = 4, .ref_min = 2, .threads = 2, .parallel_min = 0, .split_min = 1, .lmdb = .{ .no_sync = true, .map_size = 1 << 28 } });
    defer db.close();
    var model: Model = .{};
    defer model.deinit(gpa);

    const x = testKey(0x80, 0xee); // the contract
    const Step = struct { slots: []const SlotChange };
    var s12: [12]SlotChange = undefined; // one slot per first nibble 0..11
    for (&s12, 0..) |*s, i| s.* = .{ .key = testKey(@intCast(i * 16), @intCast(i)), .value = i + 1 };
    var shrink: [9]SlotChange = undefined; // root 12 → 3 leaves (< record_min)
    for (&shrink, s12[0..9]) |*s, o| s.* = .{ .key = o.key, .value = 0 };
    var regrow: [12]SlotChange = undefined; // back to 12 leaves
    for (&regrow, s12) |*s, o| s.* = .{ .key = o.key, .value = 7 };
    // Collapse: only keys under nibble 5 remain; the root becomes an extension.
    var collapse: [16]SlotChange = undefined;
    var n: usize = 0;
    for (s12) |o| {
        collapse[n] = .{ .key = o.key, .value = if (o.key[0] == 0x50) 9 else 0 };
        n += 1;
    }
    for (1..5) |j| {
        collapse[n] = .{ .key = testKey(0x50 + @as(u8, @intCast(j)), 0x40), .value = j };
        n += 1;
    }
    std.sort.pdq(SlotChange, collapse[0..n], {}, struct {
        fn f(_: void, a: SlotChange, b: SlotChange) bool {
            return hashLess({}, a.key, b.key);
        }
    }.f);
    const steps = [_]Step{
        .{ .slots = &s12 },
        .{ .slots = &shrink },
        .{ .slots = &regrow },
        .{ .slots = collapse[0..n] },
    };
    for (steps, 0..) |st, si| {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        var changes: std.ArrayList(AccountChange) = .empty;
        // Plain accounts: created in step 0, all but two (one per nibble 0/1)
        // deleted in step 1 (account root 13 → 3 leaves), re-created in
        // step 2, and in step 3 only those under nibble 8 survive (collapse).
        for (0..12) |i| {
            const k = testKey(@intCast(i * 16), 0x99);
            const keep = switch (si) {
                0, 2 => true,
                1 => i < 2,
                else => k[0] >> 4 == 8,
            };
            const had = model.accounts.contains(k);
            if (keep) {
                const gop = try model.accounts.getOrPut(gpa, k);
                if (!gop.found_existing) gop.value_ptr.* = .{ .a = .{}, .slots = .empty };
                gop.value_ptr.a.balance = si + 1;
                try changes.append(ar, .{ .key = k, .account = gop.value_ptr.a });
            } else if (had) {
                var kv = model.accounts.fetchSwapRemove(k).?;
                kv.value.slots.deinit(gpa);
                try changes.append(ar, .{ .key = k, .account = null });
            }
        }
        const gop = try model.accounts.getOrPut(gpa, x);
        if (!gop.found_existing) gop.value_ptr.* = .{ .a = .{ .nonce = 1 }, .slots = .empty };
        for (st.slots) |s| {
            if (s.value == 0) _ = gop.value_ptr.slots.swapRemove(s.key) else try gop.value_ptr.slots.put(gpa, s.key, s.value);
        }
        try changes.append(ar, .{ .key = x, .account = gop.value_ptr.a, .slots = st.slots });
        std.sort.pdq(AccountChange, changes.items, {}, struct {
            fn f(_: void, a: AccountChange, b: AccountChange) bool {
                return hashLess({}, a.key, b.key);
            }
        }.f);
        try testing.expectEqual(try model.root(gpa), try db.apply(changes.items));
        _ = try db.checkRecords(gpa);
        try db.commit();
    }
}

test "account codec round-trips" {
    var buf: [max_account_len]u8 = undefined;
    const cases = [_]Account{
        .{},
        .{ .nonce = 1, .balance = 1 },
        .{ .nonce = std.math.maxInt(u64), .balance = std.math.maxInt(u256), .code_hash = @splat(7), .storage_root = @splat(9) },
    };
    for (cases) |a| try testing.expectEqual(a, try decodeAccount(encodeAccount(&buf, a)));
    try testing.expectEqual(@as(usize, 2), encodeAccount(&buf, .{}).len);
}
