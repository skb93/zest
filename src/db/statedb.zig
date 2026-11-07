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
//!   meta   "head"                         → block number ‖ hash ‖ state root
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
//! account trie (phase 2), then the record writes that depend on them. The
//! on-disk format is unchanged by this.

const std = @import("std");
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
    lmdb: lmdb.Env.Options = .{},
};

pub const Db = struct {
    gpa: Allocator,
    env: lmdb.Env,
    meta: lmdb.Dbi,
    acct: lmdb.Dbi,
    stor: lmdb.Dbi,
    code: lmdb.Dbi,
    atrie: lmdb.Dbi,
    strie: lmdb.Dbi,
    opts: Options,
    txn: ?lmdb.Txn = null,
    /// The open write transaction holds writes (it is no longer the last
    /// committed state, so roots can't be computed from a read snapshot).
    dirty: bool = false,
    /// Per-thread scratch for the root computation; [0] is the caller's.
    workers: []Worker,
    /// Time spent in `apply`, summed over calls (ns).
    timing: Timing = .{},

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
    };

    /// `path` must be an existing directory.
    pub fn open(gpa: Allocator, path: [:0]const u8, opts: Options) !Db {
        std.debug.assert(opts.ref_min >= 2 and opts.record_min >= opts.ref_min);
        const env = try lmdb.Env.open(path, opts.lmdb);
        errdefer env.close();
        const t = try env.begin(false);
        errdefer t.abort();
        const c = lmdb.flags.create;
        const nthreads = if (opts.threads != 0) opts.threads else @min(8, std.Thread.getCpuCount() catch 1);
        const workers = try gpa.alloc(Worker, @max(1, nthreads));
        errdefer gpa.free(workers);
        for (workers) |*w| w.* = .init(gpa, opts.record_min);
        const db: Db = .{
            .gpa = gpa,
            .env = env,
            .meta = try t.openDb("meta", c),
            .acct = try t.openDb("acct", c),
            .stor = try t.openDb("stor", c | lmdb.flags.dupsort),
            .code = try t.openDb("code", c),
            .atrie = try t.openDb("atrie", c),
            .strie = try t.openDb("strie", c),
            .opts = opts,
            .workers = workers,
        };
        try t.commit();
        return db;
    }

    pub fn close(db: *Db) void {
        db.abort();
        for (db.workers) |*w| w.deinit();
        db.gpa.free(db.workers);
        db.env.close();
    }

    /// The current write transaction (begun lazily).
    pub fn tx(db: *Db) !lmdb.Txn {
        if (db.txn) |t| return t;
        db.txn = try db.env.begin(false);
        db.dirty = false;
        return db.txn.?;
    }

    pub fn commit(db: *Db) !void {
        const t = db.txn orelse return;
        db.txn = null;
        try t.commit();
    }

    pub fn abort(db: *Db) void {
        const t = db.txn orelse return;
        db.txn = null;
        t.abort();
    }

    // ------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------

    pub fn getAccount(db: *Db, key: *const Hash) !?Account {
        const v = try (try db.tx()).get(db.acct, key) orelse return null;
        return try decodeAccount(v);
    }

    pub fn getStorage(db: *Db, akey: *const Hash, skey: *const Hash) !u256 {
        const c = try (try db.tx()).cursor(db.stor);
        defer c.close();
        const kv = try c.get(.get_both_range, akey, skey) orelse return 0;
        if (kv.val.len < 32 or !std.mem.eql(u8, kv.val[0..32], skey)) return 0;
        return beInt(kv.val[32..]);
    }

    /// Points into the map: copy before the next write.
    pub fn getCode(db: *Db, code_hash: *const Hash) !?[]const u8 {
        return (try db.tx()).get(db.code, code_hash);
    }

    pub fn getHead(db: *Db) !?Head {
        const v = try (try db.tx()).get(db.meta, "head") orelse return null;
        if (v.len != 72) return error.Corrupt;
        return .{ .number = std.mem.readInt(u64, v[0..8], .big), .hash = v[8..40].*, .state_root = v[40..72].* };
    }

    pub fn putHead(db: *Db, h: Head) !void {
        var v: [72]u8 = undefined;
        std.mem.writeInt(u64, v[0..8], h.number, .big);
        v[8..40].* = h.hash;
        v[40..72].* = h.state_root;
        const t = try db.tx();
        db.dirty = true;
        try t.put(db.meta, "head", &v, 0);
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
        db.dirty = true; // from here on the transaction holds (on error: may hold) writes
        for (db.workers) |*wk| _ = wk.arena.reset(.{ .retain_with_limit = 64 << 20 });
        const ar = db.workers[0].arena.allocator();

        // Storage roots: computed (a job), emptied (wiped), or kept (null).
        const sroots = try ar.alloc(?Hash, changes.len);
        const akeys = try ar.alloc(Hash, changes.len);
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
                fn run(m: @This()) !void {
                    try m.db.writeAccounts(m.t, m.changes, m.sroots);
                    for (m.sjobs) |*j| try m.db.writeRecords(m.t, j);
                }
            };
            db.timing.accounts += try db.runPhase(atasks, nthreads, wt, true, Rest{ .db = db, .t = wt, .changes = changes, .sroots = sroots, .sjobs = sjobs }, &db.timing.account_writes);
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
            try db.writeAccounts(wt, changes, sroots);
            for (sjobs) |*j| try db.writeRecords(wt, j);
            try db.writeRecords(wt, &ajob);
        }
        return ajob.root;
    }

    /// Flat state: slots, deletions, wipes, code. Not the account records
    /// (they need the storage roots).
    fn writeFlat(db: *Db, t: lmdb.Txn, changes: []const AccountChange) !void {
        var vbuf: [64]u8 = undefined;
        const stor_cur = try t.cursor(db.stor);
        defer stor_cur.close();
        for (changes) |ch| {
            if (ch.wipe_storage or ch.account == null) {
                _ = try t.del(db.stor, &ch.key, null);
                try deletePrefix(t, db.strie, &ch.key);
            }
            const a = ch.account orelse {
                _ = try t.del(db.acct, &ch.key, null);
                continue;
            };
            for (ch.slots) |s| {
                if (try stor_cur.get(.get_both_range, &ch.key, &s.key)) |kv| {
                    if (std.mem.eql(u8, kv.val[0..32], &s.key)) try stor_cur.del(false);
                }
                if (s.value != 0) {
                    const mb = minBytes(u256, s.value);
                    @memcpy(vbuf[0..32], &s.key);
                    @memcpy(vbuf[32..][0..mb.len], mb.slice());
                    try t.put(db.stor, &ch.key, vbuf[0 .. 32 + mb.len], 0);
                }
            }
            if (ch.code) |code| t.put(db.code, &a.code_hash, code, lmdb.flags.nooverwrite) catch |e| switch (e) {
                error.LmdbKeyExist => {},
                else => return e,
            };
        }
    }

    /// Account records; an unchanged storage root is read from the base.
    /// Runs before any account record of this call is written.
    fn writeAccounts(db: *Db, t: lmdb.Txn, changes: []const AccountChange, sroots: []const ?Hash) !void {
        var buf: [max_account_len]u8 = undefined;
        for (changes, sroots) |ch, r| {
            var a = ch.account orelse continue;
            a.storage_root = r orelse if (try t.get(db.acct, &ch.key)) |v| (try decodeAccount(v)).storage_root else trie.empty_root;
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
        bytes: [6]usize, // meta, acct, stor, code, atrie, strie (B-tree pages × page size)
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
        inline for (.{ db.meta, db.acct, db.stor, db.code, db.atrie, db.strie }, 0..) |d, i| {
            const st = try t.stat(d);
            s.bytes[i] = (st.branch_pages + st.leaf_pages + st.overflow_pages) * st.psize;
            switch (i) {
                1 => s.accounts = st.entries,
                2 => s.slots = st.entries,
                4 => s.records_account = st.entries,
                5 => s.records_storage = st.entries,
                else => {},
            }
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
        const t = r.top.?; // ≥ 2 leaves: a branch at or below the slot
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
        return w.cur.?;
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
                std.mem.order(u8, bk.?, ok.?);
            switch (ord) {
                .lt => try w.pushBase(bk.?, base.?.val),
                .gt => try w.pushOverlay(oi, null),
                .eq => try w.pushOverlay(oi, base.?.val),
            }
            if (ord != .gt) base = try w.cur.?.get(switch (w.job.sp) {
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
    var model: Model = .{};
    defer model.deinit(gpa);
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();

    // Small key universes so prefixes collide and structure churns.
    var akeys: [120]Hash = undefined;
    for (&akeys, 0..) |*k, i| {
        rnd.bytes(k);
        if (i % 3 == 0) k[0] = 0x77;
        if (i % 9 == 0) k[1] = 0x88;
    }
    var skeys: [200]Hash = undefined;
    for (&skeys, 0..) |*k, i| {
        rnd.bytes(k);
        if (i % 4 == 0) k[0] = 0x11;
    }
    // Accounts with k[2] & 3 == 0 draw slots from a universe sharing the
    // first byte: their tries' top branch sits below the root path.
    var skeys_b: [120]Hash = undefined;
    for (&skeys_b, 0..) |*k, i| {
        rnd.bytes(k);
        k[0] = 0x5a;
        if (i % 3 == 0) k[1] = 0x33;
    }

    for (0..60) |block| {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        var picked: std.AutoArrayHashMapUnmanaged(Hash, void) = .empty;
        const n = 1 + rnd.uintLessThan(usize, if (block == 0) 120 else 25);
        for (0..n) |_| try picked.put(ar, akeys[rnd.uintLessThan(usize, akeys.len)], {});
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
                const sk = if (k[2] & 3 == 0) skeys_b[rnd.uintLessThan(usize, skeys_b.len)] else skeys[rnd.uintLessThan(usize, skeys.len)];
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
        const want = try model.root(gpa);
        if (block % 7 == 3) {
            // A rejected block: compute, then abort; nothing may change.
            const before = try db.referenceRoot(gpa);
            _ = try db.apply(changes.items);
            db.abort();
            try testing.expectEqual(before, try db.referenceRoot(gpa));
            db.abort();
        }
        const got = try db.apply(changes.items);
        try testing.expectEqual(want, got);
        try testing.expectEqual(want, try db.referenceRoot(gpa));
        if (block % 5 == 1) {
            // Applied again in the same (now dirty) transaction: computed
            // from the transaction itself, idempotent.
            try testing.expectEqual(want, try db.apply(changes.items));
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
