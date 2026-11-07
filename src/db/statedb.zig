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
    builder: bld.Builder,

    /// `path` must be an existing directory.
    pub fn open(gpa: Allocator, path: [:0]const u8, opts: Options) !Db {
        std.debug.assert(opts.ref_min >= 2 and opts.record_min >= opts.ref_min);
        const env = try lmdb.Env.open(path, opts.lmdb);
        errdefer env.close();
        const t = try env.begin(false);
        errdefer t.abort();
        const c = lmdb.flags.create;
        var db: Db = .{
            .gpa = gpa,
            .env = env,
            .meta = try t.openDb("meta", c),
            .acct = try t.openDb("acct", c),
            .stor = try t.openDb("stor", c | lmdb.flags.dupsort),
            .code = try t.openDb("code", c),
            .atrie = try t.openDb("atrie", c),
            .strie = try t.openDb("strie", c),
            .opts = opts,
            .builder = bld.Builder.init(gpa),
        };
        try t.commit();
        _ = &db;
        return db;
    }

    pub fn close(db: *Db) void {
        db.abort();
        db.builder.deinit();
        db.env.close();
    }

    /// The current write transaction (begun lazily).
    pub fn tx(db: *Db) !lmdb.Txn {
        if (db.txn) |t| return t;
        db.txn = try db.env.begin(false);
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
        try (try db.tx()).put(db.meta, "head", &v, 0);
    }

    // ------------------------------------------------------------------
    // Apply a block's changes and recompute the state root
    // ------------------------------------------------------------------

    /// `changes` must be sorted by key, keys unique. Returns the new state root.
    pub fn apply(db: *Db, changes: []const AccountChange) !Hash {
        const t = try db.tx();
        var arena_state = std.heap.ArenaAllocator.init(db.gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        var buf: [max_account_len]u8 = undefined;
        var vbuf: [64]u8 = undefined;
        const keys = try ar.alloc(Hash, changes.len);

        const stor_cur = try t.cursor(db.stor);
        defer stor_cur.close();
        for (changes, keys) |ch, *k| {
            k.* = ch.key;
            const old: Account = try db.getAccount(&ch.key) orelse .{};
            if (ch.wipe_storage or ch.account == null) {
                _ = try t.del(db.stor, &ch.key, null);
                try deletePrefix(t, db.strie, &ch.key);
            }
            var a = ch.account orelse {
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
            a.storage_root = if (ch.slots.len == 0 and !ch.wipe_storage)
                old.storage_root
            else blk: {
                const ckeys = try ar.alloc(Hash, ch.slots.len);
                for (ch.slots, ckeys) |s, *ck| ck.* = s.key;
                break :blk try db.trieRoot(ar, .{ .storage = &ch.key }, ckeys);
            };
            try t.put(db.acct, &ch.key, encodeAccount(&buf, a), 0);
            if (ch.code) |code| t.put(db.code, &a.code_hash, code, lmdb.flags.nooverwrite) catch |e| switch (e) {
                error.LmdbKeyExist => {},
                else => return e,
            };
        }
        return db.trieRoot(ar, .accounts, keys);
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

    /// Root of one trie after its flat entries changed at `changed` (sorted).
    fn trieRoot(db: *Db, ar: Allocator, sp: Space, changed: []const Hash) !Hash {
        var w: Walk = .{ .db = db, .t = try db.tx(), .ar = ar, .sp = sp, .changed = changed };
        defer w.deinit();
        try w.emitAll();
        const root = try db.builder.root(w.items.items);
        // Rewrite the records of rebuilt branches; delete the descended ones
        // that no longer qualify (merged away or shrunk below record_min).
        const nodes = db.nodesDbi(sp);
        var kept: std.StringHashMapUnmanaged(void) = .empty;
        var rec: std.ArrayList(u8) = .empty;
        for (db.builder.built.items) |b| {
            if (b.count < db.opts.record_min) continue;
            rec.clearRetainingCapacity();
            try encodeRecord(&rec, ar, b, db.opts.ref_min);
            const k = try nodeKey(ar, sp, b.path);
            try w.t.put(nodes, k, rec.items, 0);
            try kept.put(ar, k, {});
        }
        for (w.descended.items) |k| if (!kept.contains(k)) {
            _ = try w.t.del(nodes, k, null);
        };
        return root;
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
                var w: Walk = .{ .db = db, .t = t, .ar = ar, .sp = sp, .changed = &.{} };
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

const Walk = struct {
    db: *Db,
    t: lmdb.Txn,
    ar: Allocator,
    sp: Db.Space,
    changed: []const Hash,
    items: std.ArrayList(bld.Item) = .empty,
    descended: std.ArrayList([]u8) = .empty,
    cur: ?lmdb.Cursor = null, // flat-state cursor, reused across scans

    fn deinit(w: *Walk) void {
        if (w.cur) |c| c.close();
    }

    fn flatCursor(w: *Walk) !lmdb.Cursor {
        if (w.cur) |c| return c;
        w.cur = try w.t.cursor(switch (w.sp) {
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

    fn hasChange(w: *const Walk, p: []const u8) bool {
        const lb = lowerBound(p);
        var lo: usize = 0;
        var hi: usize = w.changed.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (std.mem.order(u8, &w.changed[mid], &lb) == .lt) lo = mid + 1 else hi = mid;
        }
        return lo < w.changed.len and hasNibblePrefix(&w.changed[lo], p);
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

    fn emitAll(w: *Walk) !void {
        const nodes = w.db.nodesDbi(w.sp);
        const pre = try Db.nodeKey(w.ar, w.sp, "");
        const c = try w.t.cursor(nodes);
        defer c.close();
        const kv = try c.get(.set_range, pre, null) orelse return w.scan("", "", null);
        if (!std.mem.startsWith(u8, kv.key, pre)) return w.scan("", "", null);
        const path = try w.ar.dupe(u8, kv.key[pre.len..]);
        const rec = try decodeRecord(w.ar, try w.ar.dupe(u8, kv.val));
        try w.emitAround("", path, rec);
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
        try w.descended.append(w.ar, try Db.nodeKey(w.ar, w.sp, b));
        var ci: usize = 0;
        for (0..16) |nib| {
            const slot = try w.concat(b, &.{@intCast(nib)});
            const child: ?Child = if (ci < rec.children.len and rec.children[ci].nibble == nib) blk: {
                ci += 1;
                break :blk rec.children[ci - 1];
            } else null;
            const changed = w.hasChange(slot);
            if (child) |ch| {
                const top = try w.concat(slot, ch.ext);
                if (!changed) {
                    try w.items.append(w.ar, .{ .path = top, .ref = ch.ref, .count = ch.count });
                } else if (ch.count >= w.db.opts.record_min) {
                    const v = try w.t.get(w.db.nodesDbi(w.sp), try Db.nodeKey(w.ar, w.sp, top)) orelse return error.MissingRecord;
                    const crec = try decodeRecord(w.ar, try w.ar.dupe(u8, v));
                    try w.emitAround(slot, top, crec);
                } else try w.scan(slot, slot, null);
            } else if (changed or rec.mask & (@as(u16, 1) << @intCast(nib)) != 0) {
                try w.scan(slot, slot, null);
            }
        }
    }

    /// Emit every flat leaf with nibble prefix `p`, starting at `start`,
    /// stopping before the subtree `stop` (if given).
    fn scan(w: *Walk, p: []const u8, start: []const u8, stop: ?[]const u8) !void {
        const lb = lowerBound(start);
        const stop_lb: ?Hash = if (stop) |s| lowerBound(s) else null;
        switch (w.sp) {
            .accounts => {
                const c = try w.flatCursor();
                var it = try c.get(.set_range, &lb, null);
                var leaf: std.ArrayList(u8) = .empty;
                while (it) |kv| : (it = try c.get(.next, null, null)) {
                    const k: *const Hash = kv.key[0..32];
                    if (!hasNibblePrefix(k, p)) break;
                    if (stop_lb) |s| if (std.mem.order(u8, k, &s) != .lt) break;
                    leaf = .empty;
                    try accountLeaf(&leaf, w.ar, try decodeAccount(kv.val));
                    try w.pushLeaf(k, leaf.items);
                }
            },
            .storage => |akey| {
                const c = try w.flatCursor();
                var it = try c.get(.get_both_range, akey, &lb);
                while (it) |kv| : (it = try c.get(.next_dup, null, null)) {
                    const k: *const Hash = kv.val[0..32];
                    if (!hasNibblePrefix(k, p)) break;
                    if (stop_lb) |s| if (std.mem.order(u8, k, &s) != .lt) break;
                    var enc: std.ArrayList(u8) = .empty;
                    try rlp.appendUint(&enc, w.ar, beInt(kv.val[32..]));
                    try w.pushLeaf(k, enc.items);
                }
            },
        }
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

fn runRandomBlocks(record_min: u64, ref_min: u64, seed: u64) !void {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = tmpPath(&pbuf, &tmp);
    var db = try Db.open(gpa, path, .{ .record_min = record_min, .ref_min = ref_min, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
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
                const sk = skeys[rnd.uintLessThan(usize, skeys.len)];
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
        if (block % 10 == 0) _ = try db.checkRecords(gpa);
        try db.commit();
    }
    _ = try db.checkRecords(gpa);
    const final = try model.root(gpa);

    // Reopen from disk: the same root, no rebuild.
    db.close();
    db = try Db.open(gpa, path, .{ .record_min = record_min, .ref_min = ref_min, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
    try testing.expectEqual(final, try db.referenceRoot(gpa));
    db.abort();
}

test "statedb: random blocks, record_min 2" {
    try runRandomBlocks(2, 2, 1);
}
test "statedb: random blocks, record_min 4" {
    try runRandomBlocks(4, 2, 2);
}
test "statedb: random blocks, record_min 16, ref_min 4" {
    try runRandomBlocks(16, 4, 3);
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
