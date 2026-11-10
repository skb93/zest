//! Snap-sync snapshot writer: downloaded state lands directly in the disk
//! store's flat tables (`statedb.zig`: `acct`, `stor`, `code` — already keyed
//! by hash, i.e. in the order snap delivers ranges), then the branch records
//! are built in one streaming pass and the state root is checked.
//!
//! Writes (`Writer`): a verified range replaces the store's entries in that
//! key range (`putAccounts` / `putStorage` delete what the range proves absent,
//! so re-downloading a range from a newer pivot is exact); bytecode by hash.
//! Accounts are stored with the storage root the peer sent; `buildRecords`
//! recomputes every storage root from the stored slots and rewrites the
//! account if it differs, so the local trie always describes the local data
//! (healing then finds any account whose storage is not the pivot's).
//!
//! `buildRecords`: drops all branch records, then for every account (in key
//! order) builds its storage trie and the account trie with `builder.zig`,
//! in groups of keys sharing their first `group_nibbles` nibbles: each group
//! is built on its own (its branches become records when they have ≥
//! `record_min` leaves), and its top branch joins the trie's top build as an
//! opaque item (a group of one key joins as a leaf). Memory is bounded by the
//! largest group plus 16^group_nibbles top items, not by the trie size.
//! A branch's records depend only on the keys below it, so a branch inside a
//! group is the same as in the full trie, and the top build places the
//! groups' branches exactly where they are (`builder.zig`: opaque items are
//! branches at their exact path). Result: the same records `statedb.apply`
//! would have produced on an empty store (tests compare with `checkRecords`
//! and `referenceRoot`).

const std = @import("std");
const Allocator = std.mem.Allocator;
const statedb = @import("statedb.zig");
const bld = @import("builder.zig");
const lmdb = @import("lmdb.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");

const Db = statedb.Db;
pub const Hash = [32]u8;
pub const group_nibbles = 4;

pub const Slot = struct { key: Hash, value: u256 };

fn minBe(v: u256, buf: *[32]u8) []const u8 {
    std.mem.writeInt(u256, buf, v, .big);
    var i: usize = 0;
    while (i < 32 and buf[i] == 0) i += 1;
    return buf[i..];
}

fn beInt(b: []const u8) u256 {
    var v: u256 = 0;
    for (b) |c| v = (v << 8) | c;
    return v;
}

/// Delete `acct` keys in [lo, hi].
fn deleteAccounts(t: lmdb.Txn, dbi: lmdb.Dbi, lo: *const Hash, hi: *const Hash) !void {
    const c = try t.cursor(dbi);
    defer c.close();
    var it = try c.get(.set_range, lo, null);
    while (it) |kv| {
        if (std.mem.order(u8, kv.key, hi) == .gt) break;
        try c.del(false);
        it = try c.get(.set_range, lo, null);
    }
}

/// Delete the slots of `akey` with keys in [lo, hi].
fn deleteSlots(t: lmdb.Txn, dbi: lmdb.Dbi, akey: *const Hash, lo: *const Hash, hi: *const Hash) !u64 {
    const c = try t.cursor(dbi);
    defer c.close();
    var n: u64 = 0;
    var it = try c.get(.get_both_range, akey, lo);
    while (it) |kv| {
        if (std.mem.order(u8, kv.val[0..32], hi) == .gt) break;
        try c.del(false);
        n += 1;
        it = try c.get(.get_both_range, akey, lo);
    }
    return n;
}

pub const Writer = struct {
    db: *Db,
    accounts: u64 = 0,
    slots: u64 = 0,
    codes: u64 = 0,
    bytes: u64 = 0,
    /// Entries replaced (a range downloaded again, e.g. after a pivot move).
    replaced: u64 = 0,

    /// Store a verified account range: entries in [lo, hi] are exactly `keys`.
    pub fn putAccounts(w: *Writer, lo: Hash, hi: Hash, keys: []const Hash, accounts: []const statedb.Account) !void {
        const t = try w.db.writeTxn();
        try deleteAccounts(t, w.db.acct, &lo, &hi);
        var buf: [statedb.max_account_len]u8 = undefined;
        for (keys, accounts) |*k, a| {
            const v = statedb.encodeAccount(&buf, a);
            try t.put(w.db.acct, k, v, 0);
            w.bytes += 32 + v.len;
        }
        w.accounts += keys.len;
    }

    /// Store a verified storage range of `akey`: its slots in [lo, hi] are exactly `slots`.
    pub fn putStorage(w: *Writer, akey: Hash, lo: Hash, hi: Hash, slots: []const Slot) !void {
        const t = try w.db.writeTxn();
        w.replaced += try deleteSlots(t, w.db.stor, &akey, &lo, &hi);
        var v: [64]u8 = undefined;
        for (slots) |s| {
            var b: [32]u8 = undefined;
            const m = minBe(s.value, &b);
            @memcpy(v[0..32], &s.key);
            @memcpy(v[32..][0..m.len], m);
            try t.put(w.db.stor, &akey, v[0 .. 32 + m.len], 0);
            w.bytes += 32 + m.len;
        }
        w.slots += slots.len;
    }

    pub fn hasCode(w: *Writer, hash: *const Hash) !bool {
        const t = try w.db.tx();
        return (try t.get(w.db.code, hash)) != null;
    }

    pub fn putCode(w: *Writer, hash: Hash, code: []const u8) !void {
        const t = try w.db.writeTxn();
        try t.put(w.db.code, &hash, code, 0);
        w.codes += 1;
        w.bytes += code.len;
    }

    /// Make the writes so far durable.
    pub fn commit(w: *Writer) !void {
        try w.db.commitWrites();
    }
};

/// Streams sorted leaves of one trie into groups; writes their records.
const Grouper = struct {
    db: *Db,
    gpa: Allocator,
    storage: ?*const Hash,
    group_ar: std.heap.ArenaAllocator,
    top_ar: std.heap.ArenaAllocator,
    items: std.ArrayList(bld.Item) = .empty,
    top: std.ArrayList(bld.Item) = .empty,
    prefix: [group_nibbles]u8 = undefined,
    builder: bld.Builder,
    records: *u64,

    fn init(db: *Db, gpa: Allocator, storage: ?*const Hash, records: *u64) Grouper {
        var b = bld.Builder.init(gpa);
        b.min_built = db.opts.record_min;
        return .{ .db = db, .gpa = gpa, .storage = storage, .group_ar = .init(gpa), .top_ar = .init(gpa), .builder = b, .records = records };
    }

    fn deinit(g: *Grouper) void {
        g.builder.deinit();
        g.group_ar.deinit();
        g.top_ar.deinit();
    }

    fn add(g: *Grouper, key: *const Hash, value: []const u8) !void {
        const nib = bld.nibbles(key);
        if (g.items.items.len > 0 and !std.mem.eql(u8, nib[0..group_nibbles], &g.prefix)) try g.flush();
        if (g.items.items.len == 0) g.prefix = nib[0..group_nibbles].*;
        const ar = g.group_ar.allocator();
        const p = try ar.dupe(u8, &nib);
        try g.items.append(ar, .{ .path = p, .value = try ar.dupe(u8, value) });
    }

    fn writeBuilt(g: *Grouper) !void {
        const t = try g.db.writeTxn();
        var tmp = std.heap.ArenaAllocator.init(g.gpa);
        defer tmp.deinit();
        for (g.builder.built.items) |b| {
            if (b.count < g.db.opts.record_min) continue;
            _ = tmp.reset(.retain_capacity);
            const ar = tmp.allocator();
            var v: std.ArrayList(u8) = .empty;
            try g.db.snapRecordValue(&v, ar, b);
            try t.put(if (g.storage != null) g.db.strie else g.db.atrie, try Db.snapRecordKey(ar, g.storage, b.path), v.items, 0);
            g.records.* += 1;
        }
    }

    fn flush(g: *Grouper) !void {
        const items = g.items.items;
        if (items.len == 0) return;
        const tar = g.top_ar.allocator();
        if (items.len == 1) {
            try g.top.append(tar, .{ .path = try tar.dupe(u8, items[0].path), .value = try tar.dupe(u8, items[0].value) });
        } else {
            _ = try g.builder.root(items);
            try g.writeBuilt();
            // The group's top branch: built last (post-order), the largest path-prefix of all keys.
            const bi = g.builder.built.items;
            var topb: ?bld.Built = null;
            for (bi) |b| {
                if (b.count == items.len) topb = b;
            }
            if (topb) |b| {
                try g.top.append(tar, .{ .path = try tar.dupe(u8, b.path), .ref = b.ref, .count = b.count });
            } else {
                // The group's top branch has fewer than `record_min` leaves (not reported): rebuild
                // it without the record threshold to learn its path and reference.
                const save = g.builder.min_built;
                g.builder.min_built = 0;
                defer g.builder.min_built = save;
                _ = try g.builder.root(items);
                const last = g.builder.built.items[g.builder.built.items.len - 1];
                std.debug.assert(last.count == items.len);
                try g.top.append(tar, .{ .path = try tar.dupe(u8, last.path), .ref = last.ref, .count = last.count });
            }
        }
        g.items = .empty;
        _ = g.group_ar.reset(.retain_capacity);
    }

    fn finish(g: *Grouper) !Hash {
        try g.flush();
        const r = try g.builder.root(g.top.items);
        try g.writeBuilt();
        return r;
    }
};

/// Build the storage trie records of `key` from its slots (cursor `sc` on `stor`); its root
/// (the empty root without slots). Records already under `key` must have been dropped.
fn buildStorage(db: *Db, gpa: Allocator, sc: lmdb.Cursor, key: *const Hash, stats: *BuildStats) !Hash {
    var s = try sc.get(.set, key, null);
    if (s == null) return trie.empty_root;
    var g = Grouper.init(db, gpa, key, &stats.records);
    defer g.deinit();
    var enc: std.ArrayList(u8) = .empty;
    defer enc.deinit(gpa);
    while (s) |x| : (s = try sc.get(.next_dup, null, null)) {
        if (x.val.len < 33) return error.Corrupt;
        enc.clearRetainingCapacity();
        try rlp.appendUint(&enc, gpa, beInt(x.val[32..]));
        try g.add(x.val[0..32], enc.items);
        stats.slots += 1;
    }
    stats.storage_tries += 1;
    return g.finish();
}

/// Rebuild the storage trie records of one account from its stored slots (in the open write
/// txn): every record under `key` is replaced; returns the storage root. For snap healing,
/// after a storage trie was re-downloaded with range requests (`Writer.putStorage` writes the
/// flat slots only). Memory: one 4-nibble group + 65,536 top items, like `buildRecords`.
/// The account record itself is not touched (its storage root is the caller's to write).
pub fn rebuildStorage(db: *Db, gpa: Allocator, key: *const Hash, stats: *BuildStats) !Hash {
    const t = try db.writeTxn();
    {
        const c = try t.cursor(db.strie);
        defer c.close();
        var it = try c.get(.set_range, key, null);
        while (it) |kv| {
            if (!std.mem.startsWith(u8, kv.key, key)) break;
            try c.del(false);
            it = try c.get(.set_range, key, null);
        }
    }
    const sc = try t.cursor(db.stor);
    defer sc.close();
    return buildStorage(db, gpa, sc, key, stats);
}

/// Number of stored slots of `key` (O(1): LMDB's duplicate count).
pub fn slotCount(db: *Db, key: *const Hash) !u64 {
    const t = try db.tx();
    const c = try t.cursor(db.stor);
    defer c.close();
    if (try c.get(.set, key, null) == null) return 0;
    return c.count();
}

pub const BuildStats = struct { accounts: u64 = 0, slots: u64 = 0, storage_tries: u64 = 0, records: u64 = 0, fixed_storage_roots: u64 = 0 };

/// Rebuild every branch record from the flat state (in the open write txn,
/// not committed) and return the state root. Every account's storage root is
/// recomputed from its slots (rewritten where it differs).
pub fn buildRecords(db: *Db, gpa: Allocator, stats: *BuildStats) !Hash {
    const t = try db.writeTxn();
    try t.drop(db.atrie);
    try t.drop(db.strie);
    var fixes: std.ArrayList(struct { key: Hash, a: statedb.Account }) = .empty;
    defer fixes.deinit(gpa);
    var acc = Grouper.init(db, gpa, null, &stats.records);
    defer acc.deinit();
    var leaf: std.ArrayList(u8) = .empty;
    defer leaf.deinit(gpa);
    const ac = try t.cursor(db.acct);
    defer ac.close();
    const sc = try t.cursor(db.stor);
    defer sc.close();
    var it = try ac.get(.first, null, null);
    while (it) |kv| : (it = try ac.get(.next, null, null)) {
        if (kv.key.len != 32) return error.Corrupt;
        const key: Hash = kv.key[0..32].*;
        var a = try statedb.decodeAccount(kv.val);
        // Storage trie.
        const sroot = try buildStorage(db, gpa, sc, &key, stats);
        if (!std.mem.eql(u8, &sroot, &a.storage_root)) {
            a.storage_root = sroot;
            try fixes.append(gpa, .{ .key = key, .a = a });
            stats.fixed_storage_roots += 1;
        }
        try statedb.accountLeaf(&leaf, gpa, a);
        try acc.add(&key, leaf.items);
        stats.accounts += 1;
    }
    const root = try acc.finish();
    var buf: [statedb.max_account_len]u8 = undefined;
    for (fixes.items) |f| try t.put(db.acct, &f.key, statedb.encodeAccount(&buf, f.a), 0);
    return root;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn tmpPath(buf: []u8, tmp: *const testing.TmpDir) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
}

test "snapshot: written ranges + buildRecords = apply on an empty store (records, roots)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(11);
    const rnd = prng.random();
    // A state: 3,000 accounts, every 7th with storage (one big: 5,000 slots), some with code.
    const n = 3000;
    var keys: [n]Hash = undefined;
    for (&keys) |*k| rnd.bytes(k);
    std.mem.sort(Hash, &keys, {}, struct {
        fn f(_: void, a: Hash, b: Hash) bool {
            return std.mem.order(u8, &a, &b) == .lt;
        }
    }.f);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var changes: std.ArrayList(statedb.AccountChange) = .empty;
    for (&keys, 0..) |*k, i| {
        var slots: std.ArrayList(statedb.SlotChange) = .empty;
        if (i % 7 == 0) {
            const m: usize = if (i == 700) 5000 else 1 + rnd.uintLessThan(usize, 90);
            const sk = try ar.alloc(Hash, m);
            for (sk) |*x| rnd.bytes(x);
            std.mem.sort(Hash, sk, {}, struct {
                fn f(_: void, a: Hash, b: Hash) bool {
                    return std.mem.order(u8, &a, &b) == .lt;
                }
            }.f);
            for (sk) |x| try slots.append(ar, .{ .key = x, .value = 1 + rnd.int(u64) });
        }
        try changes.append(ar, .{ .key = k.*, .account = .{ .nonce = i, .balance = rnd.int(u128) }, .slots = slots.items });
    }
    var tmp_a = testing.tmpDir(.{});
    defer tmp_a.cleanup();
    var tmp_b = testing.tmpDir(.{});
    defer tmp_b.cleanup();
    var pa: [256]u8 = undefined;
    var pb: [256]u8 = undefined;
    const opts: statedb.Options = .{ .record_min = 16, .threads = 1 };
    // Reference: one apply on an empty store.
    var ref = try Db.open(gpa, tmpPath(&pa, &tmp_a), opts);
    defer ref.close();
    const want = try ref.apply(changes.items);
    try ref.commit();
    // Snapshot path: ranges in 5 chunks, in shuffled order, storage wrong-rooted first.
    var db = try Db.open(gpa, tmpPath(&pb, &tmp_b), opts);
    defer db.close();
    var w: Writer = .{ .db = &db };
    const bounds = [_]usize{ 0, 400, 1100, 1900, 2500, n };
    for ([_]usize{ 3, 0, 4, 1, 2 }) |ci| {
        const lo_i = bounds[ci];
        const hi_i = bounds[ci + 1];
        var lo: Hash = if (ci == 0) @splat(0) else keys[lo_i];
        const hi: Hash = if (ci == 4) @splat(0xff) else keys[hi_i - 1];
        // Stale entries in the range first (must be replaced / removed): one on a real key,
        // one on a key that is not in the state.
        var ghost = keys[lo_i];
        ghost[31] +%= 1;
        try w.putAccounts(lo, hi, &.{ keys[lo_i], ghost }, &.{ .{ .nonce = 99 }, .{ .nonce = 98 } });
        const accs = try ar.alloc(statedb.Account, hi_i - lo_i);
        for (accs, changes.items[lo_i..hi_i]) |*a, c| {
            a.* = c.account.?;
            if (c.slots.len > 0) a.storage_root = @splat(0x11); // wrong: fixed by buildRecords
        }
        try w.putAccounts(lo, hi, keys[lo_i..hi_i], accs);
        lo = lo;
    }
    for (changes.items) |c| if (c.slots.len > 0) {
        const sl = try ar.alloc(Slot, c.slots.len);
        for (sl, c.slots) |*x, y| x.* = .{ .key = y.key, .value = y.value };
        // Two halves; the second written twice (a re-download).
        const mid = sl.len / 2;
        try w.putStorage(c.key, @splat(0), if (mid > 0) sl[mid - 1].key else @splat(0), sl[0..mid]);
        const lo2: Hash = if (mid > 0) sl[mid].key else @splat(0);
        const ghost: Hash = @splat(0xff); // a slot that is not in the state (a stale download): must go
        try w.putStorage(c.key, lo2, @splat(0xff), &.{.{ .key = ghost, .value = 5 }});
        try w.putStorage(c.key, lo2, @splat(0xff), sl[mid..]);
        try w.putStorage(c.key, lo2, @splat(0xff), sl[mid..]);
    };
    try w.commit();
    var st: BuildStats = .{};
    const got = try buildRecords(&db, gpa, &st);
    try testing.expectEqual(want, got);
    try db.commitWrites();
    try testing.expectEqual(@as(u64, n), st.accounts);
    try testing.expect(st.fixed_storage_roots > 400);
    try testing.expectEqual(want, try db.referenceRoot(gpa));
    try testing.expectEqual(try ref.checkRecords(gpa), try db.checkRecords(gpa));
    // Every table byte-equal to the applied store.
    inline for (.{ "acct", "stor", "atrie", "strie" }) |name| {
        const t1 = try ref.tx();
        const t2 = try db.tx();
        const c1 = try t1.cursor(@field(ref, name));
        defer c1.close();
        const c2 = try t2.cursor(@field(db, name));
        defer c2.close();
        var a = try c1.get(.first, null, null);
        var b = try c2.get(.first, null, null);
        var cnt: usize = 0;
        while (a != null or b != null) {
            try testing.expect(a != null and b != null);
            try testing.expectEqualSlices(u8, a.?.key, b.?.key);
            try testing.expectEqualSlices(u8, a.?.val, b.?.val);
            a = try c1.get(.next, null, null);
            b = try c2.get(.next, null, null);
            cnt += 1;
        }
        try testing.expect(cnt > 0);
    }
    // Local slot references agree with the built trie: the root slot is the state root.
    const r0 = (try db.snapSlotRef(gpa, null, "")).?;
    try testing.expectEqual(want, if (r0.ref.is_hash) r0.ref.buf else trie.keccak(r0.ref.buf[0..r0.ref.len]));
    try testing.expectEqual(@as(u64, n), r0.count);
    // A later block applies on top as usual.
    const upd = [_]statedb.AccountChange{.{ .key = keys[5], .account = .{ .nonce = 1234 } }};
    const r1 = try ref.apply(&upd);
    const r2 = try db.apply(&upd);
    try testing.expectEqual(r1, r2);
}
