//! Merkle range proofs (snap/1 AccountRange / StorageRanges), go-ethereum
//! `trie.VerifyRangeProof` semantics, for tries with 32-byte (hashed) keys.
//!
//! Claim to check: `keys`/`values` are *exactly* the leaves of the trie with
//! root `root` whose keys lie in [first, last], where `last` = the last key
//! (or `first` when the range is empty); the proof holds the nodes on the paths
//! to `first` and `last` (existence or non-existence paths). Returns whether
//! the trie holds more leaves to the right of `last` ("more").
//!
//! Method (equivalent to geth's proofToPath + unsetInternal + rebuild, but
//! without a mutable partial trie): walk the proof from the root along `first`
//! and collect every subtree that lies entirely to the left of it — the left
//! siblings in each branch on the path, plus the path's own end node if it is
//! a leaf / extension that sorts before `first` — and the same to the right of
//! `last`. Those subtrees are known by reference only (opaque items of
//! `db/builder.zig`, always at a branch slot, or exact leaves when the walk
//! ends at a leaf). Rebuild the trie from: left subtrees + the given leaves +
//! right subtrees, and compare its root with `root`. With a collision-resistant
//! hash, equal roots mean the rebuilt node tree *is* the trie, so no leaf in
//! [first, last] can be missing, added or altered. "More" = some right subtree
//! exists (geth `hasRightElement`).
//!
//! Special cases (geth): no proof at all → the leaves must be the whole trie
//! (more = false); an empty range with a proof → the trie must hold nothing at
//! or after `first` (`error.MoreEntries` otherwise, also when `first` itself
//! exists). Rejected always: keys not strictly increasing, an empty value (a
//! deletion), keys before `first`, malformed or missing proof nodes. Unused
//! extra proof nodes are allowed (geth `TestBloatedProof`).
//!
//! `prove` builds a proof (the hashed nodes on a key's path) from a full node
//! map — used by tests and by the in-process snap test server.

const std = @import("std");
const Allocator = std.mem.Allocator;
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const mpt = @import("../mpt.zig");
const bld = @import("../db/builder.zig");
const keccak = @import("../keccak.zig").hash;

pub const Hash = [32]u8;
const NodeRef = trie.NodeRef;

pub const Error = Allocator.Error || error{
    BadRange, // keys not increasing, an empty value, keys before `first`, len mismatch
    BadProof, // malformed / missing proof nodes, inconsistent structure
    RootMismatch, // rebuilt root differs: the range is not the trie's slice
    MoreEntries, // empty range, but the trie has entries at or after `first`
};

pub const Result = struct { more: bool };

/// Proof nodes by hash.
pub const ProofSet = std.HashMapUnmanaged(Hash, []const u8, mpt.NodeMapContext, std.hash_map.default_max_load_percentage);

pub fn proofSet(ar: Allocator, nodes: []const []const u8) Allocator.Error!ProofSet {
    var m: ProofSet = .empty;
    try m.ensureTotalCapacity(ar, @intCast(nodes.len));
    for (nodes) |n| m.putAssumeCapacity(keccak(n), n);
    return m;
}

const Side = enum { left, right };

const Child = union(enum) {
    none,
    hash: Hash,
    embedded: []const u8, // raw RLP of a node shorter than 32 bytes
};

const Node = union(enum) {
    branch: [16]Child,
    ext: struct { path: []const u8, child: Child },
    leaf: struct { path: []const u8, value: []const u8 },
};

fn childOf(item: rlp.Item) Error!Child {
    if (item.kind == .list) {
        if (item.raw.len >= 32) return error.BadProof;
        return .{ .embedded = item.raw };
    }
    const b = item.payload;
    if (b.len == 0) return .none;
    if (b.len != 32) return error.BadProof;
    return .{ .hash = b[0..32].* };
}

fn refOf(c: Child) NodeRef {
    return switch (c) {
        .hash => |h| .{ .len = 32, .is_hash = true, .buf = h },
        .embedded => |raw| NodeRef.of(raw),
        .none => unreachable,
    };
}

/// Decode a trie node; `path_buf` receives the nibbles of a short node.
fn decodeNode(raw: []const u8, path_buf: *[64]u8) Error!Node {
    const top = rlp.decode(raw) catch return error.BadProof;
    var it = top.list() catch return error.BadProof;
    const n = it.count() catch return error.BadProof;
    if (n == 17) {
        var b: [16]Child = undefined;
        for (&b) |*c| c.* = try childOf((it.next() catch return error.BadProof).?);
        const v = (it.next() catch return error.BadProof).?;
        // Fixed-length keys: branches never carry a value.
        if (v.kind != .bytes or v.payload.len != 0) return error.BadProof;
        return .{ .branch = b };
    }
    if (n != 2) return error.BadProof;
    const k = (it.next() catch return error.BadProof).?;
    const second = (it.next() catch return error.BadProof).?;
    if (k.kind != .bytes or k.payload.len == 0) return error.BadProof;
    const hp = k.payload;
    const flag = hp[0] >> 4;
    if (flag > 3) return error.BadProof;
    if (flag & 1 == 0 and hp[0] & 0x0f != 0) return error.BadProof;
    var len: usize = 0;
    if (flag & 1 == 1) {
        path_buf[0] = hp[0] & 0x0f;
        len = 1;
    }
    for (hp[1..]) |x| {
        if (len + 2 > 64) return error.BadProof;
        path_buf[len] = x >> 4;
        path_buf[len + 1] = x & 0x0f;
        len += 2;
    }
    if (flag >= 2) {
        if (second.kind != .bytes or second.payload.len == 0) return error.BadProof;
        return .{ .leaf = .{ .path = path_buf[0..len], .value = second.payload } };
    }
    if (len == 0) return error.BadProof;
    const c = try childOf(second);
    if (c == .none) return error.BadProof;
    return .{ .ext = .{ .path = path_buf[0..len], .child = c } };
}

fn resolve(proof: *const ProofSet, c: Child) Error![]const u8 {
    return switch (c) {
        .hash => |h| proof.get(h) orelse error.BadProof,
        .embedded => |raw| raw,
        .none => unreachable,
    };
}

/// Collect the subtrees strictly left (or right) of `key` along its proof path.
fn walk(ar: Allocator, proof: *const ProofSet, root: Hash, key: *const [64]u8, side: Side, out: *std.ArrayList(bld.Item)) Error!void {
    var raw: []const u8 = proof.get(root) orelse return error.BadProof;
    var d: usize = 0;
    var pbuf: [64]u8 = undefined;
    while (true) {
        const node = try decodeNode(raw, &pbuf);
        switch (node) {
            .branch => |b| {
                if (d >= 64) return error.BadProof;
                const n = key[d];
                for (b, 0..) |c, i| {
                    if (c == .none or i == n) continue;
                    if ((side == .left and i < n) or (side == .right and i > n)) {
                        const p = try ar.alloc(u8, d + 1);
                        @memcpy(p[0..d], key[0..d]);
                        p[d] = @intCast(i);
                        try out.append(ar, .{ .path = p, .ref = refOf(c), .count = 1 });
                    }
                }
                if (b[n] == .none) return;
                raw = try resolve(proof, b[n]);
                d += 1;
            },
            .ext => |e| {
                if (d + e.path.len >= 64) return error.BadProof; // leaves a nibble for its branch
                const seg = key[d..][0..e.path.len];
                const ord = std.mem.order(u8, e.path, seg);
                if (ord == .eq) {
                    raw = try resolve(proof, e.child);
                    d += e.path.len;
                    continue;
                }
                if ((side == .left and ord == .lt) or (side == .right and ord == .gt)) {
                    const p = try ar.alloc(u8, d + e.path.len);
                    @memcpy(p[0..d], key[0..d]);
                    @memcpy(p[d..], e.path);
                    try out.append(ar, .{ .path = p, .ref = refOf(e.child), .count = 1 });
                }
                return;
            },
            .leaf => |l| {
                if (d + l.path.len != 64) return error.BadProof;
                const ord = std.mem.order(u8, l.path, key[d..]);
                if ((side == .left and ord == .lt) or (side == .right and ord == .gt)) {
                    const p = try ar.alloc(u8, 64);
                    @memcpy(p[0..d], key[0..d]);
                    @memcpy(p[d..], l.path);
                    try out.append(ar, .{ .path = p, .value = try ar.dupe(u8, l.value) });
                }
                return;
            },
        }
    }
}

fn itemLess(_: void, a: bld.Item, b: bld.Item) bool {
    return std.mem.order(u8, a.path, b.path) == .lt;
}

/// Verify a range (see the file header). `proof` = the response's proof nodes
/// (empty = no proof). `ar` is scratch (an arena is best).
pub fn verify(ar: Allocator, root: Hash, first: Hash, keys: []const Hash, values: []const []const u8, proof: []const []const u8) Error!Result {
    if (keys.len != values.len) return error.BadRange;
    for (values) |v| if (v.len == 0) return error.BadRange;
    if (keys.len > 1) for (keys[0 .. keys.len - 1], keys[1..]) |a, b| {
        if (std.mem.order(u8, &a, &b) != .lt) return error.BadRange;
    };

    if (std.mem.eql(u8, &root, &trie.empty_root)) {
        if (keys.len > 0) return error.RootMismatch;
        return .{ .more = false };
    }
    var items: std.ArrayList(bld.Item) = .empty;
    const leaf_paths = try ar.alloc([64]u8, keys.len);
    if (proof.len == 0) {
        // No edge proof: the leaves are the whole trie.
        for (keys, values, leaf_paths) |*k, v, *p| {
            p.* = bld.nibbles(k);
            try items.append(ar, .{ .path = p, .value = v });
        }
        if (!std.mem.eql(u8, &try rebuild(ar, items.items), &root)) return error.RootMismatch;
        return .{ .more = false };
    }
    if (keys.len > 0 and std.mem.order(u8, &keys[0], &first) == .lt) return error.BadRange;

    var set = try proofSet(ar, proof);
    _ = &set;
    const fpath = bld.nibbles(&first);
    const lpath = if (keys.len > 0) bld.nibbles(&keys[keys.len - 1]) else fpath;
    var left: std.ArrayList(bld.Item) = .empty;
    var right: std.ArrayList(bld.Item) = .empty;
    try walk(ar, &set, root, &fpath, .left, &left);
    try walk(ar, &set, root, &lpath, .right, &right);
    if (keys.len == 0 and right.items.len > 0) return error.MoreEntries;

    std.mem.sort(bld.Item, left.items, {}, itemLess);
    std.mem.sort(bld.Item, right.items, {}, itemLess);
    try items.appendSlice(ar, left.items);
    for (keys, values, leaf_paths) |*k, v, *p| {
        p.* = bld.nibbles(k);
        try items.append(ar, .{ .path = p, .value = v });
    }
    try items.appendSlice(ar, right.items);
    if (!std.mem.eql(u8, &try rebuild(ar, items.items), &root)) {
        return if (keys.len == 0) error.MoreEntries else error.RootMismatch;
    }
    return .{ .more = right.items.len > 0 };
}

/// Root of sorted items; rejects duplicates / prefix relations (never panics).
fn rebuild(ar: Allocator, items: []const bld.Item) Error!Hash {
    if (items.len > 1) for (items[0 .. items.len - 1], items[1..]) |a, b| {
        if (std.mem.order(u8, a.path, b.path) != .lt) return error.BadProof;
        if (std.mem.startsWith(u8, b.path, a.path)) return error.BadProof;
    };
    var b = bld.Builder.init(ar);
    defer b.deinit();
    return b.root(items) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
    };
}

/// The hashed nodes on the path to `key` (an existence or non-existence
/// proof), appended to `out` (slices into `nodes`).
pub fn prove(ar: Allocator, nodes: *const mpt.NodeMap, root: Hash, key: *const Hash, out: *std.ArrayList([]const u8)) !void {
    if (std.mem.eql(u8, &root, &trie.empty_root)) return;
    const path = bld.nibbles(key);
    var raw: []const u8 = nodes.get(root) orelse return error.MissingTrieNode;
    try out.append(ar, raw);
    var d: usize = 0;
    var pbuf: [64]u8 = undefined;
    while (true) {
        const next: Child = switch (try decodeNode(raw, &pbuf)) {
            .branch => |b| blk: {
                const c = b[path[d]];
                d += 1;
                break :blk c;
            },
            .ext => |e| blk: {
                if (!std.mem.eql(u8, e.path, path[d..][0..e.path.len])) return;
                d += e.path.len;
                break :blk e.child;
            },
            .leaf => return,
        };
        switch (next) {
            .none => return,
            .embedded => |r| raw = r,
            .hash => |h| {
                raw = nodes.get(h) orelse return error.MissingTrieNode;
                try out.append(ar, raw);
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: go-ethereum trie/proof_test.go cases (ported onto random tries built
// with zest's own `mpt.Trie`), plus a differential check and mutations.

const testing = std.testing;

const TestTrie = struct {
    ar: Allocator,
    keys: []Hash,
    values: [][]const u8,
    nodes: mpt.NodeMap,
    root: Hash,

    /// `n` random leaves (sorted); values 1..`max_val` bytes (small values → embedded nodes).
    fn random(ar: Allocator, rnd: std.Random, n: usize, max_val: usize) !TestTrie {
        const keys = try ar.alloc(Hash, n);
        for (keys) |*k| rnd.bytes(k);
        std.mem.sort(Hash, keys, {}, hashLess);
        // Dedup (probability ~0, but keep the invariant).
        var m: usize = 0;
        for (keys) |k| {
            if (m > 0 and std.mem.eql(u8, &keys[m - 1], &k)) continue;
            keys[m] = k;
            m += 1;
        }
        return fromKeys(ar, rnd, keys[0..m], max_val);
    }

    fn fromKeys(ar: Allocator, rnd: std.Random, keys: []Hash, max_val: usize) !TestTrie {
        const values = try ar.alloc([]const u8, keys.len);
        var t = mpt.Trie.init(testing.allocator);
        defer t.deinit();
        for (keys, values) |*k, *v| {
            const len = 1 + rnd.uintLessThan(usize, max_val);
            const b = try ar.alloc(u8, len);
            rnd.bytes(b);
            if (b[0] == 0) b[0] = 1;
            v.* = b;
            try t.put(k, b);
        }
        var nodes: mpt.NodeMap = .empty;
        try t.exportNodes(&nodes, ar);
        return .{ .ar = ar, .keys = keys, .values = values, .nodes = nodes, .root = try t.rootHash() };
    }

    /// Proof for edges `first` and `last` (deduplicated like geth's memorydb).
    fn proofFor(self: *const TestTrie, first: Hash, last: ?Hash) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        try prove(self.ar, &self.nodes, self.root, &first, &out);
        if (last) |l| try prove(self.ar, &self.nodes, self.root, &l, &out);
        var seen: std.AutoHashMapUnmanaged(Hash, void) = .empty;
        var uniq: std.ArrayList([]const u8) = .empty;
        for (out.items) |n| {
            const g = try seen.getOrPut(self.ar, keccak(n));
            if (!g.found_existing) try uniq.append(self.ar, n);
        }
        return uniq.items;
    }

    fn check(self: *const TestTrie, first: Hash, start: usize, end: usize, with_proof: bool) Error!Result {
        const proof: []const []const u8 = if (with_proof) self.proofFor(first, if (end > start) self.keys[end - 1] else null) catch return error.BadProof else &.{};
        return verify(self.ar, self.root, first, self.keys[start..end], self.values[start..end], proof);
    }
};

fn hashLess(_: void, a: Hash, b: Hash) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

fn decrease(k: Hash) ?Hash {
    var x = k;
    var i: usize = 32;
    while (i > 0) {
        i -= 1;
        if (x[i] > 0) {
            x[i] -= 1;
            return x;
        }
        x[i] = 0xff;
    }
    return null;
}

fn increase(k: Hash) ?Hash {
    var x = k;
    var i: usize = 32;
    while (i > 0) {
        i -= 1;
        if (x[i] < 0xff) {
            x[i] += 1;
            return x;
        }
        x[i] = 0;
    }
    return null;
}

const zero: Hash = @splat(0);
const ones: Hash = @splat(0xff);

test "rangeproof: geth TestRangeProof / NonExistentProof / OneElement / AllElements / SingleSide" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(1);
    const rnd = prng.random();
    const tt = try TestTrie.random(ar, rnd, 4096, 40);
    const n = tt.keys.len;

    // TestRangeProof: random [start, end) with existent edge proofs.
    for (0..500) |_| {
        const start = rnd.uintLessThan(usize, n);
        const end = start + 1 + rnd.uintLessThan(usize, n - start);
        const r = try tt.check(tt.keys[start], start, end, true);
        try testing.expectEqual(end < n, r.more);
    }
    // TestRangeProofWithNonExistentProof: left edge just below keys[start].
    for (0..500) |_| {
        const start = rnd.uintLessThan(usize, n);
        const end = start + 1 + rnd.uintLessThan(usize, n - start);
        const first = decrease(tt.keys[start]).?;
        if (start > 0 and std.mem.eql(u8, &first, &tt.keys[start - 1])) continue;
        const r = try tt.check(first, start, end, true);
        try testing.expectEqual(end < n, r.more);
    }
    // TestRangeProofWithInvalidNonExistentProof: an edge that excludes a key that is in range.
    for (0..200) |_| {
        const start = 1 + rnd.uintLessThan(usize, n - 1);
        const end = start + 1 + rnd.uintLessThan(usize, n - start);
        // first below keys[start - 1], but keys[start - 1] omitted.
        const first = decrease(tt.keys[start - 1]).?;
        try testing.expectError(error.RootMismatch, tt.check(first, start, end, true));
    }
    // TestOneElementRangeProof: exact, non-existent left edge, first = 0x00…, the last element.
    for ([_]usize{ 0, 1, n / 2, n - 1 }) |i| {
        try testing.expectEqual(i < n - 1, (try tt.check(tt.keys[i], i, i + 1, true)).more);
        try testing.expectEqual(i < n - 1, (try tt.check(decrease(tt.keys[i]).?, i, i + 1, true)).more);
    }
    try testing.expect((try tt.check(zero, 0, 1, true)).more);
    // One-element trie, edges 0x00… and the key, and the key exactly.
    {
        var keys = [_]Hash{ones};
        keys[0][0] = 0x12;
        const one = try TestTrie.fromKeys(ar, rnd, &keys, 40);
        try testing.expect(!(try one.check(zero, 0, 1, true)).more);
        try testing.expect(!(try one.check(keys[0], 0, 1, true)).more);
        try testing.expect(!(try one.check(zero, 0, 1, false)).more);
        try testing.expectError(error.MoreEntries, one.check(zero, 0, 0, true));
        try testing.expect(!(try one.check(increase(keys[0]).?, 1, 1, true)).more);
    }
    // TestAllElementsProof: no proof, existent edges, 0x00…/last edges.
    try testing.expect(!(try tt.check(zero, 0, n, false)).more);
    try testing.expect(!(try tt.check(tt.keys[0], 0, n, true)).more);
    try testing.expect(!(try tt.check(zero, 0, n, true)).more);
    // TestSingleSideRangeProof: first = 0x00…, every prefix of the leaves.
    for ([_]usize{ 1, 2, 7, 100, 1000, n - 1 }) |end| {
        try testing.expectEqual(end < n, (try tt.check(zero, 0, end, true)).more);
    }
    // TestEmptyRangeProof: nothing at or after `first` — right of the last key: fine; inside: MoreEntries.
    try testing.expect(!(try tt.check(increase(tt.keys[n - 1]).?, n, n, true)).more);
    try testing.expectError(error.MoreEntries, tt.check(increase(tt.keys[n / 2]).?, n, n, true));
    try testing.expectError(error.MoreEntries, tt.check(tt.keys[n / 2], n, n, true));
    // TestBloatedProof: extra nodes are fine.
    {
        var bloated: std.ArrayList([]const u8) = .empty;
        var it = tt.nodes.valueIterator();
        while (it.next()) |v| try bloated.append(ar, v.*);
        const r = try verify(ar, tt.root, tt.keys[10], tt.keys[10..20], tt.values[10..20], bloated.items);
        try testing.expect(r.more);
    }
    // TestHasRightElement: `more` iff the range stops before the end (also with a left edge below).
    try testing.expect(!(try tt.check(tt.keys[n - 10], n - 10, n, true)).more);
    try testing.expect((try tt.check(tt.keys[n - 10], n - 10, n - 1, true)).more);
}

test "rangeproof: geth TestBadRangeProof / TestGappedRangeProof / TestSameSideProofs / TestEmptyValueRangeProof" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(2);
    const rnd = prng.random();
    const tt = try TestTrie.random(ar, rnd, 2048, 40);
    const n = tt.keys.len;

    var rejected: usize = 0;
    for (0..400) |round| {
        const start = rnd.uintLessThan(usize, n - 4);
        const end = start + 3 + rnd.uintLessThan(usize, @min(200, n - start - 3));
        const first = tt.keys[start];
        const proof = try tt.proofFor(first, tt.keys[end - 1]);
        const keys = try ar.dupe(Hash, tt.keys[start..end]);
        const values = try ar.dupe([]const u8, tt.values[start..end]);
        var k2: []const Hash = keys;
        var v2: []const []const u8 = values;
        const idx = rnd.uintLessThan(usize, keys.len);
        switch (round % 6) {
            0 => { // modified key (stays increasing: bump the last byte of a middle key)
                const j = 1 + rnd.uintLessThan(usize, keys.len - 2);
                keys[j] = increase(keys[j]).?;
                if (std.mem.eql(u8, &keys[j], &keys[j + 1])) continue;
            },
            1 => { // modified value
                const b = try ar.dupe(u8, values[idx]);
                b[0] ^= 1;
                if (b[0] == 0) b[0] = 2;
                values[idx] = b;
            },
            2 => { // added a key
                const extra = increase(keys[idx]).?;
                if (idx + 1 < keys.len and std.mem.eql(u8, &extra, &keys[idx + 1])) continue;
                var kk: std.ArrayList(Hash) = .empty;
                var vv: std.ArrayList([]const u8) = .empty;
                try kk.appendSlice(ar, keys[0 .. idx + 1]);
                try vv.appendSlice(ar, values[0 .. idx + 1]);
                try kk.append(ar, extra);
                try vv.append(ar, "x");
                try kk.appendSlice(ar, keys[idx + 1 ..]);
                try vv.appendSlice(ar, values[idx + 1 ..]);
                k2 = kk.items;
                v2 = vv.items;
            },
            3 => { // removed a middle key (TestGappedRangeProof)
                const j = 1 + rnd.uintLessThan(usize, keys.len - 2);
                var kk: std.ArrayList(Hash) = .empty;
                var vv: std.ArrayList([]const u8) = .empty;
                try kk.appendSlice(ar, keys[0..j]);
                try kk.appendSlice(ar, keys[j + 1 ..]);
                try vv.appendSlice(ar, values[0..j]);
                try vv.appendSlice(ar, values[j + 1 ..]);
                k2 = kk.items;
                v2 = vv.items;
            },
            4 => { // swapped values
                const j = (idx + 1) % keys.len;
                std.mem.swap([]const u8, &values[idx], &values[j]);
                if (std.mem.eql(u8, values[idx], values[j])) continue;
            },
            5 => values[idx] = "", // deletion (TestEmptyValueRangeProof)
            else => unreachable,
        }
        if (verify(ar, tt.root, first, k2, v2, proof)) |_| {
            std.debug.print("bad range accepted: round {d}\n", .{round});
            return error.TestUnexpectedResult;
        } else |_| rejected += 1;
    }
    try testing.expect(rejected > 300);

    // Not increasing / duplicate keys.
    {
        const keys = [_]Hash{ tt.keys[5], tt.keys[4] };
        const values = [_][]const u8{ tt.values[5], tt.values[4] };
        try testing.expectError(error.BadRange, verify(ar, tt.root, tt.keys[4], &keys, &values, try tt.proofFor(tt.keys[4], tt.keys[5])));
        const dup = [_]Hash{ tt.keys[4], tt.keys[4] };
        try testing.expectError(error.BadRange, verify(ar, tt.root, tt.keys[4], &dup, &values, try tt.proofFor(tt.keys[4], tt.keys[5])));
    }
    // A key before `first`.
    try testing.expectError(error.BadRange, tt.check(tt.keys[6], 5, 9, true));
    // TestSameSideProofs: both edge proofs left of the range / right of it.
    {
        const proof = try tt.proofFor(tt.keys[100], tt.keys[101]);
        try testing.expectError(error.BadProof, verify(ar, tt.root, tt.keys[200], tt.keys[200..300], tt.values[200..300], proof));
        const proof2 = try tt.proofFor(tt.keys[400], tt.keys[401]);
        try testing.expectError(error.BadProof, verify(ar, tt.root, tt.keys[200], tt.keys[200..300], tt.values[200..300], proof2));
    }
    // TestAllElementsEmptyValueRangeProof / whole range without a proof but one leaf missing.
    try testing.expectError(error.RootMismatch, tt.check(zero, 1, n, false));
    try testing.expectError(error.RootMismatch, tt.check(zero, 0, n - 1, false));
    // Missing proof nodes: drop each node of a proof in turn.
    {
        const proof = try tt.proofFor(tt.keys[300], tt.keys[340]);
        for (0..proof.len) |drop| {
            var p: std.ArrayList([]const u8) = .empty;
            for (proof, 0..) |x, i| if (i != drop) try p.append(ar, x);
            try testing.expect(std.meta.isError(verify(ar, tt.root, tt.keys[300], tt.keys[300..341], tt.values[300..341], p.items)));
        }
    }
    // Forged edge proof: a flipped byte in any proof node.
    {
        const proof = try tt.proofFor(tt.keys[300], tt.keys[340]);
        for (0..proof.len) |which| {
            for (0..8) |_| {
                var p = try ar.dupe([]const u8, proof);
                const b = try ar.dupe(u8, proof[which]);
                b[rnd.uintLessThan(usize, b.len)] ^= @as(u8, 1) << rnd.int(u3);
                p[which] = b;
                try testing.expect(std.meta.isError(verify(ar, tt.root, tt.keys[300], tt.keys[300..341], tt.values[300..341], p)));
            }
        }
    }
}

test "rangeproof: differential against full tries (sizes, embedded nodes, random ranges + mutations)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(3);
    const rnd = prng.random();
    var accepted: usize = 0;
    var mutants: usize = 0;
    for ([_]usize{ 1, 2, 3, 5, 17, 64, 300, 1500 }) |size| {
        for ([_]usize{ 2, 40, 120 }) |max_val| {
            const tt = try TestTrie.random(ar, rnd, size, max_val);
            const n = tt.keys.len;
            for (0..60) |_| {
                // Random first (often between keys), random count from there.
                var first: Hash = undefined;
                rnd.bytes(&first);
                if (rnd.boolean()) first = tt.keys[rnd.uintLessThan(usize, n)];
                var start: usize = 0;
                while (start < n and std.mem.order(u8, &tt.keys[start], &first) == .lt) start += 1;
                const end = start + rnd.uintLessThan(usize, n - start + 1);
                if (start == end and end < n) {
                    try testing.expectError(error.MoreEntries, tt.check(first, start, end, true));
                    continue;
                }
                const r = try tt.check(first, start, end, true);
                try testing.expectEqual(end < n, r.more);
                accepted += 1;
                // Mutation: drop one leaf of the range (any position) → rejected.
                if (end - start >= 2) {
                    const j = start + rnd.uintLessThan(usize, end - start);
                    var kk: std.ArrayList(Hash) = .empty;
                    var vv: std.ArrayList([]const u8) = .empty;
                    for (start..end) |i| if (i != j) {
                        try kk.append(ar, tt.keys[i]);
                        try vv.append(ar, tt.values[i]);
                    };
                    const proof = try tt.proofFor(first, tt.keys[end - 1]);
                    const res = verify(ar, tt.root, first, kk.items, vv.items, proof);
                    // Dropping the last leaf with the original right proof can still verify (it is then
                    // a shorter, honest range with `more` = true) only if the proof for the new last key
                    // is contained — geth accepts that too; any other drop must fail.
                    if (j != end - 1) {
                        try testing.expect(std.meta.isError(res));
                    } else if (res) |rr| try testing.expect(rr.more) else |_| {}
                    mutants += 1;
                }
            }
        }
    }
    try testing.expect(accepted > 500);
    try testing.expect(mutants > 300);
}
