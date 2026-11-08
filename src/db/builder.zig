//! Trie builder over a sorted stream of leaves and *opaque subtrees*.
//!
//! An opaque item stands for an unchanged subtree whose top node is a
//! branch at exactly `path`; only its reference (hash) and leaf count are
//! known. Because the item is a branch at a fixed position, the builder can
//! hang it under any extension or branch the surrounding (changed) keys
//! produce, so structural changes around unchanged subtrees are handled.
//!
//! Every branch node the builder constructs (not the opaque ones) is
//! reported with its path, reference and leaf count, so the caller can
//! persist the ones worth caching.

const std = @import("std");
const Allocator = std.mem.Allocator;
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const keccak = @import("../keccak.zig");
pub const NodeRef = trie.NodeRef;
pub const Hash = [32]u8;

pub const Item = struct {
    /// Nibble path (64 nibbles for a leaf; shorter for an opaque subtree).
    path: []const u8,
    /// Leaf: RLP value. Ignored for opaque items.
    value: []const u8 = &.{},
    /// Opaque subtree reference; null for a leaf.
    ref: ?NodeRef = null,
    count: u64 = 1,
};

/// A child subtree of a built branch: its leaf count and, unless it is a
/// single leaf, the extension nibbles from the child slot to the subtree's
/// top branch and that branch's reference.
pub const ChildInfo = struct {
    count: u64 = 0,
    ext: []const u8 = &.{},
    branch_ref: NodeRef = undefined,
};

pub const Built = struct {
    path: []const u8, // borrowed from an item's path
    ref: NodeRef,
    count: u64,
    children: [16]ChildInfo,
};

const Top = struct { path: []const u8, ref: NodeRef };

pub const Result = struct {
    ref: NodeRef, // of the node in the parent's slot
    count: u64,
    top: ?Top, // first branch at or below the slot (null for a single leaf)
};

pub const Builder = struct {
    gpa: Allocator,
    scratch: std.ArrayList(std.ArrayList(u8)) = .empty,
    /// Branches built during the last `root` call (those with at least
    /// `min_built` leaves).
    built: std.ArrayList(Built) = .empty,
    min_built: u64 = 0,
    /// Per recursion level: the encodings of a branch's single-leaf children, hashed
    /// together (`keccak.keccakMany`, 4-way SIMD) before the branch is encoded.
    leaf_bufs: std.ArrayList([16]std.ArrayList(u8)) = .empty,

    pub fn init(gpa: Allocator) Builder {
        return .{ .gpa = gpa };
    }

    pub fn deinit(b: *Builder) void {
        for (b.scratch.items) |*s| s.deinit(b.gpa);
        b.scratch.deinit(b.gpa);
        for (b.leaf_bufs.items) |*l| for (l) |*s| s.deinit(b.gpa);
        b.leaf_bufs.deinit(b.gpa);
        b.built.deinit(b.gpa);
    }

    fn buf(b: *Builder, level: usize) !*std.ArrayList(u8) {
        while (b.scratch.items.len <= level) try b.scratch.append(b.gpa, .empty);
        const s = &b.scratch.items[level];
        s.clearRetainingCapacity();
        return s;
    }

    /// Root hash of the trie formed by `items` (sorted by path, no item's
    /// path a prefix of another's). Fills `built`.
    pub fn root(b: *Builder, items: []const Item) !Hash {
        b.built.clearRetainingCapacity();
        if (items.len == 0) return trie.empty_root;
        const r = try b.node(items, 0, 0);
        if (r.ref.is_hash) return r.ref.buf;
        return trie.keccak(r.ref.buf[0..r.ref.len]);
    }

    /// Reference of the node at depth `depth` covering `items` (all share
    /// the first `depth` nibbles). Exposed for consistency checks.
    pub fn node(b: *Builder, items: []const Item, depth: usize, level: usize) !Result {
        const gpa = b.gpa;
        std.debug.assert(items.len > 0);
        if (items.len == 1) {
            const it = items[0];
            if (it.ref) |r| {
                const top: Top = .{ .path = it.path, .ref = r };
                if (it.path.len == depth) return .{ .ref = r, .count = it.count, .top = top };
                const out = try b.buf(level);
                try encodeShort(out, gpa, it.path[depth..], false, .{ .ref = r });
                return .{ .ref = NodeRef.of(out.items), .count = it.count, .top = top };
            }
            const out = try b.buf(level);
            try encodeShort(out, gpa, it.path[depth..], true, .{ .bytes = it.value });
            return .{ .ref = NodeRef.of(out.items), .count = 1, .top = null };
        }

        const first = items[0].path[depth..];
        const last = items[items.len - 1].path[depth..];
        const lcp = std.mem.indexOfDiff(u8, first, last) orelse unreachable; // no prefix relations
        if (lcp > 0) {
            const child = try b.node(items, depth + lcp, level + 1);
            const out = try b.buf(level);
            try encodeShort(out, gpa, first[0..lcp], false, .{ .ref = child.ref });
            return .{ .ref = NodeRef.of(out.items), .count = child.count, .top = child.top };
        }

        var refs: [16]?NodeRef = @splat(null);
        var children: [16]ChildInfo = @splat(.{});
        var count: u64 = 0;
        // Single-leaf children are encoded into this level's `leaf_bufs` and hashed in one batch
        // below; the other children recurse (deeper levels, their own buffers).
        // (`leaf_bufs` may grow during the recursion: index it afresh each time; the byte
        // buffers themselves do not move.)
        while (b.leaf_bufs.items.len <= level) try b.leaf_bufs.append(gpa, @splat(.empty));
        var hin: [16][]const u8 = undefined;
        var hnib: [16]u8 = undefined;
        var nh: usize = 0;
        var i: usize = 0;
        while (i < items.len) {
            const nib = items[i].path[depth];
            var j = i + 1;
            while (j < items.len and items[j].path[depth] == nib) j += 1;
            if (j == i + 1 and items[i].ref == null) {
                count += 1;
                const out = &b.leaf_bufs.items[level][nib];
                out.clearRetainingCapacity();
                try encodeShort(out, gpa, items[i].path[depth + 1 ..], true, .{ .bytes = items[i].value });
                children[nib].count = 1;
                if (out.items.len < 32) {
                    refs[nib] = NodeRef.of(out.items);
                } else {
                    hin[nh] = out.items;
                    hnib[nh] = nib;
                    nh += 1;
                }
                i = j;
                continue;
            }
            const c = try b.node(items[i..j], depth + 1, level + 1);
            refs[nib] = c.ref;
            count += c.count;
            children[nib].count = c.count;
            if (c.top) |t| {
                children[nib].ext = t.path[depth + 1 ..];
                children[nib].branch_ref = t.ref;
            }
            i = j;
        }
        if (nh > 0) {
            var hout: [16]Hash = undefined;
            keccak.keccakMany(hin[0..nh], hout[0..nh]);
            for (hnib[0..nh], hout[0..nh]) |nib, h| refs[nib] = .{ .len = 32, .is_hash = true, .buf = h };
        }
        var payload: usize = 1; // empty value slot (fixed-length keys)
        for (refs) |r| payload += if (r) |x| x.encodedLen() else 1;
        const out = try b.buf(level);
        try rlp.appendListHeader(out, gpa, payload);
        for (refs) |r| {
            if (r) |x| try x.append(out, gpa) else try out.append(gpa, 0x80);
        }
        try out.append(gpa, 0x80);
        const ref = NodeRef.of(out.items);
        const path = items[0].path[0..depth];
        if (count >= b.min_built) try b.built.append(gpa, .{ .path = path, .ref = ref, .count = count, .children = children });
        return .{ .ref = ref, .count = count, .top = .{ .path = path, .ref = ref } };
    }
};

const ShortChild = union(enum) { bytes: []const u8, ref: NodeRef };

fn encodeShort(out: *std.ArrayList(u8), gpa: Allocator, path: []const u8, is_leaf: bool, child: ShortChild) !void {
    var hp: [33]u8 = undefined;
    const hp_len = trie.hexPrefix(&hp, path, is_leaf);
    const child_len = switch (child) {
        .bytes => |x| rlp.bytesLen(x),
        .ref => |r| r.encodedLen(),
    };
    try rlp.appendListHeader(out, gpa, rlp.bytesLen(hp[0..hp_len]) + child_len);
    try rlp.appendBytes(out, gpa, hp[0..hp_len]);
    switch (child) {
        .bytes => |x| try rlp.appendBytes(out, gpa, x),
        .ref => |r| try r.append(out, gpa),
    }
}

pub fn nibbles(key: *const Hash) [64]u8 {
    var out: [64]u8 = undefined;
    for (key, 0..) |c, i| {
        out[2 * i] = c >> 4;
        out[2 * i + 1] = c & 0x0f;
    }
    return out;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "builder: leaves only matches trie.root; opaque substitution is exact" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(3);
    const rnd = prng.random();
    var keys: [400]Hash = undefined;
    var vals: [400][4]u8 = undefined;
    for (&keys, &vals, 0..) |*k, *v, i| {
        rnd.bytes(k);
        if (i % 4 == 0) k[0] = 0x5a;
        rnd.bytes(v);
        v[0] |= 1;
    }
    std.sort.pdq(Hash, &keys, {}, struct {
        fn f(_: void, a: Hash, c: Hash) bool {
            return std.mem.order(u8, &a, &c) == .lt;
        }
    }.f);
    var entries: [400]trie.Entry = undefined;
    for (&entries, &keys, &vals) |*e, *k, *v| e.* = .{ .key = k, .value = v };
    const want = try trie.root(gpa, &entries);

    var paths: [400][64]u8 = undefined;
    var items: [400]Item = undefined;
    for (&items, &paths, &keys, &vals) |*it, *p, *k, *v| {
        p.* = nibbles(k);
        it.* = .{ .path = p, .value = v };
    }
    var b = Builder.init(gpa);
    defer b.deinit();
    try testing.expectEqual(want, try b.root(&items));

    // Replace every built branch with ≥ 8 leaves at depth 1 by an opaque item.
    const built = try gpa.dupe(Built, b.built.items);
    defer gpa.free(built);
    var subst: std.ArrayList(Item) = .empty;
    defer subst.deinit(gpa);
    var i: usize = 0;
    var replaced: usize = 0;
    while (i < items.len) {
        var hit: ?Built = null;
        for (built) |x| if (x.path.len == 1 and x.count >= 8 and std.mem.startsWith(u8, items[i].path, x.path)) {
            hit = x;
        };
        if (hit) |x| {
            try subst.append(gpa, .{ .path = x.path, .ref = x.ref, .count = x.count });
            i += @intCast(x.count);
            replaced += 1;
        } else {
            try subst.append(gpa, items[i]);
            i += 1;
        }
    }
    try testing.expect(replaced > 3);
    try testing.expectEqual(want, try b.root(subst.items));
}
