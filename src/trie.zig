//! Merkle Patricia Trie root computation (Yellow Paper appendix D).
//!
//! zest never stores trie nodes on disk: state lives in a flat key/value
//! store and the trie only exists transiently to compute commitments. This
//! file is the from-scratch reference builder: given a set of (key, value)
//! pairs it returns the root hash. It is used directly for transaction,
//! receipt and withdrawal roots (small tries rebuilt every block) and as the
//! correctness oracle for the incremental state-root engine.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Keccak256 = std.crypto.hash.sha3.Keccak256;
const rlp = @import("rlp.zig");

pub const Hash = [32]u8;

/// keccak256(rlp("")) — root of the empty trie.
pub const empty_root: Hash = hexHash("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

pub fn keccak(data: []const u8) Hash {
    var h: Hash = undefined;
    Keccak256.hash(data, &h, .{});
    return h;
}

fn hexHash(comptime s: []const u8) Hash {
    var h: Hash = undefined;
    _ = std.fmt.hexToBytes(&h, s) catch unreachable;
    return h;
}

pub const Entry = struct {
    key: []const u8,
    value: []const u8,

    fn lessThan(_: void, a: Entry, b: Entry) bool {
        return std.mem.order(u8, a.key, b.key) == .lt;
    }
};

/// Reference to a child node as it appears inside its parent: either the
/// node's raw RLP (when shorter than 32 bytes) or its keccak hash.
pub const NodeRef = struct {
    len: u8,
    is_hash: bool,
    buf: [32]u8,

    pub fn of(encoded: []const u8) NodeRef {
        var r: NodeRef = .{ .len = 0, .is_hash = false, .buf = undefined };
        if (encoded.len < 32) {
            r.len = @intCast(encoded.len);
            @memcpy(r.buf[0..encoded.len], encoded);
        } else {
            r.len = 32;
            r.is_hash = true;
            Keccak256.hash(encoded, &r.buf, .{});
        }
        return r;
    }

    pub fn encodedLen(self: NodeRef) usize {
        return if (self.is_hash) 33 else self.len;
    }

    pub fn append(self: NodeRef, out: *std.ArrayList(u8), gpa: Allocator) !void {
        if (self.is_hash) {
            try out.append(gpa, 0xa0);
            try out.appendSlice(gpa, &self.buf);
        } else {
            try out.appendSlice(gpa, self.buf[0..self.len]);
        }
    }
};

/// Keys as nibble paths. Nibbles of all keys live in one contiguous buffer.
const Leaf = struct {
    path: []const u8,
    value: []const u8,
};

pub const Builder = struct {
    gpa: Allocator,
    /// One scratch buffer per recursion depth; reused across siblings.
    scratch: std.ArrayList(std.ArrayList(u8)) = .empty,

    pub fn deinit(self: *Builder) void {
        for (self.scratch.items) |*s| s.deinit(self.gpa);
        self.scratch.deinit(self.gpa);
    }

    fn buf(self: *Builder, level: usize) !*std.ArrayList(u8) {
        while (self.scratch.items.len <= level) try self.scratch.append(self.gpa, .empty);
        const b = &self.scratch.items[level];
        b.clearRetainingCapacity();
        return b;
    }

    /// Encode the subtrie formed by `leaves` (sorted, unique, all sharing the
    /// first `depth` nibbles) into scratch level `level`; returns the encoding.
    fn node(self: *Builder, leaves: []const Leaf, depth: usize, level: usize) ![]const u8 {
        const gpa = self.gpa;
        std.debug.assert(leaves.len > 0);

        if (leaves.len == 1) {
            const l = leaves[0];
            const out = try self.buf(level);
            try encodeShort(out, gpa, l.path[depth..], true, .{ .bytes = l.value });
            return out.items;
        }

        // Sorted input ⇒ the common prefix of the whole range is lcp(first, last).
        const first = leaves[0].path[depth..];
        const last = leaves[leaves.len - 1].path[depth..];
        const lcp = std.mem.indexOfDiff(u8, first, last) orelse @min(first.len, last.len);

        if (lcp > 0) {
            const child = NodeRef.of(try self.node(leaves, depth + lcp, level + 1));
            const out = try self.buf(level);
            try encodeShort(out, gpa, first[0..lcp], false, .{ .ref = child });
            return out.items;
        }

        // Branch node: 16 children + value slot.
        var refs: [16]?NodeRef = @splat(null);
        var value: []const u8 = "";
        var i: usize = 0;
        if (leaves[0].path.len == depth) {
            value = leaves[0].value;
            i = 1;
        }
        while (i < leaves.len) {
            const nib = leaves[i].path[depth];
            var j = i + 1;
            while (j < leaves.len and leaves[j].path[depth] == nib) j += 1;
            refs[nib] = NodeRef.of(try self.node(leaves[i..j], depth + 1, level + 1));
            i = j;
        }

        var payload: usize = rlp.bytesLen(value);
        for (refs) |r| payload += if (r) |x| x.encodedLen() else 1;

        const out = try self.buf(level);
        try rlp.appendListHeader(out, gpa, payload);
        for (refs) |r| {
            if (r) |x| try x.append(out, gpa) else try out.append(gpa, 0x80);
        }
        try rlp.appendBytes(out, gpa, value);
        return out.items;
    }
};

const ShortChild = union(enum) { bytes: []const u8, ref: NodeRef };

/// Encode a leaf (`is_leaf`) or extension node: [hex_prefix(path), child].
fn encodeShort(out: *std.ArrayList(u8), gpa: Allocator, path: []const u8, is_leaf: bool, child: ShortChild) !void {
    var hp: [33]u8 = undefined;
    const hp_len = hexPrefix(&hp, path, is_leaf);
    const child_len = switch (child) {
        .bytes => |b| rlp.bytesLen(b),
        .ref => |r| r.encodedLen(),
    };
    try rlp.appendListHeader(out, gpa, rlp.bytesLen(hp[0..hp_len]) + child_len);
    try rlp.appendBytes(out, gpa, hp[0..hp_len]);
    switch (child) {
        .bytes => |b| try rlp.appendBytes(out, gpa, b),
        .ref => |r| try r.append(out, gpa),
    }
}

/// Hex-prefix ("compact") encoding of a nibble path. `out` needs 1 + path.len/2 bytes.
pub fn hexPrefix(out: []u8, path: []const u8, is_leaf: bool) usize {
    const odd = path.len & 1 == 1;
    const flag: u8 = (if (is_leaf) @as(u8, 2) else 0) + (if (odd) @as(u8, 1) else 0);
    var o: usize = 1;
    var i: usize = 0;
    if (odd) {
        out[0] = (flag << 4) | path[0];
        i = 1;
    } else {
        out[0] = flag << 4;
    }
    while (i < path.len) : (i += 2) {
        out[o] = (path[i] << 4) | path[i + 1];
        o += 1;
    }
    return o;
}

/// Compute the root of a trie holding `entries`. Entries need not be sorted;
/// keys must be unique. Empty values are treated as absent (deleted).
pub fn root(gpa: Allocator, entries: []const Entry) !Hash {
    var live: std.ArrayList(Entry) = .empty;
    defer live.deinit(gpa);
    for (entries) |e| if (e.value.len != 0) try live.append(gpa, e);
    if (live.items.len == 0) return empty_root;
    std.sort.pdq(Entry, live.items, {}, Entry.lessThan);

    var nibble_bytes: usize = 0;
    for (live.items) |e| nibble_bytes += e.key.len * 2;
    const nibbles = try gpa.alloc(u8, nibble_bytes);
    defer gpa.free(nibbles);
    const leaves = try gpa.alloc(Leaf, live.items.len);
    defer gpa.free(leaves);

    var off: usize = 0;
    for (live.items, leaves) |e, *l| {
        const p = nibbles[off..][0 .. e.key.len * 2];
        for (e.key, 0..) |c, k| {
            p[2 * k] = c >> 4;
            p[2 * k + 1] = c & 0x0f;
        }
        l.* = .{ .path = p, .value = e.value };
        off += p.len;
    }

    var b: Builder = .{ .gpa = gpa };
    defer b.deinit();
    return keccak(try b.node(leaves, 0, 0));
}

/// Root of a trie keyed by `rlp(index)` — the shape used for transactions,
/// receipts and withdrawals in block headers.
pub fn orderedRoot(gpa: Allocator, values: []const []const u8) !Hash {
    if (values.len == 0) return empty_root;
    const keys = try gpa.alloc([9]u8, values.len);
    defer gpa.free(keys);
    const entries = try gpa.alloc(Entry, values.len);
    defer gpa.free(entries);
    for (values, keys, entries, 0..) |v, *k, *e, i| {
        e.* = .{ .key = k[0..indexKey(k, i)], .value = v };
    }
    return root(gpa, entries);
}

/// rlp(i) written into `out`; returns length.
fn indexKey(out: *[9]u8, i: u64) usize {
    if (i == 0) {
        out[0] = 0x80;
        return 1;
    }
    if (i < 0x80) {
        out[0] = @intCast(i);
        return 1;
    }
    const n: usize = (64 - @clz(i) + 7) / 8;
    out[0] = 0x80 + @as(u8, @intCast(n));
    var k: usize = 0;
    while (k < n) : (k += 1) out[n - k] = @truncate(i >> @intCast(k * 8));
    return n + 1;
}

const testing = std.testing;

test "empty root" {
    try testing.expectEqual(empty_root, keccak(&.{0x80}));
    try testing.expectEqual(empty_root, try root(testing.allocator, &.{}));
}

test "hex prefix" {
    var out: [33]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 0x11, 0x23, 0x45 }, out[0..hexPrefix(&out, &.{ 1, 2, 3, 4, 5 }, false)]);
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x0f, 0x1c, 0xb8 }, out[0..hexPrefix(&out, &.{ 0, 0xf, 1, 0xc, 0xb, 8 }, true)]);
}
