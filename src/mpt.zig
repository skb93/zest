//! Mutable Merkle-Patricia trie with cached node hashes, for the state and
//! storage tries (fixed 32-byte keys, so branch nodes never carry values).
//!
//! Every node caches its reference (embedded RLP or keccak hash). Updates
//! mark only the nodes on the touched path dirty, so recomputing the root
//! after a block costs O(changed keys × depth) hashes instead of rehashing
//! the whole state. `trie.root` (the from-scratch builder) is the oracle in
//! the tests below.

const std = @import("std");
const Allocator = std.mem.Allocator;
const rlp = @import("rlp.zig");
const trie = @import("trie.zig");
const NodeRef = trie.NodeRef;

pub const Hash = [32]u8;
const key_nibbles = 64;

const Kind = enum { leaf, ext, branch };

const Node = struct {
    kind: Kind,
    dirty: bool = true,
    path_len: u8 = 0,
    path: [key_nibbles]u8 = undefined,
    value: []u8 = &.{},
    child: ?*Node = null,
    children: [16]?*Node = @splat(null),
    cached: NodeRef = undefined,

    fn pathSlice(n: *const Node) []const u8 {
        return n.path[0..n.path_len];
    }
};

pub const Trie = struct {
    gpa: Allocator,
    root: ?*Node = null,
    count: usize = 0,
    scratch: std.ArrayList(u8) = .empty,

    pub fn init(gpa: Allocator) Trie {
        return .{ .gpa = gpa };
    }

    pub fn deinit(t: *Trie) void {
        if (t.root) |r| t.freeTree(r);
        t.scratch.deinit(t.gpa);
        t.* = undefined;
    }

    fn freeTree(t: *Trie, n: *Node) void {
        switch (n.kind) {
            .leaf => t.gpa.free(n.value),
            .ext => t.freeTree(n.child.?),
            .branch => for (n.children) |c| if (c) |x| t.freeTree(x),
        }
        t.gpa.destroy(n);
    }

    fn newNode(t: *Trie, kind: Kind, path: []const u8) !*Node {
        const n = try t.gpa.create(Node);
        n.* = .{ .kind = kind };
        n.path_len = @intCast(path.len);
        @memcpy(n.path[0..path.len], path);
        return n;
    }

    fn newLeaf(t: *Trie, path: []const u8, value: []const u8) !*Node {
        const n = try t.newNode(.leaf, path);
        n.value = try t.gpa.dupe(u8, value);
        return n;
    }

    fn setPath(n: *Node, path: []const u8) void {
        var tmp: [key_nibbles]u8 = undefined;
        @memcpy(tmp[0..path.len], path);
        @memcpy(n.path[0..path.len], tmp[0..path.len]);
        n.path_len = @intCast(path.len);
    }

    fn prependPath(n: *Node, prefix: []const u8) void {
        var tmp: [key_nibbles]u8 = undefined;
        @memcpy(tmp[0..prefix.len], prefix);
        @memcpy(tmp[prefix.len..][0..n.path_len], n.pathSlice());
        setPath(n, tmp[0 .. prefix.len + n.path_len]);
    }

    fn nibbles(key: *const Hash) [key_nibbles]u8 {
        var out: [key_nibbles]u8 = undefined;
        for (key, 0..) |b, i| {
            out[2 * i] = b >> 4;
            out[2 * i + 1] = b & 0x0f;
        }
        return out;
    }

    /// Insert or replace. `value` must be non-empty (use `delete` to remove).
    pub fn put(t: *Trie, key: *const Hash, value: []const u8) !void {
        std.debug.assert(value.len > 0);
        const path = nibbles(key);
        t.root = try t.insert(t.root, &path, value);
    }

    fn insert(t: *Trie, node: ?*Node, path: []const u8, value: []const u8) !*Node {
        const n = node orelse {
            t.count += 1;
            return t.newLeaf(path, value);
        };
        n.dirty = true;
        switch (n.kind) {
            .leaf => {
                const np = n.pathSlice();
                const common = std.mem.indexOfDiff(u8, np, path) orelse {
                    // Same key: replace the value.
                    t.gpa.free(n.value);
                    n.value = try t.gpa.dupe(u8, value);
                    return n;
                };
                const br = try t.newNode(.branch, "");
                const old_nib = np[common];
                setPath(n, np[common + 1 ..]);
                br.children[old_nib] = n;
                br.children[path[common]] = try t.newLeaf(path[common + 1 ..], value);
                t.count += 1;
                return if (common > 0) blk: {
                    const e = try t.newNode(.ext, path[0..common]);
                    e.child = br;
                    break :blk e;
                } else br;
            },
            .ext => {
                const np = n.pathSlice();
                const common = std.mem.indexOfDiff(u8, np, path[0..np.len]) orelse {
                    n.child = try t.insert(n.child, path[np.len..], value);
                    return n;
                };
                const br = try t.newNode(.branch, "");
                const old_nib = np[common];
                if (np.len - common - 1 == 0) {
                    // The extension is consumed entirely; its child hangs off the branch.
                    br.children[old_nib] = n.child;
                    t.gpa.destroy(n);
                } else {
                    setPath(n, np[common + 1 ..]);
                    br.children[old_nib] = n;
                }
                br.children[path[common]] = try t.newLeaf(path[common + 1 ..], value);
                t.count += 1;
                return if (common > 0) blk: {
                    const e = try t.newNode(.ext, path[0..common]);
                    e.child = br;
                    break :blk e;
                } else br;
            },
            .branch => {
                const nib = path[0];
                n.children[nib] = try t.insert(n.children[nib], path[1..], value);
                return n;
            },
        }
    }

    /// Remove `key` if present.
    pub fn delete(t: *Trie, key: *const Hash) !void {
        const path = nibbles(key);
        const r = try t.remove(t.root, &path);
        if (r.changed) {
            t.root = r.node;
            t.count -= 1;
        }
    }

    const Removed = struct { node: ?*Node, changed: bool };

    fn remove(t: *Trie, node: ?*Node, path: []const u8) !Removed {
        const n = node orelse return .{ .node = null, .changed = false };
        switch (n.kind) {
            .leaf => {
                if (!std.mem.eql(u8, n.pathSlice(), path)) return .{ .node = n, .changed = false };
                t.gpa.free(n.value);
                t.gpa.destroy(n);
                return .{ .node = null, .changed = true };
            },
            .ext => {
                const np = n.pathSlice();
                if (!std.mem.startsWith(u8, path, np)) return .{ .node = n, .changed = false };
                const r = try t.remove(n.child, path[np.len..]);
                if (!r.changed) return .{ .node = n, .changed = false };
                const c = r.node.?; // a branch with ≥2 children never vanishes
                switch (c.kind) {
                    .leaf, .ext => {
                        // Merge this extension's path into the collapsed child.
                        prependPath(c, np);
                        c.dirty = true;
                        t.gpa.destroy(n);
                        return .{ .node = c, .changed = true };
                    },
                    .branch => {
                        n.child = c;
                        n.dirty = true;
                        return .{ .node = n, .changed = true };
                    },
                }
            },
            .branch => {
                const nib = path[0];
                const r = try t.remove(n.children[nib], path[1..]);
                if (!r.changed) return .{ .node = n, .changed = false };
                n.children[nib] = r.node;
                n.dirty = true;
                var live: usize = 0;
                var last: usize = 0;
                for (n.children, 0..) |c, i| if (c != null) {
                    live += 1;
                    last = i;
                };
                if (live >= 2) return .{ .node = n, .changed = true };
                // Collapse a single-child branch.
                const c = n.children[last].?;
                t.gpa.destroy(n);
                const prefix = [_]u8{@intCast(last)};
                switch (c.kind) {
                    .leaf, .ext => {
                        prependPath(c, &prefix);
                        c.dirty = true;
                        return .{ .node = c, .changed = true };
                    },
                    .branch => {
                        const e = try t.newNode(.ext, &prefix);
                        e.child = c;
                        return .{ .node = e, .changed = true };
                    },
                }
            },
        }
    }

    /// Root hash; re-hashes only dirty nodes.
    pub fn rootHash(t: *Trie) !Hash {
        const r = t.root orelse return trie.empty_root;
        const ref = try t.refOf(r);
        if (ref.is_hash) return ref.buf;
        // A root shorter than 32 bytes is still hashed.
        return trie.keccak(ref.buf[0..ref.len]);
    }

    fn refOf(t: *Trie, n: *Node) !NodeRef {
        if (!n.dirty) return n.cached;
        // Children first (their refs go into this node's encoding).
        var child_refs: [16]?NodeRef = @splat(null);
        var ext_ref: NodeRef = undefined;
        switch (n.kind) {
            .leaf => {},
            .ext => ext_ref = try t.refOf(n.child.?),
            .branch => for (n.children, 0..) |c, i| {
                if (c) |x| child_refs[i] = try t.refOf(x);
            },
        }
        const gpa = t.gpa;
        const out = &t.scratch;
        out.clearRetainingCapacity();
        switch (n.kind) {
            .leaf, .ext => {
                var hp: [33]u8 = undefined;
                const hp_len = trie.hexPrefix(&hp, n.pathSlice(), n.kind == .leaf);
                const child_len = if (n.kind == .leaf) rlp.bytesLen(n.value) else ext_ref.encodedLen();
                try rlp.appendListHeader(out, gpa, rlp.bytesLen(hp[0..hp_len]) + child_len);
                try rlp.appendBytes(out, gpa, hp[0..hp_len]);
                if (n.kind == .leaf) try rlp.appendBytes(out, gpa, n.value) else try ext_ref.append(out, gpa);
            },
            .branch => {
                var payload: usize = 1; // empty value slot
                for (child_refs) |cr| payload += if (cr) |x| x.encodedLen() else 1;
                try rlp.appendListHeader(out, gpa, payload);
                for (child_refs) |cr| {
                    if (cr) |x| try x.append(out, gpa) else try out.append(gpa, 0x80);
                }
                try out.append(gpa, 0x80);
            },
        }
        n.cached = NodeRef.of(out.items);
        n.dirty = false;
        return n.cached;
    }
};

// ---------------------------------------------------------------------------
// Differential tests against the from-scratch builder
// ---------------------------------------------------------------------------

const testing = std.testing;

fn referenceRoot(gpa: Allocator, model: *const std.AutoHashMapUnmanaged(Hash, [8]u8)) !Hash {
    const entries = try gpa.alloc(trie.Entry, model.count());
    defer gpa.free(entries);
    var it = model.iterator();
    var i: usize = 0;
    while (it.next()) |kv| : (i += 1) entries[i] = .{ .key = kv.key_ptr, .value = kv.value_ptr };
    return trie.root(gpa, entries);
}

test "mpt matches from-scratch root under random puts/deletes" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(42);
    const rnd = prng.random();
    var t = Trie.init(gpa);
    defer t.deinit();
    var model: std.AutoHashMapUnmanaged(Hash, [8]u8) = .empty;
    defer model.deinit(gpa);

    // Small key space (shared prefixes) to exercise splits and merges heavily.
    var keys: [300]Hash = undefined;
    for (&keys, 0..) |*k, i| {
        k.* = @splat(0);
        rnd.bytes(k[0..3]);
        if (i % 3 == 0) k[0] = 0xab; // force long shared prefixes
        k[31] = @intCast(i & 0xff);
    }
    for (0..5000) |step| {
        const k = &keys[rnd.uintLessThan(usize, keys.len)];
        if (rnd.boolean() or model.count() == 0) {
            var v: [8]u8 = undefined;
            rnd.bytes(&v);
            v[0] |= 1; // non-empty, not a single small byte issue
            try t.put(k, &v);
            try model.put(gpa, k.*, v);
        } else {
            try t.delete(k);
            _ = model.remove(k.*);
        }
        if (step % 97 == 0 or step < 50) {
            try testing.expectEqual(try referenceRoot(gpa, &model), try t.rootHash());
            try testing.expectEqual(model.count(), t.count);
        }
    }
    // Drain everything: must return to the empty root.
    var it = model.keyIterator();
    while (it.next()) |k| try t.delete(k);
    try testing.expectEqual(trie.empty_root, try t.rootHash());
}
