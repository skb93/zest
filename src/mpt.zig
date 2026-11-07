//! Mutable Merkle-Patricia trie with cached node hashes, for the state and
//! storage tries (fixed 32-byte keys, so branch nodes never carry values).
//!
//! Every node caches its reference (embedded RLP or keccak hash). Updates
//! mark only the nodes on the touched path dirty, so recomputing the root
//! after a block costs O(changed keys × depth) hashes instead of rehashing
//! the whole state. `trie.root` (the from-scratch builder) is the oracle in
//! the tests below.
//!
//! Partial tries (stateless / witness execution): `fromRoot` starts from a root
//! hash and a map of known nodes (hash -> RLP). Unexpanded subtrees are `hashed`
//! nodes that keep only their hash; an update expands exactly the nodes on its
//! path (and a sibling when a branch collapses), so the root of a huge trie can
//! be updated from a few thousand witness nodes. A missing node is an error.

const std = @import("std");
const Allocator = std.mem.Allocator;
const rlp = @import("rlp.zig");
const trie = @import("trie.zig");
const NodeRef = trie.NodeRef;

pub const Hash = [32]u8;
const key_nibbles = 64;

const Kind = enum { leaf, ext, branch, hashed };

/// Known trie nodes by hash (RLP payloads; e.g. an execution witness).
pub const NodeMap = std.AutoHashMapUnmanaged(Hash, []const u8);
pub const NodeError = Allocator.Error || rlp.Error || error{ BadTrieNode, MissingTrieNode };

/// Diagnostics for this thread's last `error.MissingTrieNode`: the unknown node
/// and the key whose put/delete needed it.
pub threadlocal var last_missing: struct { node: Hash = @splat(0), key: Hash = @splat(0), delete: bool = false } = .{};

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

/// Read-only proof walk: the value at `key` under `root`, null if the nodes
/// prove it absent, `error.MissingTrieNode` if the path leaves the known nodes.
pub fn lookup(nodes: *const NodeMap, root: Hash, key: *const Hash) NodeError!?[]const u8 {
    if (std.mem.eql(u8, &root, &trie.empty_root)) return null;
    const path = Trie.nibbles(key);
    var item = try rlp.decode(nodes.get(root) orelse return error.MissingTrieNode);
    var pos: usize = 0;
    while (true) {
        var it = try item.list();
        // One pass: the first two children decide branch (17) vs short node (2).
        const first = (try it.next()) orelse return error.BadTrieNode;
        const second_it = it;
        if (!try it.skip()) return error.BadTrieNode;
        if (it.rest.len != 0) {
            // Branch: skip to child path[pos], then check the child count.
            if (pos >= key_nibbles) return error.BadTrieNode;
            const idx = path[pos];
            var child = first;
            var n: usize = 2;
            if (idx > 0) {
                it = second_it;
                n = 1;
                for (1..idx) |_| {
                    if (!try it.skip()) return error.BadTrieNode;
                    n += 1;
                }
                child = (try it.next()) orelse return error.BadTrieNode;
                n += 1;
            }
            while (try it.skip()) n += 1;
            if (n != 17) return error.BadTrieNode;
            pos += 1;
            item = (try resolveRef(nodes, child)) orelse return null;
            continue;
        }
        it = second_it;
        const hp = try first.bytes();
        if (hp.len == 0 or hp[0] >> 4 > 3) return error.BadTrieNode;
        var seg: [key_nibbles]u8 = undefined;
        var n: usize = 0;
        if (hp[0] & 0x10 != 0) {
            seg[0] = hp[0] & 0x0f;
            n = 1;
        }
        for (hp[1..]) |b| {
            if (n + 2 > key_nibbles) return error.BadTrieNode;
            seg[n] = b >> 4;
            seg[n + 1] = b & 0x0f;
            n += 2;
        }
        const rest = path[pos..];
        const second = (try it.next()).?;
        if (hp[0] >> 4 >= 2) { // leaf
            return if (std.mem.eql(u8, seg[0..n], rest)) try second.bytes() else null;
        }
        if (!std.mem.startsWith(u8, rest, seg[0..n])) return null;
        pos += n;
        item = (try resolveRef(nodes, second)) orelse return error.BadTrieNode;
    }
}

fn resolveRef(nodes: *const NodeMap, ref: rlp.Item) NodeError!?rlp.Item {
    if (ref.kind == .list) return ref; // embedded node
    const b = try ref.bytes();
    if (b.len == 0) return null;
    if (b.len != 32) return error.BadTrieNode;
    return try rlp.decode(nodes.get(b[0..32].*) orelse return error.MissingTrieNode);
}

pub const Trie = struct {
    gpa: Allocator,
    root: ?*Node = null,
    /// Leaf count; meaningless for a `fromRoot` trie (its leaves are mostly unknown).
    count: usize = 0,
    scratch: std.ArrayList(u8) = .empty,
    /// Source for expanding `hashed` nodes (partial tries only).
    nodes: ?*const NodeMap = null,

    pub fn init(gpa: Allocator) Trie {
        return .{ .gpa = gpa };
    }

    /// A partial trie with root `root`, expanding nodes from `nodes` on demand.
    pub fn fromRoot(gpa: Allocator, root: Hash, nodes: *const NodeMap) !Trie {
        var t: Trie = .{ .gpa = gpa, .nodes = nodes };
        if (!std.mem.eql(u8, &root, &trie.empty_root)) t.root = try t.hashedNode(root);
        return t;
    }

    fn hashedNode(t: *Trie, h: Hash) Allocator.Error!*Node {
        const n = try t.gpa.create(Node);
        n.* = .{ .kind = .hashed, .dirty = false, .cached = .{ .len = 32, .is_hash = true, .buf = h } };
        return n;
    }

    /// Replace a `hashed` node, in place, by its decoded content.
    fn expand(t: *Trie, n: *Node) NodeError!void {
        if (n.kind != .hashed) return;
        const map = t.nodes orelse return error.MissingTrieNode;
        const raw = map.get(n.cached.buf) orelse {
            last_missing.node = n.cached.buf;
            return error.MissingTrieNode;
        };
        try t.fill(n, try rlp.decode(raw));
        n.dirty = false; // content still matches the cached hash
    }

    /// Child reference inside a node: empty, a 32-byte hash, or an embedded node.
    fn childFrom(t: *Trie, item: rlp.Item) NodeError!?*Node {
        if (item.kind == .list) {
            const c = try t.gpa.create(Node);
            c.* = .{ .kind = .leaf };
            try t.fill(c, item);
            return c; // embedded: dirty, its ref is recomputed (it is < 32 bytes)
        }
        const b = try item.bytes();
        if (b.len == 0) return null;
        if (b.len != 32) return error.BadTrieNode;
        return try t.hashedNode(b[0..32].*);
    }

    fn fill(t: *Trie, n: *Node, item: rlp.Item) NodeError!void {
        var it = try item.list();
        const len = try it.count();
        if (len == 17) {
            n.kind = .branch;
            n.path_len = 0;
            n.children = @splat(null);
            for (0..16) |i| n.children[i] = try t.childFrom((try it.next()).?);
            if ((try (try it.next()).?.bytes()).len != 0) return error.BadTrieNode; // 32-byte keys: no branch values
            return;
        }
        if (len != 2) return error.BadTrieNode;
        const hp = try (try it.next()).?.bytes();
        if (hp.len == 0) return error.BadTrieNode;
        const flag = hp[0] >> 4;
        if (flag > 3) return error.BadTrieNode;
        var path: [key_nibbles]u8 = undefined;
        var plen: usize = 0;
        if (flag & 1 == 1) {
            path[0] = hp[0] & 0x0f;
            plen = 1;
        } else if (hp[0] & 0x0f != 0) return error.BadTrieNode;
        for (hp[1..]) |b| {
            if (plen + 2 > key_nibbles) return error.BadTrieNode;
            path[plen] = b >> 4;
            path[plen + 1] = b & 0x0f;
            plen += 2;
        }
        setPath(n, path[0..plen]);
        const second = (try it.next()).?;
        if (flag >= 2) {
            n.kind = .leaf;
            n.value = try t.gpa.dupe(u8, try second.bytes());
        } else {
            n.kind = .ext;
            n.child = (try t.childFrom(second)) orelse return error.BadTrieNode;
        }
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
            .hashed => {},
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
        last_missing.key = key.*;
        last_missing.delete = false;
        const path = nibbles(key);
        t.root = try t.insert(t.root, &path, value);
    }

    fn insert(t: *Trie, node: ?*Node, path: []const u8, value: []const u8) !*Node {
        const n = node orelse {
            t.count += 1;
            return t.newLeaf(path, value);
        };
        try t.expand(n);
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
            .hashed => unreachable, // expanded above
        }
    }

    /// Remove `key` if present.
    pub fn delete(t: *Trie, key: *const Hash) !void {
        last_missing.key = key.*;
        last_missing.delete = true;
        const path = nibbles(key);
        const r = try t.remove(t.root, &path);
        if (r.changed) {
            t.root = r.node;
            t.count -|= 1;
        }
    }

    const Removed = struct { node: ?*Node, changed: bool };

    fn remove(t: *Trie, node: ?*Node, path: []const u8) !Removed {
        const n = node orelse return .{ .node = null, .changed = false };
        try t.expand(n);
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
                try t.expand(c);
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
                    .hashed => unreachable,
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
                // Collapse a single-child branch. The survivor's kind decides the
                // shape, so an unexpanded sibling must be expanded (witnesses carry it).
                const c = n.children[last].?;
                try t.expand(c);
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
                    .hashed => unreachable,
                }
            },
            .hashed => unreachable, // expanded above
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
            .hashed => unreachable, // never dirty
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
            .hashed => unreachable,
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

/// Test helper: every node of `t` whose reference is a hash, keyed by that hash.
fn exportNodes(t: *Trie, n: *Node, out: *NodeMap, ar: Allocator) !void {
    switch (n.kind) {
        .leaf, .hashed => {},
        .ext => try exportNodes(t, n.child.?, out, ar),
        .branch => for (n.children) |c| if (c) |x| try exportNodes(t, x, out, ar),
    }
    if (n.kind == .hashed) return;
    n.dirty = true; // re-encode this node only (children are clean)
    const ref = try t.refOf(n);
    if (ref.is_hash) try out.put(ar, ref.buf, try ar.dupe(u8, t.scratch.items));
}

test "partial trie (fromRoot + lazy expansion) tracks the full trie" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x7e57);
    const rnd = prng.random();

    for (0..20) |round| {
        // Build a full trie, export its nodes, then mirror every update on a partial copy.
        var full = Trie.init(gpa);
        defer full.deinit();
        var keys: [400]Hash = undefined;
        for (&keys, 0..) |*k, i| {
            k.* = @splat(0);
            rnd.bytes(k[0..3]);
            if (i % 4 == 0) k[0] = 0xcd; // shared prefixes → extensions
            k[31] = @intCast(i & 0xff);
        }
        // Small values make embedded (< 32 byte) nodes; large ones force hashing.
        const vlen: usize = if (round % 2 == 0) 2 else 40;
        var vbuf: [40]u8 = undefined;
        for (keys[0..200]) |*k| {
            rnd.bytes(vbuf[0..vlen]);
            vbuf[0] |= 1;
            try full.put(k, vbuf[0..vlen]);
        }
        const root0 = try full.rootHash();
        var nodes: NodeMap = .empty;
        if (full.root) |r| try exportNodes(&full, r, &nodes, ar);
        _ = try full.rootHash();

        // Read-only proofs agree with the full trie for present and absent keys.
        for (&keys) |*k| {
            const got = try lookup(&nodes, root0, k);
            var probe = try Trie.fromRoot(gpa, root0, &nodes);
            defer probe.deinit();
            const before = try probe.rootHash();
            probe.delete(k) catch unreachable;
            const after = try probe.rootHash();
            try testing.expectEqual(got != null, !std.mem.eql(u8, &before, &after));
        }

        var part = try Trie.fromRoot(gpa, root0, &nodes);
        defer part.deinit();
        try testing.expectEqual(root0, try part.rootHash());
        for (0..600) |_| {
            const k = &keys[rnd.uintLessThan(usize, keys.len)];
            if (rnd.uintLessThan(u8, 3) != 0) {
                rnd.bytes(vbuf[0..vlen]);
                vbuf[0] |= 1;
                try full.put(k, vbuf[0..vlen]);
                try part.put(k, vbuf[0..vlen]);
            } else {
                try full.delete(k);
                try part.delete(k);
            }
            try testing.expectEqual(try full.rootHash(), try part.rootHash());
        }
    }
}

test "partial trie: a missing node is an error, never a wrong root" {
    const gpa = testing.allocator;
    var full = Trie.init(gpa);
    defer full.deinit();
    var k: Hash = undefined;
    const v: [40]u8 = @splat(1);
    for (0..64) |i| {
        k = @splat(@intCast(i));
        try full.put(&k, &v);
    }
    const root = try full.rootHash();
    var empty: NodeMap = .empty;
    var part = try Trie.fromRoot(gpa, root, &empty);
    defer part.deinit();
    try testing.expectEqual(root, try part.rootHash()); // untouched: no expansion needed
    k = @splat(3);
    try testing.expectError(error.MissingTrieNode, part.put(&k, "x"));
}
