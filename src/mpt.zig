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
const must = @import("primitives.zig").must;
const Allocator = std.mem.Allocator;
const rlp = @import("rlp.zig");
const trie = @import("trie.zig");
const NodeRef = trie.NodeRef;
const keccak = @import("keccak.zig");

pub const Hash = [32]u8;
const key_nibbles = 64;

const Kind = enum { leaf, ext, branch, hashed };

/// Known trie nodes by hash (RLP payloads; e.g. an execution witness).
pub const NodeMap = std.HashMapUnmanaged(Hash, []const u8, NodeMapContext, std.hash_map.default_max_load_percentage);
/// Keys are Keccak-256 outputs, so their first 8 bytes are already a uniform
/// hash (no weaker against crafted keys than the unseeded Wyhash of AutoContext).
pub const NodeMapContext = struct {
    pub fn hash(_: NodeMapContext, k: Hash) u64 {
        return std.mem.readInt(u64, k[0..8], .little);
    }
    pub fn eql(_: NodeMapContext, a: Hash, b: Hash) bool {
        return std.mem.eql(u8, &a, &b);
    }
};
pub const NodeError = Allocator.Error || rlp.Error || error{ BadTrieNode, MissingTrieNode };

/// Diagnostics for this thread's last `error.MissingTrieNode`: the unknown node
/// and the key whose put/delete needed it.
pub threadlocal var last_missing: struct { node: Hash = @splat(0), key: Hash = @splat(0), delete: bool = false } = .{};

/// Node header: what child pointers point at. An unexpanded (`hashed`) node is
/// only this header (its hash is `cached`); every other kind is the `node`
/// field of a `Full`. Keeping hashed nodes small matters: expanding one witness
/// branch creates up to 16 of them, and most are never expanded.
const Node = struct {
    kind: Kind,
    dirty: bool = true,
    path_len: u8 = 0,
    cached: NodeRef = undefined,
};

/// Leaf values up to this size live inside the node (state-trie values are
/// at most ~110 bytes: account RLP; storage values at most 33).
const inline_cap = 112;

const Value = struct {
    len: u32 = 0,
    /// Capacity of `big` (out-of-line storage from the trie's pool, for values > `inline_cap`).
    cap: u32 = 0,
    big: ?[*]u8 = null,
    buf: [inline_cap]u8 = undefined,
};

const Full = struct {
    node: Node,
    path: [key_nibbles]u8 = undefined,
    body: union {
        leaf: Value,
        ext: *Node,
        branch: [16]?*Node,
    } = undefined,

    fn of(n: *Node) *Full {
        std.debug.assert(n.kind != .hashed);
        return @alignCast(@fieldParentPtr("node", n));
    }

    fn pathSlice(f: *const Full) []const u8 {
        return f.path[0..f.node.path_len];
    }

    fn value(f: *const Full) []const u8 {
        const v = &f.body.leaf;
        return if (v.len <= inline_cap) v.buf[0..v.len] else must(v.big, "heap value buffer for a long value")[0..v.len];
    }
};

/// Slot for a lone `hashed` node in the pool (header size rounded to 8).
const small_slot = std.mem.alignForward(usize, @sizeOf(Node), 8);
const full_slot = std.mem.alignForward(usize, @sizeOf(Full), 8);
const FreeSlot = struct { next: ?*FreeSlot };
const Chunk = struct { next: ?*Chunk, words: usize };
const first_chunk = 4096;
const max_chunk = 1 << 20;
/// Largest encoding refOf builds on the stack: a full branch is 3 + 16·33 + 1 bytes.
const stack_enc = 544;
/// Nodes encoded per `keccakMany` call in `hashDirty`.
const hash_batch = 32;
/// Upper bound on a node's height above its dirty descendants: 64 branch levels
/// plus an extension above each, plus the leaf.
const max_height = 2 * key_nibbles + 2;
const Pending = struct { n: *Node, t: *Trie, h: u8 };

/// Read-only proof walk: the value at `key` under `root`, null if the nodes
/// prove it absent, `error.MissingTrieNode` if the path leaves the known nodes.
pub fn lookup(nodes: *const NodeMap, root: Hash, key: *const Hash) NodeError!?[]const u8 {
    if (std.mem.eql(u8, &root, &trie.empty_root)) return null;
    const path = Trie.nibbles(key);
    var item = try rlp.decode(nodes.get(root) orelse return missing(root));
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
        const second = (try it.next()) orelse return error.BadTrieNode; // decoded from peer / witness data: never unwrap
        if (hp[0] >> 4 >= 2) { // leaf: holds exactly the rest of the key
            if (n != rest.len) return error.BadTrieNode;
            return if (std.mem.eql(u8, seg[0..n], rest)) try second.bytes() else null;
        }
        if (n == 0 or n >= rest.len) return error.BadTrieNode; // an extension leaves a nibble for its branch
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
    return try rlp.decode(nodes.get(b[0..32].*) orelse return missing(b[0..32].*));
}

fn missing(h: Hash) error{MissingTrieNode} {
    last_missing.node = h;
    return error.MissingTrieNode;
}

/// Nodes (and out-of-line values) come from a per-trie pool: bump-allocated
/// chunks plus free lists, so a node costs a pointer bump instead of a general
/// allocation, and `deinit` frees a few chunks instead of walking the tree.
/// Deleted nodes are reused; a value that outgrows its out-of-line buffer leaves
/// the old one in the pool until `deinit` (state values never exceed `inline_cap`).
pub const Trie = struct {
    gpa: Allocator,
    root: ?*Node = null,
    /// Leaf count; meaningless for a `fromRoot` trie (its leaves are mostly unknown).
    count: usize = 0,
    scratch: std.ArrayList(u8) = .empty,
    /// Source for expanding `hashed` nodes (partial tries only).
    nodes: ?*const NodeMap = null,
    // Pool state.
    chunks: ?*Chunk = null,
    cur: usize = 0,
    end: usize = 0,
    next_chunk: usize = first_chunk,
    free_full: ?*FreeSlot = null,
    // `hashDirty` scratch: dirty nodes with their heights, then sorted by height.
    pend: std.ArrayList(Pending) = .empty,
    order: std.ArrayList(Pending) = .empty,

    pub fn init(gpa: Allocator) Trie {
        return .{ .gpa = gpa };
    }

    /// A partial trie with root `root`, expanding nodes from `nodes` on demand.
    pub fn fromRoot(gpa: Allocator, root: Hash, nodes: *const NodeMap) !Trie {
        var t: Trie = .{ .gpa = gpa, .nodes = nodes };
        errdefer t.deinit();
        if (!std.mem.eql(u8, &root, &trie.empty_root)) t.root = try t.hashedNode(root);
        return t;
    }

    pub fn deinit(t: *Trie) void {
        var c = t.chunks;
        while (c) |ch| {
            c = ch.next;
            const words: [*]u64 = @ptrCast(ch);
            t.gpa.free(words[0..ch.words]);
        }
        t.scratch.deinit(t.gpa);
        t.pend.deinit(t.gpa);
        t.order.deinit(t.gpa);
        t.* = undefined;
    }

    // --- pool ---

    fn bump(t: *Trie, size: usize) Allocator.Error![*]align(8) u8 {
        const sz = std.mem.alignForward(usize, size, 8);
        if (t.end - t.cur < sz) {
            var len = t.next_chunk;
            while (len < sz + @sizeOf(Chunk)) len *= 2;
            t.next_chunk = @min(len * 2, max_chunk);
            const mem = try t.gpa.alloc(u64, len / 8);
            const ch: *Chunk = @ptrCast(mem.ptr);
            ch.* = .{ .next = t.chunks, .words = mem.len };
            t.chunks = ch;
            t.cur = @intFromPtr(mem.ptr) + @sizeOf(Chunk);
            t.end = @intFromPtr(mem.ptr) + len;
        }
        const p = t.cur;
        t.cur += sz;
        return @ptrFromInt(p);
    }

    fn allocFull(t: *Trie) Allocator.Error!*Full {
        if (t.free_full) |s| {
            t.free_full = s.next;
            return @ptrCast(s);
        }
        return @ptrCast(try t.bump(full_slot));
    }

    fn freeFull(t: *Trie, f: *Full) void {
        const s: *FreeSlot = @ptrCast(f);
        s.next = t.free_full;
        t.free_full = s;
    }

    fn hashedNode(t: *Trie, h: Hash) Allocator.Error!*Node {
        const n: *Node = @ptrCast(try t.bump(small_slot));
        n.* = .{ .kind = .hashed, .dirty = false, .cached = .{ .len = 32, .is_hash = true, .buf = h } };
        return n;
    }

    fn newFull(t: *Trie, kind: Kind, path: []const u8) Allocator.Error!*Full {
        const f = try t.allocFull();
        f.* = .{ .node = .{ .kind = kind, .path_len = @intCast(path.len) } };
        @memcpy(f.path[0..path.len], path);
        switch (kind) {
            .branch => f.body = .{ .branch = @splat(null) },
            .leaf => f.body = .{ .leaf = .{} },
            .ext, .hashed => {}, // caller sets `body.ext`
        }
        return f;
    }

    fn newLeaf(t: *Trie, path: []const u8, value: []const u8) Allocator.Error!*Node {
        const f = try t.newFull(.leaf, path);
        try t.setValue(f, value);
        return &f.node;
    }

    fn setValue(t: *Trie, f: *Full, value: []const u8) Allocator.Error!void {
        const v = &f.body.leaf;
        if (value.len <= inline_cap) {
            @memcpy(v.buf[0..value.len], value);
        } else {
            if (v.big == null or v.cap < value.len) {
                v.big = try t.bump(value.len);
                v.cap = @intCast(value.len);
            }
            @memcpy(must(v.big, "heap value buffer for a long value")[0..value.len], value);
        }
        v.len = @intCast(value.len);
    }

    // --- partial-trie expansion ---

    /// The expanded form of `n`: `n` itself unless it is `hashed`, in which case
    /// a new node decoded from the witness, which the caller stores where `n`
    /// was. `n` itself stays valid (it is not freed): if a later step fails, the
    /// parent still points at it and the trie is unchanged.
    fn expand(t: *Trie, n: *Node) NodeError!*Node {
        if (n.kind != .hashed) return n;
        const map = t.nodes orelse return error.MissingTrieNode;
        const raw = map.get(n.cached.buf) orelse {
            last_missing.node = n.cached.buf;
            return error.MissingTrieNode;
        };
        const f = try t.allocFull();
        errdefer t.freeFull(f);
        try t.fill(f, try rlp.decode(raw));
        f.node.dirty = false; // content still matches the cached hash
        f.node.cached = n.cached;
        return &f.node;
    }

    /// Child reference inside a node: empty, a 32-byte hash, or an embedded node.
    fn childFrom(t: *Trie, item: rlp.Item) NodeError!?*Node {
        if (item.kind == .list) {
            if (item.raw.len >= 32) return error.BadTrieNode; // must have been referenced by hash
            const c = try t.allocFull();
            errdefer t.freeFull(c);
            try t.fill(c, item);
            return &c.node; // embedded: dirty, its ref is recomputed (it is < 32 bytes)
        }
        const b = try item.bytes();
        if (b.len == 0) return null;
        if (b.len != 32) return error.BadTrieNode;
        return try t.hashedNode(b[0..32].*);
    }

    /// Decode `item` into `f` (overwriting all of it; the result is dirty).
    fn fill(t: *Trie, f: *Full, item: rlp.Item) NodeError!void {
        if (item.kind == .list and try t.fillBranch(f, item.payload)) return;
        var it = try item.list();
        var items: [17]rlp.Item = undefined;
        var len: usize = 0;
        while (try it.next()) |x| {
            if (len == items.len) return error.BadTrieNode;
            items[len] = x;
            len += 1;
        }
        if (len == 17) {
            f.* = .{ .node = .{ .kind = .branch }, .body = .{ .branch = @splat(null) } };
            var live: usize = 0;
            for (0..16) |i| {
                f.body.branch[i] = try t.childFrom(items[i]);
                live += @intFromBool(f.body.branch[i] != null);
            }
            if ((try items[16].bytes()).len != 0) return error.BadTrieNode; // 32-byte keys: no branch values
            if (live < 2) return error.BadTrieNode; // non-canonical: would be collapsed
            return;
        }
        if (len != 2) return error.BadTrieNode;
        const hp = try items[0].bytes();
        if (hp.len == 0) return error.BadTrieNode;
        const flag = hp[0] >> 4;
        if (flag > 3) return error.BadTrieNode;
        f.* = .{ .node = .{ .kind = if (flag >= 2) .leaf else .ext } };
        var plen: usize = 0;
        if (flag & 1 == 1) {
            f.path[0] = hp[0] & 0x0f;
            plen = 1;
        } else if (hp[0] & 0x0f != 0) return error.BadTrieNode;
        for (hp[1..]) |b| {
            if (plen + 2 > key_nibbles) return error.BadTrieNode;
            f.path[plen] = b >> 4;
            f.path[plen + 1] = b & 0x0f;
            plen += 2;
        }
        f.node.path_len = @intCast(plen);
        if (flag >= 2) {
            const v = try items[1].bytes();
            if (v.len == 0) return error.BadTrieNode; // deleted keys are absent, never empty
            f.body = .{ .leaf = .{} };
            try t.setValue(f, v);
        } else {
            if (plen == 0) return error.BadTrieNode; // empty extension
            f.body = .{ .ext = (try t.childFrom(items[1])) orelse return error.BadTrieNode };
        }
    }

    /// Fast path for the common witness node: a branch whose 16 children are
    /// each empty (0x80), a hash (0xa0 + 32 bytes) or a short embedded list,
    /// followed by an empty value. Returns false (having allocated nothing) for
    /// anything else, which then takes the generic, fully checked decode in
    /// `fill`; every node accepted here decodes identically there.
    fn fillBranch(t: *Trie, f: *Full, p: []const u8) NodeError!bool {
        var off: [16]usize = undefined;
        var pos: usize = 0;
        for (&off) |*o| {
            if (pos >= p.len) return false;
            o.* = pos;
            const b = p[pos];
            if (b == 0x80) {
                pos += 1;
            } else if (b == 0xa0) {
                pos += 33;
            } else if (b >= 0xc0 and b <= 0xc0 + 30) { // embedded: < 32 bytes in all
                pos += 1 + @as(usize, b - 0xc0);
            } else return false;
        }
        if (pos + 1 != p.len or p[pos] != 0x80) return false;
        f.* = .{ .node = .{ .kind = .branch }, .body = .{ .branch = @splat(null) } };
        var live: usize = 0;
        for (off, 0..) |o, i| {
            const b = p[o];
            if (b == 0x80) continue;
            live += 1;
            f.body.branch[i] = if (b == 0xa0)
                try t.hashedNode(p[o + 1 ..][0..32].*)
            else
                try t.childFrom(.{ .kind = .list, .payload = p[o + 1 ..][0 .. b - 0xc0], .raw = p[o..][0 .. 1 + @as(usize, b - 0xc0)] });
        }
        if (live < 2) return error.BadTrieNode; // non-canonical: would be collapsed
        return true;
    }

    fn setPath(f: *Full, path: []const u8) void {
        var tmp: [key_nibbles]u8 = undefined;
        @memcpy(tmp[0..path.len], path);
        @memcpy(f.path[0..path.len], tmp[0..path.len]);
        f.node.path_len = @intCast(path.len);
    }

    fn prependPath(f: *Full, prefix: []const u8) void {
        var tmp: [key_nibbles]u8 = undefined;
        @memcpy(tmp[0..prefix.len], prefix);
        @memcpy(tmp[prefix.len..][0..f.node.path_len], f.pathSlice());
        setPath(f, tmp[0 .. prefix.len + f.node.path_len]);
    }

    fn nibbles(key: *const Hash) [key_nibbles]u8 {
        var out: [key_nibbles]u8 = undefined;
        for (key, 0..) |b, i| {
            out[2 * i] = b >> 4;
            out[2 * i + 1] = b & 0x0f;
        }
        return out;
    }

    /// Value at `key`, or null if the trie proves it absent. A partial trie
    /// expands the nodes on the path (kept, clean: a later `put`/`delete` on
    /// the same path reuses them, and the root hash is unchanged); a node the
    /// map lacks is `error.MissingTrieNode` (the trie stays valid). The slice is
    /// valid until the trie is next modified.
    pub fn get(t: *Trie, key: *const Hash) NodeError!?[]const u8 {
        const path = nibbles(key);
        var cur = try t.expand(t.root orelse return null);
        t.root = cur;
        var pos: usize = 0;
        while (true) {
            const f = Full.of(cur);
            if (!fits(f, key_nibbles - pos)) return error.BadTrieNode;
            switch (cur.kind) {
                .branch => {
                    const i = path[pos];
                    pos += 1;
                    const c = try t.expand(f.body.branch[i] orelse return null);
                    f.body.branch[i] = c;
                    cur = c;
                },
                .ext => {
                    const p = f.pathSlice();
                    if (pos + p.len > key_nibbles or !std.mem.eql(u8, path[pos..][0..p.len], p)) return null;
                    pos += p.len;
                    const c = try t.expand(f.body.ext);
                    f.body.ext = c;
                    cur = c;
                },
                .leaf => return if (std.mem.eql(u8, path[pos..], f.pathSlice())) f.value() else null,
                .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"), // expanded above
            }
        }
    }

    /// Whether node `f`, reached with `rem` key nibbles left, can hold them: a
    /// leaf holds exactly the rest, an extension leaves at least one nibble for
    /// the branch below it, a branch consumes one. Nodes built here always fit;
    /// a witness node that does not is malformed (`fill` cannot check depth).
    /// Every walk checks this before indexing the path (found by zest-fuzz `mpt`:
    /// a grafted subtree panicked in `insert` and `remove`).
    fn fits(f: *const Full, rem: usize) bool {
        return switch (f.node.kind) {
            .leaf => f.node.path_len == rem,
            .ext => f.node.path_len < rem,
            .branch => rem > 0,
            .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"),
        };
    }

    /// Insert or replace. `value` must be non-empty (use `delete` to remove).
    pub fn put(t: *Trie, key: *const Hash, value: []const u8) !void {
        std.debug.assert(value.len > 0);
        last_missing.key = key.*;
        last_missing.delete = false;
        const path = nibbles(key);
        t.root = try t.insert(t.root, &path, value);
    }

    /// Ext node `path` over `br`, or `br` itself for an empty path.
    fn wrap(t: *Trie, path: []const u8, br: *Full) Allocator.Error!*Node {
        if (path.len == 0) return &br.node;
        const e = try t.newFull(.ext, path);
        e.body = .{ .ext = &br.node };
        return &e.node;
    }

    fn insert(t: *Trie, node: ?*Node, path: []const u8, value: []const u8) !*Node {
        const n = try t.expand(node orelse {
            t.count += 1;
            return t.newLeaf(path, value);
        });
        const f = Full.of(n);
        if (!fits(f, path.len)) return error.BadTrieNode;
        n.dirty = true;
        switch (n.kind) {
            .leaf => {
                const np = f.pathSlice();
                const common = std.mem.indexOfDiff(u8, np, path) orelse {
                    // Same key: replace the value.
                    try t.setValue(f, value);
                    return n;
                };
                const br = try t.newFull(.branch, "");
                const old_nib = np[common];
                setPath(f, np[common + 1 ..]);
                br.body.branch[old_nib] = n;
                br.body.branch[path[common]] = try t.newLeaf(path[common + 1 ..], value);
                t.count += 1;
                return t.wrap(path[0..common], br);
            },
            .ext => {
                const np = f.pathSlice();
                const common = std.mem.indexOfDiff(u8, np, path[0..np.len]) orelse {
                    f.body.ext = try t.insert(f.body.ext, path[np.len..], value);
                    return n;
                };
                const br = try t.newFull(.branch, "");
                const old_nib = np[common];
                if (np.len - common - 1 == 0) {
                    // The extension is consumed entirely; its child hangs off the branch.
                    br.body.branch[old_nib] = f.body.ext;
                    t.freeFull(f);
                } else {
                    setPath(f, np[common + 1 ..]);
                    br.body.branch[old_nib] = n;
                }
                br.body.branch[path[common]] = try t.newLeaf(path[common + 1 ..], value);
                t.count += 1;
                return t.wrap(path[0..common], br);
            },
            .branch => {
                const nib = path[0];
                f.body.branch[nib] = try t.insert(f.body.branch[nib], path[1..], value);
                return n;
            },
            .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"), // expanded above
        }
    }

    /// Remove `key` if present.
    pub fn delete(t: *Trie, key: *const Hash) !void {
        last_missing.key = key.*;
        last_missing.delete = true;
        const path = nibbles(key);
        const r = try t.remove(t.root, &path);
        t.root = r.node; // may be an expanded copy even when unchanged
        if (r.changed) t.count -|= 1;
    }

    /// `node` is the subtree to store in the parent (always: expansion may have
    /// replaced the old pointer even when nothing was removed).
    const Removed = struct { node: ?*Node, changed: bool };

    fn remove(t: *Trie, node: ?*Node, path: []const u8) !Removed {
        const n = try t.expand(node orelse return .{ .node = null, .changed = false });
        const f = Full.of(n);
        if (!fits(f, path.len)) return error.BadTrieNode;
        switch (n.kind) {
            .leaf => {
                if (!std.mem.eql(u8, f.pathSlice(), path)) return .{ .node = n, .changed = false };
                t.freeFull(f);
                return .{ .node = null, .changed = true };
            },
            .ext => {
                const np = f.pathSlice();
                if (!std.mem.startsWith(u8, path, np)) return .{ .node = n, .changed = false };
                // An extension sits on a branch; anything else (a malformed
                // witness) could vanish below and leave the extension empty.
                const child = try t.expand(f.body.ext);
                f.body.ext = child;
                if (child.kind != .branch) return error.BadTrieNode;
                const r = try t.remove(child, path[np.len..]);
                f.body.ext = must(r.node, "extension child after a removal"); // a branch with ≥2 children never vanishes
                if (!r.changed) return .{ .node = n, .changed = false };
                const c = must(r.node, "child after a removal"); // the child branch or what it collapsed into: expanded
                switch (c.kind) {
                    .leaf, .ext => {
                        // Merge this extension's path into the collapsed child.
                        prependPath(Full.of(c), np);
                        c.dirty = true;
                        t.freeFull(f);
                        return .{ .node = c, .changed = true };
                    },
                    .branch => {
                        n.dirty = true;
                        return .{ .node = n, .changed = true };
                    },
                    .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"),
                }
            },
            .branch => {
                const nib = path[0];
                // If this removal will leave a single child, expand that survivor
                // *before* anything is freed: a missing witness node then leaves
                // the trie unchanged. Only a leaf child can vanish (branches keep
                // ≥2 children, extensions sit above branches).
                if (f.body.branch[nib]) |c0| {
                    const c = try t.expand(c0);
                    f.body.branch[nib] = c;
                    if (c.kind == .leaf and std.mem.eql(u8, Full.of(c).pathSlice(), path[1..])) {
                        var live: usize = 0;
                        var other: usize = 0;
                        for (f.body.branch, 0..) |x, i| if (x != null) {
                            live += 1;
                            if (i != nib) other = i;
                        };
                        if (live == 2) {
                            const s = try t.expand(must(f.body.branch[other], "the branch's other child"));
                            f.body.branch[other] = s;
                            // The survivor absorbs this branch's nibble: it must fit.
                            if (!fits(Full.of(s), path.len - 1)) return error.BadTrieNode;
                        }
                    }
                }
                const r = try t.remove(f.body.branch[nib], path[1..]);
                f.body.branch[nib] = r.node;
                if (!r.changed) return .{ .node = n, .changed = false };
                n.dirty = true;
                var live: usize = 0;
                var last: usize = 0;
                for (f.body.branch, 0..) |c, i| if (c != null) {
                    live += 1;
                    last = i;
                };
                if (live >= 2) return .{ .node = n, .changed = true };
                // Collapse a single-child branch. The survivor's kind decides the
                // shape, so an unexpanded sibling must be expanded (witnesses carry it).
                const c = must(f.body.branch[last], "the branch's last child");
                std.debug.assert(c.kind != .hashed); // expanded before the removal
                const prefix = [_]u8{@intCast(last)};
                switch (c.kind) {
                    .leaf, .ext => {
                        prependPath(Full.of(c), &prefix);
                        c.dirty = true;
                        t.freeFull(f);
                        return .{ .node = c, .changed = true };
                    },
                    .branch => {
                        const e = try t.newFull(.ext, &prefix);
                        e.body = .{ .ext = c };
                        t.freeFull(f);
                        return .{ .node = &e.node, .changed = true };
                    },
                    .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"),
                }
            },
            .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"), // expanded above
        }
    }

    /// Root hash; re-hashes only dirty nodes.
    /// Add every node whose reference is a hash to `out`, keyed by that hash
    /// (e.g. to build a test witness for `fromRoot`). Unexpanded subtrees are
    /// skipped; their nodes must already be known to the consumer.
    pub fn exportNodes(t: *Trie, out: *NodeMap, ar: Allocator) !void {
        _ = try t.rootHash();
        if (t.root) |r| try t.exportFrom(r, out, ar);
    }

    fn exportFrom(t: *Trie, n: *Node, out: *NodeMap, ar: Allocator) !void {
        if (n.kind == .hashed) return;
        // A clean node expanded from a witness keeps its embedded children
        // dirty (their refs are never needed for its own hash): compute them
        // before reading `cached` (found by zest-fuzz `mpt`).
        _ = try t.refOf(n);
        const f = Full.of(n);
        switch (n.kind) {
            .leaf, .hashed => {},
            .ext => try t.exportFrom(f.body.ext, out, ar),
            .branch => for (f.body.branch) |c| if (c) |x| try t.exportFrom(x, out, ar),
        }
        if (!n.cached.is_hash) return;
        var buf: [stack_enc]u8 = undefined;
        try out.put(ar, n.cached.buf, try ar.dupe(u8, try t.encode(f, &buf)));
    }

    /// Merkle proof of `key` (EIP-1186, geth `Trie.Prove`): the RLP of every
    /// node on the path from the root towards `key`, root first, keeping only
    /// nodes referenced by hash (embedded < 32-byte nodes are inside their
    /// parent) plus the root itself even when it is shorter. For an absent key
    /// the walk stops where the path leaves the trie: the nodes up to there are
    /// the exclusion proof. An empty trie proves everything absent with no
    /// nodes. A partial trie expands the path (`error.MissingTrieNode` if a node
    /// is unknown). Encodings are allocated with `ar`.
    pub fn prove(t: *Trie, key: *const Hash, ar: Allocator, out: *std.ArrayList([]const u8)) NodeError!void {
        _ = try t.rootHash();
        const path = nibbles(key);
        var cur = try t.expand(t.root orelse return);
        t.root = cur;
        var pos: usize = 0;
        var first = true;
        while (true) {
            const f = Full.of(cur);
            if (!fits(f, key_nibbles - pos)) return error.BadTrieNode;
            // Children's refs first: a clean node expanded from a witness keeps its
            // embedded children dirty (see `exportFrom`).
            switch (cur.kind) {
                .leaf => {},
                .ext => _ = try t.refOf(f.body.ext),
                .branch => for (f.body.branch) |c| if (c) |x| {
                    _ = try t.refOf(x);
                },
                .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"),
            }
            const ref = try t.refOf(cur);
            if (first or ref.is_hash) {
                var buf: [stack_enc]u8 = undefined;
                try out.append(ar, try ar.dupe(u8, try t.encode(f, &buf)));
            }
            first = false;
            switch (cur.kind) {
                .branch => {
                    const i = path[pos];
                    pos += 1;
                    const c = try t.expand(f.body.branch[i] orelse return);
                    f.body.branch[i] = c;
                    cur = c;
                },
                .ext => {
                    const p = f.pathSlice();
                    if (!std.mem.eql(u8, path[pos..][0..p.len], p)) return;
                    pos += p.len;
                    const c = try t.expand(f.body.ext);
                    f.body.ext = c;
                    cur = c;
                },
                .leaf => return,
                .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"),
            }
        }
    }

    pub fn rootHash(t: *Trie) !Hash {
        const r = t.root orelse return trie.empty_root;
        const ref = try t.refOf(r);
        if (ref.is_hash) return ref.buf;
        // A root shorter than 32 bytes is still hashed.
        return trie.keccak(ref.buf[0..ref.len]);
    }

    fn refOf(t: *Trie, n: *Node) Allocator.Error!NodeRef {
        if (!n.dirty) return n.cached;
        t.pend.clearRetainingCapacity();
        try t.hashPending(try t.collect(t, n));
        return n.cached;
    }

    /// Bring the roots of all `tries` up to date in one pass, so the dirty
    /// nodes of many small tries (a block's storage tries) share 4-way hash
    /// groups. Afterwards `rootHash` of each is a cache hit.
    pub fn hashRoots(tries: []const *Trie) Allocator.Error!void {
        if (tries.len == 0) return;
        const d = tries[0]; // owns the pass's scratch lists
        d.pend.clearRetainingCapacity();
        var max_h: u8 = 0;
        for (tries) |t| if (t.root) |r| if (r.dirty) {
            max_h = @max(max_h, try d.collect(t, r));
        };
        try d.hashPending(max_h);
    }

    /// Re-hash the dirty nodes in `pend`, level by level: a node's height is
    /// 1 + the largest height of its dirty children (dirty leaves and nodes
    /// with only clean children are 0), so all nodes of one height are
    /// independent and go through `keccak.keccakMany` together (4-way SIMD).
    fn hashPending(d: *Trie, max_h: u8) Allocator.Error!void {
        // Counting sort by height.
        var start: [max_height + 2]u32 = @splat(0);
        for (d.pend.items) |p| start[p.h + 1] += 1;
        for (1..@as(usize, max_h) + 2) |h| start[h] += start[h - 1];
        try d.order.resize(d.gpa, d.pend.items.len);
        const order = d.order.items;
        for (d.pend.items) |p| {
            order[start[p.h]] = p;
            start[p.h] += 1;
        }
        // `start[h]` is now the end of height h.
        var i: usize = 0;
        for (0..@as(usize, max_h) + 1) |h| {
            const end = start[h];
            while (i < end) {
                const m = @min(end - i, hash_batch);
                try hashLevel(order[i..][0..m]);
                i += m;
            }
        }
    }

    /// Appends the dirty subtree under `n` (dirty, in trie `t`) to `d.pend`; returns `n`'s height.
    fn collect(d: *Trie, t: *Trie, n: *Node) Allocator.Error!u8 {
        const f = Full.of(n);
        var h: u8 = 0;
        switch (n.kind) {
            .leaf => {},
            .ext => if (f.body.ext.dirty) {
                h = try d.collect(t, f.body.ext) + 1;
            },
            .branch => for (f.body.branch) |c| if (c) |x| if (x.dirty) {
                h = @max(h, try d.collect(t, x) + 1);
            },
            .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"), // never dirty
        }
        try d.pend.append(d.gpa, .{ .n = n, .t = t, .h = h });
        return h;
    }

    /// Encode and hash independent dirty nodes whose children are all clean.
    fn hashLevel(nodes: []const Pending) Allocator.Error!void {
        var bufs: [hash_batch][stack_enc]u8 = undefined;
        var ins: [hash_batch][]const u8 = undefined;
        var which: [hash_batch]*Node = undefined;
        var outs: [hash_batch]Hash = undefined;
        var m: usize = 0;
        for (nodes, 0..) |p, k| {
            const n = p.n;
            const enc = try p.t.encode(Full.of(n), &bufs[k]);
            // Embedded refs need no hash; an oversized leaf lives in its trie's
            // `scratch` (reused by the next encode), so hash it right away.
            if (enc.len < 32 or enc.ptr != @as([*]const u8, &bufs[k])) {
                n.cached = NodeRef.of(enc);
                n.dirty = false;
                continue;
            }
            ins[m] = enc;
            which[m] = n;
            m += 1;
        }
        keccak.keccakMany(ins[0..m], outs[0..m]);
        for (which[0..m], outs[0..m]) |n, h| {
            n.cached = .{ .len = 32, .is_hash = true, .buf = h };
            n.dirty = false;
        }
    }

    /// RLP of `f`; children must be clean. Uses `buf` when it fits, else `scratch`.
    fn encode(t: *Trie, f: *const Full, buf: *[stack_enc]u8) Allocator.Error![]const u8 {
        switch (f.node.kind) {
            .leaf, .ext => {
                var hp: [33]u8 = undefined;
                const hp_len = trie.hexPrefix(&hp, f.pathSlice(), f.node.kind == .leaf);
                const second_len = if (f.node.kind == .leaf) rlp.bytesLen(f.value()) else f.body.ext.cached.encodedLen();
                const payload = rlp.bytesLen(hp[0..hp_len]) + second_len;
                const total = rlp.headerLen(payload) + payload;
                const out: []u8 = if (total <= buf.len) buf[0..total] else blk: {
                    try t.scratch.resize(t.gpa, total);
                    break :blk t.scratch.items;
                };
                var o = rlp.writeHeader(out, 0xc0, payload);
                o += putBytes(out[o..], hp[0..hp_len]);
                if (f.node.kind == .leaf) {
                    o += putBytes(out[o..], f.value());
                } else {
                    o += putRef(out[o..], &f.body.ext.cached);
                }
                std.debug.assert(o == total);
                return out;
            },
            .branch => {
                var payload: usize = 1; // empty value slot
                for (f.body.branch) |c| payload += if (c) |x| x.cached.encodedLen() else 1;
                var o = rlp.writeHeader(buf, 0xc0, payload);
                for (f.body.branch) |c| {
                    if (c) |x| {
                        o += putRef(buf[o..], &x.cached);
                    } else {
                        buf[o] = 0x80;
                        o += 1;
                    }
                }
                buf[o] = 0x80;
                return buf[0 .. o + 1];
            },
            .hashed => @panic("zest invariant violated: hashed trie node where an expanded one is required"),
        }
    }

    fn putBytes(out: []u8, b: []const u8) usize {
        if (b.len == 1 and b[0] < 0x80) {
            out[0] = b[0];
            return 1;
        }
        const h = rlp.writeHeader(out, 0x80, b.len);
        @memcpy(out[h..][0..b.len], b);
        return h + b.len;
    }

    fn putRef(out: []u8, r: *const NodeRef) usize {
        if (r.is_hash) {
            out[0] = 0xa0;
            out[1..33].* = r.buf;
            return 33;
        }
        @memcpy(out[0..r.len], r.buf[0..r.len]);
        return r.len;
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

/// Test helper: every node of `t` whose reference is a hash, keyed by that hash
/// (the trie must be clean, i.e. `rootHash` called). Returns the number of
/// embedded (< 32 byte) nodes seen.
fn exportNodes(t: *Trie, n: *Node, out: *NodeMap, ar: Allocator) !usize {
    if (n.kind == .hashed) return 0;
    const f = Full.of(n);
    var embedded: usize = 0;
    switch (n.kind) {
        .leaf, .hashed => {},
        .ext => embedded += try exportNodes(t, f.body.ext, out, ar),
        .branch => for (f.body.branch) |c| if (c) |x| {
            embedded += try exportNodes(t, x, out, ar);
        },
    }
    var buf: [stack_enc]u8 = undefined;
    const enc = try t.encode(f, &buf);
    const ref = NodeRef.of(enc);
    // The cached ref matches a fresh encoding (bytes past `len` are undefined).
    try testing.expectEqual(ref.is_hash, n.cached.is_hash);
    try testing.expectEqualSlices(u8, ref.buf[0..ref.len], n.cached.buf[0..n.cached.len]);
    if (ref.is_hash) try out.put(ar, ref.buf, try ar.dupe(u8, enc)) else embedded += 1;
    return embedded;
}

test "partial trie (fromRoot + lazy expansion) tracks the full trie" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0x7e57);
    const rnd = prng.random();

    for (0..24) |round| {
        // Build a full trie, export its nodes, then mirror every update on a partial copy.
        var full = Trie.init(gpa);
        defer full.deinit();
        // Rounds 0,1 (mod 4): keys differ early (hashed nodes everywhere).
        // Rounds 2,3: keys share a 29-byte prefix, so leaves and branches near
        // the bottom are small enough to be embedded in their parents.
        const deep = round % 4 >= 2;
        var keys: [400]Hash = undefined;
        for (&keys, 0..) |*k, i| {
            if (deep) {
                k.* = @splat(0x5a);
                rnd.bytes(k[29..32]);
                if (i % 4 == 0) k[29] = 0xcd;
            } else {
                k.* = @splat(0);
                rnd.bytes(k[0..3]);
                if (i % 4 == 0) k[0] = 0xcd; // shared prefixes → extensions
                k[31] = @intCast(i & 0xff);
            }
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
        const embedded = if (full.root) |r| try exportNodes(&full, r, &nodes, ar) else 0;
        if (deep and vlen == 2) try testing.expect(embedded > 50);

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

test "partial trie: get agrees with lookup, keeps the root, then updates match the full trie" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var full = Trie.init(gpa);
    defer full.deinit();
    var rnd = std.Random.DefaultPrng.init(7);
    var keys: [300]Hash = undefined;
    for (&keys, 0..) |*k, i| {
        rnd.random().bytes(k);
        if (i % 3 == 2) continue; // a third stay absent
        var v: [33]u8 = @splat(@intCast(i % 251 + 1));
        try full.put(k, v[0 .. 1 + i % 33]);
    }
    { // an extension node: two keys sharing 62 nibbles
        var a: Hash = @splat(0xab);
        try full.put(&a, "ext-a");
        a[31] = 0;
        try full.put(&a, "ext-b");
    }
    const root = try full.rootHash();
    var nodes: NodeMap = .empty;
    try full.exportNodes(&nodes, ar);
    var part = try Trie.fromRoot(gpa, root, &nodes);
    defer part.deinit();
    var probe = keys;
    probe[0] = @splat(0xab);
    probe[1] = @splat(0xab);
    probe[1][31] = 0;
    probe[2] = @splat(0xab);
    probe[2][31] = 1; // shares the extension, absent
    for (&probe) |*k| {
        const want = try lookup(&nodes, root, k);
        const got = try part.get(k);
        try testing.expectEqual(want == null, got == null);
        if (want) |w| try testing.expectEqualSlices(u8, w, got.?);
    }
    try testing.expectEqual(root, try part.rootHash()); // expansion keeps every hash
    for (keys[0..50]) |*k| {
        try full.put(k, "z");
        try part.put(k, "z");
    }
    try testing.expectEqual(try full.rootHash(), try part.rootHash());
    // A path through a node the map lacks: an error, never "absent".
    var empty: NodeMap = .empty;
    var bare = try Trie.fromRoot(gpa, root, &empty);
    defer bare.deinit();
    try testing.expectError(error.MissingTrieNode, bare.get(&keys[3]));
    try testing.expectEqual(root, try bare.rootHash());
}

test "partial trie: a delete that fails on a missing sibling leaves the trie unchanged" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    // Root branch: nibble 1 = leaf A, nibble 2 = extension "000" over a branch
    // of B1, B2. Deleting A collapses the root into that extension, which must
    // be expanded first.
    var a: Hash = @splat(0x11);
    var b1: Hash = @splat(0);
    var b2: Hash = @splat(0);
    b1[0] = 0x20;
    b2[0] = 0x20;
    b2[1] = 0x01;
    a[0] = 0x10;
    const v: [40]u8 = @splat(7);
    var full = Trie.init(gpa);
    defer full.deinit();
    for ([_]*const Hash{ &a, &b1, &b2 }) |k| try full.put(k, &v);
    const root0 = try full.rootHash();
    var nodes: NodeMap = .empty;
    _ = try exportNodes(&full, full.root.?, &nodes, ar);
    // The extension's hash: the only 2-item node with an extension flag.
    var ext_hash: ?Hash = null;
    var it = nodes.iterator();
    while (it.next()) |kv| {
        var l = try (try rlp.decode(kv.value_ptr.*)).list();
        if (try l.count() != 2) continue;
        if ((try (try l.next()).?.bytes())[0] >> 4 < 2) ext_hash = kv.key_ptr.*;
    }
    const ext_raw = nodes.fetchRemove(ext_hash.?).?.value;

    var part = try Trie.fromRoot(gpa, root0, &nodes);
    defer part.deinit();
    try testing.expectError(error.MissingTrieNode, part.delete(&a));
    try testing.expectEqual(root0, try part.rootHash());
    // With the node back, the same delete (and later updates) give the right roots.
    try nodes.put(ar, ext_hash.?, ext_raw);
    try full.delete(&a);
    try part.delete(&a);
    try testing.expectEqual(try full.rootHash(), try part.rootHash());
    try full.put(&a, "z");
    try part.put(&a, "z");
    try testing.expectEqual(try full.rootHash(), try part.rootHash());
}

test "partial trie: non-canonical witness nodes are rejected" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const h: Hash = @splat(0x42);
    var hashref: [33]u8 = undefined;
    hashref[0] = 0xa0;
    hashref[1..].* = h;
    var long_hp: [33]u8 = @splat(0x33);
    long_hp[0] = 0x20; // even leaf, 64 nibbles

    var cases: [7][]u8 = undefined;
    var b: std.ArrayList(u8) = .empty;
    // 1. A branch with a single child.
    try rlp.appendListHeader(&b, ar, 33 + 16);
    try b.appendSlice(ar, &hashref);
    for (0..16) |_| try b.append(ar, 0x80);
    cases[0] = try b.toOwnedSlice(ar);
    // 2. An extension with an empty path.
    try rlp.appendListHeader(&b, ar, 1 + 33);
    try b.append(ar, 0x00);
    try b.appendSlice(ar, &hashref);
    cases[1] = try b.toOwnedSlice(ar);
    // 3. A leaf with an empty value.
    try rlp.appendListHeader(&b, ar, 34 + 1);
    try rlp.appendBytes(&b, ar, &long_hp);
    try b.append(ar, 0x80);
    cases[2] = try b.toOwnedSlice(ar);
    // 4. A branch embedding a >= 32-byte node instead of referencing its hash.
    var leaf: std.ArrayList(u8) = .empty;
    long_hp[0] = 0x3f; // odd leaf, 63 nibbles
    long_hp[1..].* = @splat(0x33);
    try rlp.appendListHeader(&leaf, ar, 33 + 1);
    try rlp.appendBytes(&leaf, ar, long_hp[0..32]);
    try rlp.appendBytes(&leaf, ar, "\x01");
    try testing.expect(leaf.items.len >= 32);
    try rlp.appendListHeader(&b, ar, leaf.items.len + 33 + 15);
    try b.appendSlice(ar, leaf.items);
    try b.appendSlice(ar, &hashref);
    for (0..15) |_| try b.append(ar, 0x80);
    cases[3] = try b.toOwnedSlice(ar);
    // 5. A branch with a value.
    try rlp.appendListHeader(&b, ar, 33 * 2 + 14 + 2);
    try b.appendSlice(ar, &hashref);
    try b.appendSlice(ar, &hashref);
    for (0..14) |_| try b.append(ar, 0x80);
    try b.appendSlice(ar, &.{ 0x81, 0x99 });
    cases[4] = try b.toOwnedSlice(ar);
    // 6. A branch child that is neither empty, a 32-byte hash nor a list.
    try rlp.appendListHeader(&b, ar, 33 + 6 + 15);
    try b.appendSlice(ar, &hashref);
    try b.appendSlice(ar, &.{ 0x85, 1, 2, 3, 4, 5 });
    for (0..15) |_| try b.append(ar, 0x80);
    cases[5] = try b.toOwnedSlice(ar);
    // 7. A branch with a one-byte value.
    try rlp.appendListHeader(&b, ar, 33 * 2 + 14 + 1);
    try b.appendSlice(ar, &hashref);
    try b.appendSlice(ar, &hashref);
    for (0..14) |_| try b.append(ar, 0x80);
    try b.append(ar, 0x01);
    cases[6] = try b.toOwnedSlice(ar);

    for (cases) |raw| {
        var nodes: NodeMap = .empty;
        try nodes.put(ar, trie.keccak(raw), raw);
        var part = try Trie.fromRoot(gpa, trie.keccak(raw), &nodes);
        defer part.deinit();
        const k: Hash = @splat(0x01);
        try testing.expectError(error.BadTrieNode, part.put(&k, "x"));
    }
}

// --- Regression tests from zest-fuzz `mpt` (malformed but hash-linked witnesses) ---

/// RLP of a leaf / extension node over `path` (nibbles) with an already encoded second item.
fn testShort(ar: Allocator, path: []const u8, is_leaf: bool, second_rlp: []const u8) ![]u8 {
    var hp: [33]u8 = undefined;
    const n = trie.hexPrefix(&hp, path, is_leaf);
    var b: std.ArrayList(u8) = .empty;
    try rlp.appendListHeader(&b, ar, rlp.bytesLen(hp[0..n]) + second_rlp.len);
    try rlp.appendBytes(&b, ar, hp[0..n]);
    try b.appendSlice(ar, second_rlp);
    return b.items;
}

fn testLeaf(ar: Allocator, path: []const u8, value: []const u8) ![]u8 {
    var v: std.ArrayList(u8) = .empty;
    try rlp.appendBytes(&v, ar, value);
    return testShort(ar, path, true, v.items);
}

/// A branch with hash children at the given nibbles; returns its RLP.
fn testBranch(ar: Allocator, kids: []const struct { u4, Hash }) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    try rlp.appendListHeader(&b, ar, 17 + 32 * kids.len);
    for (0..16) |i| {
        var found: ?Hash = null;
        for (kids) |k| {
            if (k[0] == i) found = k[1];
        }
        if (found) |h| {
            try b.append(ar, 0xa0);
            try b.appendSlice(ar, &h);
        } else try b.append(ar, 0x80);
    }
    try b.append(ar, 0x80);
    return b.items;
}

fn hashRef(ar: Allocator, h: Hash) ![]u8 {
    const r = try ar.alloc(u8, 33);
    r[0] = 0xa0;
    r[1..33].* = h;
    return r;
}

test "partial trie: nodes at the wrong depth are BadTrieNode, never a panic" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const v: [40]u8 = @splat(7);
    var nodes: NodeMap = .empty;
    var path: [64]u8 = undefined;
    for (&path, 0..) |*p, i| p.* = @intCast((i * 7) % 16);

    // 1. A 64-nibble leaf (a root-level leaf) grafted one level down: under the
    //    root branch only 63 nibbles remain. Was: index out of bounds in `insert`.
    const leaf64 = try testLeaf(ar, &path, &v);
    const other = try testLeaf(ar, path[1..], &v);
    const root1 = try testBranch(ar, &.{ .{ 3, trie.keccak(leaf64) }, .{ 9, trie.keccak(other) } });
    for ([_][]const u8{ leaf64, other, root1 }) |n| try nodes.put(ar, trie.keccak(n), n);
    var key: Hash = undefined; // nibbles 3, path[0..63]
    key[0] = 0x30 | path[0];
    for (1..32) |i| key[i] = (path[2 * i - 1] << 4) | path[2 * i];
    {
        var t = try Trie.fromRoot(gpa, trie.keccak(root1), &nodes);
        defer t.deinit();
        try testing.expectError(error.BadTrieNode, t.put(&key, "x"));
        try testing.expectError(error.BadTrieNode, t.get(&key));
        try testing.expectError(error.BadTrieNode, t.delete(&key));
        try testing.expectError(error.BadTrieNode, lookup(&nodes, trie.keccak(root1), &key));
    }

    // 2. An extension over a leaf: deleting that leaf left the extension empty.
    //    Was: `r.node.?` on null in `remove`.
    const leaf62 = try testLeaf(ar, path[2..], &v);
    const ext = try testShort(ar, path[0..2], false, try hashRef(ar, trie.keccak(leaf62)));
    for ([_][]const u8{ leaf62, ext }) |n| try nodes.put(ar, trie.keccak(n), n);
    var key2: Hash = undefined;
    for (0..32) |i| key2[i] = (path[2 * i] << 4) | path[2 * i + 1];
    {
        var t = try Trie.fromRoot(gpa, trie.keccak(ext), &nodes);
        defer t.deinit();
        try testing.expectError(error.BadTrieNode, t.delete(&key2));
    }

    // 3. Deleting one child of a two-child branch collapses it into a survivor
    //    that is one nibble too long. Was: index out of bounds in `prependPath`.
    const a = try testLeaf(ar, path[1..], &v); // fits under nibble 1
    const s = try testLeaf(ar, &path, &v); // 64 nibbles under nibble 2: too long
    const root3 = try testBranch(ar, &.{ .{ 1, trie.keccak(a) }, .{ 2, trie.keccak(s) } });
    for ([_][]const u8{ a, s, root3 }) |n| try nodes.put(ar, trie.keccak(n), n);
    var key3: Hash = undefined; // nibble 1, path[1..64]
    key3[0] = 0x10 | path[1];
    for (1..32) |i| key3[i] = (path[2 * i] << 4) | path[2 * i + 1];
    {
        var t = try Trie.fromRoot(gpa, trie.keccak(root3), &nodes);
        defer t.deinit();
        try testing.expectError(error.BadTrieNode, t.delete(&key3));
        try testing.expectEqual(trie.keccak(root3), try t.rootHash()); // checked before any change
    }
}

test "partial trie: exportNodes after expanding nodes with embedded children" {
    // Expanding a witness node leaves its embedded children dirty (their refs
    // are not needed for its own, unchanged hash). exportNodes read their
    // undefined `cached` field (index out of bounds in safe builds, garbage keys
    // otherwise). Found by zest-fuzz `mpt`.
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var full = Trie.init(gpa);
    defer full.deinit();
    var keys: [64]Hash = undefined;
    for (&keys, 0..) |*k, i| {
        k.* = @splat(0x5a);
        k[30] = @intCast(i / 8);
        k[31] = @intCast(i % 8);
        try full.put(k, &.{ 1, @intCast(i) }); // tiny values: embedded leaves
    }
    const root = try full.rootHash();
    var nodes: NodeMap = .empty;
    try full.exportNodes(&nodes, ar);
    var part = try Trie.fromRoot(gpa, root, &nodes);
    defer part.deinit();
    for (keys[0..10]) |*k| _ = try part.get(k);
    var out: NodeMap = .empty;
    try part.exportNodes(&out, ar);
    try testing.expect(out.count() > 0);
    var it = out.iterator();
    while (it.next()) |kv| {
        try testing.expectEqual(trie.keccak(kv.value_ptr.*), kv.key_ptr.*);
        try testing.expectEqualSlices(u8, nodes.get(kv.key_ptr.*).?, kv.value_ptr.*);
    }
}

test "mpt: values longer than the inline capacity" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(7);
    const rnd = prng.random();
    var t = Trie.init(gpa);
    defer t.deinit();
    var keys: [64]Hash = undefined;
    var vals: [64][300]u8 = undefined;
    var lens: [64]usize = @splat(0);
    for (&keys) |*k| rnd.bytes(k);
    for (0..2000) |step| {
        const i = rnd.uintLessThan(usize, keys.len);
        if (rnd.uintLessThan(u8, 4) == 0) {
            try t.delete(&keys[i]);
            lens[i] = 0;
        } else {
            const len = 1 + rnd.uintLessThan(usize, 300);
            rnd.bytes(vals[i][0..len]);
            try t.put(&keys[i], vals[i][0..len]);
            lens[i] = len;
        }
        if (step % 50 == 0) {
            var entries: [64]trie.Entry = undefined;
            for (&entries, 0..) |*e, j| e.* = .{ .key = &keys[j], .value = vals[j][0..lens[j]] };
            try testing.expectEqual(try trie.root(gpa, &entries), try t.rootHash());
        }
    }
}

test "mpt: wide batched re-hash (many changes per root, embedded/hashed/oversized nodes mixed)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x62617463);
    const rnd = prng.random();
    var t = Trie.init(gpa);
    defer t.deinit();
    const n_keys = 600;
    const keys = try gpa.alloc(Hash, n_keys);
    defer gpa.free(keys);
    const vals = try gpa.alloc([1200]u8, n_keys);
    defer gpa.free(vals);
    var lens: [n_keys]usize = @splat(0);
    for (keys, 0..) |*k, i| {
        rnd.bytes(k);
        if (i % 4 == 0) k[0..2].* = .{ 0xab, 0xcd }; // shared prefixes: extensions + deep branches
    }
    for (0..40) |_| {
        // Between roots: up to 300 changes, values from 1 byte (embedded leaves)
        // to 1200 bytes (encodings beyond the stack buffer).
        for (0..rnd.uintAtMost(usize, 300)) |_| {
            const i = rnd.uintLessThan(usize, n_keys);
            if (rnd.uintLessThan(u8, 5) == 0) {
                try t.delete(&keys[i]);
                lens[i] = 0;
            } else {
                const len: usize = switch (rnd.uintLessThan(u8, 4)) {
                    0 => 1,
                    1 => 1 + rnd.uintLessThan(usize, 30),
                    2 => 30 + rnd.uintLessThan(usize, 110),
                    else => 1 + rnd.uintLessThan(usize, 1200),
                };
                rnd.bytes(vals[i][0..len]);
                try t.put(&keys[i], vals[i][0..len]);
                lens[i] = len;
            }
        }
        var entries: std.ArrayList(trie.Entry) = .empty;
        defer entries.deinit(gpa);
        for (keys, 0..) |*k, j| if (lens[j] != 0) try entries.append(gpa, .{ .key = k, .value = vals[j][0..lens[j]] });
        try testing.expectEqual(try trie.root(gpa, entries.items), try t.rootHash());
    }
}

test "mpt: deleted nodes are reused (pool memory stays bounded)" {
    const gpa = testing.allocator;
    var t = Trie.init(gpa);
    defer t.deinit();
    var k: Hash = @splat(0);
    const v: [8]u8 = @splat(9);
    var after_first: usize = 0;
    for (0..5) |cycle| {
        for (0..2000) |i| {
            std.mem.writeInt(u32, k[0..4], @truncate(i *% 2654435761), .big);
            try t.put(&k, &v);
        }
        _ = try t.rootHash();
        for (0..2000) |i| {
            std.mem.writeInt(u32, k[0..4], @truncate(i *% 2654435761), .big);
            try t.delete(&k);
        }
        try testing.expectEqual(trie.empty_root, try t.rootHash());
        var bytes: usize = 0;
        var c = t.chunks;
        while (c) |ch| : (c = ch.next) bytes += ch.words * 8;
        if (cycle == 0) after_first = bytes else try testing.expectEqual(after_first, bytes);
    }
}
