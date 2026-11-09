//! snap/1 serving (`p2p/snapserve.zig`) from a real disk store, tested two ways:
//!   1. zest's own snap sync driver (`sync/snap.zig` `Syncer`) syncs a state from a zest peer
//!      manager that listens on 127.0.0.1 and answers from `DiskServer` → the synced store's
//!      root (and every account / slot / code) equals the source;
//!   2. GetTrieNodes: a walk from the root that requests every hashed child by its path gets
//!      each node with the hash its parent references (account trie + a storage trie), paths
//!      that end inside an extension / leaf or are absent give nothing, and wrong roots get
//!      empty answers.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const statedb = @import("../db/statedb.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const keccak = @import("../keccak.zig").hash;
const p2p = @import("../p2p/p2p.zig");
const peers = p2p.peers;
const snapw = p2p.snap;
const snapserve = p2p.snapserve;
const testpeer = p2p.testpeer;
const snap = @import("snap.zig");

const Hash = [32]u8;

const Source = struct {
    keys: []Hash,
    accounts: []statedb.Account,
    slots: [][]statedb.SlotChange,
    codes: []?[]const u8,
};

fn lessHash(_: void, a: Hash, b: Hash) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

/// `n` accounts; every 7th has storage (1..40 slots, account 3 has 3,000), every 11th code.
fn buildSource(ar: Allocator, db: *statedb.Db, n: usize, seed: u64) !Source {
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();
    const keys = try ar.alloc(Hash, n);
    for (keys) |*k| rnd.bytes(k);
    std.mem.sort(Hash, keys, {}, lessHash);
    const accts = try ar.alloc(statedb.Account, n);
    const slots = try ar.alloc([]statedb.SlotChange, n);
    const codes = try ar.alloc(?[]const u8, n);
    const changes = try ar.alloc(statedb.AccountChange, n);
    for (keys, 0..) |k, i| {
        accts[i] = .{ .nonce = i, .balance = @as(u256, rnd.int(u64)) + 1 };
        codes[i] = null;
        if (i % 11 == 5) {
            const code = try std.fmt.allocPrint(ar, "code of account {d}", .{i});
            codes[i] = code;
            accts[i].code_hash = keccak(code);
        }
        slots[i] = &.{};
        if (i % 7 == 3) {
            const m: usize = if (i == 3) 3000 else 1 + rnd.uintLessThan(usize, 40);
            const sk = try ar.alloc(Hash, m);
            for (sk) |*x| rnd.bytes(x);
            std.mem.sort(Hash, sk, {}, lessHash);
            const sl = try ar.alloc(statedb.SlotChange, m);
            for (sl, sk) |*s, x| s.* = .{ .key = x, .value = @as(u256, rnd.int(u32)) + 1 };
            slots[i] = sl;
        }
        changes[i] = .{ .key = k, .account = accts[i], .slots = slots[i], .code = codes[i] };
    }
    _ = try db.apply(changes);
    try db.commitBlock(0, @splat(0xbb));
    return .{ .keys = keys, .accounts = accts, .slots = slots, .codes = codes };
}

fn openDb(gpa: Allocator, tmp: *std.testing.TmpDir, record_min: u64) !statedb.Db {
    var pbuf: [256]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
    return statedb.Db.open(gpa, path, .{ .record_min = record_min, .threads = 1 });
}

const FixedPivot = struct {
    p: snap.Pivot,
    fn f(ctx: *anyopaque, n: u32) ?snap.Pivot {
        _ = n;
        const self: *FixedPivot = @ptrCast(@alignCast(ctx));
        return self.p;
    }
};

test "snap serving: zest's snap sync driver syncs a disk state from a listening zest node, root exact" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var tmp_src = testing.tmpDir(.{});
    defer tmp_src.cleanup();
    var src = try openDb(gpa, &tmp_src, 8);
    defer src.close();
    const s = try buildSource(ar, &src, 2500, 41);
    const head = (try src.getHead()).?;
    src.abort(); // no write transaction left open: the server reads its own snapshots
    var ds: snapserve.DiskServer = .{ .db = &src };

    var chain = try testpeer.Chain.init(gpa, 10);
    defer chain.deinit();
    // The serving node: listens, offers snap/1, answers from the disk store.
    const server = try peers.Manager.init(gpa, io, .{ .net = chain.network(), .sk = @splat(0x5a), .allow_private = true, .listen = .{ .ip4 = .loopback(0) }, .inbound_throttle_ms = 0, .snap = true, .snap_server = ds.server(), .max_per_ip = 4 });
    defer server.deinit();
    // The syncing node dials it.
    var cfg: peers.Config = .{ .net = chain.network(), .sk = @splat(0x5b), .allow_private = true, .dial_interval_ms = 0, .dial_timeout_ms = 2000, .request_timeout_ms = 4000, .snap = true, .require_snap = true };
    cfg.redial_min_ms = 300;
    const m = try peers.Manager.init(gpa, io, cfg);
    defer m.deinit();
    _ = m.addCandidate(.{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = 0, .tcp = server.listen_port, .id = server.pubkey }, 1);

    var tmp_dst = testing.tmpDir(.{});
    defer tmp_dst.cleanup();
    var dst = try openDb(gpa, &tmp_dst, 8);
    defer dst.close();
    var fp: FixedPivot = .{ .p = .{ .number = 100, .hash = @splat(0xa1), .root = head.state_root } };
    // Small response budgets: many ranges, proofs at every edge, the 3,000-slot trie chunked.
    var sy = snap.Syncer.init(gpa, io, m, &dst, .{ .account_bytes = 6000, .storage_bytes = 4000, .code_batch = 16, .storage_batch = 16, .pivot_fn = .{ .ctx = &fp, .f = FixedPivot.f } });
    defer sy.deinit();
    sy.t0 = sy.nowMs();
    sy.initTasks();
    const deadline = sy.nowMs() + 60_000;
    try sy.download(deadline);
    const p = try sy.finish(deadline);
    try testing.expectEqual(head.state_root, p.root);
    const h = (try dst.getHead()).?;
    try testing.expectEqual(head.state_root, h.state_root);
    try testing.expectEqual(head.state_root, try dst.referenceRoot(gpa));
    for (s.keys, s.accounts, s.slots, s.codes) |*k, a, sl, code| {
        const got = (try dst.getAccount(k)).?;
        try testing.expectEqual(a.balance, got.balance);
        try testing.expectEqual(a.nonce, got.nonce);
        for (sl) |x| try testing.expectEqual(x.value, try dst.getStorage(k, &x.key));
        if (code) |c| try testing.expectEqualSlices(u8, c, (try dst.getCode(&a.code_hash)).?);
    }
    try testing.expectEqual(@as(u32, 0), sy.st.heal_rounds);
    try testing.expect(sy.st.account_reqs > 16 and sy.st.large_tries >= 1);
    try testing.expectEqual(@as(u64, 0), sy.st.bad);
    try testing.expect(server.stats.snap_served >= sy.st.account_reqs + sy.st.storage_reqs);
    try testing.expectEqual(@as(u32, 1), server.stats.inbound[@intFromEnum(peers.InboundOutcome.established)]);
    try testing.expectEqual(@as(u64, 0), ds.stats.unknown_root.load(.monotonic));
}

/// Children references of a trie node: (path suffix, hash) for every hashed child.
const Kid = struct { suffix: []const u8, hash: Hash };

fn hashedChildren(ar: Allocator, node: []const u8, out: *std.ArrayList(Kid)) !void {
    const top = try rlp.decode(node);
    var it = try top.list();
    const n = try it.count();
    if (n == 17) {
        for (0..16) |i| {
            const c = (try it.next()).?;
            if (c.kind == .bytes and c.payload.len == 32) try out.append(ar, .{ .suffix = try ar.dupe(u8, &.{@as(u8, @intCast(i))}), .hash = c.payload[0..32].* });
            if (c.kind == .list) return error.EmbeddedChild; // not in these tests (values ≥ 32 B or hashed)
        }
        return;
    }
    if (n != 2) return error.BadNode;
    const key = (try (try it.next()).?.bytes());
    const child = (try it.next()).?;
    const flag = key[0] >> 4;
    if (flag >= 2) return; // leaf
    var nib: std.ArrayList(u8) = .empty;
    if (flag == 1) try nib.append(ar, key[0] & 0x0f);
    for (key[1..]) |b| {
        try nib.append(ar, b >> 4);
        try nib.append(ar, b & 0x0f);
    }
    if (child.kind == .bytes and child.payload.len == 32) try out.append(ar, .{ .suffix = nib.items, .hash = child.payload[0..32].* });
}

const NodeCount = struct { nodes: usize = 0, inside_ext_checked: usize = 0 };

/// Walk the trie at `root` through GetTrieNodes-style lookups; every node's keccak must be the
/// reference its parent holds.
fn walk(ar: Allocator, db: *statedb.Db, t: anytype, storage: ?*const Hash, root: Hash) !NodeCount {
    var cnt: NodeCount = .{};
    const Item = struct { path: []const u8, hash: Hash };
    var stack: std.ArrayList(Item) = .empty;
    try stack.append(ar, .{ .path = "", .hash = root });
    while (stack.pop()) |x| {
        const node = (try db.nodeAtTxn(t, ar, storage, x.path)) orelse return error.MissingNode;
        try testing.expectEqual(x.hash, keccak(node));
        cnt.nodes += 1;
        var kids: std.ArrayList(Kid) = .empty;
        try hashedChildren(ar, node, &kids);
        for (kids.items) |k| {
            const p = try std.mem.concat(ar, u8, &.{ x.path, k.suffix });
            if (k.suffix.len > 1) {
                // An extension: every path strictly inside it holds no node.
                for (1..k.suffix.len) |j| try testing.expect((try db.nodeAtTxn(t, ar, storage, p[0 .. x.path.len + j])) == null);
                cnt.inside_ext_checked += 1;
            }
            try stack.append(ar, .{ .path = p, .hash = k.hash });
        }
    }
    return cnt;
}

test "snap serving: GetTrieNodes from the disk store returns every node of the account and a storage trie by path; absent / mid-extension paths nothing; foreign roots empty" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    for ([_]u64{ 1 << 40, 8, 2 }) |record_min| { // no records / some / nearly every branch recorded
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try openDb(gpa, &tmp, record_min);
        defer db.close();
        const s = try buildSource(ar, &db, 1200, 42);
        const head = (try db.getHead()).?;
        db.abort();
        const t = try db.env.begin(true);
        defer t.abort();
        const c1 = try walk(ar, &db, t, null, head.state_root);
        try testing.expect(c1.nodes > 1200 / 2);
        const big = &s.keys[3];
        const sr = (try statedb.decodeAccount((try t.get(db.acct, big)).?)).storage_root;
        const c2 = try walk(ar, &db, t, big, sr);
        try testing.expect(c2.nodes > 3000 / 2);
        // Absent: a 64-nibble path that is no key; a path below a leaf.
        var nib: [64]u8 = undefined;
        for (&nib, 0..) |*x, i| x.* = @intCast((s.keys[0][i / 2] >> @intCast(4 - 4 * (i % 2))) & 0x0f);
        nib[63] ^= 1;
        try testing.expect((try db.nodeAtTxn(t, ar, null, &nib)) == null);
        // Through the wire format: a request for the root and two absent paths under a wrong root.
        var ds: snapserve.DiskServer = .{ .db = &db };
        const root_path = try snapw.compactPath(ar, "");
        const sets = [_][]const []const u8{&.{root_path}};
        const q = try snapw.encodeRequest(ar, 7, .{ .trie_nodes = .{ .root = head.state_root, .paths = &sets, .bytes = 1 << 20 } });
        const a = (try ds.answer(gpa, snapw.Code.get_trie_nodes, q)).?;
        defer gpa.free(a.payload);
        const d = try snapw.decodeBytesResponse(ar, a.payload);
        try testing.expectEqual(@as(usize, 1), d.items.len);
        try testing.expectEqual(head.state_root, keccak(d.items[0]));
        const q2 = try snapw.encodeRequest(ar, 8, .{ .trie_nodes = .{ .root = @splat(0x33), .paths = &sets, .bytes = 1 << 20 } });
        const a2 = (try ds.answer(gpa, snapw.Code.get_trie_nodes, q2)).?;
        defer gpa.free(a2.payload);
        try testing.expectEqual(@as(usize, 0), (try snapw.decodeBytesResponse(ar, a2.payload)).items.len);
        try testing.expectEqual(@as(u64, 1), ds.stats.unknown_root.load(.monotonic));
        // geth semantics (hive devp2p snap): one entry per path, empty where no node starts —
        // a 56-byte path, an absent 64-nibble one — in request order; a storage set of an
        // unknown (short, left-padded) account gives no entries; the big trie's root by path.
        var long_path: [56]u8 = @splat(0x12);
        long_path[0] = 0x00;
        const absent = try snapw.compactPath(ar, &nib);
        const big_path_set = [_][]const u8{ big, root_path };
        const sets3 = [_][]const []const u8{ &.{&long_path}, &.{ "abc", root_path }, &.{absent}, &big_path_set, &.{root_path} };
        const q3 = try snapw.encodeRequest(ar, 9, .{ .trie_nodes = .{ .root = head.state_root, .paths = &sets3, .bytes = 1 << 20 } });
        const a3 = (try ds.answer(gpa, snapw.Code.get_trie_nodes, q3)).?;
        defer gpa.free(a3.payload);
        const d3 = try snapw.decodeBytesResponse(ar, a3.payload);
        try testing.expectEqual(@as(usize, 4), d3.items.len);
        try testing.expectEqual(@as(usize, 0), d3.items[0].len);
        try testing.expectEqual(@as(usize, 0), d3.items[1].len);
        try testing.expectEqual(sr, keccak(d3.items[2]));
        try testing.expectEqual(head.state_root, keccak(d3.items[3]));
        // Malformed: an empty path set.
        const bad_sets = [_][]const []const u8{ &.{}, &.{root_path} };
        const q4 = try snapw.encodeRequest(ar, 10, .{ .trie_nodes = .{ .root = head.state_root, .paths = &bad_sets, .bytes = 1 << 20 } });
        try testing.expectError(error.BadRequest, ds.answer(gpa, snapw.Code.get_trie_nodes, q4));
    }
}
