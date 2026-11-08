//! Tests of `handoff.zig`: a real chain (one BLOCKHASH-dependent tx per block, built with
//! `chain/builder.zig`) served by scripted loopback peers that also serve its state at two
//! pivots over snap/1: snap (the pivot moves → healing) → hand-off → pipeline → follow the
//! growing head, with restarts; plus the mutations (no ancestors, no root check).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const handoff = @import("handoff.zig");
const p2p = @import("../p2p/p2p.zig");
const peers = p2p.peers;
const snapw = p2p.snap;
const testpeer = p2p.testpeer;
const rlp = @import("../rlp.zig");
const blk = @import("../chain/block.zig");
const builder = @import("../chain/builder.zig");
const pool = @import("../chain/pool.zig");
const txdec = @import("../chain/tx.zig");
const spec_mod = @import("../chain/spec.zig");
const State = @import("../evm/state.zig").State;
const Tree = @import("../chain/tree.zig").Tree;
const statedb = @import("../db/statedb.zig");
const chaindb = @import("../db/chaindb.zig");
const snapshot = @import("../db/snapshot.zig");
const snap = @import("snap.zig");
const pipeline = @import("pipeline.zig");
const download = @import("download.zig");
const P = @import("../primitives.zig");
const Hash = [32]u8;

const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
const test_spec: spec_mod.ChainSpec = .{ .chain_id = 1, .forks = &osaka_only };

/// [N] = BLOCKHASH(N − 1 − (7N mod 256)); [N + 2^16] = BLOCKHASH(N − 256): every block reads
/// the oldest hash of its window, so pivot + 1 needs pivot − 255.
const blockhash_code = "6101006007430206600101430340435561010043034062010000430155" ++ "00";
const interp = @import("../evm/interpreter.zig");
const pivot0: u64 = 294;
const pivot_n: u64 = 300;
const tip_a: u64 = 320;
const tip_b: u64 = 340;

const TChain = struct {
    arena: std.heap.ArenaAllocator,
    headers: []blk.Header,
    rlps: [][]const u8,
    r69: [][]const u8,
    r68: [][]const u8,
    /// snap server states at pivot0 and pivot_n.
    states: [2]*const snap.TState,

    fn tstateOf(ar: Allocator, st: *State) !*snap.TState {
        const n = st.accounts.count();
        const s = try ar.create(snap.TState);
        s.* = .{ .keys = try ar.alloc(Hash, n), .accounts = try ar.alloc(snapw.Account, n), .leaves = try ar.alloc([]const u8, n), .storage = try ar.alloc(?*snap.TStorage, n), .nodes = .empty, .root = undefined };
        const Ent = struct { key: Hash, addr: P.Address };
        const ents = try ar.alloc(Ent, n);
        var it = st.accounts.iterator();
        var i: usize = 0;
        while (it.next()) |e| : (i += 1) ents[i] = .{ .key = P.keccak(e.key_ptr), .addr = e.key_ptr.* };
        std.mem.sort(Ent, ents, {}, struct {
            fn f(_: void, a: Ent, b: Ent) bool {
                return std.mem.order(u8, &a.key, &b.key) == .lt;
            }
        }.f);
        for (ents, 0..) |e, k| {
            const a = st.accounts.getPtr(e.addr).?;
            s.keys[k] = e.key;
            var acc: snapw.Account = .{ .nonce = a.nonce, .balance = a.balance, .code_hash = a.code_hash };
            s.storage[k] = null;
            if (a.storage.count() > 0) {
                const m = a.storage.count();
                const Sl = struct { key: Hash, v: u256 };
                const sl = try ar.alloc(Sl, m);
                var si = a.storage.iterator();
                var j: usize = 0;
                while (si.next()) |x| : (j += 1) {
                    var kb: [32]u8 = undefined;
                    std.mem.writeInt(u256, &kb, x.key_ptr.*, .big);
                    sl[j] = .{ .key = P.keccak(&kb), .v = x.value_ptr.* };
                }
                std.mem.sort(Sl, sl, {}, struct {
                    fn f(_: void, x: Sl, y: Sl) bool {
                        return std.mem.order(u8, &x.key, &y.key) == .lt;
                    }
                }.f);
                const ks = try ar.alloc(Hash, m);
                const vs = try ar.alloc([]const u8, m);
                for (sl, ks, vs) |x, *kk, *vv| {
                    kk.* = x.key;
                    var b: std.ArrayList(u8) = .empty;
                    try rlp.appendUint(&b, ar, x.v);
                    vv.* = b.items;
                }
                const sto = try snap.TState.storageTrie(ar, ks, vs);
                s.storage[k] = sto;
                acc.storage_root = sto.root;
            }
            if (a.code.len > 0) try s.codes.put(ar, a.code_hash, try ar.dupe(u8, a.code));
            s.accounts[k] = acc;
        }
        try s.rebuild(ar);
        return s;
    }

    /// Blocks 1..n; from `fork_at` on another branch (different prev_randao: other hashes,
    /// same txs).
    fn init(n: u64, fork_at: ?u64) !TChain {
        const gpa = testing.allocator;
        var c: TChain = .{ .arena = .init(gpa), .headers = undefined, .rlps = undefined, .r69 = undefined, .r68 = undefined, .states = undefined };
        errdefer c.arena.deinit();
        const ar = c.arena.allocator();
        const sk: [32]u8 = @splat(0x5e);
        const sender = try pool.testAddress(&sk);
        // 1,500 idle funded accounts (a state big enough for many ranges); the BLOCKHASH
        // contract is deployed by block 1's tx (sender nonce 0), called by every later block.
        const funded = try ar.alloc(P.Address, 1501);
        funded[0] = sender;
        for (funded[1..], 0..) |*f, i| {
            var seed: [8]u8 = undefined;
            std.mem.writeInt(u64, &seed, i, .big);
            f.* = P.keccak(&seed)[0..20].*;
        }
        var bc: builder.Chain = undefined;
        try builder.testChain(&bc, ar, funded);
        defer bc.st.deinit();
        const runtime = try ar.alloc(u8, blockhash_code.len / 2);
        _ = try std.fmt.hexToBytes(runtime, blockhash_code);
        // initcode: CODECOPY(0, 12, len) RETURN(0, len) ‖ runtime
        const initcode = try std.mem.concat(ar, u8, &.{ &[_]u8{ 0x60, @intCast(runtime.len), 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, @intCast(runtime.len), 0x60, 0x00, 0xf3 }, runtime });
        const contract = interp.createAddress(sender, 0);
        c.headers = try ar.alloc(blk.Header, n + 1);
        c.rlps = try ar.alloc([]const u8, n + 1);
        c.r69 = try ar.alloc([]const u8, n + 1);
        c.r68 = try ar.alloc([]const u8, n + 1);
        c.headers[0] = bc.genesis;
        var hashes: std.ArrayList(Hash) = .empty;
        try hashes.append(ar, bc.genesis.hash);
        c.r69[0] = "\xc0";
        c.r68[0] = "\xc0";
        const Src = struct {
            d: ?txdec.Decoded,
            pub fn peek(s: *@This()) ?*const txdec.Decoded {
                return if (s.d) |*x| x else null;
            }
            pub fn shift(s: *@This()) void {
                s.d = null;
            }
            pub fn pop(s: *@This()) void {
                s.d = null;
            }
        };
        for (0..n + 1) |i| {
            var b: blk.Block = .{ .header = bc.genesis, .txs = &.{}, .withdrawals = &.{}, .withdrawals_raw = &.{} };
            if (i > 0) {
                const parent = c.headers[i - 1];
                const raw = if (i == 1)
                    try pool.signDynamicFee(ar, &sk, 1, 0, 1_000_000_000, 50_000_000_000, 300_000, null, 0, initcode)
                else
                    try pool.signDynamicFee(ar, &sk, 1, i - 1, 1_000_000_000, 50_000_000_000, 200_000, contract, 0, "");
                var src: Src = .{ .d = try pool.decodeRaw(ar, raw, 1) };
                const salt: u8 = if (fork_at != null and i >= fork_at.?) 0x55 else 0;
                const attrs: builder.Attributes = .{ .timestamp = parent.timestamp + 12, .prev_randao = @splat(@as(u8, @truncate(i)) ^ salt), .fee_recipient = @splat(0xfe), .withdrawals = &.{}, .parent_beacon_block_root = @splat(@truncate(i + 7)) };
                const lo = hashes.items.len -| 256;
                const built = try builder.build(gpa, ar, &bc.cfg, &bc.st, &parent, &attrs, .{ .gas_limit_target = 30_000_000, .extra_data = "" }, hashes.items[lo..], lo, &src);
                try testing.expectEqual(@as(usize, 1), built.block.txs.len);
                b = built.block;
                try blk.execute(gpa, ar, &bc.cfg, &bc.st, &b, hashes.items[lo..], lo, built.rlp_len);
                const rs = try ar.alloc([]const u8, bc.st.last_receipts.len);
                for (rs, bc.st.last_receipts) |*d, s| d.* = try ar.dupe(u8, s);
                try bc.st.finalizeBlock();
                c.r69[i] = try chaindb.encodeReceipts69(ar, rs);
                c.r68[i] = try chaindb.encodeReceipts(ar, rs);
                c.headers[i] = b.header;
                try hashes.append(ar, b.header.hash);
                if (i == pivot0 or i == pivot_n) {
                    const ts = try tstateOf(ar, &bc.st);
                    try testing.expectEqualSlices(u8, &b.header.state_root, &ts.root);
                    c.states[if (i == pivot0) 0 else 1] = ts;
                }
            }
            const hdr = try blk.encodeHeader(ar, &b.header);
            const body = try chaindb.encodeBody(ar, &b);
            var out: std.ArrayList(u8) = .empty;
            const m = try rlp.beginList(&out, ar);
            try out.appendSlice(ar, hdr);
            try out.appendSlice(ar, (try rlp.decode(body)).payload);
            rlp.endList(&out, m);
            c.rlps[i] = out.items;
        }
        return c;
    }

    fn deinit(c: *TChain) void {
        c.arena.deinit();
    }

    fn peerChain(c: *const TChain, last: u64) !testpeer.Chain {
        var pc = try testpeer.Chain.fromBlocks(testing.allocator, c.rlps[0 .. last + 1]);
        pc.receipts69 = c.r69[0 .. last + 1];
        pc.receipts68 = c.r68[0 .. last + 1];
        return pc;
    }
};

fn tNowMs() i64 {
    return @intCast(@divFloor(Io.Clock.awake.now(testing.io).nanoseconds, std.time.ns_per_ms));
}

const NewestPivot = struct {
    srv: *snap.TServer,
    pivots: [2]snap.Pivot,
    fn f(ctx: *anyopaque, n: u32) ?snap.Pivot {
        _ = n;
        const self: *NewestPivot = @ptrCast(@alignCast(ctx));
        const m = self.srv.mask.load(.acquire);
        return if (m & 2 != 0) self.pivots[1] else self.pivots[0];
    }
};

/// The node side: a disk store + (after the hand-off) the tree and the pipeline.
const TNode = struct {
    path: [:0]const u8,
    db: statedb.Db = undefined,
    st: State = undefined,
    tree: Tree = undefined,
    pl: *pipeline.Pipeline = undefined,
    db_open: bool = false,
    tree_open: bool = false,

    fn openDb(n: *TNode) !void {
        n.db = try statedb.Db.open(testing.allocator, n.path, .{ .record_min = 8, .threads = 1, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
        n.db_open = true;
    }

    fn openTree(n: *TNode) !void {
        n.st = State.init(testing.allocator);
        n.st.attach(&n.db);
        try n.st.enableTracking();
        n.tree = try Tree.open(testing.allocator, &test_spec, &n.st, .{});
        n.pl = try pipeline.Pipeline.init(testing.allocator, testing.io, &test_spec, &n.tree, .{ .queue_blocks = 8, .finalize_every = 8, .finalize_lag = 4, .chunk_blocks = 8 });
        n.tree_open = true;
    }

    fn close(n: *TNode) void {
        if (n.tree_open) {
            n.pl.deinit();
            n.tree.deinit();
            n.st.deinit();
            n.tree_open = false;
        }
        if (n.db_open) n.db.close();
        n.db_open = false;
    }
};

fn mgrCfg(pc: *const testpeer.Chain) peers.Config {
    return .{ .net = pc.network(), .sk = @splat(0x6c), .allow_private = true, .dial_interval_ms = 0, .dial_timeout_ms = 2000, .redial_min_ms = 200, .request_timeout_ms = 2000, .ping_interval_ms = 1000, .snap = true };
}

var last_reorgs: u64 = 0;

/// Pipeline + downloader in follow mode (no target) until the executed head is `until`'s
/// block (or, with `stop_at`, stop abruptly at that height). Reorgs below the executed head
/// are followed like the tool does (`Pipeline.rewind` + `Downloader.rewind`); their count →
/// `last_reorgs`. Returns the head.
fn followTo(n: *TNode, m: *peers.Manager, pc: *const testpeer.Chain, until: u64, stop_at: ?u64) !u64 {
    try n.pl.start();
    last_reorgs = 0;
    const want = pc.headers[until].hash;
    const start = n.pl.head().number;
    var dl = download.Downloader.init(testing.allocator, testing.io, m, n.pl.store(), .{ .genesis_hash = pc.genesis(), .last = start, .lookahead = 64, .header_batch = 16, .body_batch = 8, .follow = true, .probe_ms = 50, .probe_limit = 8 });
    defer dl.deinit();
    const deadline = tNowMs() + 60_000;
    while (tNowMs() < deadline) {
        if (n.pl.failure() != null) return error.PipelineFailed;
        const h = n.pl.head().number;
        if (stop_at) |s| if (h >= s) {
            n.pl.stop(); // the executor may commit one more block first
            return n.pl.head().number;
        };
        if (h >= until and std.mem.eql(u8, &n.pl.head().hash, &want)) break;
        _ = try dl.step(20);
        if (dl.reorg) |r| {
            try n.pl.rewind(r.hash);
            dl.rewind(r);
            last_reorgs += 1;
        }
    }
    if (!std.mem.eql(u8, &n.pl.head().hash, &want)) return error.Timeout;
    if (n.pl.finish() != null) return error.PipelineFailed;
    try testing.expect(dl.stats.probes > 0 and dl.stats.probe_headers > 0);
    return n.pl.head().number;
}

fn expectNode(n: *TNode, c: *const TChain, num: u64) !void {
    const gpa = testing.allocator;
    try testing.expectEqualSlices(u8, &c.headers[num].hash, &n.tree.head);
    try testing.expectEqualSlices(u8, &c.headers[num].state_root, &(try n.st.commitRoot()));
    try testing.expectEqualSlices(u8, &c.headers[num].state_root, &(try n.db.referenceRoot(gpa)));
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const v = try chaindb.verify(&n.db, arena.allocator(), .{});
    try testing.expectEqual(@as(u64, 256), v.anchors);
    try testing.expectEqual(num - pivot_n + 1, v.canonical);
    try testing.expectEqual(num - pivot_n + 1, v.txs); // one tx per block, the pivot's indexed too
    const r = try chaindb.Reader.begin(&n.db);
    defer r.end();
    const hr = try r.historyRange();
    try testing.expectEqual(pivot_n, hr.earliest);
    try testing.expectEqual(num, hr.latest);
    try testing.expectEqual(pivot_n - 256, (try r.anchor()).?);
    for (pivot_n - 256..num + 1) |i| try testing.expectEqualSlices(u8, &c.headers[i].hash, &(try r.canonicalHash(i)).?);
    try testing.expect((try r.canonicalHash(pivot_n - 257)) == null);
    for (pivot_n..num + 1) |i| {
        const got = (try pipeline.blockRlp(gpa, r, &c.headers[i].hash)).?;
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, c.rlps[i], got);
        try testing.expectEqualSlices(u8, c.r69[i], (try r.receipts69(arena.allocator(), &c.headers[i].hash)).?);
    }
}

/// The whole path. `unsafe` / `skip_heal` = the mutations (expected to make it fail).
fn runCase(unsafe: handoff.Unsafe, skip_heal: bool) !void {
    const gpa = testing.allocator;
    const io = testing.io;
    var c = try TChain.init(tip_b, null);
    defer c.deinit();
    var pa = try c.peerChain(tip_a);
    defer pa.deinit();
    // The network after a reorg: block tip_a replaced, the new branch continues to tip_b.
    var cb = try TChain.init(tip_b, tip_a);
    defer cb.deinit();
    var pb = try cb.peerChain(tip_b);
    defer pb.deinit();
    var srv: snap.TServer = .{ .states = &c.states, .switch_after = 20 };
    var servers: [3]*testpeer.Server = undefined;
    for (&servers, 0..) |*s, i| s.* = try testpeer.Server.start(gpa, io, &pa, .{ .snap = srv.handler(), .eth68 = i == 2 }, @intCast(0x41 + i));
    var a_stopped = false;
    defer if (!a_stopped) for (servers) |s| s.stop();
    const m = try peers.Manager.init(gpa, io, mgrCfg(&pa));
    defer m.deinit();
    defer m.stop();
    for (servers) |s| _ = m.addCandidate(s.node(), 1);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    var n: TNode = .{ .path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) };
    defer n.close();
    try n.openDb();
    try testing.expectEqual(handoff.Status.empty, try handoff.status(&n.db));

    // 1. snap/1 at pivot0; the servers move to pivot_n after 20 account answers: healed.
    {
        var np: NewestPivot = .{ .srv = &srv, .pivots = .{
            .{ .number = pivot0, .hash = c.headers[pivot0].hash, .root = c.headers[pivot0].state_root },
            .{ .number = pivot_n, .hash = c.headers[pivot_n].hash, .root = c.headers[pivot_n].state_root },
        } };
        var s = snap.Syncer.init(gpa, io, m, &n.db, .{ .account_bytes = 2000, .storage_bytes = 1500, .code_batch = 4, .storage_batch = 4, .stale_peers = 1, .pivot_fn = .{ .ctx = &np, .f = NewestPivot.f } });
        defer s.deinit();
        s.t0 = s.nowMs();
        s.initTasks();
        const deadline = s.nowMs() + 60_000;
        try s.download(deadline);
        if (skip_heal) {
            // Mutation: no root comparison / healing — the downloaded mix is committed as the
            // pivot's state (`snap.Syncer.finish` without its check).
            var bs: snapshot.BuildStats = .{};
            const local = try snapshot.buildRecords(&n.db, gpa, &bs);
            try testing.expect(!std.mem.eql(u8, &local, &c.headers[pivot_n].state_root));
            try n.db.snapCommitBase(pivot_n, c.headers[pivot_n].hash, c.headers[pivot_n].state_root);
        } else {
            const p = try s.finish(deadline);
            try testing.expectEqual(pivot_n, p.number);
            try testing.expect(s.st.pivots >= 2 and s.st.heal_rounds >= 1);
        }
    }
    try testing.expectEqual(handoff.Status.snapped, try handoff.status(&n.db));
    // 2. Restart before the hand-off: still "snapped".
    n.close();
    try n.openDb();
    try testing.expectEqual(handoff.Status.snapped, try handoff.status(&n.db));
    // 3. Hand-off interrupted before its commit (one txn: nothing lands), then for real.
    var hs: handoff.Stats = .{};
    {
        const head = (try n.db.getHead()).?;
        n.db.abort();
        var a = try handoff.fetch(gpa, io, m, head, 1, .{}, &hs);
        defer a.deinit();
        try testing.expectEqual(@as(usize, 256), a.ancestors.len);
        try testing.expectEqual(@as(usize, 1), a.receipts.len);
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        try chaindb.putAnchoredBase(&n.db, arena.allocator(), &a.pivot, a.ancestors, .{ .block = &a.block.?, .raw_len = a.raw_len, .receipts = a.receipts });
        n.db.abort(); // "crash" before the commit
        n.close();
        try n.openDb();
        try testing.expectEqual(handoff.Status.snapped, try handoff.status(&n.db));
        const head2 = (try n.db.getHead()).?;
        n.db.abort();
        var a2 = try handoff.fetch(gpa, io, m, head2, 1, .{}, &hs);
        defer a2.deinit();
        try handoff.commit(&n.db, gpa, &a2, unsafe);
    }
    try testing.expectEqual(handoff.Status.ready, try handoff.status(&n.db));
    try testing.expectEqual(@as(u32, 0), hs.bad);
    try testing.expect(hs.receipt_reqs >= 2);
    // 4. Pipeline from pivot + 1, stopped abruptly after a few blocks (restart), resumed in
    //    follow mode up to the servers' head (tip_a).
    try n.openTree();
    try testing.expectEqual(pivot_n, n.tree.header(n.tree.head).?.number);
    const h1 = try followTo(&n, m, &pa, tip_a, pivot_n + 6);
    try testing.expect(h1 >= pivot_n + 6 and h1 < tip_a);
    n.close();
    try n.openDb();
    try n.openTree();
    try testing.expectEqual(h1, n.tree.header(n.tree.head).?.number);
    try testing.expectEqual(tip_a, try followTo(&n, m, &pa, tip_a, null));
    try expectNode(&n, &c, tip_a);
    // 5. The network reorganizes: new peers serve another block tip_a and its branch up to
    //    tip_b, the old ones leave; following finds the fork point (tip_a − 1), rewinds the
    //    executed block tip_a and follows the new branch from the head probes alone.
    n.close();
    try n.openDb();
    try n.openTree();
    var servers_b: [2]*testpeer.Server = undefined;
    for (&servers_b, 0..) |*s, i| s.* = try testpeer.Server.start(gpa, io, &pb, .{ .eth68 = i == 1 }, @intCast(0x51 + i));
    defer for (servers_b) |s| s.stop();
    for (servers) |s| s.stop();
    a_stopped = true;
    for (servers_b) |s| _ = m.addCandidate(s.node(), 1);
    try testing.expectEqual(tip_b, try followTo(&n, m, &pb, tip_b, null));
    try testing.expectEqual(@as(u64, 1), last_reorgs);
    try testing.expectEqual(@as(u64, 1), n.pl.stats.rewinds);
    try expectNode(&n, &cb, tip_b);
}

test "handoff: snap at a moving pivot → hand-off (256 ancestors, pivot body + receipts) → pipeline → follow the head; restarts" {
    try runCase(.{}, false);
}

test "handoff mutation: base without the 256 ancestor headers → BLOCKHASH below the pivot breaks execution" {
    try testing.expectError(error.PipelineFailed, runCase(.{ .skip_ancestors = true }, false));
}

test "handoff mutation: snapped root never compared (no healing) → the hand-off refuses the store" {
    try testing.expectError(error.PivotRootMismatch, runCase(.{}, true));
}

test "handoff mutation: no healing and no root check at the hand-off → execution fails above the pivot" {
    try testing.expectError(error.PipelineFailed, runCase(.{ .skip_root_check = true }, true));
}
