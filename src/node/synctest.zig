//! Tests of the CL-driven sync state machine (`sync.zig`) against scripted RLPx peers
//! (`p2p/testpeer.zig`) serving a real chain: 301 withdrawal-only Osaka blocks sealed on an
//! independent in-memory state (the same construction as `sync/pipeline.zig`'s tests). The
//! node starts at genesis on a disk store; the peers have blocks 0..300; the "CL" (JSON-RPC
//! straight into the Engine API handler) knows block 301 too.

const std = @import("std");
const testing = std.testing;
const P = @import("../primitives.zig");
const blk = @import("../chain/block.zig");
const spec_mod = @import("../chain/spec.zig");
const Tree = @import("../chain/tree.zig").Tree;
const State = @import("../evm/state.zig").State;
const statedb = @import("../db/statedb.zig");
const chaindb = @import("../db/chaindb.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const engine = @import("../rpc/engine.zig");
const jsonrpc = @import("../rpc/jsonrpc.zig");
const pipeline = @import("../sync/pipeline.zig");
const p2p = @import("../p2p/p2p.zig");
const peers = p2p.peers;
const testpeer = p2p.testpeer;
const sync = @import("sync.zig");
const node_mod = @import("node.zig");
const Hash = [32]u8;

const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
const test_spec: spec_mod.ChainSpec = .{ .chain_id = 1, .forks = &osaka_only };

fn addRequestContracts(st: *State) !void {
    for ([_]P.Address{ blk.withdrawal_request_address, blk.consolidation_request_address }) |addr| {
        const a = try st.getOrCreate(addr);
        a.code = &.{0x00};
        a.code_hash = P.keccak(a.code);
    }
    st.endTx();
}

const TestChain = struct {
    arena: std.heap.ArenaAllocator,
    blocks: []blk.Block,
    rlps: [][]const u8,

    fn init(n: usize) !TestChain {
        const gpa = testing.allocator;
        var c: TestChain = .{ .arena = .init(gpa), .blocks = undefined, .rlps = undefined };
        errdefer c.arena.deinit();
        const ar = c.arena.allocator();
        var ref = State.init(gpa);
        defer ref.deinit();
        try addRequestContracts(&ref);
        try ref.enableTracking();
        var g = std.mem.zeroes(blk.Header);
        g.ommers_hash = blk.empty_ommers_hash;
        g.state_root = try ref.stateRoot(gpa);
        g.transactions_root = trie.empty_root;
        g.receipts_root = trie.empty_root;
        g.withdrawals_root = trie.empty_root;
        g.gas_limit = 30_000_000;
        g.base_fee = 7;
        g.extra_data = "";
        std.crypto.hash.sha2.Sha256.hash("", &g.requests_hash, .{});
        g.hash = P.keccak(try blk.encodeHeader(ar, &g));
        c.blocks = try ar.alloc(blk.Block, n + 1);
        c.rlps = try ar.alloc([]const u8, n + 1);
        c.blocks[0] = .{ .header = g, .txs = &.{}, .withdrawals = &.{}, .withdrawals_raw = &.{} };
        var hashes: std.ArrayList(Hash) = .empty;
        try hashes.append(ar, g.hash);
        for (0..n + 1) |i| {
            var b = c.blocks[0];
            if (i > 0) {
                const parent = c.blocks[i - 1].header;
                const to: P.Address = @splat(@as(u8, @truncate(i % 7)) + 1);
                const gwei: u64 = 1000 + i;
                var w_raw: std.ArrayList(u8) = .empty;
                const m = try rlp.beginList(&w_raw, ar);
                try rlp.appendUint(&w_raw, ar, @as(u64, i));
                try rlp.appendUint(&w_raw, ar, @as(u64, 0));
                try rlp.appendBytes(&w_raw, ar, &to);
                try rlp.appendUint(&w_raw, ar, gwei);
                rlp.endList(&w_raw, m);
                const ws = try ar.dupe(blk.Withdrawal, &.{.{ .index = i, .validator_index = 0, .address = to, .amount_gwei = gwei }});
                const ws_raw = try ar.dupe([]const u8, &.{w_raw.items});
                var h = parent;
                h.parent_hash = parent.hash;
                h.number = parent.number + 1;
                h.timestamp = parent.timestamp + 12;
                h.base_fee = blk.baseFee(&parent);
                h.excess_blob_gas = blk.excessBlobGas(&test_spec.configAt(h.timestamp).?, &parent);
                h.withdrawals_root = try trie.orderedRoot(ar, ws_raw);
                h.parent_beacon_block_root = @splat(@truncate(i));
                b = .{ .header = h, .txs = &.{}, .withdrawals = ws, .withdrawals_raw = ws_raw };
                const cfg = test_spec.configAt(h.timestamp).?;
                const lo = hashes.items.len -| 256;
                var scratch = try ref.clone();
                defer scratch.deinit();
                try testing.expectError(error.InvalidStateRoot, blk.execute(gpa, ar, &cfg, &scratch, &b, hashes.items[lo..], lo, 1000));
                b.header.state_root = try scratch.stateRoot(gpa);
                b.header.receipts_root = trie.empty_root;
                b.header.hash = P.keccak(try blk.encodeHeader(ar, &b.header));
                try blk.execute(gpa, ar, &cfg, &ref, &b, hashes.items[lo..], lo, 1000);
                try ref.finalizeBlock();
                c.blocks[i] = b;
                try hashes.append(ar, b.header.hash);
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

    fn deinit(c: *TestChain) void {
        c.arena.deinit();
    }

    /// `engine_newPayloadV4` params for block `i` (no txs, no requests).
    fn payloadParams(c: *const TestChain, ar: std.mem.Allocator, i: usize) ![]const u8 {
        const h = &c.blocks[i].header;
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        try w.print("[{{\"parentHash\":\"0x{x}\",\"feeRecipient\":\"0x{x}\",\"stateRoot\":\"0x{x}\",\"receiptsRoot\":\"0x{x}\",\"logsBloom\":\"0x{x}\",\"prevRandao\":\"0x{x}\",", .{ &h.parent_hash, &h.coinbase, &h.state_root, &h.receipts_root, &h.logs_bloom, &h.prev_randao });
        try w.print("\"blockNumber\":\"0x{x}\",\"gasLimit\":\"0x{x}\",\"gasUsed\":\"0x{x}\",\"timestamp\":\"0x{x}\",\"extraData\":\"0x\",\"baseFeePerGas\":\"0x{x}\",\"blockHash\":\"0x{x}\",\"transactions\":[],\"withdrawals\":[", .{ h.number, h.gas_limit, h.gas_used, h.timestamp, h.base_fee, &h.hash });
        for (c.blocks[i].withdrawals, 0..) |wd, k| try w.print("{s}{{\"index\":\"0x{x}\",\"validatorIndex\":\"0x{x}\",\"address\":\"0x{x}\",\"amount\":\"0x{x}\"}}", .{ if (k == 0) "" else ",", wd.index, wd.validator_index, &wd.address, wd.amount_gwei });
        try w.print("],\"blobGasUsed\":\"0x{x}\",\"excessBlobGas\":\"0x{x}\"}},[],\"0x{x}\",[]]", .{ h.blob_gas_used, h.excess_blob_gas, &h.parent_beacon_block_root });
        return out.written();
    }
};

fn call(ar: std.mem.Allocator, h: jsonrpc.Handler, method: []const u8, params: []const u8) !std.json.Value {
    const body = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
    const got = (try jsonrpc.handle(ar, body, h)).?;
    const v = try std.json.parseFromSliceLeaky(std.json.Value, ar, got, .{});
    return v.object.get("result") orelse {
        std.debug.print("{s} → {s}\n", .{ method, got });
        return error.RpcError;
    };
}

fn fcu(ar: std.mem.Allocator, h: jsonrpc.Handler, head: Hash) ![]const u8 {
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const r = try call(ar, h, "engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"0x{x}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},null]", .{&head}));
    return r.object.get("payloadStatus").?.object.get("status").?.string;
}

fn nowMs() i64 {
    return @intCast(@divFloor(std.Io.Clock.awake.now(testing.io).nanoseconds, std.time.ns_per_ms));
}

/// Poll (≤ 60 s) until the node's tree holds `hash` and the driver is idle again.
fn waitFor(n: *engine.Node, drv: *sync.Driver, hash: Hash) !void {
    const deadline = nowMs() + 60_000;
    while (nowMs() < deadline) {
        n.enter();
        const have = n.tree.get(hash) != null;
        n.leave();
        if (have and drv.job == null) return;
        try testing.io.sleep(.fromMilliseconds(20), .awake);
    }
    std.debug.print("timeout: driver state {t}, stats {any}\n", .{ drv.getState(), drv.stats });
    return error.Timeout;
}

test "sync: CL targets beyond our chain — SYNCING, backfill from peers (hash walk + forward), then VALID" {
    const gpa = testing.allocator;
    @import("log.zig").setLevel(.warn); // the driver logs every job at info
    defer @import("log.zig").setLevel(.info);
    var c = try TestChain.init(301);
    defer c.deinit();
    // Peers know 0..300; block 301 exists only at the "CL".
    var pchain = try testpeer.Chain.fromBlocks(gpa, c.rlps[0..301]);
    defer pchain.deinit();
    var servers: [2]*testpeer.Server = undefined;
    for (&servers, 0..) |*s, i| s.* = try testpeer.Server.start(gpa, testing.io, &pchain, .{}, @intCast(0xb0 + i));
    defer for (servers) |s| s.stop();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0);
    var db = try statedb.Db.open(gpa, path, .{ .record_min = 2, .ref_min = 2, .threads = 1, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
    defer db.close();
    var st = State.init(gpa);
    defer st.deinit();
    st.attach(&db);
    try st.enableTracking();
    try addRequestContracts(&st);
    try testing.expectEqualSlices(u8, &c.blocks[0].header.state_root, &(try st.commitRoot()));
    try Tree.commitBase(&st, &c.blocks[0].header);
    const n = try engine.Node.openDisk(gpa, testing.io, test_spec, &st, .{});
    defer n.destroy();
    const h = n.handler();

    const pl = try pipeline.Pipeline.init(gpa, testing.io, &n.spec, &n.tree, .{ .queue_blocks = 16, .finalize_every = 32, .finalize_lag = 8, .chunk_blocks = 16, .lock = node_mod.pipelineLock(n) });
    defer pl.deinit();
    try pl.start();
    const m = try peers.Manager.init(gpa, testing.io, .{
        .net = pchain.network(),
        .sk = @splat(0x72),
        .allow_private = true,
        .dial_interval_ms = 0,
        .dial_timeout_ms = 2000,
        .redial_min_ms = 200,
        .request_timeout_ms = 2000,
        .ping_interval_ms = 1000,
    });
    defer m.deinit();
    defer m.stop();
    for (servers) |s| _ = m.addCandidate(s.node(), 1);
    var drv = sync.Driver.init(gpa, testing.io, n, m, pl, .{ .genesis_hash = c.blocks[0].header.hash, .skeleton_max = 150, .header_batch = 32, .body_batch = 16, .lookahead = 64 });
    drv.attach();
    try drv.start();
    defer drv.deinit();

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();

    // 1. fcU to block 200, which only the peers have: SYNCING (target by hash, number unknown).
    //    200 > skeleton_max: walk 150 headers back from it, forward-sync (two peers) to 50,
    //    bodies for 51..200, execute.
    try testing.expectEqualStrings("SYNCING", try fcu(ar, h, c.blocks[200].header.hash));
    try waitFor(n, &drv, c.blocks[200].header.hash);
    try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[200].header.hash));
    try testing.expectEqualStrings("0xc8", (try call(ar, h, "eth_blockNumber", "[]")).string);
    try testing.expect(drv.stats.headers >= 150);
    try testing.expectEqual(@as(u64, 1), drv.stats.jobs_done);

    // 2. newPayload(301): its parent 300 is unknown → SYNCING, the payload is kept and the
    //    driver walks 300..201 (linked at 200: no forward phase), executes, then imports 301.
    const np = try c.payloadParams(ar, 301);
    const s1 = try call(ar, h, "engine_newPayloadV4", np);
    try testing.expectEqualStrings("SYNCING", s1.object.get("status").?.string);
    try testing.expectEqualStrings("SYNCING", try fcu(ar, h, c.blocks[301].header.hash)); // its parent is the target
    try waitFor(n, &drv, c.blocks[301].header.hash);
    try testing.expectEqual(@as(u64, 2), drv.stats.jobs_done);
    try testing.expectEqual(@as(usize, 1), n.stats.pending_imported);
    // From now on: VALID for the payload, VALID for the head.
    const s2 = try call(ar, h, "engine_newPayloadV4", np);
    try testing.expectEqualStrings("VALID", s2.object.get("status").?.string);
    try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[301].header.hash));
    try testing.expectEqualStrings("0x12d", (try call(ar, h, "eth_blockNumber", "[]")).string);
    try testing.expectEqual(sync.State.synced, drv.getState());

    // A CL behind us (checkpoint-synced to an older block, or restarted): fcU to a canonical
    // ancestor in the tree (299) and to one below the tree's root (3) — VALID, nothing moves
    // (no unwind: the state stays at 301, no sync job), like geth. Then our head again: VALID.
    {
        n.enter();
        const base_number = n.tree.header(n.tree.base).?.number;
        const in_tree = n.tree.get(c.blocks[299].header.hash) != null;
        n.leave();
        try testing.expect(in_tree and base_number > 3 and base_number < 299);
    }
    try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[299].header.hash));
    try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[3].header.hash));
    try testing.expectEqual(@as(usize, 2), n.stats.old_head);
    try testing.expectEqualStrings("0x12d", (try call(ar, h, "eth_blockNumber", "[]")).string);
    {
        n.enter();
        defer n.leave();
        try testing.expectEqualSlices(u8, &c.blocks[301].header.hash, &n.tree.head);
        try testing.expectEqualSlices(u8, &c.blocks[301].header.hash, &n.tree.at);
    }
    try testing.expect(drv.job == null);
    try testing.expectEqual(@as(u64, 2), drv.stats.jobs_done);
    try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[301].header.hash));
    try testing.expectEqual(@as(usize, 2), n.stats.old_head);

    // A block below the tree's root (pruned from memory by the pipeline's finalization) is
    // served from the chain DB.
    const b3 = try call(ar, h, "eth_getBlockByNumber", "[\"0x3\",false]");
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&c.blocks[3].header.hash}), b3.object.get("hash").?.string);
    // That block's payload sent again (a CL replaying from an old checkpoint; hive "Re-Execute
    // Payload"): VALID — not SYNCING (it was answered SYNCING and its parent made a sync target).
    try testing.expect(n.tree.get(c.blocks[3].header.hash) == null);
    const again = try call(ar, h, "engine_newPayloadV4", try c.payloadParams(ar, 3));
    try testing.expectEqualStrings("VALID", again.object.get("status").?.string);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&c.blocks[3].header.hash}), again.object.get("latestValidHash").?.string);

    // The store: every block canonical, state root = block 301's, chain DB consistent.
    drv.stop();
    pl.stop();
    n.enter();
    defer n.leave();
    try testing.expectEqualSlices(u8, &c.blocks[301].header.hash, &n.tree.head);
    try testing.expectEqualSlices(u8, &c.blocks[301].header.state_root, &(try st.commitRoot()));
    try testing.expectEqualSlices(u8, &c.blocks[301].header.state_root, &(try st.stateRoot(gpa)));
    var va = std.heap.ArenaAllocator.init(gpa);
    defer va.deinit();
    const v = try chaindb.verify(&db, va.allocator(), .{});
    try testing.expectEqual(@as(u64, 301), v.state_head.number);
    const r = try chaindb.Reader.of(&db);
    for (0..302) |i| try testing.expectEqualSlices(u8, &c.blocks[i].header.hash, &(try r.canonicalHash(i)).?);
    // eth_getBlockByNumber for a block below the tree's root (pruned by the pipeline's
    // finalization) comes from the chain DB.
    try testing.expect(n.tree.get(c.blocks[3].header.hash) == null);
}

/// A snap/1 peer that serves one bytecode (when `serve` is set; else empty answers).
const CodePeer = struct {
    code: []const u8,
    serve: std.atomic.Value(bool) = .init(false),
    asked: std.atomic.Value(u32) = .init(0),

    fn handler(self: *CodePeer) testpeer.SnapHandler {
        return .{ .ctx = self, .f = handle };
    }

    fn handle(ctx: *anyopaque, ar: std.mem.Allocator, code: u64, payload: []const u8) anyerror!?testpeer.SnapAnswer {
        const self: *CodePeer = @ptrCast(@alignCast(ctx));
        const q = try p2p.snap.decodeRequest(ar, code, payload);
        switch (q.req) {
            .byte_codes => |r| {
                _ = self.asked.fetchAdd(1, .monotonic);
                var out: std.ArrayList([]const u8) = .empty;
                const h = P.keccak(self.code);
                if (self.serve.load(.acquire)) for (r.hashes) |x| if (std.mem.eql(u8, &x, &h)) try out.append(ar, self.code);
                return .{ .code = p2p.snap.Code.byte_codes, .payload = try p2p.snap.encodeBytesResponse(ar, q.id, out.items) };
            },
            else => return null,
        }
    }
};

/// Under the node lock: delete bytecode `h` from the store and forget the state's caches.
fn deleteCode(n: *engine.Node, db: *statedb.Db, st: *State, h: *const Hash) !void {
    n.enter();
    defer n.leave();
    const t = try db.writeTxn();
    _ = try t.del(db.code, h, null);
    try db.commitWrites();
    st.dropCaches();
}

fn waitTree(n: *engine.Node, hash: Hash) !void {
    const deadline = nowMs() + 60_000;
    while (nowMs() < deadline) {
        n.enter();
        const have = n.tree.get(hash) != null;
        n.leave();
        if (have) return;
        try testing.io.sleep(.fromMilliseconds(20), .awake);
    }
    return error.Timeout;
}

test "sync: a store missing a bytecode — SYNCING (never INVALID), fetched by GetByteCodes, then VALID (Engine API and pipeline)" {
    // Mainnet 11-09: the snap-synced store lacked a bytecode and the node panicked in
    // State.loadCode on EXTCODESIZE. The two request contracts' code (0x00) is deleted from
    // the store; every block's system calls need it.
    const gpa = testing.allocator;
    @import("log.zig").setLevel(.err);
    defer @import("log.zig").setLevel(.info);
    var c = try TestChain.init(30);
    defer c.deinit();
    var pchain = try testpeer.Chain.fromBlocks(gpa, c.rlps[0..31]);
    defer pchain.deinit();
    var cp: CodePeer = .{ .code = &.{0x00} };
    const code_hash = P.keccak(cp.code);
    var servers: [2]*testpeer.Server = undefined;
    for (&servers, 0..) |*s, i| s.* = try testpeer.Server.start(gpa, testing.io, &pchain, .{ .snap = cp.handler() }, @intCast(0xc0 + i));
    defer for (servers) |s| s.stop();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0);
    var db = try statedb.Db.open(gpa, path, .{ .record_min = 2, .ref_min = 2, .threads = 1, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
    defer db.close();
    {
        var st0 = State.init(gpa);
        defer st0.deinit();
        st0.attach(&db);
        try st0.enableTracking();
        try addRequestContracts(&st0);
        try testing.expectEqualSlices(u8, &c.blocks[0].header.state_root, &(try st0.commitRoot()));
        try Tree.commitBase(&st0, &c.blocks[0].header);
    }
    {
        const t = try db.writeTxn();
        try testing.expect(try t.del(db.code, &code_hash, null));
        try db.commitWrites();
    }
    var st = State.init(gpa);
    defer st.deinit();
    st.attach(&db);
    try st.enableTracking();
    const n = try engine.Node.openDisk(gpa, testing.io, test_spec, &st, .{});
    defer n.destroy();
    const h = n.handler();
    const pl = try pipeline.Pipeline.init(gpa, testing.io, &n.spec, &n.tree, .{ .queue_blocks = 16, .finalize_every = 32, .finalize_lag = 8, .chunk_blocks = 16, .lock = node_mod.pipelineLock(n), .code_hook = node_mod.pipelineCodeHook(n), .code_poll_ms = 20 });
    defer pl.deinit();
    try pl.start();
    const m = try peers.Manager.init(gpa, testing.io, .{
        .net = pchain.network(),
        .sk = @splat(0x73),
        .allow_private = true,
        .dial_interval_ms = 0,
        .dial_timeout_ms = 2000,
        .redial_min_ms = 200,
        .request_timeout_ms = 2000,
        .ping_interval_ms = 1000,
        .snap = true,
    });
    defer m.deinit();
    defer m.stop();
    for (servers) |s| _ = m.addCandidate(s.node(), 1);
    var drv = sync.Driver.init(gpa, testing.io, n, m, pl, .{ .genesis_hash = c.blocks[0].header.hash, .skeleton_max = 150, .header_batch = 32, .body_batch = 16, .lookahead = 64, .avoid_ms = 100 });
    drv.attach();
    try drv.start();
    defer drv.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();

    // 1. Engine API: newPayload(1) needs the missing code → SYNCING (kept, the code wanted);
    //    again → SYNCING. Once a peer serves the code: imported → VALID.
    const np1 = try c.payloadParams(ar, 1);
    try testing.expectEqualStrings("SYNCING", (try call(ar, h, "engine_newPayloadV4", np1)).object.get("status").?.string);
    try testing.expectEqualStrings("SYNCING", (try call(ar, h, "engine_newPayloadV4", np1)).object.get("status").?.string);
    try testing.expectEqual(@as(usize, 1), n.stats.codes_missing);
    try testing.expectEqual(@as(usize, 0), n.stats.invalid);
    try testing.expect(n.tree.get(c.blocks[1].header.hash) == null);
    cp.serve.store(true, .release);
    try waitTree(n, c.blocks[1].header.hash);
    try testing.expectEqualStrings("VALID", (try call(ar, h, "engine_newPayloadV4", np1)).object.get("status").?.string);
    try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[1].header.hash));
    try testing.expectEqual(@as(usize, 1), n.stats.codes_fetched);
    try testing.expect(cp.asked.load(.monotonic) >= 1);

    // 2. Pipeline (backfill from peers): the code gone again; fcU(20) → the driver walks and
    //    feeds 2..20; block 2 waits for the code (no failure), then the rest executes.
    cp.serve.store(false, .release);
    try deleteCode(n, &db, &st, &code_hash);
    try testing.expectEqualStrings("SYNCING", try fcu(ar, h, c.blocks[20].header.hash));
    {
        const deadline = nowMs() + 30_000;
        while (pl.snapshot().stats.code_waits == 0 and nowMs() < deadline) try testing.io.sleep(.fromMilliseconds(20), .awake);
        if (pl.snapshot().stats.code_waits == 0) std.debug.print("no code wait: driver {t} stats {any}, pipeline head {d} blocks {d} failure {any}\n", .{ drv.getState(), drv.stats, pl.snapshot().head.number, pl.snapshot().stats.blocks, pl.failure() });
        try testing.expect(pl.snapshot().stats.code_waits >= 1);
    }
    try testing.expect(pl.failure() == null);
    cp.serve.store(true, .release);
    try waitFor(n, &drv, c.blocks[20].header.hash);
    try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[20].header.hash));
    try testing.expectEqual(@as(usize, 2), n.stats.codes_fetched);
    try testing.expectEqual(@as(usize, 0), n.stats.invalid);
    drv.stop();
    pl.stop();
    n.enter();
    defer n.leave();
    try testing.expectEqualSlices(u8, &c.blocks[20].header.hash, &n.tree.head);
    try testing.expectEqualSlices(u8, &c.blocks[20].header.state_root, &(try st.commitRoot()));
    try testing.expect((try db.getCode(&code_hash)) != null);
}

test "engine (disk): pool validation between a newPayload and its fcU keeps the new block; a deferred fork choice is flushed" {
    // Live mainnet 11-09: every gossiped tx between newPayload(N) and fcU(N) moved the state
    // back to the head N-1 (unwinding N) and the fcU then re-executed N (~250 ms per fcU).
    const gpa = testing.allocator;
    var c = try TestChain.init(6);
    defer c.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0);
    var db = try statedb.Db.open(gpa, path, .{ .record_min = 2, .ref_min = 2, .threads = 1, .overlap_sync = true, .lmdb = .{ .map_size = 1 << 30 } });
    defer db.close();
    var st = State.init(gpa);
    defer st.deinit();
    st.attach(&db);
    try st.enableTracking();
    try addRequestContracts(&st);
    try testing.expectEqualSlices(u8, &c.blocks[0].header.state_root, &(try st.commitRoot()));
    try Tree.commitBase(&st, &c.blocks[0].header);
    const n = try engine.Node.openDisk(gpa, testing.io, test_spec, &st, .{});
    defer n.destroy();
    n.prefetch_threads = 4; // no txs in these blocks: never starts (the path must stay inert)
    const h = n.handler();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();

    for (1..6) |i| {
        const s = try call(ar, h, "engine_newPayloadV4", try c.payloadParams(ar, i));
        try testing.expectEqualStrings("VALID", s.object.get("status").?.string);
        // A gossiped tx arrives (`NodeTxPool.add` / sendRawTransaction position the state so).
        n.enter();
        const unwinds = n.tree.unwinds;
        try n.poolState();
        try testing.expectEqualSlices(u8, &c.blocks[i].header.hash, &n.tree.at); // not unwound
        try testing.expectEqual(unwinds, n.tree.unwinds);
        const replays = n.tree.replays;
        n.leave();
        try testing.expectEqualStrings("VALID", try fcu(ar, h, c.blocks[i].header.hash));
        n.enter();
        try testing.expectEqual(replays, n.tree.replays); // the fcU re-executed nothing
        n.leave();
        n.flushForkChoice(true);
        // The store's fork choice = the answered one once flushed (deferred or not).
        n.enter();
        defer n.leave();
        try testing.expect(!n.tree.fc_unpersisted);
        const r = try chaindb.Reader.of(&db);
        const fc = (try r.forkChoice()).?;
        try testing.expectEqualSlices(u8, &c.blocks[i].header.hash, &fc.head);
    }
    // Deferred by hand (as when a sync is in flight): in memory now, in the store after the flush.
    n.enter();
    n.tree.head = c.blocks[4].header.hash; // (a reorg target on the chain, for the check)
    n.tree.fc_unpersisted = true;
    n.fc_flush.store(true, .release);
    n.leave();
    n.flushForkChoice(true);
    n.enter();
    defer n.leave();
    const r = try chaindb.Reader.of(&db);
    try testing.expectEqualSlices(u8, &c.blocks[4].header.hash, &(try r.forkChoice()).?.head);
}
