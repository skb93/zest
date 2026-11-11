//! zest-blocktest: run EEST BlockchainTest fixtures (RLP-encoded blocks).
//!
//!   zest-blocktest [--fork Shanghai|Cancun|Prague|Osaka] [--verbose] [--verify-root]
//!                  [--db <scratch-dir>] <dir-or-file>...
//!
//! `--witness` (in-memory mode) also executes every block statelessly: the
//! current state tries are exported as a witness, a fresh State is loaded
//! with every account/slot and starts its tries as partial tries at the parent
//! root (`enableWitnessTracking`). It must reach the same verdict as the normal
//! path, and a rejected block must roll back to exactly the pre-block root.
//! `--witness-lazy` does the same but preloads nothing: every account, slot
//! and bytecode is read through the State's proof-checked witness reads.
//!
//! `--db` runs every test against a fresh on-disk state database (LMDB)
//! created under <scratch-dir> instead of the in-memory state; `--cold`
//! additionally empties the state cache after every block; `--record-min N`
//! sets the branch-record threshold (2 exercises the cache on tiny tries);
//! `--unwind` finally undoes the chain block by block from its changesets
//! (`Db.unwind`) and requires every earlier block's header state root (and
//! the genesis root) from the from-scratch root of the flat tables, plus
//! `checkRecords`, at each step. The pre-state is the store's base
//! (`Tree.commitBase` at the genesis number/hash: state + genesis header in
//! one transaction), every block is committed under its own number and hash
//! with its header, body and receipts in the same transaction as its state
//! (`Tree.commitBlock`; a block that becomes the head also moves the canonical
//! index and fork-choice head there), and side chains reorg through the
//! changesets (`chain.tree`: unwind to the fork point, re-execute the other
//! branch). At the end of each case the chain store is checked through its
//! read APIs (`fixture.checkChainStore`: canonical index, blocks by number
//! and hash, receipts and their root, receipt by tx hash, tx index).
//!
//! For each test: load the pre-state, then import every block in order. A
//! block must be rejected iff the fixture says `expectException` and gives no
//! decoded `blockHeader` (go-ethereum `BlockTest.insertBlocks`: a block listed
//! with its `blockHeader` must import; ethereum/tests `filling_unexpectedException`
//! carries both, and its `lastblockhash` is that block). A valid
//! block must reproduce every header commitment (state/tx/receipt/withdrawal
//! roots, bloom, gas, blob gas, requests hash). A block may extend any
//! imported block (`chain.tree`: the state is moved to its parent first; disk
//! mode fails a case whose fork point is deeper than the changeset history). Finally the
//! chain head must equal `lastblockhash`: the head reached by import (a child
//! of the head, or a longer branch) or, if the fixture has side chains, any
//! imported block it names. The fork schedule is `chain.spec.fromFixture`:
//! transition networks `<A>To<B>AtTime15k` pick the fork per block (B from
//! timestamp 15,000) and run under `--fork` B; they are supported when both
//! sides are implemented (Shanghai, Cancun, Prague, Osaka or a
//! blob-parameter-only fork BPO1.., EIP-7892: Osaka rules + their own blob
//! schedule). Others (e.g. ParisToShanghaiAtTime15k) are counted as unsupported.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const rlp = zest.rlp;
const json = std.json;
const Allocator = std.mem.Allocator;

const fx = @import("fixture.zig");
const Stats = fx.Stats;


const Ctx = struct {
    io: std.Io,
    files: []const []const u8,
    next: std.atomic.Value(usize) = .init(0),
    fork: []const u8,
    fork_id: zest.evm.interpreter.Fork,
    verbose: bool,
    verify_root: bool = false,
    witness: bool = false,
    witness_lazy: bool = false,
    db_dir: ?[]const u8 = null,
    cold: bool = false,
    unwind: bool = false,
    record_min: u64 = 64,
    /// `--prove`: EIP-1186 proofs of every pre/post account (+ slots, + absent
    /// ones) at the final head, verified against its header's state root.
    prove: bool = false,
    /// `--trace` (in-memory): before each block, replay every tx under the
    /// callTracer from the parent state (`chain.trace.traceTx`), roll back,
    /// and check its gas used / status against the block's receipts.
    trace: bool = false,
    traced: std.atomic.Value(usize) = .init(0),
    proofs: std.atomic.Value(usize) = .init(0),
    slot_proofs: std.atomic.Value(usize) = .init(0),
    case_seq: std.atomic.Value(usize) = .init(0),
    per_file: []Stats,
    printed: std.atomic.Value(usize) = .init(0),
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Prague";
    var verbose = false;
    var verify_root = false;
    var witness = false;
    var witness_lazy = false;
    var db_dir: ?[]const u8 = null;
    var cold = false;
    var unwind = false;
    var record_min: u64 = 64;
    var prove = false;
    var trace = false;
    var files: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--fork")) {
            i += 1;
            fork = args[i];
        } else if (std.mem.eql(u8, args[i], "--verbose")) {
            verbose = true;
        } else if (std.mem.eql(u8, args[i], "--verify-root")) {
            verify_root = true;
        } else if (std.mem.eql(u8, args[i], "--witness")) {
            witness = true;
        } else if (std.mem.eql(u8, args[i], "--witness-lazy")) {
            witness = true;
            witness_lazy = true;
        } else if (std.mem.eql(u8, args[i], "--record-min")) {
            i += 1;
            record_min = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--cold")) {
            cold = true;
        } else if (std.mem.eql(u8, args[i], "--unwind")) {
            unwind = true;
        } else if (std.mem.eql(u8, args[i], "--prove")) {
            prove = true;
        } else if (std.mem.eql(u8, args[i], "--trace")) {
            trace = true;
        } else if (std.mem.eql(u8, args[i], "--db")) {
            i += 1;
            db_dir = args[i];
        } else try fx.collect(init.io, arena, args[i], &files);
    }
    fx.sortPaths(files.items);
    const fork_id = try fx.parseFork(fork);

    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = init.io, .files = files.items, .fork = fork, .fork_id = fork_id, .verbose = verbose, .verify_root = verify_root, .witness = witness, .witness_lazy = witness_lazy, .db_dir = db_dir, .cold = cold, .unwind = unwind, .record_min = record_min, .prove = prove, .trace = trace, .per_file = per_file };
    const n = @min(std.Thread.getCpuCount() catch 4, 32);
    const threads = try arena.alloc(std.Thread, n);
    for (threads) |*t| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{&ctx});
    for (threads) |t| t.join();

    try fx.report(init.io, arena, files.items, per_file, "blockchain_tests/", fork, verbose);
    if (trace) std.debug.print("traced replays: {d} txs (gas used + status = the receipts)\n", .{ctx.traced.load(.monotonic)});
    if (prove) std.debug.print("proofs: {d} accounts, {d} slots, each verified against the head's state root ({s})\n", .{ ctx.proofs.load(.monotonic), ctx.slot_proofs.load(.monotonic), if (db_dir != null) "disk store" else "in-memory tries" });
}

fn worker(ctx: *Ctx) void {
    while (true) {
        const idx = ctx.next.fetchAdd(1, .monotonic);
        if (idx >= ctx.files.len) return;
        ctx.per_file[idx] = runFile(ctx, ctx.files[idx]) catch |e| blk2: {
            std.debug.print("{s}: error {t}\n", .{ ctx.files[idx], e });
            break :blk2 .{ .fail = 1 };
        };
    }
}

fn runFile(ctx: *Ctx, path: []const u8) !Stats {
    const gpa = std.heap.smp_allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    const src = try std.Io.Dir.cwd().readFileAlloc(ctx.io, path, ar, .limited(1 << 30));
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});

    var stats: Stats = .{};
    var it = root.object.iterator();
    while (it.next()) |kv| {
        const t = kv.value_ptr.object;
        var case_arena = std.heap.ArenaAllocator.init(gpa);
        defer case_arena.deinit();
        const spec = switch (try fx.caseSpec(case_arena.allocator(), t, ctx.fork, ctx.fork_id)) {
            .run => |s| s,
            .unsupported => {
                stats.unsupported += 1;
                continue;
            },
            .other => continue,
        };
        if (try runCase(ctx, case_arena.allocator(), t, &spec)) |reason| {
            stats.fail += 1;
            if (ctx.verbose or ctx.printed.fetchAdd(1, .monotonic) < 40)
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, reason });
        } else stats.pass += 1;
    }
    return stats;
}

const WitnessResult = struct { accepted: bool = false, err: ?[]const u8 = null };

/// Execute `block` statelessly on partial tries built from the current full
/// state of `st` (see `--witness`). `st` is not modified.
fn witnessRun(gpa: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, block: *const blk.Block, hashes: []const P.Hash, hashes_base: u64, raw_len: usize, pre_root: P.Hash, lazy: bool) !WitnessResult {
    var nodes: zest.mpt.NodeMap = .empty;
    try st.account_trie.?.exportNodes(&nodes, ar);
    if (!std.mem.eql(u8, &(try st.account_trie.?.rootHash()), &pre_root)) return .{ .err = "account trie root != parent state root" };
    var sit = st.storage_tries.iterator();
    while (sit.next()) |kv| try kv.value_ptr.exportNodes(&nodes, ar);

    var codes: zest.evm.state.CodeMap = .empty;
    var w = State.init(gpa);
    defer w.deinit();
    var ait = st.accounts.iterator();
    while (ait.next()) |kv| {
        const src = kv.value_ptr;
        if (lazy) {
            if (src.code.len > 0) try codes.put(ar, src.code_hash, src.code);
            continue;
        }
        const a = try w.getOrCreate(kv.key_ptr.*);
        a.nonce = src.nonce;
        a.balance = src.balance;
        a.code = src.code;
        a.code_hash = src.code_hash;
        a.fresh = false;
        a.storage_root = if (st.storage_tries.getPtr(kv.key_ptr.*)) |t| try t.rootHash() else zest.trie.empty_root;
        var it = src.storage.iterator();
        while (it.next()) |s| try a.storage.put(gpa, s.key_ptr.*, s.value_ptr.*);
    }
    w.endTx();
    try w.enableWitnessTracking(pre_root, &nodes, if (lazy) &codes else null);
    blk.execute(gpa, ar, cfg, &w, block, hashes, hashes_base, raw_len) catch |e| {
        if (e == error.StateStore) {
            if (w.read_error) |re| return .{ .err = try std.fmt.allocPrint(ar, "state store failure: {f}", .{re}) };
            return .{ .err = "state store failure (missing witness node?)" };
        }
        try w.rollbackBlock();
        if (!std.mem.eql(u8, &(try w.commitRoot()), &pre_root)) return .{ .err = "rollback did not restore the pre-block root" };
        return .{ .accepted = false };
    };
    return .{ .accepted = true };
}

/// `--prove`: every account named in `pre` / `postState` plus two absent
/// ones, with all their fixture slots plus two absent slots, proven at the
/// head (disk: from branch records + flat state) and checked by the
/// independent verifier against `root`; values must match `postState`.
fn proveAll(ctx: *Ctx, ar: Allocator, st: *State, t: json.ObjectMap, root: P.Hash) !?[]const u8 {
    var addrs: std.AutoArrayHashMapUnmanaged(P.Address, std.ArrayList(u256)) = .empty;
    const post = if (t.get("postState")) |ps| ps.object else null;
    for ([_]?json.ObjectMap{ t.get("pre").?.object, post }) |m| if (m) |obj| {
        var it = obj.iterator();
        while (it.next()) |kv| {
            const gop = try addrs.getOrPut(ar, try fx.hexAddr(kv.key_ptr.*));
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            if (kv.value_ptr.object.get("storage")) |sto| {
                var sit = sto.object.iterator();
                while (sit.next()) |e| try gop.value_ptr.append(ar, try fx.hexU256(e.key_ptr.*));
            }
        }
    };
    for ([_]u8{ 0xde, 0xdf }) |b| try addrs.put(ar, @splat(b), .empty);
    for (addrs.keys(), addrs.values()) |a, *sl| {
        try sl.append(ar, 0xdead_beef);
        try sl.append(ar, std.math.maxInt(u256));
        const r = zest.proof.prove(ar, st, a, sl.items) catch |e| return try std.fmt.allocPrint(ar, "proof of {x}: {t}", .{ &a, e });
        zest.proof.verifyAccount(root, &r) catch |e| return try std.fmt.allocPrint(ar, "proof of {x} does not verify against the head root: {t}", .{ &a, e });
        if (post) |ps| {
            var found: ?json.ObjectMap = null;
            var pit = ps.iterator();
            while (pit.next()) |kv| if (std.mem.eql(u8, &(try fx.hexAddr(kv.key_ptr.*)), &a)) {
                found = kv.value_ptr.object;
            };
            if (found) |o| {
                if (r.nonce != try fx.hexU64(o.get("nonce").?.string) or r.balance != try fx.hexU256(o.get("balance").?.string))
                    return try std.fmt.allocPrint(ar, "proof of {x}: nonce/balance differ from postState", .{&a});
                for (r.storage_proof) |sp| {
                    var want: u256 = 0;
                    var sit = o.get("storage").?.object.iterator();
                    while (sit.next()) |e| if (try fx.hexU256(e.key_ptr.*) == P.u256FromBytes(&sp.key)) {
                        want = try fx.hexU256(e.value_ptr.string);
                    };
                    if (sp.value != want) return try std.fmt.allocPrint(ar, "proof of {x}: slot {x} = {x}, postState {x}", .{ &a, P.u256FromBytes(&sp.key), sp.value, want });
                }
            } else if (r.account_proof.len > 0 and (r.nonce != 0 or r.balance != 0)) {
                return try std.fmt.allocPrint(ar, "proof of {x}: present but absent from postState", .{&a});
            }
        }
        _ = ctx.proofs.fetchAdd(1, .monotonic);
        _ = ctx.slot_proofs.fetchAdd(r.storage_proof.len, .monotonic);
    }
    return null;
}

fn runCase(ctx: *Ctx, ar: Allocator, t: json.ObjectMap, spec: *const fx.ChainSpec) !?[]const u8 {
    const gpa = std.heap.smp_allocator;

    var st = State.init(gpa);
    defer st.deinit();
    var db: zest.db.statedb.Db = undefined;
    var db_path: ?[:0]const u8 = null;
    if (ctx.db_dir) |base| {
        const p = try std.fmt.allocPrintSentinel(ar, "{s}/case-{d}", .{ base, ctx.case_seq.fetchAdd(1, .monotonic) }, 0);
        try std.Io.Dir.cwd().createDirPath(ctx.io, p);
        db = try .open(gpa, p, .{ .record_min = ctx.record_min, .ref_min = @min(2, ctx.record_min), .lmdb = .{ .no_sync = true, .map_size = 1 << 32 } });
        db_path = p;
        st.attach(&db);
        if (ctx.cold) st.cache_limit = 0; // drop the cache after every block: all reads hit the database
        try st.enableTracking();
    }
    defer if (db_path) |p| {
        db.close();
        std.Io.Dir.cwd().deleteTree(ctx.io, p) catch {};
    };
    try fx.loadAlloc(gpa, ar, &st, t.get("pre").?.object);

    // Genesis.
    const genesis_raw = try fx.hexBytes(ar, t.get("genesisRLP").?.string);
    const gtop = try rlp.decode(genesis_raw);
    var git = try gtop.list();
    const genesis = try blk.decodeHeader((try git.next()).?);
    if (db_path != null) {
        _ = try st.commitRoot();
        try zest.chain.tree.Tree.commitBase(&st, &genesis);
    }
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &genesis.state_root)) return "genesis state root mismatch";

    // Incremental root + block undo log (no per-block state copies).
    if (db_path == null) try st.enableTracking();
    // Every imported block by hash; a block may extend any of them (side chains).
    var tree = try zest.chain.tree.Tree.init(gpa, spec, &st, genesis, 32);
    defer tree.deinit();

    for (t.get("blocks").?.array.items, 0..) |bj, bi| {
        const b = bj.object;
        const expect_invalid = b.get("expectException") != null and b.get("blockHeader") == null;
        const raw = try fx.hexBytes(ar, b.get("rlp").?.string);

        const block = blk.decodeBlock(ar, raw, spec.chain_id) catch |e| {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: decode failed: {t}", .{ bi, e });
        };
        if (tree.get(block.header.hash) != null) {
            if (expect_invalid) return try std.fmt.allocPrint(ar, "block {d}: expected invalid, but it was imported before", .{bi});
            continue; // already imported
        }
        const parent = (tree.header(block.header.parent_hash) orelse {
            if (expect_invalid) continue; // unknown parent: never imported
            return try std.fmt.allocPrint(ar, "block {d}: unknown parent", .{bi});
        }).*;
        // Side chain: move the state to the parent first.
        tree.checkout(parent.hash) catch |e| return try std.fmt.allocPrint(ar, "block {d}: side chain off block {d}: {t}", .{ bi, parent.number, e });
        const cfg = spec.configAt(block.header.timestamp) orelse {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: no implemented fork at timestamp {d}", .{ bi, block.header.timestamp });
        };
        blk.validateHeader(&cfg, &block.header, &parent) catch |e| {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: header rejected: {t}", .{ bi, e });
        };
        const anc = try tree.ancestry(ar, parent.hash);
        var witness_accepted: ?bool = null;
        if (ctx.witness and db_path == null) {
            const w = try witnessRun(gpa, ar, &cfg, &st, &block, anc.hashes, anc.base, raw.len, parent.state_root, ctx.witness_lazy);
            if (w.err) |msg| return try std.fmt.allocPrint(ar, "block {d}: witness path: {s}", .{ bi, msg });
            witness_accepted = w.accepted;
        }

        var traced_gas: []?struct { gas: u64, ok: bool } = &.{};
        if (ctx.trace and db_path == null and !expect_invalid) {
            traced_gas = try ar.alloc(@TypeOf(traced_gas[0]), block.txs.len);
            for (traced_gas, 0..) |*g, ti| {
                var ct: zest.evm.tracer.CallTracer = .{ .ar = ar };
                const tt = ct.tracer();
                const o = zest.chain.trace.traceTx(gpa, ar, &cfg, &st, &block, anc.hashes, anc.base, ti, &tt, &ct.log_base) catch |e| {
                    g.* = null;
                    try st.rollbackBlock();
                    if (e == error.InvalidTransaction) continue;
                    return try std.fmt.allocPrint(ar, "block {d} tx {d}: traced replay: {t}", .{ bi, ti, e });
                };
                try st.rollbackBlock();
                g.* = switch (o) {
                    .ok => |r| .{ .gas = r.gas_used, .ok = r.status },
                    .invalid => null,
                };
                if (g.*) |x| if (ct.root.?.gas_used != x.gas or (ct.root.?.err == null) != x.ok)
                    return try std.fmt.allocPrint(ar, "block {d} tx {d}: callTracer top frame disagrees with the outcome", .{ bi, ti });
            }
        }
        blk.execute(gpa, ar, &cfg, &st, &block, anc.hashes, anc.base, raw.len) catch |e| {
            if (e == error.StateStore) return "state store failure";
            try st.rollbackBlock();
            if (ctx.verify_root and !std.mem.eql(u8, &(try st.commitRoot()), &(try st.stateRoot(gpa))))
                return try std.fmt.allocPrint(ar, "block {d}: incremental root diverged after rollback", .{bi});
            if (witness_accepted == true) return try std.fmt.allocPrint(ar, "block {d}: witness path accepted a block the normal path rejected ({t})", .{ bi, e });
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: execution rejected: {t}", .{ bi, e });
        };
        if (witness_accepted == false) return try std.fmt.allocPrint(ar, "block {d}: witness path rejected a block the normal path accepted", .{bi});
        if (expect_invalid) {
            return try std.fmt.allocPrint(ar, "block {d}: accepted a block expected to fail ({s})", .{ bi, b.get("expectException").?.string });
        }
        if (ctx.verify_root and !std.mem.eql(u8, &(try st.commitRoot()), &(try st.stateRoot(gpa))))
            return try std.fmt.allocPrint(ar, "block {d}: incremental root != from-scratch root", .{bi});
        var prev_cum: u64 = 0;
        // Only with tracing on (`traced_gas` is empty otherwise: a multi-object `for` over unequal
        // lengths is a safety panic, and silent UB in ReleaseFast — found by the ReleaseSafe gate).
        if (traced_gas.len != 0 and traced_gas.len != st.last_receipts.len)
            return try std.fmt.allocPrint(ar, "block {d}: {d} traced txs, {d} receipts", .{ bi, traced_gas.len, st.last_receipts.len });
        if (traced_gas.len != 0) for (traced_gas, st.last_receipts, 0..) |g, rc, ti| {
            const x = g orelse return try std.fmt.allocPrint(ar, "block {d} tx {d}: replay invalid in an accepted block", .{ bi, ti });
            const d = try zest.rpc.chaindata.decodeReceipt(ar, rc);
            if (d.cumulative_gas - prev_cum != x.gas or d.status != x.ok)
                return try std.fmt.allocPrint(ar, "block {d} tx {d}: traced gas {d} / status {}, receipt {d} / {}", .{ bi, ti, x.gas, x.ok, d.cumulative_gas - prev_cum, d.status });
            prev_cum = d.cumulative_gas;
            _ = ctx.traced.fetchAdd(1, .monotonic);
        };
        // Head while importing: a child of the head, or a longer side chain
        // (moved in the block's own transaction).
        const make_head = std.mem.eql(u8, &parent.hash, &tree.head) or block.header.number > tree.header(tree.head).?.number;
        try tree.commitBlock(&block, raw.len, st.last_receipts, .{ .make_head = make_head });
    }

    // Canonical head = the fixture's expectation. Without side chains it must be
    // the head reached by import; with them, any imported block may be chosen.
    const last = try fx.hexHash(t.get("lastblockhash").?.string);
    if (!std.mem.eql(u8, &tree.head, &last)) {
        if (!tree.forked or tree.get(last) == null) return "final head != lastblockhash";
        try tree.setHead(last);
    }
    tree.checkout(tree.head) catch |e| return try std.fmt.allocPrint(ar, "reorg to lastblockhash: {t}", .{e});
    // The final state (after any rolled-back invalid blocks) must be exactly the head's state.
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &tree.header(tree.head).?.state_root)) return "final state != head state root (bad rollback?)";
    if (db_path != null) {
        if (try fx.checkChainStore(ar, &db, &tree, spec.chain_id)) |why| return why;
    }
    if (ctx.prove) if (try proveAll(ctx, ar, &st, t, tree.header(tree.head).?.state_root)) |why| return why;
    if (ctx.unwind and db_path != null) {
        // Back through every block the changesets still cover. (An open
        // transaction holds at most the empty re-apply after a rejected block.)
        db.abort();
        // The store holds the head's branch: its state roots by block number.
        const hh = tree.header(tree.head).?;
        const sh = (try db.getHead()).?;
        if (sh.number != hh.number or !std.mem.eql(u8, &sh.hash, &hh.hash)) return "store head != chain head";
        const top = sh.number;
        const roots = try ar.alloc(P.Hash, top + 1 - genesis.number);
        var cur = hh;
        while (true) {
            roots[cur.number - genesis.number] = cur.state_root;
            if (cur.number == genesis.number) break;
            cur = tree.header(cur.parent_hash).?;
        }
        const lowest = @max(genesis.number, top - @min(top, db.opts.history));
        var n = top;
        while (n > lowest) {
            n -= 1;
            try st.unwind(n);
            if (!std.mem.eql(u8, &(try db.referenceRoot(gpa)), &roots[n - genesis.number]))
                return try std.fmt.allocPrint(ar, "unwind to block {d}: state root mismatch", .{n});
            _ = try db.checkRecords(gpa);
            db.abort();
        }
    }
    return null;
}

