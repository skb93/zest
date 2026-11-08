//! zest-crashtest: crash recovery of the disk node (state + chain store).
//!
//!   zest-crashtest --scratch <dir> [--fork Osaka] [--iters N] [--overlap]
//!                  [--seed S] [--min-blocks K] [--max-cases M] [--record-min N]
//!                  [--finalize-lag K] [--separate-fc]
//!                  [--history keep_last:N|since:N] [--expire-batch B] [--expire-step S]
//!                  <dir-or-file>...
//!
//! For each EEST BlockchainTest case with at least K (default 2) valid blocks
//! (also the forked chains of `tools/sidechain-fixtures.py`), N iterations
//! (default 8), each on a fresh store under <dir>:
//!   1. a forked child opens the store, commits the pre-state as the base
//!      (`Tree.commitBase`) and imports the fixture's blocks like
//!      zest-blocktest --db (`Tree.commitBlock`, reorgs through the tree);
//!      a commit hook publishes, through shared memory, every commit it is
//!      about to make and every commit that returned (the state head each
//!      leaves);
//!   2. the parent SIGKILLs it after a random delay (iteration 0 is an
//!      uninterrupted run that measures the timeline: 7 in 8 kills uniform
//!      between the base commit and the end, 1 in 8 anywhere, incl. while the
//!      store opens and the pre-state commits);
//!   3. the parent reopens the store and requires: the state head is one the
//!      child committed — the last that returned, or the one in flight
//!      (`--overlap`: or up to two commits earlier: `Options.overlap_sync`
//!      rolls back to the previous meta page); `chaindb.verify` (state head
//!      is a stored block with the store's root, canonical index = the
//!      fork-choice head's branch, tx index) and `checkRecords` and the
//!      from-scratch root, BEFORE any repair; then `Tree.open` (restores the
//!      tree, moves the state to the head if needed), the same checks again;
//!   4. it imports the rest of the chain into the reopened node, and requires
//!      the fixture's final head (`lastblockhash`), state root = head root
//!      (from-scratch), and `fixture.checkChainStore`.
//! Killed before the base committed → the store must be empty; then the
//! parent starts it as a fresh node. `--finalize-lag K`: after each new head,
//! `setForkChoice(head, a, a)` with `a` = the head's ancestor K below (pruning
//! of changesets + the tree under crashes; restarts then restore from the
//! finalized block; for linear chains: a side chain forking below the
//! finalized block is rejected, as it should be). `--separate-fc`: a new head
//! moves in its own fork-choice transaction after the block's commit (engine
//! style: newPayload, then forkchoiceUpdated) instead of in the block's
//! transaction, so restarts find the state ahead of the head and repair it.
//! `--history`: a history-expiry policy (`chaindb.Options.history`; needs
//! `--finalize-lag`): bodies, receipts and tx-index entries of finalized
//! canonical blocks expire in batches of at most B blocks (`--expire-batch`,
//! default 1: a long backlog, many batches) inside the fork-choice
//! transaction, plus `--expire-step S`: after each new head a separate
//! `Tree.expireHistory(S)` transaction (the catch-up path; 0 = off). Every
//! check above then also covers the expired range (`chaindb.verify`: no
//! body/receipts/tx index below the tail; `checkChainStore`: expired reads
//! answer `HistoryExpired`).
//! Single-threaded (forks).

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const rlp = zest.rlp;
const statedb = zest.db.statedb;
const chaindb = zest.db.chaindb;
const Tree = zest.chain.tree.Tree;
const json = std.json;
const Allocator = std.mem.Allocator;
const fx = @import("fixture.zig");

const max_commits = 1 << 14;

/// Shared with the child (MAP_SHARED): the state head after each commit.
const Shared = struct {
    /// Index of the commit in flight / of the last one that returned (-1: none).
    committing: std.atomic.Value(i64),
    done: std.atomic.Value(i64),
    /// Monotonic time at which the child's base commit returned.
    base_ns: std.atomic.Value(u64),
    /// ... and at which its import finished (before closing the store).
    end_ns: std.atomic.Value(u64),
    /// Self-kill: SIGKILL in the hook of commit `kill_at` (-1: never), before
    /// it (`kill_after` false) or after it returned.
    kill_at: std.atomic.Value(i64),
    kill_after: std.atomic.Value(bool),
    heads: [max_commits]Slot,
    const Slot = struct { has: bool, number: u64, hash: P.Hash, root: P.Hash };
};

const Ctx = struct {
    io: std.Io,
    scratch: []const u8,
    fork: []const u8,
    fork_id: zest.evm.interpreter.Fork,
    iters: usize = 8,
    overlap: bool = false,
    min_blocks: usize = 2,
    /// Finalize the head's ancestor this many blocks below it after each new head (pruning under crashes).
    finalize_lag: ?u64 = null,
    /// Move the head in its own fork-choice transaction after each block (engine style).
    separate_fc: bool = false,
    max_cases: usize = std.math.maxInt(usize),
    record_min: u64 = 2,
    chain_opts: chaindb.Options = .{},
    expire_step: u64 = 0,
    rng: std.Random.DefaultPrng,
    shared: *Shared,
    seq: usize = 0,
    // Totals.
    cases: usize = 0,
    runs: usize = 0,
    killed: usize = 0,
    self_killed: usize = 0,
    finished_first: usize = 0,
    empty: usize = 0,
    repaired: usize = 0,
    behind: [4]usize = @splat(0),
    in_flight_landed: usize = 0,
    reorg_commits: usize = 0,
    /// Blocks expired in the final stores (summed over runs).
    expired: u64 = 0,
    fail: usize = 0,
};

fn nowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var files: std.ArrayList([]const u8) = .empty;
    const mem = std.c.mmap(null, @sizeOf(Shared), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    var ctx: Ctx = .{ .io = init.io, .scratch = "", .fork = "Osaka", .fork_id = .osaka, .rng = .init(1), .shared = @ptrCast(@alignCast(mem)) };
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--fork")) {
            i += 1;
            ctx.fork = args[i];
            ctx.fork_id = try fx.parseFork(args[i]);
        } else if (std.mem.eql(u8, a, "--scratch")) {
            i += 1;
            ctx.scratch = args[i];
        } else if (std.mem.eql(u8, a, "--iters")) {
            i += 1;
            ctx.iters = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--seed")) {
            i += 1;
            ctx.rng = .init(try std.fmt.parseInt(u64, args[i], 10));
        } else if (std.mem.eql(u8, a, "--min-blocks")) {
            i += 1;
            ctx.min_blocks = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--max-cases")) {
            i += 1;
            ctx.max_cases = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--record-min")) {
            i += 1;
            ctx.record_min = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, a, "--finalize-lag")) {
            i += 1;
            ctx.finalize_lag = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, a, "--history")) {
            i += 1;
            const v = args[i];
            const colon = std.mem.indexOfScalar(u8, v, ':') orelse return error.BadHistory;
            const n = try std.fmt.parseInt(u64, v[colon + 1 ..], 10);
            ctx.chain_opts.history = if (std.mem.eql(u8, v[0..colon], "keep_last")) .{ .keep_last = n } else if (std.mem.eql(u8, v[0..colon], "since")) .{ .since_block = n } else return error.BadHistory;
            if (ctx.chain_opts.expire_blocks == 64) ctx.chain_opts.expire_blocks = 1;
        } else if (std.mem.eql(u8, a, "--expire-batch")) {
            i += 1;
            ctx.chain_opts.expire_blocks = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--expire-step")) {
            i += 1;
            ctx.expire_step = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, a, "--separate-fc")) {
            ctx.separate_fc = true;
        } else if (std.mem.eql(u8, a, "--overlap")) {
            ctx.overlap = true;
        } else try fx.collect(init.io, arena, a, &files);
    }
    if (ctx.scratch.len == 0) return error.NeedScratch;
    fx.sortPaths(files.items);
    try std.Io.Dir.cwd().createDirPath(init.io, ctx.scratch);

    for (files.items) |path| {
        if (ctx.cases >= ctx.max_cases) break;
        runFile(&ctx, path) catch |e| {
            std.debug.print("{s}: error {t}\n", .{ path, e });
            ctx.fail += 1;
        };
    }
    std.debug.print("TOTAL cases {d} runs {d} (killed {d} of which {d} self-killed at a commit boundary, finished before the kill {d}, killed before the base {d}) repaired-on-open {d} reopened-behind-last-commit 0:{d} 1:{d} 2:{d} in-flight-commit-landed {d} expired-blocks {d} fail {d}{s}\n", .{
        ctx.cases,     ctx.runs,      ctx.killed,    ctx.self_killed, ctx.finished_first, ctx.empty, ctx.repaired,
        ctx.behind[0], ctx.behind[1], ctx.behind[2], ctx.in_flight_landed, ctx.expired, ctx.fail, if (ctx.overlap) " (overlap_sync)" else "",
    });
    if (ctx.fail != 0) std.process.exit(1);
}

fn runFile(ctx: *Ctx, path: []const u8) !void {
    const gpa = std.heap.smp_allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    const src = try std.Io.Dir.cwd().readFileAlloc(ctx.io, path, ar, .limited(1 << 30));
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});
    var it = root.object.iterator();
    while (it.next()) |kv| {
        if (ctx.cases >= ctx.max_cases) return;
        const t = kv.value_ptr.object;
        var valid: usize = 0;
        for (t.get("blocks").?.array.items) |b| {
            if (b.object.get("expectException") == null) valid += 1;
        }
        if (valid < ctx.min_blocks) continue;
        const spec = switch (try fx.caseSpec(ar, t, ctx.fork, ctx.fork_id)) {
            .run => |s| s,
            else => continue,
        };
        ctx.cases += 1;
        // Base commit and end of the import (ns after fork), commits of a complete run.
        var budget_ns: [3]u64 = .{ 0, 0, 0 };
        for (0..ctx.iters) |iter| {
            ctx.runs += 1;
            if (runOnce(ctx, t, &spec, iter, &budget_ns)) |why| {
                ctx.fail += 1;
                std.debug.print("FAIL {s}\n     {s}\n     iteration {d}: {s}\n", .{ path, kv.key_ptr.*, iter, why });
                break;
            }
        }
    }
}

fn dbOptions(ctx: *const Ctx) statedb.Options {
    return .{ .record_min = ctx.record_min, .ref_min = @min(2, ctx.record_min), .overlap_sync = ctx.overlap, .lmdb = .{ .no_sync = true, .map_size = 1 << 32 } };
}

/// One iteration; returns a failure reason or null.
fn runOnce(ctx: *Ctx, t: json.ObjectMap, spec: *const fx.ChainSpec, iter: usize, budget_ns: *[3]u64) ?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    const dir = std.fmt.allocPrintSentinel(ar, "{s}/crash-{d}", .{ ctx.scratch, ctx.seq }, 0) catch return "oom";
    ctx.seq += 1;
    std.Io.Dir.cwd().deleteTree(ctx.io, dir) catch {};
    std.Io.Dir.cwd().createDirPath(ctx.io, dir) catch return "cannot create the store directory";
    var keep = false; // a failing store is kept for inspection
    defer if (!keep) std.Io.Dir.cwd().deleteTree(ctx.io, dir) catch {};

    const sh = ctx.shared;
    sh.committing.store(-1, .seq_cst);
    sh.done.store(-1, .seq_cst);
    // 1 in 4 kills: the child kills itself inside its hook, right before or
    // right after a random commit (the transaction boundaries exactly).
    const self_kill = iter > 0 and budget_ns[2] > 0 and ctx.rng.random().uintLessThan(u8, 4) == 0;
    sh.kill_at.store(if (self_kill) @intCast(ctx.rng.random().uintLessThan(u64, budget_ns[2])) else -1, .seq_cst);
    sh.kill_after.store(ctx.rng.random().boolean(), .seq_cst);
    const t0 = nowNs();
    const pid = std.c.fork();
    if (pid == 0) {
        // Child: a node importing the fixture until it is killed (or done).
        const code: u8 = if (child(ctx, t, spec, dir)) |why| blk_: {
            std.debug.print("child: {s}\n", .{why});
            break :blk_ 3;
        } else 0;
        std.c._exit(code);
    }
    if (pid < 0) return "fork failed";
    if (iter > 0 and !self_kill) {
        // 1 in 8 anywhere in the run (incl. opening + the base), else after the base commit.
        const rnd = ctx.rng.random();
        const lo = if (rnd.uintLessThan(u8, 8) == 0) 0 else budget_ns[0];
        const delay = lo + rnd.uintLessThan(u64, @max(budget_ns[1] -| lo, 1000));
        const ts: std.c.timespec = .{ .sec = @intCast(delay / std.time.ns_per_s), .nsec = @intCast(delay % std.time.ns_per_s) };
        _ = std.c.nanosleep(&ts, null);
        _ = std.c.kill(pid, .KILL);
    }
    var status: c_int = 0;
    _ = std.c.waitpid(pid, &status, 0);
    const sig = status & 0x7f;
    const exit_code = (status >> 8) & 0xff;
    if (sig == 0 and exit_code == 0) {
        // A complete run: its timeline (and commit count) for the next kills.
        budget_ns[0] = sh.base_ns.load(.seq_cst) -| t0;
        budget_ns[1] = sh.end_ns.load(.seq_cst) -| t0;
        budget_ns[2] = @intCast(sh.done.load(.seq_cst) + 1);
    }
    if (sig == 9) {
        ctx.killed += 1;
        if (self_kill) ctx.self_killed += 1;
    } else {
        if (sig != 0 or exit_code != 0) return std.fmt.allocPrint(ar, "child failed (signal {d}, exit {d})", .{ sig, exit_code }) catch "child failed";
        if (iter > 0) ctx.finished_first += 1;
    }
    const why = parentCheck(ctx, ar, t, spec, dir) catch |e| @as([]const u8, std.fmt.allocPrint(ar, "parent: {t}", .{e}) catch "parent error");
    if (why != null) {
        keep = true;
        std.debug.print("     store kept: {s} (kill_at {d} after {})\n", .{ dir, sh.kill_at.load(.seq_cst), sh.kill_after.load(.seq_cst) });
    }
    return why;
}

fn hook(c: *anyopaque, landed: bool, head: ?statedb.Head) void {
    const sh: *Shared = @ptrCast(@alignCast(c));
    if (!landed) {
        const k = sh.done.load(.seq_cst) + 1;
        if (k >= max_commits) return;
        const slot: *Shared.Slot = &sh.heads[@intCast(k)];
        slot.* = if (head) |h| .{ .has = true, .number = h.number, .hash = h.hash, .root = h.state_root } else .{ .has = false, .number = 0, .hash = @splat(0), .root = @splat(0) };
        sh.committing.store(k, .seq_cst);
        if (k == sh.kill_at.load(.seq_cst) and !sh.kill_after.load(.seq_cst)) _ = std.c.kill(std.c.getpid(), .KILL);
    } else {
        const k = sh.committing.load(.seq_cst);
        sh.done.store(k, .seq_cst);
        if (k == sh.kill_at.load(.seq_cst) and sh.kill_after.load(.seq_cst)) _ = std.c.kill(std.c.getpid(), .KILL);
    }
}

const Node = struct {
    db: statedb.Db,
    st: State,

    fn open(n: *Node, ctx: *const Ctx, dir: [:0]const u8) !void {
        n.db = try statedb.Db.open(std.heap.smp_allocator, dir, dbOptions(ctx));
        n.st = State.init(std.heap.smp_allocator);
        n.st.attach(&n.db);
        n.st.cache_limit = 0;
        try n.st.enableTracking();
    }

    fn close(n: *Node) void {
        n.st.deinit();
        n.db.close();
    }
};

/// Fresh node: the pre-state as the base, then a tree on it.
fn startFresh(ctx: *const Ctx, ar: Allocator, t: json.ObjectMap, spec: *const fx.ChainSpec, n: *Node) !Tree {
    const gpa = std.heap.smp_allocator;
    try fx.loadAlloc(gpa, ar, &n.st, t.get("pre").?.object);
    const genesis = try genesisOf(ar, t);
    _ = try n.st.commitRoot();
    try Tree.commitBase(&n.st, &genesis);
    var tree = try Tree.init(gpa, spec, &n.st, genesis, 0);
    tree.chain_opts = ctx.chain_opts;
    return tree;
}

fn genesisOf(ar: Allocator, t: json.ObjectMap) !blk.Header {
    const raw = try fx.hexBytes(ar, t.get("genesisRLP").?.string);
    var git = try (try rlp.decode(raw)).list();
    return blk.decodeHeader((try git.next()).?);
}

fn child(ctx: *Ctx, t: json.ObjectMap, spec: *const fx.ChainSpec, dir: [:0]const u8) ?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    const ar = arena_state.allocator();
    var n: Node = undefined;
    n.open(ctx, dir) catch |e| return @errorName(e);
    n.db.commit_hook = .{ .ctx = ctx.shared, .f = hook };
    var tree = startFresh(ctx, ar, t, spec, &n) catch |e| return @errorName(e);
    ctx.shared.base_ns.store(nowNs(), .seq_cst);
    if (importRest(ctx, ar, t, spec, &n, &tree) catch |e| @errorName(e)) |why| return why;
    ctx.shared.end_ns.store(nowNs(), .seq_cst);
    tree.deinit();
    n.close();
    return null;
}

/// Import every fixture block the tree does not know yet (zest-blocktest's
/// rules), then make `lastblockhash` the head and move the state there.
fn importRest(ctx: *const Ctx, ar: Allocator, t: json.ObjectMap, spec: *const fx.ChainSpec, n: *Node, tree: *Tree) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    const lag = ctx.finalize_lag;
    const separate_fc = ctx.separate_fc;
    const st = &n.st;
    for (t.get("blocks").?.array.items, 0..) |bj, bi| {
        const b = bj.object;
        const expect_invalid = b.get("expectException") != null;
        const raw = try fx.hexBytes(ar, b.get("rlp").?.string);
        const block = try ar.create(blk.Block);
        block.* = blk.decodeBlock(ar, raw, spec.chain_id) catch |e| {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: decode failed: {t}", .{ bi, e });
        };
        if (try tree.isKnown(block.header.hash)) continue;
        const parent = (tree.header(block.header.parent_hash) orelse {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: unknown parent", .{bi});
        }).*;
        try tree.checkout(parent.hash);
        const cfg = spec.configAt(block.header.timestamp) orelse return "no implemented fork";
        blk.validateHeader(&cfg, &block.header, &parent) catch {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: header rejected", .{bi});
        };
        const anc = try tree.ancestry(ar, parent.hash);
        blk.execute(gpa, ar, &cfg, st, block, anc.hashes, anc.base, raw.len) catch |e| {
            if (e == error.StateStore) return "state store failure";
            try st.rollbackBlock();
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: execution rejected: {t}", .{ bi, e });
        };
        if (expect_invalid) return try std.fmt.allocPrint(ar, "block {d}: accepted a block expected to fail", .{bi});
        const make_head = std.mem.eql(u8, &parent.hash, &tree.head) or block.header.number > tree.header(tree.head).?.number;
        try tree.commitBlock(block, raw.len, st.last_receipts, .{ .make_head = make_head and !separate_fc });
        if (make_head and separate_fc) try tree.setHead(block.header.hash); // engine style: newPayload, then forkchoiceUpdated
        if (make_head) if (lag) |l| {
            // Finalize (and mark safe) the head's ancestor `l` below it: prunes.
            if (block.header.number >= l) {
                var fin: ?P.Hash = tree.head;
                for (0..l) |_| fin = if (fin) |f| (if (tree.get(f)) |nd| (if (nd.block != null) nd.header.parent_hash else null) else null) else null;
                if (fin) |f| if (tree.get(f) != null) try tree.setForkChoice(tree.head, f, f);
            }
            // The catch-up path: an expiry batch in its own transaction.
            if (ctx.expire_step > 0) _ = try tree.expireHistory(ctx.expire_step, 1 << 20);
        };
    }
    const last = try fx.hexHash(t.get("lastblockhash").?.string);
    if (!std.mem.eql(u8, &tree.head, &last)) {
        if (tree.get(last) == null) return "final head != lastblockhash";
        try tree.setHead(last);
    }
    try tree.checkout(tree.head);
    return null;
}

fn sameHead(s: Shared.Slot, h: ?statedb.Head) bool {
    const x = h orelse return !s.has;
    return s.has and s.number == x.number and std.mem.eql(u8, &s.hash, &x.hash) and std.mem.eql(u8, &s.root, &x.state_root);
}

fn parentCheck(ctx: *Ctx, ar: Allocator, t: json.ObjectMap, spec: *const fx.ChainSpec, dir: [:0]const u8) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var n: Node = undefined;
    try n.open(ctx, dir);
    defer n.close();
    const sh = ctx.shared;
    const done = sh.done.load(.seq_cst);
    const committing = sh.committing.load(.seq_cst);
    const head = try n.db.getHead();

    // 1. The reopened state head is a head some commit left.
    const none: Shared.Slot = .{ .has = false, .number = 0, .hash = @splat(0), .root = @splat(0) };
    var matched: ?i64 = null;
    var k = committing;
    const lowest = done - @as(i64, if (ctx.overlap) 2 else 0);
    while (k >= lowest) : (k -= 1) {
        const slot = if (k < 0) none else sh.heads[@intCast(k)];
        if (sameHead(slot, head)) {
            matched = k;
            break;
        }
        if (k < 0) break;
    }
    const m = matched orelse return try std.fmt.allocPrint(ar, "reopened state head (number {?d}) is none of commits {d}..{d} (done {d})", .{ if (head) |h| h.number else null, lowest, committing, done });
    if (m > done) ctx.in_flight_landed += 1 else ctx.behind[@intCast(@min(3, done - m))] += 1;

    var tree = blk_: {
        if (head == null) {
            // Killed before the base landed: an empty store, started afresh.
            ctx.empty += 1;
            break :blk_ try startFresh(ctx, ar, t, spec, &n);
        }
        // 2. Before any repair: the store's own invariants.
        _ = chaindb.verify(&n.db, ar, ctx.chain_opts) catch |e| return try std.fmt.allocPrint(ar, "after the crash, before open: chain store: {t}", .{e});
        if (!std.mem.eql(u8, &(try n.db.referenceRoot(gpa)), &head.?.state_root)) return "after the crash: from-scratch root != state head root";
        _ = n.db.checkRecords(gpa) catch |e| return try std.fmt.allocPrint(ar, "after the crash: checkRecords: {t}", .{e});
        n.db.abort();
        // 3. Restart.
        var tr = Tree.open(gpa, spec, &n.st, .{ .chain = ctx.chain_opts }) catch |e| return try std.fmt.allocPrint(ar, "Tree.open: {t}", .{e});
        if (tr.repaired) ctx.repaired += 1;
        errdefer tr.deinit();
        if (!std.mem.eql(u8, &tr.at, &tr.head)) return "after open: state not at the head";
        const hh = tr.header(tr.head).?;
        const sh2 = (try n.db.getHead()).?;
        if (sh2.number != hh.number or !std.mem.eql(u8, &sh2.hash, &hh.hash) or !std.mem.eql(u8, &sh2.state_root, &hh.state_root)) return "after open: store head != tree head";
        if (!std.mem.eql(u8, &(try n.st.stateRoot(gpa)), &hh.state_root)) return "after open: state root != head header root";
        _ = chaindb.verify(&n.db, ar, ctx.chain_opts) catch |e| return try std.fmt.allocPrint(ar, "after open: chain store: {t}", .{e});
        _ = n.db.checkRecords(gpa) catch |e| return try std.fmt.allocPrint(ar, "after open: checkRecords: {t}", .{e});
        n.db.abort();
        break :blk_ tr;
    };
    defer tree.deinit();
    // 4. The rest of the chain.
    if (try importRest(ctx, ar, t, spec, &n, &tree)) |why| return why;
    const hh = tree.header(tree.head).?;
    if (!std.mem.eql(u8, &tree.head, &(try fx.hexHash(t.get("lastblockhash").?.string)))) return "final head != lastblockhash";
    if (!std.mem.eql(u8, &(try n.st.stateRoot(gpa)), &hh.state_root)) return "final state != head state root";
    if (try fx.checkChainStore(ar, &n.db, &tree, spec.chain_id)) |why| return why;
    ctx.expired += (try chaindb.verify(&n.db, ar, ctx.chain_opts)).expired;
    _ = try n.db.checkRecords(gpa);
    n.db.abort();
    return null;
}
