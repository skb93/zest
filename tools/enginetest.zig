//! zest-enginetest: run EEST BlockchainTestEngine fixtures
//! (`blockchain_tests_engine`): the chain is fed as `engine_newPayloadVN` calls.
//!
//!   zest-enginetest [--fork Shanghai|Cancun|Prague|Osaka] [--verbose] [--verify-root] [--negative]
//!                   [--db <scratch-dir> [--cold] [--record-min N] [--prefetch N]] <dir-or-file>...
//!
//! For each test: load the pre-state, rebuild the genesis header from its JSON
//! (its RLP hash must equal the fixture's `hash`), then process every payload
//! with `chain.payload.newPayload` against its parent (any VALID payload so far,
//! `chain.tree`; the state is moved there first; an unknown parent is SYNCING):
//!   * `errorCode` in the fixture → the call must fail with that JSON-RPC error
//!     (-32602 invalid params / -38005 unsupported fork) and change nothing;
//!   * `validationError` → status INVALID, state rolled back to the head;
//!   * neither → status VALID; the block becomes the head (an implicit
//!     forkchoiceUpdated, which is what every fixture does next).
//! The exact `validationError` kind is not compared (as in zest-blocktest).
//! Finally head == `lastblockhash`, the from-scratch root of the final state ==
//! the head's state root, and the fixture's `postState` hashes to that root too.
//!
//! `--negative` additionally submits corrupted copies of every VALID payload
//! first (one blockHash bit flipped; the expected blob versioned hashes with one
//! dropped, one spurious one appended, and the first two swapped when they
//! differ); each must come back INVALID without touching the state. The
//! v5.4.0 fixtures contain no versioned-hash mismatch of their own.
//!
//! `--db` runs every case against a fresh on-disk state database (LMDB) under
//! <scratch-dir> (deleted afterwards), as in zest-blocktest: the pre-state is
//! committed as the store's base with the genesis header (`Tree.commitBase`),
//! every VALID payload as its own block with its chain data in the same
//! transaction (`Tree.commitBlock`), the implicit forkchoiceUpdated as its own
//! fork-choice transaction (`Tree.setHead`: canonical index + pointers), and a
//! payload on a side chain reorgs the store through its changesets
//! (`chain.tree`); each case ends with `fixture.checkChainStore`. `--cold` drops the
//! state cache after every block (all reads hit the database); `--record-min`
//! sets the branch-record threshold.
//!
//! Networks and transitions follow zest-blocktest (`fixture.zig`): forks zest
//! does not implement (Paris and earlier, and transitions out of them) are counted
//! as unsupported, as are payload versions other than V2, V3 and V4 (V1 is pre-Shanghai).

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const pl = zest.chain.payload;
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
    negative: bool = false,
    db_dir: ?[]const u8 = null,
    cold: bool = false,
    record_min: u64 = 64,
    /// `--prefetch N` (with `--db`): N prefetch workers per payload (`chain/prefetch.zig`).
    prefetch: usize = 0,
    case_seq: std.atomic.Value(usize) = .init(0),
    /// Payload outcomes over all executed cases: VALID, INVALID, JSON-RPC error, negative copies.
    n_valid: std.atomic.Value(usize) = .init(0),
    n_invalid: std.atomic.Value(usize) = .init(0),
    n_error: std.atomic.Value(usize) = .init(0),
    n_negative: std.atomic.Value(usize) = .init(0),
    per_file: []Stats,
    printed: std.atomic.Value(usize) = .init(0),
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Prague";
    var verbose = false;
    var verify_root = false;
    var negative = false;
    var db_dir: ?[]const u8 = null;
    var cold = false;
    var record_min: u64 = 64;
    var prefetch: usize = 0;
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
        } else if (std.mem.eql(u8, args[i], "--negative")) {
            negative = true;
        } else if (std.mem.eql(u8, args[i], "--db")) {
            i += 1;
            db_dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--cold")) {
            cold = true;
        } else if (std.mem.eql(u8, args[i], "--prefetch")) {
            i += 1;
            prefetch = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--record-min")) {
            i += 1;
            record_min = try std.fmt.parseInt(u64, args[i], 10);
        } else try fx.collect(init.io, arena, args[i], &files);
    }
    fx.sortPaths(files.items);
    const fork_id = try fx.parseFork(fork);

    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = init.io, .files = files.items, .fork = fork, .fork_id = fork_id, .verbose = verbose, .verify_root = verify_root, .negative = negative, .db_dir = db_dir, .cold = cold, .record_min = record_min, .prefetch = prefetch, .per_file = per_file };
    const n = @min(std.Thread.getCpuCount() catch 4, 32);
    const threads = try arena.alloc(std.Thread, n);
    for (threads) |*t| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{&ctx});
    for (threads) |t| t.join();

    std.debug.print("payloads: valid {d}  invalid {d}  rpc-error {d}  negative copies {d}\n", .{ ctx.n_valid.raw, ctx.n_invalid.raw, ctx.n_error.raw, ctx.n_negative.raw });
    try fx.report(init.io, arena, files.items, per_file, "blockchain_tests_engine/", fork, verbose);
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
        if (unsupportedVersion(t)) |v| {
            stats.unsupported += 1;
            if (ctx.verbose) std.debug.print("UNSUPPORTED {s}\n     {s}\n     engine_newPayloadV{s}\n", .{ path, kv.key_ptr.*, v });
            continue;
        }
        if (try runCase(ctx, case_arena.allocator(), t, &spec)) |reason| {
            stats.fail += 1;
            if (ctx.verbose or ctx.printed.fetchAdd(1, .monotonic) < 40)
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, reason });
        } else stats.pass += 1;
    }
    return stats;
}

/// Shanghai payloads use engine_newPayloadV2, Cancun V3, Prague and Osaka (and BPO) V4.
fn unsupportedVersion(t: json.ObjectMap) ?[]const u8 {
    for (t.get("engineNewPayloads").?.array.items) |p| {
        const v = p.object.get("newPayloadVersion").?.string;
        if (!std.mem.eql(u8, v, "2") and !std.mem.eql(u8, v, "3") and !std.mem.eql(u8, v, "4")) return v;
    }
    return null;
}

fn describe(ar: Allocator, r: pl.Result) ![]const u8 {
    if (r.errorCode()) |c| return std.fmt.allocPrint(ar, "JSON-RPC error {d} ({t})", .{ c, r.err.? });
    if (r.err) |e| return std.fmt.allocPrint(ar, "{t} ({t})", .{ r.status, e });
    return std.fmt.allocPrint(ar, "{t}", .{r.status});
}

/// `--negative`: corrupted copies of a VALID payload must all be INVALID and
/// leave the state untouched. Returns the first copy that was not rejected.
fn negatives(ctx: *Ctx, ar: Allocator, cfg: *const blk.Config, st: *State, head: *const blk.Header, np: *const pl.NewPayload, hashes: []const P.Hash, hashes_base: u64) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    const pre = try st.commitRoot();
    var copies: [4]pl.NewPayload = undefined;
    var names: [4][]const u8 = undefined;
    var n: usize = 0;
    copies[n] = np.*;
    copies[n].payload.block_hash[31] ^= 1;
    names[n] = "blockHash bit flipped";
    n += 1;
    // V2 (Shanghai) has no versioned-hash list.
    const vh = np.versioned_hashes orelse &.{};
    if (np.versioned_hashes != null and vh.len > 0) {
        copies[n] = np.*;
        copies[n].versioned_hashes = vh[0 .. vh.len - 1];
        names[n] = "last versioned hash dropped";
        n += 1;
    }
    if (np.versioned_hashes != null) {
        const extra = try ar.alloc(P.Hash, vh.len + 1);
        @memcpy(extra[0..vh.len], vh);
        extra[vh.len] = if (vh.len > 0) vh[0] else P.hexBytes(32, "0100000000000000000000000000000000000000000000000000000000000000");
        copies[n] = np.*;
        copies[n].versioned_hashes = extra;
        names[n] = "spurious versioned hash appended";
        n += 1;
    }
    if (vh.len >= 2 and !std.mem.eql(u8, &vh[0], &vh[1])) {
        const sw = try ar.dupe(P.Hash, vh);
        std.mem.swap(P.Hash, &sw[0], &sw[1]);
        copies[n] = np.*;
        copies[n].versioned_hashes = sw;
        names[n] = "versioned hashes reordered";
        n += 1;
    }
    for (copies[0..n], names[0..n]) |*c, name| {
        const r = try pl.newPayload(gpa, ar, cfg, st, head, c, hashes, hashes_base);
        if (r.status != .invalid) return name;
        if (!std.mem.eql(u8, &(try st.commitRoot()), &pre)) return try std.fmt.allocPrint(ar, "{s}: state changed", .{name});
        _ = ctx.n_negative.fetchAdd(1, .monotonic);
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
        const path = try std.fmt.allocPrintSentinel(ar, "{s}/ecase-{d}", .{ base, ctx.case_seq.fetchAdd(1, .monotonic) }, 0);
        try std.Io.Dir.cwd().createDirPath(ctx.io, path);
        db = try .open(gpa, path, .{ .record_min = ctx.record_min, .ref_min = @min(2, ctx.record_min), .lmdb = .{ .no_sync = true, .map_size = 1 << 32 } });
        db_path = path;
        st.attach(&db);
        if (ctx.cold) st.cache_limit = 0;
        try st.enableTracking();
    }
    defer if (db_path) |path| {
        db.close();
        std.Io.Dir.cwd().deleteTree(ctx.io, path) catch {};
    };
    try fx.loadAlloc(gpa, ar, &st, t.get("pre").?.object);

    const genesis = fx.genesisHeader(ar, t.get("genesisBlockHeader").?.object) catch |e|
        return try std.fmt.allocPrint(ar, "genesis header: {t}", .{e});
    if (db_path != null) {
        // The pre-state is the store's base: genesis number and hash, no changeset.
        _ = try st.commitRoot();
        try zest.chain.tree.Tree.commitBase(&st, &genesis);
    }
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &genesis.state_root)) return "genesis state root mismatch";

    if (db_path == null) try st.enableTracking();
    // Every VALID payload by hash: a payload may extend any of them (side chains).
    var tree = try zest.chain.tree.Tree.init(gpa, spec, &st, genesis, 32);
    defer tree.deinit();

    for (t.get("engineNewPayloads").?.array.items, 0..) |pj, pi| {
        const p = pj.object;
        const version = try std.fmt.parseInt(u8, p.get("newPayloadVersion").?.string, 10);
        const expect_code: ?i32 = if (p.get("errorCode")) |c| try std.fmt.parseInt(i32, c.string, 10) else null;
        const expect_invalid = p.get("validationError") != null;

        const r: pl.Result = if (pl.fromJson(ar, version, p.get("params").?.array.items)) |np| r: {
            const cfg = spec.configAt(np.payload.timestamp) orelse
                return try std.fmt.allocPrint(ar, "payload {d}: no implemented fork at timestamp {d}", .{ pi, np.payload.timestamp });
            // A known parent off the working state: move the state there first.
            // An unknown parent is passed as the head: newPayload answers SYNCING.
            const parent = (tree.header(np.payload.parent_hash) orelse tree.header(tree.head).?).*;
            tree.checkout(parent.hash) catch |e| return try std.fmt.allocPrint(ar, "payload {d}: side chain off block {d}: {t}", .{ pi, parent.number, e });
            const anc = try tree.ancestry(ar, parent.hash);
            if (ctx.negative and expect_code == null and !expect_invalid) {
                if (try negatives(ctx, ar, &cfg, &st, &parent, &np, anc.hashes, anc.base)) |why|
                    return try std.fmt.allocPrint(ar, "payload {d}: negative copy ({s}) was not rejected", .{ pi, why });
            }
            var armed: ?zest.chain.prefetch.Armed = if (st.backend) |d| (if (ctx.prefetch > 0) zest.chain.prefetch.Armed{ .gpa = gpa, .db = d, .cfg = &cfg, .hashes = anc.hashes, .hashes_base = anc.base, .threads = ctx.prefetch } else null) else null;
            if (armed) |*a| a.arm();
            const r0 = pl.newPayload(gpa, ar, &cfg, &st, &parent, &np, anc.hashes, anc.base);
            if (armed) |*a| _ = a.disarm();
            break :r r0 catch |e| switch (e) {
                error.StateStore => return "state store failure",
                else => |x| return x,
            };
        } else |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => .{ .status = .invalid_params, .err = e },
        };

        if (expect_code) |c| {
            if (r.errorCode() != c)
                return try std.fmt.allocPrint(ar, "payload {d}: expected JSON-RPC error {d}, got {s}", .{ pi, c, try describe(ar, r) });
            _ = ctx.n_error.fetchAdd(1, .monotonic);
            continue; // an error response changes nothing
        }
        switch (r.status) {
            .valid => {
                if (expect_invalid)
                    return try std.fmt.allocPrint(ar, "payload {d}: VALID, expected INVALID ({s})", .{ pi, p.get("validationError").?.string });
                if (ctx.verify_root and !std.mem.eql(u8, &(try st.commitRoot()), &(try st.stateRoot(gpa))))
                    return try std.fmt.allocPrint(ar, "payload {d}: incremental root != from-scratch root", .{pi});
                _ = ctx.n_valid.fetchAdd(1, .monotonic);
                const blk_ = try ar.create(blk.Block);
                blk_.* = r.block.?;
                // newPayload: the block (and on disk its chain data) commits
                // with its state; the head moves in a separate fork-choice
                // transaction, as with a real consensus layer.
                try tree.commitBlock(blk_, r.rlp_len, st.last_receipts, .{});
                try tree.setHead(blk_.header.hash); // the implicit forkchoiceUpdated
            },
            .invalid => {
                if (!expect_invalid)
                    return try std.fmt.allocPrint(ar, "payload {d}: expected VALID, got {s}", .{ pi, try describe(ar, r) });
                if (ctx.verify_root and !std.mem.eql(u8, &(try st.commitRoot()), &(try st.stateRoot(gpa))))
                    return try std.fmt.allocPrint(ar, "payload {d}: incremental root diverged after rollback", .{pi});
                _ = ctx.n_invalid.fetchAdd(1, .monotonic);
            },
            .syncing, .invalid_params, .unsupported_fork => return try std.fmt.allocPrint(ar, "payload {d}: expected {s}, got {s}", .{ pi, if (expect_invalid) "INVALID" else "VALID", try describe(ar, r) }),
        }
    }

    if (!std.mem.eql(u8, &tree.head, &(try fx.hexHash(t.get("lastblockhash").?.string)))) return "final head != lastblockhash";
    const head = tree.header(tree.head).?.*;
    tree.checkout(head.hash) catch |e| return try std.fmt.allocPrint(ar, "checkout of the head: {t}", .{e});
    // The final state (after any rolled-back invalid payloads) must be exactly the head's state.
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &head.state_root)) return "final state != head state root (bad rollback?)";
    var post = State.init(gpa);
    defer post.deinit();
    try fx.loadAlloc(gpa, ar, &post, t.get("postState").?.object);
    if (!std.mem.eql(u8, &(try post.stateRoot(gpa)), &head.state_root)) return "fixture postState root != head state root";
    if (db_path != null) {
        if (try fx.checkChainStore(ar, &db, &tree, spec.chain_id)) |why| return why;
    }
    return null;
}
