//! zest-blocktest: run EEST BlockchainTest fixtures (RLP-encoded blocks).
//!
//!   zest-blocktest [--fork Prague|Osaka] [--verbose] [--verify-root]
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
//! sets the branch-record threshold (2 exercises the cache on tiny tries).
//!
//! For each test: load the pre-state, then import every block in order. A
//! block must be rejected iff the fixture says `expectException`. A valid
//! block must reproduce every header commitment (state/tx/receipt/withdrawal
//! roots, bloom, gas, blob gas, requests hash). Finally the chain head must
//! equal `lastblockhash`. Transition networks `<A>To<B>AtTime15k` pick the
//! fork per block (B from timestamp 15,000) and run under `--fork` B; they are
//! supported when both sides are Prague, Osaka or a blob-parameter-only fork
//! (BPO1.., EIP-7892: Osaka rules + their own blob schedule). Others (e.g.
//! CancunToPragueAtTime15k) are counted as unsupported.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const rlp = zest.rlp;
const json = std.json;
const Allocator = std.mem.Allocator;

const Stats = struct {
    pass: usize = 0,
    fail: usize = 0,
    unsupported: usize = 0,
    fn add(a: *Stats, b: Stats) void {
        a.pass += b.pass;
        a.fail += b.fail;
        a.unsupported += b.unsupported;
    }
};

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
    record_min: u64 = 64,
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
    var record_min: u64 = 64;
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
        } else if (std.mem.eql(u8, args[i], "--db")) {
            i += 1;
            db_dir = args[i];
        } else try collect(init.io, arena, args[i], &files);
    }
    std.sort.pdq([]const u8, files.items, {}, struct {
        fn f(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.f);
    const fork_id: zest.evm.interpreter.Fork = if (std.mem.eql(u8, fork, "Osaka")) .osaka else if (std.mem.eql(u8, fork, "Prague")) .prague else return error.UnsupportedFork;

    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = init.io, .files = files.items, .fork = fork, .fork_id = fork_id, .verbose = verbose, .verify_root = verify_root, .witness = witness, .witness_lazy = witness_lazy, .db_dir = db_dir, .cold = cold, .record_min = record_min, .per_file = per_file };
    const n = @min(std.Thread.getCpuCount() catch 4, 32);
    const threads = try arena.alloc(std.Thread, n);
    for (threads) |*t| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{&ctx});
    for (threads) |t| t.join();

    var dirs: std.array_hash_map.String(Stats) = .empty;
    var total: Stats = .{};
    for (files.items, per_file) |f, s| {
        total.add(s);
        const gop = try dirs.getOrPut(arena, dirKey(f));
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.add(s);
    }
    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), init.io, &buf);
    const out = &w.interface;
    for (dirs.keys(), dirs.values()) |k, s| {
        if (s.fail == 0 and !verbose) continue;
        try out.print("{s:<60} pass {d:>6}  fail {d:>5}  unsupported {d:>5}\n", .{ k, s.pass, s.fail, s.unsupported });
    }
    try out.print("TOTAL ({s}): pass {d}  fail {d}  unsupported {d}\n", .{ fork, total.pass, total.fail, total.unsupported });
    try out.flush();
    // Non-zero exit on any failure (or nothing run), so `a && b` verification chains stop.
    if (total.fail > 0 or total.pass == 0) std.process.exit(1);
}

fn dirKey(path: []const u8) []const u8 {
    const marker = "blockchain_tests/";
    const start = if (std.mem.indexOf(u8, path, marker)) |p| p + marker.len else 0;
    var slashes: usize = 0;
    var j = start;
    while (j < path.len) : (j += 1) if (path[j] == '/') {
        slashes += 1;
        if (slashes == 2) return path[start..j];
    };
    return path[start..];
}

fn collect(io: std.Io, arena: Allocator, path: []const u8, out: *std.ArrayList([]const u8)) !void {
    if (std.mem.endsWith(u8, path, ".json")) return out.append(arena, path);
    var dir = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(arena);
    while (try walker.next(io)) |e| {
        if (e.kind == .file and std.mem.endsWith(u8, e.path, ".json"))
            try out.append(arena, try std.fs.path.join(arena, &.{ path, e.path }));
    }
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

fn hexU256(s: []const u8) !u256 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u256, h, 16);
}
fn hexU64(s: []const u8) !u64 {
    return std.math.cast(u64, try hexU256(s)) orelse error.Overflow;
}
fn hexBytes(ar: Allocator, s: []const u8) ![]u8 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    const out = try ar.alloc(u8, h.len / 2);
    return std.fmt.hexToBytes(out, h);
}
fn hexAddr(s: []const u8) !P.Address {
    var a: P.Address = undefined;
    _ = try std.fmt.hexToBytes(&a, s[2..]);
    return a;
}
fn hexHash(s: []const u8) !P.Hash {
    var a: P.Hash = undefined;
    _ = try std.fmt.hexToBytes(&a, s[2..]);
    return a;
}

/// `<A>To<B>AtTime15k` or a single fork name.
const Network = struct {
    from: []const u8,
    to: ?[]const u8 = null,

    const switch_time: u64 = 15_000;
    const suffix = "AtTime15k";

    fn parse(s: []const u8) Network {
        if (std.mem.endsWith(u8, s, suffix)) {
            if (std.mem.indexOf(u8, s, "To")) |i| return .{ .from = s[0..i], .to = s[i + 2 .. s.len - suffix.len] };
        }
        return .{ .from = s };
    }
};

/// Execution rules for a fork name; BPO forks only change the blob schedule.
fn forkOf(name: []const u8) ?zest.evm.interpreter.Fork {
    if (std.mem.eql(u8, name, "Prague")) return .prague;
    if (std.mem.eql(u8, name, "Osaka")) return .osaka;
    if (name.len == 4 and std.mem.startsWith(u8, name, "BPO") and std.ascii.isDigit(name[3])) return .osaka;
    return null;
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
        const network = t.get("network").?.string;
        const net = Network.parse(network);
        const from_f = forkOf(net.from);
        const to_f = forkOf(net.to orelse net.from);
        if (from_f == null or to_f == null) {
            if (std.mem.indexOf(u8, network, ctx.fork) != null) stats.unsupported += 1;
            continue;
        }
        if (to_f.? != ctx.fork_id) continue; // a transition runs under the fork it ends in
        var case_arena = std.heap.ArenaAllocator.init(gpa);
        defer case_arena.deinit();
        if (try runCase(ctx, case_arena.allocator(), t, net)) |reason| {
            stats.fail += 1;
            if (ctx.verbose or ctx.printed.fetchAdd(1, .monotonic) < 40)
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, reason });
        } else stats.pass += 1;
    }
    return stats;
}

fn forkConfig(cfg_j: json.ObjectMap, name: []const u8) !blk.Config {
    const sched = (cfg_j.get("blobSchedule").?.object.get(name) orelse return error.MissingBlobSchedule).object;
    return .{
        .fork = forkOf(name).?,
        .chain_id = try hexU256(cfg_j.get("chainid").?.string),
        .blobs = .{
            .target = try hexU64(sched.get("target").?.string),
            .max = try hexU64(sched.get("max").?.string),
            .update_fraction = try hexU64(sched.get("baseFeeUpdateFraction").?.string),
        },
    };
}

const WitnessResult = struct { accepted: bool = false, err: ?[]const u8 = null };

/// Execute `block` statelessly on partial tries built from the current full
/// state of `st` (see `--witness`). `st` is not modified.
fn witnessRun(gpa: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, block: *const blk.Block, hashes: []const P.Hash, raw_len: usize, pre_root: P.Hash, lazy: bool) !WitnessResult {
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
    blk.execute(gpa, ar, cfg, &w, block, hashes, 0, raw_len) catch |e| {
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

fn runCase(ctx: *Ctx, ar: Allocator, t: json.ObjectMap, net: Network) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    const cfg_j = t.get("config").?.object;
    const cfg_from = try forkConfig(cfg_j, net.from);
    const cfg_to = if (net.to) |name| try forkConfig(cfg_j, name) else cfg_from;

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
    var pit = t.get("pre").?.object.iterator();
    while (pit.next()) |kv| {
        const a = kv.value_ptr.object;
        const acct = try st.getOrCreate(try hexAddr(kv.key_ptr.*));
        acct.nonce = try hexU64(a.get("nonce").?.string);
        acct.balance = try hexU256(a.get("balance").?.string);
        const code = try hexBytes(ar, a.get("code").?.string);
        if (code.len > 0) {
            acct.code = code;
            acct.code_hash = P.keccak(code);
        }
        var sit = a.get("storage").?.object.iterator();
        while (sit.next()) |s| {
            const v = try hexU256(s.value_ptr.string);
            if (v != 0) try acct.storage.put(gpa, try hexU256(s.key_ptr.*), v);
        }
    }
    st.endTx();
    if (db_path != null) {
        _ = try st.commitRoot();
        try st.finalizeBlock();
    }

    // Genesis.
    const genesis_raw = try hexBytes(ar, t.get("genesisRLP").?.string);
    const gtop = try rlp.decode(genesis_raw);
    var git = try gtop.list();
    var head = try blk.decodeHeader((try git.next()).?);
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &head.state_root)) return "genesis state root mismatch";

    var hashes: std.ArrayList(P.Hash) = .empty;
    try hashes.append(ar, head.hash);
    // Incremental root + block undo log (no per-block state copies).
    if (db_path == null) try st.enableTracking();

    for (t.get("blocks").?.array.items, 0..) |bj, bi| {
        const b = bj.object;
        const expect_invalid = b.get("expectException") != null;
        const raw = try hexBytes(ar, b.get("rlp").?.string);

        const block = blk.decodeBlock(ar, raw, cfg_from.chain_id) catch |e| {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: decode failed: {t}", .{ bi, e });
        };
        if (!std.mem.eql(u8, &block.header.parent_hash, &head.hash) and !expect_invalid)
            return try std.fmt.allocPrint(ar, "block {d}: not a child of the head (side chains unsupported)", .{bi});
        // The fork is chosen by the block's own timestamp; its parent may still be on the old fork.
        const cfg = if (block.header.timestamp >= Network.switch_time) &cfg_to else &cfg_from;
        blk.validateHeader(cfg, &block.header, &head) catch |e| {
            if (expect_invalid) continue;
            return try std.fmt.allocPrint(ar, "block {d}: header rejected: {t}", .{ bi, e });
        };
        var witness_accepted: ?bool = null;
        if (ctx.witness and db_path == null) {
            const w = try witnessRun(gpa, ar, cfg, &st, &block, hashes.items, raw.len, head.state_root, ctx.witness_lazy);
            if (w.err) |msg| return try std.fmt.allocPrint(ar, "block {d}: witness path: {s}", .{ bi, msg });
            witness_accepted = w.accepted;
        }

        blk.execute(gpa, ar, cfg, &st, &block, hashes.items, 0, raw.len) catch |e| {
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
        try st.finalizeBlock();
        head = block.header;
        try hashes.append(ar, head.hash);
    }

    if (!std.mem.eql(u8, &head.hash, &(try hexHash(t.get("lastblockhash").?.string)))) return "final head != lastblockhash";
    // The final state (after any rolled-back invalid blocks) must be exactly the head's state.
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &head.state_root)) return "final state != head state root (bad rollback?)";
    return null;
}
