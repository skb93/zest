//! zest-statetest: run EEST/ethereum-tests GeneralStateTest fixtures.
//!
//!   zest-statetest [--fork Prague|Osaka|Cancun|Shanghai] [--verbose] <dir-or-file>...
//!
//! Files are processed in parallel; prints per-directory and total
//! pass / fail / unsupported counts. "Unsupported" means a precompile that
//! is not implemented yet was reached — those are never counted as passes.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const tx_mod = zest.evm.transaction;
const interp = zest.evm.interpreter;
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
    verbose: bool,
    diff: bool = false,
    per_file: []Stats,
    print_mutex: std.Io.Mutex = .init,
    failures_printed: std.atomic.Value(usize) = .init(0),
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Prague";
    var verbose = false;
    var diff_mode = false;
    var files: std.ArrayList([]const u8) = .empty;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--fork")) {
            i += 1;
            fork = args[i];
        } else if (std.mem.eql(u8, a, "--verbose")) {
            verbose = true;
        } else if (std.mem.eql(u8, a, "--diff")) {
            verbose = true;
            diff_mode = true;
        } else try collect(init.io, arena, a, &files);
    }
    std.sort.pdq([]const u8, files.items, {}, lessStr);

    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = init.io, .files = files.items, .fork = fork, .verbose = verbose, .diff = diff_mode, .per_file = per_file };

    const nthreads = @min(std.Thread.getCpuCount() catch 4, 32);
    const threads = try arena.alloc(std.Thread, nthreads);
    for (threads) |*t| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{&ctx});
    for (threads) |t| t.join();

    // Aggregate per top-level directory (two path components below state_tests).
    var dirs: std.array_hash_map.String(Stats) = .empty;
    var total: Stats = .{};
    for (files.items, per_file) |f, s| {
        total.add(s);
        const key = dirKey(f);
        const gop = try dirs.getOrPut(arena, key);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.add(s);
    }
    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), init.io, &buf);
    const out = &w.interface;
    for (dirs.keys(), dirs.values()) |k, s| {
        if (s.pass + s.fail + s.unsupported == 0) continue;
        try out.print("{s:<60} pass {d:>6}  fail {d:>5}  unsupported {d:>5}\n", .{ k, s.pass, s.fail, s.unsupported });
    }
    try out.print("TOTAL ({s}): pass {d}  fail {d}  unsupported {d}\n", .{ fork, total.pass, total.fail, total.unsupported });
    try out.flush();
    // Non-zero exit on any failure (or nothing run), so `a && b` verification chains stop.
    if (total.fail > 0 or total.pass == 0) std.process.exit(1);
}

fn lessStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn dirKey(path: []const u8) []const u8 {
    const marker = "state_tests/";
    const start = if (std.mem.indexOf(u8, path, marker)) |p| p + marker.len else 0;
    var slashes: usize = 0;
    var j = start;
    while (j < path.len) : (j += 1) {
        if (path[j] == '/') {
            slashes += 1;
            if (slashes == 2) return path[start..j];
        }
    }
    return path[start..];
}

fn collect(io: std.Io, arena: Allocator, path: []const u8, out: *std.ArrayList([]const u8)) !void {
    if (std.mem.endsWith(u8, path, ".json")) {
        try out.append(arena, path);
        return;
    }
    var dir = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(arena);
    while (try walker.next(io)) |e| {
        // Skip dot-directories (release tarballs carry `.meta/index.json`, not a fixture).
        if (e.kind == .file and std.mem.endsWith(u8, e.path, ".json") and std.mem.indexOf(u8, e.path, "/.") == null and e.path[0] != '.') {
            try out.append(arena, try std.fs.path.join(arena, &.{ path, e.path }));
        }
    }
}

fn worker(ctx: *Ctx) void {
    while (true) {
        const idx = ctx.next.fetchAdd(1, .monotonic);
        if (idx >= ctx.files.len) return;
        ctx.per_file[idx] = runFile(ctx, ctx.files[idx]) catch |e| blk: {
            std.debug.print("{s}: error {t}\n", .{ ctx.files[idx], e });
            break :blk .{ .fail = 1 };
        };
    }
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

fn str(v: json.Value) []const u8 {
    return v.string;
}

fn hexU256(s: []const u8) !u256 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u256, h, 16);
}

fn hexU64(s: []const u8) !u64 {
    const v = try hexU256(s);
    if (v > std.math.maxInt(u64)) return error.Overflow;
    return @intCast(v);
}

fn hexBytes(ar: Allocator, s: []const u8) ![]u8 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    const out = try ar.alloc(u8, h.len / 2);
    return std.fmt.hexToBytes(out, h);
}

fn hexAddr(s: []const u8) !P.Address {
    var a: P.Address = undefined;
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    _ = try std.fmt.hexToBytes(&a, h);
    return a;
}

fn hexHash(s: []const u8) !P.Hash {
    var a: P.Hash = undefined;
    _ = try std.fmt.hexToBytes(&a, s[2..]);
    return a;
}

fn get(o: json.ObjectMap, k: []const u8) ?json.Value {
    return o.get(k);
}

// ---------------------------------------------------------------------------

fn runFile(ctx: *Ctx, path: []const u8) !Stats {
    const gpa = std.heap.smp_allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    const src = try std.Io.Dir.cwd().readFileAlloc(ctx.io, path, ar, .limited(512 << 20));
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});

    const fork_id: interp.Fork = if (std.mem.eql(u8, ctx.fork, "Amsterdam")) .glamsterdam_sim else if (std.mem.eql(u8, ctx.fork, "Osaka")) .osaka else if (std.mem.eql(u8, ctx.fork, "Prague")) .prague else if (std.mem.eql(u8, ctx.fork, "Cancun")) .cancun else if (std.mem.eql(u8, ctx.fork, "Shanghai")) .shanghai else return error.UnsupportedFork;
    var stats: Stats = .{};
    var it = root.object.iterator();
    while (it.next()) |kv| {
        const name = kv.key_ptr.*;
        const t = kv.value_ptr.object;
        const posts = (t.get("post").?.object.get(ctx.fork) orelse continue).array.items;
        const env = t.get("env").?.object;
        const txj = t.get("transaction").?.object;

        const excess = if (env.get("currentExcessBlobGas")) |v| try hexU64(v.string) else 0;
        // Blob parameters come from the fixture's blob schedule for this fork.
        // Defaults: EIP-4844 (Cancun) 3338477 / 6, EIP-7691 (Prague, Osaka) 5007716 / 9.
        var fraction: u64 = if (fork_id == .cancun) 3338477 else 5007716;
        var max_blobs: u64 = if (fork_id == .cancun) 6 else 9;
        if (t.get("config")) |c| if (c.object.get("blobSchedule")) |bs| if (bs.object.get(ctx.fork)) |sched| {
            fraction = try hexU64(sched.object.get("baseFeeUpdateFraction").?.string);
            max_blobs = try hexU64(sched.object.get("max").?.string);
        };
        const block: interp.BlockEnv = .{
            .fork = fork_id,
            .max_blobs_per_block = max_blobs,
            .coinbase = try hexAddr(env.get("currentCoinbase").?.string),
            .number = try hexU64(env.get("currentNumber").?.string),
            .timestamp = try hexU64(env.get("currentTimestamp").?.string),
            .gas_limit = try hexU64(env.get("currentGasLimit").?.string),
            .prevrandao = if (env.get("currentRandom")) |v| try hexHash(v.string) else P.zero_hash,
            .base_fee = if (env.get("currentBaseFee")) |v| try hexU256(v.string) else 0,
            .blob_base_fee = if (fork_id.atLeast(.cancun)) tx_mod.blobBaseFee(excess, fraction) else 0, // no blobs in Shanghai
            .chain_id = if (t.get("config")) |c| (if (c.object.get("chainid")) |v| try hexU256(v.string) else 1) else 1,
            .slot_number = if (env.get("slotNumber")) |v| try hexU64(v.string) else 0,
        };

        for (posts, 0..) |post_v, pi| {
            const post = post_v.object;
            const r = runCase(ar, t, txj, block, post, ctx.diff) catch |e| switch (e) {
                error.NotImplemented => {
                    stats.unsupported += 1;
                    continue;
                },
                else => return e,
            };
            if (r) |reason| {
                stats.fail += 1;
                if (ctx.verbose or ctx.failures_printed.fetchAdd(1, .monotonic) < 40) {
                    ctx.print_mutex.lockUncancelable(ctx.io);
                    defer ctx.print_mutex.unlock(ctx.io);
                    std.debug.print("FAIL {s} [{d}] {s}\n     {s}\n", .{ path, pi, reason, name });
                }
            } else stats.pass += 1;
        }
    }
    return stats;
}

/// Returns null on pass, or a short failure reason.
fn runCase(ar: Allocator, t: json.ObjectMap, txj: json.ObjectMap, block: interp.BlockEnv, post: json.ObjectMap, diff: bool) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var st = State.init(gpa);
    defer st.deinit();

    // Pre-state.
    var pit = t.get("pre").?.object.iterator();
    while (pit.next()) |kv| {
        const addr = try hexAddr(kv.key_ptr.*);
        const a = kv.value_ptr.object;
        const acct = try st.getOrCreate(addr);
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
    st.endTx(); // drop the journal entries created while loading
    const pre_root = try st.stateRoot(gpa);

    // Transaction for this post index.
    const idx = post.get("indexes").?.object;
    const di: usize = @intCast(idx.get("data").?.integer);
    const gi: usize = @intCast(idx.get("gas").?.integer);
    const vi: usize = @intCast(idx.get("value").?.integer);

    var tx: tx_mod.Tx = .{
        .sender = try hexAddr(txj.get("sender").?.string),
        .to = blk: {
            const s = txj.get("to").?.string;
            break :blk if (s.len == 0) null else try hexAddr(s);
        },
        .nonce = try hexU64(txj.get("nonce").?.string),
        .gas_limit = hexU64(txj.get("gasLimit").?.array.items[gi].string) catch std.math.maxInt(u64),
        .value = try hexU256(txj.get("value").?.array.items[vi].string),
        .data = try hexBytes(ar, txj.get("data").?.array.items[di].string),
    };
    if (txj.get("gasPrice")) |v| {
        tx.gas_price = try hexU256(v.string);
    } else {
        tx.max_fee = try hexU256(txj.get("maxFeePerGas").?.string);
        tx.max_priority_fee = try hexU256(txj.get("maxPriorityFeePerGas").?.string);
    }
    if (txj.get("accessLists")) |als| {
        const al = als.array.items[di];
        if (al == .array) {
            const entries = try ar.alloc(tx_mod.AccessListEntry, al.array.items.len);
            for (al.array.items, entries) |e, *out| {
                const ks = e.object.get("storageKeys").?.array.items;
                const keys = try ar.alloc(u256, ks.len);
                for (ks, keys) |k, *ko| ko.* = try hexU256(k.string);
                out.* = .{ .address = try hexAddr(e.object.get("address").?.string), .keys = keys };
            }
            tx.access_list = entries;
        }
    }
    if (txj.get("blobVersionedHashes")) |bh| {
        const hs = try ar.alloc(P.Hash, bh.array.items.len);
        for (bh.array.items, hs) |h, *o| o.* = try hexHash(h.string);
        tx.blob_hashes = hs;
        tx.max_fee_per_blob_gas = try hexU256(txj.get("maxFeePerBlobGas").?.string);
    }
    if (txj.get("authorizationList")) |al| {
        const auths = try ar.alloc(tx_mod.Authorization, al.array.items.len);
        for (al.array.items, auths) |a, *o| {
            const ao = a.object;
            o.* = .{
                .chain_id = try hexU256(ao.get("chainId").?.string),
                .address = try hexAddr(ao.get("address").?.string),
                .nonce = try hexU256(ao.get("nonce").?.string),
                .y_parity = try hexU256((ao.get("yParity") orelse ao.get("v").?).string),
                .r = try hexU256(ao.get("r").?.string),
                .s = try hexU256(ao.get("s").?.string),
            };
        }
        tx.authorizations = auths;
    }

    const expect_invalid = post.get("expectException") != null;
    const expected_root = try hexHash(post.get("hash").?.string);
    const expected_logs = try hexHash(post.get("logs").?.string);

    // The signed encoding (`txbytes`): the JSON fields above carry no signature or
    // chain id, so a bad v/r/s, an unrecoverable signature or a wrong chain id is
    // only visible here. Decoded as a block body would (strict RLP, sender
    // recovery, chain id); a decodable tx must have the JSON's sender.
    const outcome: tx_mod.Outcome = if (post.get("txbytes")) |tb| blk: {
        if (decodeTxBytes(ar, try hexBytes(ar, tb.string), block.chain_id)) |d| {
            if (!std.mem.eql(u8, &d.tx.sender, &tx.sender)) return "txbytes sender != transaction.sender";
            break :blk try tx_mod.apply(gpa, &st, block, &tx);
        } else |e| {
            if (!expect_invalid) return try std.fmt.allocPrint(ar, "txbytes rejected: {t}", .{e});
            break :blk .{ .invalid = .type_not_supported }; // any verdict: an undecodable tx is invalid
        }
    } else try tx_mod.apply(gpa, &st, block, &tx);
    switch (outcome) {
        .invalid => |why| {
            if (!expect_invalid) return try std.fmt.allocPrint(ar, "rejected valid tx: {t}", .{why});
            if (!std.mem.eql(u8, &pre_root, &expected_root)) return "invalid tx but expected root differs from pre-state";
            return null;
        },
        .ok => |rc| {
            if (expect_invalid) return try std.fmt.allocPrint(ar, "accepted invalid tx (expected {s})", .{post.get("expectException").?.string});
            const root = try st.stateRoot(gpa);
            if (!std.mem.eql(u8, &root, &expected_root)) {
                if (diff) try printDiff(ar, &st, post.get("state").?.object);
                return try std.fmt.allocPrint(ar, "state root mismatch (status={}, gas_used={d})", .{ rc.status, rc.gas_used });
            }
            if (!std.mem.eql(u8, &rc.logs_hash, &expected_logs)) return "logs hash mismatch";
            return null;
        },
    }
}

fn printDiff(ar: Allocator, st: *State, expected: json.ObjectMap) !void {
    var it = expected.iterator();
    while (it.next()) |kv| {
        const addr = try hexAddr(kv.key_ptr.*);
        const e = kv.value_ptr.object;
        const a = st.get(addr) orelse {
            std.debug.print("  {x}: missing (expected present)\n", .{&addr});
            continue;
        };
        const en = try hexU64(e.get("nonce").?.string);
        const eb = try hexU256(e.get("balance").?.string);
        const ec = try hexBytes(ar, e.get("code").?.string);
        if (a.nonce != en) std.debug.print("  {x}: nonce {d} expected {d}\n", .{ &addr, a.nonce, en });
        if (a.balance != eb) std.debug.print("  {x}: balance {d} expected {d}\n", .{ &addr, a.balance, eb });
        if (!std.mem.eql(u8, a.code, ec)) std.debug.print("  {x}: code differs ({d} vs {d} bytes)\n", .{ &addr, a.code.len, ec.len });
        var sit = e.get("storage").?.object.iterator();
        var nexp: usize = 0;
        while (sit.next()) |s| {
            const k = try hexU256(s.key_ptr.*);
            const v = try hexU256(s.value_ptr.string);
            if (v != 0) nexp += 1;
            const got = a.storage.get(k) orelse 0;
            if (got != v) std.debug.print("  {x}: slot {x} = {x} expected {x}\n", .{ &addr, k, got, v });
        }
        if (a.storage.count() != nexp) std.debug.print("  {x}: {d} slots, expected {d}\n", .{ &addr, a.storage.count(), nexp });
    }
    var ait = st.accounts.iterator();
    while (ait.next()) |kv| {
        var hex: [42]u8 = undefined;
        _ = std.fmt.bufPrint(&hex, "0x{x}", .{kv.key_ptr}) catch unreachable;
        if (!expected.contains(&hex)) std.debug.print("  {s}: present but not expected\n", .{&hex});
    }
}

/// A transaction in its network encoding (legacy RLP list or `type ‖ rlp(fields)`),
/// decoded as the block-body item it would be.
fn decodeTxBytes(ar: Allocator, raw: []const u8, chain_id: u256) !zest.chain.tx.Decoded {
    if (raw.len == 0) return error.EmptyTransaction;
    const item: zest.rlp.Item = if (raw[0] >= 0xc0) try zest.rlp.validate(raw) else blk: {
        if (raw[0] < 0x7f) _ = try zest.rlp.validate(raw[1..]);
        break :blk .{ .kind = .bytes, .payload = raw, .raw = raw };
    };
    return zest.chain.tx.decode(ar, item, chain_id);
}
