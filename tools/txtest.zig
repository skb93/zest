//! zest-txtest: run TransactionTests fixtures (ethereum/tests `TransactionTests`,
//! EEST `transaction_tests`).
//!
//!   zest-txtest [--fork Shanghai|Cancun|Prague|Osaka] [--verbose] <dir-or-file>...
//!
//! Each case is `txbytes` plus, per fork, either `{hash, sender, intrinsicGas}`
//! (valid) or `{exception}`. "Valid" here means valid without any state: the
//! bytes decode as a transaction of a type the fork has (strict RLP, chain id 1,
//! recoverable signature), and every check of the fork's transaction validation
//! that needs no account or block passes (execution-specs `validate_transaction`
//! plus the stateless parts of `check_transaction`). Those checks are the same
//! code the block importer runs (`chain.tx.decode`, `evm.transaction.staticCheck`).
//! The exception *kind* is not compared (the runners never compare kinds).

const std = @import("std");
const zest = @import("zest");
const fx = @import("fixture.zig");
const P = zest.primitives;
const rlp = zest.rlp;
const txdec = zest.chain.tx;
const tx_mod = zest.evm.transaction;
const Fork = zest.evm.interpreter.Fork;
const json = std.json;
const Allocator = std.mem.Allocator;

const Ctx = struct {
    io: std.Io,
    files: []const []const u8,
    next: std.atomic.Value(usize) = .init(0),
    fork: []const u8,
    fork_id: Fork,
    verbose: bool,
    per_file: []fx.Stats,
    printed: std.atomic.Value(usize) = .init(0),
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Prague";
    var verbose = false;
    var files: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--fork")) {
            i += 1;
            fork = args[i];
        } else if (std.mem.eql(u8, a, "--verbose")) {
            verbose = true;
        } else try fx.collect(init.io, arena, a, &files);
    }
    fx.sortPaths(files.items);
    const per_file = try arena.alloc(fx.Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = init.io, .files = files.items, .fork = fork, .fork_id = try fx.parseFork(fork), .verbose = verbose, .per_file = per_file };
    const nthreads = @min(std.Thread.getCpuCount() catch 4, 32);
    const threads = try arena.alloc(std.Thread, nthreads);
    for (threads) |*t| t.* = try std.Thread.spawn(.{}, worker, .{&ctx});
    for (threads) |t| t.join();
    try fx.report(init.io, arena, files.items, per_file, "ests/", fork, verbose);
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

fn runFile(ctx: *Ctx, path: []const u8) !fx.Stats {
    const gpa = std.heap.smp_allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    const src = try std.Io.Dir.cwd().readFileAlloc(ctx.io, path, ar, .limited(256 << 20));
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});
    var stats: fx.Stats = .{};
    var it = root.object.iterator();
    while (it.next()) |kv| {
        const t = kv.value_ptr.object;
        const res = (t.get("result") orelse continue).object.get(ctx.fork) orelse continue;
        if (try runCase(ar, ctx.fork_id, t.get("txbytes").?.string, res.object)) |why| {
            stats.fail += 1;
            if (ctx.verbose or ctx.printed.fetchAdd(1, .monotonic) < 40)
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, why });
        } else stats.pass += 1;
    }
    return stats;
}

const Verdict = union(enum) { ok: struct { d: txdec.Decoded, intrinsic: u64 }, invalid: []const u8 };

/// Decode one transaction from its network encoding (legacy RLP list, or
/// `type ‖ rlp(fields)`) as a block body carries it, then the fork's stateless checks.
fn verdict(ar: Allocator, fork: Fork, raw: []const u8) Verdict {
    if (raw.len == 0) return .{ .invalid = "EmptyTransaction" };
    const item: rlp.Item = if (raw[0] >= 0xc0) rlp.validate(raw) catch |e| return .{ .invalid = @errorName(e) } else blk: {
        // A block body holds a typed tx as an RLP string; `txdec.decode` takes that item.
        if (raw[0] < 0x7f) _ = rlp.validate(raw[1..]) catch |e| return .{ .invalid = @errorName(e) };
        break :blk .{ .kind = .bytes, .payload = raw, .raw = raw };
    };
    const d = txdec.decode(ar, item, 1) catch |e| return .{ .invalid = @errorName(e) };
    return switch (tx_mod.staticCheck(fork, &d.tx)) {
        .ok => |ig| .{ .ok = .{ .d = d, .intrinsic = ig.gas } },
        .invalid => |why| .{ .invalid = @tagName(why) },
    };
}

fn runCase(ar: Allocator, fork: Fork, txbytes: []const u8, res: json.ObjectMap) !?[]const u8 {
    const raw = try fx.hexBytes(ar, txbytes);
    const v = verdict(ar, fork, raw);
    if (res.get("exception")) |e| return switch (v) {
        .invalid => null,
        .ok => try std.fmt.allocPrint(ar, "accepted, expected {s}", .{e.string}),
    };
    const ok = switch (v) {
        .invalid => |e| return try std.fmt.allocPrint(ar, "rejected valid tx: {s}", .{e}),
        .ok => |x| x,
    };
    if (!std.mem.eql(u8, &ok.d.hash, &(try fx.hexHash(res.get("hash").?.string)))) return "hash mismatch";
    if (!std.mem.eql(u8, &ok.d.tx.sender, &(try fx.hexAddr(res.get("sender").?.string)))) return "sender mismatch";
    const want_ig = try fx.hexU64(res.get("intrinsicGas").?.string);
    if (ok.intrinsic != want_ig) return try std.fmt.allocPrint(ar, "intrinsic gas {d}, expected {d}", .{ ok.intrinsic, want_ig });
    return null;
}
