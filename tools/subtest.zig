//! zest-subtest: end-to-end test of subscriptions (WebSocket) and polling
//! filters (HTTP) over real sockets on EEST `blockchain_tests_engine` chains,
//! meant for the forked pairs `tools/sidechain-fixtures.py` builds (A's
//! blocks, then B's: the head reorgs from A's tip to B's branch and back).
//!
//!   zest-subtest [--fork Osaka|Prague] [--threads N] [--verbose] <dir-or-file>...
//!
//! Per case: a fresh `engine.Node` on the case's genesis + pre-state and a
//! user-RPC server with WebSocket enabled on 127.0.0.1 port 0. Before any
//! block: a WebSocket client subscribes `newHeads` and `logs` (no criteria);
//! an HTTP client installs `eth_newBlockFilter` and `eth_newFilter({})`.
//! Then every payload is imported in process (newPayload, and on VALID
//! forkchoiceUpdated to it, as zest-rpctest). The expected events come from
//! the fixture alone: each payload's (blockHash, parentHash) gives the
//! canonical chain after every forkchoiceUpdated; against the previous chain,
//! the blocks after the fork point leave (oldest first) and the new ones
//! arrive (oldest first). Checked after the import (a final WebSocket request
//! is the barrier: every notification was queued before its answer):
//!   * the `newHeads` notifications are exactly the arriving blocks' hashes in
//!     order (the header objects' `parentHash` / `number` agree);
//!   * the `logs` notifications are exactly, per head change, the logs of every
//!     leaving block with `removed: true`, then those of every arriving block
//!     with `removed: false` — each byte-equal (as JSON) to the block's
//!     `eth_getBlockReceipts` log with only `removed` flipped;
//!   * `eth_getFilterChanges` of the block filter = the newHeads hashes, of the
//!     log filter = the logs notifications (JSON-equal), a second poll empty;
//!   * `eth_unsubscribe` both → true, the hub has no subscription left after
//!     the WebSocket closes, no filter after `eth_uninstallFilter`.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const srv = zest.rpc.server;
const rpc = zest.rpc.jsonrpc;
const ws = zest.rpc.ws;
const Node = zest.rpc.engine.Node;
const json = std.json;
const Allocator = std.mem.Allocator;
const fx = @import("fixture.zig");
const Stats = fx.Stats;
const Hash = P.Hash;

const Counter = std.atomic.Value(usize);

const Ctx = struct {
    io: std.Io,
    files: []const []const u8,
    next: Counter = .init(0),
    fork: []const u8,
    fork_id: zest.evm.interpreter.Fork,
    verbose: bool,
    per_file: []Stats,
    printed: Counter = .init(0),
    n_fcu: Counter = .init(0),
    n_reorgs: Counter = .init(0),
    n_heads: Counter = .init(0),
    n_logs: Counter = .init(0),
    n_removed: Counter = .init(0),
    n_reorg_cases: Counter = .init(0),
    n_removed_cases: Counter = .init(0),
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Osaka";
    var verbose = false;
    var threads_n: usize = 2;
    var files: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--fork")) {
            i += 1;
            fork = args[i];
        } else if (std.mem.eql(u8, a, "--verbose")) {
            verbose = true;
        } else if (std.mem.eql(u8, a, "--threads")) {
            i += 1;
            threads_n = try std.fmt.parseInt(usize, args[i], 10);
        } else try fx.collect(io, arena, a, &files);
    }
    fx.sortPaths(files.items);
    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = io, .files = files.items, .fork = fork, .fork_id = try fx.parseFork(fork), .verbose = verbose, .per_file = per_file };
    const threads = try arena.alloc(std.Thread, @max(1, @min(threads_n, 16)));
    for (threads) |*t| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{&ctx});
    for (threads) |t| t.join();
    try fx.report(io, arena, files.items, per_file, "blockchain_tests_engine/", fork, verbose);
    std.debug.print("subscriptions: {d} forkchoice updates, {d} reorgs ({d} cases with a reorg, {d} with removed logs); newHeads {d}, logs {d} (removed: true {d}) — all = the expected sequence and = eth_getFilterChanges\n", .{ ctx.n_fcu.raw, ctx.n_reorgs.raw, ctx.n_reorg_cases.raw, ctx.n_removed_cases.raw, ctx.n_heads.raw, ctx.n_logs.raw, ctx.n_removed.raw });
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
        if (unsupportedVersion(t)) {
            stats.unsupported += 1;
            continue;
        }
        const reason = runCase(ctx, case_arena.allocator(), t, spec) catch |e| try std.fmt.allocPrint(case_arena.allocator(), "error {t}", .{e});
        if (reason) |r| {
            stats.fail += 1;
            if (ctx.verbose or ctx.printed.fetchAdd(1, .monotonic) < 40)
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, r });
        } else stats.pass += 1;
    }
    return stats;
}

fn unsupportedVersion(t: json.ObjectMap) bool {
    for (t.get("engineNewPayloads").?.array.items) |p| {
        const v = p.object.get("newPayloadVersion").?.string;
        if (!std.mem.eql(u8, v, "4") and !std.mem.eql(u8, v, "3") and !std.mem.eql(u8, v, "2")) return true;
        const f = p.object.get("forkchoiceUpdatedVersion").?.string;
        if (!std.mem.eql(u8, f, "3") and !std.mem.eql(u8, f, "2")) return true;
    }
    return false;
}

fn hexHash(s: []const u8) !Hash {
    return fx.hexHash(s);
}

fn eqlH(a: Hash, b: Hash) bool {
    return std.mem.eql(u8, &a, &b);
}

const Rpc = struct {
    ar: Allocator,
    wc: *ws.Client,
    hc: *srv.Client,
    next_id: u32 = 1,
    notes: std.ArrayList(json.Value) = .empty,

    fn wsCall(r: *Rpc, method: []const u8, params: []const u8) !json.Value {
        const id = r.next_id;
        r.next_id += 1;
        try r.wc.sendText(try std.fmt.allocPrint(r.ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}", .{ id, method, params }));
        while (true) {
            const m = try r.wc.readMessage(r.ar);
            const v = try json.parseFromSliceLeaky(json.Value, r.ar, m, .{});
            if (v.object.get("id")) |x| if (x == .integer and x.integer == id) return v.object.get("result") orelse error.RpcError;
            try r.notes.append(r.ar, v);
        }
    }

    fn http(r: *Rpc, method: []const u8, params: []const u8) !json.Value {
        const resp = try r.hc.post(r.ar, null, try std.fmt.allocPrint(r.ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params }));
        const v = try json.parseFromSliceLeaky(json.Value, r.ar, resp.body, .{});
        return v.object.get("result") orelse error.RpcError;
    }
};

fn canonJson(ar: Allocator, v: json.Value) ![]const u8 {
    return std.fmt.allocPrint(ar, "{f}", .{json.fmt(v, .{})});
}

const LogOp = struct { block: Hash, removed: bool };

fn runCase(ctx: *Ctx, ar: Allocator, t: json.ObjectMap, spec: zest.chain.spec.ChainSpec) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var st = State.init(gpa);
    defer st.deinit();
    const genesis = fx.loadEngineCase(gpa, ar, t, &st) catch |e| return try std.fmt.allocPrint(ar, "case setup: {t}", .{e});
    const node = try Node.create(gpa, ctx.io, spec, &st, genesis);
    defer node.destroy();
    var sessions: zest.rpc.subs.Sessions = .{ .node = node, .apis = .{}, .gpa = gpa };
    const server = try srv.Server.start(gpa, ctx.io, .{ .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) }, .secret = null, .max_body = zest.rpc.eth.user_max_body, .limits = zest.rpc.eth.user_limits, .ws = .{ .sessions = sessions.iface() } }, zest.rpc.eth.handler(node));
    var server_up = true;
    defer if (server_up) server.stop();
    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(server.port) };
    const wc = try ws.Client.connect(gpa, ctx.io, addr, 256 << 20);
    var wc_open = true;
    defer if (wc_open) wc.close();
    const hc = try srv.Client.connect(gpa, ctx.io, addr);
    defer hc.close();
    var r: Rpc = .{ .ar = ar, .wc = wc, .hc = hc };

    const id_heads = (try r.wsCall("eth_subscribe", "[\"newHeads\"]")).string;
    const id_logs = (try r.wsCall("eth_subscribe", "[\"logs\",{}]")).string;
    const f_blocks = (try r.http("eth_newBlockFilter", "[]")).string;
    const f_logs = (try r.http("eth_newFilter", "[{}]")).string;

    // Import; the expected events from the fixture's parent links.
    const eh = node.handler();
    var parent: std.AutoHashMapUnmanaged(Hash, Hash) = .empty;
    var canon: std.ArrayList(Hash) = .empty; // genesis first
    try canon.append(ar, genesis.hash);
    var want_heads: std.ArrayList(Hash) = .empty;
    var want_logs: std.ArrayList(LogOp) = .empty;
    var reorgs: usize = 0;
    const genesis_hex = try std.fmt.allocPrint(ar, "0x{x}", .{&genesis.hash});
    for (t.get("engineNewPayloads").?.array.items, 0..) |pj, pi| {
        const p = pj.object;
        const body = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV{s}\",\"params\":{f}}}", .{ p.get("newPayloadVersion").?.string, json.fmt(p.get("params").?, .{}) });
        if (p.get("errorCode") != null or p.get("validationError") != null) {
            _ = try rpc.handle(ar, body, eh);
            continue;
        }
        const got = (try rpc.handle(ar, body, eh)).?;
        if (std.mem.indexOf(u8, got, "\"VALID\"") == null) return try std.fmt.allocPrint(ar, "payload {d} not VALID: {s}", .{ pi, got });
        const ep = p.get("params").?.array.items[0].object;
        const bh_s = ep.get("blockHash").?.string;
        const bh = try hexHash(bh_s);
        try parent.put(ar, bh, try hexHash(ep.get("parentHash").?.string));
        const fcu = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_forkchoiceUpdatedV3\",\"params\":[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]}}", .{ bh_s, genesis_hex, genesis_hex });
        _ = try rpc.handle(ar, fcu, eh);
        _ = ctx.n_fcu.fetchAdd(1, .monotonic);
        // The new canonical chain: bh back to the genesis.
        var chain: std.ArrayList(Hash) = .empty;
        var cur = bh;
        while (!eqlH(cur, genesis.hash)) {
            try chain.append(ar, cur);
            cur = parent.get(cur) orelse return "a payload's ancestry does not reach the genesis";
        }
        try chain.append(ar, genesis.hash);
        std.mem.reverse(Hash, chain.items);
        var fp: usize = 0;
        while (fp < chain.items.len and fp < canon.items.len and eqlH(chain.items[fp], canon.items[fp])) fp += 1;
        if (fp < canon.items.len) reorgs += 1;
        for (canon.items[fp..]) |h| try want_logs.append(ar, .{ .block = h, .removed = true });
        for (chain.items[fp..]) |h| {
            try want_heads.append(ar, h);
            try want_logs.append(ar, .{ .block = h, .removed = false });
        }
        canon = chain;
    }
    if (!std.ascii.eqlIgnoreCase(try std.fmt.allocPrint(ar, "0x{x}", .{&node.tree.head}), t.get("lastblockhash").?.string)) return "head != lastblockhash after import";

    // Barrier, then sort the notifications by subscription.
    _ = try r.wsCall("eth_blockNumber", "[]");
    var heads: std.ArrayList(json.Value) = .empty;
    var logs: std.ArrayList(json.Value) = .empty;
    for (r.notes.items) |v| {
        const prm = v.object.get("params").?.object;
        const sid = prm.get("subscription").?.string;
        if (std.mem.eql(u8, sid, id_heads)) try heads.append(ar, prm.get("result").?) else if (std.mem.eql(u8, sid, id_logs)) try logs.append(ar, prm.get("result").?) else return "notification for an unknown subscription";
    }
    if (heads.items.len != want_heads.items.len) return try std.fmt.allocPrint(ar, "newHeads: {d} notifications, want {d}", .{ heads.items.len, want_heads.items.len });
    for (want_heads.items, heads.items, 0..) |w, h, k| {
        if (!eqlH(w, try hexHash(h.object.get("hash").?.string))) return try std.fmt.allocPrint(ar, "newHeads[{d}]: wrong block", .{k});
        if (!eqlH(parent.get(w).?, try hexHash(h.object.get("parentHash").?.string))) return "newHeads: parentHash";
    }
    // Expected logs: each block's receipt logs (eth_getBlockReceipts), `removed` set per op.
    var want_log_json: std.ArrayList([]const u8) = .empty;
    var removed_n: usize = 0;
    for (want_logs.items) |op| {
        const rs = try r.http("eth_getBlockReceipts", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{&op.block}));
        if (rs != .array) return "eth_getBlockReceipts: no receipts for a block of the chain";
        for (rs.array.items) |rc| for (rc.object.get("logs").?.array.items) |l| {
            var lo = l.object;
            try lo.put(ar, "removed", .{ .bool = op.removed });
            try want_log_json.append(ar, try canonJson(ar, .{ .object = lo }));
            if (op.removed) removed_n += 1;
        };
    }
    if (logs.items.len != want_log_json.items.len) return try std.fmt.allocPrint(ar, "logs: {d} notifications, want {d} ({d} removed)", .{ logs.items.len, want_log_json.items.len, removed_n });
    for (want_log_json.items, logs.items, 0..) |w, l, k| {
        const got = try canonJson(ar, l);
        if (!std.mem.eql(u8, w, got)) return try std.fmt.allocPrint(ar, "logs[{d}]:\n       got  {s}\n       want {s}", .{ k, got, w });
    }
    // Polling filters = the subscriptions.
    const fb = try r.http("eth_getFilterChanges", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{f_blocks}));
    if (fb.array.items.len != want_heads.items.len) return "block filter: wrong count";
    for (want_heads.items, fb.array.items) |w, h| if (!eqlH(w, try hexHash(h.string))) return "block filter: wrong block";
    const fl = try r.http("eth_getFilterChanges", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{f_logs}));
    if (fl.array.items.len != logs.items.len) return "log filter: wrong count";
    for (fl.array.items, logs.items) |a, b| if (!std.mem.eql(u8, try canonJson(ar, a), try canonJson(ar, b))) return "log filter != logs subscription";
    if ((try r.http("eth_getFilterChanges", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{f_logs}))).array.items.len != 0) return "log filter not drained";
    for ([_][]const u8{ id_heads, id_logs }) |id| if (!(try r.wsCall("eth_unsubscribe", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id}))).bool) return "unsubscribe";
    for ([_][]const u8{ f_blocks, f_logs }) |id| if (!(try r.http("eth_uninstallFilter", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id}))).bool) return "uninstall";
    wc.close();
    wc_open = false;
    server.stop();
    server_up = false;
    if (node.subs.subscriptionCount() != 0 or node.subs.filterCount() != 0) return "subscriptions / filters left after close";

    _ = ctx.n_reorgs.fetchAdd(reorgs, .monotonic);
    if (reorgs > 0) _ = ctx.n_reorg_cases.fetchAdd(1, .monotonic);
    if (removed_n > 0) _ = ctx.n_removed_cases.fetchAdd(1, .monotonic);
    _ = ctx.n_heads.fetchAdd(heads.items.len, .monotonic);
    _ = ctx.n_logs.fetchAdd(logs.items.len, .monotonic);
    _ = ctx.n_removed.fetchAdd(removed_n, .monotonic);
    return null;
}
